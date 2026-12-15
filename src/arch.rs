//! Arch libalpm and mkinitcpio adapter for updating managed boot entries.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, BufRead};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::str::FromStr;

use thiserror::Error;

use crate::build::{
    BuildArtifacts, BuildJob, CompletedBuild, KernelInstance, KernelRules,
    run_jobs_with_pending_storage,
};
use crate::config::semantic::{
    CommandLine, DefaultEntry, DefaultPolicy, EntryKind, EntryRef, FileRole, ValueError,
    set_default,
};
use crate::config::{Document, EntryTitle};
use crate::deployment::{
    ArtifactResolver, DeploymentContext, LockedConfig, ObservedConfig, PublishError,
    PublishObserver, PublishReport, RetentionPolicy, StagedArtifact, hash_file,
};
use crate::managed::{
    BootVariant, EntryMetadata, KernelId, KernelKey, MachineId, ManagedError, ManagedGroup,
    MenuUpdatePolicy, MenuUpdateSummary,
};
use crate::manifest::{
    ManifestError, ManifestPublication, ProducedBoot, ProducedEntry, ProducedInitrd, ProducerStore,
    plan_manifests_for_update,
};
pub use crate::mkinitcpio::{
    BuildOutput, BuildRequest, BuildRunner, EmbeddedCommandLine, KernelOutput, Mkinitcpio,
    UkiOptions,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pkgbase(String);

impl Pkgbase {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Pkgbase {
    type Err = ValueError;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.is_empty()
            || text.len() > 255
            || text.starts_with(['.', '-'])
            || !text.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'.' | b'_' | b'-')
                    || matches!(byte, b'+' | b'@')
            })
        {
            return Err(ValueError::Invalid("package base"));
        }
        Ok(Self(text.into()))
    }
}

impl fmt::Display for Pkgbase {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

impl Pkgbase {
    pub fn kernel_id(&self) -> KernelId {
        let text = self.as_str();
        let tag = if text.starts_with("pkgbase-hex-") || text.contains(['+', '@']) {
            format!("pkgbase-hex-{}", hex::encode(text))
        } else {
            text.to_owned()
        };
        tag.parse().expect("validated kernel identifier")
    }
}

#[derive(Debug, Clone)]
pub struct InstalledKernel {
    version: String,
    base: Pkgbase,
    directory: PathBuf,
    owner: Option<Pkgbase>,
}

impl InstalledKernel {
    pub fn new(version: &str, base: Pkgbase, directory: PathBuf) -> Result<Self, HookError> {
        if !valid_version(version) {
            return Err(HookError::InvalidTarget(version.into()));
        }
        Ok(Self {
            version: version.into(),
            base,
            directory,
            owner: None,
        })
    }

    pub fn with_owner(mut self, owner: Pkgbase) -> Self {
        self.owner = Some(owner);
        self
    }
    pub fn version(&self) -> &str {
        &self.version
    }
    pub fn pkgbase(&self) -> &Pkgbase {
        &self.base
    }
    pub fn directory(&self) -> &Path {
        &self.directory
    }
    pub fn vmlinuz(&self) -> PathBuf {
        self.directory.join("vmlinuz")
    }
}

#[derive(Debug, Default)]
pub struct KernelInventory(BTreeMap<String, InstalledKernel>);

impl KernelInventory {
    pub fn new(kernels: impl IntoIterator<Item = InstalledKernel>) -> Result<Self, HookError> {
        let mut inventory = Self::default();
        for kernel in kernels {
            let version = kernel.version.clone();
            if inventory.0.insert(version.clone(), kernel).is_some() {
                return Err(HookError::InvalidTarget(version));
            }
        }
        Ok(inventory)
    }

    pub fn discover(modules: &Path) -> Result<Self, HookError> {
        Self::scan(modules, |_| Ok(Some(None)))
    }

    pub fn pacman(modules: &Path) -> Result<Self, HookError> {
        let output = Command::new("pacman").arg("-Ql").output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "pacman could not scan installed file ownership: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ))
            .into());
        }
        let modules = modules.canonicalize()?;
        let mut owners = BTreeMap::<PathBuf, Pkgbase>::new();
        let output = String::from_utf8_lossy(&output.stdout);
        for line in output.lines() {
            let Some((package, path)) = line.split_once(' ') else {
                continue;
            };
            let path = Path::new(path);
            if path.starts_with(&modules)
                && matches!(
                    path.file_name().and_then(|name| name.to_str()),
                    Some("pkgbase" | "modules.builtin" | "vmlinuz")
                )
            {
                let owner = package.parse()?;
                if owners.insert(path.into(), owner).is_some() {
                    return Err(io::Error::other(format!(
                        "multiple installed packages own {}",
                        path.display()
                    ))
                    .into());
                }
            }
        }
        Self::scan(&modules, |directory| {
            Ok(["pkgbase", "modules.builtin", "vmlinuz"]
                .iter()
                .find_map(|name| owners.get(&directory.join(name)))
                .cloned()
                .map(Some))
        })
    }

    fn scan(
        modules: &Path,
        mut ownership: impl FnMut(&Path) -> Result<Option<Option<Pkgbase>>, HookError>,
    ) -> Result<Self, HookError> {
        let mut kernels = Vec::new();
        for entry in fs::read_dir(modules)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let directory = entry.path();
            let pkgbase = directory.join("pkgbase");
            if !pkgbase.is_file()
                || (!directory.join("modules.builtin").is_file()
                    && !directory.join("vmlinuz").is_file())
            {
                continue;
            }
            let Some(owner) = ownership(&directory)? else {
                continue;
            };
            let version = entry
                .file_name()
                .into_string()
                .map_err(|value| io::Error::other(format!("invalid kernel directory {value:?}")))?;
            let mut kernel = InstalledKernel::new(
                &version,
                fs::read_to_string(pkgbase)?.trim().parse()?,
                directory,
            )?;
            kernel.owner = owner;
            kernels.push(kernel);
        }
        Self::new(kernels)
    }

    pub fn kernels(&self) -> impl Iterator<Item = &InstalledKernel> {
        self.0.values()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RebuildRequest {
    All,
    Snapshot,
    Kernels(BTreeSet<String>),
}

impl RebuildRequest {
    pub fn selects(&self, kernel: &InstalledKernel) -> bool {
        match self {
            Self::All | Self::Snapshot => true,
            Self::Kernels(versions) => versions.contains(kernel.version()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookTargets {
    pub request: RebuildRequest,
    pub unavailable: BTreeSet<String>,
}

pub fn read_targets(
    input: impl BufRead,
    inventory: &KernelInventory,
) -> Result<HookTargets, HookError> {
    let mut selected = BTreeSet::new();
    let mut unavailable = BTreeSet::new();
    let mut all = false;
    for line in input.lines() {
        let line = line?;
        let text = line.trim();
        if text.is_empty() {
            continue;
        }
        match target(text)? {
            Target::Kernel(version) => {
                if inventory.0.contains_key(version) {
                    selected.insert(version.to_owned());
                } else {
                    unavailable.insert(version.to_owned());
                }
            }
            Target::Package(package) => {
                let kernels: Vec<_> = inventory
                    .kernels()
                    .filter(|kernel| {
                        kernel.pkgbase() == &package || kernel.owner.as_ref() == Some(&package)
                    })
                    .collect();
                if kernels.is_empty() {
                    all = true;
                }
                selected.extend(kernels.into_iter().map(|kernel| kernel.version.clone()));
            }
            Target::Shared => all = true,
        }
    }
    let request = if all {
        RebuildRequest::All
    } else {
        RebuildRequest::Kernels(selected)
    };
    Ok(HookTargets {
        request,
        unavailable,
    })
}

enum Target<'a> {
    Kernel(&'a str),
    Package(Pkgbase),
    Shared,
}

fn target(text: &str) -> Result<Target<'_>, HookError> {
    let text = text.strip_prefix('/').unwrap_or(text).trim_end_matches('/');
    if text.is_empty()
        || text
            .split('/')
            .any(|piece| matches!(piece, "" | "." | ".."))
    {
        return Err(HookError::InvalidTarget(text.into()));
    }
    if let Some((version, file)) = text
        .strip_prefix("usr/lib/modules/")
        .and_then(|tail| tail.split_once('/'))
        && (matches!(file, "modules.builtin" | "pkgbase" | "vmlinuz"))
    {
        if !valid_version(version) {
            return Err(HookError::InvalidTarget(text.into()));
        }
        return Ok(Target::Kernel(version));
    }
    if text.contains('/') {
        return Ok(Target::Shared);
    }
    Ok(Target::Package(text.parse()?))
}

fn valid_version(version: &str) -> bool {
    !version.starts_with(['-', '.'])
        && !version.is_empty()
        && version.len() <= 255
        && version.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+' | b'~')
        })
}

/// The pre-transaction phase records pkgbase identities while the package's
/// files still exist. Nothing is removed from the config in this phase.
pub fn record_removals(
    lock: &LockedConfig,
    machine: MachineId,
    input: impl BufRead,
    inventory: &KernelInventory,
) -> Result<BTreeSet<Pkgbase>, HookError> {
    let mut queue = read_queue(lock, machine)?;
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match target(line.trim())? {
            Target::Kernel(version) => {
                if let Some(kernel) = inventory.0.get(version) {
                    queue.insert(kernel.base.clone());
                }
            }
            Target::Package(package) => {
                queue.extend(
                    inventory
                        .kernels()
                        .filter(|kernel| {
                            kernel.base == package || kernel.owner.as_ref() == Some(&package)
                        })
                        .map(|kernel| kernel.base.clone()),
                );
            }
            Target::Shared => {}
        }
    }
    write_queue(lock, machine, &queue)?;
    Ok(queue)
}

fn parse_queue(bytes: &[u8]) -> io::Result<BTreeSet<Pkgbase>> {
    std::str::from_utf8(bytes)
        .map_err(io::Error::other)?
        .lines()
        .map(|line| line.parse().map_err(io::Error::other))
        .collect()
}

fn queue_bytes(queue: &BTreeSet<Pkgbase>) -> String {
    queue.iter().map(|base| format!("{base}\n")).collect()
}

fn read_queue(lock: &LockedConfig, machine: MachineId) -> Result<BTreeSet<Pkgbase>, HookError> {
    let bytes = lock.read_state(&format!("removals-{machine}"))?;
    Ok(parse_queue(bytes.as_deref().unwrap_or_default())?)
}

fn write_queue(
    lock: &LockedConfig,
    machine: MachineId,
    queue: &BTreeSet<Pkgbase>,
) -> Result<(), PublishError> {
    let data = queue_bytes(queue);
    lock.write_state(
        &format!("removals-{machine}"),
        (!data.is_empty()).then_some(data.as_bytes()),
    )
}

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum FallbackPolicy {
    #[default]
    Disabled,
    All,
    Kernels(BTreeSet<Pkgbase>),
}

impl FallbackPolicy {
    fn enabled(&self, base: &Pkgbase) -> bool {
        match self {
            Self::Disabled => false,
            Self::All => true,
            Self::Kernels(kernels) => kernels.contains(base),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HookOptions {
    pub group: ManagedGroup,
    pub output: KernelOutput,
    pub fallback: FallbackPolicy,
    pub early_initrds: Vec<PathBuf>,
    /// Ordered, already bound configuration inputs and their Linux publication form.
    pub configured_early_initrds: Vec<(PathBuf, ProducedInitrd)>,
    /// An installed boot directory to search before the publication directory.
    pub early_initrd_source: Option<PathBuf>,
    pub command_line: Option<CommandLine>,
    pub menu_update: MenuUpdatePolicy,
    pub jobs: Option<std::num::NonZeroUsize>,
    pub kernel_rules: BTreeMap<KernelId, KernelRules>,
    pub grouped_titles: bool,
    pub require_command_line: bool,
    pub additional_entries: Vec<AdditionalEntries>,
    pub track_generator: bool,
}

impl HookOptions {
    pub fn new(group: ManagedGroup) -> Self {
        Self {
            group,
            output: KernelOutput::Linux,
            fallback: FallbackPolicy::Disabled,
            early_initrds: Vec::new(),
            configured_early_initrds: Vec::new(),
            early_initrd_source: None,
            command_line: None,
            menu_update: MenuUpdatePolicy::default(),
            jobs: None,
            kernel_rules: BTreeMap::new(),
            grouped_titles: false,
            require_command_line: false,
            additional_entries: Vec::new(),
            track_generator: false,
        }
    }
    pub fn variants(&self, base: &Pkgbase) -> impl Iterator<Item = BootVariant> {
        [BootVariant::Normal]
            .into_iter()
            .chain(self.fallback.enabled(base).then_some(BootVariant::Fallback))
    }

    /// All selected adapters, in global order followed by per-kernel additions.
    pub fn generator_names(&self) -> impl Iterator<Item = &str> {
        let mut seen = BTreeSet::new();
        self.menu_update
            .generator_order
            .iter()
            .chain(self.menu_update.kernel_generator_order.values().flatten())
            .map(String::as_str)
            .filter(move |name| seen.insert(*name))
    }

    pub fn generator_order(&self, base: &Pkgbase) -> &[String] {
        self.menu_update
            .kernel_generator_order
            .get(&base.kernel_id())
            .unwrap_or(&self.menu_update.generator_order)
    }

    /// Validate the scope when there is at least one installed kernel to rebuild.
    pub fn validate_build_scope(
        &self,
        scope: &crate::config::semantic::ValidationScope,
    ) -> Result<(), HookError> {
        let targets = scope.targets();
        let first = targets[0];
        if matches!(self.output, KernelOutput::Uki(_))
            && targets
                .iter()
                .any(|target| target.firmware() == crate::config::semantic::Firmware::Bios)
        {
            return Err(HookError::UkiOnBios);
        }
        if targets.iter().any(|target| target.cpu() != first.cpu()) {
            return Err(HookError::MixedRebuildCpu);
        }
        if matches!(self.output, KernelOutput::Uki(_))
            && targets
                .iter()
                .any(|target| target.loader() != first.loader())
        {
            return Err(HookError::MixedUkiLoader);
        }
        Ok(())
    }

    pub fn build_inputs(
        &self,
        boot: &Path,
        base: &Pkgbase,
        generator: &str,
        variant: BootVariant,
    ) -> Result<(Option<CommandLine>, Vec<PathBuf>), HookError> {
        let baseline = match (&self.command_line, &self.output) {
            (Some(line), _) => Some(line.clone()),
            (None, KernelOutput::Uki(uki)) => uki.command_line.resolve()?,
            _ => None,
        };
        let line = self.kernel_rules.get(&base.kernel_id()).map_or_else(
            || Ok(baseline.clone()),
            |rules| rules.resolve(baseline.as_ref(), generator, variant),
        )?;
        if line.is_none() && self.require_command_line {
            return Err(io::Error::other(
                "no shared kernel command line. Supply /etc/kernel/cmdline, hook.cmdline or a kernel cmdline replacement",
            )
            .into());
        }
        let (command_line, extra) = linux_command_line(line.as_ref())?;
        let mut early_initrds: Vec<_> = self
            .configured_early_initrds
            .iter()
            .map(|(path, _)| path.clone())
            .collect();
        for path in self.early_initrds.iter().chain(&extra) {
            let source = if let Some(installed) = &self.early_initrd_source {
                match locate_early_initrd(installed, path).and_then(|source| {
                    fs::File::open(&source)?;
                    Ok(source)
                }) {
                    Err(HookError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                        locate_early_initrd(boot, path)?
                    }
                    Err(HookError::Io(error))
                        if error.kind() == io::ErrorKind::PermissionDenied =>
                    {
                        locate_early_initrd(boot, path).or(Err(HookError::Io(error)))?
                    }
                    result => result?,
                }
            } else {
                locate_early_initrd(boot, path)?
            };
            if !early_initrds.contains(&source) {
                early_initrds.push(source);
            }
        }
        Ok((command_line, early_initrds))
    }
}

#[derive(Debug, Clone)]
pub struct AdditionalEntries {
    pub group: ManagedGroup,
    pub entries: Vec<ProducedEntry>,
    pub removals: Vec<KernelKey>,
}

#[derive(Debug)]
pub struct KernelFailure {
    /// A managed entry with the same identity exists before and after publication.
    pub retained_entry: bool,
    pub generator: &'static str,
    pub pkgbase: Pkgbase,
    pub version: String,
    pub error: HookError,
}

#[derive(Debug)]
pub struct HookResult {
    pub built: usize,
    pub warnings: Vec<String>,
    pub failures: Vec<KernelFailure>,
    pub unavailable: BTreeSet<String>,
    pub summary: MenuUpdateSummary,
    pub publication: PublishReport,
    pub recovery: Option<PublishReport>,
    pub retained_removals: BTreeSet<Pkgbase>,
    pub cleanup_failures: Vec<HookCleanupFailure>,
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HookCleanupFailure {
    #[error("could not update the removal queue after publication: {0}")]
    RemovalQueue(#[source] PublishError),
    #[error("could not prune the deployment after publication: {0}")]
    Retention(#[source] PublishError),
}

impl HookCleanupFailure {
    pub fn step(&self) -> &'static str {
        match self {
            Self::RemovalQueue(_) => "removal_queue",
            Self::Retention(_) => "retention",
        }
    }
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HookError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("{0}")]
    Publication(#[from] PublishError),
    #[error("{0}")]
    Manifest(#[from] ManifestError),
    #[error(transparent)]
    Value(#[from] ValueError),
    #[error("a UKI rebuild cannot replace Linux entries in a scope that includes BIOS")]
    UkiOnBios,
    #[error("a kernel rebuild requires the same CPU architecture for all targets")]
    MixedRebuildCpu,
    #[error("a UKI rebuild requires the same EFI loader architecture for all targets")]
    MixedUkiLoader,
    #[error("the hook producer store must be outside the configured boot volume: {0}")]
    ProducerOnBootVolume(PathBuf),
    #[error("invalid libalpm target or kernel version {0}")]
    InvalidTarget(String),
    #[error("multiple installed kernel versions have the same pkgbase")]
    DuplicatePkgbase,
    #[error("could not build the {variant} output: {error}")]
    Build {
        variant: BootVariant,
        #[source]
        error: io::Error,
    },
    #[error("{0}")]
    InvalidConfig(String),
    #[error(transparent)]
    InvalidMetadata(#[from] ManagedError),
    #[error("early initrd is outside the configured boot volume: {0}")]
    EarlyInitrd(PathBuf),
}

pub struct HookRequest<'a, 'deployment> {
    pub inventory: &'a KernelInventory,
    pub targets: HookTargets,
    pub options: &'a HookOptions,
    pub deployment: ManifestPublication<'deployment>,
    pub retention: &'a RetentionPolicy,
    pub producer_directory: &'a Path,
}

/// A failed normal/fallback unit contributes no entry changes.
pub fn run_hook(
    lock: &LockedConfig,
    request: HookRequest<'_, '_>,
    runner: &mut dyn BuildRunner,
    observer: &mut impl PublishObserver,
) -> Result<HookResult, HookError> {
    run_hook_generators(lock, request, &mut [runner], observer)
}

pub fn run_hook_generators(
    lock: &LockedConfig,
    request: HookRequest<'_, '_>,
    runners: &mut [&mut dyn BuildRunner],
    observer: &mut impl PublishObserver,
) -> Result<HookResult, HookError> {
    run_hook_impl(
        lock,
        request,
        runners,
        observer,
        None,
        |_| Ok(Vec::new()),
        |_, _| unreachable!(),
    )
}

pub struct PreparedHook<'a> {
    /// Files already staged for settings entries in this menu.
    pub reserved: &'a [StagedArtifact],
    pub menu: &'a Document,
    pub baseline: ObservedConfig<'a>,
    pub fresh: bool,
}

pub struct HookCandidate {
    pub menu: Document,
    pub assets: Vec<StagedArtifact>,
    pub warnings: Vec<String>,
}

pub fn run_hook_with_config(
    lock: &LockedConfig,
    request: HookRequest<'_, '_>,
    runners: &mut [&mut dyn BuildRunner],
    observer: &mut impl PublishObserver,
    prepared: PreparedHook<'_>,
    finish_menu: impl FnMut(&Document, &[StagedArtifact]) -> Result<HookCandidate, HookError>,
) -> Result<HookResult, HookError> {
    run_hook_with_build_inputs(
        lock,
        request,
        runners,
        observer,
        prepared,
        |_| Ok(Vec::new()),
        finish_menu,
    )
}

pub fn run_hook_with_build_inputs(
    lock: &LockedConfig,
    request: HookRequest<'_, '_>,
    runners: &mut [&mut dyn BuildRunner],
    observer: &mut impl PublishObserver,
    prepared: PreparedHook<'_>,
    prepare_build: impl FnOnce(&mut HookOptions) -> Result<Vec<String>, HookError>,
    finish_menu: impl FnMut(&Document, &[StagedArtifact]) -> Result<HookCandidate, HookError>,
) -> Result<HookResult, HookError> {
    run_hook_impl(
        lock,
        request,
        runners,
        observer,
        Some(prepared),
        prepare_build,
        finish_menu,
    )
}

fn run_hook_impl(
    lock: &LockedConfig,
    request: HookRequest<'_, '_>,
    runners: &mut [&mut dyn BuildRunner],
    observer: &mut impl PublishObserver,
    prepared: Option<PreparedHook<'_>>,
    prepare_build: impl FnOnce(&mut HookOptions) -> Result<Vec<String>, HookError>,
    mut finish_menu: impl FnMut(&Document, &[StagedArtifact]) -> Result<HookCandidate, HookError>,
) -> Result<HookResult, HookError> {
    let HookRequest {
        inventory,
        targets,
        options,
        mut deployment,
        retention,
        producer_directory,
    } = request;
    let selected: Vec<_> = inventory
        .kernels()
        .filter(|kernel| targets.request.selects(kernel))
        .collect();
    if !selected.is_empty() {
        options.validate_build_scope(deployment.context.scope)?;
    }
    let names = if runners.is_empty() && selected.is_empty() {
        Vec::new()
    } else {
        generator_names(runners, options)?
    };
    let snapshot = matches!(targets.request, RebuildRequest::Snapshot);
    let track_generator = options.track_generator || names.len() > 1;
    let mut menu_policy = options.menu_update.clone();
    if track_generator && menu_policy.generator_order.is_empty() {
        menu_policy.generator_order = names.iter().map(|name| (*name).to_owned()).collect();
    }
    retention.validate()?;
    deployment.minimum_free_bytes = retention.minimum_free_bytes;
    let context = deployment.context;
    if matches!(deployment.mode, crate::deployment::PublicationMode::Plain) {
        lock.check_plain_mode(context)?;
    } else {
        lock.verify_deployment_volume(context)?;
    }
    let fresh = prepared.as_ref().is_some_and(|prepared| prepared.fresh);
    let installing = matches!(
        deployment.mode,
        crate::deployment::PublicationMode::Install(_)
    );
    if ((snapshot || installing) && selected.is_empty())
        || ((snapshot || fresh || installing) && !targets.unavailable.is_empty())
    {
        return Err(io::Error::other("no complete installed kernel inventory").into());
    }
    let (current, recovery) = if let Some(prepared) = &prepared {
        (prepared.menu.clone(), None)
    } else if snapshot {
        (lock.read()?, None)
    } else {
        lock.begin(&deployment.mode, observer)?
    };
    let machine = options.group.machine();
    let mut queued = if snapshot {
        BTreeSet::new()
    } else {
        read_queue(lock, machine)?
    };
    let mut counts = BTreeMap::new();
    for kernel in inventory.kernels() {
        *counts.entry(kernel.base.clone()).or_insert(0_u32) += 1;
    }
    let mut installed: Vec<_> = counts
        .keys()
        .flat_map(|base| {
            [BootVariant::Normal, BootVariant::Fallback]
                .map(|variant| (machine, KernelKey::new(base.kernel_id(), variant)))
        })
        .collect();
    let mut previous = BTreeMap::<KernelId, BTreeSet<KernelKey>>::new();
    if track_generator {
        installed.clear();
    }
    if track_generator || snapshot {
        for &target in context.scope.targets() {
            let view = current.semantic(target).map_err(io::Error::other)?;
            for root in view.roots() {
                if EntryMetadata::read(root)?.machine_id != Some(machine) {
                    continue;
                }
                for entry in root.children() {
                    if let Some(key) = EntryMetadata::read(entry)?.kernel
                        && (!snapshot || snapshot_kernel(&key, entry.kind()))
                    {
                        previous
                            .entry(key.kernel().clone())
                            .or_default()
                            .insert(key);
                    }
                }
            }
        }
    }
    let eligible: Vec<_> = queued
        .iter()
        .filter(|base| !counts.contains_key(*base))
        .cloned()
        .collect();
    let mut order: BTreeMap<_, _> = selected
        .iter()
        .map(|kernel| {
            let configured = options.generator_order(&kernel.base);
            let names = if configured.is_empty() {
                names.clone()
            } else {
                configured.iter().map(String::as_str).collect()
            };
            (&kernel.base, names)
        })
        .collect();
    if !targets.unavailable.is_empty() {
        order.retain(|base, names| {
            previous
                .get(&base.kernel_id())
                .into_iter()
                .flatten()
                .all(|key| {
                    key.generator()
                        .is_none_or(|generator| names.contains(&generator))
                })
        });
    }
    for base in order.keys().filter(|_| track_generator) {
        for key in previous.get(&base.kernel_id()).into_iter().flatten() {
            if key.generator().is_none() {
                return Err(io::Error::other(format!(
                    "managed entry for {} lacks generator metadata. Review the menu before running reset",
                    key.kernel()
                )).into());
            }
        }
    }
    let mut build_options;
    let (options, mut warnings) = if order.keys().any(|base| counts[*base] == 1) {
        build_options = options.clone();
        let warnings = prepare_build(&mut build_options)?;
        (&build_options, warnings)
    } else {
        (options, Vec::new())
    };
    let store_path = prospective_path(producer_directory)?;
    if lock.contains_staging_path(&store_path)? {
        return Err(HookError::ProducerOnBootVolume(store_path));
    }
    let store = ProducerStore::new(&store_path)?;
    if lock.contains_staging_path(store.directory())? {
        return Err(HookError::ProducerOnBootVolume(store.directory().into()));
    }
    let mut failures = Vec::new();
    let mut manifests = Vec::new();

    let mut ready = BTreeMap::<&Pkgbase, Vec<(KernelKey, ProducedEntry)>>::new();
    let mut pending_copies = 0u64;
    let mut staged = Vec::new();

    let cpu = context.scope.targets().first().map(|target| target.cpu());
    for (runner, generator) in runners.iter_mut().zip(&names) {
        let mut builds = Vec::new();
        for &kernel in &selected {
            if !order
                .get(&kernel.base)
                .is_some_and(|names| names.contains(generator))
            {
                continue;
            }
            let result = if counts[&kernel.base] > 1 {
                Err(HookError::DuplicatePkgbase)
            } else {
                PreparedKernel::new(lock.boot_directory(), kernel, options, generator, &store)
            };
            match result {
                Ok(build) => builds.push((kernel, build)),
                Err(error) => {
                    failures.push(KernelFailure {
                        retained_entry: false,
                        generator,
                        pkgbase: kernel.base.clone(),
                        version: kernel.version.clone(),
                        error,
                    });
                }
            }
        }
        let jobs: Vec<_> = builds
            .iter()
            .flat_map(|(_, build)| build.jobs(cpu))
            .collect();
        let mut results = run_jobs_with_pending_storage(
            &jobs,
            *runner,
            store.directory(),
            options.jobs,
            pending_copies,
        )
        .into_iter();
        for (kernel, build) in &builds {
            let result = build.collect(
                &BuildCollection {
                    context,
                    options,
                    track_generator,
                    show_generator: order[&kernel.base].len() > 1,
                },
                results.by_ref().take(build.variants.len()),
            );
            match result {
                Ok((entries, storage)) => {
                    ready.entry(&kernel.base).or_default().extend(entries);
                    pending_copies = pending_copies.saturating_add(storage);
                }
                Err(error) => {
                    failures.push(KernelFailure {
                        retained_entry: false,
                        generator,
                        pkgbase: kernel.base.clone(),
                        version: kernel.version.clone(),
                        error,
                    });
                }
            }
        }

        staged.extend(builds);
    }
    let built = ready.values().map(Vec::len).sum();
    if (fresh || installing)
        && let Some(failure) = failures.first()
    {
        return Err(io::Error::other(format!(
            "could not build a complete boot menu: {} ({}, {}): {}",
            failure.pkgbase, failure.version, failure.generator, failure.error
        ))
        .into());
    }
    let mut snapshot_removed = BTreeSet::new();
    let mut rebuilt_keys = BTreeSet::new();
    let mut replace_snapshot_default = false;
    for (base, entries) in ready {
        let (keys, entries): (BTreeSet<_>, Vec<_>) = entries.into_iter().unzip();
        let id = base.kernel_id();
        let mut removals = BTreeSet::new();
        if track_generator {
            if targets.unavailable.is_empty() {
                // Retire disabled entries only after the full selection succeeds.
                let complete = !failures.iter().any(|failure| &failure.pkgbase == base);
                for old in previous.get(&id).into_iter().flatten() {
                    if !keys.contains(old)
                        && (complete || keys.iter().any(|key| key.generator() == old.generator()))
                    {
                        removals.insert(old.clone());
                    }
                }
            }
        } else if !options.fallback.enabled(base) {
            removals.insert(KernelKey::new(id, BootVariant::Fallback));
        }
        if snapshot {
            snapshot_removed.extend(removals.iter().map(KernelKey::menu_id));
        }
        if snapshot || fresh {
            rebuilt_keys.extend(keys);
        }
        manifests.push(store.persist(
            &options.group,
            &entries,
            &removals.into_iter().collect::<Vec<_>>(),
        )?);
    }
    drop(staged);

    if snapshot {
        if let Some(failure) = failures.first() {
            return Err(io::Error::other(format!(
                "{} ({}, {}): {}",
                failure.pkgbase, failure.version, failure.generator, failure.error
            ))
            .into());
        }
        let absent = previous
            .iter()
            .filter(|(id, _)| !counts.keys().any(|base| base.kernel_id() == **id))
            .flat_map(|(_, keys)| keys.iter())
            .cloned()
            .collect::<BTreeSet<_>>();
        if !absent.is_empty() {
            snapshot_removed.extend(absent.iter().map(KernelKey::menu_id));
            manifests.push(store.persist(
                &options.group,
                &[],
                &absent.into_iter().collect::<Vec<_>>(),
            )?);
        }
        for &target in context.scope.targets() {
            let view = current.semantic(target).map_err(io::Error::other)?;
            let clear = match view.default_entry() {
                DefaultEntry::Resolved { entry, .. } => {
                    let group = entry.parent().map(EntryMetadata::read).transpose()?;
                    group.is_some_and(|group| group.machine_id == Some(machine))
                        && EntryMetadata::read(entry)?
                            .kernel
                            .is_some_and(|key| snapshot_removed.contains(&key.menu_id()))
                }
                DefaultEntry::Unresolved { .. } => true,
                _ => false,
            };
            if clear && matches!(menu_policy.default_entry, DefaultPolicy::Preserve) {
                menu_policy.default_entry = DefaultPolicy::AllowChange;
                replace_snapshot_default = true;
                break;
            }
        }
    }

    if !eligible.is_empty() {
        let mut removals = Vec::new();
        for base in &eligible {
            let id = base.kernel_id();
            if track_generator {
                removals.extend(previous.get(&id).into_iter().flatten().cloned());
            } else {
                removals.extend(
                    [BootVariant::Normal, BootVariant::Fallback]
                        .map(|variant| KernelKey::new(id.clone(), variant)),
                );
            }
        }
        manifests.push(store.persist(&options.group, &[], &removals)?);
    }
    for batch in &options.additional_entries {
        if !batch.entries.is_empty() || !batch.removals.is_empty() {
            manifests.push(store.persist(&batch.group, &batch.entries, &batch.removals)?);
        }
    }
    let mut plan = plan_manifests_for_update(
        lock,
        &current,
        context.scope,
        &manifests,
        &menu_policy,
        &installed,
        prepared.as_ref().map_or(&[], |hook| hook.reserved),
    )?;
    let mut summary = plan.summary().clone();
    if fresh {
        summary.implicit_default_changed.clear();
    }
    if prepared.is_some() || snapshot {
        let mut candidate = if prepared.is_some() {
            let menu = protect_selected_default(plan.candidate(), &menu_policy.default_entry)?;
            finish_menu(&menu, plan.artifacts())?
        } else {
            HookCandidate {
                menu: plan.candidate().clone(),
                assets: Vec::new(),
                warnings: Vec::new(),
            }
        };
        if fresh && !snapshot && (installing || !rebuilt_keys.is_empty()) {
            let view = candidate
                .menu
                .semantic(context.scope.targets()[0])
                .map_err(io::Error::other)?;
            match view.default_entry() {
                DefaultEntry::Absent => {
                    let selection = rebuilt_default(&view, machine, &rebuilt_keys, |_| Ok(()))?;
                    let selected = set_default(&candidate.menu, context.scope, &selection)
                        .map_err(|e| HookError::InvalidConfig(e.to_string()))?;
                    candidate.menu = protect_default(selected.document)?;
                }
                DefaultEntry::Resolved { entry, .. } if !entry.is_directory() => {}
                _ => {
                    return Err(HookError::InvalidConfig(
                        "installation default must select a bootable entry".into(),
                    ));
                }
            }
        }
        if snapshot {
            let view = candidate
                .menu
                .semantic(context.scope.targets()[0])
                .map_err(io::Error::other)?;
            let artifacts = plan.artifacts().iter().chain(&candidate.assets);
            let check = |entry| {
                verify_snapshot_entry(entry, lock.boot_directory(), context, artifacts.clone())
            };
            let usable = match view.default_entry() {
                DefaultEntry::Resolved { entry, .. }
                    if !replace_snapshot_default && !entry.is_directory() =>
                {
                    check(entry)
                        .inspect_err(|error| {
                            warnings.push(format!(
                                "default {:?} is unavailable: {error}",
                                entry.title()
                            ));
                        })
                        .is_ok()
                }
                _ => false,
            };
            if !usable {
                let selection = rebuilt_default(&view, machine, &rebuilt_keys, check)?;
                candidate.menu = set_default(&candidate.menu, context.scope, &selection)
                    .map_err(|error| HookError::InvalidConfig(error.to_string()))?
                    .document;
            }
        }
        validate_update_menu(&candidate.menu, context.scope)?;
        warnings.extend(candidate.warnings);
        plan.finish_candidate(candidate.menu, candidate.assets);
    }
    if !failures.is_empty() {
        for &target in context.scope.targets() {
            let before = current.semantic(target).map_err(io::Error::other)?;
            let after = plan
                .candidate()
                .semantic(target)
                .map_err(io::Error::other)?;
            let old = managed_keys(&before, machine)?;
            let new = managed_keys(&after, machine)?;
            for failure in &mut failures {
                failure.retained_entry |= old.intersection(&new).any(|key| {
                    key.kernel() == &failure.pkgbase.kernel_id()
                        && (!track_generator || key.generator() == Some(failure.generator))
                });
            }
        }
    }
    let mut published = if let Some(prepared) = prepared {
        plan.apply_observed(lock, &current, prepared.baseline, deployment, observer)?
    } else {
        plan.apply(lock, &current, deployment, observer)?
    };
    let mut cleanup_failures = Vec::new();

    if !eligible.is_empty() {
        let mut remaining = queued.clone();
        for base in eligible {
            remaining.remove(&base);
        }
        match write_queue(lock, machine, &remaining) {
            Ok(()) => queued = remaining,
            Err(error) => cleanup_failures.push(HookCleanupFailure::RemovalQueue(error)),
        }
    }
    drop(store);
    if !snapshot && let Err(error) = published.prune_in_place(context, retention, observer) {
        if !retention.is_full_cleanup() && matches!(error, PublishError::DeferredDeletion { .. }) {
            warnings.push(error.to_string());
        } else {
            cleanup_failures.push(HookCleanupFailure::Retention(error));
        }
    }
    Ok(HookResult {
        built,
        warnings,
        failures,
        unavailable: targets.unavailable,
        summary,
        publication: published.report,
        recovery,
        retained_removals: queued,
        cleanup_failures,
    })
}

pub fn validate_update_menu(
    document: &Document,
    scope: &crate::config::semantic::ValidationScope,
) -> Result<(), HookError> {
    use crate::config::check::{CheckMode, Severity, check};
    let text = document.to_string();
    let report = check(text.as_bytes(), CheckMode::Semantic(scope.targets()));
    if let Some(problem) = report.diagnostics.iter().find(|problem| {
        problem.finding.severity == Severity::Error
            || matches!(
                problem.finding.code,
                "ignored_line" | "unresolved_default" | "no_bootable_entries"
            )
    }) {
        let line = problem.finding.span.map(|span| {
            let offset = usize::from(span.start());
            text.as_bytes()[..offset.min(text.len())]
                .iter()
                .filter(|byte| **byte == b'\n')
                .count()
                + 1
        });
        let location = line.map_or_else(String::new, |line| format!(" at line {line}"));
        return Err(HookError::InvalidConfig(format!(
            "{}{}",
            problem.finding.message, location
        )));
    }
    Ok(())
}

fn managed_keys(
    view: &crate::config::semantic::SemanticConfig,
    machine: MachineId,
) -> Result<BTreeSet<KernelKey>, HookError> {
    let mut keys = BTreeSet::new();
    for root in view.roots() {
        if EntryMetadata::read(root)?.machine_id == Some(machine) {
            for entry in root.children() {
                if let Some(key) = EntryMetadata::read(entry)?.kernel {
                    keys.insert(key);
                }
            }
        }
    }
    Ok(keys)
}

fn snapshot_kernel(key: &KernelKey, kind: EntryKind<'_>) -> bool {
    key.kernel().as_str() != "cachyos-recovery"
        && (kind == EntryKind::Linux
            || (kind == EntryKind::EfiChainload && key.generator().is_some()))
}

fn verify_snapshot_entry<'a>(
    entry: EntryRef<'_>,
    boot: &Path,
    context: DeploymentContext<'_>,
    artifacts: impl Iterator<Item = &'a StagedArtifact> + Clone,
) -> Result<(), String> {
    if entry.kind() == EntryKind::EfiBootEntry {
        let option = |key| {
            entry
                .options()
                .find(|option| option.key().eq_ignore_ascii_case(key))
        };
        let description = option("entry").ok_or("missing firmware entry name")?;
        let fingerprint = option("bootsmith_firmware")
            .map(|value| {
                value
                    .expanded_value()
                    .parse()
                    .map_err(|_| "invalid firmware fingerprint")
            })
            .transpose()?;
        if !context
            .resolver
            .has_unique_firmware_option(description.expanded_value(), fingerprint)
        {
            return Err("the firmware entry is missing, ambiguous, or has changed".into());
        }
    }
    let tree = entry.device_tree().map_err(|error| error.to_string())?;
    for file in entry
        .file_occurrences()
        .filter(|file| file.role() != FileRole::DeviceTree)
        .chain(tree.as_ref().map(|tree| tree.value.occurrence()))
    {
        let reference = file.strict().map_err(|error| error.to_string())?;
        let uri = reference.uri();
        let locator = uri.checksum_target();
        let (_, volume, relative) = context
            .resolver
            .destination(entry.target(), locator)
            .map_err(|error| error.to_string())?;
        let digest = uri.digest();
        if let Some(artifact) = (volume == boot)
            .then(|| {
                artifacts
                    .clone()
                    .find(|artifact| artifact.relative_path() == relative)
            })
            .flatten()
        {
            if digest.is_some_and(|expected| expected != artifact.digest()) {
                return Err(format!(
                    "{} does not match the configured checksum",
                    locator.path()
                ));
            }
            continue;
        }
        let binding = context
            .resolver
            .bind(entry.target(), locator)
            .map_err(|error| error.to_string())?;
        let path = binding.host_path();
        let metadata = path.metadata().map_err(|error| error.to_string())?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(format!("{} is not a nonempty boot file", locator.path()));
        }
        if let Some(expected) = digest
            && hash_file(path).map_err(|error| error.to_string())? != expected
        {
            return Err(format!(
                "{} does not match the configured checksum",
                locator.path()
            ));
        }
    }
    Ok(())
}

/// Preserve explicit selections when previewing or publishing regenerated settings.
pub fn protect_selected_default<'a>(
    menu: &'a Document,
    policy: &DefaultPolicy,
) -> Result<Cow<'a, Document>, HookError> {
    if matches!(policy, DefaultPolicy::Select(_)) {
        Ok(Cow::Owned(protect_default(menu.clone())?))
    } else {
        Ok(Cow::Borrowed(menu))
    }
}

/// Keep newly inserted defaults outside the replaceable settings block.
/// The semantic editor inserts globals immediately after the last option.
pub fn protect_default(selected: Document) -> Result<Document, HookError> {
    use crate::deployment::{DISPLACED_GLOBAL, MANAGED_GLOBALS_END, MANAGED_GLOBALS_START};
    let text = selected.to_string();
    let mut output = String::new();
    let mut managed = false;
    let mut selector = "";
    for line in text.split_inclusive('\n') {
        match line.trim_end() {
            MANAGED_GLOBALS_START => managed = true,
            MANAGED_GLOBALS_END => {
                output.push_str(line);
                output.push_str(selector);
                managed = false;
                continue;
            }
            _ if managed && line.trim_start().starts_with("default_entry:") => {
                selector = line;
                continue;
            }
            // Moving the selection out of the block supersedes the saved manual default.
            _ if line
                .strip_prefix(DISPLACED_GLOBAL)
                .is_some_and(|saved| saved.starts_with("default_entry ")) =>
            {
                continue;
            }
            _ => {}
        }
        output.push_str(line);
    }
    if selector.is_empty() || managed {
        return Ok(selected);
    }
    Document::parse(&output).map_err(|e| HookError::InvalidConfig(e.to_string()))
}

fn rebuilt_default<'a>(
    view: &'a crate::config::semantic::SemanticConfig,
    machine: MachineId,
    rebuilt: &BTreeSet<KernelKey>,
    check: impl Fn(EntryRef<'a>) -> Result<(), String>,
) -> Result<DefaultPolicy, HookError> {
    let mut rejected = Vec::new();
    for group in view.roots() {
        if EntryMetadata::read(group)?.machine_id != Some(machine) {
            continue;
        }
        for entry in group.children() {
            if entry.visible().map_err(io::Error::other)?
                && EntryMetadata::read(entry)?.kernel.is_some_and(|key| {
                    key.variant() == BootVariant::Normal && rebuilt.contains(&key)
                })
            {
                match check(entry) {
                    Ok(()) => {
                        return Ok(DefaultPolicy::Select(
                            view.path_for(entry).map_err(io::Error::other)?,
                        ));
                    }
                    Err(error) => rejected.push(format!("{:?}: {error}", entry.title())),
                }
            }
        }
    }
    let detail = if rejected.is_empty() {
        String::new()
    } else {
        format!(" ({})", rejected.join(", "))
    };
    Err(HookError::InvalidConfig(format!(
        "no rebuilt normal kernel can become the default{detail}"
    )))
}

fn generator_names(
    runners: &[&mut dyn BuildRunner],
    options: &HookOptions,
) -> Result<Vec<&'static str>, HookError> {
    let identity_required = runners.len() > 1
        || options.track_generator
        || !options.menu_update.generator_order.is_empty()
        || !options.menu_update.kernel_generator_order.is_empty();
    let names = runners
        .iter()
        .map(|runner| {
            let name = match runner.generator() {
                Some(name) => name,
                None if !identity_required => "mkinitcpio",
                None => {
                    return Err(io::Error::other(
                        "each runner needs a generator identity for this hook configuration",
                    )
                    .into());
                }
            };
            KernelKey::validate_generator(name)?;
            Ok(name)
        })
        .collect::<Result<Vec<_>, HookError>>()?;
    if names.is_empty() || names.iter().collect::<BTreeSet<_>>().len() != names.len() {
        return Err(io::Error::other("supply a distinct, nonempty generator set").into());
    }
    for configured in std::iter::once(&options.menu_update.generator_order)
        .chain(options.menu_update.kernel_generator_order.values())
    {
        let mut distinct = BTreeSet::new();
        for name in configured {
            KernelKey::validate_generator(name)?;
            if !names.contains(&name.as_str()) || !distinct.insert(name) {
                return Err(io::Error::other(format!(
                    "missing or duplicate configured generator {name}"
                ))
                .into());
            }
        }
    }
    for rules in options.kernel_rules.values() {
        rules.validate()?;
    }
    Ok(names)
}

fn prospective_path(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    for ancestor in path.ancestors() {
        match ancestor.canonicalize() {
            Ok(base) => {
                let remainder = path.strip_prefix(ancestor).expect("ancestor prefix");
                if remainder
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))
                {
                    return Ok(base.join(remainder));
                }
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other("cannot resolve the producer store"))
}

struct PreparedKernel {
    _directory: tempfile::TempDir,
    kernel: KernelInstance,
    title: String,
    variants: Vec<PreparedVariant>,
    grouped_titles: bool,
}

struct PreparedVariant {
    variant: BootVariant,
    output: KernelOutput,
    command_line: Option<CommandLine>,
    early_initrds: Vec<PathBuf>,
    destination: PathBuf,
}

struct BuildCollection<'a> {
    context: crate::deployment::DeploymentContext<'a>,
    options: &'a HookOptions,
    track_generator: bool,
    show_generator: bool,
}

impl PreparedKernel {
    fn new(
        boot: &Path,
        kernel: &InstalledKernel,
        options: &HookOptions,
        generator: &str,
        store: &ProducerStore,
    ) -> Result<Self, HookError> {
        let directory = store.build_directory()?;
        let image = directory.path().join("vmlinuz");
        fs::copy(kernel.vmlinuz(), &image)?;
        let id = kernel.base.kernel_id();
        let mut variants = Vec::new();
        for variant in options.variants(&kernel.base) {
            let (command_line, early_initrds) =
                options.build_inputs(boot, &kernel.base, generator, variant)?;
            let mut output = options.output.clone();
            if let KernelOutput::Uki(uki) = &mut output {
                uki.command_line = EmbeddedCommandLine::Disabled;
            }
            variants.push(PreparedVariant {
                variant,
                output,
                command_line,
                early_initrds,
                destination: directory.path().join(format!("{variant}-output")),
            });
        }
        Ok(Self {
            _directory: directory,
            kernel: KernelInstance {
                id,
                version: kernel.version.clone(),
                image,
                flavor: Some(kernel.base.to_string()),
            },
            title: kernel.base.to_string(),
            variants,
            grouped_titles: options.grouped_titles,
        })
    }

    fn jobs(
        &self,
        cpu: Option<crate::config::semantic::Architecture>,
    ) -> impl Iterator<Item = BuildJob<'_>> {
        self.variants.iter().map(move |variant| BuildJob {
            kernel: &self.kernel,
            variant: variant.variant,
            output: &variant.output,
            early_initrds: &variant.early_initrds,
            destination: &variant.destination,
            command_line: variant.command_line.as_ref(),
            cpu,
        })
    }

    fn collect(
        &self,
        collection: &BuildCollection<'_>,
        results: impl Iterator<Item = io::Result<CompletedBuild>>,
    ) -> Result<(Vec<(KernelKey, ProducedEntry)>, u64), HookError> {
        let results: Vec<_> = results.collect();
        let mut storage = 0u64;
        let mut entries = Vec::new();
        let scope = collection.context.scope;
        let policy = collection.context.resolver.uki_policy();
        for (planned, result) in self.variants.iter().zip(results) {
            let build = result.map_err(|error| HookError::Build {
                variant: planned.variant,
                error,
            })?;
            let variant = build.variant;
            let generator = build.generator.unwrap_or("mkinitcpio");
            storage = storage.saturating_add(build.storage_bytes());
            let boot = match build.artifacts {
                BuildArtifacts::Linux { initrds } => ProducedBoot::LinuxWithInitrds {
                    kernel: build.kernel.image,
                    initrds: initrds
                        .into_iter()
                        .map(|path| {
                            collection
                                .options
                                .configured_early_initrds
                                .iter()
                                .find(|(source, _)| source == &path)
                                .map(|(_, input)| input.clone())
                                .unwrap_or_else(|| {
                                    if path == planned.destination {
                                        path.into()
                                    } else {
                                        ProducedInitrd::Early(path)
                                    }
                                })
                        })
                        .collect(),
                    command_line: build.command_line,
                },
                BuildArtifacts::Uki { image } => match policy {
                    Some(policy) => {
                        let architecture = scope.targets()[0].loader();
                        policy
                            .verify_build(
                                &image,
                                architecture,
                                &fs::read(&build.kernel.image)?,
                                build.command_line.as_ref().map_or("", CommandLine::as_str),
                                None,
                            )
                            .map_err(|error| HookError::Build { variant, error })?;
                        ProducedBoot::Uki { image }
                    }
                    None => ProducedBoot::Efi { image },
                },
            };
            let generator_label = match generator {
                "booster" => "Booster",
                name => name,
            };
            let title = match variant {
                BootVariant::Fallback if collection.show_generator => {
                    format!("{} ({generator_label}, fallback)", self.title)
                }
                BootVariant::Fallback if self.grouped_titles => {
                    format!("{} (fallback)", self.title)
                }
                BootVariant::Fallback => format!("{}-fallback", self.title),
                _ if collection.show_generator => format!("{} ({generator_label})", self.title),
                _ => self.title.clone(),
            };
            let title = EntryTitle::new(&title).map_err(|_| ValueError::InvalidLiteral)?;
            let mut key = KernelKey::new(build.kernel.id, variant);
            if collection.track_generator {
                key = key.with_generator(generator)?;
            }
            let mut description = format!("Linux {}", self.kernel.version);
            if !collection.show_generator && build.generator.is_some() {
                description.push_str(" · ");
                description.push_str(generator_label);
            }
            if matches!(planned.output, KernelOutput::Uki(_)) {
                description.push_str(" · UKI");
            }
            let entry = ProducedEntry::new(key.clone(), title, scope.targets(), boot)
                .with_description(description);
            entries.push((
                key,
                if self.grouped_titles {
                    entry.with_generated_title()
                } else {
                    entry
                },
            ));
        }
        Ok((entries, storage))
    }
}

fn linux_command_line(
    value: Option<&CommandLine>,
) -> Result<(Option<CommandLine>, Vec<PathBuf>), HookError> {
    let Some(value) = value else {
        return Ok((None, Vec::new()));
    };
    let input = value.as_str();
    let mut output = String::new();
    let mut restored = 0;
    let mut initrds = Vec::new();
    let mut seen = BTreeSet::new();
    for argument in kernel_arguments(input) {
        if let Some(path) = argument.strip_prefix("initrd=") {
            let offset = argument.as_ptr() as usize - input.as_ptr() as usize;
            output.push_str(&input[restored..offset]);
            restored = offset + argument.len();
            let path = PathBuf::from(path.trim_matches(['"', '\'']).replace('\\', "/"));
            if !path.as_os_str().is_empty() && seen.insert(path.clone()) {
                initrds.push(path);
            }
        }
    }
    output.push_str(&input[restored..]);
    Ok((Some(output.trim().parse()?), initrds))
}

pub fn kernel_arguments(text: &str) -> impl Iterator<Item = &str> {
    let mut remaining = text.trim_start_matches(char::is_whitespace);
    std::iter::from_fn(move || {
        if remaining.is_empty() {
            return None;
        }
        let mut quote = None;
        let mut end = remaining.len();
        for (index, c) in remaining.char_indices() {
            if quote == Some(c) {
                quote = None;
            } else if quote.is_none() {
                if matches!(c, '\'' | '"') {
                    quote = Some(c);
                } else if c.is_whitespace() {
                    end = index;
                    break;
                }
            }
        }
        let result = &remaining[..end];
        remaining = remaining[end..].trim_start_matches(char::is_whitespace);
        Some(result)
    })
}

fn locate_early_initrd(boot: &Path, path: &Path) -> Result<PathBuf, HookError> {
    if path.is_absolute() && !path.starts_with(boot) && path.is_file() {
        return Ok(path.canonicalize()?);
    }
    let relative = path
        .strip_prefix(boot)
        .or_else(|_| path.strip_prefix("/"))
        .unwrap_or(path);
    if relative
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(HookError::EarlyInitrd(path.into()));
    }
    let path = boot.join(relative).canonicalize()?;
    if !path.starts_with(boot) || !path.is_file() {
        return Err(HookError::EarlyInitrd(path));
    }
    Ok(path)
}
