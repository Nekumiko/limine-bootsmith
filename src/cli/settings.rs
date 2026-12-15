use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use limine_bootsmith::{
    arch::{EmbeddedCommandLine, FallbackPolicy, HookOptions, KernelOutput, Pkgbase, UkiOptions},
    build::GeneratorSelection,
    config::{
        EntryTitle,
        semantic::{BootTarget, Firmware, ValidationScope},
    },
    deployment::{
        BootMedium, DiskCoordinate, DiskResolver, EspIdentity, LimineEnrollment, LocalVolume,
        LockedConfig, PublicationMode, RetentionPolicy,
    },
    managed::{AdoptionPolicy, MachineId, ManagedGroup, ManagedOrder},
};
use serde::Deserialize;

use super::{
    Outcome,
    args::{Cli, HookPhase, Inspection, Maintenance, Operation},
    assets::{AssetLocation, AssetSource, BootFiles, NamedAssets, invalid, valid_name},
    entries::Entries,
    firmware,
    globals::LimineSettings,
};

const SETTINGS: &str = "/etc/limine-bootsmith/settings.toml";
pub(super) const OUTPUT_DIR_ENV: &str = "LIMINE_BOOTSMITH_OUTPUT_DIR";

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    #[serde(default)]
    pub boot: PathBuf,
    pub discover_os: Option<bool>,
    pub discover_recovery: Option<bool>,
    #[serde(default)]
    pub config: PathBuf,
    #[serde(default)]
    pub targets: Vec<String>,
    pub esp: Option<EspIdentity>,
    loader: Option<PathBuf>,
    loader_source: Option<PathBuf>,
    efi_fallback: Option<bool>,
    efi_loader_signing: Option<LoaderSigning>,
    uki_signing: Option<limine_bootsmith::deployment::UkiSigningSettings>,
    #[serde(default)]
    pub primary_target: Option<String>,
    partition: Option<u16>,
    #[serde(default)]
    volume_guids: Vec<String>,
    volume_label: Option<String>,
    #[serde(default)]
    volumes: Vec<Volume>,
    pub enrollment: Option<EnrollmentSettings>,
    pub retention: Option<RetentionPolicy>,
    pub hook: Option<HookSettings>,
    #[serde(default)]
    kernels: BTreeMap<String, limine_bootsmith::build::KernelRules>,
    #[serde(default)]
    menu: MenuSettings,
    #[serde(default)]
    pub limine: LimineSettings,
    #[serde(default)]
    pub assets: NamedAssets,
    #[serde(default)]
    pub entries: Entries,
    #[serde(skip)]
    detected_boot: bool,
    #[serde(skip)]
    pub initial_installation: bool,
    #[serde(skip)]
    pub pending_installation: Option<limine_bootsmith::deployment::PendingInstallation>,
    #[serde(skip)]
    pub owned_installation: bool,
    #[serde(skip)]
    pub replacement: Option<limine_bootsmith::config::semantic::Blake2bDigest>,
    #[serde(skip)]
    recovery: Option<RecoveryEnvironment>,
    #[serde(skip)]
    pub local_output: bool,
    #[serde(skip)]
    local_boot_source: Option<PathBuf>,
}

struct RecoveryEnvironment {
    secure_boot: Option<bool>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InstallationBinding {
    Inspect,
    Recover,
    Bootstrap,
    Install,
    Force,
    FirstHook,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MenuSettings {
    kernel_order: Option<KernelOrder>,
    profile: Option<String>,
    #[serde(default)]
    group_order: Vec<String>,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum KernelOrder {
    Packages(Vec<String>),
    Patterns { patterns: Vec<String> },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoaderSigning {
    key: PathBuf,
    certificate: PathBuf,
}

fn partition_one() -> u16 {
    1
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Volume {
    root: PathBuf,
    #[serde(default = "partition_one")]
    drive: u16,
    partition: u16,
    #[serde(default)]
    optical: bool,
    #[serde(default)]
    guids: Vec<String>,
    label: Option<String>,
}

impl Settings {
    pub fn prepare_early_initrds(
        &self,
        options: &mut HookOptions,
        files: &mut BootFiles<'_>,
    ) -> Outcome<()> {
        if let Some(hook) = &self.hook {
            options.configured_early_initrds = files.early_initrds(&hook.early_initrds)?;
        }
        Ok(())
    }

    pub fn asset_location<'a>(
        &'a self,
        scope: &'a ValidationScope,
        lock: Option<&'a LockedConfig>,
    ) -> AssetLocation<'a> {
        AssetLocation {
            day: limine_bootsmith::deployment::layout::Day::now(),
            boot: lock.map_or(self.boot.as_path(), LockedConfig::boot_directory),
            config: lock.map_or(self.config.as_path(), LockedConfig::config_path),
            enrolled_binary: self.enrollment.as_ref().map(|entry| entry.binary.as_path()),
            scope,
            lock,
        }
    }

    pub fn lock(&self) -> Outcome<LockedConfig> {
        if self.initial_installation {
            return Ok(LockedConfig::acquire_install(
                &self.boot,
                &self.config,
                self.esp.as_ref().expect("installation ESP bound"),
            )?);
        }
        Ok(LockedConfig::acquire_bound(
            &self.boot,
            &self.config,
            self.esp.as_ref(),
        )?)
    }

    pub fn load(path: Option<&Path>) -> Outcome<Option<Self>> {
        let implicit = path.is_none();
        let path = path.unwrap_or(Path::new(SETTINGS));
        match fs::read_to_string(path) {
            Ok(source) => {
                let mut settings: Self = toml::from_str(&source)?;
                settings.validate_file()?;
                let directory = std::path::absolute(
                    path.parent()
                        .filter(|directory| !directory.as_os_str().is_empty())
                        .unwrap_or(Path::new(".")),
                )?;
                settings.absolutize(&directory);
                Ok(Some(settings))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && implicit => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn validate_file(&self) -> Outcome<()> {
        for (name, source) in &self.assets {
            if !valid_name(name) || matches!(source, AssetSource::Named(_)) {
                return Err(invalid(format!(
                    "assets.{name} must name a direct file path or Limine URI"
                ))
                .into());
            }
        }
        self.entries.validate(&self.assets)?;
        self.limine.validate(&self.assets)?;
        if self
            .enrollment
            .as_ref()
            .is_some_and(|enrollment| enrollment.key.is_some() != enrollment.certificate.is_some())
        {
            return Err(io::Error::other(
                "[enrollment] requires both an explicit key and certificate",
            )
            .into());
        }
        if let Some(retention) = &self.retention {
            retention.validate()?;
        }
        if let Some(hook) = &self.hook {
            hook.validate()?;
            for source in &hook.early_initrds {
                source
                    .resolve(&self.assets)
                    .map_err(|error| invalid(format!("hook.early_initrds: {error}")))?;
            }
        }
        for (kernel, rules) in &self.kernels {
            kernel.parse::<Pkgbase>()?;
            rules.validate()?;
            for generator in rules.generator_names() {
                require_installed_adapter(generator)?;
            }
        }
        if self.menu.profile.as_deref().is_some_and(|profile| {
            !matches!(profile, "arch" | "cachyos-desktop" | "cachyos-handheld")
        }) {
            return Err(io::Error::other(
                "menu.profile must be arch, cachyos-desktop, or cachyos-handheld",
            )
            .into());
        }
        if let Some(signing) = &self.uki_signing
            && signing.key.is_some() != signing.certificate.is_some()
        {
            return Err(io::Error::other("[uki_signing] requires both key and certificate").into());
        }
        Ok(())
    }

    pub fn loader_path(&self) -> Option<&Path> {
        self.enrollment
            .as_ref()
            .map(|settings| settings.binary.as_path())
            .filter(|path| !path.as_os_str().is_empty())
            .or(self.loader.as_deref())
    }

    fn apply_overrides(&mut self, args: &Cli) -> Outcome<()> {
        if let Some(root) = &args.boot_root {
            self.boot = std::path::absolute(root)?;
        }
        if let Some(config) = &args.boot_config {
            self.config = std::path::absolute(config)?;
        }
        if let Some(loader) = &args.efi_loader {
            let path = std::path::absolute(loader)?;
            if let Some(enrollment) = &mut self.enrollment {
                enrollment.binary = path;
            } else {
                self.loader = Some(path);
            }
        }
        if !args.boot_target.is_empty() {
            self.targets = args.boot_target.iter().map(ToString::to_string).collect();
            self.primary_target = None;
        }
        Ok(())
    }

    /// Resolve a disk menu without opening the writer lock or preparing build inputs.
    pub fn read_binding(mut self, args: &Cli, infer: bool) -> Outcome<Self> {
        self.apply_overrides(args)?;
        if !self.config.as_os_str().is_empty()
            && (!infer
                || !self.targets.is_empty()
                || (self.boot.as_os_str().is_empty() && self.loader_path().is_none()))
        {
            return Ok(self);
        }
        self.bind_owned_installation(InstallationBinding::Inspect)?;
        if self.owned_installation {
            if infer && self.config.is_file() {
                self.check_running_menu()?;
            }
            return Ok(self);
        }
        if self.boot.as_os_str().is_empty()
            && self.loader_path().is_none()
            && self.config.as_os_str().is_empty()
        {
            match firmware::detect() {
                Ok(found) => {
                    self.complete_binding(|| Ok(found))?;
                    return Ok(self);
                }
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        || e.kind() == io::ErrorKind::PermissionDenied => {}
                Err(e) => return Err(e.into()),
            }
        }
        let root = if self.boot.as_os_str().is_empty() {
            PathBuf::from("/boot")
        } else {
            self.boot.clone()
        };
        let relative = self
            .loader_path()
            .map(|p| p.strip_prefix(&root))
            .transpose()?
            .unwrap_or(Path::new("EFI/limine/limine_x64.efi"));
        if !relative
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            return Err(io::Error::other("invalid loader path").into());
        }
        let mut loader = firmware::case_path(&root, relative)?;
        let mut sibling = relative.with_file_name("limine.conf");
        if self.loader_path().is_none()
            && self.config.as_os_str().is_empty()
            && let Some(fallback) = firmware::case_path(&root, Path::new("EFI/BOOT/BOOTX64.EFI"))?
            && fs::read(&fallback)
                .is_ok_and(|bytes| limine_bootsmith::deployment::enrolled_digest(&bytes).is_ok())
        {
            let alternate = Path::new("EFI/BOOT/limine.conf");
            if loader.is_none() {
                loader = Some(fallback);
                sibling = alternate.into();
            } else if firmware::config_on(&root, &sibling)?
                != firmware::config_on(&root, alternate)?
            {
                return Err(io::Error::other("ambiguous Limine menus for the primary and fallback loaders. Supply --efi-loader FILE").into());
            }
        }
        if self.config.as_os_str().is_empty() {
            self.config = firmware::config_on(&root, &sibling)?.ok_or_else(|| {
                io::Error::other(format!(
                    "no Limine menu under {}. Supply --config FILE",
                    root.display()
                ))
            })?;
        }
        if infer
            && self.targets.is_empty()
            && let Some(path) = loader
        {
            let bytes = fs::read(&path)?;
            limine_bootsmith::deployment::enrolled_digest(&bytes)?;
            let arch = limine_bootsmith::deployment::EfiImage::parse(&bytes)?.architecture;
            self.targets.push(
                BootTarget::new(Firmware::Uefi, firmware::host_architecture()?, arch).to_string(),
            );
            self.loader = Some(path);
        }
        self.boot = root;
        Ok(self)
    }

    fn same_fallback(&self, found: &firmware::Detected) -> bool {
        found
            .loader
            .as_os_str()
            .eq_ignore_ascii_case(self.boot.join("EFI/BOOT/BOOTX64.EFI").as_os_str())
            && fs::read(&found.config)
                .ok()
                .zip(fs::read(&self.config).ok())
                .is_some_and(|(a, b)| a == b)
            && self
                .loader_path()
                .and_then(|path| fs::read(path).ok())
                .zip(fs::read(&found.loader).ok())
                .is_some_and(|(a, b)| a == b)
    }
    fn check_running_menu(&self) -> Outcome<()> {
        if let Ok(found) = firmware::detect()
            && (found.boot != self.boot
                || (found.config != self.config && !self.same_fallback(&found))
                || self.primary()? != found.target)
        {
            return Err(io::Error::other(format!("running loader {} reads {}, managed loader {} reads {}. Select the intended menu with --config and --target",found.loader.display(),found.config.display(),self.loader_path().unwrap().display(),self.config.display())).into());
        }
        Ok(())
    }

    pub fn for_bound_command(settings: Option<Self>, args: &Cli) -> Outcome<Self> {
        let mut settings = settings.unwrap_or_default();
        settings.apply_overrides(args)?;
        let automatic = matches!(
            args.command,
            Operation::Hook { .. }
                | Operation::Install { .. }
                | Operation::Update { .. }
                | Operation::Rebuild { .. }
                | Operation::Reset { .. }
        );
        let explicit_install = matches!(args.command, Operation::Install { .. });
        let binding = if matches!(args.command, Operation::Install { force: true, .. }) {
            InstallationBinding::Force
        } else if matches!(
            args.command,
            Operation::Hook {
                phase: HookPhase::Bootstrap
            }
        ) {
            InstallationBinding::FirstHook
        } else if explicit_install {
            InstallationBinding::Install
        } else if matches!(
            args.command,
            Operation::Update { .. }
                | Operation::Hook {
                    phase: HookPhase::Rebuild | HookPhase::UpdateMenu | HookPhase::Bootstrap
                }
        ) {
            InstallationBinding::Bootstrap
        } else {
            InstallationBinding::Inspect
        };
        settings.bind_owned_installation(binding)?;
        if settings.owned_installation
            && !settings.initial_installation
            && settings.config.is_file()
            && matches!(args.command, Operation::Update { .. })
        {
            settings.check_running_menu()?;
        }
        if automatic
            || settings.boot.as_os_str().is_empty()
            || settings.config.as_os_str().is_empty()
            || settings.targets.is_empty()
            || (settings.enrollment.is_some() && settings.loader_path().is_none())
        {
            let detect = if matches!(args.command, Operation::Update { .. }) {
                firmware::detect_for_update
            } else {
                firmware::detect
            };
            settings.complete_binding(detect)?;
        }
        if matches!(
            args.command,
            Operation::Hook {
                phase: HookPhase::CaptureRemovals
            }
        ) {
            settings.hook.get_or_insert_with(HookSettings::default);
            return Ok(settings);
        }
        settings.apply_firmware_policy();
        settings.complete_enrollment()?;
        if automatic {
            settings.complete_hook(args)
        } else {
            Ok(settings)
        }
    }

    pub fn for_local_output(self, args: &Cli, output: &Path) -> Outcome<Self> {
        self.bind_local_output(args, output, firmware::detect)
    }

    fn bind_local_output(
        mut self,
        args: &Cli,
        output: &Path,
        detect: impl FnOnce() -> io::Result<firmware::Detected>,
    ) -> Outcome<Self> {
        if output.as_os_str().is_empty() {
            return Err(
                io::Error::other(format!("{OUTPUT_DIR_ENV} must name a local directory")).into(),
            );
        }
        if matches!(
            args.command,
            Operation::Hook { .. } | Operation::RecoveryRollback { .. }
        ) {
            return Err(io::Error::other(format!("{OUTPUT_DIR_ENV} is for interactive commands; hooks and Recovery use the installed boot volume")).into());
        }
        if args.boot_root.is_some() || args.boot_config.is_some() || args.efi_loader.is_some() {
            return Err(io::Error::other(format!("{OUTPUT_DIR_ENV} already sets the boot and config paths; remove --boot-root, --boot-config or --efi-loader")).into());
        }

        let output = std::path::absolute(output)?;
        let create = !args.command.dry_run()
            && !matches!(
                args.command,
                Operation::List(_) | Operation::Show { .. } | Operation::Check(_)
            );
        let resolved = resolve_prospective_path(&output)?;
        let boot = resolved.join("boot");
        let store = resolved.join("kernels");
        let system_boot = Path::new("/boot");
        let canonical_system_boot = resolve_prospective_path(system_boot)?;
        let configured_boot = (!self.boot.as_os_str().is_empty())
            .then(|| resolve_prospective_path(&self.boot))
            .transpose()?;
        let detected_boot = detect().ok().map(|detected| detected.boot);
        let installed = [
            Some(system_boot),
            Some(canonical_system_boot.as_path()),
            configured_boot.as_deref(),
            detected_boot.as_deref(),
        ];
        if resolved.parent().is_none()
            || installed.into_iter().flatten().any(|installed| {
                resolved.starts_with(installed)
                    || [&boot, &store].into_iter().any(|destination| {
                        destination.starts_with(installed) || installed.starts_with(destination)
                    })
            })
        {
            return Err(io::Error::other(format!(
                "{OUTPUT_DIR_ENV} must be outside the installed boot volume"
            ))
            .into());
        }
        for directory in [&boot, &store] {
            match fs::symlink_metadata(directory) {
                Ok(metadata) if !metadata.is_dir() => {
                    return Err(io::Error::other(format!(
                        "local output path {} must be a directory",
                        directory.display()
                    ))
                    .into());
                }
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
                _ => {}
            }
        }
        if create {
            fs::create_dir_all(&boot)?;
        } else if args.command.dry_run() && !boot.is_dir() {
            return Err(io::Error::other(format!(
                "create {} before previewing a local deployment",
                boot.display()
            ))
            .into());
        }

        self.config = boot.join("limine.conf");
        self.local_boot_source = configured_boot
            .or(detected_boot)
            .or(Some(canonical_system_boot));
        self.boot = boot;
        self.esp = None;
        self.loader = None;
        self.enrollment = None;
        self.volumes.clear();
        self.volume_guids.clear();
        self.volume_label = None;
        self.local_output = true;
        self.uki_signing = Some(limine_bootsmith::deployment::UkiSigningSettings {
            allow_unsigned: true,
            ..Default::default()
        });
        if let Some(retention) = &mut self.retention {
            // Confirmed cleanup must account for every declared menu. An
            // unbound menu will prevent deletion in the retention proof.
            if !matches!(args.command, Operation::Storage { .. })
                && !args.command.prune_all()
                && !matches!(
                    args.command,
                    Operation::Cleanup {
                        complete_inventory: true,
                        ..
                    }
                )
            {
                retention.additional_configs.retain(|path| {
                    path.starts_with(output.join("boot"))
                        || resolve_prospective_path(path)
                            .is_ok_and(|path| path.starts_with(&self.boot))
                });
            }
            retention
                .pinned_backups
                .retain(|path| path.starts_with(&self.boot));
            retention.complete_inventory = false;
        }
        if !args.boot_target.is_empty() {
            self.targets = args.boot_target.iter().map(ToString::to_string).collect();
            self.primary_target = None;
        } else if self.targets.is_empty() {
            let arch = firmware::host_architecture()?;
            self.targets = vec![BootTarget::new(Firmware::Uefi, arch, arch).to_string()];
        }
        if matches!(
            args.command,
            Operation::Update { .. }
                | Operation::Rebuild { .. }
                | Operation::Reset { .. }
                | Operation::Cleanup { all: true, .. }
        ) {
            self.hook
                .get_or_insert_with(HookSettings::default)
                .producer_store = store;
            if matches!(args.command, Operation::Cleanup { all: true, .. }) {
                return Ok(self);
            }
            self.complete_hook(args)
        } else {
            Ok(self)
        }
    }

    pub fn for_operation(settings: Option<Self>, operation: &Operation) -> Outcome<Option<Self>> {
        let inspection = match operation {
            Operation::List(inspection) | Operation::Show { inspection, .. } => Some(inspection),
            _ => None,
        };
        if inspection.is_some_and(|inspection| inspection.config.is_some()) {
            return Ok(settings);
        }
        let configured = settings.is_some();
        let mut settings = settings.unwrap_or_default();
        let recovery = matches!(
            operation,
            Operation::Maintenance(Maintenance::Recover { .. })
        );
        settings.bind_owned_installation(if recovery {
            InstallationBinding::Recover
        } else {
            InstallationBinding::Inspect
        })?;
        if !configured && settings.esp.is_none() {
            return Ok(None);
        }
        let needs_binding = settings.boot.as_os_str().is_empty()
            || settings.config.as_os_str().is_empty()
            || (!recovery && settings.targets.is_empty())
            || (settings.enrollment.is_some() && settings.loader_path().is_none());
        if needs_binding {
            settings.complete_binding(firmware::detect)?;
        }
        if !recovery {
            settings.apply_firmware_policy();
        }
        settings.complete_enrollment()?;
        Ok(Some(settings))
    }

    fn bind_owned_installation(&mut self, binding: InstallationBinding) -> Outcome<()> {
        let force = binding == InstallationBinding::Force;
        let first = binding == InstallationBinding::FirstHook;
        let explicit = force || first || binding == InstallationBinding::Install;
        let bootstrap = binding == InstallationBinding::Bootstrap;
        let recovery = binding == InstallationBinding::Recover;
        let boot = if self.boot.as_os_str().is_empty() {
            Path::new("/boot")
        } else {
            &self.boot
        };
        let boot = match boot.canonicalize() {
            Ok(boot) => boot,
            Err(error) if !explicit && error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let loader = self.loader_path().map(Path::to_owned).unwrap_or_else(|| {
            if self.config.as_os_str().is_empty() {
                boot.join("EFI/limine/limine_x64.efi")
            } else {
                self.config.with_file_name("limine_x64.efi")
            }
        });
        let config = if self.config.as_os_str().is_empty() {
            loader.with_file_name("limine.conf")
        } else {
            self.config.clone()
        };
        if !config.starts_with(&boot) {
            return Err(io::Error::other("config is outside the boot volume").into());
        }
        let state = limine_bootsmith::deployment::layout::state(&boot, config.parent().unwrap());
        let marker = state.join(limine_bootsmith::deployment::INSTALLATION_MARKER);
        let has_marker = marker.try_exists()?;
        let replace = force
            || (first
                && !has_marker
                && loader == boot.join("EFI/limine/limine_x64.efi")
                && config == loader.with_file_name("limine.conf"));
        let loader_missing = matches!(loader.symlink_metadata(), Err(error) if error.kind() == io::ErrorKind::NotFound);
        let has_journal = state
            .join(limine_bootsmith::deployment::layout::JOURNAL)
            .try_exists()?;
        if !has_marker && !explicit {
            if !(bootstrap && (loader_missing || has_journal) || recovery && has_journal) {
                return Ok(());
            }
            if !self.targets.is_empty()
                && !matches!(self.targets.as_slice(), [target] if target.parse::<BootTarget>().is_ok_and(|target| target.firmware() == Firmware::Uefi))
            {
                return Ok(());
            }
        }
        if !has_marker
            && !has_journal
            && !explicit
            && self.boot.as_os_str().is_empty()
            && self.loader_path().is_none()
            && self.config.as_os_str().is_empty()
            && let Ok(detected) = firmware::detect_for_update()
        {
            return self.complete_binding(|| Ok(detected));
        }
        let volume = match firmware::installation_esp(&boot) {
            Err(error) if !explicit && !has_marker && error.kind() == io::ErrorKind::NotFound => {
                return Ok(());
            }
            result => result?,
        };
        let Some(volume) = volume else {
            if !explicit && !has_marker {
                return Ok(());
            }
            return Err(io::Error::other(format!(
                "{} is not a mounted GPT EFI System Partition",
                boot.display()
            ))
            .into());
        };
        let identity = EspIdentity {
            filesystem_uuid: volume
                .uuid
                .ok_or_else(|| io::Error::other("the ESP has no filesystem UUID"))?,
            partition_uuid: Some(
                volume
                    .partuuid
                    .ok_or_else(|| io::Error::other("the ESP has no GPT partition UUID"))?,
            ),
        };
        if self.esp.as_ref().is_some_and(|expected| {
            !expected
                .filesystem_uuid
                .eq_ignore_ascii_case(&identity.filesystem_uuid)
                || expected.partition_uuid.as_ref().is_some_and(|uuid| {
                    !identity
                        .partition_uuid
                        .as_ref()
                        .is_some_and(|actual| uuid.eq_ignore_ascii_case(actual))
                })
        }) || self
            .partition
            .is_some_and(|partition| Some(partition) != volume.partn)
        {
            return Err(io::Error::other("the mounted ESP disagrees with settings").into());
        }
        if (explicit || bootstrap)
            && self.boot.as_os_str().is_empty()
            && let Ok(running) = firmware::running_partition()
            && identity
                .partition_uuid
                .as_ref()
                .is_some_and(|uuid| !uuid.eq_ignore_ascii_case(&running))
        {
            return Err(io::Error::other(format!(
                "running ESP {running} disagrees with {}. Supply --boot-root explicitly",
                boot.display()
            ))
            .into());
        }
        self.pending_installation = if has_journal {
            limine_bootsmith::deployment::pending_installation_kind(
                &boot, &config, &loader, &identity,
            )?
        } else {
            None
        };
        let pending = self.pending_installation.is_some();
        if recovery && !has_marker && !pending {
            return Ok(());
        }
        if !replace && !has_marker && !loader_missing && !pending {
            if explicit {
                return Err(io::Error::other("the EFI loader destination is in use. Preview replacement with limine-bootsmith install --force --dry-run").into());
            }
            return Ok(());
        }
        let installed =
            limine_bootsmith::deployment::inspect_installation(&boot, &config, &identity)?;
        self.owned_installation = installed.is_some();
        let target = if let Some(record) = installed {
            if loader.file_name() != Some(record.loader.as_ref()) {
                return Err(io::Error::other(
                    "the loader path disagrees with the Bootsmith installation",
                )
                .into());
            }
            if record.enrolled {
                self.enrollment
                    .get_or_insert_with(EnrollmentSettings::default);
            } else if self.enrollment.is_some() && loader_missing {
                return Err(io::Error::other("the missing loader was installed without enrollment; restore its installation mode before rebuilding").into());
            }
            record.target.parse::<BootTarget>()?
        } else {
            let arch = firmware::host_architecture()?;
            if let [target] = self.targets.as_slice() {
                target.parse::<BootTarget>()?
            } else {
                BootTarget::new(Firmware::Uefi, arch, arch)
            }
        };
        if target.firmware() != Firmware::Uefi
            || (!self.targets.is_empty()
                && (self.targets.len() != 1 || self.targets[0].parse::<BootTarget>()? != target))
        {
            return Err(io::Error::other(
                "Bootsmith installation requires one matching UEFI target",
            )
            .into());
        }
        if replace && !loader_missing && !pending {
            let bytes = fs::read(&loader)?;
            if limine_bootsmith::deployment::EfiImage::parse(&bytes)?.architecture
                != target.loader()
            {
                return Err(io::Error::other(
                    "replacement requires a matching Limine loader architecture",
                )
                .into());
            }
            let digest = limine_bootsmith::deployment::enrolled_digest(&bytes)?;
            if digest != limine_bootsmith::config::semantic::Blake2bDigest::from_bytes([0; 64])
                || limine_bootsmith::deployment::EfiImage::parse(&bytes)?.signed
            {
                self.enrollment
                    .get_or_insert_with(EnrollmentSettings::default);
            }
            self.replacement = Some(limine_bootsmith::deployment::hash_bytes(&bytes));
        }
        if !has_marker
            && !pending
            && self.targets.is_empty()
            && target.loader() != limine_bootsmith::config::semantic::Architecture::X86_64
        {
            return Err(io::Error::other("automatic installation requires x86-64 UEFI").into());
        }

        self.initial_installation =
            (replace || loader_missing || pending) && (bootstrap || explicit);
        self.boot = boot;
        self.config = config;
        self.loader = Some(loader);
        self.targets = vec![target.to_string()];
        self.partition = volume.partn;
        self.esp = Some(identity);
        let fallback = self.boot.join("EFI/BOOT");
        let managed = state
            .join(limine_bootsmith::deployment::layout::FALLBACK)
            .try_exists()?;
        self.efi_fallback.get_or_insert(
            managed
                || (!fallback.join("BOOTX64.EFI").try_exists()?
                    && !fallback.join("limine.conf").try_exists()?),
        );
        Ok(())
    }

    pub fn installation_source(&self) -> Outcome<PathBuf> {
        if let Some(enrollment) = &self.enrollment {
            return Ok(enrollment.unsigned_image.clone());
        }
        if let Some(source) = &self.loader_source {
            return Ok(source.clone());
        }
        let filename = limine_bootsmith::deployment::fallback_filename(self.primary()?.loader())
            .ok_or_else(|| io::Error::other("no packaged Limine image for the EFI architecture"))?;
        Ok(Path::new("/usr/share/limine").join(filename))
    }

    pub fn verify_installed_pair(&self) -> Outcome<()> {
        use limine_bootsmith::config::semantic::Blake2bDigest;
        use limine_bootsmith::deployment::{EfiImage, enrolled_digest, hash_bytes, inspect_config};
        let config = inspect_config(Some(&self.boot), &self.config)?;
        super::validate_update_menu(&config, &self.scope()?)?;
        let binary = self
            .loader_path()
            .ok_or_else(|| io::Error::other("missing installed loader path"))?;
        if !binary.symlink_metadata()?.is_file() {
            return Err(io::Error::other("installed EFI loader must be a regular file").into());
        }
        let bytes = fs::read(binary)?;
        let image = EfiImage::parse(&bytes)?;
        if image.architecture != self.primary()?.loader()
            || image.is_uki()
            || image.is_windows_boot_manager()
        {
            return Err(
                io::Error::other("installed EFI image does not match the Limine target").into(),
            );
        }
        let expected = if self.enrollment.is_some() {
            hash_bytes(config.to_string().as_bytes())
        } else {
            Blake2bDigest::from_bytes([0; 64])
        };
        if enrolled_digest(&bytes)? != expected {
            return Err(io::Error::other("installed Limine enrollment does not match the active menu. Run limine-bootsmith refresh").into());
        }
        let policy = self.uki_policy();
        if self.enrollment.is_some() || policy.secure_boot == Some(true) {
            let signer = self
                .enrollment
                .as_ref()
                .ok_or_else(|| io::Error::other("Secure Boot requires an enrolled loader"))?
                .signer();
            signer.verify(binary)?;
        } else if let Some(signing) = &self.efi_loader_signing {
            limine_bootsmith::deployment::EfiSigner {
                key: signing.key.clone(),
                certificate: signing.certificate.clone(),
            }
            .verify(binary)?;
        }
        Ok(())
    }

    pub fn register_installation(
        &self,
        priority: firmware::Priority,
    ) -> Outcome<firmware::Registration> {
        let boot = &self.boot;
        let binary = self.loader_path().expect("installation loader bound");
        let identity = self.esp.as_ref().expect("installation ESP bound");
        let record =
            limine_bootsmith::deployment::inspect_installation(boot, &self.config, identity)?
                .ok_or_else(|| io::Error::other("installation ownership could not be verified"))?;
        if binary.file_name() != Some(record.loader.as_ref()) {
            return Err(io::Error::other(
                "the firmware target disagrees with the installed loader",
            )
            .into());
        }
        self.verify_installed_pair()?;
        Ok(firmware::register_limine(boot, binary, identity, priority)?)
    }

    pub fn check_installation_registration(&self, priority: firmware::Priority) -> Outcome<()> {
        Ok(firmware::check_limine_registration(
            &self.boot,
            self.loader_path().expect("installation loader bound"),
            self.esp.as_ref().expect("installation ESP bound"),
            priority,
        )?)
    }

    pub fn for_recovery(
        mut self,
        args: &Cli,
        store: PathBuf,
        secure_boot: Option<bool>,
    ) -> Outcome<Self> {
        let boot = Path::new("/boot");
        let loader = boot.join("EFI/limine/limine_x64.efi");
        let config = loader.with_file_name("limine.conf");
        let target: BootTarget = "UEFI/x86-64/x86-64"
            .parse()
            .expect("supported Recovery target");
        if (!self.boot.as_os_str().is_empty() && self.boot != boot)
            || (!self.config.as_os_str().is_empty() && self.config != config)
            || self.loader_path().is_some_and(|path| path != loader)
            || (!self.targets.is_empty()
                && (self.targets.len() != 1 || self.targets[0].parse::<BootTarget>()? != target))
            || self
                .primary_target
                .as_deref()
                .map(str::parse::<BootTarget>)
                .transpose()?
                .is_some_and(|primary| primary != target)
        {
            return Err(io::Error::other(
                "CachyOS Recovery requires the x86-64 Limine installation at /boot/EFI/limine",
            )
            .into());
        }
        self.boot = boot.into();
        self.config = config;
        self.loader = Some(loader);
        self.targets = vec![target.to_string()];
        self.esp = None;
        self.recovery = Some(RecoveryEnvironment { secure_boot });
        self.apply_firmware_policy();
        self.complete_enrollment()?;
        self.hook
            .get_or_insert_with(HookSettings::default)
            .producer_store = store;
        self.complete_hook(args)
    }

    pub fn bind_installed_loader(&mut self, lock: &LockedConfig) -> Outcome<()> {
        let Some(record) = lock.installed_loader()? else {
            return Ok(());
        };
        if self.loader_path().and_then(Path::file_name) != Some(record.loader.as_ref())
            || self.primary()? != record.target.parse::<BootTarget>()?
        {
            return Err(
                io::Error::other("the target disagrees with the Bootsmith installation").into(),
            );
        }
        if record.enrolled {
            self.enrollment
                .get_or_insert_with(EnrollmentSettings::default);
            self.complete_enrollment()?;
        }
        Ok(())
    }

    pub fn finish_initial_installation(&mut self, lock: &LockedConfig) -> Outcome<()> {
        self.bind_installed_loader(lock)?;
        self.initial_installation = false;
        self.pending_installation = None;
        self.owned_installation = true;
        Ok(())
    }

    fn complete_hook(mut self, args: &Cli) -> Outcome<Self> {
        let hook = self.hook.get_or_insert_with(HookSettings::default);
        hook.reuse_matching_entries = matches!(
            args.command,
            Operation::Update {
                reuse_matching_entries: true,
                ..
            }
        );
        if args.jobs.is_some() {
            hook.jobs = args.jobs;
        }
        if let Some(generator) = &args.generator {
            hook.generator = Some(GeneratorSelection(vec![generator.clone()]));
            for rules in self.kernels.values_mut() {
                rules.generator = None;
            }
        }
        if hook.group.is_empty() {
            hook.group = os_name().unwrap_or_else(|| "Arch Linux".into());
        }
        hook.validate()?;
        self.retention.get_or_insert_with(RetentionPolicy::default);
        Ok(self)
    }

    pub fn complete_binding(
        &mut self,
        detect: impl FnOnce() -> io::Result<firmware::Detected>,
    ) -> Outcome<()> {
        if !self.boot.as_os_str().is_empty()
            && !self.config.as_os_str().is_empty()
            && self.loader_path().is_some()
            && !self.targets.is_empty()
            && self.esp.is_some()
        {
            return Ok(());
        }
        let incomplete = |reason: &str| {
            io::Error::other(format!(
                "cannot inherit the running Limine installation ({reason}); configure boot, config, loader, targets, and [esp]"
            ))
        };
        let detected = detect().map_err(|error| incomplete(&error.to_string()))?;
        let matches_path = |configured: &Path, observed: &Path| {
            configured.as_os_str().is_empty()
                || configured.canonicalize().is_ok_and(|path| path == observed)
        };
        let matches_target =
            |target: &str| target.parse::<BootTarget>().ok() == Some(detected.target);
        let matches_config = matches_path(&self.config, &detected.config)
            || (self.config.file_name() == detected.config.file_name()
                && matches!(self.config.symlink_metadata(), Err(error) if error.kind() == io::ErrorKind::NotFound)
                && self.config.parent().is_some_and(|parent| {
                    parent
                        .canonicalize()
                        .is_ok_and(|path| Some(path.as_path()) == detected.config.parent())
                }));
        if !matches_path(&self.boot, &detected.boot)
            || !matches_config
            || self
                .loader_path()
                .is_some_and(|path| !matches_path(path, &detected.loader))
            || self.targets.iter().any(|target| !matches_target(target))
            || self
                .primary_target
                .as_deref()
                .is_some_and(|target| !matches_target(target))
            || self
                .partition
                .is_some_and(|partition| partition != detected.partition)
            || self.esp.as_ref().is_some_and(|esp| {
                !esp.filesystem_uuid
                    .eq_ignore_ascii_case(&detected.identity.filesystem_uuid)
                    || esp.partition_uuid.as_ref().is_some_and(|uuid| {
                        !detected
                            .identity
                            .partition_uuid
                            .as_ref()
                            .is_some_and(|observed| uuid.eq_ignore_ascii_case(observed))
                    })
            })
        {
            return Err(incomplete("the supplied binding disagrees with discovery").into());
        }

        self.detected_boot = true;
        self.partition.get_or_insert(detected.partition);
        if self.boot.as_os_str().is_empty() {
            self.boot = detected.boot;
        }
        if self.config.as_os_str().is_empty() {
            self.config = detected.config;
        }
        if self.loader_path().is_none() {
            self.loader = Some(detected.loader);
        }
        if self.targets.is_empty() {
            self.targets = vec![detected.target.to_string()];
        }
        self.esp.get_or_insert(detected.identity);
        Ok(())
    }

    fn apply_firmware_policy(&mut self) {
        if self.uki_policy().secure_boot == Some(true) && self.loader_path().is_some() {
            self.enrollment
                .get_or_insert_with(EnrollmentSettings::default);
        }
    }

    pub fn complete_enrollment(&mut self) -> Outcome<()> {
        let Some(enrollment) = &mut self.enrollment else {
            return Ok(());
        };
        if enrollment.binary.as_os_str().is_empty() {
            enrollment.binary = self.loader.clone().ok_or_else(|| {
                io::Error::other("enrollment requires a detected loader or an explicit EFI path")
            })?;
        }
        if enrollment.unsigned_image.as_os_str().is_empty() {
            let target = self.primary()?;
            let filename = limine_bootsmith::deployment::fallback_filename(target.loader())
                .ok_or_else(|| {
                    io::Error::other("no packaged Limine image for the EFI architecture")
                })?;
            let image = Path::new("/usr/share/limine").join(filename);
            self.enrollment
                .as_mut()
                .expect("enrollment enabled")
                .unsigned_image = image;
        }
        Ok(())
    }

    fn absolutize(&mut self, directory: &Path) {
        self.limine.absolutize(directory);
        self.entries.absolutize(directory);
        for asset in self.assets.values_mut() {
            asset.absolutize(directory);
        }
        let rebase = |path: &mut PathBuf| {
            if path.is_relative() && !path.as_os_str().is_empty() {
                *path = directory.join(&path);
            }
        };
        rebase(&mut self.boot);
        rebase(&mut self.config);
        if let Some(loader) = &mut self.loader {
            rebase(loader);
        }
        if let Some(source) = &mut self.loader_source {
            rebase(source);
        }
        if let Some(signing) = &mut self.efi_loader_signing {
            rebase(&mut signing.key);
            rebase(&mut signing.certificate);
        }
        if let Some(signing) = &mut self.uki_signing {
            for path in [&mut signing.key, &mut signing.certificate]
                .into_iter()
                .flatten()
            {
                rebase(path);
            }
        }
        for volume in &mut self.volumes {
            rebase(&mut volume.root);
        }
        if let Some(enrollment) = &mut self.enrollment {
            for path in [&mut enrollment.binary, &mut enrollment.unsigned_image]
                .into_iter()
                .chain(enrollment.key.as_mut())
                .chain(enrollment.certificate.as_mut())
            {
                rebase(path);
            }
        }
        if let Some(retention) = &mut self.retention {
            for path in retention
                .pinned_backups
                .iter_mut()
                .chain(&mut retention.additional_configs)
            {
                rebase(path);
            }
        }
        if let Some(hook) = &mut self.hook {
            rebase(&mut hook.modules);
            rebase(&mut hook.producer_store);
            for path in &mut hook.early_initrds {
                path.absolutize(directory);
            }
            for path in [
                &mut hook.mkinitcpio.config,
                &mut hook.booster.config,
                &mut hook.dracut.config,
                &mut hook.microcode,
            ]
            .into_iter()
            .flatten()
            {
                rebase(path);
            }
            if let Some(uki) = &mut hook.uki {
                if let Some(UkiCommandLine::File(path)) = &mut uki.cmdline {
                    rebase(path);
                }
                for path in [
                    &mut uki.os_release,
                    &mut uki.splash,
                    &mut uki.stub,
                    &mut uki.ukify_config,
                ]
                .into_iter()
                .flatten()
                {
                    rebase(path);
                }
            }
        }
    }

    pub fn scope(&self) -> Outcome<ValidationScope> {
        let targets = self
            .targets
            .iter()
            .map(|value| value.parse::<BootTarget>())
            .collect::<Result<Vec<_>, _>>()?;
        Ok(match targets.as_slice() {
            [target] => ValidationScope::Single(*target),
            _ => ValidationScope::shared(targets)?,
        })
    }

    pub fn primary(&self) -> Outcome<BootTarget> {
        let scope = self.scope()?;
        let target = match &self.primary_target {
            Some(target) => target.parse()?,
            None => scope.targets()[0],
        };
        if !scope.targets().contains(&target) {
            return Err(io::Error::other("primary_target must be in targets").into());
        }
        Ok(target)
    }

    pub fn inspection(
        settings: Option<&Self>,
        inspection: &Inspection,
    ) -> Outcome<(PathBuf, BootTarget)> {
        let config = inspection
            .config
            .clone()
            .or_else(|| settings.map(|settings| settings.config.clone()))
            .unwrap_or_else(|| PathBuf::from("/boot/limine.conf"));
        let target = match (inspection.target, settings) {
            (Some(target), _) => target,
            (None, Some(settings)) => settings.primary()?,
            (None, None) => {
                return Err(io::Error::other(
                    "supply --target FIRMWARE/CPU/LOADER or configure a primary target",
                )
                .into());
            }
        };
        Ok((config, target))
    }

    pub fn resolver(&self, targets: &[BootTarget]) -> Outcome<DiskResolver> {
        self.resolve_volumes(targets, false)
    }

    pub fn recovery_resolver(
        &self,
        targets: &[BootTarget],
        managed_fallback: bool,
        identity: &EspIdentity,
    ) -> Outcome<DiskResolver> {
        let mut resolver = self.resolve_volumes(targets, managed_fallback)?;
        if let Some(guid) = &identity.partition_uuid {
            // The UUID belongs to the verified FAT backing device. The
            // overlay is the path through which Recovery reads and stages files.
            resolver.add_mounted_guid(guid.parse()?, self.boot.clone());
        }
        Ok(resolver)
    }

    pub fn is_recovery(&self) -> bool {
        self.recovery.is_some()
    }

    pub fn maintains_fallback(&self) -> bool {
        self.efi_fallback.unwrap_or(true)
    }

    fn resolve_volumes(
        &self,
        targets: &[BootTarget],
        managed_fallback: bool,
    ) -> Outcome<DiskResolver> {
        let coordinate = DiskCoordinate::new(false, 1, self.partition.unwrap_or(1))?;
        let mut volume = LocalVolume::new(coordinate, &self.boot)?;
        for guid in &self.volume_guids {
            volume = volume.with_guid(guid.parse()?);
        }
        if let Some(label) = &self.volume_label {
            volume = volume.with_label(label);
        }
        let mut volumes = vec![volume];
        for extra in &self.volumes {
            let coordinate = DiskCoordinate::new(extra.optical, extra.drive, extra.partition)?;
            let mut volume = LocalVolume::new(coordinate, &extra.root)?;
            for guid in &extra.guids {
                volume = volume.with_guid(guid.parse()?);
            }
            if let Some(label) = &extra.label {
                volume = volume.with_label(label);
            }
            volumes.push(volume);
        }
        let mut resolver = DiskResolver::new();
        if let Some(esp) = &self.esp {
            resolver.expect_esp(esp.clone());
        }
        if let Some(loader) = self.loader_path() {
            resolver.bind_limine_loader(loader.into());
            if (self.esp.is_some() || managed_fallback)
                && targets.iter().any(|target| {
                    target.firmware() == limine_bootsmith::config::semantic::Firmware::Uefi
                })
            {
                let unsigned = self
                    .loader_source
                    .clone()
                    .filter(|_| self.owned_installation || self.maintains_fallback())
                    .or_else(|| {
                        if self.enrollment.is_none()
                            && (self.owned_installation
                                || (self.detected_boot && self.maintains_fallback()))
                        {
                            let filename = limine_bootsmith::deployment::fallback_filename(
                                targets[0].loader(),
                            )?;
                            let path = Path::new("/usr/share/limine").join(filename);
                            return path.is_file().then_some(path);
                        }
                        None
                    });
                let signer = self
                    .enrollment
                    .as_ref()
                    .map(EnrollmentSettings::signer)
                    .or_else(|| {
                        self.efi_loader_signing.as_ref().map(|settings| {
                            limine_bootsmith::deployment::EfiSigner {
                                key: settings.key.clone(),
                                certificate: settings.certificate.clone(),
                            }
                        })
                    });
                resolver.set_fallback(limine_bootsmith::deployment::EfiFallback {
                    primary: loader.into(),
                    enabled: self.maintains_fallback(),
                    secure_boot: self.uki_policy().secure_boot,
                    signer,
                    replacement: unsigned,
                });
            }
        }
        if self.esp.is_some() {
            for (guid, path, identity) in firmware::mounted_esps().unwrap_or_default() {
                resolver.bind_mounted_esp(guid.parse()?, path, identity);
            }
        }
        if !self.local_output {
            resolver.read_firmware_options_with(firmware::fingerprints);
        }
        if targets
            .iter()
            .any(|target| target.firmware() == limine_bootsmith::config::semantic::Firmware::Uefi)
        {
            resolver.set_uki_policy(self.uki_policy());
        }
        for &target in targets {
            resolver.add_target(
                target,
                BootMedium::Disk {
                    boot: coordinate,
                    config: coordinate,
                },
                volumes.clone(),
            )?;
        }
        Ok(resolver)
    }

    fn uki_policy(&self) -> limine_bootsmith::deployment::UkiPolicy {
        use limine_bootsmith::deployment::{EfiSigner, UkiPolicy};
        let override_signer = self.uki_signing.as_ref().and_then(|settings| {
            Some(EfiSigner {
                key: settings.key.clone()?,
                certificate: settings.certificate.clone()?,
            })
        });
        let signer =
            override_signer.or_else(|| self.enrollment.as_ref().map(EnrollmentSettings::signer));
        // Firmware state is applicable only to a boot volume identified by
        // the running boot. An explicitly configured offline ESP stays unknown.
        let secure_boot = if (self.initial_installation || self.owned_installation)
            && self.boot == Path::new("/boot")
        {
            match firmware::running_partition() {
                Ok(uuid)
                    if self
                        .esp
                        .as_ref()
                        .and_then(|esp| esp.partition_uuid.as_ref())
                        .is_some_and(|id| !id.eq_ignore_ascii_case(&uuid)) =>
                {
                    None
                }
                _ => firmware::secure_boot(),
            }
        } else if let Some(recovery) = &self.recovery {
            recovery.secure_boot
        } else {
            self.esp
                .as_ref()
                .and_then(|esp| {
                    firmware::running_partition().ok().filter(|partition| {
                        esp.partition_uuid
                            .as_ref()
                            .is_some_and(|uuid| uuid.eq_ignore_ascii_case(partition))
                    })
                })
                .and_then(|_| firmware::secure_boot())
        };
        UkiPolicy {
            signer,
            secure_boot,
            allow_unsigned: self.recovery.is_none()
                && self
                    .uki_signing
                    .as_ref()
                    .is_some_and(|settings| settings.allow_unsigned),
        }
    }

    pub fn hook_options<'a>(
        &self,
        machine: MachineId,
        lock: Option<&LockedConfig>,
        selected: impl Iterator<Item = &'a Pkgbase>,
    ) -> Outcome<HookOptions> {
        let mut selected = selected.peekable();
        let will_build = selected.peek().is_some();
        let mut options = self.hook_options_with_source(
            machine,
            lock,
            will_build,
            Path::new("/etc/kernel/cmdline"),
        )?;
        if will_build {
            self.select_generators(&mut options, selected, require_program)?;
        }
        Ok(options)
    }

    fn hook_options_with_source(
        &self,
        machine: MachineId,
        lock: Option<&LockedConfig>,
        will_build: bool,
        path: &Path,
    ) -> Outcome<HookOptions> {
        let hook = self.hook.as_ref().expect("hook defaults");
        let mut options = hook.options(machine)?;
        options
            .early_initrd_source
            .clone_from(&self.local_boot_source);
        options.kernel_rules = self
            .kernels
            .iter()
            .map(|(key, rule)| Ok((key.parse::<Pkgbase>()?.kernel_id(), rule.clone())))
            .collect::<Outcome<_>>()?;
        options.grouped_titles = true;
        options.track_generator = true;
        options.menu_update.format_entries = true;
        options.menu_update.order_groups_by_priority = true;
        if let Some(selection) = &hook.generator {
            options.menu_update.generator_order.clone_from(&selection.0);
        }
        options.menu_update.kernel_generator_order = options
            .kernel_rules
            .iter()
            .filter_map(|(id, rules)| Some((id.clone(), rules.generator.as_ref()?.0.clone())))
            .collect();
        if let Some(KernelOrder::Patterns { patterns }) = &self.menu.kernel_order {
            options.menu_update.ordering = ManagedOrder::BootOrder(patterns.clone());
        } else {
            let packages = match &self.menu.kernel_order {
                Some(KernelOrder::Packages(names)) => names.as_slice(),
                _ => &[],
            };
            let first = packages
                .iter()
                .map(|name| Ok(name.parse::<Pkgbase>()?.kernel_id()))
                .collect::<Outcome<_>>()?;
            let profile = self.menu.profile.as_deref().or_else(|| {
                let display = options.group.title().as_str().to_ascii_lowercase();
                if display.contains("cachyos") {
                    if display.contains("handheld")
                        || os_release_value("VARIANT_ID").as_deref() == Some("handheld")
                    {
                        Some("cachyos-handheld")
                    } else {
                        Some("cachyos-desktop")
                    }
                } else {
                    None
                }
            });
            let order = match profile {
                Some("cachyos-handheld") => ["linux-cachyos-deckify", "linux-cachyos-lts"],
                Some("cachyos-desktop") => ["linux-cachyos", "linux-cachyos-lts"],
                _ => ["linux", "linux-lts"],
            };
            options.menu_update.ordering = ManagedOrder::KernelOrder {
                first,
                standard: order
                    .into_iter()
                    .map(|id| id.parse().expect("known kernel ID"))
                    .collect(),
            };
        }
        options
            .menu_update
            .group_order
            .clone_from(&self.menu.group_order);
        if !will_build {
            return Ok(options);
        }
        hook.prepare_build(&mut options, self.recovery.is_some(), path)?;
        if self.recovery.is_some()
            && options.command_line.is_none()
            && matches!(options.output, KernelOutput::Linux)
        {
            let path = snapshot_line_path(machine);
            if path.try_exists()? {
                verify_snapshot_file(&path)?;
                options.command_line = Some(fs::read_to_string(path)?.parse()?);
            }
        }
        if self.recovery.is_none()
            && options.command_line.is_none()
            && !matches!(&options.output, KernelOutput::Uki(uki) if !matches!(uki.command_line, EmbeddedCommandLine::Disabled))
        {
            let key = format!("cmdline-{machine}");
            let stored = if let Some(lock) = lock {
                lock.read_state(&key)?
            } else {
                limine_bootsmith::deployment::preview_state(
                    &self.boot,
                    &self.config,
                    self.esp.as_ref(),
                    &key,
                )?
            };
            if let Some(stored) = stored {
                options.command_line = Some(std::str::from_utf8(&stored)?.parse()?);
            } else {
                let document = if self.initial_installation {
                    Err(limine_bootsmith::deployment::PublishError::StaleConfig)
                } else if let Some(lock) = lock {
                    lock.read()
                } else {
                    limine_bootsmith::deployment::inspect_config(Some(&self.boot), &self.config)
                };
                let mut lines = std::collections::BTreeSet::new();
                if let Ok(document) = &document {
                    let view = document.semantic(self.primary()?)?;
                    for root in view.roots() {
                        if limine_bootsmith::managed::EntryMetadata::read(root)?.machine_id
                            == Some(machine)
                        {
                            for entry in root.children() {
                                if entry.kind()
                                    == limine_bootsmith::config::semantic::EntryKind::Linux
                                    && let Some(line) = entry.command_line()?
                                {
                                    lines.insert(line.value.to_owned());
                                }
                            }
                        }
                    }
                }
                let baseline = if lines.len() == 1 {
                    lines.first().cloned()
                } else if self.initial_installation || self.detected_boot {
                    live_command_line().ok()
                } else if self.local_output {
                    Some(
                        fs::read_to_string("/proc/cmdline")?
                            .trim_end_matches(['\r', '\n'])
                            .to_owned(),
                    )
                } else {
                    None
                };
                if let Some(line) = baseline {
                    options.command_line = Some(line.parse()?);
                }
            }
        }
        options.require_command_line = true;
        Ok(options)
    }

    pub fn save_snapshot_line(&self, machine: MachineId, line: &str) -> io::Result<()> {
        use std::io::Write;
        if self.boot != Path::new("/boot")
            || !(self.initial_installation || self.owned_installation)
            || fs::read_to_string("/etc/machine-id")?.trim() != machine.to_string()
        {
            return Ok(());
        }
        let path = snapshot_line_path(machine);
        let dir = path.parent().unwrap();
        fs::create_dir_all(dir)?;
        if fs::read(&path).is_ok_and(|bytes| bytes == line.as_bytes()) {
            return Ok(());
        }
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(line.as_bytes())?;
        file.as_file().sync_all()?;
        file.persist(&path)?;
        fs::File::open(dir)?.sync_all()
    }

    fn select_generators<'a>(
        &self,
        options: &mut HookOptions,
        selected: impl Iterator<Item = &'a Pkgbase>,
        check: impl Fn(&str) -> io::Result<()>,
    ) -> Outcome<()> {
        if options.menu_update.generator_order.is_empty() {
            options.menu_update.generator_order = SUPPORTED_GENERATORS
                .into_iter()
                .filter(|name| check(name).is_ok())
                .map(str::to_owned)
                .collect();
        }
        let mut checked = std::collections::BTreeSet::new();
        for base in selected {
            let names = options.generator_order(base);
            if names.is_empty() {
                return Err(io::Error::other("no initramfs generator is installed").into());
            }
            if self.initial_installation {
                for name in names {
                    if checked.insert(name) {
                        check(name)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn generators(
        &self,
        options: &HookOptions,
    ) -> Vec<Box<dyn limine_bootsmith::arch::BuildRunner>> {
        use limine_bootsmith::generators::{Booster, Dracut, Microcode};
        let hook = self.hook.as_ref().expect("hook defaults");
        let mut microcode = Microcode::default();
        if self.local_output {
            microcode.warn_if_missing = false;
            microcode.search.splice(
                ..0,
                std::iter::once(self.boot.clone()).chain(self.local_boot_source.clone()),
            );
        } else {
            microcode.search.push(self.boot.clone());
        }
        microcode.image.clone_from(&hook.microcode);
        options
            .generator_names()
            .map(|name| -> Box<dyn limine_bootsmith::arch::BuildRunner> {
                match name {
                    "booster" => Box::new(Booster {
                        config: hook.booster.config.clone(),
                        modules: Some(hook.modules.clone()),
                        microcode: microcode.clone(),
                        ..Booster::default()
                    }),
                    "dracut" => Box::new(Dracut {
                        config: hook.dracut.config.clone(),
                        microcode: microcode.clone(),
                        native_uki: hook.dracut.native_uki,
                        ..Dracut::default()
                    }),
                    "mkinitcpio" => Box::new(limine_bootsmith::arch::Mkinitcpio {
                        config: hook.mkinitcpio.config.clone(),
                        ..limine_bootsmith::arch::Mkinitcpio::default()
                    }),
                    _ => unreachable!("validated generator"),
                }
            })
            .collect()
    }

    pub fn retention_for(&self, operation: &Operation) -> Outcome<RetentionPolicy> {
        let mut policy = self.retention.clone().unwrap_or_default();
        if operation.prune_all() {
            let defaults = HookSettings::default();
            let hook = self.hook.as_ref().unwrap_or(&defaults);
            policy.prune_all(hook.producer_store.clone(), hook.machine()?);
        } else if matches!(
            operation,
            Operation::Cleanup {
                complete_inventory: true,
                ..
            }
        ) {
            policy.complete_inventory = true;
        }
        Ok(policy)
    }

    pub fn minimum_free(&self) -> Outcome<u64> {
        match &self.retention {
            Some(policy) => {
                policy.validate()?;
                Ok(policy.minimum_free_bytes)
            }
            None => Ok(0),
        }
    }
}

fn resolve_prospective_path(path: &Path) -> io::Result<PathBuf> {
    for ancestor in path.ancestors() {
        match ancestor.canonicalize() {
            Ok(base) => {
                let relative = path.strip_prefix(ancestor).expect("ancestor prefix");
                if relative
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_)))
                {
                    return Ok(base.join(relative));
                }
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other(format!(
        "cannot resolve {} to a directory",
        path.display()
    )))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EnrollmentSettings {
    #[serde(default)]
    pub binary: PathBuf,
    #[serde(default)]
    unsigned_image: PathBuf,
    key: Option<PathBuf>,
    certificate: Option<PathBuf>,
}

impl EnrollmentSettings {
    fn signer(&self) -> limine_bootsmith::deployment::EfiSigner {
        limine_bootsmith::deployment::EfiSigner {
            key: self
                .key
                .clone()
                .unwrap_or_else(|| "/var/lib/sbctl/keys/db/db.key".into()),
            certificate: self
                .certificate
                .clone()
                .unwrap_or_else(|| "/var/lib/sbctl/keys/db/db.pem".into()),
        }
    }

    pub fn check_inputs(&self) -> Outcome<()> {
        let signer = self.signer();
        for path in [&signer.key, &signer.certificate] {
            fs::File::open(path).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("cannot open signing credential {}: {e}", path.display()),
                )
            })?;
        }
        for program in ["limine", "sbsign", "sbverify"] {
            require_program(program)?;
        }
        Ok(())
    }

    pub fn check_inferred_signer(&self) -> Outcome<()> {
        if self.certificate.is_none() {
            self.signer().verify(&self.binary).map_err(|error| {
                io::Error::other(format!(
                    "the existing loader must verify with the default sbctl certificate; set enrollment.key and enrollment.certificate explicitly to enroll a new signer: {error}"
                ))
            })?;
        }
        Ok(())
    }

    pub fn runner(&self) -> LimineEnrollment {
        let signer = self.signer();
        LimineEnrollment {
            unsigned_image: self.unsigned_image.clone(),
            key: signer.key,
            certificate: signer.certificate,
        }
    }

    pub fn reenrollment(&self) -> limine_bootsmith::deployment::LimineReenrollment {
        limine_bootsmith::deployment::LimineReenrollment(self.signer())
    }

    pub fn mode<'a>(
        settings: Option<&'a Self>,
        runner: Option<&'a mut dyn limine_bootsmith::deployment::EnrollmentRunner>,
    ) -> PublicationMode<'a> {
        match (settings, runner) {
            (Some(settings), Some(runner)) => PublicationMode::Enrolled {
                binary: &settings.binary,
                runner,
            },
            _ => PublicationMode::Plain,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct GeneratorSettings {
    config: Option<PathBuf>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DracutSettings {
    config: Option<PathBuf>,
    native_uki: bool,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct HookSettings {
    machine: Option<String>,
    group: String,
    pub modules: PathBuf,
    pub producer_store: PathBuf,
    generator: Option<GeneratorSelection>,
    jobs: Option<std::num::NonZeroUsize>,
    mkinitcpio: GeneratorSettings,
    booster: GeneratorSettings,
    dracut: DracutSettings,
    microcode: Option<PathBuf>,
    fallback: FallbackSetting,
    early_initrds: Vec<AssetSource>,
    cmdline: Option<String>,
    uki: Option<UkiSettings>,
    #[serde(skip)]
    reuse_matching_entries: bool,
}

fn kernel_modules() -> PathBuf {
    PathBuf::from("/usr/lib/modules")
}

fn kernel_store() -> PathBuf {
    PathBuf::from("/var/lib/limine-bootsmith/kernels")
}

impl Default for HookSettings {
    fn default() -> Self {
        Self {
            machine: None,
            group: String::new(),
            modules: kernel_modules(),
            producer_store: kernel_store(),
            generator: None,
            jobs: None,
            mkinitcpio: Default::default(),
            fallback: Default::default(),
            booster: Default::default(),
            dracut: Default::default(),
            microcode: None,
            early_initrds: Vec::new(),
            cmdline: None,
            uki: None,
            reuse_matching_entries: false,
        }
    }
}

fn snapshot_line_path(machine: MachineId) -> PathBuf {
    Path::new("/etc/limine-bootsmith").join(format!("cmdline-{machine}"))
}

fn verify_snapshot_file(path: &Path) -> io::Result<()> {
    use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
    let mount = |path: &Path| -> io::Result<Option<u64>> {
        let stat = statx(CWD, path, AtFlags::empty(), StatxFlags::MNT_ID)?;
        Ok((stat.stx_mask & StatxFlags::MNT_ID.bits() != 0).then_some(stat.stx_mnt_id))
    };
    let root = mount(Path::new("/"))?;
    if fs::metadata(path)?.is_file() && root.is_some() && mount(path)? == root {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "snapshot kernel arguments must come from a regular file on the snapshot filesystem: {}",
        path.display()
    )))
}

const SUPPORTED_GENERATORS: [&str; 3] = ["mkinitcpio", "booster", "dracut"];

fn require_installed_adapter(name: &str) -> Outcome<()> {
    if SUPPORTED_GENERATORS.contains(&name) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "unknown generator {name:?}. Choose mkinitcpio, booster, or dracut."
        ))
        .into())
    }
}

fn live_command_line() -> io::Result<String> {
    use std::os::unix::fs::MetadataExt;
    let missing = || {
        io::Error::other(
            "cannot establish a normal installed root. Supply /etc/kernel/cmdline or hook.cmdline",
        )
    };
    let root = fs::metadata("/")?;
    let init = fs::metadata("/proc/1/root")?;
    if (root.dev(), root.ino()) != (init.dev(), init.ino())
        || Path::new("/run/archiso").exists()
        || Path::new("/run/systemd/container").exists()
    {
        return Err(missing());
    }
    let line = fs::read_to_string("/proc/cmdline")?;
    let args: Vec<_> = limine_bootsmith::arch::kernel_arguments(&line).collect();
    let roots: Vec<_> = args
        .iter()
        .filter_map(|s| s.strip_prefix("root="))
        .collect();
    let [device] = roots.as_slice() else {
        return Err(missing());
    };
    let path = if let Some(id) = device.strip_prefix("UUID=") {
        format!("/dev/disk/by-uuid/{id}")
    } else if let Some(id) = device.strip_prefix("PARTUUID=") {
        format!("/dev/disk/by-partuuid/{id}")
    } else {
        device.to_string()
    };
    let mount = std::process::Command::new("findmnt")
        .args(["-nro", "SOURCE", "/"])
        .output()?;
    let source = String::from_utf8_lossy(&mount.stdout);
    if source.to_ascii_lowercase().contains("snapshot")
        || !mount.status.success()
        || !path.starts_with("/dev/")
        || fs::canonicalize(path).map_err(|_| missing())?
            != fs::canonicalize(source.trim().split('[').next().unwrap_or_default())
                .map_err(|_| missing())?
    {
        return Err(missing());
    }
    normal_command_line(&line).ok_or_else(missing)
}
fn normal_command_line(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    if [
        "snapshot",
        "recovery",
        "archiso",
        "boot=live",
        "rd.live",
        "rd.break",
        "systemd.unit=",
        "init=",
        "rescue",
        "emergency",
    ]
    .iter()
    .any(|key| lower.contains(key))
    {
        return None;
    }
    Some(
        limine_bootsmith::arch::kernel_arguments(line)
            .take_while(|s| *s != "--")
            .filter(|s| {
                !s.starts_with("BOOT_IMAGE=")
                    && !s.starts_with("BOOTIF=")
                    && (!s.starts_with("initrd=") || s.ends_with("-ucode.img"))
                    && *s != "--"
            })
            .collect::<Vec<_>>()
            .join(" "),
    )
}

fn require_program(program: &str) -> io::Result<()> {
    if std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).any(|dir| {
        dir.join(program).metadata().is_ok_and(|m| {
            m.is_file() && std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111 != 0
        })
    }) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "required program {program} is missing or not executable"
        )))
    }
}
fn os_name() -> Option<String> {
    os_release_value("PRETTY_NAME")
}

fn os_release_value(key: &str) -> Option<String> {
    let release = fs::read_to_string("/etc/os-release").ok()?;
    let display = release.lines().find_map(|line| {
        line.split_once('=')
            .filter(|(candidate, _)| *candidate == key)
            .map(|(_, value)| value)
    })?;
    Some(display.trim_matches(['\"', '\'']).into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UkiSettings {
    cmdline: Option<UkiCommandLine>,
    os_release: Option<PathBuf>,
    splash: Option<PathBuf>,
    stub: Option<PathBuf>,
    ukify_config: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum UkiCommandLine {
    System(bool),
    File(PathBuf),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum FallbackSetting {
    Enabled(bool),
    Kernels(Vec<String>),
}

impl Default for FallbackSetting {
    fn default() -> Self {
        Self::Enabled(false)
    }
}

impl HookSettings {
    fn validate(&self) -> Outcome<()> {
        if let Some(selection) = &self.generator {
            for name in &selection.0 {
                require_installed_adapter(name)?;
            }
        }
        if let FallbackSetting::Kernels(names) = &self.fallback {
            for name in names {
                name.parse::<Pkgbase>()?;
            }
        }
        if self.cmdline.is_some() && self.uki_source().is_some() {
            return Err(io::Error::other("choose either hook.cmdline or hook.uki.cmdline").into());
        }
        Ok(())
    }

    fn uki_source(&self) -> Option<&UkiCommandLine> {
        self.uki
            .as_ref()?
            .cmdline
            .as_ref()
            .filter(|source| !matches!(source, UkiCommandLine::System(false)))
    }

    pub fn machine(&self) -> Outcome<MachineId> {
        let machine = self
            .machine
            .clone()
            .map_or_else(|| fs::read_to_string("/etc/machine-id"), Ok)?;
        Ok(machine.trim().parse()?)
    }

    fn prepare_build(&self, options: &mut HookOptions, recovery: bool, path: &Path) -> Outcome<()> {
        let system_line = self.system_line(recovery, path)?;
        options.jobs = self.jobs;
        options.command_line = self
            .cmdline
            .as_ref()
            .or(system_line.as_ref())
            .map(|value| value.parse())
            .transpose()?;
        options.fallback = match &self.fallback {
            FallbackSetting::Enabled(true) => FallbackPolicy::All,
            FallbackSetting::Enabled(false) => FallbackPolicy::Disabled,
            FallbackSetting::Kernels(names) => FallbackPolicy::Kernels(
                names
                    .iter()
                    .map(|base| base.parse::<Pkgbase>())
                    .collect::<Result<_, _>>()?,
            ),
        };
        if let Some(uki) = &self.uki {
            let command_line = match self.uki_source() {
                Some(UkiCommandLine::System(_)) => EmbeddedCommandLine::System,
                Some(UkiCommandLine::File(path)) => EmbeddedCommandLine::File(path.clone()),
                None => options
                    .command_line
                    .take()
                    .map_or(EmbeddedCommandLine::Disabled, EmbeddedCommandLine::Text),
            };
            options.output = KernelOutput::Uki(UkiOptions {
                command_line,
                os_release: uki.os_release.clone(),
                splash: uki.splash.clone(),
                stub: uki.stub.clone(),
                ukify_config: uki.ukify_config.clone(),
            });
        }
        Ok(())
    }

    fn system_line(&self, recovery: bool, path: &Path) -> Outcome<Option<String>> {
        let uki_cmdline = match self.uki_source() {
            Some(UkiCommandLine::System(_)) => Some(path),
            Some(UkiCommandLine::File(file)) => Some(file.as_path()),
            None => None,
        };
        if recovery && let Some(path) = uki_cmdline {
            verify_snapshot_file(path)?;
        }
        if self.cmdline.is_none() && uki_cmdline.is_none() {
            let line = if recovery {
                verify_snapshot_file(path).and_then(|()| fs::read_to_string(path))
            } else {
                fs::read_to_string(path)
            };
            match line {
                Ok(line) => {
                    return Ok(Some(line.trim_end_matches(['\r', '\n']).to_owned()));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(None)
    }

    fn options(&self, machine: MachineId) -> Outcome<HookOptions> {
        let mut options =
            HookOptions::new(ManagedGroup::new(machine, EntryTitle::new(&self.group)?)?);
        if self.reuse_matching_entries {
            options.menu_update.adoption = AdoptionPolicy::UniqueLegacyTitle;
        }
        Ok(options)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn recovery_resolves_files_by_the_verified_esp_partition_guid() {
        use limine_bootsmith::{config::semantic::FileUri, deployment::ArtifactResolver};

        let temp = tempfile::tempdir().unwrap();
        let boot = temp.path().canonicalize().unwrap();
        let file = boot.join("loader.efi");
        fs::write(&file, b"boot image").unwrap();
        let settings = Settings {
            boot,
            ..Settings::default()
        };
        let target = "UEFI/x86-64/x86-64".parse().unwrap();
        let partition = "71a90102-801d-4c63-8198-a42c18a02222";
        let identity = EspIdentity {
            filesystem_uuid: "ABCD-1234".into(),
            partition_uuid: Some(partition.into()),
        };
        let uri: FileUri = format!("guid({partition}):/loader.efi").parse().unwrap();
        let resolver = settings
            .recovery_resolver(&[target], false, &identity)
            .unwrap();
        let binding = resolver
            .bind(target, uri.as_ref().checksum_target())
            .unwrap();

        assert_eq!(binding.host_path(), file);
    }

    #[test]
    fn local_output_rejects_both_destinations_overlapping_the_installed_boot() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let args = Cli::try_parse_from(["limine-bootsmith", "reset"]).unwrap();
        let output = root.join("trial");
        for configured in [output.join("kernels"), output.join("boot/esp")] {
            let settings = Settings {
                boot: configured,
                ..Settings::default()
            };
            let error = settings
                .bind_local_output(&args, &output, || Err(io::Error::other("no firmware")))
                .err()
                .unwrap();
            assert!(
                error
                    .to_string()
                    .contains("outside the installed boot volume")
            );
            assert!(!output.exists());
        }

        let efi = root.join("efi");
        fs::create_dir(&efi).unwrap();
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&efi, &alias).unwrap();
        let error = Settings::default()
            .bind_local_output(&args, &alias, || {
                Ok(firmware::Detected {
                    boot: efi.clone(),
                    loader: efi.join("EFI/limine.efi"),
                    config: efi.join("boot/limine.conf"),
                    identity: EspIdentity {
                        filesystem_uuid: "ABCD-1234".into(),
                        partition_uuid: None,
                    },
                    target: "UEFI/x86-64/x86-64".parse().unwrap(),
                    partition: 1,
                })
            })
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("outside the installed boot volume")
        );
        assert!(!efi.join("boot").exists());
        assert!(!efi.join("kernels").exists());
    }

    #[test]
    fn per_kernel_generators_work_with_both_global_forms() {
        let machine = "0123456789abcdef0123456789abcdef".parse().unwrap();
        for global in ["generator = 'booster'", "generator = ['booster']"] {
            let settings: Settings = toml::from_str(&format!(
                "[hook]\ngroup = 'CachyOS'\ncmdline = 'rw'\n{global}\n\
                 [kernels.'linux-lts.1+test']\ngenerator = ['mkinitcpio', 'dracut']\n"
            ))
            .unwrap();
            settings.validate_file().unwrap();
            let options = settings
                .hook_options_with_source(machine, None, true, Path::new("/etc/kernel/cmdline"))
                .unwrap();
            assert_eq!(
                options.generator_order(&"linux".parse().unwrap()),
                ["booster"]
            );
            assert_eq!(
                options.generator_order(&"linux-lts.1+test".parse().unwrap()),
                ["mkinitcpio", "dracut"]
            );
        }
    }

    #[test]
    fn initial_installation_only_requires_selected_generators() {
        let mut settings: Settings = toml::from_str(
            "[hook]\ngroup='Trial'\ncmdline='rw'\ngenerator='dracut'\n[kernels.linux]\ngenerator='booster'\n[kernels.linux-lts]\ngenerator='mkinitcpio'"
        ).unwrap();
        settings.initial_installation = true;
        let machine = "0123456789abcdef0123456789abcdef".parse().unwrap();
        let mut options = settings
            .hook_options_with_source(machine, None, true, Path::new("/etc/kernel/cmdline"))
            .unwrap();
        let linux = "linux".parse().unwrap();
        settings
            .select_generators(&mut options, std::iter::once(&linux), |name| {
                assert_eq!(name, "booster");
                Ok(())
            })
            .unwrap();
        let error = settings
            .select_generators(&mut options, std::iter::once(&linux), |name| {
                Err(io::Error::other(name.to_owned()))
            })
            .unwrap_err();
        assert_eq!(error.to_string(), "booster");
    }

    #[test]
    fn menu_only_hooks_skip_unreadable_build_inputs_until_a_rebuild_is_needed() {
        let temp = tempfile::tempdir().unwrap();
        let settings: Settings = toml::from_str("[hook]\ngroup='Trial'").unwrap();
        let machine = "0123456789abcdef0123456789abcdef".parse().unwrap();
        // A directory cannot be read as a kernel command line.
        assert!(
            settings
                .hook_options_with_source(machine, None, false, temp.path())
                .is_ok()
        );
        assert!(
            settings
                .hook_options_with_source(machine, None, true, temp.path())
                .is_err()
        );
    }

    #[test]
    fn recovery_accepts_boot_target_capitalization_and_ignores_esp_command_line() {
        let args =
            Cli::try_parse_from(["limine-bootsmith", "recovery-rollback", "publish"]).unwrap();
        let settings: Settings = toml::from_str(
            "targets = ['uefi/x86-64/x86-64']\nprimary_target = 'uEfI/X86-64/X86-64'\n\
             [hook]\ngenerator = 'booster'\ngroup = 'CachyOS'\ncmdline = 'rootflags=subvol=/@snapshot'\n"
        ).unwrap();
        let mut settings = settings
            .for_recovery(&args, "/tmp/test-recovery".into(), Some(false))
            .unwrap();
        let machine = "0123456789abcdef0123456789abcdef".parse().unwrap();
        assert_eq!(
            settings.primary().unwrap().to_string(),
            "UEFI/x86-64/x86-64",
        );
        assert_eq!(
            settings
                .hook_options_with_source(machine, None, true, Path::new("/etc/kernel/cmdline"))
                .unwrap()
                .command_line
                .unwrap()
                .as_str(),
            "rootflags=subvol=/@snapshot"
        );
        settings.hook.as_mut().unwrap().cmdline = None;
        // An unavailable config proves recovery options never consult the live menu.
        settings.config = "/nonexistent/limine.conf".into();
        let options = settings
            .hook_options_with_source(machine, None, true, Path::new("/nonexistent/cmdline"))
            .unwrap();
        assert!(options.command_line.is_none());
        assert!(options.require_command_line);
    }

    #[test]
    fn recovery_uki_policy_uses_host_secure_boot_instead_of_the_overlay_binding() {
        let args =
            Cli::try_parse_from(["limine-bootsmith", "recovery-rollback", "publish"]).unwrap();
        for expected in [Some(false), Some(true), None] {
            let settings: Settings = toml::from_str(
                "[hook]\ngenerator = 'booster'\ncmdline = 'rw'\n[uki_signing]\nallow_unsigned = true\n",
            ).unwrap();
            let settings = settings
                .for_recovery(&args, "/tmp/test-recovery".into(), expected)
                .unwrap();
            assert!(settings.esp.is_none());
            let policy = settings.uki_policy();
            assert_eq!(policy.secure_boot, expected);
            assert!(!policy.allow_unsigned);
        }
    }

    #[test]
    fn matching_entries_applies_only_to_the_requested_update() {
        let machine = "0123456789abcdef0123456789abcdef".parse().unwrap();
        for (command, expected) in [
            (
                &["update", "--reuse-matching-entries"][..],
                AdoptionPolicy::UniqueLegacyTitle,
            ),
            (&["update"][..], AdoptionPolicy::ExplicitIdentity),
            (&["hook", "rebuild"][..], AdoptionPolicy::ExplicitIdentity),
        ] {
            let args = Cli::try_parse_from(
                std::iter::once("limine-bootsmith").chain(command.iter().copied()),
            )
            .unwrap();
            let settings: Settings =
                toml::from_str("[hook]\ngenerator = 'booster'\ngroup = 'CachyOS'\ncmdline = 'rw'")
                    .unwrap();
            let settings = settings.complete_hook(&args).unwrap();
            assert_eq!(
                settings
                    .hook
                    .unwrap()
                    .options(machine)
                    .unwrap()
                    .menu_update
                    .adoption,
                expected
            );
        }
    }

    #[test]
    fn generator_and_uki_paths_resolve_from_settings_directory() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("settings.toml");
        fs::write(
            &path,
            r#"
[hook]
group = "Trial"
[hook.mkinitcpio]
config = "mkinitcpio.conf"
[hook.booster]
config = "booster.yaml"
[hook.dracut]
config = "dracut.conf"
native_uki = true
[hook.uki]
cmdline = "cmdline"
[menu]
kernel_order = { patterns = ["linux-lts.*", "*"] }
"#,
        )
        .unwrap();
        let settings = Settings::load(Some(&path)).unwrap().unwrap();
        let hook = settings.hook.as_ref().unwrap();
        assert_eq!(
            hook.mkinitcpio.config,
            Some(temp.path().join("mkinitcpio.conf"))
        );
        assert_eq!(hook.booster.config, Some(temp.path().join("booster.yaml")));
        assert_eq!(hook.dracut.config, Some(temp.path().join("dracut.conf")));
        assert!(hook.dracut.native_uki);
        let machine = "0123456789abcdef0123456789abcdef".parse().unwrap();
        let options = settings
            .hook_options_with_source(machine, None, true, Path::new("/etc/kernel/cmdline"))
            .unwrap();
        assert_eq!(
            options.menu_update.ordering,
            ManagedOrder::BootOrder(vec!["linux-lts.*".into(), "*".into()])
        );
        assert!(matches!(options.output, KernelOutput::Uki(UkiOptions {
            command_line: EmbeddedCommandLine::File(file), ..
        }) if file == temp.path().join("cmdline")));
    }

    #[test]
    fn partial_binding_inherits_only_from_the_same_installation() {
        let temp = tempfile::tempdir().unwrap();
        let boot = temp.path().canonicalize().unwrap();
        let primary = boot.join("limine.conf");
        let alternate = boot.join("other.conf");
        let loader = boot.join("BOOTX64.EFI");
        for file in [&primary, &alternate, &loader] {
            fs::write(file, b"fixture").unwrap();
        }
        let target = "UEFI/x86-64/x86-64".parse::<BootTarget>().unwrap();
        let identity = EspIdentity {
            filesystem_uuid: "ABCD-1234".into(),
            partition_uuid: Some("dcfd86cc-2339-4bf1-847c-9d91b51c328e".into()),
        };
        let detect = || {
            Ok(firmware::Detected {
                boot: boot.clone(),
                config: primary.clone(),
                loader: loader.clone(),
                identity: identity.clone(),
                target,
                partition: 2,
            })
        };
        let mut settings = Settings {
            boot: boot.clone(),
            config: alternate.clone(),
            ..Settings::default()
        };
        let error = settings.complete_binding(detect).unwrap_err();
        assert!(error.to_string().contains("supplied binding disagrees"));
        assert!(settings.loader_path().is_none());
        assert!(settings.targets.is_empty());
        assert!(settings.esp.is_none());
        assert!(!boot.join("EFI/Bootsmith/.state/lock").exists());
        assert_eq!(fs::read(&alternate).unwrap(), b"fixture");

        settings.config.clone_from(&primary);
        settings.partition = Some(3);
        assert!(settings.complete_binding(detect).is_err());
        settings.partition = None;
        settings.complete_binding(detect).unwrap();
        assert!(settings.detected_boot);
        assert_eq!(settings.loader_path(), Some(loader.as_path()));
        assert_eq!(settings.esp.as_ref(), Some(&identity));
        assert_eq!(settings.primary().unwrap(), target);
        assert_eq!(settings.partition, Some(2));

        settings.config = alternate;
        settings.detected_boot = false;
        settings
            .complete_binding(|| panic!("a complete binding is explicit"))
            .unwrap();
        assert_eq!(settings.primary().unwrap(), target);
        assert!(!settings.detected_boot);

        let mut incomplete = Settings::default();
        assert!(
            incomplete
                .complete_binding(|| Err(io::Error::other("ambiguous BootCurrent")))
                .unwrap_err()
                .to_string()
                .contains("ambiguous BootCurrent")
        );
    }

    #[test]
    fn empty_enrollment_uses_the_detected_loader_and_sbctl_identity() {
        let temp = tempfile::tempdir().unwrap();
        let boot = temp.path();
        let loader = boot.join("EFI/limine/limine_x64.efi");
        let config = loader.with_file_name("limine.conf");
        let mut settings: Settings =
            toml::from_str("[enrollment]\n[hook]\ngenerator = 'booster'").unwrap();
        let target = "UEFI/x86-64/x86-64".parse().unwrap();
        settings
            .complete_binding(|| {
                Ok(firmware::Detected {
                    boot: boot.into(),
                    loader: loader.clone(),
                    config,
                    identity: EspIdentity {
                        filesystem_uuid: "23ED-28CA".into(),
                        partition_uuid: None,
                    },
                    target,
                    partition: 1,
                })
            })
            .unwrap();
        settings.complete_enrollment().unwrap();
        let enrollment = settings.enrollment.unwrap();
        let runner = enrollment.runner();
        assert_eq!(enrollment.binary, loader);
        assert_eq!(
            runner.unsigned_image,
            Path::new("/usr/share/limine/BOOTX64.EFI")
        );
        assert_eq!(runner.key, Path::new("/var/lib/sbctl/keys/db/db.key"));
        assert_eq!(
            runner.certificate,
            Path::new("/var/lib/sbctl/keys/db/db.pem")
        );
    }
}

#[cfg(test)]
mod baseline_tests {
    use super::*;
    #[test]
    fn inferred_arguments_keep_root_and_drop_transient_inputs() {
        let args =
            "root=UUID=root rd.luks.name=uuid=crypt resume=/dev/mapper/swap rootflags=subvol=@ rw";
        assert_eq!(normal_command_line(&format!("BOOT_IMAGE=/vmlinuz {args} initrd=/amd-ucode.img initrd=/initramfs/linux.img -- debug")).unwrap(),format!("{args} initrd=/amd-ucode.img"));
        for suspect in [
            "archisobasedir=arch",
            "systemd.unit=rescue.target",
            "rootflags=subvol=@/.snapshots/5/snapshot",
            "rd.live.image",
            "recovery",
        ] {
            assert!(normal_command_line(&format!("{args} {suspect}")).is_none());
        }
    }
}

#[cfg(test)]
mod installed_pair_tests {
    use super::*;
    #[test]
    fn registration_requires_a_matching_limine_image_and_digest() {
        let dir = tempfile::tempdir().unwrap();
        let loader = dir.path().join("limine_x64.efi");
        let mut settings = Settings {
            boot: dir.path().into(),
            config: dir.path().join("limine.conf"),
            loader: Some(loader.clone()),
            targets: vec!["UEFI/x86-64/x86-64".into()],
            ..Settings::default()
        };
        let menu = "/Linux\nprotocol: linux\npath: boot():/kernel\n";
        fs::write(&settings.config, menu).unwrap();
        fs::write(&loader, b"corrupt").unwrap();
        assert!(settings.verify_installed_pair().is_err());
        let mut image = vec![0; 320];
        image[..2].copy_from_slice(b"MZ");
        image[60..64].copy_from_slice(&64u32.to_le_bytes());
        image[64..68].copy_from_slice(b"PE\0\0");
        image[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        image[84..86].copy_from_slice(&240u16.to_le_bytes());
        image[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        image[156..158].copy_from_slice(&10u16.to_le_bytes());
        fs::write(&loader, &image).unwrap();
        assert!(settings.verify_installed_pair().is_err());
        image.extend(format!("++CONFIG_B2SUM_SIGNATURE++{}", "0".repeat(128)).bytes());
        fs::write(&loader, &image).unwrap();
        settings.verify_installed_pair().unwrap();
        image[68..70].copy_from_slice(&0xaa64u16.to_le_bytes());
        fs::write(&loader, &image).unwrap();
        assert!(settings.verify_installed_pair().is_err());
        image[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        image.truncate(image.len() - 128);
        image.extend(
            limine_bootsmith::deployment::hash_bytes(menu.as_bytes())
                .to_string()
                .bytes(),
        );
        fs::write(&loader, &image).unwrap();
        assert!(settings.verify_installed_pair().is_err());
        settings.enrollment = Some(EnrollmentSettings::default());
        fs::write(&settings.config, format!("timeout: 3\n{menu}")).unwrap();
        assert!(
            settings
                .verify_installed_pair()
                .unwrap_err()
                .to_string()
                .contains("enrollment does not match")
        );
    }
}
