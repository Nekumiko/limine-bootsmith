use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Permissions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};

use tempfile::NamedTempFile;
use thiserror::Error;

use super::layout;
use super::layout::AssetRecord;
use super::retention::AssetInventory;
use super::volume::{MountedRoot, descriptor_path};
use super::{
    DeploymentContext, EnrollmentRunner, EspIdentity, PublicationMode, RecoveryAction, hash_bytes,
    hash_file,
};
use crate::config::Document;
use crate::config::semantic::{
    Blake2bDigest, BootArgument, BootFilePath, Compression, FileRole, FileUri, Resource,
    ResourceRef, UriError, ValidationScope,
};
use crate::managed::{KernelKey, MachineId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AssetKind {
    Kernel,
    Initramfs,
    Uki,
    EarlyInitrd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfiguredAssetRole {
    Kernel,
    Initrd,
    Efi,
    DeviceTree,
    Wallpaper,
    Font,
}

impl ConfiguredAssetRole {
    const FORMATS: &[(Self, &str, &[&str])] = &[
        (Self::Kernel, "kernel", &["bin"]),
        (Self::Initrd, "initrd", &["img"]),
        (Self::Efi, "efi", &["efi"]),
        (Self::DeviceTree, "dtb", &["dtb"]),
        (Self::Wallpaper, "wallpaper", &["bmp", "png", "jpg", "qoi"]),
        (Self::Font, "font", &["font"]),
    ];

    fn format(self) -> (&'static str, &'static [&'static str]) {
        Self::FORMATS
            .iter()
            .find_map(|&(role, name, extensions)| (role == self).then_some((name, extensions)))
            .expect("every asset role has a format")
    }

    fn source_key(self, origin: Blake2bDigest) -> Blake2bDigest {
        hash_bytes(format!("{}/{}", self.format().0, origin).as_bytes())
    }

    fn directory(self) -> PathBuf {
        let role = self.format().0;
        let section = if matches!(self, Self::Wallpaper | Self::Font) {
            "media"
        } else {
            "configured"
        };
        Path::new(layout::ROOT).join(section).join(role)
    }
}

#[derive(Debug, Clone)]
pub struct StagedArtifact {
    source: PathBuf,
    destination: PathBuf,
    digest: Blake2bDigest,
    compression: Compression,
    pub(super) record: AssetRecord,
    pub(super) origin: Option<Blake2bDigest>,
}

impl AssetRecord {
    pub(super) fn matches_kernel(
        &self,
        machine: MachineId,
        key: &KernelKey,
        role: FileRole,
    ) -> bool {
        let kind = match role {
            FileRole::Kernel => AssetKind::Kernel,
            FileRole::EfiImage => AssetKind::Uki,
            _ => return false,
        };
        let (folder, _) = StagedArtifact::kernel_location(key, kind);
        self.owner.as_deref() == Some(machine.to_string().as_str())
            && Path::new(layout::ROOT).join(&self.role) == folder
    }
}

impl StagedArtifact {
    fn new(
        source: &Path,
        folder: PathBuf,
        ext: &str,
        owner: Option<MachineId>,
        origin: Option<Blake2bDigest>,
    ) -> Result<Self, PublishError> {
        let metadata = source.symlink_metadata()?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(PublishError::InvalidAsset(source.into()));
        }
        let digest = hash_file(source)?;
        let destination =
            layout::generation(&folder, layout::Day::now(), digest, ext, |_| Ok(true))?;
        let record = AssetRecord {
            digest,
            role: folder
                .strip_prefix(layout::ROOT)
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            owner: owner.map(|id| id.to_string()),
        };
        Ok(Self {
            source: source.into(),
            destination,
            digest,
            compression: Compression::None,
            record,
            origin,
        })
    }

    pub fn configured(
        source: &Path,
        origin: &Path,
        role: ConfiguredAssetRole,
        extension: Option<&str>,
    ) -> Result<Self, PublishError> {
        Self::configured_identity(
            source,
            hash_bytes(origin.as_os_str().as_encoded_bytes()),
            role,
            extension,
        )
    }
    pub(crate) fn configured_identity(
        source: &Path,
        identity: Blake2bDigest,
        role: ConfiguredAssetRole,
        extension: Option<&str>,
    ) -> Result<Self, PublishError> {
        let (_, extensions) = role.format();
        let extension = extension.unwrap_or(extensions[0]);
        if !extensions.contains(&extension) {
            return Err(PublishError::InvalidAsset(source.into()));
        }
        Self::new(
            source,
            role.directory(),
            extension,
            None,
            Some(role.source_key(identity)),
        )
    }

    pub(crate) fn early(
        source: &Path,
        machine: MachineId,
        label: &str,
    ) -> Result<Self, PublishError> {
        Self::new(
            source,
            Path::new(layout::ROOT)
                .join("shared")
                .join(layout::component(label)),
            "img",
            Some(machine),
            None,
        )
    }

    pub fn from_file(
        source: &Path,
        machine: MachineId,
        key: &KernelKey,
        kind: AssetKind,
    ) -> Result<Self, PublishError> {
        if matches!(kind, AssetKind::EarlyInitrd) {
            return Self::early(source, machine, "early-initrd");
        }
        let (folder, extension) = Self::kernel_location(key, kind);
        Self::new(source, folder, extension, Some(machine), None)
    }

    pub fn matches_kernel(&self, machine: MachineId, key: &KernelKey, role: FileRole) -> bool {
        self.record.matches_kernel(machine, key, role)
    }

    fn kernel_location(key: &KernelKey, kind: AssetKind) -> (PathBuf, &'static str) {
        let generator = match key.generator() {
            Some(value)
                if value == "vmlinuz"
                    || value.ends_with("-fallback")
                    || value.ends_with("-uki")
                    || value.starts_with("generator-") =>
            {
                format!("generator-{}", layout::component(value))
            }
            Some(value) => layout::component(value),
            None => "initramfs".to_owned(),
        };
        let fallback = if key.variant() == crate::managed::BootVariant::Fallback {
            "-fallback"
        } else {
            ""
        };
        let (role, extension) = match kind {
            AssetKind::Kernel => ("vmlinuz".to_string(), "bin"),
            AssetKind::Initramfs => (format!("{generator}{fallback}"), "img"),
            AssetKind::Uki => (format!("{generator}{fallback}-uki"), "efi"),
            AssetKind::EarlyInitrd => unreachable!("early initrds are shared"),
        };
        let folder = Path::new(layout::ROOT)
            .join("kernels")
            .join(layout::component(key.kernel().as_str()))
            .join(role);
        (folder, extension)
    }

    pub fn decoration(source: &Path, extension: &'static str) -> Result<Self, PublishError> {
        let role = if extension == "font" {
            ConfiguredAssetRole::Font
        } else {
            ConfiguredAssetRole::Wallpaper
        };
        if !role.format().1.contains(&extension) {
            return Err(PublishError::InvalidAsset(source.into()));
        }
        Self::new(source, role.directory(), extension, None, None)
    }

    pub fn preview_destination(
        self,
        day: layout::Day,
        boot: &Path,
        config: &Path,
        batch: &[Self],
    ) -> Result<Self, PublishError> {
        let (boot, dir, _) = deployment_paths(boot, config)?;
        let volume = MountedRoot::open(&boot, None)?;
        let result = self.resolve_destination(&volume, &dir, batch, day)?;
        volume.verify()?;
        Ok(result)
    }

    fn resolve_destination(
        mut self,
        volume: &MountedRoot,
        directory: &Path,
        batch: &[Self],
        day: layout::Day,
    ) -> Result<Self, PublishError> {
        let inventory = AssetInventory::read(volume, directory)?;
        let folder = self.destination.parent().unwrap();
        let ext = self.destination.extension().unwrap().to_str().unwrap();
        for (path, record) in &inventory.assets {
            if !record.compatible(&self.record) || Path::new(path).extension() != Some(ext.as_ref())
            {
                continue;
            }
            let full = volume.path().join(path);
            if !volume.exists(&full)?
                || (super::hash_reader(volume.file(&full)?)? == self.digest
                    && same_streams(volume.file(&full)?, File::open(&self.source)?)?)
            {
                self.destination = path.into();
                return Ok(self);
            }
        }
        self.destination = self.reserve(folder, ext, batch, day, |path| {
            Ok(!volume.exists(&volume.path().join(path))?
                && !inventory.assets.contains_key(path.to_str().unwrap()))
        })?;
        Ok(self)
    }

    fn reserve(
        &self,
        folder: &Path,
        ext: &str,
        batch: &[Self],
        day: layout::Day,
        available: impl Fn(&Path) -> Result<bool, PublishError>,
    ) -> Result<PathBuf, PublishError> {
        for other in batch {
            if other.record.compatible(&self.record)
                && other.destination.extension() == Some(ext.as_ref())
                && same_bytes(&other.source, &self.source)?
            {
                return Ok(other.destination.clone());
            }
        }
        layout::generation(folder, day, self.digest, ext, |path| {
            Ok(!batch.iter().any(|a| a.destination == path) && available(path)?)
        })
    }

    pub(crate) fn in_batch(
        mut self,
        batch: &[Self],
        day: layout::Day,
    ) -> Result<Self, PublishError> {
        self.destination = self.reserve(
            self.destination.parent().unwrap(),
            self.destination.extension().unwrap().to_str().unwrap(),
            batch,
            day,
            |_| Ok(true),
        )?;
        Ok(self)
    }

    pub fn source(&self) -> &Path {
        &self.source
    }
    pub fn relative_path(&self) -> &Path {
        &self.destination
    }
    pub fn digest(&self) -> Blake2bDigest {
        self.digest
    }

    pub fn with_compression(mut self, compression: Compression) -> Self {
        self.compression = compression;
        self
    }

    pub fn uri(&self) -> Result<FileUri, UriError> {
        let path: BootFilePath = format!("/{}", self.destination.display()).parse()?;
        FileUri::new(
            Resource::Boot("".parse::<BootArgument>()?),
            path,
            self.compression,
            Some(self.digest),
        )
    }
}

/// Find the newest verified copy of a configured source still used by a menu.
pub fn deployed_configured_asset(
    boot: &Path,
    config: &Path,
    enrolled_binary: Option<&Path>,
    scope: &ValidationScope,
    origin: &Path,
    role: ConfiguredAssetRole,
) -> Result<Option<FileUri>, PublishError> {
    let (boot, directory, config) = deployment_paths(boot, config)?;
    let volume = MountedRoot::open(&boot, None)?;
    let inventory = AssetInventory::read(&volume, &directory)?;
    let root = role.directory();
    let origin = role
        .source_key(hash_bytes(origin.as_os_str().as_encoded_bytes()))
        .to_string();
    let Some(paths) = inventory.sources.get(&origin) else {
        return Ok(None);
    };
    let mut best = None;
    let mut rank = paths.len();
    let mut locate = |source: &str| {
        let Ok(document) = Document::parse(source) else {
            return false;
        };
        for &target in scope.targets() {
            let Ok(view) = document.semantic(target) else {
                continue;
            };
            for file in view.files().filter_map(|file| file.strict().ok()) {
                let uri = file.uri();
                if !matches!(uri.resource(), ResourceRef::Boot(""))
                    || uri.compression() != Compression::None
                {
                    continue;
                }
                let relative = Path::new(uri.path().trim_start_matches('/'));
                let Some(digest) = uri.digest() else {
                    continue;
                };
                if relative.starts_with(&root)
                    && let Some(index) = paths[..rank]
                        .iter()
                        .position(|path| Path::new(path) == relative)
                    && inventory.digest(&paths[index]) == Some(digest)
                    && volume
                        .file(&boot.join(relative))
                        .and_then(super::hash_reader)
                        .is_ok_and(|observed| observed == digest)
                {
                    let Ok(uri) = uri.to_owned() else { continue };
                    best = Some(uri);
                    rank = index;
                    if rank == 0 {
                        return true;
                    }
                }
            }
        }
        false
    };
    if let Some(bytes) = read_optional(&volume, &config)?
        && let Ok(text) = std::str::from_utf8(&bytes)
        && locate(text)
    {
        volume.verify()?;
        return Ok(best);
    }

    for (_, backup) in super::retention::backup_directories(&volume, &directory)? {
        let Ok(bytes) = volume.read(&backup.join("limine.conf")) else {
            continue;
        };
        let valid = if let Some(binary) = enrolled_binary {
            binary
                .file_name()
                .and_then(|filename| volume.read(&backup.join(filename)).ok())
                .is_some_and(|binary| {
                    let pair = super::enrollment::Pair::new(&bytes, &binary);
                    super::retention::lookup_backup(&volume, &directory, pair.digest(), false)
                        .ok()
                        .flatten()
                        .as_ref()
                        == Some(&backup)
                        && super::enrolled_digest(&binary).is_ok_and(|digest| digest == pair.config)
                })
        } else {
            super::retention::lookup_backup(&volume, &directory, hash_bytes(&bytes), true)?.as_ref()
                == Some(&backup)
        };
        if valid
            && let Ok(text) = std::str::from_utf8(&bytes)
            && locate(text)
        {
            break;
        }
    }
    volume.verify()?;
    Ok(best)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PublishStep {
    DirectoryCreated,
    DirectorySynced,
    ArtifactStaged,
    ArtifactNamed,
    ArtifactSynced,
    RollbackStaged,
    RollbackNamed,
    RollbackSynced,
    RollbackRecordStaged,
    RollbackRecordNamed,
    RollbackRecordSynced,
    BackupOrderStaged,
    BackupOrderNamed,
    BackupOrderSynced,
    ConfigStaged,
    ConfigNamed,
    ConfigSynced,
    BinaryStaged,
    BinaryNamed,
    BinarySynced,
    FallbackConfigNamed,
    FallbackConfigSynced,
    FallbackBinaryNamed,
    FallbackBinarySynced,
    JournalStaged,
    JournalNamed,
    JournalSynced,
    JournalCleared,
    InventorySynced,
    BeforeCleanup,
    BeforeDeletion,
    CleanupSynced,
}

pub trait PublishObserver {
    fn after(&mut self, step: PublishStep, path: &Path) -> io::Result<()>;
}

impl<F> PublishObserver for F
where
    F: FnMut(PublishStep, &Path) -> io::Result<()>,
{
    fn after(&mut self, step: PublishStep, path: &Path) -> io::Result<()> {
        self(step, path)
    }
}

pub struct NoObserver;

impl PublishObserver for NoObserver {
    fn after(&mut self, _: PublishStep, _: &Path) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PublishError {
    #[error(
        "could not delete {path}: {error}. Retry cleanup with the same deployment settings and output directory"
    )]
    DeferredDeletion {
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("{step:?} for {path}: {error}")]
    Step {
        step: PublishStep,
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("active config changed while the deployment was prepared")]
    StaleConfig,
    #[error("artifact destination {0} contains different bytes")]
    Collision(PathBuf),
    #[error("not a nonempty regular boot artifact: {0}")]
    InvalidAsset(PathBuf),
    #[error("invalid deployment path {0}")]
    InvalidPath(PathBuf),
    #[error("the config has a pending enrolled publication; recover it first")]
    PendingEnrollment,
    #[error("the journal belongs to a different config, EFI image, or volume")]
    RecoveryIdentity,
    #[error("{0}")]
    Configuration(String),
    #[error("cannot enroll for {target} at {origin:?}: {reason}")]
    EnrollmentReference {
        target: crate::config::semantic::BootTarget,
        origin: Box<crate::config::semantic::Origin>,
        reason: String,
        candidate_text: Box<str>,
    },
    #[error("insufficient ESP space: need {required} bytes, have {available}")]
    InsufficientSpace { required: u64, available: u64 },
    #[error("the EFI binary and config do not form the expected enrolled pair")]
    InvalidEnrollment,
    #[error("the configured EFI binary must be published with the config")]
    EnrollmentRequired,
    #[error("cleanup requires durable config and artifact publication under the current lock")]
    PublicationIncomplete,
    #[error(transparent)]
    Parse(#[from] crate::config::InputTooLarge),
}

#[derive(Debug, Default)]
pub struct PublishReport {
    pub config_changed: bool,
    pub binary_changed: bool,
    pub rollback_image: Option<PathBuf>,
    pub rollback_config: Option<PathBuf>,
    pub published: Vec<PathBuf>,
    pub reused: Vec<PathBuf>,
    pub retention: Option<super::PruneReport>,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
    pub efi_images: Vec<super::EfiVerification>,
}

#[derive(Debug, Default)]
pub struct CleanupReport {
    pub removed: Vec<PathBuf>,
    pub retained: Vec<(PathBuf, String)>,
}

pub struct PublicationRequest<'a> {
    pub before: &'a Document,
    pub candidate: &'a Document,
    pub artifacts: &'a [StagedArtifact],
    pub mode: PublicationMode<'a>,
    pub context: Option<DeploymentContext<'a>>,
    pub minimum_free_bytes: u64,
    pub generation: Option<Blake2bDigest>,
}

/// Bytes observed under the writer lock, independent of the menu used for planning.
#[derive(Clone, Copy)]
pub struct ObservedConfig<'a> {
    pub bytes: Option<&'a [u8]>,
    pub save_original: bool,
    pub retain_previous: bool,
}

impl<'a> ObservedConfig<'a> {
    pub(super) fn repair_copy(self, updated: &[u8]) -> Option<&'a [u8]> {
        self.bytes
            .filter(|bytes| self.save_original && *bytes != updated)
    }
}

pub(super) struct Enrollment<'a> {
    pub binary: &'a Path,
    pub runner: &'a mut dyn EnrollmentRunner,
    pub context: DeploymentContext<'a>,
    pub generation: Option<Blake2bDigest>,
    pub allow_edited: bool,
    pub min_free: u64,
}

/// A preview reads the bound files without opening the writer lock or signer.
pub fn preview_publication(
    boot: &Path,
    config: &Path,
    request: &PublicationRequest<'_>,
) -> Result<bool, PublishError> {
    Ok(preview_publication_status(boot, config, request)?.0)
}

pub fn preview_publication_status(
    boot: &Path,
    config: &Path,
    request: &PublicationRequest<'_>,
) -> Result<(bool, Vec<String>), PublishError> {
    preview_status(boot, config, request, false, false)
}

pub fn preview_edited_publication(
    boot: &Path,
    config: &Path,
    request: &PublicationRequest<'_>,
) -> Result<(bool, Vec<String>), PublishError> {
    preview_status(boot, config, request, true, false)
}

pub fn preview_reset_publication(
    boot: &Path,
    config: &Path,
    request: &PublicationRequest<'_>,
) -> Result<(bool, Vec<String>), PublishError> {
    preview_status(boot, config, request, true, true)
}

fn preview_status(
    boot: &Path,
    config: &Path,
    request: &PublicationRequest<'_>,
    allow_edited: bool,
    reset: bool,
) -> Result<(bool, Vec<String>), PublishError> {
    let (boot, directory, config) = deployment_paths(boot, config)?;
    let resolver = request
        .context
        .map(|context| context.resolver.in_transaction());
    let context = request
        .context
        .zip(resolver.as_ref())
        .map(|(context, resolver)| DeploymentContext {
            scope: context.scope,
            resolver,
        });
    let volume = match &resolver {
        Some(resolver) => resolver.open_checked_root(&boot, resolver.expected_esp())?,
        None => MountedRoot::open(&boot, None)?.into(),
    };
    check_active_path(&boot, &config)?;
    if volume.exists(&volume.state(&directory).join(layout::JOURNAL))? {
        return Err(PublishError::PendingEnrollment);
    }
    if let PublicationMode::Install(install) = &request.mode {
        let context = context.ok_or_else(|| {
            PublishError::Configuration("installation requires target and volume bindings".into())
        })?;
        check_context(&boot, Some(context))?;
        let length = install.preview(
            &volume,
            &boot,
            &config,
            context,
            request.candidate,
            request.artifacts,
        )?;
        measure_space(
            &volume,
            &boot,
            &directory,
            request.artifacts,
            length,
            request.minimum_free_bytes,
        )?;
        context.resolver.verify_checked_volumes(&boot)?;
        return Ok((true, Vec::new()));
    }
    let before = if reset {
        read_optional(&volume, &config)?.unwrap_or_default()
    } else {
        let observed = Document::parse(&volume.text(&config)?)?;
        let before = request.before.to_string();
        if observed.to_string() != before {
            return Err(PublishError::StaleConfig);
        }
        before.into_bytes()
    };
    check_context(&boot, context)?;
    let marker = volume.state(&directory).join(super::install::ENROLLED);
    let marked = volume.exists(&marker)?;
    let candidate = request.candidate.to_string();
    let config_changed = before != candidate.as_bytes();
    let enrolled = matches!(request.mode, PublicationMode::Enrolled { .. });
    let fallback = context.and_then(|context| context.resolver.fallback());
    if enrolled
        && config_changed
        && let Some(fallback) = fallback
    {
        fallback.protect_shared_config(&boot, &config, &volume, allow_edited)?;
    }
    let enrollment = match request.mode {
        PublicationMode::Install(_) => unreachable!("installation was previewed above"),
        PublicationMode::Plain => {
            if marked {
                return Err(PublishError::EnrollmentRequired);
            }
            verify_plain_loaders(&volume, &boot, &config, context)?;
            None
        }
        PublicationMode::Enrolled { binary, ref runner } => {
            let filename =
                super::enrollment::enrollment_filename(&boot, &directory, &config, binary)?;
            if marked && volume.text(&marker)? != filename {
                return Err(PublishError::RecoveryIdentity);
            }
            let binary = directory.join(filename);
            let image = volume.read(&binary)?;
            let previous = super::enrolled_digest(&image)?;
            let context = context.ok_or_else(|| {
                PublishError::Configuration("enrollment requires target and volume bindings".into())
            })?;
            super::validate_enrollment(&boot, request.candidate, context, request.artifacts)?;
            let unsigned = previous == Blake2bDigest::from_bytes([0; 64]);
            let edited = !unsigned && previous != super::hash_bytes(&before);
            if edited && !allow_edited {
                return Err(PublishError::InvalidEnrollment);
            }
            let changed = unsigned || edited || config_changed || runner.needs_refresh(&image)?;
            Some((image.len(), filename.len(), changed))
        }
    };
    let (fallback_bytes, warning) = fallback.map_or(Ok((0, None)), |fallback| {
        fallback.preview(
            &boot,
            &config,
            &volume,
            candidate.as_bytes(),
            enrollment.map(|(_, _, changed)| changed),
            allow_edited,
        )
    })?;
    let overhead = match enrollment {
        Some((image_len, _, changed)) if changed || fallback_bytes != 0 => {
            // Count the known bytes when the signed replacement does not exist yet.
            let new_image_len = if changed { 0 } else { image_len };
            enrolled_space(before.len(), candidate.len(), image_len, new_image_len)
        }
        Some((_, marker_len, _)) if !marked => marker_len as u64,
        Some(_) => 0,
        None => plain_space(&before, candidate.as_bytes()),
    };
    let missing = measure_space(
        &volume,
        &boot,
        &directory,
        request.artifacts,
        overhead.saturating_add(fallback_bytes),
        request.minimum_free_bytes,
    )?;
    let mut warnings =
        super::recovery_bundle::inspect(&volume, &boot, request.candidate, context, false)?
            .warnings;
    warnings.extend(warning);
    volume.verify()?;
    if let Some(resolver) = resolver {
        resolver.verify_checked_volumes(&boot)?;
    }
    Ok((
        config_changed
            || missing
            || fallback_bytes != 0
            || enrollment.is_some_and(|(_, _, changed)| changed || !marked),
        warnings,
    ))
}

fn check_context(boot: &Path, context: Option<DeploymentContext<'_>>) -> Result<(), PublishError> {
    if let Some(context) = context {
        for target in context.scope.targets() {
            let root = context
                .resolver
                .config_volume(*target)
                .map_err(|error| PublishError::Configuration(error.to_string()))?;
            if root != boot {
                return Err(PublishError::Configuration(format!(
                    "{target}: the config volume does not match the deployment"
                )));
            }
        }
    }
    Ok(())
}

fn plain_space(before: &[u8], updated: &[u8]) -> u64 {
    if before == updated {
        0
    } else {
        before.len().saturating_add(updated.len()) as u64
    }
}

pub(super) fn enrolled_space(
    before: usize,
    updated: usize,
    old_image: usize,
    new_image: usize,
) -> u64 {
    old_image
        .saturating_add(new_image.saturating_mul(2))
        .saturating_add(before)
        .saturating_add(updated.saturating_mul(2)) as u64
}

fn measure_space(
    volume: &MountedRoot,
    boot: &Path,
    directory: &Path,
    artifacts: &[StagedArtifact],
    other_bytes: u64,
    minimum: u64,
) -> Result<bool, PublishError> {
    let directory_fd = volume.directory(boot)?;
    let stat = rustix::fs::fstatvfs(&directory_fd).map_err(io::Error::from)?;
    let block = stat.f_frsize.max(1);
    let mut required = other_bytes;
    if !artifacts.is_empty() {
        let mut inventory = AssetInventory::read(volume, directory)?;
        if inventory.track(volume, artifacts)? {
            required = required.saturating_add(inventory.size()?);
        }
    }
    let mut missing = false;
    let mut seen = BTreeSet::new();
    for artifact in artifacts {
        let path = boot.join(artifact.relative_path());
        if !seen.insert(path.clone()) {
            continue;
        }
        if artifact_needs_copy(volume, boot, artifact)? {
            missing = true;
            required = required.saturating_add(
                artifact
                    .source
                    .metadata()?
                    .len()
                    .div_ceil(block)
                    .saturating_mul(block)
                    .saturating_add(block.saturating_mul(8)),
            );
        }
    }
    if required != 0 {
        required = required
            .saturating_add(minimum)
            .saturating_add(block.saturating_mul(16));
    }
    let available = stat.f_bavail.saturating_mul(block);
    if required > available {
        return Err(PublishError::InsufficientSpace {
            required,
            available,
        });
    }
    Ok(missing)
}

fn artifact_needs_copy(
    volume: &MountedRoot,
    boot: &Path,
    artifact: &StagedArtifact,
) -> Result<bool, PublishError> {
    let path = boot.join(artifact.relative_path());
    if !volume.exists(&path)? {
        return Ok(true);
    }
    if super::hash_reader(volume.file(&path)?)? != artifact.digest
        || !same_streams(volume.file(&path)?, File::open(&artifact.source)?)?
    {
        return Err(PublishError::Collision(path));
    }
    Ok(false)
}

pub struct PreparedPublication<'lock, 'request> {
    dependencies: super::DigestDependencies,
    lock: &'lock LockedConfig,
    request: PublicationRequest<'request>,
    observed: Option<ObservedConfig<'request>>,
}

pub struct DurablePublication<'lock> {
    pub(super) lock: &'lock LockedConfig,
    pub report: PublishReport,
}

#[derive(Default)]
pub(super) struct PublicationAssets<'a> {
    pub staged: &'a [StagedArtifact],
    pub checks: super::disk::JournalChecks,
}

impl<'lock> PreparedPublication<'lock, '_> {
    pub fn with_dependencies(mut self, dependencies: super::DigestDependencies) -> Self {
        self.dependencies = dependencies;
        self
    }
    pub fn apply(
        self,
        observer: &mut impl PublishObserver,
    ) -> Result<DurablePublication<'lock>, PublishError> {
        let request = self.request;
        let lock = self.lock;
        let resolver = request
            .context
            .map(|context| lock.checked_resolver(context.resolver));
        let assets = PublicationAssets {
            staged: request.artifacts,
            checks: super::disk::JournalChecks::new(self.dependencies, resolver.as_ref())?,
        };
        let context = request
            .context
            .zip(resolver.as_ref())
            .map(|(context, resolver)| DeploymentContext {
                scope: context.scope,
                resolver,
            });
        let source = self.observed.is_none().then(|| request.before.to_string());
        let before = self.observed.unwrap_or(ObservedConfig {
            bytes: source.as_deref().map(str::as_bytes),
            save_original: false,
            retain_previous: true,
        });
        let report = match request.mode {
            PublicationMode::Install(install) => lock.install_loader(
                install,
                before.bytes,
                request.candidate,
                assets,
                context.ok_or_else(|| {
                    PublishError::Configuration(
                        "installation requires target and volume bindings".into(),
                    )
                })?,
                request.minimum_free_bytes,
                observer,
            )?,
            PublicationMode::Plain => lock.publish_plain(
                before,
                request.candidate,
                assets,
                context,
                request.minimum_free_bytes,
                observer,
            )?,
            PublicationMode::Enrolled { binary, runner } => lock.publish_enrolled(
                before,
                request.candidate,
                assets,
                Enrollment {
                    binary,
                    runner,
                    context: context.ok_or_else(|| {
                        PublishError::Configuration(
                            "enrollment requires target and volume bindings".into(),
                        )
                    })?,
                    generation: request.generation,
                    allow_edited: self.observed.is_some(),
                    min_free: request.minimum_free_bytes,
                },
                observer,
            )?,
        };
        Ok(DurablePublication { lock, report })
    }
}

/// A read-only view of the active file. A pending journal is reported without
/// acquiring a writer lock or initiating recovery.
pub fn inspect_config(boot: Option<&Path>, config: &Path) -> Result<Document, PublishError> {
    require_regular_or_missing(config)?;
    require_no_pending_enrollment(boot, config)?;
    let source = fs::read_to_string(config)?;
    require_no_pending_enrollment(boot, config)?;
    Ok(Document::parse(&source)?)
}

/// Check the active config's directory without acquiring a writer lock.
pub fn require_no_pending_enrollment(
    boot: Option<&Path>,
    config: &Path,
) -> Result<(), PublishError> {
    let Some(parent) = config.parent() else {
        return Ok(());
    };
    let boot = boot
        .filter(|root| !root.as_os_str().is_empty() && parent.starts_with(root))
        .unwrap_or_else(|| {
            if parent.ends_with("EFI/limine") {
                parent.parent().and_then(Path::parent).unwrap_or(parent)
            } else {
                parent
            }
        });
    let journal = layout::state(boot, parent).join(layout::JOURNAL);
    if journal.try_exists()? {
        return Err(PublishError::PendingEnrollment);
    }
    Ok(())
}

/// Owns the advisory lock used by both the CLI and the hook. All reads and
/// publication of the active config must happen through the same lock.
pub(super) fn deployment_paths(
    boot: &Path,
    config: &Path,
) -> Result<(PathBuf, PathBuf, PathBuf), PublishError> {
    let absolute_boot = std::path::absolute(boot)?;
    let boot = absolute_boot.canonicalize()?;
    let config = std::path::absolute(config)?;
    let config = config
        .strip_prefix(&absolute_boot)
        .map(|relative| boot.join(relative))
        .unwrap_or(config);
    let directory = config
        .parent()
        .ok_or_else(|| PublishError::InvalidPath(config.clone()))?
        .to_owned();
    if !directory.starts_with(&boot) || config.file_name().is_none() {
        return Err(PublishError::InvalidPath(config));
    }
    Ok((boot, directory, config))
}

fn state_path(boot: &Path, key: &str) -> Result<PathBuf, PublishError> {
    if key.is_empty()
        || key.len() > 96
        || !key.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
    {
        return Err(PublishError::InvalidPath(key.into()));
    }
    Ok(boot.join("machines").join(key))
}

pub fn preview_state(
    boot: &Path,
    config: &Path,
    expected: Option<&EspIdentity>,
    key: &str,
) -> Result<Option<Vec<u8>>, PublishError> {
    let (boot, dir, _) = deployment_paths(boot, config)?;
    let volume = MountedRoot::open(&boot, expected)?;
    read_optional(&volume, &state_path(&volume.state(&dir), key)?)
}

pub(super) fn read_optional(
    volume: &MountedRoot,
    path: &Path,
) -> Result<Option<Vec<u8>>, PublishError> {
    match volume.read(path) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn check_active_path(boot: &Path, path: &Path) -> Result<(), PublishError> {
    let relative = path
        .strip_prefix(boot)
        .map_err(|_| PublishError::InvalidPath(path.into()))?;
    let lowercase = relative.to_string_lossy().to_ascii_lowercase();
    let reserved = lowercase
        .strip_prefix("efi/bootsmith/")
        .and_then(|s| s.split('/').next());
    if matches!(
        reserved,
        Some(".state" | "kernels" | "shared" | "media" | "configured")
    ) || relative
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(PublishError::InvalidPath(path.into()));
    }
    Ok(())
}

pub struct LockedConfig {
    pub(super) config: PathBuf,
    pub(super) directory: PathBuf,
    pub(super) boot: PathBuf,
    pub(super) volume: MountedRoot,
    staged_esp: Option<EspIdentity>,
    checked_volumes: super::disk::CheckedVolumes,
    pub(super) recovery_context: Option<(
        crate::config::semantic::ValidationScope,
        super::DiskResolver,
    )>,
    pub(super) day: layout::Day,
    _lock: File,
}

impl LockedConfig {
    pub fn acquire(boot: &Path, config: &Path) -> Result<Self, PublishError> {
        Self::acquire_bound(boot, config, None)
    }

    pub fn acquire_bound(
        boot: &Path,
        config: &Path,
        expected: Option<&EspIdentity>,
    ) -> Result<Self, PublishError> {
        Self::acquire_volume(boot, config, expected, None, false)
    }

    /// Acquire a writer on a mount already validated by the caller.
    pub fn acquire_on_mount(
        boot: &Path,
        config: &Path,
        mount_id: u64,
    ) -> Result<Self, PublishError> {
        Self::acquire_volume(boot, config, None, Some(mount_id), false)
    }

    /// Bind an already validated staging mount to the ESP that will receive
    /// its files. The mount ID guards writes to the overlay.
    pub fn acquire_recovery_overlay(
        boot: &Path,
        config: &Path,
        mount_id: u64,
        destination: EspIdentity,
    ) -> Result<Self, PublishError> {
        let mut lock = Self::acquire_on_mount(boot, config, mount_id)?;
        lock.staged_esp = Some(destination);
        Ok(lock)
    }

    pub(super) fn journal_esp(&self) -> Option<&EspIdentity> {
        self.volume.expected().or(self.staged_esp.as_ref())
    }

    pub fn acquire_install(
        boot: &Path,
        config: &Path,
        expected: &EspIdentity,
    ) -> Result<Self, PublishError> {
        Self::acquire_volume(boot, config, Some(expected), None, true)
    }

    fn acquire_volume(
        boot: &Path,
        config: &Path,
        expected: Option<&EspIdentity>,
        mount_id: Option<u64>,
        create_directory: bool,
    ) -> Result<Self, PublishError> {
        use rustix::fs::{Mode, OFlags};
        let (boot, directory, config) = deployment_paths(boot, config)?;
        let volume = MountedRoot::open(&boot, expected)?;
        if let Some(mount_id) = mount_id {
            volume.require_mount_id(mount_id)?;
        }
        if !create_directory {
            volume.directory(&directory)?;
            volume.exists(&config)?;
        }
        check_active_path(&boot, &config)?;
        let state = volume.state(&directory);
        create_directories(&volume, &boot.join(layout::STATE), &mut NoObserver)?;
        let lock_path = boot.join(layout::STATE).join("lock");
        let lock = volume.open_file(
            &lock_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NONBLOCK,
            Mode::from_bits_truncate(0o600),
        )?;
        if !lock.metadata()?.is_file() {
            return Err(PublishError::InvalidPath(lock_path));
        }
        lock.lock()?;
        create_directories(&volume, &state, &mut NoObserver)?;
        if create_directory {
            create_directories(&volume, &directory, &mut NoObserver)?;
        }
        let locked = Self {
            config,
            directory,
            boot,
            checked_volumes: super::disk::CheckedVolumes::new(volume.try_clone()?),
            volume,
            staged_esp: None,
            recovery_context: None,
            day: layout::Day::now(),
            _lock: lock,
        };
        locked.verify_volume()?;
        super::fallback::reclaim_work(&locked)?;
        locked.verify_volume()?;
        Ok(locked)
    }

    pub(super) fn state_dir(&self) -> PathBuf {
        self.volume.state(&self.directory)
    }
    pub fn boot_directory(&self) -> &Path {
        &self.boot
    }

    pub fn has_fallback_record(&self) -> Result<bool, PublishError> {
        self.verify_volume()?;
        Ok(self
            .volume
            .exists(&self.state_dir().join(super::fallback::OWNERSHIP))?)
    }

    pub fn contains_staging_path(&self, path: &Path) -> Result<bool, PublishError> {
        self.verify_volume()?;
        self.volume.contains_staging_path(path)
    }

    pub(super) fn host_draft(&self) -> Result<NamedTempFile, PublishError> {
        let directory = Path::new("/tmp");
        if self.contains_staging_path(directory)? {
            return Err(PublishError::InvalidPath(directory.into()));
        }
        Ok(NamedTempFile::new_in(directory)?)
    }

    pub fn with_recovery_context(mut self, context: DeploymentContext<'_>) -> Self {
        self.recovery_context = Some((
            context.scope.clone(),
            self.checked_resolver(context.resolver),
        ));
        self
    }
    pub fn config_path(&self) -> &Path {
        &self.config
    }

    pub fn read(&self) -> Result<Document, PublishError> {
        self.verify_volume()?;
        if self.volume.exists(&self.journal_path())? {
            return Err(PublishError::PendingEnrollment);
        }
        Ok(Document::parse(&self.read_source()?)?)
    }

    pub fn begin(
        &self,
        mode: &PublicationMode<'_>,
        observer: &mut impl PublishObserver,
    ) -> Result<(Document, Option<PublishReport>), PublishError> {
        let recovered = self.finish_pending(mode, observer)?;
        let document = self.read()?;
        if let PublicationMode::Enrolled { binary, .. } = mode {
            self.active_enrollment(binary, &document.to_string())?;
        }
        Ok((document, recovered))
    }

    /// Finish any pending switch and verify the current publication mode.
    /// Formatting and restoring a config cannot initiate loader enrollment.
    pub fn begin_config_edit(
        &self,
        mode: &PublicationMode<'_>,
        context: DeploymentContext<'_>,
        observer: &mut impl PublishObserver,
    ) -> Result<(Document, Option<PublishReport>), PublishError> {
        self.verify_deployment_volume(context)?;
        if matches!(mode, PublicationMode::Install(_)) {
            return Err(PublishError::Configuration(
                "a config edit cannot install a loader".into(),
            ));
        }
        let recovery = self.finish_pending(mode, observer)?;
        let document = self.read()?;
        if let PublicationMode::Enrolled { binary, .. } = mode {
            let (_, _, digest) = self.active_enrollment(binary, &document.to_string())?;
            if digest == Blake2bDigest::from_bytes([0; 64]) {
                return Err(PublishError::InvalidEnrollment);
            }
        } else {
            self.check_plain_mode(context)?;
        }
        Ok((document, recovery))
    }

    pub fn finish_pending(
        &self,
        mode: &PublicationMode<'_>,
        observer: &mut impl PublishObserver,
    ) -> Result<Option<PublishReport>, PublishError> {
        match mode {
            PublicationMode::Install(install) => {
                self.recover_enrollment_for(install.binary, RecoveryAction::Finish, observer)
            }
            PublicationMode::Plain => self.recover_plain_switch(observer),
            PublicationMode::Enrolled { binary, .. } => {
                self.recover_enrollment_for(binary, RecoveryAction::Finish, observer)
            }
        }
    }

    pub fn config_bytes(&self) -> Result<Option<Vec<u8>>, PublishError> {
        self.verify_volume()?;
        if self.volume.exists(&self.journal_path())? {
            return Err(PublishError::PendingEnrollment);
        }
        read_optional(&self.volume, &self.config)
    }

    pub fn prepare<'lock, 'request>(
        &'lock self,
        request: PublicationRequest<'request>,
    ) -> Result<PreparedPublication<'lock, 'request>, PublishError> {
        self.prepare_with_baseline(request, None)
    }

    pub fn prepare_observed<'lock, 'request>(
        &'lock self,
        request: PublicationRequest<'request>,
        observed: ObservedConfig<'request>,
    ) -> Result<PreparedPublication<'lock, 'request>, PublishError> {
        self.prepare_with_baseline(request, Some(observed))
    }

    fn prepare_with_baseline<'lock, 'request>(
        &'lock self,
        request: PublicationRequest<'request>,
        observed: Option<ObservedConfig<'request>>,
    ) -> Result<PreparedPublication<'lock, 'request>, PublishError> {
        if self.volume.exists(&self.journal_path())? {
            return Err(PublishError::PendingEnrollment);
        }
        if let Some(observed) = observed {
            self.ensure_observed(observed.bytes)?;
        } else {
            self.ensure_snapshot(&request.before.to_string())?;
        }
        check_context(&self.boot, request.context)?;
        self.check_binding(request.context)?;
        if matches!(request.mode, PublicationMode::Plain) {
            verify_plain_loaders(&self.volume, &self.boot, &self.config, request.context)?;
        }
        Ok(PreparedPublication {
            dependencies: Default::default(),
            lock: self,
            request,
            observed,
        })
    }

    /// Check the full candidate and same-filesystem staging requirements using
    /// the descriptors of the intended destination volume.
    pub(super) fn check_space(
        &self,
        artifacts: &[StagedArtifact],
        other_bytes: u64,
        minimum: u64,
    ) -> Result<(), PublishError> {
        measure_space(
            &self.volume,
            &self.boot,
            &self.directory,
            artifacts,
            other_bytes,
            minimum,
        )
        .map(|_| ())
    }

    /// Persists an application state file using the deployment atomic-write primitive.
    pub fn read_state(&self, key: &str) -> Result<Option<Vec<u8>>, PublishError> {
        self.verify_volume()?;
        read_optional(&self.volume, &state_path(&self.state_dir(), key)?)
    }

    pub fn write_state(&self, key: &str, value: Option<&[u8]>) -> Result<(), PublishError> {
        self.verify_volume()?;
        let path = state_path(&self.state_dir(), key)?;
        let directory = path.parent().expect("state directory");
        if let Some(value) = value {
            create_directories(&self.volume, directory, &mut NoObserver)?;
            write_atomic(
                &self.volume,
                &path,
                value,
                None,
                journal_steps(),
                &mut NoObserver,
            )?;
        } else {
            match self.volume.unlink(&path, false) {
                Ok(()) => sync_directory(
                    &self.volume,
                    directory,
                    PublishStep::JournalCleared,
                    &mut NoObserver,
                )?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.verify_volume()
    }

    pub(super) fn digest(&self, path: &Path) -> io::Result<Blake2bDigest> {
        super::hash_reader(self.volume.file(path)?)
    }

    pub(super) fn permissions(&self, path: &Path) -> io::Result<Option<Permissions>> {
        match self.volume.file(path) {
            Ok(file) => Ok(Some(file.metadata()?.permissions())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn record_assets(
        &self,
        artifacts: &[StagedArtifact],
        observer: &mut impl PublishObserver,
    ) -> Result<(), PublishError> {
        if artifacts.is_empty() {
            return Ok(());
        }
        let mut inventory = AssetInventory::read(&self.volume, &self.directory)?;
        if inventory.track(&self.volume, artifacts)? {
            inventory.write(self, observer)?;
        }
        Ok(())
    }

    pub fn read_rollback(&self) -> Result<Option<Document>, PublishError> {
        Ok(self
            .backup_configs(&PublicationMode::Plain)?
            .into_iter()
            .next())
    }

    pub(super) fn read_source(&self) -> Result<String, PublishError> {
        Ok(self.volume.text(&self.config)?)
    }

    pub(super) fn journal_path(&self) -> PathBuf {
        self.state_dir().join(layout::JOURNAL)
    }

    pub(super) fn checked_resolver(&self, resolver: &super::DiskResolver) -> super::DiskResolver {
        resolver.with_checked_volumes(self.checked_volumes.clone())
    }

    pub(super) fn verify_volume(&self) -> Result<(), PublishError> {
        self.volume.verify()?;
        self.checked_volumes.verify(&self.boot)
    }

    pub(super) fn check_binding(
        &self,
        context: Option<DeploymentContext<'_>>,
    ) -> Result<(), PublishError> {
        if let Some(expected) = context.and_then(|context| context.resolver.expected_esp())
            && !self.volume.matches(expected)
        {
            return Err(PublishError::Configuration(
                "open the writer lock with the expected ESP identity".into(),
            ));
        }
        Ok(())
    }

    pub fn verify_deployment_volume(
        &self,
        context: DeploymentContext<'_>,
    ) -> Result<(), PublishError> {
        self.verify_volume()?;
        check_context(&self.boot, Some(context))?;
        self.check_binding(Some(context))
    }

    pub fn check_plain_mode(&self, context: DeploymentContext<'_>) -> Result<(), PublishError> {
        self.verify_deployment_volume(context)?;
        if self
            .volume
            .exists(&self.state_dir().join(super::install::ENROLLED))?
        {
            return Err(PublishError::EnrollmentRequired);
        }
        verify_plain_loaders(&self.volume, &self.boot, &self.config, Some(context))
    }

    /// Complete a possibly interrupted rename without rebuilding the loader.
    pub fn sync_unchanged_config(
        &self,
        before: &Document,
        observer: &mut impl PublishObserver,
    ) -> Result<(), PublishError> {
        self.ensure_snapshot(&before.to_string())?;
        self.sync_config_directory(observer)
    }

    fn sync_config_directory(
        &self,
        observer: &mut impl PublishObserver,
    ) -> Result<(), PublishError> {
        sync_directory(
            &self.volume,
            &self.directory,
            PublishStep::ConfigSynced,
            observer,
        )?;
        self.verify_volume()
    }

    pub(super) fn ensure_snapshot(&self, before: &str) -> Result<(), PublishError> {
        self.verify_volume()?;
        if self.read_source()? != before {
            return Err(PublishError::StaleConfig);
        }
        Ok(())
    }

    pub(super) fn ensure_observed(&self, before: Option<&[u8]>) -> Result<(), PublishError> {
        self.verify_volume()?;
        if read_optional(&self.volume, &self.config)?.as_deref() != before {
            return Err(PublishError::StaleConfig);
        }
        Ok(())
    }

    pub(super) fn save_original(
        &self,
        original: Option<&[u8]>,
        observer: &mut impl PublishObserver,
    ) -> Result<(), PublishError> {
        if let Some(bytes) = original {
            write_atomic(
                &self.volume,
                &self.state_dir().join(layout::REPAIR),
                bytes,
                self.config_permissions()?,
                rollback_steps(),
                observer,
            )?;
            write_atomic(
                &self.volume,
                &self.state_dir().join(super::retention::REPAIR_DIGEST),
                super::hash_bytes(bytes).to_string().as_bytes(),
                None,
                rollback_steps(),
                observer,
            )?;
        }
        Ok(())
    }

    /// Publish an ordinary authored config through the common transaction.
    pub fn publish(
        &self,
        before: &Document,
        updated: &Document,
        artifacts: &[StagedArtifact],
        observer: &mut impl PublishObserver,
    ) -> Result<PublishReport, PublishError> {
        Ok(self
            .prepare(PublicationRequest {
                before,
                candidate: updated,
                artifacts,
                mode: PublicationMode::Plain,
                context: None,
                minimum_free_bytes: 0,
                generation: None,
            })?
            .apply(observer)?
            .report)
    }

    fn publish_plain(
        &self,
        before: ObservedConfig<'_>,
        updated: &Document,
        assets: PublicationAssets<'_>,
        context: Option<DeploymentContext<'_>>,
        minimum: u64,
        observer: &mut impl PublishObserver,
    ) -> Result<PublishReport, PublishError> {
        if self.volume.exists(&self.journal_path())? {
            return Err(PublishError::PendingEnrollment);
        }
        if self
            .volume
            .exists(&self.state_dir().join(super::install::ENROLLED))?
        {
            return Err(PublishError::EnrollmentRequired);
        }
        let artifacts = assets.staged;
        let updated = updated.to_string();
        self.ensure_observed(before.bytes)?;
        verify_plain_loaders(&self.volume, &self.boot, &self.config, context)?;
        let mut fallback = context
            .and_then(|context| context.resolver.fallback())
            .map_or(Ok(super::fallback::FallbackPlan::default()), |fallback| {
                fallback.plan(self, updated.as_bytes(), None, false)
            })?;
        let repair = before.repair_copy(updated.as_bytes());
        let original_len = before.bytes.map_or(0, <[u8]>::len) as u64;
        let overhead = if before.bytes == Some(updated.as_bytes()) {
            0
        } else {
            (updated.len() as u64).saturating_add(if before.retain_previous {
                original_len
            } else {
                0
            })
        }
        .saturating_add(repair.map_or(0, |bytes| bytes.len() as u64));
        let fallback_change = fallback.needs_transaction(&self.volume)?;
        self.check_space(
            artifacts,
            overhead
                + if fallback_change {
                    fallback.extra_bytes(&self.volume, &self.config, updated.len(), true)?
                } else {
                    0
                },
            minimum,
        )?;
        let mut report = self.publish_assets(artifacts, observer)?;
        self.verify_artifacts(&assets, context)?;
        report.warnings.extend(fallback.warning.iter().cloned());
        self.save_original(repair, observer)?;
        if fallback_change {
            fallback.checks = assets.checks;
            let (primary, image) = fallback
                .primary
                .as_ref()
                .expect("fallback plan includes primary image");
            self.ensure_observed(before.bytes)?;
            let committed = fallback
                .journal_with_repair(
                    self,
                    updated.as_bytes(),
                    primary,
                    image,
                    super::fallback::SwitchMode {
                        enrolled: false,
                        initial: false,
                        repair: (!before.retain_previous || before.bytes.is_none())
                            .then(|| super::fallback::Repair::new(before.bytes, None)),
                    },
                    observer,
                )?
                .commit(self, Some(primary), RecoveryAction::Finish, observer)?;
            report.config_changed = committed.config_changed;
            report.binary_changed = committed.binary_changed;
            report.rollback_config = committed.rollback_config;
            report.rollback_image = committed.rollback_image;
            report.warnings.extend(committed.warnings);
            report.notes.extend(committed.notes);
            return Ok(report);
        }
        if before.bytes == Some(updated.as_bytes()) {
            // A previous attempt can have stopped immediately after the config
            // rename. Complete that directory barrier on a byte-identical retry.
            self.sync_config_directory(observer)?;
            return Ok(report);
        }

        if before.retain_previous
            && let Some(bytes) = before.bytes
        {
            report.rollback_config = Some(self.store_plain_backup(bytes, observer)?);
        }
        let replacement = stage_bytes(
            &self.volume,
            &self.config,
            updated.as_bytes(),
            self.config_permissions()?,
            PublishStep::ConfigStaged,
            observer,
        )?;
        assets.checks.verify(self)?;
        self.ensure_observed(before.bytes)?;
        replace(
            &self.volume,
            replacement,
            &self.config,
            PublishStep::ConfigNamed,
            observer,
        )?;
        self.sync_config_directory(observer)?;
        report.config_changed = true;
        Ok(report)
    }

    pub(super) fn config_permissions(&self) -> io::Result<Option<Permissions>> {
        self.permissions(&self.config)
    }

    /// Find a free address without overwriting bytes edited outside Bootsmith.
    pub fn resolve_asset_collision(
        &self,
        artifact: StagedArtifact,
    ) -> Result<StagedArtifact, PublishError> {
        self.resolve_in_batch(artifact, &[])
    }
    pub fn resolve_in_batch(
        &self,
        artifact: StagedArtifact,
        batch: &[StagedArtifact],
    ) -> Result<StagedArtifact, PublishError> {
        artifact.resolve_destination(&self.volume, &self.directory, batch, self.day)
    }

    pub(super) fn publish_assets(
        &self,
        artifacts: &[StagedArtifact],
        observer: &mut impl PublishObserver,
    ) -> Result<PublishReport, PublishError> {
        let mut report = PublishReport::default();
        let mut unique = BTreeMap::<&Path, &StagedArtifact>::new();
        for artifact in artifacts {
            if let Some(other) = unique.insert(&artifact.destination, artifact)
                && !same_bytes(&artifact.source, &other.source)?
            {
                return Err(PublishError::Collision(artifact.destination.clone()));
            }
        }
        self.record_assets(artifacts, observer)?;
        for (relative, artifact) in unique {
            let path = self.boot.join(relative);
            let dir = path.parent().expect("asset path has a parent");
            create_directories(&self.volume, dir, observer)?;
            if self.volume.exists(&path)? {
                if self.digest(&path)? != artifact.digest
                    || !same_streams(self.volume.file(&path)?, File::open(&artifact.source)?)?
                {
                    return Err(PublishError::Collision(path));
                }
                report.reused.push(path.clone());
            } else {
                let mut temp = StagedFile::new(&self.volume, &path)?;
                let mut source = File::open(&artifact.source)?;
                io::copy(&mut source, &mut temp.file)?;
                if hash_file(temp.file.path())? != artifact.digest
                    || !same_bytes(temp.file.path(), &artifact.source)?
                {
                    return Err(PublishError::InvalidAsset(artifact.source.clone()));
                }
                step(
                    temp.file.as_file().sync_all(),
                    PublishStep::ArtifactStaged,
                    &temp.logical_path(),
                    observer,
                )?;
                match temp.install(&self.volume, &path, true) {
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        return Err(PublishError::Collision(path));
                    }
                    Err(error) => return Err(error.into()),
                }
                observe(PublishStep::ArtifactNamed, &path, observer)?;
                report.published.push(path.clone());
            }
            step(
                self.volume.file(&path)?.sync_all(),
                PublishStep::ArtifactSynced,
                &path,
                observer,
            )?;
            sync_directory(&self.volume, dir, PublishStep::DirectorySynced, observer)?;
        }
        Ok(report)
    }

    pub(super) fn verify_artifacts(
        &self,
        assets: &PublicationAssets<'_>,
        context: Option<DeploymentContext<'_>>,
    ) -> Result<(), PublishError> {
        use crate::checksum::ArtifactResolver;
        use std::os::unix::fs::MetadataExt;
        self.verify_volume()?;
        assets.checks.verify(self)?;
        for artifact in assets.staged {
            let path = self.boot.join(artifact.relative_path());
            let file = self.volume.file(&path)?;
            let identity = file.metadata()?;
            if super::hash_reader(file)? != artifact.digest() {
                return Err(PublishError::Collision(path));
            }
            if let Some(context) = context {
                let uri = artifact
                    .uri()
                    .map_err(|error| PublishError::Configuration(error.to_string()))?;
                for &target in context.scope.targets() {
                    let binding = context
                        .resolver
                        .bind(target, uri.as_ref().checksum_target())
                        .map_err(|error| {
                            PublishError::Configuration(format!("{target}: {error}"))
                        })?;
                    let observed = self.volume.file(binding.host_path())?.metadata()?;
                    if (observed.dev(), observed.ino()) != (identity.dev(), identity.ino()) {
                        return Err(PublishError::Collision(path));
                    }
                }
            }
        }
        Ok(())
    }
}

pub fn fallback_filename(
    architecture: crate::config::semantic::Architecture,
) -> Option<&'static str> {
    use crate::config::semantic::Architecture;
    match architecture {
        Architecture::X86_64 => Some("BOOTX64.EFI"),
        Architecture::Ia32 => Some("BOOTIA32.EFI"),
        Architecture::Aarch64 => Some("BOOTAA64.EFI"),
        Architecture::Riscv64 => Some("BOOTRISCV64.EFI"),
        Architecture::LoongArch64 => Some("BOOTLOONGARCH64.EFI"),
        _ => None,
    }
}

fn verify_plain_loaders(
    volume: &MountedRoot,
    boot: &Path,
    config: &Path,
    context: Option<DeploymentContext<'_>>,
) -> Result<(), PublishError> {
    let Some(context) = context else {
        return Ok(());
    };
    for path in context.resolver.limine_loaders() {
        let bytes = volume.read(path)?;
        let image = super::EfiImage::parse(&bytes)
            .map_err(|error| PublishError::Configuration(format!("{}: {error}", path.display())))?;
        if !context.scope.targets().iter().any(|target| {
            target.firmware() == crate::config::semantic::Firmware::Uefi
                && target.loader() == image.architecture
        }) || super::enrolled_digest(&bytes).ok() != Some(Blake2bDigest::from_bytes([0; 64]))
        {
            return Err(PublishError::Configuration(format!(
                "{}: plain publication requires a verified unenrolled Limine loader; configure enrollment and verify the current pair",
                path.display(),
            )));
        }
    }
    if let Some(policy) = context.resolver.fallback() {
        policy.check_shared_plain(volume, boot, config)?;
    }
    Ok(())
}

pub(super) fn require_regular_or_missing(path: &Path) -> Result<(), PublishError> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => Ok(()),
        Ok(_) => Err(PublishError::InvalidPath(path.into())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn create_directories(
    volume: &MountedRoot,
    directory: &Path,
    observer: &mut impl PublishObserver,
) -> Result<(), PublishError> {
    let relative = volume.relative(directory)?;
    let mut path = directory.to_owned();
    for _ in relative.components() {
        path.pop();
    }
    for component in relative.components() {
        let Component::Normal(component) = component else {
            return Err(PublishError::InvalidPath(directory.into()));
        };
        let parent = path.clone();
        path.push(component);
        match volume.mkdir(&path) {
            Ok(()) => observe(PublishStep::DirectoryCreated, &path, observer)?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                volume.directory(&path)?;
            }
            Err(error) => return Err(error.into()),
        }
        // Also sync an existing entry: an interrupted attempt may have made
        // it visible before syncing its parent.
        sync_directory(volume, &path, PublishStep::DirectorySynced, observer)?;
        sync_directory(volume, &parent, PublishStep::DirectorySynced, observer)?;
    }
    Ok(())
}

pub(super) fn sync_directory(
    volume: &MountedRoot,
    path: &Path,
    stage: PublishStep,
    observer: &mut impl PublishObserver,
) -> Result<(), PublishError> {
    step(volume.directory(path)?.sync_all(), stage, path, observer)
}

pub(super) fn observe(
    stage: PublishStep,
    path: &Path,
    observer: &mut impl PublishObserver,
) -> Result<(), PublishError> {
    observer
        .after(stage, path)
        .map_err(|error| PublishError::Step {
            step: stage,
            path: path.into(),
            error,
        })
}

fn step(
    result: io::Result<()>,
    stage: PublishStep,
    path: &Path,
    observer: &mut impl PublishObserver,
) -> Result<(), PublishError> {
    result.map_err(|error| PublishError::Step {
        step: stage,
        path: path.into(),
        error,
    })?;
    observe(stage, path, observer)
}

pub(super) struct StagedFile {
    // Drop the temporary file before closing the parent used to address it.
    file: NamedTempFile,
    parent: File,
    directory: PathBuf,
}

impl StagedFile {
    fn new(volume: &MountedRoot, destination: &Path) -> io::Result<Self> {
        let (parent, _) = volume.parent(destination)?;
        let file = NamedTempFile::new_in(descriptor_path(&parent))?;
        let directory = destination.parent().expect("destination directory").into();
        Ok(Self {
            file,
            parent,
            directory,
        })
    }

    fn name(&self) -> &std::ffi::OsStr {
        self.file.path().file_name().expect("temporary filename")
    }

    fn logical_path(&self) -> PathBuf {
        self.directory.join(self.name())
    }

    pub(super) fn rename(
        &self,
        volume: &MountedRoot,
        destination: &Path,
        noclobber: bool,
    ) -> io::Result<()> {
        use rustix::fs::{RenameFlags, renameat_with};
        let (parent, name) = volume.parent(destination)?;
        volume.exists(destination)?;
        renameat_with(
            &self.parent,
            self.name(),
            &parent,
            name,
            if noclobber {
                RenameFlags::NOREPLACE
            } else {
                RenameFlags::empty()
            },
        )?;
        Ok(())
    }

    pub(super) fn sync_installed(&self) -> io::Result<()> {
        // FAT can update a file's directory entry when it is renamed.
        self.file.as_file().sync_all()
    }

    fn install(self, volume: &MountedRoot, destination: &Path, noclobber: bool) -> io::Result<()> {
        self.rename(volume, destination, noclobber)?;
        self.sync_installed()
    }
}

pub(super) fn stage_bytes(
    volume: &MountedRoot,
    destination: &Path,
    bytes: &[u8],
    permissions: Option<Permissions>,
    stage: PublishStep,
    observer: &mut impl PublishObserver,
) -> Result<StagedFile, PublishError> {
    let mut temp = StagedFile::new(volume, destination)?;
    if let Some(permissions) = permissions {
        temp.file.as_file().set_permissions(permissions)?;
    }
    temp.file.write_all(bytes)?;
    step(
        temp.file.as_file().sync_all(),
        stage,
        &temp.logical_path(),
        observer,
    )?;
    Ok(temp)
}

pub(super) fn replace(
    volume: &MountedRoot,
    temp: StagedFile,
    path: &Path,
    stage: PublishStep,
    observer: &mut impl PublishObserver,
) -> Result<(), PublishError> {
    temp.install(volume, path, false)?;
    observe(stage, path, observer)
}

pub(super) fn rollback_steps() -> [PublishStep; 3] {
    [
        PublishStep::RollbackStaged,
        PublishStep::RollbackNamed,
        PublishStep::RollbackSynced,
    ]
}

pub(super) fn journal_steps() -> [PublishStep; 3] {
    [
        PublishStep::JournalStaged,
        PublishStep::JournalNamed,
        PublishStep::JournalSynced,
    ]
}

pub(super) fn write_atomic(
    volume: &MountedRoot,
    path: &Path,
    bytes: &[u8],
    permissions: Option<Permissions>,
    [staged, named, synced]: [PublishStep; 3],
    observer: &mut impl PublishObserver,
) -> Result<(), PublishError> {
    write_atomic_checked(
        volume,
        path,
        bytes,
        permissions,
        [staged, named, synced],
        observer,
        || Ok(()),
    )
}

pub(super) fn write_atomic_checked(
    volume: &MountedRoot,
    path: &Path,
    bytes: &[u8],
    permissions: Option<Permissions>,
    [staged, named, synced]: [PublishStep; 3],
    observer: &mut impl PublishObserver,
    check: impl FnOnce() -> Result<(), PublishError>,
) -> Result<(), PublishError> {
    let temp = stage_bytes(volume, path, bytes, permissions, staged, observer)?;
    if matches!(
        named,
        PublishStep::ConfigNamed
            | PublishStep::BinaryNamed
            | PublishStep::FallbackConfigNamed
            | PublishStep::FallbackBinaryNamed
    ) {
        volume.verify()?;
    }
    check()?;
    replace(volume, temp, path, named, observer)?;
    sync_directory(
        volume,
        path.parent()
            .expect("publication destination has a directory"),
        synced,
        observer,
    )
}

pub(super) fn same_bytes(left: &Path, right: &Path) -> io::Result<bool> {
    same_streams(File::open(left)?, File::open(right)?)
}

fn same_streams(left: File, right: File) -> io::Result<bool> {
    let mut left = BufReader::new(left);
    let mut right = BufReader::new(right);
    loop {
        let a = left.fill_buf()?;
        let b = right.fill_buf()?;
        if a.is_empty() || b.is_empty() {
            return Ok(a.is_empty() && b.is_empty());
        }
        let count = a.len().min(b.len());
        if a[..count] != b[..count] {
            return Ok(false);
        }
        left.consume(count);
        right.consume(count);
    }
}
