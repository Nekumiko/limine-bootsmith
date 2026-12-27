use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, Metadata};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::{
    EspIdentity, PublishError,
    volume::{MountedRoot, descriptor_path},
};

use crate::checksum::{
    ArtifactBinding, ArtifactIdentity, ArtifactResolver, BootVolumeContext, DigestRequest,
    DigestResult, ResolveError,
};
use crate::config::Document;
use crate::config::semantic::{
    Blake2bDigest, BootTarget, ChecksumTarget, EntryKind, Guid, ResourceRef, ValidationScope,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiskCoordinate {
    optical: bool,
    drive: u16,
    partition: u16,
}

impl DiskCoordinate {
    pub fn new(optical: bool, drive: u16, partition: u16) -> Result<Self, ResolveError> {
        if !(1..=256).contains(&drive) || partition > 256 {
            return Err(ResolveError(
                "disk coordinates must be within Limine's drive and partition limits".into(),
            ));
        }
        Ok(Self {
            optical,
            drive,
            partition,
        })
    }
}

/// A mounted volume with the coordinate Limine uses on the intended machine.
#[derive(Debug, Clone)]
pub struct LocalVolume {
    coordinate: DiskCoordinate,
    root: PathBuf,
    guids: Vec<Guid>,
    label: Option<String>,
}

impl LocalVolume {
    pub fn new(coordinate: DiskCoordinate, root: &Path) -> io::Result<Self> {
        let root = root.canonicalize()?;
        if !root.is_dir() {
            return Err(io::Error::other("volume root is not a directory"));
        }
        Ok(Self {
            coordinate,
            root,
            guids: Vec::new(),
            label: None,
        })
    }

    pub fn with_guid(mut self, guid: Guid) -> Self {
        self.guids.push(guid);
        self
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BootMedium {
    Disk {
        boot: DiskCoordinate,
        config: DiskCoordinate,
    },
    Pxe,
    Unknown,
}

/// Resolves URI locators using the inventory and boot medium configured for
/// each target. The configured volume coordinates are those visible to Limine.
#[derive(Debug, Clone, Default)]
pub struct DiskResolver {
    targets: BTreeMap<BootTarget, (BootMedium, HashMap<DiskCoordinate, LocalVolume>)>,
    expected_esp: Option<super::EspIdentity>,
    uki_policy: Option<super::UkiPolicy>,
    limine_loaders: Vec<PathBuf>,
    firmware_options: BTreeMap<String, Vec<Option<Blake2bDigest>>>,
    firmware_reader: Option<FirmwareReader>,
    mounted_guids: HashMap<Guid, BTreeSet<PathBuf>>,
    mounted_esp_identities: BTreeMap<PathBuf, super::EspIdentity>,
    fallback: Option<super::EfiFallback>,
    checked_volumes: Option<CheckedVolumes>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct CheckedVolumes(Arc<Mutex<Vec<Arc<MountedRoot>>>>);

impl CheckedVolumes {
    pub(super) fn new(primary: MountedRoot) -> Self {
        Self(Arc::new(Mutex::new(vec![Arc::new(primary)])))
    }

    pub(super) fn open(
        &self,
        root: &Path,
        expected: Option<&EspIdentity>,
    ) -> Result<Arc<MountedRoot>, PublishError> {
        let mut volumes = self
            .0
            .lock()
            .map_err(|_| io::Error::other("checked volume cache poisoned"))?;
        if let Some(volume) = volumes.iter().find(|volume| {
            volume.path() == root
                && expected.map_or_else(
                    || volume.expected().is_none(),
                    |identity| volume.matches(identity),
                )
        }) {
            return Ok(Arc::clone(volume));
        }
        let volume = Arc::new(MountedRoot::open(root, expected)?);
        volumes.push(Arc::clone(&volume));
        Ok(volume)
    }

    pub(super) fn verify(&self, primary: &Path) -> Result<(), PublishError> {
        let volumes = self
            .0
            .lock()
            .map_err(|_| io::Error::other("checked volume cache poisoned"))?;
        for volume in volumes.iter().filter(|volume| volume.path() != primary) {
            volume.verify()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckedDigest {
    target: String,
    uri: String,
    relative: PathBuf,
    // The primary volume is already authenticated by the switch journal.
    other_volume: Option<VolumeIdentity>,
    #[serde(skip)]
    live: Option<ArtifactBinding>,
}

/// Bindings verified while preparing one candidate, including files whose
/// checksums already matched. Move these into the corresponding publication.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct DigestDependencies(Vec<CheckedDigest>);

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct JournalChecks {
    dependencies: DigestDependencies,
    #[serde(skip)]
    live: Option<DiskResolver>,
}

impl JournalChecks {
    pub(super) fn new(
        dependencies: DigestDependencies,
        resolver: Option<&DiskResolver>,
    ) -> Result<Self, PublishError> {
        if dependencies.0.is_empty() {
            return Ok(Self::default());
        }
        let resolver = resolver.ok_or_else(|| {
            PublishError::Configuration("digest checks require target and volume bindings".into())
        })?;
        Ok(Self {
            dependencies,
            live: Some(resolver.clone()),
        })
    }
    pub(super) fn verify(&self, lock: &super::LockedConfig) -> Result<(), PublishError> {
        if self.dependencies.0.is_empty() {
            return Ok(());
        }
        let resolver = self
            .live
            .as_ref()
            .or_else(|| lock.recovery_context.as_ref().map(|(_, r)| r))
            .ok_or_else(|| {
                PublishError::Configuration(
                    "recovery requires the original boot target and volume bindings".into(),
                )
            })?;
        self.dependencies.verify(resolver, &lock.boot, &lock.config)
    }
}

type FirmwareReader = fn() -> io::Result<Vec<(String, Option<Blake2bDigest>)>>;

impl DigestDependencies {
    pub fn checked_digest(
        &mut self,
        inventory: &super::ManagedDigests,
        request: DigestRequest,
    ) -> io::Result<DigestResult> {
        let digest = request.binding().hash()?;
        inventory.check(request.binding().identity(), digest)?;
        let result = DigestResult::new(
            request.token(),
            request.binding().identity().clone(),
            digest,
        );
        self.retain_digest(
            request.target(),
            request.file.clone(),
            request.binding().clone(),
            digest,
        )?;
        Ok(result)
    }

    /// Keep a dependency on an existing file until the publication switch.
    pub fn retain_digest(
        &mut self,
        target: BootTarget,
        file: crate::config::semantic::DetachedFile,
        binding: ArtifactBinding,
        digest: Blake2bDigest,
    ) -> io::Result<()> {
        let locator = file.checksum_target();
        let uri = crate::config::semantic::FileUri::new(
            locator.resource().to_owned(),
            locator.path().parse().map_err(io::Error::other)?,
            locator.compression(),
            Some(digest),
        )
        .map_err(io::Error::other)?;
        let volume = binding.identity().volume();
        let relative = binding
            .host_path()
            .strip_prefix(volume)
            .map_err(io::Error::other)?
            .into();
        let other_volume = (volume != binding.context().config_volume)
            .then(|| VolumeIdentity::read(volume))
            .transpose()?;
        self.0.push(CheckedDigest {
            target: target.to_string(),
            uri: uri.to_string(),
            relative,
            other_volume,
            live: Some(binding),
        });
        Ok(())
    }
    pub fn extend(&mut self, other: Self) {
        self.0.extend(other.0);
    }
    fn verify(
        &self,
        resolver: &DiskResolver,
        boot: &Path,
        config: &Path,
    ) -> Result<(), PublishError> {
        if self.0.is_empty() {
            return Ok(());
        }
        let inventory = super::ManagedDigests::read(boot, config)?;
        for request in &self.0 {
            let target = request
                .target
                .parse()
                .map_err(|_| PublishError::RecoveryIdentity)?;
            let uri = request
                .uri
                .parse::<crate::config::semantic::FileUri>()
                .map_err(|_| PublishError::RecoveryIdentity)?;
            let digest = uri.digest().ok_or(PublishError::RecoveryIdentity)?;
            let binding = resolver
                .bind(target, uri.as_ref().checksum_target())
                .map_err(|e| PublishError::Configuration(e.to_string()))?;
            let volume = binding.identity().volume();
            let same_volume = match &request.other_volume {
                Some(expected) => VolumeIdentity::read(volume)? == *expected,
                None => volume == boot,
            };
            if !same_volume
                || binding.host_path().strip_prefix(volume) != Ok(request.relative.as_path())
                || request.live.as_ref().is_some_and(|prior| {
                    prior.identity() != binding.identity() || prior.context() != binding.context()
                })
                || binding.hash()? != digest
            {
                return Err(PublishError::Collision(binding.host_path().into()));
            }
            inventory.check(binding.identity(), digest)?;
        }
        Ok(())
    }
}
impl DiskResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub(super) fn with_checked_volumes(&self, volumes: CheckedVolumes) -> Self {
        let mut resolver = self.clone();
        resolver.checked_volumes = Some(volumes);
        resolver
    }

    /// Keep opened mount roots across lookups. Each binding verifies that
    /// its root still refers to the same mount and directory.
    pub fn in_transaction(&self) -> Self {
        self.with_checked_volumes(self.checked_volumes.clone().unwrap_or_default())
    }

    pub(super) fn open_checked_root(
        &self,
        root: &Path,
        expected: Option<&EspIdentity>,
    ) -> Result<Arc<MountedRoot>, PublishError> {
        match &self.checked_volumes {
            Some(volumes) => volumes.open(root, expected),
            None => MountedRoot::open(root, expected).map(Arc::new),
        }
    }

    pub(super) fn verify_checked_volumes(&self, primary: &Path) -> Result<(), PublishError> {
        self.checked_volumes
            .as_ref()
            .map_or(Ok(()), |volumes| volumes.verify(primary))
    }

    pub fn expect_esp(&mut self, identity: super::EspIdentity) {
        self.expected_esp = Some(identity);
    }

    pub(super) fn expected_esp(&self) -> Option<&super::EspIdentity> {
        self.expected_esp.as_ref()
    }

    pub fn set_uki_policy(&mut self, policy: super::UkiPolicy) {
        self.uki_policy = Some(policy);
    }

    pub fn uki_policy(&self) -> Option<&super::UkiPolicy> {
        self.uki_policy.as_ref()
    }

    pub fn bind_limine_loader(&mut self, loader: PathBuf) {
        self.limine_loaders.push(loader);
    }

    pub(super) fn limine_loaders(&self) -> &[PathBuf] {
        &self.limine_loaders
    }

    pub fn record_firmware_option(
        &mut self,
        description: &str,
        fingerprint: Option<Blake2bDigest>,
    ) {
        self.firmware_options
            .entry(description.to_ascii_lowercase())
            .or_default()
            .push(fingerprint);
    }

    pub fn read_firmware_options_with(&mut self, reader: FirmwareReader) {
        self.firmware_reader = Some(reader);
    }

    pub fn matches_firmware_option(&self, description: &str, fingerprint: Blake2bDigest) -> bool {
        self.has_unique_firmware_option(description, Some(fingerprint))
    }

    pub fn has_unique_firmware_option(
        &self,
        description: &str,
        fingerprint: Option<Blake2bDigest>,
    ) -> bool {
        let matches = |observed| fingerprint.is_none() || observed == fingerprint;
        if let Some(reader) = self.firmware_reader {
            return reader().is_ok_and(|options| {
                let mut matching = options
                    .into_iter()
                    .filter(|(candidate, _)| candidate.eq_ignore_ascii_case(description))
                    .map(|(_, fingerprint)| fingerprint);
                matching.next().is_some_and(matches) && matching.next().is_none()
            });
        }
        self.firmware_options
            .get(&description.to_ascii_lowercase())
            .is_some_and(|options| matches!(options.as_slice(), [observed] if matches(*observed)))
    }

    pub fn add_mounted_guid(&mut self, guid: Guid, root: PathBuf) {
        self.mounted_guids.entry(guid).or_default().insert(root);
    }

    pub fn bind_mounted_esp(&mut self, guid: Guid, root: PathBuf, identity: super::EspIdentity) {
        self.add_mounted_guid(guid, root.clone());
        self.mounted_esp_identities.insert(root, identity);
    }

    pub fn set_fallback(&mut self, policy: super::EfiFallback) {
        self.fallback = Some(policy);
    }

    pub fn keep_loader_version(&mut self) {
        if let Some(policy) = &mut self.fallback {
            policy.replacement = None;
        }
    }

    pub(super) fn fallback(&self) -> Option<&super::EfiFallback> {
        self.fallback.as_ref()
    }

    pub fn add_target(
        &mut self,
        target: BootTarget,
        medium: BootMedium,
        volumes: impl IntoIterator<Item = LocalVolume>,
    ) -> Result<(), ResolveError> {
        let mut inventory = HashMap::new();
        for volume in volumes {
            if inventory.insert(volume.coordinate, volume).is_some() {
                return Err(ResolveError("duplicate volume coordinate".into()));
            }
        }
        if let BootMedium::Disk { boot, config } = medium
            && (!inventory.contains_key(&boot) || !inventory.contains_key(&config))
        {
            return Err(ResolveError(
                "boot and config volumes must be present in the disk inventory".into(),
            ));
        }
        self.targets.insert(target, (medium, inventory));
        Ok(())
    }

    pub fn config_volume(&self, target: BootTarget) -> Result<&Path, ResolveError> {
        let Some((BootMedium::Disk { config, .. }, inventory)) = self.targets.get(&target) else {
            return Err(ResolveError(format!(
                "{target} has no known disk/config volume"
            )));
        };
        Ok(inventory[config].root())
    }
}

impl DiskResolver {
    /// Resolve where a URI will load, even if the destination file is still staged.
    pub fn destination<'volume, 'file>(
        &'volume self,
        target: BootTarget,
        file: ChecksumTarget<'file>,
    ) -> Result<(BootVolumeContext, &'volume Path, &'file Path), ResolveError> {
        let Some((BootMedium::Disk { boot, config }, inventory)) = self.targets.get(&target) else {
            return Err(ResolveError(format!(
                "{target} has no known disk/config volume"
            )));
        };
        let boot_root = inventory[boot].root().to_path_buf();
        let config_root = inventory[config].root().to_path_buf();
        let volume = match file.resource() {
            ResourceRef::Boot(_) => {
                let partition = file
                    .resource()
                    .boot_partition()
                    .map_err(|error| ResolveError(error.to_string()))?;
                let coordinate = partition.map_or(*config, |partition| DiskCoordinate {
                    partition,
                    ..*config
                });
                inventory.get(&coordinate).map(LocalVolume::root)
            }
            ResourceRef::Hdd(location) => inventory
                .get(&DiskCoordinate {
                    optical: false,
                    drive: location.drive(),
                    partition: location.partition(),
                })
                .map(LocalVolume::root),
            ResourceRef::Odd(location) => inventory
                .get(&DiskCoordinate {
                    optical: true,
                    drive: location.drive(),
                    partition: location.partition(),
                })
                .map(LocalVolume::root),
            ResourceRef::Guid(guid) => {
                let roots: BTreeSet<_> = inventory
                    .values()
                    .filter(|volume| volume.guids.contains(&guid))
                    .map(LocalVolume::root)
                    .chain(
                        self.mounted_guids
                            .get(&guid)
                            .into_iter()
                            .flatten()
                            .map(PathBuf::as_path),
                    )
                    .collect();
                if roots.len() > 1 {
                    return Err(ResolveError(format!(
                        "more than one mounted volume matches GUID {guid}"
                    )));
                }
                roots.first().copied()
            }
            ResourceRef::FsLabel(label) => uniquely(inventory.values().filter(|volume| {
                volume
                    .label
                    .as_deref()
                    .is_some_and(|value| label.eq_ignore_ascii_case(value))
            }))?
            .map(LocalVolume::root),
            _ => {
                return Err(ResolveError(
                    "TFTP is unresolved for a local disk operation".into(),
                ));
            }
        }
        .ok_or_else(|| ResolveError(format!("no matching volume for {}", file.resource())))?;

        let relative = file.path().strip_prefix('/').expect("validated file path");
        let relative = Path::new(relative);
        if relative
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
        {
            return Err(ResolveError(
                "file path is outside the configured volume".into(),
            ));
        }
        Ok((
            BootVolumeContext {
                boot_volume: boot_root,
                config_volume: config_root,
                partition: config.partition,
            },
            volume,
            relative,
        ))
    }

    fn layout(&self, target: BootTarget) -> Result<TargetVolumes, ResolveError> {
        let Some((medium @ BootMedium::Disk { .. }, inventory)) = self.targets.get(&target) else {
            return Err(ResolveError(format!(
                "{target} has no known disk/config volume"
            )));
        };
        let mut volumes = Vec::new();
        for entry in inventory.values() {
            volumes.push(VolumeBinding {
                coordinate: entry.coordinate,
                identity: VolumeIdentity::read(entry.root())
                    .map_err(|error| ResolveError(error.to_string()))?,
                guids: entry.guids.clone(),
                label: entry.label.clone(),
            });
        }
        volumes.sort_by_key(|volume| volume.coordinate);
        Ok(TargetVolumes {
            medium: *medium,
            volumes,
        })
    }
}

impl DiskResolver {
    pub fn bind_existing(
        &self,
        target: BootTarget,
        file: ChecksumTarget<'_>,
    ) -> Result<Option<ArtifactBinding>, ResolveError> {
        Ok(self
            .bind_revision(target, file)?
            .map(|(binding, _)| binding))
    }

    /// Re-resolve the original locator, including FAT spelling and volume
    /// selection. Different aliases can stop referring to the same file.
    pub fn still_observed(
        &self,
        target: BootTarget,
        file: ChecksumTarget<'_>,
        context: &BootVolumeContext,
        observed: &ObservedArtifact,
    ) -> Result<bool, ResolveError> {
        Ok(self
            .bind_revision(target, file)?
            .is_some_and(|(binding, revision)| {
                binding.context() == context
                    && binding.identity() == &observed.identity
                    && revision == observed.revision
            }))
    }

    fn bind_revision(
        &self,
        target: BootTarget,
        file: ChecksumTarget<'_>,
    ) -> Result<Option<(ArtifactBinding, FileRevision)>, ResolveError> {
        let (context, root, relative) = self.destination(target, file)?;
        let fail = |error: io::Error| ResolveError(error.to_string());
        let expected = if root == context.config_volume && self.expected_esp.is_some() {
            self.expected_esp.as_ref()
        } else {
            self.mounted_esp_identities.get(root)
        };
        let volume = self
            .open_checked_root(root, expected)
            .map_err(|error| ResolveError(error.to_string()))?;
        let Some(path) = locate_on_volume(&volume, relative).map_err(fail)? else {
            volume
                .verify()
                .map_err(|error| ResolveError(error.to_string()))?;
            return Ok(None);
        };
        let checked = volume
            .file(&path)
            .and_then(|file| file.metadata())
            .map_err(fail)?;
        let metadata = path.metadata().map_err(fail)?;
        let revision = FileRevision::read(&checked);
        if (checked.dev(), checked.ino()) != (metadata.dev(), metadata.ino())
            || revision != FileRevision::read(&metadata)
        {
            return Err(ResolveError(
                "boot file changed while resolving its binding".into(),
            ));
        }
        volume
            .verify()
            .map_err(|error| ResolveError(error.to_string()))?;
        let identity = identity(root, &path, &checked).map_err(fail)?;
        Ok(Some((
            ArtifactBinding::new(context, identity, path),
            revision,
        )))
    }
}

impl ArtifactResolver for DiskResolver {
    fn bind(
        &self,
        target: BootTarget,
        file: ChecksumTarget<'_>,
    ) -> Result<ArtifactBinding, ResolveError> {
        self.bind_existing(target, file)?.ok_or_else(|| {
            ResolveError(format!("{} is missing from its bound volume", file.path()))
        })
    }
}

fn uniquely<'a>(
    mut volumes: impl Iterator<Item = &'a LocalVolume>,
) -> Result<Option<&'a LocalVolume>, ResolveError> {
    let volume = volumes.next();
    if volumes.next().is_some() {
        return Err(ResolveError(
            "the resource selects more than one mounted volume".into(),
        ));
    }
    Ok(volume)
}

// Limine matches short FAT names without case, but matches long names exactly.
// Prefer an exact directory entry, even on a host filesystem with folded lookup.
fn locate_on_volume(volume: &MountedRoot, relative: &Path) -> io::Result<Option<PathBuf>> {
    let mut path = volume.path().to_path_buf();
    for component in relative {
        let name = component
            .to_str()
            .ok_or_else(|| io::Error::other("path is not UTF-8"))?;
        let directory = volume.directory(&path)?;
        let mut matching_short = None;
        let mut exact = None;
        for item in fs::read_dir(descriptor_path(&directory))? {
            let actual = item?.file_name();
            if actual == component {
                exact = Some(actual);
                break;
            }
            if short_fat_name(name)
                && actual
                    .to_str()
                    .is_some_and(|actual| actual.eq_ignore_ascii_case(name))
                && matching_short.replace(actual).is_some()
            {
                return Err(io::Error::other("ambiguous short boot filename"));
            }
        }
        let Some(actual) = exact.or(matching_short) else {
            return Ok(None);
        };
        path.push(actual);
    }
    Ok(Some(path))
}

fn short_fat_name(name: &str) -> bool {
    let (stem, extension) = name.split_once('.').unwrap_or((name, ""));
    !stem.is_empty()
        && stem.len() <= 8
        && extension.len() <= 3
        && stem
            .bytes()
            .chain(extension.bytes())
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~".contains(&byte))
}

pub(super) fn identity(
    root: &Path,
    path: &Path,
    metadata: &Metadata,
) -> io::Result<ArtifactIdentity> {
    if !metadata.is_file() || !path.starts_with(root) {
        return Err(io::Error::other(
            "expected a regular file on the selected volume",
        ));
    }
    let identity = ArtifactIdentity::new(root.to_path_buf(), path.to_path_buf());
    #[cfg(unix)]
    {
        // A nested mount would otherwise be identified as a file on this volume.
        if root.metadata()?.dev() != metadata.dev() {
            return Err(io::Error::other(
                "file is on a different filesystem from its bound volume",
            ));
        }
        Ok(identity.with_filesystem_id(metadata.dev(), metadata.ino()))
    }
    #[cfg(not(unix))]
    Ok(identity)
}

/// Evidence from the descriptor used for hashing. A file's contents can
/// change while its volume, path, device and inode all stay the same.
pub struct ObservedArtifact {
    identity: ArtifactIdentity,
    revision: FileRevision,
    digest: Blake2bDigest,
}

impl ObservedArtifact {
    pub fn digest(&self) -> Blake2bDigest {
        self.digest
    }
}

#[derive(PartialEq, Eq)]
struct FileRevision {
    length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl FileRevision {
    fn read(metadata: &Metadata) -> Self {
        Self {
            length: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

impl ArtifactBinding {
    /// Hash the regular file that was bound, rejecting changes during the read.
    pub fn hash(&self) -> io::Result<Blake2bDigest> {
        Ok(self.observe()?.digest())
    }

    pub fn observe(&self) -> io::Result<ObservedArtifact> {
        let volume = self.identity().volume();
        let path = self.host_path();
        let file = MountedRoot::open(volume, None)
            .map_err(io::Error::other)?
            .file(path)?;
        let observed = hash_open_file(file, volume, path)?;
        if observed.identity != *self.identity() {
            return Err(io::Error::other(format!(
                "{} changed before hashing",
                path.display()
            )));
        }
        Ok(observed)
    }
}

pub fn hash_request(request: DigestRequest) -> io::Result<DigestResult> {
    hash_observed(
        request.token(),
        request.binding().identity().volume(),
        request.binding().host_path(),
    )
}

pub fn hash_observed(
    token: crate::checksum::DigestToken,
    volume: &Path,
    path: &Path,
) -> io::Result<DigestResult> {
    let volume = volume.canonicalize()?;
    let path = path.canonicalize()?;
    let observed = hash_open_file(File::open(&path)?, &volume, &path)?;
    Ok(DigestResult::new(token, observed.identity, observed.digest))
}

fn hash_open_file(mut file: File, volume: &Path, path: &Path) -> io::Result<ObservedArtifact> {
    let before = file.metadata()?;
    let observed = identity(volume, path, &before)?;
    let digest = super::hash_reader(&mut file)?;
    let after = file.metadata()?;
    let revision = FileRevision::read(&before);
    let current = path.metadata()?;
    if revision != FileRevision::read(&after)
        || revision != FileRevision::read(&current)
        || identity(volume, path, &current)? != observed
    {
        return Err(io::Error::other(format!(
            "{} changed while hashing",
            path.display()
        )));
    }
    Ok(ObservedArtifact {
        identity: observed,
        revision,
        digest,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VolumeIdentity {
    root: PathBuf,
    filesystem_id: String,
    device: String,
    inode: String,
}

impl VolumeIdentity {
    pub(crate) fn read(root: &Path) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let root = root.canonicalize()?;
        let file = File::open(&root)?;
        let stat = rustix::fs::fstatvfs(&file)?;
        let metadata = file.metadata()?;
        Ok(Self {
            root,
            filesystem_id: format!("{:x}", stat.f_fsid),
            device: format!("{:x}", metadata.dev()),
            inode: format!("{:x}", metadata.ino()),
        })
    }

    pub(crate) fn same_filesystem(&self, other: &Self) -> bool {
        self.device == other.device && self.filesystem_id == other.filesystem_id
    }
}

#[derive(Debug, PartialEq, Eq)]
struct TargetVolumes {
    medium: BootMedium,
    volumes: Vec<VolumeBinding>,
}

#[derive(Debug, PartialEq, Eq)]
struct VolumeBinding {
    coordinate: DiskCoordinate,
    identity: VolumeIdentity,
    guids: Vec<Guid>,
    label: Option<String>,
}

#[derive(Debug)]
struct Snapshot {
    digest: Blake2bDigest,
    targets: Vec<(BootTarget, TargetVolumes)>,
}

/// A conservative reference proof over every retained config and target.
#[derive(Debug)]
pub struct ReferenceCoverage {
    resolved: Vec<(ArtifactIdentity, PathBuf, usize)>,
    gaps: Vec<String>,
    snapshots: BTreeMap<PathBuf, Snapshot>,
}

/// A specific config file and the boot environments in which it is retained.
pub struct RetainedConfig<'a> {
    pub path: &'a Path,
    pub scope: &'a ValidationScope,
    pub resolver: &'a DiskResolver,
}

impl ReferenceCoverage {
    pub fn analyze(configs: &[RetainedConfig<'_>]) -> Self {
        let mut coverage = Self {
            resolved: Vec::new(),
            gaps: Vec::new(),
            snapshots: BTreeMap::new(),
        };
        if configs.is_empty() {
            coverage
                .gaps
                .push("no retained configs were supplied".into());
        }
        for config in configs {
            if let Err(error) = coverage.read_config(config) {
                coverage
                    .gaps
                    .push(format!("{}: {error}", config.path.display()));
            }
        }
        coverage
    }

    fn read_config(&mut self, config: &RetainedConfig<'_>) -> Result<(), ResolveError> {
        let fail = |error: io::Error| ResolveError(error.to_string());
        let path = config.path.canonicalize().map_err(fail)?;
        let source = fs::read_to_string(&path).map_err(fail)?;
        let document = Document::parse(&source).map_err(|error| ResolveError(error.to_string()))?;
        let displaced = source
            .lines()
            .any(|line| line.starts_with(super::DISPLACED_GLOBAL))
            .then(|| {
                let mut managed = false;
                let mut restored = String::new();
                let mut offsets = BTreeSet::new();
                for line in source.split_inclusive('\n') {
                    match line.trim_end_matches(['\r', '\n']) {
                        super::MANAGED_GLOBALS_START => managed = true,
                        super::MANAGED_GLOBALS_END => managed = false,
                        _ if managed => {}
                        _ => {
                            if let Some((_, original)) = line
                                .strip_prefix(super::DISPLACED_GLOBAL)
                                .and_then(|line| line.split_once(' '))
                            {
                                offsets.insert(restored.len());
                                restored.push_str(original);
                            } else {
                                restored.push_str(line);
                            }
                        }
                    }
                }
                Document::parse(&restored).map(|document| (document, offsets))
            })
            .transpose()
            .map_err(|error| ResolveError(error.to_string()))?;
        let mut targets = Vec::new();
        let directory =
            VolumeIdentity::read(path.parent().expect("config directory")).map_err(fail)?;
        for &target in config.scope.targets() {
            let root = config.resolver.config_volume(target)?;
            if !path.starts_with(root)
                || !VolumeIdentity::read(root)
                    .map_err(fail)?
                    .same_filesystem(&directory)
            {
                return Err(ResolveError(format!(
                    "{target}: config is outside its bound volume"
                )));
            }
            targets.push((target, config.resolver.layout(target)?));
            let view = document
                .semantic(target)
                .map_err(|error| ResolveError(error.to_string()))?;
            for diagnostic in view.diagnostics() {
                self.gaps.push(format!(
                    "{} ({target}): {}",
                    path.display(),
                    diagnostic.diagnostic
                ));
            }
            for entry in view.entries() {
                if matches!(
                    entry.kind(),
                    EntryKind::Unsupported(_)
                        | EntryKind::Unspecified
                        | EntryKind::InvalidProtocol
                        | EntryKind::Limine
                ) || entry.visible().is_err()
                {
                    self.gaps.push(format!(
                        "{} ({target}): incomplete reference coverage for '{}'",
                        path.display(),
                        entry.title()
                    ));
                }
            }
            let displaced_view = displaced
                .as_ref()
                .map(|(document, offsets)| document.semantic(target).map(|view| (view, offsets)))
                .transpose()
                .map_err(|error| ResolveError(error.to_string()))?;
            let inactive_files = displaced_view.iter().flat_map(|(view, offsets)| {
                view.global_files()
                    .filter(|file| offsets.contains(&usize::from(file.origin().line.start())))
            });
            for (file, inactive) in view
                .files()
                .map(|file| (file, false))
                .chain(inactive_files.map(|file| (file, true)))
            {
                let binding = file
                    .checksum_target()
                    .map_err(|error| ResolveError(error.to_string()))
                    .and_then(|locator| {
                        if inactive {
                            config.resolver.bind_existing(target, locator)
                        } else {
                            config.resolver.bind(target, locator).map(Some)
                        }
                    });
                match binding {
                    Ok(Some(binding)) => self.resolved.push((
                        binding.identity().clone(),
                        path.to_owned(),
                        usize::from(file.origin().line.start()),
                    )),
                    Ok(None) => {}
                    Err(error) => self
                        .gaps
                        .push(format!("{} ({target}): {error}", path.display())),
                }
            }
        }
        let snapshot = Snapshot {
            digest: super::hash_bytes(source.as_bytes()),
            targets,
        };
        if self.snapshots.insert(path, snapshot).is_some() {
            return Err(ResolveError("duplicate retained config identity".into()));
        }
        Ok(())
    }

    pub fn gaps(&self) -> &[String] {
        &self.gaps
    }
    pub fn add_gap(&mut self, reason: impl Into<String>) {
        self.gaps.push(reason.into());
    }

    pub fn covers(&self, path: &Path, scope: &ValidationScope, resolver: &DiskResolver) -> bool {
        let Ok(path) = path.canonicalize() else {
            return false;
        };
        let Some(snapshot) = self.snapshots.get(&path) else {
            return false;
        };
        super::hash_file(&path).is_ok_and(|digest| digest == snapshot.digest)
            && scope
                .targets()
                .iter()
                .copied()
                .eq(snapshot.targets.iter().map(|(target, _)| *target))
            && self.matches_snapshot(&path, snapshot)
            && snapshot.targets.iter().all(|(target, layout)| {
                resolver
                    .layout(*target)
                    .is_ok_and(|current| &current == layout)
            })
    }

    pub(super) fn still_current(&self) -> bool {
        self.snapshots
            .iter()
            .all(|(path, snapshot)| self.matches_snapshot(path, snapshot))
    }

    fn matches_snapshot(&self, path: &Path, snapshot: &Snapshot) -> bool {
        super::hash_file(path).is_ok_and(|digest| digest == snapshot.digest)
            && snapshot.targets.iter().all(|(_, binding)| {
                binding.volumes.iter().all(|bound| {
                    VolumeIdentity::read(&bound.identity.root)
                        .is_ok_and(|now| now == bound.identity)
                })
            })
    }

    pub(super) fn referenced_paths(&self) -> impl Iterator<Item = &Path> {
        self.resolved.iter().map(|(id, _, _)| id.file())
    }

    pub(super) fn consumers(
        &self,
        file: &ArtifactIdentity,
    ) -> std::collections::BTreeSet<(PathBuf, usize)> {
        self.resolved
            .iter()
            .filter(|(id, _, _)| id.same_file(file))
            .map(|(_, config, offset)| (config.clone(), *offset))
            .collect()
    }
    pub fn references(&self, file: &ArtifactIdentity) -> bool {
        self.resolved
            .iter()
            .any(|(reference, _, _)| reference.same_file(file))
    }

    pub fn can_delete(&self, file: &ArtifactIdentity) -> bool {
        self.gaps.is_empty() && !self.references(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::semantic::{Architecture, FileUri, Firmware};
    use crate::deployment::{LockedConfig, PublishStep};

    fn test_resolver(primary: &Path, other: &Path) -> (DiskResolver, ValidationScope) {
        let uefi = "UEFI/x86-64/x86-64".parse().unwrap();
        let bios = BootTarget::new(Firmware::Bios, Architecture::X86_64, Architecture::Ia32);
        let scope = ValidationScope::shared(vec![uefi, bios]).unwrap();
        let mut resolver = DiskResolver::new();
        let first = DiskCoordinate::new(false, 1, 1).unwrap();
        let second = DiskCoordinate::new(false, 1, 2).unwrap();
        for &target in scope.targets() {
            resolver
                .add_target(
                    target,
                    BootMedium::Disk {
                        boot: first,
                        config: first,
                    },
                    [
                        LocalVolume::new(first, primary).unwrap(),
                        LocalVolume::new(second, other).unwrap(),
                    ],
                )
                .unwrap();
        }
        (resolver, scope)
    }

    #[test]
    fn retained_generations_and_targets_share_opened_volume_handles() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("esp");
        let other = temp.path().join("other-esp");
        for volume in [&root, &other] {
            fs::create_dir(volume).unwrap();
            fs::write(volume.join("vmlinuz"), b"kernel").unwrap();
        }
        let paths = [root.join("limine.conf"), root.join("previous.conf")];
        for path in &paths {
            fs::write(path, "/Primary\nprotocol: linux\npath: boot():/vmlinuz\n/Other\nprotocol: linux\npath: hdd(1:2):/vmlinuz\n").unwrap();
        }
        let (resolver, scope) = test_resolver(&root, &other);
        let lock = LockedConfig::acquire(&root, &paths[0]).unwrap();
        let resolver = lock.checked_resolver(&resolver);
        let primary_handle = resolver.open_checked_root(&root, None).unwrap();
        let claims = paths
            .iter()
            .map(|path| RetainedConfig {
                path,
                scope: &scope,
                resolver: &resolver,
            })
            .collect::<Vec<_>>();
        let coverage = ReferenceCoverage::analyze(&claims);
        assert!(coverage.gaps().is_empty(), "{:?}", coverage.gaps());
        for path in &paths {
            assert!(coverage.covers(path, &scope, &resolver));
        }
        let other_handle = resolver.open_checked_root(&other, None).unwrap();
        assert!(!Arc::ptr_eq(&primary_handle, &other_handle));
        assert!(Arc::ptr_eq(
            &primary_handle,
            &resolver.open_checked_root(&root, None).unwrap()
        ));
        assert!(Arc::ptr_eq(
            &other_handle,
            &resolver.open_checked_root(&other, None).unwrap()
        ));
        assert_eq!(
            resolver
                .checked_volumes
                .as_ref()
                .unwrap()
                .0
                .lock()
                .unwrap()
                .len(),
            2
        );

        fs::rename(&other, temp.path().join("old-other-esp")).unwrap();
        fs::create_dir(&other).unwrap();
        fs::write(other.join("vmlinuz"), b"kernel").unwrap();
        let locator: FileUri = "hdd(1:2):/vmlinuz".parse().unwrap();
        assert!(
            resolver
                .bind(scope.targets()[0], locator.as_ref().checksum_target())
                .is_err()
        );
    }

    #[test]
    fn displaced_files_preserve_existing_references_without_gaps_for_confirmed_absence() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("esp");
        let other = temp.path().join("other-esp");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&other).unwrap();
        let wallpaper = root.join("active.qoi");
        let retained = other.join("retained.qoi");
        fs::write(&wallpaper, b"active").unwrap();
        fs::write(&retained, b"displaced").unwrap();
        let config = root.join("limine.conf");
        let source = format!(
            "{}\nwallpaper: boot():/active.qoi\n{}\n{}wallpaper wallpaper: hdd(1:2):/missing/background.qoi\n{}wallpaper wallpaper: hdd(1:2):/retained.qoi\n",
            super::super::MANAGED_GLOBALS_START,
            super::super::MANAGED_GLOBALS_END,
            super::super::DISPLACED_GLOBAL,
            super::super::DISPLACED_GLOBAL
        );
        fs::write(&config, &source).unwrap();
        let (resolver, scope) = test_resolver(&root, &other);
        let claims = [RetainedConfig {
            path: &config,
            scope: &scope,
            resolver: &resolver,
        }];
        let coverage = ReferenceCoverage::analyze(&claims);
        assert!(coverage.gaps().is_empty(), "{:?}", coverage.gaps());
        let file = identity(&other, &retained, &retained.metadata().unwrap()).unwrap();
        assert!(coverage.references(&file));

        fs::write(
            &config,
            source.replace("hdd(1:2):/missing", "hdd(1:3):/missing"),
        )
        .unwrap();
        assert!(
            ReferenceCoverage::analyze(&claims)
                .gaps()
                .iter()
                .any(|gap| gap.contains("no matching volume"))
        );

        fs::write(
            &config,
            source.replace("boot():/active.qoi", "boot():/missing.qoi"),
        )
        .unwrap();
        assert!(
            ReferenceCoverage::analyze(&claims)
                .gaps()
                .iter()
                .any(|gap| gap.contains("missing.qoi"))
        );
    }

    #[test]
    fn publication_rechecks_opened_volumes_at_switch_and_completion() {
        for step in [PublishStep::ConfigStaged, PublishStep::ConfigSynced] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("esp");
            let other = temp.path().join("other-esp");
            fs::create_dir(&root).unwrap();
            fs::create_dir(&other).unwrap();
            let config = root.join("limine.conf");
            fs::write(&config, b"# old\n").unwrap();
            let lock = LockedConfig::acquire(&root, &config).unwrap();
            let (resolver, _) = test_resolver(&root, &other);
            lock.checked_resolver(&resolver)
                .open_checked_root(&other, None)
                .unwrap();
            let original = lock.read().unwrap();
            let candidate = Document::parse("# new\n").unwrap();
            let result = lock.publish(&original, &candidate, &[], &mut |boundary, _: &Path| {
                if boundary == step {
                    fs::rename(&other, temp.path().join("old-other-esp"))?;
                    fs::create_dir(&other)?;
                }
                Ok(())
            });
            assert!(
                matches!(result, Err(error) if error.to_string().contains("opened directory or mount changed"))
            );
            if step == PublishStep::ConfigStaged {
                assert_eq!(fs::read_to_string(&config).unwrap(), original.to_string());
            }
            assert_eq!(fs::read_dir(&other).unwrap().count(), 0);
        }
    }
}
