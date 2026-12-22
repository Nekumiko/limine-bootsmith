use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use rustix::fs::RenameFlags;
use serde::{Deserialize, Serialize};

use super::publish::*;
use super::volume::MountedRoot;
use super::{
    EfiImage, EfiSigner, EspIdentity, RecoveryAction, enrolled_digest, hash_bytes, hash_reader,
};
use crate::config::semantic::Blake2bDigest;

pub(super) use super::layout::{FALLBACK as OWNERSHIP, REPLACEMENTS};
pub(super) const PREVIOUS_CONFIG: &str = "fallback-rollback.conf";

const WORK_DIRECTORY: &str = "switches";
pub(super) const PREVIOUS_BINARY: &str = "rollback.efi";
const ZERO: Blake2bDigest = Blake2bDigest::from_bytes([0; 64]);

#[derive(Clone, Debug)]
pub struct EfiFallback {
    pub primary: PathBuf,
    pub enabled: bool,
    pub secure_boot: Option<bool>,
    pub signer: Option<EfiSigner>,
    pub replacement: Option<PathBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ownership {
    version: u8,
    loader: PathBuf,
    config: PathBuf,
    #[serde(with = "crate::serde_digest")]
    loader_hash: Blake2bDigest,
    #[serde(with = "crate::serde_digest")]
    config_hash: Blake2bDigest,
}

struct FallbackPaths {
    loader: PathBuf,
    config: PathBuf,
}

enum Destination {
    PrimaryOnly,
    Shared,
    Separate(FallbackPaths),
    Conflict(String),
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.as_os_str()
        .as_encoded_bytes()
        .eq_ignore_ascii_case(b.as_os_str().as_encoded_bytes())
}

impl EfiFallback {
    fn destination(
        &self,
        boot: &Path,
        config: &Path,
        volume: &MountedRoot,
        primary: &[u8],
        allow_edited: bool,
    ) -> Result<Destination, PublishError> {
        let image = EfiImage::parse(primary)?;
        let name = fallback_filename(image.architecture).ok_or(PublishError::InvalidEnrollment)?;
        let path = boot.join("EFI/BOOT").join(name);
        if same_path(&self.primary, &path) {
            return Ok(Destination::Shared);
        }
        let sibling = path.with_file_name("limine.conf");
        let primary_config = same_path(config, &sibling);
        let sibling = if primary_config {
            config.to_owned()
        } else {
            sibling
        };
        let observed = digest(volume, &path)?;
        let sibling_hash = digest(volume, &sibling)?;
        let marker = volume.state(config.parent().unwrap()).join(OWNERSHIP);
        if volume.exists(&marker)? {
            let state: Ownership =
                toml::from_str(&volume.text(&marker)?).map_err(io::Error::other)?;
            if state.version == 1
                && state.loader == volume.relative(&path)?
                && state.config == volume.relative(&sibling)?
                && observed == Some(state.loader_hash)
                && (sibling_hash == Some(state.config_hash) || (primary_config && allow_edited))
            {
                return Ok(Destination::Separate(FallbackPaths {
                    loader: path,
                    config: sibling,
                }));
            }
            return Ok(Destination::Conflict(format!(
                "{} no longer matches the managed fallback record",
                path.display()
            )));
        }
        let unrelated_config = match sibling_hash {
            Some(sibling_hash) if !primary_config => digest(volume, config)? != Some(sibling_hash),
            _ => false,
        };
        if observed.is_some() || unrelated_config {
            return Ok(Destination::Conflict(format!(
                "{} or its sibling config is already occupied",
                path.display()
            )));
        }
        Ok(Destination::Separate(FallbackPaths {
            loader: path,
            config: sibling,
        }))
    }

    pub(super) fn check_shared_plain(
        &self,
        volume: &MountedRoot,
        boot: &Path,
        config: &Path,
    ) -> Result<(), PublishError> {
        let primary = volume.read(&self.primary)?;
        let arch = EfiImage::parse(&primary)?.architecture;
        let name = fallback_filename(arch).ok_or(PublishError::InvalidEnrollment)?;
        let fallback = boot.join("EFI/BOOT").join(name);
        if fallback == self.primary || !volume.exists(&fallback)? {
            return Ok(());
        }
        let image = volume.read(&fallback)?;
        let sibling = fallback.with_file_name("limine.conf");
        let shares = !volume.exists(&sibling)?
            || volume
                .file(&sibling)?
                .metadata()
                .ok()
                .zip(volume.file(config)?.metadata().ok())
                .is_some_and(|(a, b)| {
                    use std::os::unix::fs::MetadataExt;
                    (a.dev(), a.ino()) == (b.dev(), b.ino())
                });
        if shares
            && image
                .windows(b"++CONFIG_B2SUM_SIGNATURE++".len())
                .any(|part| part == b"++CONFIG_B2SUM_SIGNATURE++")
            && enrolled_digest(&image).ok() != Some(ZERO)
        {
            return Err(PublishError::EnrollmentRequired);
        }
        Ok(())
    }

    pub(super) fn protect_shared_config(
        &self,
        boot: &Path,
        config: &Path,
        volume: &MountedRoot,
        allow_edited: bool,
    ) -> Result<(), PublishError> {
        if !same_path(config, &boot.join("EFI/BOOT/limine.conf")) {
            return Ok(());
        }
        let primary = volume.read(&self.primary)?;
        let name = fallback_filename(EfiImage::parse(&primary)?.architecture)
            .ok_or(PublishError::InvalidEnrollment)?;
        let fallback = boot.join("EFI/BOOT").join(name);
        if same_path(&self.primary, &fallback) {
            return Ok(());
        }
        let image = match volume.read(&fallback) {
            Ok(image) => image,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        if enrolled_digest(&image).is_ok_and(|hash| hash != ZERO)
            && (!self.enabled
                || matches!(
                    self.destination(boot, config, volume, &primary, allow_edited)?,
                    Destination::Conflict(_)
                ))
        {
            return Err(PublishError::Configuration(format!(
                "{} is enrolled against the shared config {}; enable managed fallback maintenance or explicitly retire the fallback before changing the config",
                fallback.display(),
                config.display()
            )));
        }
        Ok(())
    }

    fn signer(&self) -> Result<Option<&EfiSigner>, PublishError> {
        if self.secure_boot == Some(false) && self.signer.is_none() {
            return Ok(None);
        }
        self.signer.as_ref().map(Some).ok_or_else(|| {
            PublishError::Configuration("verified EFI loader credentials are required for fallback publication on this target".into())
        })
    }

    fn replacement(&self, active: &[u8]) -> Result<Option<Vec<u8>>, PublishError> {
        let Some(source) = &self.replacement else {
            return Ok(None);
        };
        let image = super::install::read_loader_source(source)?;
        let pe = EfiImage::parse(&image)?;
        let installed = EfiImage::parse(active)?;
        if pe.architecture != installed.architecture || enrolled_digest(&image)? != ZERO {
            return Err(PublishError::InvalidEnrollment);
        }
        if image == active {
            return Ok(None);
        }
        if !pe.signed
            && installed.signed
            && equivalent_limine(active, &image)
            && let Some(signer) = self.signer()?
        {
            // Let the verifier read the exact installed bytes without writing to the ESP.
            let mut snapshot = fs::File::from(
                rustix::fs::memfd_create("limine-bootsmith-efi", rustix::fs::MemfdFlags::CLOEXEC)
                    .map_err(io::Error::from)?,
            );
            snapshot.write_all(active)?;
            let path = PathBuf::from(format!(
                "/proc/{}/fd/{}",
                std::process::id(),
                snapshot.as_raw_fd()
            ));
            if signer.verify(&path).is_ok() {
                return Ok(None);
            }
        }
        Ok(Some(image))
    }

    pub(super) fn preview(
        &self,
        boot: &Path,
        config: &Path,
        volume: &MountedRoot,
        candidate: &[u8],
        enrolled_change: Option<bool>,
        allow_edited: bool,
    ) -> Result<(u64, Option<String>), PublishError> {
        if !self.enabled && (enrolled_change.is_some() || self.replacement.is_none()) {
            return Ok((0, None));
        }
        let active = volume.read(&self.primary)?;
        let destination = if self.enabled {
            self.destination(boot, config, volume, &active, allow_edited)?
        } else {
            Destination::PrimaryOnly
        };
        if let Destination::Conflict(warning) = destination {
            return Ok((0, Some(warning)));
        }
        check_active_path(boot, &self.primary)?;
        let replacement = if enrolled_change.is_none() {
            self.replacement(&active)?
        } else {
            None
        };
        let replacing = replacement.is_some();
        if !self.enabled && !replacing {
            return Ok((0, None));
        }
        let image = replacement.unwrap_or(active);
        // An enrollment runner may produce a different, signed image. Its
        // bytes are unavailable in preview, but fallback policy still applies.
        let image_sizes_known = if enrolled_change == Some(true) {
            self.signer()?;
            false
        } else {
            let hash = if enrolled_change.is_some() {
                hash_bytes(candidate)
            } else {
                ZERO
            };
            if enrolled_digest(&image)? != hash {
                return Err(PublishError::InvalidEnrollment);
            }
            let signed = EfiImage::parse(&image)?.signed;
            self.signing_action(signed, replacing)?.is_none() || signed
        };
        let plan = self.plan_files(volume, config, candidate, destination, image)?;
        let bytes = if enrolled_change == Some(true) || plan.needs_transaction(volume)? {
            plan.extra_bytes(volume, config, candidate.len(), image_sizes_known)?
        } else {
            0
        };
        Ok((bytes, None))
    }

    fn signing_action(
        &self,
        signed: bool,
        replacing: bool,
    ) -> Result<Option<&EfiSigner>, PublishError> {
        let signer = self.signer()?;
        if signer.is_some() && !signed && !replacing {
            return Err(PublishError::Configuration(
                "the primary Limine image must be signed before installing a fallback".into(),
            ));
        }
        Ok(signer)
    }

    pub(super) fn plan<'a>(
        &'a self,
        lock: &'a LockedConfig,
        config: &[u8],
        enrolled: Option<&[u8]>,
        allow_edited: bool,
    ) -> Result<FallbackPlan<'a>, PublishError> {
        if !self.enabled && (enrolled.is_some() || self.replacement.is_none()) {
            return Ok(FallbackPlan::default());
        }
        let active = lock.volume.read(&self.primary)?;
        let destination = if self.enabled {
            self.destination(
                &lock.boot,
                &lock.config,
                &lock.volume,
                &active,
                allow_edited,
            )?
        } else {
            Destination::PrimaryOnly
        };
        if let Destination::Conflict(warning) = destination {
            return Ok(FallbackPlan {
                warning: Some(warning),
                ..FallbackPlan::default()
            });
        }
        check_active_path(&lock.boot, &self.primary)?;
        let architecture = EfiImage::parse(&active)?.architecture;
        let replacement = if enrolled.is_none() {
            self.replacement(&active)?
        } else {
            None
        };
        let replacing = replacement.is_some();
        if !self.enabled && !replacing {
            return Ok(FallbackPlan::default());
        }
        let mut image = enrolled
            .map(<[u8]>::to_vec)
            .or(replacement)
            .unwrap_or(active);
        let pe = EfiImage::parse(&image)?;
        let hash = hash_bytes(config);
        if pe.architecture != architecture
            || enrolled_digest(&image)? != enrolled.map_or(ZERO, |_| hash)
        {
            return Err(PublishError::InvalidEnrollment);
        }
        if let Some(signer) = self.signing_action(pe.signed, replacing)? {
            let draft = lock.host_draft()?;
            fs::write(draft.path(), &image)?;
            if pe.signed {
                signer.verify(draft.path())?;
            } else {
                signer.sign(draft.path())?;
                image = fs::read(draft.path())?;
            }
        }
        self.plan_files(&lock.volume, &lock.config, config, destination, image)
    }

    fn plan_files(
        &self,
        volume: &MountedRoot,
        active: &Path,
        config: &[u8],
        destination: Destination,
        image: Vec<u8>,
    ) -> Result<FallbackPlan<'_>, PublishError> {
        let mut plan = FallbackPlan {
            primary: Some((self.primary.as_path(), image.clone())),
            ..FallbackPlan::default()
        };
        if let Destination::Separate(paths) = destination {
            let owner = Ownership {
                version: 1,
                loader: volume.relative(&paths.loader)?.into(),
                config: volume.relative(&paths.config)?.into(),
                loader_hash: hash_bytes(&image),
                config_hash: hash_bytes(config),
            };
            let marker = volume.state(active.parent().unwrap()).join(OWNERSHIP);
            let owner = toml::to_string(&owner)
                .map_err(io::Error::other)?
                .into_bytes();
            if paths.config != active {
                plan.files
                    .push((Role::FallbackConfig, paths.config, config.to_vec()));
            }
            plan.files.push((Role::FallbackLoader, paths.loader, image));
            plan.files.push((Role::Ownership, marker, owner));
        }
        Ok(plan)
    }
}

pub(super) fn equivalent_limine(a: &[u8], b: &[u8]) -> bool {
    let (Ok(a), Ok(b)) = (EfiImage::parse(a), EfiImage::parse(b)) else {
        return false;
    };
    a.same_limine_content(&b)
}

pub(super) fn initial_fallback<'a>(
    policy: Option<&'a EfiFallback>,
    lock: &LockedConfig,
    config: &[u8],
    image: &[u8],
) -> Result<FallbackPlan<'a>, PublishError> {
    let Some(policy) = policy.filter(|p| p.enabled) else {
        return Ok(FallbackPlan::default());
    };
    let destination = policy.destination(&lock.boot, &lock.config, &lock.volume, image, false)?;
    if let Destination::Separate(ref paths) = destination
        && !lock.volume.exists(&paths.loader)?
        && !lock.volume.exists(&paths.config)?
        && !lock.volume.exists(&lock.state_dir().join(OWNERSHIP))?
    {
        return policy.plan_files(
            &lock.volume,
            &lock.config,
            config,
            destination,
            image.to_vec(),
        );
    }
    Ok(FallbackPlan::default())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn publish_initial(
    lock: &LockedConfig,
    observed: Option<&[u8]>,
    config: &[u8],
    primary: &Path,
    image: &[u8],
    record: &super::InstalledLoader,
    replacement: Option<Blake2bDigest>,
    mut plan: FallbackPlan<'_>,
    observer: &mut impl PublishObserver,
) -> Result<PublishReport, PublishError> {
    if record.enrolled {
        plan.files.push((
            Role::Enrolled,
            lock.state_dir().join(super::install::ENROLLED),
            record.loader.as_bytes().to_vec(),
        ));
    }
    plan.files.push((
        Role::Installed,
        lock.state_dir().join(super::install::INSTALLED),
        toml::to_string(record)
            .map_err(io::Error::other)?
            .into_bytes(),
    ));
    plan.journal_with_repair(
        lock,
        config,
        primary,
        image,
        SwitchMode {
            enrolled: record.enrolled,
            repair: Some(Repair {
                replacement,
                ..Repair::new(observed, None)
            }),
            initial: true,
        },
        observer,
    )?
    .commit(lock, Some(primary), RecoveryAction::Finish, observer)
}

pub(super) struct SwitchMode {
    pub enrolled: bool,
    pub repair: Option<Repair>,
    pub initial: bool,
}

#[derive(Default)]
pub(super) struct FallbackPlan<'a> {
    pub(super) checks: super::disk::JournalChecks,
    pub primary: Option<(&'a Path, Vec<u8>)>,
    files: Vec<(Role, PathBuf, Vec<u8>)>,
    pub warning: Option<String>,
}

impl FallbackPlan<'_> {
    pub(super) fn extra_bytes(
        &self,
        volume: &MountedRoot,
        config: &Path,
        config_size: usize,
        image_sizes_known: bool,
    ) -> io::Result<u64> {
        let mut total = 256 * 1024u64;
        let image_size = |bytes: &[u8]| if image_sizes_known { bytes.len() } else { 0 };
        let files = self
            .files
            .iter()
            .map(|(role, path, bytes)| {
                let size = if matches!(role, Role::FallbackLoader) {
                    image_size(bytes)
                } else {
                    bytes.len()
                };
                (path.as_path(), size)
            })
            .chain(
                self.primary
                    .iter()
                    .map(|(path, bytes)| (*path, image_size(bytes))),
            )
            .chain([(config, config_size)]);
        for (path, next) in files {
            let old = match volume.file(path) {
                Ok(file) => file.metadata()?.len(),
                Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
                Err(error) => return Err(error),
            };
            total = total
                .saturating_add((next as u64).saturating_mul(3))
                .saturating_add(old.saturating_mul(2));
        }
        Ok(total)
    }

    pub(super) fn needs_transaction(&self, volume: &MountedRoot) -> Result<bool, PublishError> {
        for (_, path, bytes) in &self.files {
            if digest(volume, path)? != Some(hash_bytes(bytes)) {
                return Ok(true);
            }
        }
        if let Some((path, bytes)) = &self.primary
            && digest(volume, path)? != Some(hash_bytes(bytes))
        {
            return Ok(true);
        }
        Ok(false)
    }

    fn inputs(
        &self,
        lock: &LockedConfig,
        config: &[u8],
        primary: &Path,
        image: &[u8],
    ) -> Vec<(Role, PathBuf, Vec<u8>)> {
        let mut files = self
            .files
            .iter()
            .filter(|(role, _, _)| *role < Role::PrimaryConfig)
            .cloned()
            .collect::<Vec<_>>();
        files.push((Role::PrimaryConfig, lock.config.clone(), config.to_vec()));
        files.push((Role::PrimaryLoader, primary.into(), image.to_vec()));
        files.extend(
            self.files
                .iter()
                .filter(|(role, _, _)| *role > Role::PrimaryLoader)
                .cloned(),
        );
        files
    }

    #[cfg(test)]
    pub(super) fn journal(
        &self,
        lock: &LockedConfig,
        config: &[u8],
        primary: &Path,
        image: &[u8],
        enrolled: bool,
        observer: &mut impl PublishObserver,
    ) -> Result<SwitchJournal, PublishError> {
        self.journal_with_repair(
            lock,
            config,
            primary,
            image,
            SwitchMode {
                enrolled,
                repair: None,
                initial: false,
            },
            observer,
        )
    }

    pub(super) fn journal_with_repair(
        &self,
        lock: &LockedConfig,
        config: &[u8],
        primary: &Path,
        image: &[u8],
        mode: SwitchMode,
        observer: &mut impl PublishObserver,
    ) -> Result<SwitchJournal, PublishError> {
        let SwitchMode {
            enrolled,
            repair,
            initial,
        } = mode;
        let identity = lock.journal_esp().ok_or(PublishError::RecoveryIdentity)?;
        let base = lock.state_dir().join(WORK_DIRECTORY);
        create_directories(&lock.volume, &base, observer)?;
        let parent = lock.volume.directory(&base)?;
        let directory = tempfile::Builder::new()
            .prefix("switch-")
            .tempdir_in(super::volume::descriptor_path(&parent))?;
        let working = base.join(directory.path().file_name().expect("work directory name"));
        sync_directory(&lock.volume, &base, PublishStep::DirectorySynced, observer)?;
        let mut files = Vec::new();
        for (role, destination, next) in self.inputs(lock, config, primary, image) {
            let old = match lock.volume.read(&destination) {
                Ok(bytes) => Some(bytes),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            if matches!(role, Role::PrimaryConfig)
                && let Some(repair) = &repair
                && old.as_deref().map(hash_bytes) != repair.observed
            {
                return Err(PublishError::StaleConfig);
            }
            if let Some(old) = &old {
                write_atomic(
                    &lock.volume,
                    &working.join(role.old()),
                    old,
                    None,
                    rollback_steps(),
                    observer,
                )?;
            }
            write_atomic(
                &lock.volume,
                &working.join(role.next_file()),
                &next,
                None,
                rollback_steps(),
                observer,
            )?;
            if old.as_deref() != Some(&next) {
                write_atomic(
                    &lock.volume,
                    &working.join(role.staged()),
                    &next,
                    lock.permissions(&destination)?,
                    rollback_steps(),
                    observer,
                )?;
            }
            files.push(SwitchFile {
                role,
                path: lock.volume.relative(&destination)?.into(),
                old: old.as_deref().map(hash_bytes),
                new: hash_bytes(&next),
            });
        }
        let journal = SwitchJournal {
            checks: self.checks.clone(),
            version: 4,
            format: "fallback".into(),
            identity: identity.clone(),
            enrolled,
            repair,
            initial,
            working: lock.volume.relative(&working)?.into(),
            files,
        };
        let text = toml::to_string(&journal).map_err(io::Error::other)?;
        lock.verify_volume()?;
        journal.verify(lock, Some(primary))?;
        let path = lock.journal_path();
        let [staged, named, synced] = journal_steps();
        let temp = stage_bytes(&lock.volume, &path, text.as_bytes(), None, staged, observer)?;
        lock.verify_volume()?;
        temp.rename(&lock.volume, &path, false)?;
        // Once recovery can see the journal, preserve its staging across sync failures.
        let _ = directory.keep();
        temp.sync_installed()?;
        observe(named, &path, observer)?;
        sync_directory(&lock.volume, &lock.directory, synced, observer)?;
        Ok(journal)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    FallbackConfig,
    FallbackLoader,
    PrimaryConfig,
    PrimaryLoader,
    Ownership,
    Enrolled,
    Installed,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::FallbackConfig => "fallback.conf",
            Self::FallbackLoader => "fallback.efi",
            Self::PrimaryConfig => "primary.conf",
            Self::PrimaryLoader => "primary.efi",
            Self::Ownership => "owned.toml",
            Self::Enrolled => "enrolled",
            Self::Installed => "installed.toml",
        }
    }

    fn old(self) -> String {
        format!("old-{}", self.name())
    }
    fn next_file(self) -> String {
        format!("new-{}", self.name())
    }
    fn staged(self) -> String {
        format!("stage-{}", self.name())
    }

    fn steps(self) -> [PublishStep; 3] {
        match self {
            Self::FallbackConfig => [
                PublishStep::ConfigStaged,
                PublishStep::FallbackConfigNamed,
                PublishStep::FallbackConfigSynced,
            ],
            Self::FallbackLoader => [
                PublishStep::BinaryStaged,
                PublishStep::FallbackBinaryNamed,
                PublishStep::FallbackBinarySynced,
            ],
            Self::PrimaryConfig => [
                PublishStep::ConfigStaged,
                PublishStep::ConfigNamed,
                PublishStep::ConfigSynced,
            ],
            Self::PrimaryLoader => [
                PublishStep::BinaryStaged,
                PublishStep::BinaryNamed,
                PublishStep::BinarySynced,
            ],
            Self::Ownership | Self::Enrolled | Self::Installed => journal_steps(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SwitchFile {
    role: Role,
    path: PathBuf,
    #[serde(
        default,
        with = "crate::serde_digest::optional",
        skip_serializing_if = "Option::is_none"
    )]
    old: Option<Blake2bDigest>,
    #[serde(with = "crate::serde_digest")]
    new: Blake2bDigest,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Repair {
    #[serde(
        default,
        with = "crate::serde_digest::optional",
        skip_serializing_if = "Option::is_none"
    )]
    replacement: Option<Blake2bDigest>,
    #[serde(
        default,
        with = "crate::serde_digest::optional",
        skip_serializing_if = "Option::is_none"
    )]
    observed: Option<Blake2bDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<super::enrollment::Pair>,
}

impl Repair {
    pub(super) fn new(observed: Option<&[u8]>, previous: Option<super::enrollment::Pair>) -> Self {
        Self {
            replacement: None,
            observed: observed.map(hash_bytes),
            previous,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SwitchJournal {
    pub(super) checks: super::disk::JournalChecks,
    version: u8,
    format: String,
    identity: EspIdentity,
    enrolled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repair: Option<Repair>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    initial: bool,
    working: PathBuf,
    files: Vec<SwitchFile>,
}

struct Observed<'a> {
    file: &'a SwitchFile,
    path: PathBuf,
    active: Option<Blake2bDigest>,
    staged: Option<Blake2bDigest>,
}

fn digest(volume: &MountedRoot, path: &Path) -> io::Result<Option<Blake2bDigest>> {
    match volume.file(path) {
        Ok(file) => Ok(Some(hash_reader(file)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

impl SwitchJournal {
    pub(super) fn is_enrolled(&self) -> bool {
        self.enrolled
    }

    pub(super) fn is_initial(&self) -> bool {
        self.initial
    }

    pub(super) fn installation_kind(&self) -> Result<super::PendingInstallation, PublishError> {
        let marker = self
            .files
            .iter()
            .find(|file| file.role == Role::Installed)
            .ok_or(PublishError::RecoveryIdentity)?;
        Ok(if marker.old.is_some() {
            super::PendingInstallation::Repair
        } else {
            super::PendingInstallation::First
        })
    }

    pub(super) fn check_installation_binding(
        &self,
        volume: &MountedRoot,
        config: &Path,
        binary: &Path,
        identity: &EspIdentity,
    ) -> Result<(), PublishError> {
        if self.version != 4 || !self.identity.same_volume(identity) {
            return Err(PublishError::RecoveryIdentity);
        }
        for (role, path) in [(Role::PrimaryConfig, config), (Role::PrimaryLoader, binary)] {
            let relative = volume.relative(path)?;
            if !self
                .files
                .iter()
                .any(|file| file.role == role && file.path == relative)
            {
                return Err(PublishError::RecoveryIdentity);
            }
        }
        Ok(())
    }

    pub(super) fn parse(text: &str) -> Option<Self> {
        toml::from_str::<Self>(text)
            .ok()
            .filter(|journal| journal.format == "fallback")
    }

    fn work_path(&self, lock: &LockedConfig) -> Result<PathBuf, PublishError> {
        let work = lock.boot.join(&self.working);
        if work.parent() != Some(lock.state_dir().join(WORK_DIRECTORY).as_path())
            || !work
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| generated_name(name, "switch-"))
        {
            return Err(PublishError::RecoveryIdentity);
        }
        lock.volume.relative(&work)?;
        Ok(work)
    }

    fn verify<'a>(
        &'a self,
        lock: &LockedConfig,
        binary: Option<&Path>,
    ) -> Result<Vec<Observed<'a>>, PublishError> {
        lock.verify_volume()?;
        if self.version != 4
            || !lock
                .journal_esp()
                .is_some_and(|identity| identity.same_volume(&self.identity))
        {
            return Err(PublishError::RecoveryIdentity);
        }
        let work = self.work_path(lock)?;
        lock.volume.directory(&work)?;
        let mut roles = BTreeSet::new();
        let mut paths = BTreeSet::new();
        let mut observations = Vec::new();
        let loader = self
            .files
            .iter()
            .find(|file| file.role == Role::PrimaryLoader)
            .ok_or(PublishError::InvalidEnrollment)?;
        let image = lock.volume.read(&work.join(loader.role.next_file()))?;
        let architecture = EfiImage::parse(&image)?.architecture;
        let fallback = lock
            .boot
            .join("EFI/BOOT")
            .join(fallback_filename(architecture).ok_or(PublishError::InvalidEnrollment)?);
        if self
            .files
            .windows(2)
            .any(|files| files[0].role >= files[1].role)
        {
            return Err(PublishError::InvalidEnrollment);
        }
        for file in &self.files {
            let path = lock.boot.join(&file.path);
            if !roles.insert(file.role) || !paths.insert(path.clone()) {
                return Err(PublishError::RecoveryIdentity);
            }
            let valid = match file.role {
                Role::PrimaryConfig => {
                    path == lock.config
                        && self.repair.as_ref().map_or_else(
                            || file.old.is_some(),
                            |repair| repair.observed == file.old,
                        )
                }
                Role::PrimaryLoader => {
                    (if self.initial {
                        file.old == self.repair.as_ref().and_then(|r| r.replacement)
                    } else {
                        file.old.is_some()
                    }) && binary.is_none_or(|binary| binary == path)
                        && check_active_path(&lock.boot, &path).is_ok()
                }
                Role::FallbackConfig => path == fallback.with_file_name("limine.conf"),
                Role::FallbackLoader => path == fallback,
                Role::Ownership => path == lock.state_dir().join(OWNERSHIP),
                Role::Enrolled => {
                    self.initial
                        && self.enrolled
                        && path == lock.state_dir().join(super::install::ENROLLED)
                        && file.old.is_none_or(|old| old == file.new)
                }
                Role::Installed => {
                    self.initial && path == lock.state_dir().join(super::install::INSTALLED)
                }
            };
            let active = digest(&lock.volume, &path)?;
            let staged = digest(&lock.volume, &work.join(file.role.staged()))?;
            if !valid
                || digest(&lock.volume, &work.join(file.role.old()))? != file.old
                || digest(&lock.volume, &work.join(file.role.next_file()))? != Some(file.new)
                || (staged.is_some() && staged != Some(file.new))
                || (active != file.old && active != Some(file.new))
                || (file.old.is_none() && active.is_some() && staged.is_some())
            {
                return Err(PublishError::InvalidEnrollment);
            }
            observations.push(Observed {
                file,
                path,
                active,
                staged,
            });
        }
        let main = self
            .files
            .iter()
            .find(|file| file.role == Role::PrimaryConfig)
            .ok_or(PublishError::InvalidEnrollment)?;
        let expected = if self.enrolled { main.new } else { ZERO };
        if enrolled_digest(&image)? != expected {
            return Err(PublishError::InvalidEnrollment);
        }
        if self.initial {
            let mut required =
                BTreeSet::from([Role::PrimaryConfig, Role::PrimaryLoader, Role::Installed]);
            if self.enrolled {
                required.insert(Role::Enrolled);
            }
            let binary = loader
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(PublishError::RecoveryIdentity)?;
            if roles.contains(&Role::FallbackLoader) {
                required.extend([Role::FallbackLoader, Role::FallbackConfig, Role::Ownership]);
                if self.files.iter().any(|file| match file.role {
                    Role::FallbackLoader => file.new != loader.new || file.old.is_some(),
                    Role::FallbackConfig => file.new != main.new || file.old.is_some(),
                    Role::Ownership => file.old.is_some(),
                    _ => false,
                }) {
                    return Err(PublishError::RecoveryIdentity);
                }
                let owner: Ownership =
                    toml::from_str(&lock.volume.text(&work.join(Role::Ownership.next_file()))?)
                        .map_err(io::Error::other)?;
                if owner.version != 1
                    || owner.loader_hash != loader.new
                    || owner.config_hash != main.new
                    || lock.boot.join(owner.loader) != fallback
                    || lock.boot.join(owner.config) != fallback.with_file_name("limine.conf")
                {
                    return Err(PublishError::RecoveryIdentity);
                }
            }
            if roles != required
                || !self
                    .repair
                    .as_ref()
                    .is_some_and(|repair| repair.previous.is_none())
                || !super::enrollment::valid_efi_name(binary)
                || loader.path.parent() != main.path.parent()
            {
                return Err(PublishError::RecoveryIdentity);
            }
            let installed = self
                .files
                .iter()
                .find(|file| file.role == Role::Installed)
                .expect("verified installation roles");
            let record: super::InstalledLoader =
                toml::from_str(&lock.volume.text(&work.join(Role::Installed.next_file()))?)
                    .map_err(io::Error::other)?;
            if installed.old.is_some_and(|old| old != installed.new) {
                let old: super::InstalledLoader =
                    toml::from_str(&lock.volume.text(&work.join(Role::Installed.old()))?)
                        .map_err(io::Error::other)?;
                let had_enrollment_marker = self
                    .files
                    .iter()
                    .any(|file| file.role == Role::Enrolled && file.old == Some(file.new));
                if old.loader != record.loader
                    || old.target != record.target
                    || old.enrolled
                    || !record.enrolled
                    || (!had_enrollment_marker
                        && self.repair.as_ref().is_none_or(|r| r.replacement.is_none()))
                {
                    return Err(PublishError::RecoveryIdentity);
                }
            }
            if record.loader != binary
                || record.enrolled != self.enrolled
                || !record
                    .target
                    .parse::<crate::config::semantic::BootTarget>()
                    .is_ok_and(|target| {
                        target.firmware() == crate::config::semantic::Firmware::Uefi
                            && target.loader() == architecture
                    })
                || (self.enrolled
                    && lock.volume.text(&work.join(Role::Enrolled.next_file()))? != binary)
            {
                return Err(PublishError::RecoveryIdentity);
            }
            lock.verify_volume()?;
            return Ok(observations);
        }
        let previous_image = lock.volume.read(&work.join(Role::PrimaryLoader.old()))?;
        let previous = enrolled_digest(&previous_image)?;
        if self.repair.is_none() && previous != ZERO && Some(previous) != main.old {
            return Err(PublishError::InvalidEnrollment);
        }
        let backup_loader = self
            .files
            .iter()
            .find(|file| file.role == Role::FallbackLoader);
        let backup_config = self
            .files
            .iter()
            .find(|file| file.role == Role::FallbackConfig);
        if let Some(backup_loader) = backup_loader {
            let backup = lock
                .volume
                .read(&work.join(Role::FallbackLoader.next_file()))?;
            if backup != image || backup_config.is_some_and(|config| config.new != main.new) {
                return Err(PublishError::InvalidEnrollment);
            }
            if backup_loader.old.is_some() {
                let old = lock.volume.read(&work.join(Role::FallbackLoader.old()))?;
                let old_hash = enrolled_digest(&old)?;
                let expected_old = backup_config.map_or_else(
                    || {
                        if self.repair.is_some() && self.enrolled {
                            Some(previous)
                        } else {
                            main.old
                        }
                    },
                    |config| config.old,
                );
                if old_hash != ZERO && Some(old_hash) != expected_old {
                    return Err(PublishError::InvalidEnrollment);
                }
            }
        }
        Ok(observations)
    }

    pub(super) fn commit(
        &self,
        lock: &LockedConfig,
        binary: Option<&Path>,
        action: RecoveryAction,
        observer: &mut impl PublishObserver,
    ) -> Result<PublishReport, PublishError> {
        let files = self.verify(lock, binary)?;
        let work = lock.boot.join(&self.working);
        let mut report = PublishReport::default();
        let restore = matches!(action, RecoveryAction::RestorePrevious);
        if !restore {
            self.checks.verify(lock)?;
        }
        let replacing = self.initial
            && self
                .repair
                .as_ref()
                .is_some_and(|r| r.replacement.is_some());
        if restore && self.initial && !replacing {
            return Err(PublishError::Configuration(
                "an initial installation has no previous pair; finish the pending publication"
                    .into(),
            ));
        }
        if restore && self.repair.is_some() && !replacing {
            return Err(PublishError::Configuration(
                "finish the pending repair before selecting a previous backup".into(),
            ));
        }
        let config = if restore {
            Role::PrimaryConfig.old()
        } else {
            Role::PrimaryConfig.next_file()
        };
        if !(restore && replacing) {
            let bundle = super::recovery_bundle::restoring(
                lock,
                &lock.volume.read(&work.join(config))?,
                restore,
            )?;
            report.warnings = bundle.warnings;
            report.notes = bundle.notes;
        }
        if replacing && !restore {
            let backup = lock
                .state_dir()
                .join(REPLACEMENTS)
                .join(work.file_name().unwrap());
            create_directories(&lock.volume, &backup, observer)?;
            for item in &files {
                if let Some(hash) = item.file.old {
                    let name = item.file.role.old();
                    let dest = backup.join(&name);
                    let bytes = lock.volume.read(&work.join(name))?;
                    write_atomic(
                        &lock.volume,
                        &dest,
                        &bytes,
                        None,
                        rollback_steps(),
                        observer,
                    )?;
                    if digest(&lock.volume, &dest)? != Some(hash) {
                        return Err(PublishError::InvalidEnrollment);
                    }
                    match item.file.role {
                        Role::PrimaryConfig => report.rollback_config = Some(dest),
                        Role::PrimaryLoader => report.rollback_image = Some(dest),
                        _ => {}
                    }
                }
            }
            write_atomic(
                &lock.volume,
                &backup.join("transaction.toml"),
                toml::to_string(self).map_err(io::Error::other)?.as_bytes(),
                None,
                rollback_steps(),
                observer,
            )?;
        }
        for observed in &files {
            let Observed {
                file,
                path,
                active,
                staged,
            } = observed;
            let [stage, named, synced] = file.role.steps();
            let desired = if restore { file.old } else { Some(file.new) };
            let directory = path.parent().expect("transaction file parent");
            lock.verify_volume()?;
            if digest(&lock.volume, path)? != *active {
                return Err(PublishError::StaleConfig);
            }
            let recheck = || {
                if !restore
                    && matches!(
                        file.role,
                        Role::PrimaryConfig
                            | Role::PrimaryLoader
                            | Role::FallbackConfig
                            | Role::FallbackLoader
                    )
                {
                    self.checks.verify(lock)?;
                }
                lock.verify_volume()?;
                if digest(&lock.volume, path)? != *active {
                    return Err(PublishError::StaleConfig);
                }
                Ok(())
            };
            if *active != desired {
                if let Some(desired) = desired {
                    let source = if restore {
                        file.role.old()
                    } else {
                        file.role.next_file()
                    };
                    if active.is_none() {
                        create_directories(&lock.volume, directory, observer)?;
                        let staging = work.join(file.role.staged());
                        if staged.is_none() {
                            let bytes = lock.volume.read(&work.join(source))?;
                            write_atomic(
                                &lock.volume,
                                &staging,
                                &bytes,
                                None,
                                rollback_steps(),
                                observer,
                            )?;
                        }
                        observe(stage, &staging, observer)?;
                        lock.verify_volume()?;
                        if digest(&lock.volume, &staging)? != Some(desired) {
                            return Err(PublishError::InvalidEnrollment);
                        }
                        recheck()?;
                        lock.volume.rename(&staging, path, RenameFlags::NOREPLACE)?;
                        lock.volume.file(path)?.sync_all()?;
                        observe(named, path, observer)?;
                        sync_directory(
                            &lock.volume,
                            &work,
                            PublishStep::DirectorySynced,
                            observer,
                        )?;
                    } else {
                        let bytes = lock.volume.read(&work.join(source))?;
                        super::publish::write_atomic_checked(
                            &lock.volume,
                            path,
                            &bytes,
                            lock.permissions(path)?,
                            [stage, named, synced],
                            observer,
                            recheck,
                        )?;
                    }
                } else {
                    lock.volume.unlink(path, false)?;
                    observe(named, path, observer)?;
                }
                report.config_changed |=
                    matches!(file.role, Role::PrimaryConfig | Role::FallbackConfig);
                report.binary_changed |=
                    matches!(file.role, Role::PrimaryLoader | Role::FallbackLoader);
            }
            match lock.volume.directory(directory) {
                Ok(_) => sync_directory(&lock.volume, directory, synced, observer)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound && desired.is_none() => {}
                Err(error) => return Err(error.into()),
            }
        }
        let current = |role| {
            self.files
                .iter()
                .find(|file| file.role == role)
                .expect("verified primary pair")
        };
        let main = current(Role::PrimaryConfig);
        let loader = current(Role::PrimaryLoader);
        let kept = |file: &SwitchFile| {
            if restore {
                file.new
            } else {
                file.old.expect("primary path was present")
            }
        };
        let active = |file: &SwitchFile| {
            if restore {
                file.old.expect("primary path was present")
            } else {
                file.new
            }
        };
        let old = if restore {
            Role::PrimaryConfig.next_file()
        } else {
            Role::PrimaryConfig.old()
        };
        let old_binary = if restore {
            Role::PrimaryLoader.next_file()
        } else {
            Role::PrimaryLoader.old()
        };
        if self.enrolled && !self.initial {
            let previous = match &self.repair {
                Some(repair) => repair.previous.map(|pair| (pair.config, pair.binary)),
                None => Some((kept(main), kept(loader))),
            };
            if let Some(previous) = previous
                && previous != (active(main), active(loader))
            {
                let (config, binary) = super::enrollment::record_rollback(
                    lock,
                    &lock.boot.join(&loader.path),
                    (active(main), active(loader)),
                    previous,
                    observer,
                )?;
                report.rollback_config = Some(config);
                report.rollback_image = Some(binary);
            }
            lock.commit_pair(
                super::enrollment::Pair {
                    config: active(main),
                    binary: active(loader),
                },
                observer,
            )?;
        } else if !self.enrolled && !self.initial && self.repair.is_none() {
            let previous = lock.volume.read(&work.join(old))?;
            // Aborting a switch retains the discarded candidate for inspection,
            // but does not prove that it was ever the active menu.
            let state = if restore {
                super::retention::BackupState::Staged
            } else {
                super::retention::BackupState::Committed
            };
            report.rollback_config = Some(lock.store_plain_copy(&previous, state, observer)?);
            let path = lock.state_dir().join(PREVIOUS_BINARY);
            let previous = lock.volume.read(&work.join(old_binary))?;
            write_atomic(
                &lock.volume,
                &path,
                &previous,
                None,
                rollback_steps(),
                observer,
            )?;
            report.rollback_image = Some(path);
        }
        if let Some(file) = self
            .files
            .iter()
            .find(|file| file.role == Role::FallbackConfig)
            && (restore || file.old.is_some())
        {
            let source = if restore {
                file.role.next_file()
            } else {
                file.role.old()
            };
            let previous = lock.volume.read(&work.join(source))?;
            write_atomic(
                &lock.volume,
                &lock.state_dir().join(PREVIOUS_CONFIG),
                &previous,
                None,
                rollback_steps(),
                observer,
            )?;
        }
        lock.verify_volume()?;
        lock.volume.unlink(&lock.journal_path(), false)?;
        sync_directory(
            &lock.volume,
            &lock.state_dir(),
            PublishStep::JournalCleared,
            observer,
        )?;
        lock.verify_volume()?;
        cleanup_work(&lock.volume, &work)?;
        lock.verify_volume()?;
        Ok(report)
    }
}

fn cleanup_work(volume: &MountedRoot, path: &Path) -> Result<(), PublishError> {
    let handle = volume.directory(path)?;
    for entry in fs::read_dir(super::volume::descriptor_path(&handle))? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            return Err(PublishError::InvalidPath(path.join(entry.file_name())));
        }
        volume.unlink(&path.join(entry.file_name()), false)?;
    }
    volume.unlink(path, true)?;
    volume
        .directory(path.parent().expect("work parent"))?
        .sync_all()?;
    Ok(())
}

fn generated_name(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|suffix| {
        suffix.len() == 6 && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

pub(super) fn reclaim_work(lock: &LockedConfig) -> Result<(), PublishError> {
    let base = lock.state_dir().join(WORK_DIRECTORY);
    let handle = match lock.volume.directory(&base) {
        Ok(handle) => handle,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let live = match lock.volume.text(&lock.journal_path()) {
        Ok(text) => match SwitchJournal::parse(&text) {
            Some(journal) => {
                let Ok(path) = journal.work_path(lock) else {
                    return Ok(());
                };
                Some(path)
            }
            None => return Ok(()),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let names = [
        Role::FallbackConfig,
        Role::FallbackLoader,
        Role::PrimaryConfig,
        Role::PrimaryLoader,
        Role::Ownership,
        Role::Enrolled,
        Role::Installed,
    ]
    .into_iter()
    .flat_map(|role| [role.old(), role.next_file(), role.staged()])
    .collect::<BTreeSet<_>>();
    for entry in fs::read_dir(super::volume::descriptor_path(&handle))? {
        let entry = entry?;
        let path = base.join(entry.file_name());
        if live.as_deref().is_some_and(|live| same_path(live, &path))
            || !entry.file_type()?.is_dir()
            || !entry
                .file_name()
                .to_str()
                .is_some_and(|name| generated_name(name, "switch-"))
        {
            continue;
        }
        let work = lock.volume.directory(&path)?;
        let mut owned = true;
        for file in fs::read_dir(super::volume::descriptor_path(&work))? {
            let file = file?;
            if !file.file_type()?.is_file()
                || !file
                    .file_name()
                    .to_str()
                    .is_some_and(|name| names.contains(name) || generated_name(name, ".tmp"))
            {
                owned = false;
                break;
            }
        }
        if owned {
            lock.verify_volume()?;
            // Make the observed journal state durable before releasing its old staging.
            lock.volume.directory(&lock.state_dir())?.sync_all()?;
            cleanup_work(&lock.volume, &path)?;
        }
    }
    Ok(())
}

pub(super) enum OwnedFallback {
    Absent,
    Verified { config: PathBuf, binary: PathBuf },
    Mismatch(String),
}

pub(super) fn owned_paths(
    volume: &MountedRoot,
    boot: &Path,
    directory: &Path,
) -> Result<OwnedFallback, PublishError> {
    let path = volume.state(directory).join(OWNERSHIP);
    if !volume.exists(&path)? {
        return Ok(OwnedFallback::Absent);
    }
    let owned: Ownership = toml::from_str(&volume.text(&path)?).map_err(io::Error::other)?;
    let binary = boot.join(owned.loader);
    let config = boot.join(owned.config);
    if owned.version != 1
        || digest(volume, &binary)? != Some(owned.loader_hash)
        || digest(volume, &config)? != Some(owned.config_hash)
    {
        return Ok(OwnedFallback::Mismatch(format!(
            "{} no longer matches the managed fallback record",
            binary.display()
        )));
    }
    Ok(OwnedFallback::Verified { config, binary })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Document;
    use crate::deployment::{DeploymentContext, PublicationMode};

    fn image(config: Blake2bDigest) -> Vec<u8> {
        let mut bytes = vec![0; 320];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[84..86].copy_from_slice(&240u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[156..158].copy_from_slice(&10u16.to_le_bytes());
        bytes.extend(format!("++CONFIG_B2SUM_SIGNATURE++{config}").as_bytes());
        bytes
    }

    fn fixture() -> (tempfile::TempDir, LockedConfig, EfiFallback) {
        let boot = tempfile::tempdir().unwrap();
        let directory = boot.path().join("EFI/limine");
        fs::create_dir_all(&directory).unwrap();
        let config = directory.join("limine.conf");
        let primary = directory.join("limine_x64.efi");
        fs::write(&config, b"# old\n").unwrap();
        fs::write(&primary, image(ZERO)).unwrap();
        let mut lock = LockedConfig::acquire(boot.path(), &config).unwrap();
        lock.volume.set_test_identity(EspIdentity {
            filesystem_uuid: "TEST".into(),
            partition_uuid: None,
        });
        let policy = EfiFallback {
            primary,
            enabled: true,
            secure_boot: Some(false),
            signer: None,
            replacement: None,
        };
        (boot, lock, policy)
    }

    #[test]
    fn replacement_recovers_at_every_observed_publication_boundary() {
        for restore in [true, false] {
            for stop in 1..=256 {
                let (_boot, lock, policy) = fixture();
                let original = image(ZERO);
                let mut next = original.clone();
                next.push(1);
                let record = super::super::InstalledLoader {
                    loader: "limine_x64.efi".into(),
                    target: "UEFI/x86-64/x86-64".into(),
                    enrolled: false,
                };
                let mut index = 0;
                let mut fail = |_: PublishStep, _: &Path| {
                    index += 1;
                    if index == stop {
                        Err(io::Error::other("interrupt"))
                    } else {
                        Ok(())
                    }
                };
                let result = publish_initial(
                    &lock,
                    Some(b"# old\n"),
                    b"# new",
                    &policy.primary,
                    &next,
                    &record,
                    Some(hash_bytes(&original)),
                    initial_fallback(Some(&policy), &lock, b"# new", &next).unwrap(),
                    &mut fail,
                );
                if result.is_ok() {
                    assert!(index < stop);
                    break;
                }
                assert_eq!(index, stop);
                let pending = lock.journal_path().exists();
                if pending {
                    lock.recover_enrollment_for(
                        &policy.primary,
                        if restore {
                            RecoveryAction::RestorePrevious
                        } else {
                            RecoveryAction::Finish
                        },
                        &mut NoObserver,
                    )
                    .unwrap()
                    .unwrap();
                }
                let committed = lock.installed_loader().unwrap().is_some();
                if pending {
                    assert_eq!(committed, !restore)
                }
                assert_eq!(
                    fs::read(&policy.primary).unwrap(),
                    if committed { next } else { original }
                );
                assert_eq!(
                    fs::read(lock.config_path()).unwrap(),
                    if committed {
                        b"# new".as_slice()
                    } else {
                        b"# old\n".as_slice()
                    }
                );
                assert_eq!(lock.boot.join("EFI/BOOT/BOOTX64.EFI").is_file(), committed);
                assert!(!lock.journal_path().exists());
                assert!(stop < 256);
            }
        }
    }

    #[test]
    fn replacement_restores_presence_and_bytes_or_keeps_durable_backups() {
        for old in [None, Some(b"invalid menu\xff".as_slice())] {
            for restore in [true, false] {
                let (_boot, lock, policy) = fixture();
                if let Some(bytes) = old {
                    fs::write(lock.config_path(), bytes).unwrap()
                } else {
                    fs::remove_file(lock.config_path()).unwrap()
                }
                let original = image(ZERO);
                let mut next = original.clone();
                next.push(1);
                let record = super::super::InstalledLoader {
                    loader: "limine_x64.efi".into(),
                    target: "UEFI/x86-64/x86-64".into(),
                    enrolled: false,
                };
                let mut fail = |step, _: &Path| {
                    if step == PublishStep::ConfigNamed {
                        Err(io::Error::other("stop"))
                    } else {
                        Ok(())
                    }
                };
                assert!(
                    publish_initial(
                        &lock,
                        old,
                        b"# new",
                        &policy.primary,
                        &next,
                        &record,
                        Some(hash_bytes(&original)),
                        initial_fallback(Some(&policy), &lock, b"# new", &next).unwrap(),
                        &mut fail
                    )
                    .is_err()
                );
                assert_eq!(fs::read(lock.config_path()).unwrap(), b"# new");
                let report = lock
                    .recover_enrollment_for(
                        &policy.primary,
                        if restore {
                            RecoveryAction::RestorePrevious
                        } else {
                            RecoveryAction::Finish
                        },
                        &mut NoObserver,
                    )
                    .unwrap()
                    .unwrap();
                assert_eq!(lock.boot.join("EFI/BOOT/BOOTX64.EFI").is_file(), !restore);
                if restore {
                    assert_eq!(fs::read(&policy.primary).unwrap(), original);
                    assert_eq!(fs::read(lock.config_path()).ok().as_deref(), old);
                    assert!(lock.installed_loader().unwrap().is_none());
                } else {
                    assert_eq!(fs::read(&policy.primary).unwrap(), next);
                    assert_eq!(fs::read(report.rollback_image.unwrap()).unwrap(), original);
                    assert_eq!(
                        report
                            .rollback_config
                            .map(|p| fs::read(p).unwrap())
                            .as_deref(),
                        old
                    );
                }
            }
        }
    }

    #[test]
    fn pending_switch_remembers_ownership_after_the_marker_is_visible() {
        use super::super::PendingInstallation;
        for kind in [PendingInstallation::First, PendingInstallation::Repair] {
            let (_boot, lock, policy) = fixture();
            fs::remove_file(lock.config_path()).unwrap();
            fs::remove_file(&policy.primary).unwrap();
            let marker = lock.state_dir().join(super::super::install::INSTALLED);
            let record = super::super::InstalledLoader {
                loader: "limine_x64.efi".into(),
                target: "UEFI/x86-64/x86-64".into(),
                enrolled: false,
            };
            if kind == PendingInstallation::Repair {
                fs::write(&marker, toml::to_string(&record).unwrap()).unwrap();
            }
            let mut interrupt = |step, path: &Path| -> io::Result<()> {
                if (step == PublishStep::JournalNamed && path == marker)
                    || (kind == PendingInstallation::Repair && step == PublishStep::BinaryNamed)
                {
                    return Err(io::Error::other("interrupted with visible marker"));
                }
                Ok(())
            };
            assert!(
                publish_initial(
                    &lock,
                    None,
                    b"# menu\n",
                    &policy.primary,
                    &image(ZERO),
                    &record,
                    None,
                    FallbackPlan::default(),
                    &mut interrupt
                )
                .is_err()
            );
            assert!(lock.installed_loader().unwrap().is_some());
            let journal =
                SwitchJournal::parse(&lock.volume.text(&lock.journal_path()).unwrap()).unwrap();
            assert_eq!(journal.installation_kind().unwrap(), kind);
            lock.recover_initial_installation(&policy.primary, &mut NoObserver)
                .unwrap()
                .unwrap();
        }
    }

    #[test]
    fn initial_installation_resumes_without_a_previous_loader_or_touching_the_shared_fallback() {
        for enrolled in [false, true] {
            let (boot, lock, policy) = fixture();
            fs::remove_file(lock.config_path()).unwrap();
            fs::remove_file(&policy.primary).unwrap();
            let other = boot.path().join("EFI/BOOT/BOOTX64.EFI");
            fs::create_dir_all(other.parent().unwrap()).unwrap();
            fs::write(&other, b"other loader").unwrap();
            let record = super::super::InstalledLoader {
                loader: "limine_x64.efi".into(),
                target: "UEFI/x86-64/x86-64".into(),
                enrolled,
            };
            let config = b"# first installation\n";
            let efi = image(if enrolled { hash_bytes(config) } else { ZERO });
            let mut fail = |step, _: &Path| -> io::Result<()> {
                if step == PublishStep::ConfigNamed {
                    return Err(io::Error::other("interrupted after publishing the menu"));
                }
                Ok(())
            };
            assert!(
                publish_initial(
                    &lock,
                    None,
                    config,
                    &policy.primary,
                    &efi,
                    &record,
                    None,
                    FallbackPlan::default(),
                    &mut fail,
                )
                .is_err()
            );
            assert_eq!(fs::read(lock.config_path()).unwrap(), config);
            assert!(!policy.primary.exists());
            assert!(
                lock.recover_enrollment_for(
                    &policy.primary,
                    RecoveryAction::RestorePrevious,
                    &mut NoObserver,
                )
                .is_err()
            );

            let journal =
                SwitchJournal::parse(&lock.volume.text(&lock.journal_path()).unwrap()).unwrap();
            let identity = lock.journal_esp().unwrap();
            journal
                .check_installation_binding(
                    &lock.volume,
                    lock.config_path(),
                    &policy.primary,
                    identity,
                )
                .unwrap();
            assert!(
                journal
                    .check_installation_binding(&lock.volume, lock.config_path(), &other, identity)
                    .is_err()
            );
            lock.recover_initial_installation(&policy.primary, &mut NoObserver)
                .unwrap()
                .unwrap();
            assert_eq!(fs::read(&policy.primary).unwrap(), efi);
            assert_eq!(fs::read(other).unwrap(), b"other loader");
            let directory = lock.state_dir();
            assert!(directory.join(super::super::install::INSTALLED).exists());
            assert_eq!(lock.installed_loader().unwrap().unwrap().enrolled, enrolled);
            assert_eq!(
                directory.join(super::super::install::ENROLLED).exists(),
                enrolled
            );
            assert!(!lock.journal_path().exists());
        }
    }

    #[test]
    fn installing_or_repairing_the_loader_refuses_an_occupied_directory() {
        use crate::config::semantic::ValidationScope;
        use crate::deployment::{
            BootMedium, DiskCoordinate, DiskResolver, Installation, LocalVolume,
        };

        let (boot, lock, mut policy) = fixture();
        let image_source = boot.path().join("packaged.efi");
        fs::write(&image_source, image(ZERO)).unwrap();
        let target = "UEFI/x86-64/x86-64".parse().unwrap();
        let scope = ValidationScope::Single(target);
        let partition = DiskCoordinate::new(false, 1, 1).unwrap();
        let mut resolver = DiskResolver::new();
        resolver
            .add_target(
                target,
                BootMedium::Disk {
                    boot: partition,
                    config: partition,
                },
                [LocalVolume::new(partition, boot.path()).unwrap()],
            )
            .unwrap();
        let context = DeploymentContext {
            scope: &scope,
            resolver: &resolver,
        };
        let menu = Document::parse("# first install\n").unwrap();
        let install = || Installation {
            replacement: None,
            binary: &policy.primary,
            source: &image_source,
            runner: None,
        };

        assert!(
            lock.install_loader(
                install(),
                None,
                &menu,
                Default::default(),
                context,
                1,
                &mut NoObserver
            )
            .is_err()
        );
        fs::remove_file(&policy.primary).unwrap();
        assert!(
            lock.install_loader(
                install(),
                None,
                &menu,
                Default::default(),
                context,
                1,
                &mut NoObserver
            )
            .is_err()
        );
        fs::remove_file(lock.config_path()).unwrap();

        let foreign = policy.primary.with_file_name("other.efi");
        fs::write(&foreign, b"unrelated loader").unwrap();
        assert!(
            lock.install_loader(
                install(),
                None,
                &menu,
                Default::default(),
                context,
                1,
                &mut NoObserver
            )
            .is_err()
        );
        assert_eq!(fs::read(&foreign).unwrap(), b"unrelated loader");
        fs::remove_file(&foreign).unwrap();

        fs::remove_file(&image_source).unwrap();
        let error = lock
            .install_loader(
                install(),
                None,
                &menu,
                Default::default(),
                context,
                1,
                &mut NoObserver,
            )
            .unwrap_err();
        assert!(error.to_string().contains(image_source.to_str().unwrap()));
        fs::write(&image_source, image(ZERO)).unwrap();
        lock.install_loader(
            install(),
            None,
            &menu,
            Default::default(),
            context,
            1,
            &mut NoObserver,
        )
        .unwrap();
        let other = boot.path().join("EFI/BOOT/BOOTX64.EFI");
        fs::create_dir_all(other.parent().unwrap()).unwrap();
        fs::write(&other, b"other loader").unwrap();
        let mut newer = image(ZERO);
        newer.extend_from_slice(b"new packaged image");
        fs::write(&image_source, &newer).unwrap();
        policy.enabled = false;
        policy.replacement = Some(image_source.clone());
        let observed = lock.config_bytes().unwrap().unwrap();
        let plan = policy.plan(&lock, &observed, None, false).unwrap();
        let (primary, bytes) = plan.primary.as_ref().unwrap();
        plan.journal(&lock, &observed, primary, bytes, false, &mut NoObserver)
            .unwrap()
            .commit(
                &lock,
                Some(primary),
                RecoveryAction::Finish,
                &mut NoObserver,
            )
            .unwrap();
        assert_eq!(fs::read(&policy.primary).unwrap(), newer);
        assert_eq!(fs::read(&other).unwrap(), b"other loader");
        assert!(lock.state_dir().join(PREVIOUS_BINARY).is_file());

        fs::remove_file(&policy.primary).unwrap();
        let preview = |install: Installation<'_>| {
            install
                .preview(
                    &lock.volume,
                    boot.path(),
                    lock.config_path(),
                    context,
                    &menu,
                    &[],
                )
                .unwrap()
        };
        let initial = preview(install());
        let large_menu = vec![b' '; 512 * 1024];
        fs::write(lock.config_path(), &large_menu).unwrap();
        assert_eq!(
            preview(install()) - initial,
            (large_menu.len() - observed.len()) as u64
        );
        fs::write(lock.config_path(), &observed).unwrap();
        lock.install_loader(
            install(),
            Some(&observed),
            &menu,
            Default::default(),
            context,
            1,
            &mut NoObserver,
        )
        .unwrap();
        assert_eq!(fs::read(&policy.primary).unwrap(), newer);
        assert_eq!(lock.config_bytes().unwrap().unwrap(), observed);

        // A later enrollment can leave an older ownership record behind.
        fs::remove_file(&policy.primary).unwrap();
        let directory = lock.state_dir();
        let marker = directory.join(super::super::install::ENROLLED);
        fs::write(&marker, b"unrelated.efi").unwrap();
        assert!(lock.installed_loader().is_err());
        fs::write(&marker, b"limine_x64.efi").unwrap();
        let record = lock.installed_loader().unwrap().unwrap();
        assert!(record.enrolled);
        assert!(
            install()
                .preview(
                    &lock.volume,
                    boot.path(),
                    lock.config_path(),
                    context,
                    &menu,
                    &[]
                )
                .is_err()
        );
        struct PreviewSigner;
        impl crate::deployment::EnrollmentRunner for PreviewSigner {
            fn prepare(&mut self, _: &Path, _: Blake2bDigest) -> io::Result<()> {
                panic!("preview must not sign")
            }
        }
        preview(Installation {
            runner: Some(&mut PreviewSigner),
            ..install()
        });
        let rebuilt = image(hash_bytes(&observed));
        publish_initial(
            &lock,
            Some(&observed),
            &observed,
            &policy.primary,
            &rebuilt,
            &record,
            None,
            FallbackPlan::default(),
            &mut NoObserver,
        )
        .unwrap();
        let record: super::super::InstalledLoader = toml::from_str(
            &fs::read_to_string(directory.join(super::super::install::INSTALLED)).unwrap(),
        )
        .unwrap();
        assert!(record.enrolled);
        assert_eq!(
            enrolled_digest(&fs::read(&policy.primary).unwrap()).unwrap(),
            hash_bytes(&observed)
        );
    }

    #[test]
    fn staged_fallback_switch_uses_the_verified_destination_identity() {
        use rustix::fs::{AtFlags, CWD, StatxFlags, statx};

        let (boot, lock, policy) = fixture();
        let config = lock.config_path().to_owned();
        drop(lock);
        let identity = EspIdentity {
            filesystem_uuid: "ABCD-1234".into(),
            partition_uuid: Some("4c83662e-222b-4990-b333-888800001111".into()),
        };
        let mount = statx(CWD, boot.path(), AtFlags::empty(), StatxFlags::MNT_ID).unwrap();
        let lock = LockedConfig::acquire_recovery_overlay(
            boot.path(),
            &config,
            mount.stx_mnt_id,
            identity.clone(),
        )
        .unwrap();
        let next = b"# snapshot\n";
        let plan = policy.plan(&lock, next, None, false).unwrap();
        let journal = plan
            .journal(
                &lock,
                next,
                &policy.primary,
                &image(ZERO),
                false,
                &mut NoObserver,
            )
            .unwrap();
        assert_eq!(journal.identity, identity);
        journal
            .commit(
                &lock,
                Some(&policy.primary),
                RecoveryAction::Finish,
                &mut NoObserver,
            )
            .unwrap();
        assert_eq!(
            fs::read(boot.path().join("EFI/BOOT/limine.conf")).unwrap(),
            next
        );
        assert!(!lock.journal_path().exists());
    }

    #[test]
    fn fallback_rechecks_dependencies_at_staging_and_recovery() {
        use crate::config::semantic::ValidationScope;
        use crate::deployment::ArtifactResolver;
        use crate::deployment::{BootMedium, DiskCoordinate, DiskResolver, LocalVolume};

        let (boot, lock, policy) = fixture();
        let candidate = Document::parse(&format!(
            "/Linux\nprotocol: linux\npath: boot():/linux#{}\n",
            hash_bytes(b"good")
        ))
        .unwrap();
        let before = lock.read().unwrap();
        let target = "UEFI/x86-64/x86-64".parse().unwrap();
        let scope = ValidationScope::Single(target);
        let coord = DiskCoordinate::new(false, 1, 1).unwrap();
        let mut resolver = DiskResolver::new();
        resolver
            .add_target(
                target,
                BootMedium::Disk {
                    boot: coord,
                    config: coord,
                },
                [LocalVolume::new(coord, boot.path()).unwrap()],
            )
            .unwrap();

        resolver.set_fallback(policy);
        let kernel = boot.path().join("linux");
        fs::write(&kernel, "good").unwrap();
        let context = DeploymentContext {
            scope: &scope,
            resolver: &resolver,
        };
        let lock = lock.with_recovery_context(context);
        let view = candidate.semantic(target).unwrap();
        let file = view.files().next().unwrap();
        let binding = resolver
            .bind(target, file.checksum_target().unwrap())
            .unwrap();
        let mut dependencies = crate::deployment::DigestDependencies::default();
        dependencies
            .retain_digest(target, file.detach().unwrap(), binding, hash_bytes(b"good"))
            .unwrap();
        let result = lock
            .prepare(PublicationRequest {
                before: &before,
                candidate: &candidate,
                artifacts: &[],
                mode: PublicationMode::Plain,
                context: Some(context),
                minimum_free_bytes: 0,
                generation: None,
            })
            .unwrap()
            .with_dependencies(dependencies)
            .apply(&mut |step, _: &Path| {
                if step == PublishStep::ConfigStaged {
                    fs::write(&kernel, "bad")?;
                }
                Ok(())
            });
        assert!(
            matches!(result, Err(PublishError::Collision(_))),
            "{:?}",
            result.err()
        );
        assert_eq!(fs::read(lock.config_path()).unwrap(), b"# old\n");
        assert!(!boot.path().join("EFI/BOOT/limine.conf").exists());
        assert!(matches!(
            lock.finish_pending(&PublicationMode::Plain, &mut NoObserver),
            Err(PublishError::Collision(_))
        ));
        fs::write(&kernel, "good").unwrap();
        lock.finish_pending(&PublicationMode::Plain, &mut NoObserver)
            .unwrap()
            .unwrap();
        assert_eq!(
            fs::read_to_string(lock.config_path()).unwrap(),
            candidate.to_string()
        );
    }

    #[test]
    fn fallback_preview_validates_credentials_and_accounts_for_install_space() {
        use crate::config::semantic::ValidationScope;
        use crate::deployment::{BootMedium, DiskCoordinate, DiskResolver, LocalVolume};

        let (boot, lock, mut policy) = fixture();
        let candidate = Document::parse("# next\n").unwrap();
        let before = lock.read().unwrap();
        let target = "UEFI/x86-64/x86-64".parse().unwrap();
        let scope = ValidationScope::Single(target);
        let coord = DiskCoordinate::new(false, 1, 1).unwrap();
        let mut resolver = DiskResolver::new();
        resolver
            .add_target(
                target,
                BootMedium::Disk {
                    boot: coord,
                    config: coord,
                },
                [LocalVolume::new(coord, boot.path()).unwrap()],
            )
            .unwrap();
        let request = |resolver, minimum_free_bytes| PublicationRequest {
            before: &before,
            candidate: &candidate,
            artifacts: &[],
            mode: PublicationMode::Plain,
            context: Some(DeploymentContext {
                scope: &scope,
                resolver,
            }),
            minimum_free_bytes,
            generation: None,
        };

        policy.secure_boot = None;
        resolver.set_fallback(policy.clone());
        let config = lock.config_path();
        let error =
            preview_publication_status(boot.path(), config, &request(&resolver, 0)).unwrap_err();
        assert!(error.to_string().contains("credentials are required"));
        let error = lock
            .prepare(request(&resolver, 0))
            .unwrap()
            .apply(&mut NoObserver)
            .err()
            .unwrap();
        assert!(error.to_string().contains("credentials are required"));

        policy.secure_boot = Some(false);
        let mut signed_policy = policy;
        signed_policy.signer = Some(EfiSigner {
            key: "unused.key".into(),
            certificate: "unused.crt".into(),
        });
        let mut signed = resolver.clone();
        signed.set_fallback(signed_policy.clone());
        let error =
            preview_publication_status(boot.path(), config, &request(&signed, 0)).unwrap_err();
        assert!(error.to_string().contains("must be signed"));
        signed_policy.signer = None;
        let mut unsigned = resolver.clone();
        unsigned.set_fallback(signed_policy);
        let error = preview_publication_status(boot.path(), config, &request(&unsigned, u64::MAX))
            .unwrap_err();
        assert!(matches!(error, PublishError::InsufficientSpace { .. }));
        assert!(
            preview_publication_status(boot.path(), config, &request(&unsigned, 0))
                .unwrap()
                .0
        );
        assert!(fs::read(config).unwrap().starts_with(b"# old"));
        assert!(!boot.path().join("EFI/BOOT").exists());
    }

    #[test]
    fn pre_journal_staging_failure_leaves_no_work_directory() {
        for failure in [PublishStep::RollbackStaged, PublishStep::JournalStaged] {
            let (_boot, lock, policy) = fixture();
            let next = b"# new\n";
            let plan = policy.plan(&lock, next, None, false).unwrap();
            let result = plan.journal(
                &lock,
                next,
                &policy.primary,
                &image(ZERO),
                false,
                &mut |step, _: &Path| {
                    if step == failure {
                        return Err(io::Error::from(io::ErrorKind::StorageFull));
                    }
                    Ok(())
                },
            );
            assert!(
                matches!(result, Err(PublishError::Step { error, .. }) if error.kind() == io::ErrorKind::StorageFull)
            );
            assert!(!lock.journal_path().exists());
            assert_eq!(
                fs::read_dir(lock.state_dir().join(WORK_DIRECTORY))
                    .unwrap()
                    .count(),
                0
            );
            assert_eq!(lock.volume.read(&lock.config).unwrap(), b"# old\n");
        }
    }

    #[test]
    fn writer_reclaims_interrupted_work_beside_live_journals_and_foreign_paths() {
        for failure in [PublishStep::JournalNamed, PublishStep::JournalCleared] {
            let (boot, lock, policy) = fixture();
            let next = b"# new\n";
            let plan = policy.plan(&lock, next, None, false).unwrap();
            let mut observer = |step, _: &Path| {
                if step == failure {
                    return Err(io::Error::other("interrupted"));
                }
                Ok(())
            };
            let result = plan
                .journal(
                    &lock,
                    next,
                    &policy.primary,
                    &image(ZERO),
                    false,
                    &mut observer,
                )
                .and_then(|journal| {
                    journal.commit(
                        &lock,
                        Some(&policy.primary),
                        RecoveryAction::Finish,
                        &mut observer,
                    )
                });
            assert!(result.is_err());
            let base = lock.state_dir().join(WORK_DIRECTORY);
            let work = fs::read_dir(&base).unwrap().next().unwrap().unwrap().path();
            let orphan = base.join("switch-ABC123");
            fs::create_dir(&orphan).unwrap();
            fs::write(orphan.join(Role::PrimaryConfig.next_file()), b"orphan").unwrap();
            let unrelated = [base.join("foreign"), base.join("switch-KEEP42")];
            for path in &unrelated {
                fs::create_dir(path).unwrap();
                fs::write(path.join("user-data"), b"keep").unwrap();
            }
            let config = lock.config.clone();
            drop(lock);
            let mut lock = LockedConfig::acquire(boot.path(), &config).unwrap();
            let live = failure == PublishStep::JournalNamed;
            assert_eq!(work.exists(), live);
            assert_eq!(lock.journal_path().exists(), live);
            assert!(!orphan.exists());
            for path in unrelated {
                assert_eq!(fs::read(path.join("user-data")).unwrap(), b"keep");
            }
            if live {
                lock.volume.set_test_identity(EspIdentity {
                    filesystem_uuid: "TEST".into(),
                    partition_uuid: None,
                });
                lock.recover_enrollment_for(
                    &policy.primary,
                    RecoveryAction::Finish,
                    &mut NoObserver,
                )
                .unwrap()
                .unwrap();
            }
            assert_eq!(lock.volume.read(&config).unwrap(), next);
        }
    }

    fn record_owner(lock: &LockedConfig, config: &Path, binary: &Path) {
        let marker = lock.state_dir().join(OWNERSHIP);
        let owner = Ownership {
            version: 1,
            loader: lock.volume.relative(binary).unwrap().into(),
            config: lock.volume.relative(config).unwrap().into(),
            loader_hash: digest(&lock.volume, binary).unwrap().unwrap(),
            config_hash: digest(&lock.volume, config).unwrap().unwrap(),
        };
        fs::write(marker, toml::to_string(&owner).unwrap()).unwrap();
    }

    #[test]
    fn disabling_fallback_cannot_stale_a_shared_enrolled_loader() {
        use super::super::{
            BootMedium, DiskCoordinate, DiskResolver, EnrollmentRunner, LocalVolume,
        };
        use crate::config::semantic::ValidationScope;

        struct UnusedSigner;
        impl EnrollmentRunner for UnusedSigner {
            fn prepare(&mut self, _: &Path, _: Blake2bDigest) -> io::Result<()> {
                panic!("refuse before invoking enrollment")
            }
        }

        let boot = tempfile::tempdir().unwrap();
        let directory = boot.path().join("EFI/BOOT");
        fs::create_dir_all(&directory).unwrap();
        let config = directory.join("limine.conf");
        let binary = directory.join("limine_x64.efi");
        let backup = directory.join("BOOTX64.EFI");
        let before = b"# old\n";
        let after = b"# new\n";
        let old_image = image(hash_bytes(before));
        let next_image = image(hash_bytes(after));
        fs::write(&config, before).unwrap();
        fs::write(&binary, &old_image).unwrap();
        fs::write(&backup, &old_image).unwrap();
        let mut lock = LockedConfig::acquire(boot.path(), &config).unwrap();
        record_owner(&lock, &config, &backup);
        let mut policy = EfiFallback {
            primary: binary.clone(),
            enabled: false,
            secure_boot: Some(false),
            signer: None,
            replacement: None,
        };
        let target = "UEFI/x86-64/x86-64".parse().unwrap();
        let scope = ValidationScope::Single(target);
        let mut resolver = DiskResolver::new();
        let coordinate = DiskCoordinate::new(false, 1, 1).unwrap();
        resolver
            .add_target(
                target,
                BootMedium::Disk {
                    boot: coordinate,
                    config: coordinate,
                },
                [LocalVolume::new(coordinate, boot.path()).unwrap()],
            )
            .unwrap();
        resolver.set_fallback(policy.clone());
        let current = lock.read().unwrap();
        let candidate = Document::parse(std::str::from_utf8(after).unwrap()).unwrap();
        let request = |runner| PublicationRequest {
            before: &current,
            candidate: &candidate,
            artifacts: &[],
            context: Some(DeploymentContext {
                scope: &scope,
                resolver: &resolver,
            }),
            mode: PublicationMode::Enrolled {
                binary: &binary,
                runner,
            },
            minimum_free_bytes: 0,
            generation: None,
        };
        let (mut preview_signer, mut apply_signer) = (UnusedSigner, UnusedSigner);
        let preview =
            preview_publication(boot.path(), &config, &request(&mut preview_signer)).unwrap_err();
        let apply = lock
            .prepare(request(&mut apply_signer))
            .unwrap()
            .apply(&mut NoObserver);
        assert!(preview.to_string().contains("retire the fallback"));
        assert!(matches!(apply, Err(error) if error.to_string().contains("retire the fallback")));
        assert_eq!(fs::read(&config).unwrap(), before);
        for loader in [&binary, &backup] {
            assert_eq!(fs::read(loader).unwrap(), old_image);
        }

        policy.enabled = true;
        lock.volume.set_test_identity(EspIdentity {
            filesystem_uuid: "TEST".into(),
            partition_uuid: None,
        });
        let name = binary.file_name().unwrap().to_str().unwrap();
        lock.store_test_pair(name, before, &old_image, after, &next_image);
        let plan = policy.plan(&lock, after, Some(&next_image), false).unwrap();
        plan.journal(&lock, after, &binary, &next_image, true, &mut NoObserver)
            .unwrap()
            .commit(
                &lock,
                Some(&binary),
                RecoveryAction::Finish,
                &mut NoObserver,
            )
            .unwrap();
        assert_eq!(fs::read(&config).unwrap(), after);
        for loader in [&binary, &backup] {
            let bytes = fs::read(loader).unwrap();
            assert_eq!(bytes, next_image);
            assert_eq!(enrolled_digest(&bytes).unwrap(), hash_bytes(after));
        }
    }

    #[test]
    fn formatting_preserves_the_loader_and_recovers_the_managed_fallback() {
        use crate::config::semantic::ValidationScope;
        use crate::deployment::{
            BootMedium, DiskCoordinate, DiskResolver, EnrollmentRunner, LocalVolume, PublishStep,
        };

        struct Enroll;
        impl EnrollmentRunner for Enroll {
            fn prepare(&mut self, path: &Path, hash: Blake2bDigest) -> io::Result<()> {
                assert_eq!(fs::read(path)?, image(hash_bytes(b"timeout:5\n")));
                fs::write(path, image(hash))
            }
        }

        for stop in [
            PublishStep::ConfigNamed,
            PublishStep::BinaryNamed,
            PublishStep::FallbackBinaryNamed,
        ] {
            let (boot, lock, mut policy) = fixture();
            use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
            let identity = lock.volume.expected().unwrap().clone();
            let config = lock.config.clone();
            drop(lock);
            let mount = statx(CWD, boot.path(), AtFlags::empty(), StatxFlags::MNT_ID).unwrap();
            let lock = LockedConfig::acquire_recovery_overlay(
                boot.path(),
                &config,
                mount.stx_mnt_id,
                identity,
            )
            .unwrap();
            let original = b"timeout:5\n";
            let primary = policy.primary.clone();
            let fallback = boot.path().join("EFI/BOOT/BOOTX64.EFI");
            fs::create_dir_all(fallback.parent().unwrap()).unwrap();
            let sibling = fallback.with_file_name("limine.conf");
            for path in [&sibling, &lock.config] {
                fs::write(path, original).unwrap();
            }
            for path in [&primary, &fallback] {
                fs::write(path, image(hash_bytes(original))).unwrap();
            }
            record_owner(&lock, &sibling, &fallback);
            let package = boot.path().join("packaged.efi");
            fs::write(&package, [image(ZERO), b"newer".to_vec()].concat()).unwrap();
            policy.replacement = Some(package);
            let target = "UEFI/x86-64/x86-64".parse().unwrap();
            let scope = ValidationScope::Single(target);
            let mut resolver = DiskResolver::new();
            let disk = DiskCoordinate::new(false, 1, 1).unwrap();
            resolver
                .add_target(
                    target,
                    BootMedium::Disk {
                        boot: disk,
                        config: disk,
                    },
                    [LocalVolume::new(disk, boot.path()).unwrap()],
                )
                .unwrap();
            resolver.set_fallback(policy);
            resolver.keep_loader_version();
            let before = lock.read().unwrap();
            let candidate = crate::ownership::format(&before, scope.targets()).unwrap();
            let result = lock
                .prepare(PublicationRequest {
                    before: &before,
                    candidate: &candidate,
                    artifacts: &[],
                    context: Some(DeploymentContext {
                        scope: &scope,
                        resolver: &resolver,
                    }),
                    mode: PublicationMode::Enrolled {
                        binary: &primary,
                        runner: &mut Enroll,
                    },
                    minimum_free_bytes: 0,
                    generation: None,
                })
                .unwrap()
                .apply(&mut |step, _: &Path| {
                    if step == stop {
                        Err(io::Error::other("interrupt"))
                    } else {
                        Ok(())
                    }
                });
            assert!(result.is_err(), "{stop:?}");

            lock.recover_enrollment_for(&primary, RecoveryAction::Finish, &mut NoObserver)
                .unwrap()
                .expect("pending format");
            let formatted = b"timeout: 5\n";
            for path in [&sibling, &lock.config] {
                assert_eq!(fs::read(path).unwrap(), formatted);
            }
            for path in [&primary, &fallback] {
                assert_eq!(fs::read(path).unwrap(), image(hash_bytes(formatted)));
            }
        }
    }

    #[test]
    fn separate_fallback_does_not_depend_on_the_primary_config_when_disabled() {
        use crate::config::semantic::ValidationScope;
        use crate::deployment::{
            BootMedium, DiskCoordinate, DiskResolver, EnrollmentRunner, LocalVolume,
        };

        struct Enroll;
        impl EnrollmentRunner for Enroll {
            fn prepare(&mut self, path: &Path, hash: Blake2bDigest) -> io::Result<()> {
                fs::write(path, image(hash))
            }
        }

        let (boot, lock, mut policy) = fixture();
        let primary_config = lock.config.clone();
        let directory = boot.path().join("EFI/BOOT");
        fs::create_dir_all(&directory).unwrap();
        let backup = directory.join("BOOTX64.EFI");
        let config = directory.join("limine.conf");
        let bytes = b"# separate\n";
        let backup_image = image(hash_bytes(bytes));
        fs::write(&config, bytes).unwrap();
        fs::write(&backup, &backup_image).unwrap();
        record_owner(&lock, &config, &backup);
        drop(lock);
        let lock = LockedConfig::acquire(boot.path(), &primary_config).unwrap();

        policy.enabled = false;
        let binary = policy.primary.clone();
        let mut resolver = DiskResolver::new();
        let target = "UEFI/x86-64/x86-64".parse().unwrap();
        let coordinate = DiskCoordinate::new(false, 1, 1).unwrap();
        let scope = ValidationScope::Single(target);
        resolver
            .add_target(
                target,
                BootMedium::Disk {
                    boot: coordinate,
                    config: coordinate,
                },
                [LocalVolume::new(coordinate, boot.path()).unwrap()],
            )
            .unwrap();
        resolver.set_fallback(policy);
        let before = lock.read().unwrap();
        let candidate = Document::parse("# new\n").unwrap();
        let report = lock
            .prepare(PublicationRequest {
                before: &before,
                candidate: &candidate,
                artifacts: &[],
                context: Some(DeploymentContext {
                    scope: &scope,
                    resolver: &resolver,
                }),
                mode: PublicationMode::Enrolled {
                    binary: &binary,
                    runner: &mut Enroll,
                },
                minimum_free_bytes: 0,
                generation: None,
            })
            .unwrap()
            .apply(&mut NoObserver)
            .unwrap()
            .report;
        assert!(report.config_changed);
        assert!(report.binary_changed);
        assert_eq!(lock.read().unwrap().to_string(), candidate.to_string());
        assert_eq!(fs::read(&config).unwrap(), bytes);
        assert_eq!(fs::read(&backup).unwrap(), backup_image);
    }

    #[test]
    fn mismatched_separate_fallback_keeps_the_primary_result_and_retained_assets() {
        use super::super::{
            AssetKind, BootMedium, DiskCoordinate, DiskResolver, LocalVolume, RetentionPolicy,
            preview_prune,
        };
        use crate::config::semantic::ValidationScope;
        use crate::managed::{BootVariant, KernelKey};

        for missing in [false, true] {
            let (boot, lock, policy) = fixture();
            let directory = boot.path().join("EFI/BOOT");
            fs::create_dir_all(&directory).unwrap();
            let backup = directory.join("BOOTX64.EFI");
            let config = directory.join("limine.conf");
            let source = boot.path().join("source");
            fs::write(&source, b"old kernel").unwrap();
            let asset = StagedArtifact::from_file(
                &source,
                "a84d81cec6234fd6a4a8f3a92794593c".parse().unwrap(),
                &KernelKey::new("linux".parse().unwrap(), BootVariant::Normal),
                AssetKind::Kernel,
            )
            .unwrap();
            let path = boot.path().join(asset.relative_path());
            let current = lock.read().unwrap();
            lock.publish(&current, &current, &[asset], &mut NoObserver)
                .unwrap();

            fs::write(&config, b"# separate\n").unwrap();
            fs::write(&backup, image(ZERO)).unwrap();
            record_owner(&lock, &config, &backup);
            if missing {
                fs::remove_file(&backup).unwrap();
            } else {
                fs::write(&backup, b"replacement loader").unwrap();
            }
            let target = "UEFI/x86-64/x86-64".parse().unwrap();
            let scope = ValidationScope::Single(target);
            let mut resolver = DiskResolver::new();
            let coordinate = DiskCoordinate::new(false, 1, 1).unwrap();
            resolver
                .add_target(
                    target,
                    BootMedium::Disk {
                        boot: coordinate,
                        config: coordinate,
                    },
                    [LocalVolume::new(coordinate, boot.path()).unwrap()],
                )
                .unwrap();
            resolver.set_fallback(policy);
            let context = DeploymentContext {
                scope: &scope,
                resolver: &resolver,
            };
            let mut retention = RetentionPolicy::new(1, 1);
            retention.complete_inventory = true;
            let preview =
                preview_prune(boot.path(), lock.config_path(), context, &retention).unwrap();
            assert!(preview.assets.removed.is_empty());
            assert_eq!(preview.assets.retained[0].0, path);
            assert!(
                preview.assets.retained[0]
                    .1
                    .contains("managed fallback record")
            );

            let candidate = Document::parse("# updated primary\n").unwrap();
            let request = PublicationRequest {
                before: &current,
                candidate: &candidate,
                artifacts: &[],
                mode: PublicationMode::Plain,
                context: Some(context),
                minimum_free_bytes: 0,
                generation: None,
            };
            let (changed, warnings) =
                preview_publication_status(boot.path(), lock.config_path(), &request).unwrap();
            assert!(changed);
            assert!(warnings[0].contains("managed fallback record"));
            let published = lock
                .prepare(request)
                .unwrap()
                .apply(&mut NoObserver)
                .unwrap()
                .prune(context, &retention, &mut NoObserver)
                .unwrap()
                .report;
            assert!(published.config_changed);
            assert_eq!(published.warnings, warnings);
            assert!(published.retention.unwrap().assets.removed.is_empty());
            assert_eq!(fs::read(path).unwrap(), b"old kernel");
            assert_eq!(fs::read(config).unwrap(), b"# separate\n");
            if missing {
                assert!(!backup.exists());
            } else {
                assert_eq!(fs::read(&backup).unwrap(), b"replacement loader");
            }
            assert_eq!(lock.read().unwrap().to_string(), candidate.to_string());

            if !missing {
                fs::remove_file(&backup).unwrap();
            }
            std::os::unix::fs::symlink(&source, &backup).unwrap();
            assert!(matches!(
                preview_prune(boot.path(), lock.config_path(), context, &retention),
                Err(PublishError::Io(_))
            ));
        }
    }

    #[test]
    fn first_install_finishes_or_restores_after_each_fallback_activation() {
        for enrolled in [false, true] {
            for step in [
                PublishStep::JournalSynced,
                PublishStep::FallbackConfigNamed,
                PublishStep::FallbackBinaryNamed,
                PublishStep::ConfigNamed,
            ] {
                for action in [RecoveryAction::Finish, RecoveryAction::RestorePrevious] {
                    let (_boot, lock, policy) = fixture();
                    let next = b"# new\n";
                    let next_image = image(if enrolled { hash_bytes(next) } else { ZERO });
                    let previous_image = lock.volume.read(&policy.primary).unwrap();
                    if enrolled {
                        let name = policy.primary.file_name().unwrap().to_str().unwrap();
                        let before = b"# old\n";
                        lock.store_test_pair(name, before, &previous_image, next, &next_image);
                    }
                    let plan = policy
                        .plan(
                            &lock,
                            next,
                            enrolled.then_some(next_image.as_slice()),
                            false,
                        )
                        .unwrap();
                    let mut observer = |observed, _: &Path| {
                        if observed == step {
                            return Err(io::Error::other("injected interrupt"));
                        }
                        Ok(())
                    };
                    let interrupted = plan
                        .journal(
                            &lock,
                            next,
                            &policy.primary,
                            &next_image,
                            enrolled,
                            &mut observer,
                        )
                        .and_then(|journal| {
                            journal.commit(
                                &lock,
                                Some(&policy.primary),
                                RecoveryAction::Finish,
                                &mut observer,
                            )
                        });
                    assert!(interrupted.is_err());
                    let root = lock.boot.clone();
                    let config = lock.config.clone();
                    drop(lock);
                    let mut lock = LockedConfig::acquire(&root, &config).unwrap();
                    lock.volume.set_test_identity(EspIdentity {
                        filesystem_uuid: "TEST".into(),
                        partition_uuid: None,
                    });
                    let report = lock
                        .recover_enrollment_for(&policy.primary, action, &mut NoObserver)
                        .unwrap()
                        .unwrap();
                    assert!(report.rollback_image.unwrap().exists());
                    assert!(report.rollback_config.unwrap().exists());
                    let installed = root.join("EFI/BOOT");
                    let finish = matches!(action, RecoveryAction::Finish);
                    let history = lock
                        .backup_history(&lock.read().unwrap(), &Default::default())
                        .unwrap();
                    if finish {
                        assert_eq!(history.previous().unwrap().config().unwrap(), "# old\n");
                    } else {
                        assert!(history.previous().is_err());
                        assert!(
                            history
                                .records
                                .iter()
                                .any(|r| r.staged && r.config().unwrap() == "# new\n")
                        );
                    }
                    assert_eq!(installed.join("BOOTX64.EFI").exists(), finish);
                    assert_eq!(installed.join("limine.conf").exists(), finish);
                    assert_eq!(
                        lock.read().unwrap().to_string(),
                        Document::parse(if finish { "# new\n" } else { "# old\n" })
                            .unwrap()
                            .to_string()
                    );
                }
            }
        }
    }

    #[test]
    fn an_unowned_file_at_a_formerly_absent_path_keeps_the_journal_and_bytes() {
        let (boot, lock, policy) = fixture();
        let next = b"# new\n";
        let next_image = image(ZERO);
        let plan = policy.plan(&lock, next, None, false).unwrap();
        let journal = plan
            .journal(
                &lock,
                next,
                &policy.primary,
                &next_image,
                false,
                &mut NoObserver,
            )
            .unwrap();
        let sibling = boot.path().join("EFI/BOOT/limine.conf");
        fs::create_dir(sibling.parent().unwrap()).unwrap();
        fs::write(&sibling, next).unwrap();
        for action in [RecoveryAction::Finish, RecoveryAction::RestorePrevious] {
            assert!(
                journal
                    .commit(&lock, Some(&policy.primary), action, &mut NoObserver)
                    .is_err()
            );
            assert!(lock.journal_path().exists());
            assert_eq!(fs::read(&sibling).unwrap(), next);
        }
    }

    #[test]
    fn restore_keeps_a_preexisting_matching_sibling_and_removes_only_the_new_loader() {
        let (boot, lock, policy) = fixture();
        let sibling = boot.path().join("EFI/BOOT/limine.conf");
        fs::create_dir(sibling.parent().unwrap()).unwrap();
        fs::write(&sibling, b"# old\n").unwrap();
        let next = b"# new\n";
        let plan = policy.plan(&lock, next, None, false).unwrap();
        assert!(plan.warning.is_none());
        let next_image = image(ZERO);
        let journal = plan
            .journal(
                &lock,
                next,
                &policy.primary,
                &next_image,
                false,
                &mut NoObserver,
            )
            .unwrap();
        let interrupted = journal.commit(
            &lock,
            Some(&policy.primary),
            RecoveryAction::Finish,
            &mut |step, _: &Path| {
                if step == PublishStep::FallbackBinaryNamed {
                    Err(io::Error::other(
                        "stop after creating the new fallback loader",
                    ))
                } else {
                    Ok(())
                }
            },
        );
        assert!(interrupted.is_err());
        journal
            .commit(
                &lock,
                Some(&policy.primary),
                RecoveryAction::RestorePrevious,
                &mut NoObserver,
            )
            .unwrap();
        assert_eq!(fs::read(&sibling).unwrap(), b"# old\n");
        assert!(!sibling.with_file_name("BOOTX64.EFI").exists());
    }
}
