use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::disk::VolumeIdentity;
use super::efi::{EfiSigner, run};
use super::publish::*;
use super::retention::BackupState;
use super::{DiskResolver, EspIdentity, hash_bytes, hash_file};
use crate::config::semantic::{
    Architecture, AuthoredDigest, Blake2bDigest, BootTarget, EntryKind, FileOccurrence, FileRole,
    Firmware, Origin, ValidationScope,
};
use crate::config::{DiagnosticKind, Document};
use serde::{Deserialize, Serialize};

const MARKER: &[u8] = b"++CONFIG_B2SUM_SIGNATURE++";
pub(super) use super::layout::BACKUPS;
const ZERO: Blake2bDigest = Blake2bDigest::from_bytes([0; 64]);

/// Receives a temporary EFI executable and the exact serialized config hash.
/// The runner enrolls that hash and signs the executable in place.
pub trait EnrollmentRunner {
    fn prepare(&mut self, image: &Path, config_hash: Blake2bDigest) -> io::Result<()>;

    fn needs_refresh(&self, _: &[u8]) -> io::Result<bool> {
        Ok(false)
    }
}

pub struct LimineEnrollment {
    pub unsigned_image: PathBuf,
    pub key: PathBuf,
    pub certificate: PathBuf,
}

impl EnrollmentRunner for LimineEnrollment {
    fn needs_refresh(&self, active: &[u8]) -> io::Result<bool> {
        Ok(!super::fallback::equivalent_limine(
            active,
            &fs::read(&self.unsigned_image)?,
        ))
    }

    fn prepare(&mut self, image: &Path, config_hash: Blake2bDigest) -> io::Result<()> {
        fs::copy(&self.unsigned_image, image)?;
        enroll_and_sign(
            image,
            config_hash,
            &EfiSigner {
                key: self.key.clone(),
                certificate: self.certificate.clone(),
            },
        )
    }
}

/// Update enrollment on the installed loader without replacing its program.
pub struct LimineReenrollment(pub EfiSigner);

impl EnrollmentRunner for LimineReenrollment {
    fn prepare(&mut self, image: &Path, config_hash: Blake2bDigest) -> io::Result<()> {
        let mut bytes = fs::read(image)?;
        while super::EfiImage::parse(&bytes)?.signed {
            run(Command::new("sbattach").arg("--remove").arg(image))?;
            let next = fs::read(image)?;
            if next.len() >= bytes.len() && super::EfiImage::parse(&next)?.signed {
                return Err(io::Error::other(
                    "could not remove the previous EFI signature",
                ));
            }
            bytes = next;
        }
        enroll_and_sign(image, config_hash, &self.0)
    }
}

fn enroll_and_sign(image: &Path, config_hash: Blake2bDigest, signer: &EfiSigner) -> io::Result<()> {
    run(Command::new("limine")
        .arg("enroll-config")
        .arg(image)
        .arg(config_hash.to_string()))?;
    signer.sign(image)
}

pub fn enrolled_digest(image: &[u8]) -> Result<Blake2bDigest, PublishError> {
    let mut markers = image
        .windows(MARKER.len())
        .enumerate()
        .filter(|(_, bytes)| *bytes == MARKER);
    let Some((offset, _)) = markers.next() else {
        return Err(PublishError::InvalidEnrollment);
    };
    if markers.next().is_some() {
        return Err(PublishError::InvalidEnrollment);
    }
    let start = offset + MARKER.len();
    let text = image
        .get(start..start + 128)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .ok_or(PublishError::InvalidEnrollment)?;
    text.parse().map_err(|_| PublishError::InvalidEnrollment)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecoveryAction {
    Finish,
    RestorePrevious,
}

/// The applicable boot environments and the volumes in which they run.
#[derive(Clone, Copy)]
pub struct DeploymentContext<'a> {
    pub scope: &'a ValidationScope,
    pub resolver: &'a DiskResolver,
}

pub enum PublicationMode<'a> {
    Plain,
    Install(super::Installation<'a>),
    Enrolled {
        binary: &'a Path,
        runner: &'a mut dyn EnrollmentRunner,
    },
}

impl PublicationMode<'_> {
    pub fn reborrow(&mut self) -> PublicationMode<'_> {
        match self {
            Self::Plain => PublicationMode::Plain,
            Self::Install(install) => PublicationMode::Install(install.reborrow()),
            Self::Enrolled { binary, runner } => PublicationMode::Enrolled {
                binary,
                runner: &mut **runner,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pair {
    #[serde(with = "crate::serde_digest")]
    pub(super) config: Blake2bDigest,
    #[serde(with = "crate::serde_digest")]
    pub(super) binary: Blake2bDigest,
}

impl Pair {
    pub(super) fn new(config: &[u8], binary: &[u8]) -> Self {
        Self {
            config: hash_bytes(config),
            binary: hash_bytes(binary),
        }
    }

    pub(super) fn digest(self) -> Blake2bDigest {
        hash_bytes(format!("{}{}", self.config, self.binary).as_bytes())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedPair {
    #[serde(
        default,
        with = "crate::serde_digest::optional",
        skip_serializing_if = "Option::is_none"
    )]
    config: Option<Blake2bDigest>,
    #[serde(with = "crate::serde_digest")]
    binary: Blake2bDigest,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    checks: super::disk::JournalChecks,
    version: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    volume: Option<VolumeIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    esp: Option<EspIdentity>,
    config: PathBuf,
    binary: PathBuf,
    old: Pair,
    new: Pair,
    old_backup: PathBuf,
    new_backup: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    observed: Option<ObservedPair>,
    #[serde(
        default,
        with = "crate::serde_digest::optional",
        skip_serializing_if = "Option::is_none"
    )]
    generation: Option<Blake2bDigest>,
}

impl Journal {
    fn new(
        lock: &LockedConfig,
        binary: &Path,
        old: Pair,
        new: Pair,
        generation: Option<Blake2bDigest>,
    ) -> Result<Self, PublishError> {
        let esp = lock.journal_esp().cloned();
        let volume = if esp.is_some() {
            None
        } else {
            Some(VolumeIdentity::read(&lock.boot)?)
        };
        Ok(Self {
            version: 4,
            checks: Default::default(),
            volume,
            esp,
            config: lock
                .config
                .strip_prefix(&lock.boot)
                .map_err(|_| PublishError::RecoveryIdentity)?
                .into(),
            binary: binary
                .strip_prefix(&lock.boot)
                .map_err(|_| PublishError::RecoveryIdentity)?
                .into(),
            old,
            new,
            old_backup: lock
                .volume
                .relative(&lock.backup_path(old.digest(), false, false)?)?
                .into(),
            new_backup: lock
                .volume
                .relative(&lock.backup_path(new.digest(), false, false)?)?
                .into(),
            observed: None,
            generation,
        })
    }

    fn read(lock: &LockedConfig) -> Result<Self, PublishError> {
        let text = lock.volume.text(&lock.journal_path())?;
        let journal: Self = toml::from_str(&text).map_err(|_| PublishError::InvalidEnrollment)?;
        if !matches!(
            (journal.version, &journal.volume, &journal.esp),
            (4, Some(_), None) | (4, None, Some(_))
        ) {
            return Err(PublishError::InvalidEnrollment);
        }
        Ok(journal)
    }

    fn accepts_live(&self, config: Option<Blake2bDigest>, binary: Blake2bDigest) -> bool {
        let known_config = config == Some(self.old.config)
            || config == Some(self.new.config)
            || self
                .observed
                .as_ref()
                .is_some_and(|observed| observed.config == config);
        let known_binary = binary == self.old.binary
            || binary == self.new.binary
            || self
                .observed
                .as_ref()
                .is_some_and(|observed| observed.binary == binary);
        known_config && known_binary
    }

    fn check_identity(&self, lock: &LockedConfig) -> Result<PathBuf, PublishError> {
        lock.verify_volume()?;
        if let Some(volume) = &self.volume {
            if &VolumeIdentity::read(&lock.boot)? != volume {
                return Err(PublishError::RecoveryIdentity);
            }
        } else if !self.esp.as_ref().is_some_and(|identity| {
            lock.journal_esp()
                .is_some_and(|expected| expected.same_volume(identity))
        }) {
            return Err(PublishError::RecoveryIdentity);
        }
        self.check_paths(lock)
    }

    fn check_paths(&self, lock: &LockedConfig) -> Result<PathBuf, PublishError> {
        let relative = |path: &Path| {
            !path.as_os_str().is_empty()
                && path
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_)))
        };
        if !relative(&self.config)
            || !relative(&self.binary)
            || lock.boot.join(&self.config) != lock.config
        {
            return Err(PublishError::RecoveryIdentity);
        }
        for (pair, path) in [(self.old, &self.old_backup), (self.new, &self.new_backup)] {
            if !relative(path)
                || lock.boot.join(path) != lock.backup_path(pair.digest(), false, false)?
            {
                return Err(PublishError::RecoveryIdentity);
            }
        }
        let binary = lock.boot.join(&self.binary);
        lock.enrollment_filename(&binary)?;
        lock.volume.file(&binary)?;
        if self.observed.is_none() {
            lock.volume.file(&lock.config)?;
        }
        Ok(binary)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RollbackRecord {
    version: u8,
    binary: String,
    active: Pair,
    predecessor: Pair,
}

impl RollbackRecord {
    pub(super) const NAME: &str = "rollback.toml";

    pub(super) fn predecessor(
        &self,
        binary: &str,
        config_hash: Blake2bDigest,
        binary_hash: Blake2bDigest,
    ) -> Option<Blake2bDigest> {
        (self.version == 2
            && self.binary == binary
            && self.active.config == config_hash
            && self.active.binary == binary_hash
            && self.active != self.predecessor)
            .then(|| self.predecessor.digest())
    }
}

/// A pure preflight usable by previews and by the actual writer.
pub fn validate_enrollment(
    boot: &Path,
    document: &Document,
    context: DeploymentContext<'_>,
    artifacts: &[StagedArtifact],
) -> Result<(), PublishError> {
    validate_references(boot, document, context, artifacts).map_err(|mut error| {
        if let PublishError::EnrollmentReference { candidate_text, .. } = &mut error {
            *candidate_text = document.to_string().into_boxed_str();
        }
        error
    })
}

fn validate_references(
    boot: &Path,
    document: &Document,
    context: DeploymentContext<'_>,
    artifacts: &[StagedArtifact],
) -> Result<(), PublishError> {
    let mut applies = false;
    for &target in context.scope.targets() {
        if target.firmware() != Firmware::Uefi {
            continue;
        }
        applies = true;
        if context
            .resolver
            .config_volume(target)
            .map_err(|error| PublishError::Configuration(error.to_string()))?
            != boot
        {
            return Err(PublishError::Configuration(format!(
                "{target}: enrollment is bound to a different config volume"
            )));
        }
        let view = document
            .semantic(target)
            .map_err(|error| PublishError::Configuration(error.to_string()))?;
        if let Some(record) = view.diagnostics().iter().find(|record| {
            matches!(
                record.diagnostic.kind,
                DiagnosticKind::OrphanEntry | DiagnosticKind::EntryTooDeep
            )
        }) {
            return Err(enrollment_problem(
                target,
                record.origin.clone(),
                record.diagnostic.to_string(),
            ));
        }
        if target.loader() == Architecture::Riscv64 {
            for file in view
                .global_files()
                .filter(|file| file.role() == FileRole::DeviceTree)
            {
                validate_file(boot, target, file, context.resolver, artifacts)?;
            }
        }
        for entry in view.entries() {
            if !entry
                .visible()
                .map_err(|error| enrollment_problem(target, error.origin, error.kind.to_string()))?
            {
                continue;
            }
            let required = match entry.kind() {
                EntryKind::Linux | EntryKind::Multiboot1 | EntryKind::Multiboot2 => {
                    Some(FileRole::Kernel)
                }
                EntryKind::Limine => {
                    return Err(enrollment_problem(
                        target,
                        entry.origin(),
                        format!(
                            "'{}' uses the Limine protocol, whose internal modules cannot be verified",
                            entry.title()
                        ),
                    ));
                }
                EntryKind::EfiChainload => Some(FileRole::EfiImage),
                EntryKind::Directory => None,
                EntryKind::EfiBootEntry => {
                    if let Some(record) = entry
                        .options()
                        .find(|option| option.key().eq_ignore_ascii_case("bootsmith_firmware"))
                    {
                        let description = entry
                            .options()
                            .find(|option| option.key().eq_ignore_ascii_case("entry"));
                        if !description
                            .zip(record.expanded_value().parse().ok())
                            .is_some_and(|(description, evidence)| {
                                context
                                    .resolver
                                    .matches_firmware_option(description.expanded_value(), evidence)
                            })
                        {
                            return Err(enrollment_problem(
                                target,
                                record.origin(),
                                format!(
                                    "'{}' has a changed, missing, or ambiguous firmware option; restore the firmware option or explicitly remove the entry",
                                    entry.title(),
                                ),
                            ));
                        }
                    }
                    None
                }
                _ => {
                    return Err(enrollment_problem(
                        target,
                        entry.origin(),
                        "unsupported or incomplete boot protocol".into(),
                    ));
                }
            };
            let mut kernel_found = required.is_none();
            for file in entry.file_occurrences() {
                kernel_found |= required == Some(file.role());
                if file.role() != FileRole::DeviceTree {
                    validate_file(boot, target, file, context.resolver, artifacts)?;
                }
            }
            if let Some(tree) = entry
                .device_tree()
                .map_err(|error| enrollment_problem(target, error.origin, error.kind.to_string()))?
            {
                validate_file(
                    boot,
                    target,
                    tree.value.occurrence(),
                    context.resolver,
                    artifacts,
                )?;
            }
            if !kernel_found {
                return Err(enrollment_problem(
                    target,
                    entry.origin(),
                    "required boot file is missing".into(),
                ));
            }
        }
    }
    if !applies {
        return Err(PublishError::Configuration(
            "enrollment requires a declared UEFI target".into(),
        ));
    }
    Ok(())
}

fn enrollment_problem(target: BootTarget, origin: Origin, reason: String) -> PublishError {
    PublishError::EnrollmentReference {
        target,
        origin: Box::new(origin),
        reason,
        candidate_text: Box::default(),
    }
}

fn validate_file(
    boot: &Path,
    target: BootTarget,
    file: FileOccurrence<'_>,
    resolver: &DiskResolver,
    artifacts: &[StagedArtifact],
) -> Result<(), PublishError> {
    let error = |reason| enrollment_problem(target, file.origin(), reason);
    let role = file.role();
    let authored = file
        .authored_digest()
        .map_err(|problem| error(problem.to_string()))?;
    let digest = match authored {
        AuthoredDigest::Valid(value) => Some(value),
        AuthoredDigest::Missing if role == FileRole::EfiImage => None,
        AuthoredDigest::Missing => return Err(error(format!("{role:?} requires a checksum"))),
        AuthoredDigest::Malformed { error: problem, .. } => return Err(error(problem.to_string())),
        _ => return Err(error("unknown checksum state".into())),
    };
    let locator = file
        .checksum_target()
        .map_err(|problem| error(problem.to_string()))?;
    let (_, volume, relative) = resolver.destination(target, locator).map_err(|problem| {
        error(format!(
            "{problem}; mount the expected boot volume or explicitly remove the entry"
        ))
    })?;
    let staged = (volume == boot)
        .then(|| {
            artifacts
                .iter()
                .find(|asset| asset.relative_path() == relative)
        })
        .flatten();
    let file = if let Some(staged) = staged {
        staged.source().to_path_buf()
    } else {
        use crate::checksum::ArtifactResolver;
        resolver
            .bind(target, locator)
            .map_err(|problem| error(format!("{} on {}: {problem}; mount the expected boot volume or explicitly remove the entry", relative.display(), volume.display())))?
            .host_path()
            .into()
    };
    if let Some(expected) = digest
        && hash_file(&file).map_err(|problem| error(problem.to_string()))? != expected
    {
        return Err(error(format!(
            "{} does not match the configured checksum",
            file.display()
        )));
    }
    Ok(())
}

struct ValidatedConfig<'lock> {
    lock: &'lock LockedConfig,
    binary: PathBuf,
    before: ObservedConfig<'lock>,
    updated: String,
    old_image: Vec<u8>,
    old: Option<Pair>,
    old_digest: Blake2bDigest,
}

struct JournaledPublication<'lock> {
    lock: &'lock LockedConfig,
    journal: Journal,
}

impl LockedConfig {
    #[cfg(test)]
    pub(super) fn store_test_pair(
        &self,
        name: &str,
        old: &[u8],
        old_image: &[u8],
        next: &[u8],
        next_image: &[u8],
    ) {
        self.store_pair(
            Pair::new(old, old_image),
            name,
            old,
            old_image,
            BackupState::Committed,
            &mut NoObserver,
        )
        .unwrap();
        self.store_pair(
            Pair::new(next, next_image),
            name,
            next,
            next_image,
            BackupState::Staged,
            &mut NoObserver,
        )
        .unwrap();
    }

    pub(super) fn recover_plain_switch(
        &self,
        observer: &mut impl PublishObserver,
    ) -> Result<Option<PublishReport>, PublishError> {
        if !self.volume.exists(&self.journal_path())? {
            return Ok(None);
        }
        let text = self.volume.text(&self.journal_path())?;
        if let Some(journal) = super::fallback::SwitchJournal::parse(&text)
            && !journal.is_enrolled()
        {
            return journal
                .commit(self, None, RecoveryAction::Finish, observer)
                .map(Some);
        }
        Err(PublishError::PendingEnrollment)
    }

    pub(super) fn publish_enrolled(
        &self,
        before: ObservedConfig<'_>,
        updated: &Document,
        assets: super::publish::PublicationAssets<'_>,
        enrollment: super::publish::Enrollment<'_>,
        observer: &mut impl PublishObserver,
    ) -> Result<PublishReport, PublishError> {
        let Enrollment {
            binary,
            runner,
            context,
            generation,
            allow_edited,
            min_free,
        } = enrollment;
        if self.volume.exists(&self.journal_path())? {
            return Err(PublishError::PendingEnrollment);
        }
        self.ensure_observed(before.bytes)?;
        let candidate = updated.to_string();
        let (binary, old_image, old_digest) = self.enrolled_loader(binary)?;
        let original_matches = before
            .bytes
            .is_some_and(|bytes| old_digest == ZERO || old_digest == hash_bytes(bytes));
        if !allow_edited && !original_matches {
            return Err(PublishError::InvalidEnrollment);
        }
        if (!original_matches || before.bytes != Some(candidate.as_bytes()))
            && let Some(fallback) = context.resolver.fallback()
        {
            fallback.protect_shared_config(&self.boot, &self.config, &self.volume, allow_edited)?;
        }
        validate_enrollment(&self.boot, updated, context, assets.staged)?;
        let old = if original_matches && before.retain_previous {
            let bytes = before.bytes.expect("matching config is present");
            let pair = Pair::new(bytes, &old_image);
            Some(pair)
        } else {
            // The installed loader still identifies its exact last enrolled menu.
            let exact = Pair {
                config: old_digest,
                binary: hash_bytes(&old_image),
            };
            let filename = self.enrollment_filename(&binary)?;
            if self.load_pair(exact, filename, false).is_ok() {
                Some(exact)
            } else {
                self.signed_backups(filename)?.into_iter().next()
            }
        };
        let validated = ValidatedConfig {
            lock: self,
            binary,
            before,
            updated: candidate,
            old_image,
            old,
            old_digest,
        };
        validated.publish(assets, context, runner, generation, min_free, observer)
    }

    pub(super) fn active_enrollment(
        &self,
        binary: &Path,
        config: &str,
    ) -> Result<(PathBuf, Vec<u8>, Blake2bDigest), PublishError> {
        let (binary, image, digest) = self.enrolled_loader(binary)?;
        if digest != ZERO && digest != hash_bytes(config.as_bytes()) {
            return Err(PublishError::InvalidEnrollment);
        }
        Ok((binary, image, digest))
    }

    fn enrolled_loader(
        &self,
        binary: &Path,
    ) -> Result<(PathBuf, Vec<u8>, Blake2bDigest), PublishError> {
        let filename = self.enrollment_filename(binary)?;
        let marker = self.state_dir().join(super::install::ENROLLED);
        if self.volume.exists(&marker)? && self.volume.text(&marker)? != filename {
            return Err(PublishError::RecoveryIdentity);
        }
        let binary = self.directory.join(filename);
        let image = self.volume.read(&binary)?;
        let digest = enrolled_digest(&image)?;
        Ok((binary, image, digest))
    }

    pub fn recover_enrollment(
        &self,
        action: RecoveryAction,
        observer: &mut impl PublishObserver,
    ) -> Result<Option<PublishReport>, PublishError> {
        self.recover_pending(None, action, observer)
    }

    pub fn recover_enrollment_for(
        &self,
        binary: &Path,
        action: RecoveryAction,
        observer: &mut impl PublishObserver,
    ) -> Result<Option<PublishReport>, PublishError> {
        self.recover_pending(Some(binary), action, observer)
    }

    pub fn recover_initial_installation(
        &self,
        binary: &Path,
        observer: &mut impl PublishObserver,
    ) -> Result<Option<PublishReport>, PublishError> {
        let text = match self.volume.text(&self.journal_path()) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let Some(journal) =
            super::fallback::SwitchJournal::parse(&text).filter(|journal| journal.is_initial())
        else {
            return Err(PublishError::PendingEnrollment);
        };
        journal
            .commit(self, Some(binary), RecoveryAction::Finish, observer)
            .map(Some)
    }

    fn recover_pending(
        &self,
        binary: Option<&Path>,
        action: RecoveryAction,
        observer: &mut impl PublishObserver,
    ) -> Result<Option<PublishReport>, PublishError> {
        if !self.volume.exists(&self.journal_path())? {
            return Ok(None);
        }
        let text = self.volume.text(&self.journal_path())?;
        if let Some(journal) = super::fallback::SwitchJournal::parse(&text) {
            return journal.commit(self, binary, action, observer).map(Some);
        }
        let journal = Journal::read(self)?;
        let observed_binary = journal.check_identity(self)?;
        if let Some(binary) = binary
            && self.directory.join(self.enrollment_filename(binary)?) != observed_binary
        {
            return Err(PublishError::RecoveryIdentity);
        }
        let verified = JournaledPublication {
            lock: self,
            journal,
        };
        verified.commit(action, observer).map(Some)
    }

    fn enrollment_filename<'a>(&self, binary: &'a Path) -> Result<&'a str, PublishError> {
        enrollment_filename(&self.boot, &self.directory, &self.config, binary)
    }

    fn load_pair(
        &self,
        pair: Pair,
        filename: &str,
        permit_unenrolled: bool,
    ) -> Result<VerifiedPair, PublishError> {
        let directory = self.backup_path(pair.digest(), false, false)?;
        let config = self.volume.read(&directory.join("limine.conf"))?;
        let binary = self.volume.read(&directory.join(filename))?;
        let enrolled = enrolled_digest(&binary)?;
        if hash_bytes(&config) != pair.config
            || hash_bytes(&binary) != pair.binary
            || (enrolled != pair.config && !(permit_unenrolled && enrolled == ZERO))
        {
            return Err(PublishError::InvalidEnrollment);
        }
        Ok(VerifiedPair { config, binary })
    }

    fn signed_backups(&self, filename: &str) -> Result<Vec<Pair>, PublishError> {
        let mut backups = Vec::new();
        for (_, directory) in self.backup_directories()? {
            if directory
                .file_name()
                .and_then(|name| name.to_str())
                .is_none_or(|name| super::layout::prefix(name).is_none())
            {
                continue;
            }
            let candidate = || -> Result<Pair, PublishError> {
                let config = self.volume.read(&directory.join("limine.conf"))?;
                let binary = self.volume.read(&directory.join(filename))?;
                let pair = Pair::new(&config, &binary);
                if self.backup_path(pair.digest(), false, false)? != directory
                    || enrolled_digest(&binary)? != pair.config
                {
                    return Err(PublishError::InvalidEnrollment);
                }
                Ok(pair)
            };
            if let Ok(pair) = candidate() {
                backups.push(pair);
            }
        }
        Ok(backups)
    }

    pub fn backup_configs(
        &self,
        mode: &PublicationMode<'_>,
    ) -> Result<Vec<Document>, PublishError> {
        self.verify_volume()?;
        match mode {
            PublicationMode::Install(_) => Ok(Vec::new()),
            PublicationMode::Plain => self
                .backup_directories()?
                .into_iter()
                .filter(|(_, directory)| {
                    directory
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| super::layout::prefix(name).is_some())
                })
                .filter_map(|(_, directory)| {
                    let bytes = self.volume.read(&directory.join("limine.conf")).ok()?;
                    if self.backup_path(hash_bytes(&bytes), true, false).ok()? != directory {
                        return None;
                    }
                    Document::parse(std::str::from_utf8(&bytes).ok()?).ok()
                })
                .map(Ok)
                .collect(),
            PublicationMode::Enrolled { binary, .. } => {
                let filename = self.enrollment_filename(binary)?;
                Ok(self
                    .signed_backups(filename)?
                    .into_iter()
                    .filter_map(|pair| {
                        let backup = self.load_pair(pair, filename, false).ok()?;
                        Document::parse(std::str::from_utf8(&backup.config).ok()?).ok()
                    })
                    .collect())
            }
        }
    }

    pub(super) fn commit_pair(
        &self,
        pair: Pair,
        observer: &mut impl PublishObserver,
    ) -> Result<(), PublishError> {
        let directory = self.backup_path(pair.digest(), false, false)?;
        self.remember_backup(
            &directory,
            pair.digest(),
            false,
            BackupState::Committed,
            observer,
        )
    }

    fn store_pair(
        &self,
        pair: Pair,
        filename: &str,
        config: &[u8],
        binary: &[u8],
        state: BackupState,
        observer: &mut impl PublishObserver,
    ) -> Result<(), PublishError> {
        let directory = self.backup_path(pair.digest(), false, true)?;
        let store = directory.parent().expect("pair store");
        create_directories(&self.volume, store, observer)?;
        match self.volume.directory(&directory) {
            Ok(_) => {
                for (path, contents) in [
                    (directory.join("limine.conf"), config),
                    (directory.join(filename), binary),
                ] {
                    if self.volume.read(&path)? != contents {
                        return Err(PublishError::Collision(path));
                    }
                    self.volume.file(&path)?.sync_all()?;
                }
                sync_directory(&self.volume, store, PublishStep::RollbackSynced, observer)?;
                return self.remember_backup(&directory, pair.digest(), false, state, observer);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        // The temporary directory must drop while its parent descriptor is open.
        let store_handle = self.volume.directory(store)?;
        let temp = tempfile::Builder::new()
            .prefix(".staging-")
            .tempdir_in(super::volume::descriptor_path(&store_handle))?;
        let staging = store.join(temp.path().file_name().expect("staging directory name"));
        for (name, contents) in [("limine.conf", config), (filename, binary)] {
            let path = staging.join(name);
            write_atomic(
                &self.volume,
                &path,
                contents,
                None,
                rollback_steps(),
                observer,
            )?;
        }
        self.remember_backup(&directory, pair.digest(), false, state, observer)?;
        self.volume.rename_noreplace(&staging, &directory)?;
        let _ = temp.keep();
        super::publish::observe(PublishStep::RollbackNamed, &directory, observer)?;
        sync_directory(&self.volume, store, PublishStep::RollbackSynced, observer)
    }
}

impl ValidatedConfig<'_> {
    fn publish(
        self,
        assets: super::publish::PublicationAssets<'_>,
        context: DeploymentContext<'_>,
        runner: &mut dyn EnrollmentRunner,
        generation: Option<Blake2bDigest>,
        min_free: u64,
        observer: &mut impl PublishObserver,
    ) -> Result<PublishReport, PublishError> {
        let artifacts = assets.staged;
        let lock = self.lock;
        let filename = lock.enrollment_filename(&self.binary)?;
        let marker = lock.state_dir().join(super::install::ENROLLED);
        let marked = lock.volume.exists(&marker)?;
        let unchanged = self.before.bytes == Some(self.updated.as_bytes())
            && self.old_digest == hash_bytes(self.updated.as_bytes())
            && !runner.needs_refresh(&self.old_image)?;
        let image = if unchanged {
            self.old_image.clone()
        } else {
            let draft = lock.host_draft()?;
            fs::write(draft.path(), &self.old_image)?;
            let digest = hash_bytes(self.updated.as_bytes());
            runner.prepare(draft.path(), digest)?;
            let image = fs::read(draft.path())?;
            if enrolled_digest(&image)? != digest {
                return Err(PublishError::InvalidEnrollment);
            }
            image
        };
        let mut fallback = context.resolver.fallback().map_or(
            Ok(super::fallback::FallbackPlan::default()),
            |fallback| {
                fallback.plan(
                    lock,
                    self.updated.as_bytes(),
                    Some(&image),
                    self.before.bytes.is_none_or(|bytes| {
                        self.old_digest != ZERO && self.old_digest != hash_bytes(bytes)
                    }),
                )
            },
        )?;
        let fallback_change = fallback.needs_transaction(&lock.volume)?;
        if unchanged && !fallback_change {
            lock.check_space(
                artifacts,
                if marked { 0 } else { filename.len() as u64 },
                min_free,
            )?;
            let mut report = lock.publish_assets(artifacts, observer)?;
            report.warnings.extend(fallback.warning);
            lock.verify_artifacts(&assets, Some(context))?;
            if !marked {
                write_atomic(
                    &lock.volume,
                    &marker,
                    filename.as_bytes(),
                    None,
                    journal_steps(),
                    observer,
                )?;
            }
            sync_directory(
                &lock.volume,
                &lock.directory,
                PublishStep::ConfigSynced,
                observer,
            )?;
            lock.verify_volume()?;
            return Ok(report);
        }

        let new = Pair::new(self.updated.as_bytes(), &image);

        let repair = self.before.repair_copy(self.updated.as_bytes());
        let needed = enrolled_space(
            self.before.bytes.map_or(0, <[u8]>::len),
            self.updated.len(),
            self.old_image.len(),
            image.len(),
        )
        .saturating_add(repair.map_or(0, |bytes| bytes.len() as u64));
        lock.check_space(
            artifacts,
            needed.saturating_add(if fallback_change {
                fallback.extra_bytes(&lock.volume, &lock.config, self.updated.len(), true)?
            } else {
                0
            }),
            min_free,
        )?;
        let mut report = lock.publish_assets(artifacts, observer)?;
        report.warnings.extend(fallback.warning.iter().cloned());
        lock.verify_artifacts(&assets, Some(context))?;
        lock.ensure_observed(self.before.bytes)?;
        lock.save_original(repair, observer)?;
        if let Some(old) = self.old
            && let Some(bytes) = self.before.bytes
            && old == Pair::new(bytes, &self.old_image)
        {
            lock.store_pair(
                old,
                filename,
                bytes,
                &self.old_image,
                BackupState::Committed,
                observer,
            )?;
        }
        lock.store_pair(
            new,
            filename,
            self.updated.as_bytes(),
            &image,
            BackupState::Staged,
            observer,
        )?;
        if !marked {
            write_atomic(
                &lock.volume,
                &marker,
                filename.as_bytes(),
                None,
                journal_steps(),
                observer,
            )?;
        }

        lock.ensure_observed(self.before.bytes)?;
        let observed_binary = hash_bytes(&self.old_image);
        if lock.digest(&self.binary)? != observed_binary {
            return Err(PublishError::InvalidEnrollment);
        }
        let observed_config = self.before.bytes.map(hash_bytes);
        let old = self.old.unwrap_or(new);
        let edited = observed_config != Some(old.config) || observed_binary != old.binary;
        if fallback_change {
            fallback.checks = assets.checks;
            let committed = fallback
                .journal_with_repair(
                    lock,
                    self.updated.as_bytes(),
                    &self.binary,
                    &image,
                    super::fallback::SwitchMode {
                        enrolled: true,
                        initial: false,
                        repair: edited
                            .then(|| super::fallback::Repair::new(self.before.bytes, self.old)),
                    },
                    observer,
                )?
                .commit(lock, Some(&self.binary), RecoveryAction::Finish, observer)?;
            report.config_changed = committed.config_changed;
            report.binary_changed = committed.binary_changed;
            report.rollback_config = committed.rollback_config;
            report.rollback_image = committed.rollback_image;
            report.warnings.extend(committed.warnings);
            report.notes.extend(committed.notes);
            return Ok(report);
        }
        let mut journal = Journal::new(lock, &self.binary, old, new, generation)?;
        journal.checks = assets.checks;
        if edited {
            journal.observed = Some(ObservedPair {
                config: observed_config,
                binary: observed_binary,
            });
        }
        write_journal(lock, &journal, observer)?;
        let committed =
            JournaledPublication { lock, journal }.commit(RecoveryAction::Finish, observer)?;
        report.config_changed = committed.config_changed;
        report.binary_changed = committed.binary_changed;
        report.rollback_config = committed.rollback_config;
        report.rollback_image = committed.rollback_image;
        report.warnings.extend(committed.warnings);
        report.notes.extend(committed.notes);
        Ok(report)
    }
}

fn write_journal(
    lock: &LockedConfig,
    journal: &Journal,
    observer: &mut impl PublishObserver,
) -> Result<(), PublishError> {
    let text = toml::to_string(journal).map_err(io::Error::other)?;
    write_atomic(
        &lock.volume,
        &lock.journal_path(),
        text.as_bytes(),
        None,
        journal_steps(),
        observer,
    )
}

struct VerifiedPair {
    config: Vec<u8>,
    binary: Vec<u8>,
}

struct VerifiedJournal {
    observed_config: Option<Blake2bDigest>,
    observed_binary: Blake2bDigest,
    old: VerifiedPair,
    new: VerifiedPair,
}

impl JournaledPublication<'_> {
    fn verify(&self, binary_path: &Path) -> Result<VerifiedJournal, PublishError> {
        let lock = self.lock;
        let filename = lock.enrollment_filename(binary_path)?;
        let observed_config = read_optional(&lock.volume, &lock.config)?
            .as_deref()
            .map(hash_bytes);
        let observed_binary = lock.digest(binary_path)?;
        if !self.journal.accepts_live(observed_config, observed_binary) {
            return Err(PublishError::InvalidEnrollment);
        }
        let old = lock.load_pair(self.journal.old, filename, true)?;
        let new = lock.load_pair(self.journal.new, filename, false)?;
        Ok(VerifiedJournal {
            observed_config,
            observed_binary,
            old,
            new,
        })
    }

    fn commit(
        self,
        action: RecoveryAction,
        observer: &mut impl PublishObserver,
    ) -> Result<PublishReport, PublishError> {
        let lock = self.lock;
        let binary_path = self.journal.check_identity(lock)?;
        let filename = binary_path.file_name().expect("verified EFI filename");
        let VerifiedJournal {
            observed_config,
            observed_binary,
            old,
            new,
        } = self.verify(&binary_path)?;
        let (pair, VerifiedPair { config, binary }, rollback) = match action {
            RecoveryAction::Finish => (self.journal.new, new, self.journal.old),
            RecoveryAction::RestorePrevious if self.journal.old != self.journal.new => {
                (self.journal.old, old, self.journal.new)
            }
            RecoveryAction::RestorePrevious => {
                return Err(PublishError::Configuration(
                    "no verified previous backup is available; finish the pending publication"
                        .into(),
                ));
            }
        };
        let bundle = super::recovery_bundle::restoring(
            lock,
            &config,
            matches!(action, RecoveryAction::RestorePrevious),
        )?;
        let config_changed = observed_config != Some(pair.config);
        let binary_changed = observed_binary != pair.binary;
        let recheck = |expected_config| {
            if matches!(action, RecoveryAction::Finish) {
                self.journal.checks.verify(lock)?;
            }
            lock.verify_volume()?;
            if lock.digest(&binary_path)? != observed_binary
                || read_optional(&lock.volume, &lock.config)?
                    .as_deref()
                    .map(hash_bytes)
                    != expected_config
            {
                return Err(PublishError::StaleConfig);
            }
            Ok(())
        };
        recheck(observed_config)?;
        if config_changed {
            super::publish::write_atomic_checked(
                &lock.volume,
                &lock.config,
                &config,
                lock.config_permissions()?,
                [
                    PublishStep::ConfigStaged,
                    PublishStep::ConfigNamed,
                    PublishStep::ConfigSynced,
                ],
                observer,
                || recheck(observed_config),
            )?;
        } else {
            sync_directory(
                &lock.volume,
                &lock.directory,
                PublishStep::ConfigSynced,
                observer,
            )?;
        }
        lock.verify_volume()?;
        if binary_changed {
            super::publish::write_atomic_checked(
                &lock.volume,
                &binary_path,
                &binary,
                lock.permissions(&binary_path)?,
                [
                    PublishStep::BinaryStaged,
                    PublishStep::BinaryNamed,
                    PublishStep::BinarySynced,
                ],
                observer,
                || recheck(Some(pair.config)),
            )?;
        } else {
            sync_directory(
                &lock.volume,
                &lock.directory,
                PublishStep::BinarySynced,
                observer,
            )?;
        }
        lock.verify_volume()?;
        if rollback != pair {
            record_rollback(
                lock,
                &binary_path,
                (pair.config, pair.binary),
                (rollback.config, rollback.binary),
                observer,
            )?;
        }
        lock.commit_pair(pair, observer)?;
        lock.verify_volume()?;
        lock.volume.unlink(&lock.journal_path(), false)?;
        sync_directory(
            &lock.volume,
            &lock.state_dir(),
            PublishStep::JournalCleared,
            observer,
        )?;
        lock.verify_volume()?;
        let previous = lock.backup_path(rollback.digest(), false, false)?;
        Ok(PublishReport {
            config_changed,
            binary_changed,
            rollback_image: (rollback != pair).then(|| previous.join(filename)),
            rollback_config: (rollback != pair).then(|| previous.join("limine.conf")),
            warnings: bundle.warnings,
            notes: bundle.notes,
            ..PublishReport::default()
        })
    }
}

pub(super) fn record_rollback(
    lock: &LockedConfig,
    binary: &Path,
    active: (Blake2bDigest, Blake2bDigest),
    previous: (Blake2bDigest, Blake2bDigest),
    observer: &mut impl PublishObserver,
) -> Result<(PathBuf, PathBuf), PublishError> {
    let active = Pair {
        config: active.0,
        binary: active.1,
    };
    let predecessor = Pair {
        config: previous.0,
        binary: previous.1,
    };
    let filename = lock.enrollment_filename(binary)?;
    if active != predecessor {
        let record = RollbackRecord {
            version: 2,
            binary: filename.into(),
            active,
            predecessor,
        };
        let text = toml::to_string(&record).map_err(io::Error::other)?;
        write_atomic(
            &lock.volume,
            &lock.state_dir().join(RollbackRecord::NAME),
            text.as_bytes(),
            None,
            [
                PublishStep::RollbackRecordStaged,
                PublishStep::RollbackRecordNamed,
                PublishStep::RollbackRecordSynced,
            ],
            observer,
        )?;
    }
    let directory = lock.backup_path(predecessor.digest(), false, false)?;
    Ok((directory.join("limine.conf"), directory.join(filename)))
}

pub(super) fn enrollment_filename<'a>(
    boot: &Path,
    directory: &Path,
    config: &Path,
    binary: &'a Path,
) -> Result<&'a str, PublishError> {
    let absolute = std::path::absolute(binary)?;
    check_active_path(boot, &absolute)?;
    let parent = absolute
        .parent()
        .ok_or_else(|| PublishError::InvalidPath(binary.into()))?;
    let filename = binary
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| valid_efi_name(name));
    let config_name = config
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let path_fits = super::layout::state(boot, directory)
        .join(BACKUPS)
        .join("000000-00000000/limine.conf")
        .strip_prefix(boot)
        .is_ok_and(|p| p.as_os_str().len() < 128);
    if parent != directory || !config_name.eq_ignore_ascii_case("limine.conf") || !path_fits {
        return Err(PublishError::InvalidPath(binary.into()));
    }
    filename.ok_or_else(|| PublishError::InvalidPath(binary.into()))
}

pub(super) fn valid_efi_name(name: &str) -> bool {
    name.len() <= 64
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && name.to_ascii_lowercase().ends_with(".efi")
}
