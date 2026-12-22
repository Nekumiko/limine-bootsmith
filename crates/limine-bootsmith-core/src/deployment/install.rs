use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::{
    Document,
    semantic::{Blake2bDigest, Firmware},
};

use super::enrollment::enrollment_filename;
use super::publish::{check_active_path, deployment_paths};
use super::volume::{MountedRoot, descriptor_path};
use super::{
    DeploymentContext, EfiImage, EnrollmentRunner, EspIdentity, LockedConfig, PublishError,
    PublishObserver, PublishReport, StagedArtifact, enrolled_digest, hash_bytes,
    validate_enrollment,
};

pub const INSTALLED: &str = "installation.toml";
pub(super) const ENROLLED: &str = "enrolled";

pub(super) fn read_loader_source(path: &Path) -> io::Result<Vec<u8>> {
    fs::read(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot read Limine EFI source {}: {error}", path.display()),
        )
    })
}

/// Bootstrap a loader from the packaged image, optionally enrolling and signing it.
pub struct Installation<'a> {
    pub replacement: Option<Blake2bDigest>,
    pub binary: &'a Path,
    pub source: &'a Path,
    pub runner: Option<&'a mut dyn EnrollmentRunner>,
}

/// Identifies a Bootsmith-installed loader on a verified EFI System Partition.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledLoader {
    pub loader: String,
    pub target: String,
    pub enrolled: bool,
}

pub fn inspect_installation(
    boot: &Path,
    config: &Path,
    identity: &EspIdentity,
) -> Result<Option<InstalledLoader>, PublishError> {
    let (boot, directory, config) = deployment_paths(boot, config)?;
    check_active_path(&boot, &config)?;
    let volume = MountedRoot::open(&boot, Some(identity))?;
    read_installed_loader(&volume, &directory)
}

fn read_installed_loader(
    volume: &MountedRoot,
    directory: &Path,
) -> Result<Option<InstalledLoader>, PublishError> {
    let marker = volume.state(directory).join(INSTALLED);
    let mut installation = match volume.text(&marker) {
        Ok(text) => toml::from_str::<InstalledLoader>(&text).map_err(io::Error::other)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !super::enrollment::valid_efi_name(&installation.loader) {
        return Err(PublishError::RecoveryIdentity);
    }
    installation.enrolled |= has_enrollment_marker(volume, directory, &installation.loader)?;
    volume.verify()?;
    Ok(Some(installation))
}

fn has_enrollment_marker(
    volume: &MountedRoot,
    directory: &Path,
    filename: &str,
) -> Result<bool, PublishError> {
    match volume.text(&volume.state(directory).join(ENROLLED)) {
        Ok(name) if name == filename => Ok(true),
        Ok(_) => Err(PublishError::RecoveryIdentity),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Check whether the ESP has an interrupted installation to resume.
pub fn installation_pending(
    boot: &Path,
    config: &Path,
    binary: &Path,
    identity: &EspIdentity,
) -> Result<bool, PublishError> {
    Ok(pending_installation_kind(boot, config, binary, identity)?.is_some())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingInstallation {
    First,
    Repair,
}

/// Identify the deployment from its journal, even after the new marker is visible.
pub fn pending_installation_kind(
    boot: &Path,
    config: &Path,
    binary: &Path,
    identity: &EspIdentity,
) -> Result<Option<PendingInstallation>, PublishError> {
    let (boot, directory, config) = deployment_paths(boot, config)?;
    check_active_path(&boot, &config)?;
    let volume = MountedRoot::open(&boot, Some(identity))?;
    let journal = match volume.text(&volume.state(&directory).join(super::layout::JOURNAL)) {
        Ok(text) => super::fallback::SwitchJournal::parse(&text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    volume.verify()?;
    if let Some(journal) = journal.filter(|journal| journal.is_initial()) {
        journal.check_installation_binding(&volume, &config, binary, identity)?;
        return Ok(Some(journal.installation_kind()?));
    }
    Ok(None)
}

impl Installation<'_> {
    pub(super) fn reborrow(&mut self) -> Installation<'_> {
        Installation {
            binary: self.binary,
            replacement: self.replacement,
            source: self.source,
            runner: self
                .runner
                .as_mut()
                .map(|runner| &mut **runner as &mut dyn EnrollmentRunner),
        }
    }

    fn stage_inputs(
        &self,
        volume: &MountedRoot,
        boot: &Path,
        config: &Path,
        context: DeploymentContext<'_>,
        menu: &Document,
        artifacts: &[StagedArtifact],
    ) -> Result<(Vec<u8>, InstalledLoader), PublishError> {
        if volume.expected().is_none() {
            return Err(PublishError::Configuration(
                "installation requires a verified ESP identity".into(),
            ));
        }
        let [target] = context.scope.targets() else {
            return Err(PublishError::Configuration(
                "installation requires one UEFI target".into(),
            ));
        };
        let directory = config.parent().expect("deployment config has a parent");
        let filename = enrollment_filename(boot, directory, config, self.binary)?;
        if let Some(expected) = self.replacement {
            let previous = volume.read(self.binary)?;
            if hash_bytes(&previous) != expected
                || EfiImage::parse(&previous)?.architecture != target.loader()
            {
                return Err(PublishError::RecoveryIdentity);
            }
            let digest = enrolled_digest(&previous)?;
            let signed = EfiImage::parse(&previous)?.signed;
            if signed || digest != Blake2bDigest::from_bytes([0; 64]) {
                let signer = context
                    .resolver
                    .fallback()
                    .and_then(|f| f.signer.as_ref())
                    .filter(|_| self.runner.is_some())
                    .ok_or_else(|| {
                        PublishError::Configuration(
                            "signed replacement requires enrollment credentials".into(),
                        )
                    })?;
                if signed {
                    signer.verify(self.binary)?;
                }
                if digest != Blake2bDigest::from_bytes([0; 64]) {
                    let fallback = boot.join("EFI/BOOT").join(
                        super::fallback_filename(target.loader())
                            .ok_or(PublishError::RecoveryIdentity)?,
                    );
                    if fallback == self.binary
                        || volume.read(&fallback).ok().as_ref() != Some(&previous)
                        || volume
                            .read(&fallback.with_file_name("limine.conf"))
                            .ok()
                            .as_deref()
                            .map(hash_bytes)
                            != Some(digest)
                    {
                        return Err(PublishError::Configuration("enrolled replacement needs an independent identical signed fallback with its matching sibling menu".into()));
                    }
                    signer.verify(&fallback)?;
                }
            }
        } else if volume.exists(self.binary)? {
            return Err(PublishError::Configuration(format!(
                "installation destination {} is already in use; choose an empty destination or update the existing installation",
                self.binary.display()
            )));
        }
        let enrolled = self.runner.is_some();
        let wanted = InstalledLoader {
            loader: filename.into(),
            target: target.to_string(),
            enrolled,
        };
        let installed = read_installed_loader(volume, directory)?;
        let owned_enrollment = has_enrollment_marker(volume, directory, filename)?;
        if (owned_enrollment && !enrolled)
            || installed.as_ref().is_some_and(|record| {
                record.loader != wanted.loader
                    || record.target != wanted.target
                    || (record.enrolled && !wanted.enrolled)
            })
        {
            return Err(PublishError::RecoveryIdentity);
        }
        let owned = installed.is_some() || owned_enrollment;
        if !owned
            && ((self.replacement.is_none() && volume.exists(config)?)
                || volume.exists(
                    &volume
                        .state(directory)
                        .join(super::enrollment::RollbackRecord::NAME),
                )?
                || volume.exists(&volume.state(directory).join(super::fallback::OWNERSHIP))?)
        {
            return Err(PublishError::Configuration(format!(
                "installation destination {} is already in use; choose an empty destination or restore the existing loader",
                directory.display()
            )));
        }
        match volume.directory(directory) {
            Ok(handle) => {
                for entry in fs::read_dir(descriptor_path(&handle))? {
                    let name = entry?.file_name();
                    if self.replacement.is_some() && name == filename {
                        continue;
                    }

                    if Path::new(&name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("efi"))
                    {
                        return Err(PublishError::Configuration(format!(
                            "{} already contains an EFI loader that could use the same menu; choose another directory",
                            directory.display()
                        )));
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let image = read_loader_source(self.source)?;
        if target.firmware() != Firmware::Uefi
            || target.loader() != EfiImage::parse(&image)?.architecture
            || enrolled_digest(&image)? != Blake2bDigest::from_bytes([0; 64])
        {
            return Err(PublishError::Configuration(
                "the source must be an unenrolled Limine EFI image for the selected target".into(),
            ));
        }
        if enrolled {
            validate_enrollment(boot, menu, context, artifacts)?;
        } else if context
            .resolver
            .uki_policy()
            .is_some_and(|policy| policy.secure_boot == Some(true))
        {
            return Err(PublishError::Configuration(
                "installation with Secure Boot enabled requires [enrollment] signing settings"
                    .into(),
            ));
        }
        Ok((image, wanted))
    }

    fn backup_space(&self, volume: &MountedRoot, config: u64) -> Result<u64, PublishError> {
        if self.replacement.is_none() {
            return Ok(0);
        }
        Ok(config.saturating_add(
            volume
                .file(self.binary)?
                .metadata()?
                .len()
                .saturating_mul(2),
        ))
    }
    pub(super) fn preview(
        &self,
        volume: &MountedRoot,
        boot: &Path,
        config: &Path,
        context: DeploymentContext<'_>,
        menu: &Document,
        artifacts: &[StagedArtifact],
    ) -> Result<u64, PublishError> {
        let (image, _) = self.stage_inputs(volume, boot, config, context, menu, artifacts)?;
        let previous = match volume.file(config) {
            Ok(file) => file.metadata()?.len(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error.into()),
        };
        let size = install_space(menu.to_string().len(), image.len(), previous);
        let fallback = if context.resolver.fallback().is_some_and(|p| p.enabled) {
            (menu.to_string().len() as u64 + image.len() as u64)
                .saturating_mul(6)
                .saturating_add(256 * 1024)
        } else {
            0
        };
        Ok(size
            .saturating_add(fallback)
            .saturating_add(self.backup_space(volume, previous)?))
    }
}

fn install_space(config: usize, binary: usize, previous: u64) -> u64 {
    (config as u64)
        .saturating_add(binary as u64)
        .saturating_mul(2)
        .saturating_add(previous)
        .saturating_add(256 * 1024)
}

impl LockedConfig {
    /// Read the installation record through this deployment's verified volume.
    pub fn installed_loader(&self) -> Result<Option<InstalledLoader>, PublishError> {
        self.verify_volume()?;
        read_installed_loader(&self.volume, &self.directory)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn install_loader(
        &self,
        install: Installation<'_>,
        observed: Option<&[u8]>,
        menu: &Document,
        assets: super::publish::PublicationAssets<'_>,
        context: DeploymentContext<'_>,
        minimum_free: u64,
        observer: &mut impl PublishObserver,
    ) -> Result<PublishReport, PublishError> {
        let artifacts = assets.staged;
        self.ensure_observed(observed)?;
        let (mut image, record) = install.stage_inputs(
            &self.volume,
            &self.boot,
            &self.config,
            context,
            menu,
            artifacts,
        )?;
        let config = menu.to_string();
        let extra = install.backup_space(&self.volume, observed.map_or(0, |b| b.len() as u64))?;
        if let Some(runner) = install.runner {
            let draft = self.host_draft()?;
            fs::write(draft.path(), &image)?;
            runner.prepare(draft.path(), hash_bytes(config.as_bytes()))?;
            image = fs::read(draft.path())?;
            let parsed = EfiImage::parse(&image)?;
            if enrolled_digest(&image)? != hash_bytes(config.as_bytes())
                || parsed.architecture != context.scope.targets()[0].loader()
                || !parsed.signed
            {
                return Err(PublishError::InvalidEnrollment);
            }
        }
        let mut fallback = super::fallback::initial_fallback(
            context.resolver.fallback(),
            self,
            config.as_bytes(),
            &image,
        )?;
        let extra = extra.saturating_add(fallback.extra_bytes(
            &self.volume,
            &self.config,
            config.len(),
            true,
        )?);
        self.check_space(
            artifacts,
            install_space(
                config.len(),
                image.len(),
                observed.map_or(0, |bytes| bytes.len() as u64),
            )
            .saturating_add(extra),
            minimum_free,
        )?;
        let mut report = self.publish_assets(artifacts, observer)?;
        self.verify_artifacts(&assets, Some(context))?;
        fallback.checks = assets.checks;
        let committed = super::fallback::publish_initial(
            self,
            observed,
            config.as_bytes(),
            install.binary,
            &image,
            &record,
            install.replacement,
            fallback,
            observer,
        )?;
        report.rollback_config = committed.rollback_config;
        report.rollback_image = committed.rollback_image;
        report.config_changed = committed.config_changed;
        report.binary_changed = committed.binary_changed;
        report.warnings.extend(committed.warnings);
        report.notes.extend(committed.notes);
        Ok(report)
    }
}
