use super::*;
use limine_config::semantic::{AuthoredDigest, FileRole, ResourceRef};

#[derive(Debug, thiserror::Error)]
#[error("could not restore backup {id}: {source}")]
pub struct RestoreFailure {
    pub id: String,
    #[source]
    pub source: Box<dyn Error>,
}

pub(super) fn inspect(
    settings: &Settings,
    context: DeploymentContext<'_>,
    action: &Backup,
) -> Outcome<ResultData> {
    let history = backup_history(
        &settings.boot,
        &settings.config,
        context,
        &settings.retention.clone().unwrap_or_default(),
    )?;
    match action {
        Backup::List => Ok(ResultData::Backups {
            records: history.records,
            active_error: history.active.err(),
        }),
        Backup::Show { id } | Backup::Diff { id } => {
            let config = history.find(id)?.config()?.to_owned();
            Ok(ResultData::SavedConfig {
                config,
                active: matches!(action, Backup::Diff { .. })
                    .then(|| history.active_config().map(str::to_owned))
                    .transpose()?,
                active_error: history.active.err(),
            })
        }
        Backup::Restore(_) => Err("restore requires the writer lock".into()),
    }
}

fn verify(document: &Document, context: DeploymentContext<'_>) -> Outcome<()> {
    validate_source(document)?;
    validate_update_menu(document, context.scope)?;
    limine_bootsmith_core::ownership::generated_ranges(&document.to_string())?;
    for &target in context.scope.targets() {
        let view = document.semantic(target)?;
        for entry in view.entries() {
            if entry.visible()? {
                crate::arch::verify_firmware_entry(entry, context)?;
            }
        }
        for file in view.files() {
            if let Some(entry) = file.option().entry()
                && !entry.visible()?
            {
                continue;
            }
            let location = file.checksum_target()?;
            if matches!(location.resource(), ResourceRef::Tftp(_)) {
                return Err("cannot verify a remote boot file for restore".into());
            }
            let binding = context.resolver.bind(target, location)?;
            let path = binding.host_path();
            let metadata = path
                .metadata()
                .map_err(|e| io::Error::other(format!("{}: {e}", path.display())))?;
            if !metadata.is_file() || metadata.len() == 0 {
                return Err(PublishError::InvalidAsset(path.into()).into());
            }
            if file.role() == FileRole::EfiImage {
                assets::validate_efi(context.resolver, path, location.compression(), &[target])?;
            }
            match file.authored_digest()? {
                AuthoredDigest::Missing => {}
                AuthoredDigest::Valid(value) if hash_file(path)? == value => {}
                _ => return Err(PublishError::InvalidAsset(path.into()).into()),
            }
        }
    }
    Ok(())
}

pub(super) fn restore(
    lock: &LockedConfig,
    settings: &Settings,
    document: &Document,
    selector: &BackupSelector,
    context: DeploymentContext<'_>,
    recovery: Option<PublishReport>,
    mut mode: PublicationMode<'_>,
) -> Outcome<ResultData> {
    let history = lock.backup_history(document, &settings.retention.clone().unwrap_or_default())?;
    let record = match selector {
        BackupSelector::Id(id) => history.find(id)?,
        BackupSelector::Previous => history.previous()?,
    };
    let restore = || -> Outcome<ResultData> {
        let candidate = Document::parse(record.config()?)?;
        verify(&candidate, context)?;
        if matches!(mode, PublicationMode::Enrolled { .. }) {
            validate_enrollment(&settings.boot, &candidate, context, &[])?;
        }
        let mut outcome = Published::new(None, None, recovery);
        outcome.restored = Some(record.id.clone());
        if record.active {
            lock.sync_unchanged_config(document, &mut NoObserver)?;
        } else {
            if let Some(enrollment) = &settings.enrollment {
                enrollment.check_inferred_signer()?;
            }
            let request = PublicationRequest {
                before: document,
                candidate: &candidate,
                artifacts: &[],
                mode: mode.reborrow(),
                context: Some(context),
                minimum_free_bytes: settings.minimum_free()?,
                generation: None,
            };
            let mut change = lock.prepare(request)?.apply(&mut NoObserver)?;
            record_backup_rotation(lock, &mut change.report, context, settings);
            outcome.report = Some(change.report);
            outcome
                .warnings
                .push("A later update can regenerate settings-owned entries.".into());
        }
        Ok(outcome.into())
    };
    restore().map_err(|source| {
        RestoreFailure {
            id: record.id.clone(),
            source,
        }
        .into()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use limine_config::semantic::ValidationScope;

    #[test]
    fn firmware_restore_checks_unique_visible_options_against_recorded_identity() {
        let scope = ValidationScope::Single("UEFI/x86-64/x86-64".parse().unwrap());
        let fingerprint = hash_bytes(b"drive");
        let doc = Document::parse(&format!(
            "/Boot\nprotocol: efi_boot_entry\nentry: Drive\nbootsmith_firmware: {fingerprint}\n/Hidden\nif_arch: aarch64\nprotocol: efi_boot_entry\nentry: Other\n"
        )).unwrap();
        let check = |resolver: &DiskResolver| {
            verify(
                &doc,
                DeploymentContext {
                    scope: &scope,
                    resolver,
                },
            )
        };
        let mut resolver = DiskResolver::new();
        resolver.record_firmware_option("Drive", Some(hash_bytes(b"another drive")));
        assert!(check(&resolver).is_err());
        let mut resolver = DiskResolver::new();
        resolver.record_firmware_option("Drive", Some(fingerprint));
        check(&resolver).unwrap();
        resolver.record_firmware_option("DRIVE", Some(fingerprint));
        assert!(check(&resolver).is_err());
    }
}
