mod esp;

use std::fs;
use std::io;
use std::path::PathBuf;

use crate::arch::{
    KernelInventory, PreparedUpdate, RebuildRequest, UpdateError, UpdateRequest, UpdateTargets,
    run_update_with_build_inputs, validate_update_menu,
};
use limine_bootsmith_core::deployment::{
    DeploymentContext, LockedConfig, NoObserver, ObservedConfig, PublishError,
};
use limine_bootsmith_core::manifest::{ManifestError, ManifestPublication};
use limine_config::{
    Document,
    semantic::{DefaultPolicy, ValidationScope},
};

use super::{
    Outcome, Published, ResultData,
    args::{RecoveryPhase, Request},
    discover_entries, finish_menu, prepare_build_inputs,
    settings::{EnrollmentSettings, Settings},
    validate_source,
};

pub(super) fn run(
    settings: Settings,
    args: &Request,
    phase: &RecoveryPhase,
) -> Outcome<ResultData> {
    let overlay = esp::Overlay::open()?;
    let destination = overlay.inspect_esp(settings.esp.as_ref(), None)?;
    let expected = settings.esp.clone();
    let staging = if matches!(phase, RecoveryPhase::Publish) {
        Some(
            tempfile::Builder::new()
                .prefix("bootsmith-recovery-")
                .tempdir_in("/tmp")?,
        )
    } else {
        None
    };
    let store = staging.as_ref().map_or_else(
        || PathBuf::from("/tmp"),
        |directory| directory.path().into(),
    );
    let mut settings = settings.for_recovery(args, store, args.host.secure_boot())?;
    if let RecoveryPhase::Prepare(kernels) = phase {
        let hook = settings.hook.as_ref().expect("recovery hook defaults");
        let inventory = KernelInventory::pacman(&hook.modules)?;
        inventory.complete()?;
        validate_kernels(kernels, &inventory)?;
        fs::File::open(settings.loader_path().expect("recovery loader"))?;
        return Ok(ResultData::SnapshotValidated);
    }
    let lock = LockedConfig::acquire_recovery_overlay(
        &settings.boot,
        &settings.config,
        overlay.id,
        destination.identity.clone(),
    )?;
    settings.bind_installed_loader(&lock)?;
    let hook = settings.hook.as_ref().expect("recovery hook defaults");
    let inventory = KernelInventory::pacman(&hook.modules)?;
    inventory.complete()?;
    let managed_fallback = lock.has_fallback_record()?;
    let scope = settings.scope()?;
    let resolver =
        settings.recovery_resolver(scope.targets(), managed_fallback, &destination.identity)?;
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    if let Some(enrollment) = &settings.enrollment {
        enrollment.check_inferred_signer()?;
    }
    let lock = lock.with_recovery_context(context);
    let mut options = settings.update_options(
        hook.machine(settings.host)?,
        None,
        inventory.kernels().map(|kernel| kernel.pkgbase()),
    )?;
    options.observer = args.observer.clone();
    let mut signer = settings.enrollment.as_ref().map(EnrollmentSettings::runner);
    let mut mode = EnrollmentSettings::mode(
        settings.enrollment.as_ref(),
        signer
            .as_mut()
            .map(|runner| runner as &mut dyn limine_bootsmith_core::deployment::EnrollmentRunner),
    );
    let mut generators = settings.generators(&options);
    let mut runners: Vec<&mut dyn crate::arch::BuildRunner> = generators
        .iter_mut()
        .map(|runner| runner.as_mut() as &mut dyn crate::arch::BuildRunner)
        .collect();
    let recovered = lock.finish_pending(&mode, &mut NoObserver)?;
    let observed = lock.config_bytes()?;
    let mut failures = Vec::new();
    let parsed = observed.as_deref().and_then(|bytes| {
        let parse = || -> Outcome<Document> {
            let menu = Document::parse(std::str::from_utf8(bytes)?)?;
            validate_source(&menu)?;
            Ok(menu)
        };
        match parse() {
            Ok(menu) => Some(menu),
            Err(error) => {
                failures.push(format!("current menu: {error}"));
                None
            }
        }
    });
    let mut choices = Vec::new();
    if let Some(menu) = &parsed {
        choices.push((menu.clone(), "current menu", false, false));
    }
    match lock.backup_configs(&mode) {
        Ok(backups) => {
            for backup in backups {
                if validate_source(&backup).is_ok()
                    && parsed
                        .as_ref()
                        .is_none_or(|menu| menu.to_string() != backup.to_string())
                {
                    choices.push((backup, "verified backup", false, true));
                }
            }
        }
        Err(error) => failures.push(format!("could not read verified backups: {error}")),
    }
    choices.push((Document::parse("")?, "fresh snapshot menu", true, true));
    let mut configured = super::assets::BootFiles::new(
        settings.asset_location(&scope, Some(&lock)),
        context,
        &settings.assets,
    );
    let body = settings.entries.render(&mut configured, true)?;
    let mut completed = None;
    for (menu, name, fresh, discarded) in choices {
        let baseline = ObservedConfig {
            bytes: observed.as_deref(),
            save_original: discarded,
            retain_previous: !discarded && validate_update_menu(&menu, &scope).is_ok(),
        };
        let mut options = options.clone();
        let mut warnings = Vec::new();
        if settings.limine.manages_default() {
            options.menu_update.default_entry = DefaultPolicy::AllowChange;
        }
        let Some(menu) = snapshot_menu(
            &menu,
            &body,
            &scope,
            &options.menu_update.default_entry,
            name,
            fresh,
            &mut failures,
        )?
        else {
            continue;
        };
        if fresh {
            match discover_entries(
                &settings,
                &menu,
                context,
                lock.boot_directory(),
                &mut options,
            ) {
                Ok(discovered) => warnings.extend(discovered),
                Err(error) => {
                    warnings.push(format!("could not discover optional boot entries: {error}"))
                }
            }
        }
        match run_update_with_build_inputs(
            &lock,
            UpdateRequest {
                inventory: &inventory,
                targets: UpdateTargets {
                    request: RebuildRequest::Snapshot,
                    unavailable: Default::default(),
                },
                options: &options,
                deployment: ManifestPublication {
                    context,
                    mode: mode.reborrow(),
                    minimum_free_bytes: settings.minimum_free()?,
                },
                retention: settings
                    .retention
                    .as_ref()
                    .expect("recovery retention defaults"),
                producer_directory: &hook.producer_store,
            },
            &mut runners,
            &mut NoObserver,
            PreparedUpdate {
                reserved: &configured.artifacts,
                menu: &menu,
                baseline,
                fresh,
            },
            |options| prepare_build_inputs(&settings, &configured, options),
            |candidate, staged| finish_menu(&settings, candidate, &menu, &configured, staged),
        ) {
            Ok(result) => {
                warnings.extend(result.warnings);
                completed = Some((result.publication, warnings, name));
                break;
            }
            Err(error) if !fresh && unusable_config(&error) => {
                failures.push(format!("{name}: {error}"))
            }
            Err(error) => return Err(error.into()),
        }
    }
    let (publication, warnings, source) =
        completed.ok_or_else(|| io::Error::other("no bootable snapshot menu"))?;
    overlay.inspect_esp(
        expected.as_ref(),
        Some(esp::CopyBudget {
            destination: &destination,
            reserve: settings.minimum_free()?,
        }),
    )?;
    let mut output = Published::new(Some(publication), None, recovered);
    output.snapshot_source = Some(source.into());
    output.warnings.extend(failures);
    output.warnings.extend(warnings);
    if managed_fallback && !settings.maintains_fallback() {
        output.warnings.push(
            "the managed EFI fallback was left unchanged and may boot kernels absent from the restored snapshot".into(),
        );
    }
    Ok(output.into())
}

fn snapshot_menu(
    menu: &Document,
    entries: &str,
    scope: &ValidationScope,
    default: &DefaultPolicy,
    name: &str,
    fresh: bool,
    failures: &mut Vec<String>,
) -> Outcome<Option<Document>> {
    match super::entries::replace_with_default(menu, entries, scope, default, true) {
        Ok(menu) => Ok(Some(menu)),
        Err(error) if !fresh => {
            failures.push(format!("{name}: {error}"));
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn unusable_config(error: &UpdateError) -> bool {
    matches!(
        error,
        UpdateError::InvalidConfig(_)
            | UpdateError::InvalidMetadata(_)
            | UpdateError::Publication(PublishError::EnrollmentReference { .. })
            | UpdateError::Manifest(
                ManifestError::Managed(_)
                    | ManifestError::Publication(PublishError::EnrollmentReference { .. })
            )
    )
}

fn validate_kernels(kernels: &[PathBuf], inventory: &KernelInventory) -> Outcome<()> {
    for path in kernels {
        if !inventory.kernels().any(|kernel| kernel.vmlinuz() == *path) {
            return Err(io::Error::other(format!("invalid snapshot kernel {path:?}")).into());
        }
    }
    if kernels.is_empty() {
        return Err(io::Error::other("CachyOS Recovery did not supply a snapshot kernel").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_requires_snapshot_kernel_paths_from_the_inventory() {
        let kernel = crate::arch::InstalledKernel::new(
            "6.1",
            "linux".parse().unwrap(),
            "/snapshot/modules/6.1".into(),
        )
        .unwrap();
        let inventory = KernelInventory::authoritative([kernel]).unwrap();
        let valid = PathBuf::from("/snapshot/modules/6.1/vmlinuz");
        assert!(validate_kernels(std::slice::from_ref(&valid), &inventory).is_ok());
        assert!(validate_kernels(&[], &inventory).is_err());
        assert!(
            validate_kernels(&[valid, "/live/modules/6.1/vmlinuz".into()], &inventory).is_err()
        );
    }

    #[test]
    fn a_removed_settings_default_keeps_the_current_snapshot_menu() {
        let menu = Document::parse(concat!(
            "default_entry: 1\n",
            "# Begin Bootsmith settings entries\n",
            "/Declared\nprotocol: linux\npath: boot():/configured\n",
            "#@bootsmith-settings declared\n",
            "# End Bootsmith settings entries\n",
            "/Manual\nprotocol: linux\npath: boot():/manual\n",
        ))
        .unwrap();
        let target = "UEFI/x86-64/x86-64".parse().unwrap();
        let mut failures = Vec::new();
        let updated = snapshot_menu(
            &menu,
            "",
            &ValidationScope::Single(target),
            &DefaultPolicy::Preserve,
            "current menu",
            false,
            &mut failures,
        )
        .unwrap()
        .unwrap();

        assert!(failures.is_empty());
        assert!(matches!(
            updated.semantic(target).unwrap().default_entry(),
            limine_config::semantic::DefaultEntry::Absent
        ));
        assert!(updated.to_string().contains("/Manual"));
        assert!(!updated.to_string().contains("/Declared"));
    }

    #[test]
    fn broken_settings_markers_do_not_discard_a_verified_backup() {
        let backup = "/Snapshot\nprotocol: linux\npath: boot():/vmlinuz\n";
        let active = format!("{backup}# Begin Bootsmith settings entries\n");
        let scope = ValidationScope::Single("UEFI/x86-64/x86-64".parse().unwrap());
        let mut failures = Vec::new();
        let chosen = [
            ("current menu", active.as_str()),
            ("verified backup", backup),
        ]
        .into_iter()
        .find_map(|(name, source)| {
            let menu = Document::parse(source).unwrap();
            validate_source(&menu).unwrap();
            snapshot_menu(
                &menu,
                "",
                &scope,
                &DefaultPolicy::Preserve,
                name,
                false,
                &mut failures,
            )
            .unwrap()
            .map(|menu| (name, menu))
        })
        .unwrap();
        assert_eq!(chosen.0, "verified backup");
        assert_eq!(chosen.1.to_string(), backup);
        assert_eq!(
            failures,
            ["current menu: unterminated Bootsmith settings entries"]
        );
    }
}
