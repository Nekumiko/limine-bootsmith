mod args;
mod assets;
mod boot_options;
mod check;
mod checksums;
mod entries;
mod firmware;
mod globals;
mod inspection;
mod manual;
mod output;
mod recovery;
mod settings;

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Write as _;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use limine_bootsmith::{
    arch::{
        HookCandidate, HookError, HookRequest, HookResult, HookTargets, KernelInventory, Pkgbase,
        PreparedHook, RebuildRequest, read_targets, record_removals, run_hook_with_build_inputs,
        validate_update_menu,
    },
    config::{
        Document,
        semantic::{BootTarget, DefaultEntry, DefaultPolicy, FileRole, Firmware, Timeout},
    },
    deployment::*,
    generators::build_variant_suffix,
    managed::{ChangeKind, MenuUpdatePolicy, MenuUpdateSummary},
    manifest::{ManifestInput, ManifestPublication, plan_manifest_inputs, plan_produced_entries},
};
use serde_json::json;

use self::{
    args::*,
    assets::BootFiles,
    inspection::{inspect_entry, inspect_list},
    manual::{EditResult, edit},
    output::{
        JsonDetails, PlannedBuild, ResultOutput, UpdatePreview, heading, terminal, write_output,
    },
    settings::{EnrollmentSettings, OUTPUT_DIR_ENV, Settings},
};

type Outcome<T> = Result<T, Box<dyn Error>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum MenuSource {
    Existing,
    CreateIfMissing,
    Reset,
}

pub(super) fn run() -> ExitCode {
    let mut args = match Cli::try_parse() {
        Ok(args) => args,
        Err(error)
            if error.use_stderr()
                && std::env::args_os()
                    .skip(1)
                    .take_while(|arg| arg != "--")
                    .any(|arg| arg == "--json") =>
        {
            return write_output(
                Err(output::UsageError(
                    error
                        .to_string()
                        .trim()
                        .trim_start_matches("error: ")
                        .to_owned(),
                )
                .into()),
                None,
                true,
                Color::Never,
            );
        }
        Err(error) => error.exit(),
    };
    if let Err(error) = args.validate_overrides() {
        return write_output(Err(error.into()), None, args.json, args.color);
    }
    args.color =
        output::configure_color(args.color, matches!(args.command, Operation::Hook { .. }));
    let output_dir = std::env::var_os(OUTPUT_DIR_ENV);
    let output_dir = output_dir.as_deref().map(Path::new);
    if let Operation::Check(check) = &args.command {
        return self::check::run(&args, check, output_dir);
    }
    match load_settings(&args, output_dir, Settings::load) {
        Err(error) => write_output(Err(error), None, args.json, args.color),
        Ok(settings) => {
            if output_dir.is_none()
                && let Operation::RecoveryRollback { phase } = args.command
            {
                let result = recovery::run(settings.unwrap_or_default(), &args, phase);
                return write_output(result, None, args.json, args.color);
            }
            let settings = if let Some(output_dir) = output_dir {
                if matches!(args.command, Operation::Install { .. }) {
                    return write_output(
                        Err(
                            io::Error::other("install requires a mounted EFI System Partition")
                                .into(),
                        ),
                        None,
                        args.json,
                        args.color,
                    );
                }
                settings
                    .unwrap_or_default()
                    .for_local_output(&args, output_dir)
                    .map(Some)
            } else if matches!(
                args.command,
                Operation::Hook { .. }
                    | Operation::Install { .. }
                    | Operation::Update { .. }
                    | Operation::Rebuild { .. }
                    | Operation::Reset { .. }
                    | Operation::Refresh(_)
                    | Operation::Cleanup { .. }
            ) {
                Settings::for_bound_command(settings, &args).map(Some)
            } else {
                match &args.command {
                    Operation::List(i) | Operation::Show { inspection: i, .. }
                        if i.config.is_none() =>
                    {
                        settings
                            .unwrap_or_default()
                            .read_binding(&args, i.target.is_none())
                            .map(Some)
                    }
                    _ => Settings::for_operation(settings, &args.command),
                }
            };
            let settings = match settings {
                Ok(settings) => settings,
                Err(error) => return write_output(Err(error), None, args.json, args.color),
            };
            let path = match &args.command {
                Operation::List(inspection) | Operation::Show { inspection, .. } => {
                    inspection.config.as_deref()
                }
                _ => None,
            }
            .or_else(|| settings.as_ref().map(|settings| settings.config.as_path()))
            .map(Path::to_owned);
            let outcome = execute(&args, settings);
            write_output(outcome, path.as_deref(), args.json, args.color)
        }
    }
}

fn load_settings(
    args: &Cli,
    output_dir: Option<&Path>,
    load: impl FnOnce(Option<&Path>) -> Outcome<Option<Settings>>,
) -> Outcome<Option<Settings>> {
    let standalone = matches!(
        &args.command,
        Operation::List(i) | Operation::Show { inspection: i, resolve: false, .. }
            if i.config.is_some() && i.target.is_some()
    );
    if standalone && args.settings.is_none() && output_dir.is_none() {
        Ok(None)
    } else {
        load(args.settings.as_deref())
    }
}

fn capture_removals(
    settings: &Settings,
    input: impl io::BufRead,
    inventory: impl FnOnce(&Path) -> Result<KernelInventory, HookError>,
) -> Outcome<ResultOutput> {
    let lock = settings.lock()?;
    let hook = settings.hook.as_ref().expect("hook defaults");
    let machine = hook.machine()?;
    let inventory = inventory(&hook.modules)?;
    let queued = record_removals(&lock, machine, input, &inventory)?;
    Ok(ResultOutput::new(
        "Recorded kernel removal intent",
        json!({
            "queued": queued.into_iter().map(|base| base.to_string()).collect::<Vec<_>>(),
        }),
    ))
}

fn execute(args: &Cli, settings: Option<Settings>) -> Outcome<ResultOutput> {
    match &args.command {
        Operation::List(inspection) => {
            let (path, target) = Settings::inspection(settings.as_ref(), inspection)?;
            inspect_list(&inspect_config(&path)?.semantic(target)?)
        }
        Operation::Show {
            inspection,
            selection,
            resolve,
        } => {
            let (path, target) = Settings::inspection(settings.as_ref(), inspection)?;
            let resolver = if *resolve {
                let settings = require_settings(settings.as_ref())?;
                if path.canonicalize()? != settings.config.canonicalize()? {
                    return Err(io::Error::other(
                        "--resolve requires settings that bind the inspected config to a volume",
                    )
                    .into());
                }
                Some(settings.resolver(&[target])?)
            } else {
                None
            };
            inspect_entry(
                &inspect_config(&path)?.semantic(target)?,
                selection,
                resolver.as_ref(),
            )
        }
        _ => mutate(args, require_settings(settings)?),
    }
}

fn require_settings<T>(settings: Option<T>) -> Outcome<T> {
    settings
        .ok_or_else(|| io::Error::other("supply a TOML settings file with --settings FILE").into())
}

fn registration_priority(
    operation: &Operation,
    installing_loader: bool,
    owned: bool,
    pending: Option<PendingInstallation>,
) -> Option<firmware::Priority> {
    use firmware::Priority::{First, Preserve};
    match operation {
        Operation::Install {
            preserve_boot_order: true,
            ..
        } => Some(Preserve),
        Operation::Install { .. }
        | Operation::Hook {
            phase: HookPhase::Bootstrap,
        } => Some(First),
        // The journal predates any ownership marker published by this switch.
        _ if installing_loader => Some(match pending {
            Some(PendingInstallation::First) => First,
            Some(PendingInstallation::Repair) => Preserve,
            None if owned => Preserve,
            None => First,
        }),
        _ => None,
    }
}

fn mutate(args: &Cli, mut settings: Settings) -> Outcome<ResultOutput> {
    let operation = &args.command;
    let dry_run = operation.dry_run();
    if let Operation::Maintenance(Maintenance::Recover { restore_previous }) = operation {
        if settings.pending_installation.is_some() && !restore_previous {
            firmware::require_disk_menu()?;
        }
        let lock = settings.lock()?;
        let recovery_scope = settings.scope().ok();
        let recovery_resolver = recovery_scope
            .as_ref()
            .map(|scope| settings.resolver(scope.targets()))
            .transpose()?;
        let lock = match recovery_scope.as_ref().zip(recovery_resolver.as_ref()) {
            Some((scope, resolver)) => {
                lock.with_recovery_context(DeploymentContext { scope, resolver })
            }
            None => lock,
        };
        let action = if *restore_previous {
            RecoveryAction::RestorePrevious
        } else {
            RecoveryAction::Finish
        };
        let report = match settings.loader_path() {
            Some(binary) => lock.recover_enrollment_for(binary, action, &mut NoObserver)?,
            None => lock.recover_enrollment(action, &mut NoObserver)?,
        };
        return publication_output(report, None, None);
    }
    if matches!(
        operation,
        Operation::Hook {
            phase: HookPhase::CaptureRemovals
        }
    ) {
        return capture_removals(&settings, io::stdin().lock(), KernelInventory::pacman);
    }
    let installation = settings.initial_installation;
    let install = matches!(operation, Operation::Install { .. });
    let register = registration_priority(
        operation,
        installation,
        settings.owned_installation,
        settings.pending_installation,
    );
    // Owned bootstrap must publish deferred kernel changes even if NVRAM is unavailable.
    if let Some(priority) = register
        && (installation || install)
        && settings.pending_installation.is_none()
    {
        firmware::require_disk_menu()?;
        settings.check_installation_registration(priority)?;
        if !installation && settings.owned_installation && settings.config.is_file() {
            if dry_run {
                settings.verify_installed_pair()?;
                return Ok(ResultOutput::new(
                    format!("Checked installed menu\n  {}", priority.description()),
                    json!({"config":settings.config,"rebuilt":false,"firmware":priority.plan()}),
                ));
            }
            let lock = settings.lock()?;
            settings.bind_installed_loader(&lock)?;
            let registration = settings.register_installation(priority)?;
            let mut output = ResultOutput::new(
                "Verified installed menu",
                json!({"config":settings.config,"rebuilt":false}),
            );
            report_registration(&mut output, registration);
            return Ok(output);
        }
    }
    let (install_lock, recovered_installation) = if installation && !dry_run {
        let scope = settings.scope()?;
        let resolver = settings.resolver(scope.targets())?;
        let lock = settings.lock()?.with_recovery_context(DeploymentContext {
            scope: &scope,
            resolver: &resolver,
        });
        let report = lock.recover_initial_installation(
            settings.loader_path().expect("installation loader bound"),
            &mut NoObserver,
        )?;
        if report.is_some() {
            settings
                .finish_initial_installation(&lock)
                .map_err(|error| {
                    registration_pending(args, register.expect("recovered installation"), error)
                })?;
        }
        (Some(lock), report)
    } else {
        (None, None)
    };
    let recovered = recovered_installation.is_some();
    let result = publish_request(
        args,
        &settings,
        install_lock,
        recovered_installation,
        register,
    );
    if recovered {
        result.map_err(|error| {
            registration_pending(args, register.expect("recovered installation"), error)
        })
    } else {
        result
    }
}

fn publish_request(
    args: &Cli,
    settings: &Settings,
    install_lock: Option<LockedConfig>,
    recovered_installation: Option<PublishReport>,
    register: Option<firmware::Priority>,
) -> Outcome<ResultOutput> {
    let operation = &args.command;
    let dry_run = operation.dry_run();
    let phase = publication_phase(operation, recovered_installation.is_some());
    if recovered_installation.is_some() && phase.is_none() {
        let mut output = publication_output(recovered_installation, None, None)?;
        if let Some(priority) = register {
            match settings.register_installation(priority) {
                Ok(registration) => report_registration(&mut output, registration),
                Err(error) => {
                    report_pending_registration(&mut output, args, priority, &error.to_string())
                }
            }
        }
        return Ok(output);
    }
    let refresh = matches!(
        operation,
        Operation::Refresh(_) | Operation::Checksums(Checksums::Refresh { .. })
    );
    let scope = settings.scope()?;
    let mut resolver = settings.resolver(scope.targets())?;
    if refresh {
        resolver.keep_loader_version();
    }
    let context = DeploymentContext {
        scope: &scope,
        resolver: &resolver,
    };
    if let Operation::Maintenance(Maintenance::Prune { .. }) | Operation::Cleanup { .. } = operation
    {
        let mut retention = settings.retention.clone().unwrap_or_default();
        if matches!(
            operation,
            Operation::Cleanup {
                complete_inventory: true,
                ..
            }
        ) {
            retention.complete_inventory = true;
        }
        let report = if dry_run {
            preview_prune(&settings.boot, &settings.config, context, &retention)?
        } else {
            settings
                .lock()?
                .prune(context, &retention, false, &mut NoObserver)?
        };
        let details = !matches!(operation, Operation::Cleanup { details: false, .. });
        return prune_output(report, dry_run, details);
    }
    if let Some(enrollment) = &settings.enrollment {
        if settings.initial_installation || settings.owned_installation {
            enrollment.check_inputs()?;
        }
        if !settings.initial_installation {
            enrollment.check_inferred_signer()?;
        }
    }
    let mut manifest_text = String::new();
    let source = match operation {
        _ if settings.replacement.is_some() => MenuSource::Reset,
        Operation::Update { .. } | Operation::Install { .. } => MenuSource::CreateIfMissing,
        Operation::Reset { .. } => MenuSource::Reset,
        Operation::Hook { .. } if settings.initial_installation || settings.owned_installation => {
            MenuSource::CreateIfMissing
        }
        _ => MenuSource::Existing,
    };
    let package = match operation {
        Operation::Rebuild { pkgbase, .. } => pkgbase.as_ref(),
        _ => None,
    };
    let default = match operation {
        Operation::Update { default, .. } => default.into(),
        _ => DefaultPolicy::Preserve,
    };
    let install_source = settings
        .initial_installation
        .then(|| settings.installation_source())
        .transpose()?;
    if dry_run
        && matches!(
            operation,
            Operation::Install { .. }
                | Operation::Update { .. }
                | Operation::Rebuild { .. }
                | Operation::Reset { .. }
        )
    {
        let mut signer = settings.enrollment.as_ref().map(EnrollmentSettings::runner);
        let mode = publication_mode(
            settings,
            install_source.as_deref(),
            signer
                .as_mut()
                .map(|runner| runner as &mut dyn EnrollmentRunner),
        );
        return preview_update(
            settings,
            register,
            default,
            package,
            source,
            ManifestPublication {
                context,
                mode,
                minimum_free_bytes: settings.minimum_free()?,
            },
        );
    }
    if let Operation::Deploy { manifests, .. } = operation
        && manifests.iter().any(|path| path == Path::new("-"))
    {
        io::stdin().read_to_string(&mut manifest_text)?;
    }
    let lock = if dry_run {
        None
    } else {
        Some(
            install_lock
                .map_or_else(|| settings.lock(), Ok)?
                .with_recovery_context(context),
        )
    };
    let mut signer = settings.enrollment.as_ref().map(EnrollmentSettings::runner);
    let mut reenrollment = settings
        .enrollment
        .as_ref()
        .map(EnrollmentSettings::reenrollment);
    let runner: Option<&mut dyn EnrollmentRunner> = if refresh {
        reenrollment
            .as_mut()
            .map(|runner| runner as &mut dyn EnrollmentRunner)
    } else {
        signer
            .as_mut()
            .map(|runner| runner as &mut dyn EnrollmentRunner)
    };
    let mut mode = publication_mode(settings, install_source.as_deref(), runner);
    let min_free = settings.minimum_free()?;
    if let Some(phase) = phase {
        return execute_hook(
            lock.as_ref().expect("hook always uses the writer lock"),
            settings,
            HookInvocation {
                args,
                phase,
                default,
                package,
                source,
                installation: settings.initial_installation,
                register,
            },
            ManifestPublication {
                context,
                mode,
                minimum_free_bytes: min_free,
            },
            recovered_installation,
        );
    }
    let (document, recovery) = match &lock {
        Some(lock) if refresh => {
            let recovery = lock.finish_pending(&mode, &mut NoObserver)?;
            (lock.read()?, recovery)
        }
        Some(lock) => lock.begin(&mode, &mut NoObserver)?,
        None => (inspect_config(&settings.config)?, None),
    };
    if let Operation::Deploy { manifests, options } = operation {
        let policy = MenuUpdatePolicy {
            default_entry: (&options.default).into(),
            ..MenuUpdatePolicy::default()
        };
        let inputs = manifests
            .iter()
            .map(|path| {
                if path == Path::new("-") {
                    ManifestInput::Text {
                        contents: &manifest_text,
                        artifact_directory: Path::new("."),
                    }
                } else {
                    ManifestInput::File(path)
                }
            })
            .collect::<Vec<_>>();
        let plan = plan_manifest_inputs(&document, &scope, &inputs, &policy)?;
        let mut result = match &lock {
            Some(lock) => {
                let mut durable = plan.apply(
                    lock,
                    &document,
                    ManifestPublication {
                        context,
                        mode,
                        minimum_free_bytes: min_free,
                    },
                    &mut NoObserver,
                )?;
                record_backup_rotation(lock, &mut durable.report, context, settings);
                publication_output(Some(durable.report), None, recovery)?
            }
            None => {
                let preview = plan.preview_status(
                    &settings.boot,
                    &settings.config,
                    &document,
                    ManifestPublication {
                        context,
                        mode,
                        minimum_free_bytes: min_free,
                    },
                )?;
                let mut output = publication_output(None, Some(preview.would_change), None)?;
                output.warnings.extend(preview.warnings);
                output.json_details = Some(JsonDetails::EfiImages(preview.efi_images));
                if preview.would_change {
                    output.data["candidate_config"] = json!(plan.candidate().to_string());
                }
                output
            }
        };
        result.data["generation"] = json!(plan.generation().to_string());
        include_menu_changes(&mut result, plan.summary());
        return Ok(result);
    }

    let target = settings.primary()?;
    let mut files = BootFiles::new(
        settings.asset_location(context.scope, lock.as_ref()),
        context,
        &settings.assets,
    );
    let EditResult {
        candidate,
        implicit_default_changed,
    } = match operation {
        Operation::Refresh(args) => checksums::refresh(&document, context, target, args)?.into(),
        _ => edit(operation, &document, &mut files, target)?,
    };
    let request = PublicationRequest {
        before: &document,
        candidate: &candidate,
        artifacts: &files.artifacts,
        mode: mode.reborrow(),
        context: Some(context),
        minimum_free_bytes: min_free,
        generation: None,
    };
    let mut output = if let Some(lock) = &lock {
        let source = document.to_string();
        let prepared = if refresh {
            lock.prepare_observed(
                request,
                ObservedConfig {
                    bytes: Some(source.as_bytes()),
                    save_original: false,
                    retain_previous: true,
                },
            )?
        } else {
            lock.prepare(request)?
        };
        let mut report = prepared.apply(&mut NoObserver)?;
        record_backup_rotation(lock, &mut report.report, context, settings);
        publication_output(Some(report.report), None, recovery)?
    } else {
        preview_output(settings, request, refresh)?
    };
    include_default_changes(&mut output, &implicit_default_changed);
    output.warnings.extend(files.warnings);
    Ok(output)
}

fn publication_mode<'a>(
    settings: &'a Settings,
    source: Option<&'a Path>,
    runner: Option<&'a mut dyn EnrollmentRunner>,
) -> PublicationMode<'a> {
    if let Some(source) = source {
        PublicationMode::Install(Installation {
            replacement: settings.replacement,
            binary: settings.loader_path().expect("installation loader bound"),
            source,
            runner,
        })
    } else {
        EnrollmentSettings::mode(settings.enrollment.as_ref(), runner)
    }
}

fn record_backup_rotation(
    lock: &LockedConfig,
    report: &mut PublishReport,
    context: DeploymentContext<'_>,
    settings: &Settings,
) {
    let defaults = RetentionPolicy::default();
    let retention = settings.retention.as_ref().unwrap_or(&defaults);
    match lock.rotate_backups(context, retention, &mut NoObserver) {
        Ok(backups) => report.retention = Some(backups),
        Err(error) => report.warnings.push(error.to_string()),
    }
}

fn preview_output(
    settings: &Settings,
    request: PublicationRequest<'_>,
    edited: bool,
) -> Outcome<ResultOutput> {
    let (would_change, warnings) = if edited {
        preview_edited_publication(&settings.boot, &settings.config, &request)?
    } else {
        preview_publication_status(&settings.boot, &settings.config, &request)?
    };
    let mut output = publication_output(None, Some(would_change), None)?;
    if would_change {
        output.data["candidate_config"] = json!(request.candidate.to_string());
    }
    output.warnings.extend(warnings);
    Ok(output)
}

fn publication_output(
    report: Option<PublishReport>,
    preview: Option<bool>,
    recovery: Option<PublishReport>,
) -> Outcome<ResultOutput> {
    let (mut text, value) = match preview {
        Some(would_change) => (
            if would_change {
                "Preview: deployment would change"
            } else {
                "Preview: already current"
            }
            .to_owned(),
            json!({"would_change": would_change}),
        ),
        None => {
            let changed = report.as_ref().is_some_and(|report| {
                report.config_changed || report.binary_changed || !report.published.is_empty()
            });
            (
                if changed {
                    "Published deployment"
                } else {
                    "Already current"
                }
                .to_owned(),
                json!({"changed": changed}),
            )
        }
    };
    for (name, path) in [
        (
            "config",
            report
                .as_ref()
                .and_then(|report| report.rollback_config.as_ref())
                .or_else(|| {
                    recovery
                        .as_ref()
                        .and_then(|report| report.rollback_config.as_ref())
                }),
        ),
        (
            "EFI image",
            report
                .as_ref()
                .and_then(|report| report.rollback_image.as_ref())
                .or_else(|| {
                    recovery
                        .as_ref()
                        .and_then(|report| report.rollback_image.as_ref())
                }),
        ),
    ] {
        if let Some(path) = path {
            write!(
                text,
                "\nRollback {name}  {}",
                terminal(&path.display().to_string())
            )?;
        }
    }
    let mut output = ResultOutput::new(text, value);
    output.publication_mark = preview.is_none();
    for report in report.iter().chain(recovery.iter()) {
        output.warnings.extend(report.warnings.iter().cloned());
        output.notes.extend(report.notes.iter().cloned());
    }
    if preview.is_none() {
        output.json_details = Some(JsonDetails::Publication {
            report: report.map(Box::new),
            recovery: recovery.map(Box::new),
        });
    }
    Ok(output)
}

fn include_default_changes(output: &mut ResultOutput, targets: &[BootTarget]) {
    output.data["implicit_default_changed"] =
        json!(targets.iter().map(ToString::to_string).collect::<Vec<_>>());
}

fn include_menu_changes(output: &mut ResultOutput, summary: &MenuUpdateSummary) {
    output.data["entries"] = json!(
        summary
            .entries
            .iter()
            .map(|change| json!({
                "id": format!("{}/{}", change.machine, change.key.legacy_tag()),
                "change": match change.kind {
                 ChangeKind::Inserted => "inserted",
                 ChangeKind::Updated => "updated",
                 ChangeKind::Removed => "removed",
                 _ => "already_current",
            },
            }))
            .collect::<Vec<_>>()
    );
    include_default_changes(output, &summary.implicit_default_changed);
}

const INCOMPLETE_INVENTORY: &str = "the retained config and volume inventory is incomplete";
const REFERENCED_ASSET: &str = "a retained config references this artifact";
const REFERENCED_BACKUP: &str = "a retained config references an older backup";

fn prune_output(report: PruneReport, preview: bool, details: bool) -> Outcome<ResultOutput> {
    let mut human = heading(if preview {
        "Cleanup preview"
    } else {
        "Cleanup"
    });
    let assets = report.assets.removed.len();
    let backups = report.retired_pairs.len();
    let records = report.stale_records.len();
    if assets + backups + records == 0 {
        human.push_str(if preview {
            "\n  No files eligible for cleanup"
        } else {
            "\n  No files removed"
        });
    } else {
        let verb = if preview { "Would remove" } else { "Removed" };
        write!(
            human,
            "\n  {verb} {assets} managed artifacts, {backups} backups and {records} stale inventory records"
        )?;
    }
    let referenced = report
        .assets
        .retained
        .iter()
        .filter(|(_, reason)| reason == REFERENCED_ASSET)
        .count();
    let unconfirmed = report
        .assets
        .retained
        .iter()
        .filter(|(_, reason)| reason == INCOMPLETE_INVENTORY)
        .count();
    if referenced > 0 {
        write!(
            human,
            "\n  Artifacts used by retained boot menus  {referenced}"
        )?;
    }
    if report
        .blockers
        .iter()
        .any(|reason| reason == INCOMPLETE_INVENTORY)
    {
        if unconfirmed > 0 {
            write!(
                human,
                "\n  Artifacts with no references in scanned menus  {unconfirmed}"
            )?;
        }
        human.push_str("\n  Use cleanup --complete-inventory once settings account for every boot menu and volume that can use these files");
    }
    if details {
        if report
            .blockers
            .iter()
            .any(|reason| reason == REFERENCED_BACKUP)
        {
            human.push_str("\n  A retained boot menu still references an older backup");
        }
        for (label, paths) in [
            ("Managed artifacts", report.assets.removed.as_slice()),
            ("Backups", report.retired_pairs.as_slice()),
        ] {
            if !paths.is_empty() {
                write!(
                    human,
                    "\n{}",
                    heading(&format!(
                        "{label} {}",
                        if preview {
                            "eligible for removal"
                        } else {
                            "removed"
                        }
                    ))
                )?;
                for path in paths {
                    write!(human, "\n  {}", cleanup_path(path))?;
                }
            }
        }
        if unconfirmed > 0 {
            write!(human, "\n{}", heading("Awaiting inventory confirmation"))?;
            for (path, reason) in &report.assets.retained {
                if reason == INCOMPLETE_INVENTORY {
                    write!(human, "\n  {}", cleanup_path(path))?;
                }
            }
        }
        for reason in report
            .blockers
            .iter()
            .filter(|reason| !matches!(reason.as_str(), INCOMPLETE_INVENTORY | REFERENCED_BACKUP))
        {
            write!(human, "\n  {}", terminal(reason))?;
        }
        for (path, reason) in &report.assets.retained {
            if !matches!(reason.as_str(), REFERENCED_ASSET | INCOMPLETE_INVENTORY)
                && !report
                    .blockers
                    .iter()
                    .any(|blocker| reason.contains(blocker))
            {
                write!(human, "\n  {}  {}", cleanup_path(path), terminal(reason))?;
            }
        }
    }
    let mut data = json!({});
    data[if preview { "would_change" } else { "changed" }] = json!(assets + backups + records > 0);
    let mut output = ResultOutput::new(human, data);
    output.warnings.extend(retention_warnings(&report));
    output.json_details = Some(JsonDetails::Prune(Box::new(report)));
    Ok(output)
}

fn cleanup_path(path: &Path) -> String {
    let name = path
        .file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy();
    if let Some((stem, extension)) = name.rsplit_once('.') {
        let (prefix, digest) = stem
            .split_once('-')
            .map_or(("", stem), |(role, digest)| (role, digest));
        if digest.len() == 128 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            let short = if prefix.is_empty() {
                format!("{}….{extension}", &digest[..12])
            } else {
                format!("{prefix}-{}….{extension}", &digest[..12])
            };
            let parent = path
                .parent()
                .and_then(Path::file_name)
                .and_then(|name| name.to_str());
            return match parent {
                Some(key)
                    if key.len() == 128 && key.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
                {
                    format!("{short}  (generation {})", &key[..8])
                }
                _ => short,
            };
        }
    }
    terminal(&name)
}

fn discover_hook_entries(
    settings: &Settings,
    current: &Document,
    context: DeploymentContext<'_>,
    boot: &Path,
    options: &mut limine_bootsmith::arch::HookOptions,
) -> Outcome<Vec<String>> {
    if context
        .scope
        .targets()
        .iter()
        .any(|target| target.firmware() == Firmware::Uefi)
    {
        options.menu_update.trailing_group =
            Some(boot_options::discovered_os_id(options.group.machine()));
    }
    if settings.local_output {
        return Ok(Vec::new());
    }
    let discovery = boot_options::Discovery::find(
        current,
        context,
        boot,
        settings.loader_path(),
        &options.group,
        options.command_line.as_ref(),
        settings,
    )?;
    options.additional_entries = discovery.batches;
    Ok(discovery.warnings)
}

fn preview_discovered_entries(
    settings: &Settings,
    current: &Document,
    before: Option<&Document>,
    options: &limine_bootsmith::arch::HookOptions,
    mut deployment: ManifestPublication<'_>,
    fresh: bool,
    configured: &BootFiles<'_>,
) -> Outcome<(HookCandidate, Vec<String>)> {
    let plan = plan_produced_entries(
        current,
        deployment.context.scope,
        options.additional_entries.iter().map(|batch| {
            (
                &batch.group,
                batch.entries.as_slice(),
                batch.removals.as_slice(),
            )
        }),
        &options.menu_update,
        &[],
    )?;
    let mut candidate = finish_menu(
        settings,
        plan.candidate(),
        current,
        configured,
        plan.artifacts(),
    )?;
    let artifacts = plan
        .artifacts()
        .iter()
        .chain(&candidate.assets)
        .cloned()
        .collect::<Vec<_>>();
    let request = PublicationRequest {
        before: before.unwrap_or(current),
        candidate: &candidate.menu,
        artifacts: &artifacts,
        mode: deployment.mode.reborrow(),
        context: Some(deployment.context),
        minimum_free_bytes: deployment.minimum_free_bytes,
        generation: None,
    };
    let preview = if fresh {
        preview_reset_publication
    } else {
        preview_edited_publication
    };
    candidate
        .warnings
        .extend(preview(&settings.boot, &settings.config, &request)?.1);
    let removed_entries = plan
        .summary()
        .entries
        .iter()
        .filter(|change| change.kind == ChangeKind::Removed)
        .map(|change| change.key.legacy_tag())
        .collect();

    Ok((candidate, removed_entries))
}

fn preview_update(
    settings: &Settings,
    register: Option<firmware::Priority>,
    default: DefaultPolicy,
    package: Option<&Pkgbase>,
    source: MenuSource,
    deployment: ManifestPublication<'_>,
) -> Outcome<ResultOutput> {
    let hook = settings.hook.as_ref().expect("hook defaults");
    let inventory = KernelInventory::pacman(&hook.modules)?;
    if settings.initial_installation && inventory.kernels().next().is_none() {
        return Err(io::Error::other("installation requires an installed Linux kernel").into());
    }
    let request = update_build_request(&inventory, package);
    let will_build = inventory.kernels().any(|kernel| request.selects(kernel));
    let mut options = settings.hook_options(hook.machine()?, None, will_build)?;
    settings.select_generator(&mut options, will_build)?;
    if will_build {
        options.validate_build_scope(deployment.context.scope)?;
    }
    check_package(&inventory, package)?;
    let before = if source == MenuSource::Reset {
        require_no_pending_enrollment(&settings.config)?;
        inspect_config(&settings.config).ok()
    } else {
        match inspect_config(&settings.config) {
            Ok(document) => Some(document),
            Err(PublishError::Io(error))
                if source == MenuSource::CreateIfMissing
                    && error.kind() == io::ErrorKind::NotFound =>
            {
                None
            }
            Err(error) => return Err(update_config_error(error)),
        }
    };
    let fresh = source == MenuSource::Reset || before.is_none();
    let empty = Document::parse(if fresh { "timeout: 5\n" } else { "" })?;
    let current = if fresh {
        &empty
    } else {
        before.as_ref().expect("active config")
    };
    if !fresh {
        validate_source(current).map_err(update_config_error)?;
    }
    let mut configured = BootFiles::new(
        settings.asset_location(deployment.context.scope, None),
        deployment.context,
        &settings.assets,
    );
    if will_build {
        settings.prepare_early_initrds(&mut options, &mut configured)?;
    }
    let body = settings.entries.render(&mut configured, false)?;
    let default = if settings.limine.manages_default() {
        DefaultPolicy::AllowChange
    } else {
        default
    };
    let current =
        entries::replace_with_default(current, &body, deployment.context.scope, &default, false)?;
    let mut warnings = discover_hook_entries(
        settings,
        &current,
        deployment.context,
        &settings.boot,
        &mut options,
    )?;

    let mut builds = Vec::new();
    for kernel in inventory.kernels().filter(|kernel| request.selects(kernel)) {
        for generator in options.generator_order(kernel.pkgbase()) {
            for variant in options.variants(kernel.pkgbase()) {
                let (command_line, early_initrds) =
                    options.build_inputs(&settings.boot, kernel.pkgbase(), generator, variant)?;
                builds.push(PlannedBuild {
                    kernel: kernel.pkgbase().to_string(),
                    version: kernel.version().into(),
                    image: kernel.vmlinuz(),
                    generator: generator.clone(),
                    variant,
                    command_line: command_line.map(|line| line.to_string()),
                    early_initrds,
                });
            }
        }
    }
    let mut deferred_default = None;
    options.menu_update.default_entry = if !builds.is_empty()
        && let DefaultPolicy::Select(selection) = &default
    {
        deferred_default = Some(selection.to_string());
        DefaultPolicy::AllowChange
    } else {
        default
    };
    let include_candidate = fresh
        || !settings.entries.is_empty()
        || before
            .as_ref()
            .map(entries::has_section)
            .transpose()?
            .unwrap_or(false);
    let (candidate, removed_entries) = preview_discovered_entries(
        settings,
        &current,
        before.as_ref(),
        &options,
        deployment,
        fresh,
        &configured,
    )?;
    if builds.is_empty() {
        validate_update_menu(&candidate.menu, configured.context.scope)?;
    }
    warnings.extend(candidate.warnings);

    let mut human = if fresh {
        fresh_menu_preview_text(settings, &candidate.menu, &builds, source)?
    } else {
        format!(
            "Checked {} on {}\nPlanned {} kernel builds",
            terminal(&settings.config.display().to_string()),
            terminal(&settings.boot.display().to_string()),
            builds.len(),
        )
    };
    if settings.initial_installation {
        let loader = settings.loader_path().expect("installation loader bound");
        let source = settings.installation_source()?;
        if settings.replacement.is_some() {
            write!(
                human,
                "\n  Replace {} loader and sibling menu. All previous menu entries will be absent.\n  Backup  {}/.limine-bootsmith-replacements/\n  Signing  {}\n  Create fallback only in an empty location. Builds are planned only",
                if settings.owned_installation {
                    "owned"
                } else {
                    "unowned"
                },
                terminal(&loader.parent().unwrap().display().to_string()),
                if settings.enrollment.is_some() {
                    "enroll and sign"
                } else {
                    "unsigned"
                }
            )?;
        }
        write!(
            human,
            "\n  EFI loader  {}\n  EFI source  {}",
            terminal(&loader.display().to_string()),
            terminal(&source.display().to_string()),
        )?;
    }
    if let Some(selection) = &deferred_default {
        write!(
            human,
            "\n  Requested default  {} (checked after building)",
            terminal(selection)
        )?;
    }
    if !removed_entries.is_empty() {
        write!(human, "\n{}", heading("Entries to remove"))?;
        for entry in &removed_entries {
            write!(human, "\n  {}", terminal(entry))?;
        }
    }
    let mut output = ResultOutput::update_preview(
        human,
        UpdatePreview {
            boot: settings.boot.clone(),
            config: settings.config.clone(),
            loader: settings.loader_path().map(Path::to_owned),
            targets: settings.targets.clone(),
            generator: hook.generator.clone().or_else(|| {
                (options.menu_update.generator_order.len() == 1)
                    .then(|| options.menu_update.generator_order[0].clone())
            }),
            generators: {
                let mut seen = BTreeSet::new();
                options
                    .menu_update
                    .generator_order
                    .iter()
                    .map(String::as_str)
                    .chain(hook.all_generator_names())
                    .filter(|&name| seen.insert(name))
                    .map(str::to_owned)
                    .collect()
            },
            producer_store: hook.producer_store.clone(),
            command_line: options.command_line.as_ref().map(ToString::to_string),
            builds,
            candidate_config: include_candidate.then(|| candidate.menu.to_string()),
            deferred_default,
            removed_entries,
            discovered_entries: options
                .additional_entries
                .iter()
                .map(|batch| batch.entries.len())
                .sum(),
        },
    );
    if settings.initial_installation {
        output.data["installation"] = json!({
            "replacement": settings.replacement.is_some(),
            "owned": settings.owned_installation,
            "enroll_and_sign": settings.enrollment.is_some(),
            "backup_directory": settings.replacement.map(|_| settings.config.with_file_name(".limine-bootsmith-replacements")),
            "fallback_if_free": settings.maintains_fallback(),
            "builds_verified": false,
        });
    }
    if let Some(priority) = register {
        output.preview_firmware(priority);
    }
    output.warnings = warnings;
    Ok(output)
}

fn fresh_menu_preview_text(
    settings: &Settings,
    candidate: &Document,
    builds: &[PlannedBuild],
    source: MenuSource,
) -> Outcome<String> {
    let view = candidate.semantic(settings.primary()?)?;
    let mut human = heading(if source == MenuSource::Reset {
        "Reset preview"
    } else {
        "Preview new menu"
    });
    write!(
        human,
        "\n  Config  {}",
        terminal(&settings.config.display().to_string())
    )?;
    if let Some(timeout) = view.timeout()? {
        match timeout.value {
            Timeout::Disabled => human.push_str("\n  Timeout  disabled"),
            Timeout::Delay(delay) => write!(human, "\n  Timeout  {} s", delay.as_secs_f64())?,
            _ => {}
        }
    }
    let default_label = if view.target().firmware() == Firmware::Uefi
        && view
            .globals()
            .find(|option| option.key().eq_ignore_ascii_case("remember_last_entry"))
            .and_then(|option| option.text().ok())
            == Some("yes")
    {
        human.push_str("\n  Selection  last booted entry when available");
        "Fallback default"
    } else {
        "Default"
    };
    match view.default_entry() {
        DefaultEntry::Resolved { selector, .. } => {
            write!(
                human,
                "\n  {default_label}  {}",
                terminal(&selector.value.to_string())
            )?;
        }
        DefaultEntry::Unresolved { value, .. } => {
            write!(
                human,
                "\n  {default_label}  {} (checked after building)",
                terminal(value)
            )?;
        }
        DefaultEntry::Absent => write!(human, "\n  {default_label}  automatic")?,
        _ => {}
    }
    for file in view
        .global_files()
        .filter(|file| file.role() == FileRole::Wallpaper)
    {
        if let Ok(locator) = file.checksum_target() {
            write!(human, "\n  Wallpaper  {}", terminal(locator.path()))?;
        }
    }
    write!(human, "\n{}", heading("Kernel builds"))?;
    for build in builds {
        write!(
            human,
            "\n  {} {}  {}{}",
            terminal(&build.kernel),
            terminal(&build.version),
            terminal(&build.generator),
            build_variant_suffix(build.variant)
        )?;
    }
    let mut discovered = view
        .entries()
        .filter(|entry| !entry.is_directory() && entry.visible().unwrap_or(false))
        .peekable();
    if discovered.peek().is_some() {
        write!(human, "\n{}", heading("Discovered boot entries"))?;
        for entry in discovered {
            write!(human, "\n  {}", terminal(entry.title()))?;
        }
    }
    Ok(human)
}

fn check_package(inventory: &KernelInventory, package: Option<&Pkgbase>) -> Outcome<()> {
    if let Some(package) = package
        && !inventory
            .kernels()
            .any(|kernel| kernel.pkgbase() == package)
    {
        return Err(io::Error::other(format!("kernel package {package} is not installed")).into());
    }
    Ok(())
}

fn update_build_request(inventory: &KernelInventory, package: Option<&Pkgbase>) -> RebuildRequest {
    package.map_or(RebuildRequest::All, |name| {
        RebuildRequest::Kernels(
            inventory
                .kernels()
                .filter(|kernel| kernel.pkgbase() == name)
                .map(|kernel| kernel.version().to_owned())
                .collect(),
        )
    })
}

fn prepare_build_inputs(
    settings: &Settings,
    configured: &BootFiles<'_>,
    options: &mut limine_bootsmith::arch::HookOptions,
) -> Result<Vec<String>, HookError> {
    let mut files = BootFiles::new(configured.location, configured.context, configured.named);
    settings
        .prepare_early_initrds(options, &mut files)
        .map_err(|error| io::Error::other(error.to_string()))?;
    Ok(files.warnings)
}

fn validate_source(document: &Document) -> Result<(), HookError> {
    if let Some(problem) = document.diagnostics().first() {
        return Err(HookError::InvalidConfig(problem.to_string()));
    }
    Ok(())
}

fn finish_menu(
    settings: &Settings,
    menu: &Document,
    settings_menu: &Document,
    configured: &BootFiles<'_>,
    staged: &[StagedArtifact],
) -> Result<HookCandidate, HookError> {
    let context = configured.context;
    let boot = configured.location.boot;
    let menu = entries::protect_section(settings_menu, menu.clone())
        .map_err(|error| HookError::InvalidConfig(error.to_string()))?;
    let mut globals = settings
        .limine
        .apply(
            &menu,
            configured.location,
            configured.named,
            Some(context.resolver),
        )
        .map_err(|error| HookError::InvalidConfig(error.to_string()))?;
    globals
        .artifacts
        .extend(configured.artifacts.iter().cloned());
    globals.warnings.extend(configured.warnings.iter().cloned());
    let artifacts = staged
        .iter()
        .chain(&globals.artifacts)
        .cloned()
        .collect::<Vec<_>>();
    globals.document = checksums::automatic(&globals.document, context, boot, &artifacts)
        .map_err(|error| HookError::InvalidConfig(error.to_string()))?;
    Ok(HookCandidate {
        menu: globals.document,
        assets: globals.artifacts,
        warnings: globals.warnings,
    })
}

fn retention_warnings(report: &PruneReport) -> impl Iterator<Item = String> {
    let mut reasons = BTreeSet::new();
    if report
        .blockers
        .iter()
        .any(|reason| !matches!(reason.as_str(), INCOMPLETE_INVENTORY | REFERENCED_BACKUP))
    {
        reasons.insert(
            "cleanup kept files because some retained configs or boot files could not be verified",
        );
    }
    for (_, reason) in &report.assets.retained {
        if reason != REFERENCED_ASSET
            && !report
                .blockers
                .iter()
                .any(|blocker| reason.contains(blocker))
        {
            reasons.insert(
                "cleanup kept artifacts whose identities or contents could not be verified",
            );
        }
    }
    reasons.into_iter().map(str::to_owned)
}

// Rebuild and install retries must keep the original destination. Never
// replay destructive flags such as install --force or update adoption.
enum Retry<'a> {
    Register(firmware::Priority),
    Rebuild(&'a Pkgbase),
}

fn retry_command(args: &Cli, retry: Retry<'_>) -> String {
    fn quote(value: &str) -> Option<String> {
        if value.chars().any(char::is_control) {
            return None;
        }
        if !value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-+@".contains(&b))
        {
            return Some(value.to_owned());
        }
        Some(format!("'{}'", value.replace('\'', "'\\''")))
    }
    fn path(value: &Path) -> Option<String> {
        quote(std::path::absolute(value).ok()?.to_str()?)
    }

    let action = match retry {
        Retry::Register(firmware::Priority::First) => "install".to_owned(),
        Retry::Register(firmware::Priority::Preserve) => "install --preserve-boot-order".to_owned(),
        Retry::Rebuild(base) => format!("rebuild {base}"),
    };
    let render = || -> Option<String> {
        let mut words = Vec::new();
        if let Some(dir) = std::env::var_os(OUTPUT_DIR_ENV) {
            words.push(format!("{OUTPUT_DIR_ENV}={}", path(Path::new(&dir))?));
        }
        words.push("limine-bootsmith".into());
        for (flag, value) in [
            ("--settings", &args.settings),
            ("--boot-root", &args.boot_root),
            ("--boot-config", &args.boot_config),
            ("--efi-loader", &args.efi_loader),
        ] {
            if let Some(value) = value {
                words.push(format!("{flag} {}", path(value)?));
            }
        }
        for target in &args.boot_target {
            words.push(format!("--boot-target {target}"));
        }
        if matches!(retry, Retry::Rebuild(_)) {
            if let Some(generator) = &args.generator {
                words.push(format!("--generator {}", quote(generator)?));
            }
            if let Some(jobs) = args.jobs {
                words.push(format!("--jobs {jobs}"));
            }
        }
        words.push(action.clone());
        Some(words.join(" "))
    };
    render().unwrap_or_else(|| {
        format!(
            "the {action} command with the original settings, paths, overrides and output directory"
        )
    })
}

#[derive(Debug, thiserror::Error)]
#[error(
    "{source}. Installation recovered but firmware registration is pending. After resolving the error, run {retry}"
)]
struct PendingRegistration {
    source: Box<dyn Error>,
    retry: String,
}

fn registration_pending(
    args: &Cli,
    priority: firmware::Priority,
    source: Box<dyn Error>,
) -> Box<dyn Error> {
    Box::new(PendingRegistration {
        source,
        retry: retry_command(args, Retry::Register(priority)),
    })
}

fn report_registration(output: &mut ResultOutput, registration: firmware::Registration) {
    let entry = format!("Boot{:04X}", registration.id);
    let status = if registration.first {
        "first in BootOrder"
    } else {
        "registered"
    };
    output.human.push_str(&format!("\nUEFI {entry} {status}"));
    output.data["firmware"] = json!({
        "registered": true,
        "entry": entry,
        "first": registration.first,
        "priority_command": registration.priority_command,
    });
    output.warnings.extend(registration.warnings);
}

fn report_pending_registration(
    output: &mut ResultOutput,
    args: &Cli,
    priority: firmware::Priority,
    reason: &str,
) {
    output.partial = true;
    let retry = retry_command(args, Retry::Register(priority));
    output.warnings.push(format!(
        "Firmware registration is pending. {reason}. After resolving the issue, run {retry}"
    ));
    output.data["registration_retry"] = json!(retry);
}

struct HookInvocation<'a> {
    args: &'a Cli,
    phase: HookPhase,
    default: DefaultPolicy,
    package: Option<&'a Pkgbase>,
    source: MenuSource,
    installation: bool,
    register: Option<firmware::Priority>,
}

// Finishing an interrupted install satisfies install, but updates and hooks
// still have to reconcile the current package inventory.
fn publication_phase(operation: &Operation, installed: bool) -> Option<HookPhase> {
    match operation {
        Operation::Install { .. } if installed => None,
        Operation::Hook { phase } => Some(*phase),
        Operation::Install { .. }
        | Operation::Update { .. }
        | Operation::Rebuild { .. }
        | Operation::Reset { .. } => Some(HookPhase::UpdateAll),
        _ => None,
    }
}

fn hook_targets(
    phase: HookPhase,
    rebuild_all: bool,
    inventory: &KernelInventory,
    package: Option<&Pkgbase>,
    input: impl io::BufRead,
) -> Outcome<HookTargets> {
    let mut targets = match phase {
        HookPhase::Rebuild => read_targets(input, inventory)?,
        HookPhase::Bootstrap | HookPhase::UpdateAll => HookTargets {
            request: update_build_request(inventory, package),
            unavailable: BTreeSet::new(),
        },
        _ => HookTargets {
            request: RebuildRequest::Kernels(BTreeSet::new()),
            unavailable: BTreeSet::new(),
        },
    };
    if rebuild_all {
        targets.request = RebuildRequest::All;
    }
    Ok(targets)
}

fn execute_hook(
    lock: &LockedConfig,
    settings: &Settings,
    invocation: HookInvocation<'_>,
    deployment: ManifestPublication<'_>,
    recovered_installation: Option<PublishReport>,
) -> Outcome<ResultOutput> {
    let HookInvocation {
        args,
        phase,
        default,
        package,
        source,
        installation,
        register,
    } = invocation;
    if matches!(deployment.mode, PublicationMode::Plain) {
        lock.check_plain_mode(deployment.context)?;
    }
    let hook = settings
        .hook
        .as_ref()
        .ok_or_else(|| io::Error::other("the packaged hook requires a [hook] settings table"))?;
    let retention = settings.retention.as_ref().ok_or_else(|| {
        io::Error::other("automatic deployment requires a [retention] settings table")
    })?;
    let inventory = KernelInventory::pacman(&hook.modules)?;
    if installation && inventory.kernels().next().is_none() {
        return Err(io::Error::other("installation requires an installed Linux kernel").into());
    }
    let machine = hook.machine()?;
    check_package(&inventory, package)?;
    let rebuild_all = installation
        || (settings.owned_installation
            && source == MenuSource::CreateIfMissing
            && !settings.config.try_exists()?);
    let targets = hook_targets(phase, rebuild_all, &inventory, package, io::stdin().lock())?;
    if installation && !targets.unavailable.is_empty() {
        return Err(io::Error::other(format!(
            "cannot complete installation because the pacman kernel targets are missing from the installed inventory: {}",
            targets.unavailable.iter().cloned().collect::<Vec<_>>().join(", ")
        ))
        .into());
    }
    let recovered = lock.finish_pending(&deployment.mode, &mut NoObserver)?;
    let bytes = lock.config_bytes()?;
    let fresh =
        source == MenuSource::Reset || (source == MenuSource::CreateIfMissing && bytes.is_none());
    let parsed = bytes
        .as_deref()
        .map(|bytes| -> Outcome<Document> { Ok(Document::parse(std::str::from_utf8(bytes)?)?) })
        .transpose();
    let before = if fresh {
        parsed.ok().flatten()
    } else {
        Some(
            parsed
                .map_err(update_config_error)?
                .ok_or_else(|| update_config_error("limine.conf is missing"))?,
        )
    };
    let empty = Document::parse(if fresh { "timeout: 5\n" } else { "" })?;
    let current = if fresh {
        &empty
    } else {
        before.as_ref().expect("active config")
    };
    if !fresh {
        validate_source(current).map_err(update_config_error)?;
    }
    let mut configured = BootFiles::new(
        settings.asset_location(deployment.context.scope, Some(lock)),
        deployment.context,
        &settings.assets,
    );
    let body = settings.entries.render(&mut configured, false)?;
    let default = if settings.limine.manages_default() {
        DefaultPolicy::AllowChange
    } else {
        default
    };
    let current =
        entries::replace_with_default(current, &body, deployment.context.scope, &default, false)?;
    let will_build = inventory
        .kernels()
        .any(|kernel| targets.request.selects(kernel));
    let mut options = settings.hook_options(machine, Some(lock), will_build)?;
    settings.select_generator(&mut options, will_build)?;
    options.menu_update.default_entry = default;
    let warnings = discover_hook_entries(
        settings,
        &current,
        deployment.context,
        lock.boot_directory(),
        &mut options,
    )?;
    let mut generators = settings.generators(&options);
    let mut runners: Vec<&mut dyn limine_bootsmith::arch::BuildRunner> = generators
        .iter_mut()
        .map(|runner| runner.as_mut() as &mut dyn limine_bootsmith::arch::BuildRunner)
        .collect();
    let context = deployment.context;
    let result = run_hook_with_build_inputs(
        lock,
        HookRequest {
            inventory: &inventory,
            targets,
            options: &options,
            deployment,
            retention,
            producer_directory: &hook.producer_store,
        },
        &mut runners,
        &mut NoObserver,
        PreparedHook {
            menu: &current,
            baseline: ObservedConfig {
                bytes: bytes.as_deref(),
                save_original: fresh,
                retain_previous: before
                    .as_ref()
                    .is_some_and(|document| validate_update_menu(document, context.scope).is_ok()),
            },
            fresh,
        },
        |options| prepare_build_inputs(settings, &configured, options),
        |menu, staged| finish_menu(settings, menu, &current, &configured, staged),
    )
    .map_err(|error| {
        if matches!(
            error,
            HookError::InvalidConfig(_) | HookError::InvalidMetadata(_)
        ) {
            update_config_error(error)
        } else {
            error.into()
        }
    })?;
    let mut result = result;
    if will_build
        && result.failures.is_empty()
        && !settings.local_output
        && !settings.is_recovery()
        && let Some(line) = &options.command_line
        && let Err(error) = lock
            .write_state(
                &format!("cmdline-{machine}"),
                Some(line.as_str().as_bytes()),
            )
            .map_err(io::Error::other)
            .and_then(|_| settings.save_snapshot_line(machine, line.as_str()))
    {
        result
            .warnings
            .push(format!("could not save kernel command line: {error}"));
    }
    result.warnings.extend(warnings);
    result.recovery = recovered_installation.or(recovered).or(result.recovery);
    finish_hook(args, result, register, |priority| {
        settings.register_installation(priority)
    })
}

fn finish_hook(
    args: &Cli,
    result: HookResult,
    priority: Option<firmware::Priority>,
    register: impl FnOnce(firmware::Priority) -> Outcome<firmware::Registration>,
) -> Outcome<ResultOutput> {
    let complete = result.failures.is_empty()
        && result.unavailable.is_empty()
        && result.cleanup_failures.is_empty();
    let retention_warnings = result
        .publication
        .retention
        .iter()
        .flat_map(retention_warnings)
        .collect::<Vec<_>>();
    let mut output = publication_output(Some(result.publication), None, result.recovery)?;
    output.warnings.extend(retention_warnings);
    output.warnings.extend(result.warnings);
    output.data["built"] = json!(result.built);
    if result.built > 0 {
        output.human = format!("Built {} kernel images\n{}", result.built, output.human);
    }
    include_menu_changes(&mut output, &result.summary);
    let mut failures = Vec::new();
    for failure in result.failures {
        let retry = retry_command(args, Retry::Rebuild(&failure.pkgbase));
        let retained = if failure.retained_entry {
            "Kept a previous managed entry."
        } else {
            "No previous managed entry confirmed."
        };
        output.warnings.push(format!(
            "{} ({}): {}. {retained} Retry with {retry}",
            failure.pkgbase, failure.version, failure.error
        ));
        failures.push(json!({
            "pkgbase": failure.pkgbase.to_string(), "version": failure.version, "message": failure.error.to_string(),
            "retained_entry": failure.retained_entry, "retry":retry,
        }));
    }
    output.data["failures"] = serde_json::Value::Array(failures);
    output.data["unavailable"] = json!(result.unavailable);
    output.data["cleanup_failures"] = json!(
        result
            .cleanup_failures
            .iter()
            .map(|failure| json!({
                "step": failure.step(), "message": failure.to_string(),
            }))
            .collect::<Vec<_>>()
    );
    output.partial = !complete;
    output
        .warnings
        .extend(result.cleanup_failures.iter().map(ToString::to_string));
    for unavailable in result.unavailable {
        output.warnings.push(format!(
            "kernel directory {unavailable} is absent from the installed inventory"
        ));
    }
    if let Some(priority) = priority {
        if !complete {
            report_pending_registration(&mut output, args, priority, "The update is incomplete");
        } else {
            match register(priority) {
                Ok(registration) => report_registration(&mut output, registration),
                Err(error) => {
                    report_pending_registration(&mut output, args, priority, &error.to_string())
                }
            }
        }
    }
    Ok(output)
}

fn update_config_error(error: impl std::fmt::Display) -> Box<dyn Error> {
    io::Error::other(format!("{error}. Correct limine.conf and rerun update, or preview a fresh menu with 'limine-bootsmith reset --dry-run'.")).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use limine_bootsmith::arch::InstalledKernel;

    #[test]
    fn standalone_inspection_is_independent_of_implicit_build_settings() {
        for command in ["list", "show"] {
            let mut argv = vec![
                "bootsmith",
                command,
                "--config",
                "other.conf",
                "--target",
                "UEFI/x86-64/x86-64",
            ];
            if command == "show" {
                argv.push("Linux");
            }
            let broken = |_: Option<&Path>| -> Outcome<Option<Settings>> {
                Err(io::Error::other("broken UKI settings").into())
            };
            let args = Cli::try_parse_from(&argv).unwrap();
            assert!(load_settings(&args, None, broken).unwrap().is_none());
            argv.extend(["--settings", "explicit.toml"]);
            let args = Cli::try_parse_from(&argv).unwrap();
            assert!(load_settings(&args, None, broken).is_err());
        }
    }

    #[test]
    fn capture_only_reads_the_inventory_and_queue_on_a_bound_volume() {
        let temp = tempfile::tempdir().unwrap();
        let boot = temp.path();
        let mut settings: Settings = toml::from_str(
            "[enrollment]\nkey='absent.key'\ncertificate='absent.pem'\n[hook]\nmachine='0123456789abcdef0123456789abcdef'\ncmdline='invalid\\nline'\n"
        ).unwrap();
        settings.boot = boot.into();
        settings.config = boot.join("limine.conf");
        settings.owned_installation = true;
        assert!(
            settings
                .enrollment
                .as_ref()
                .unwrap()
                .check_inputs()
                .is_err()
        );
        let inventory = |_: &Path| {
            KernelInventory::new([InstalledKernel::new(
                "6.2",
                "linux-lts".parse().unwrap(),
                "/modules/6.2".into(),
            )
            .unwrap()])
        };
        let out = capture_removals(
            &settings,
            b"usr/lib/modules/6.2/vmlinuz\n".as_slice(),
            inventory,
        )
        .unwrap();
        assert_eq!(out.data["queued"], json!(["linux-lts"]));
        assert!(
            settings
                .lock()
                .unwrap()
                .read_state("removals-0123456789abcdef0123456789abcdef")
                .unwrap()
                .is_some()
        );
        assert!(!settings.config.exists());
    }

    #[test]
    fn recovery_finishes_install_but_update_selects_new_kernels() {
        let inventory = KernelInventory::new([
            InstalledKernel::new("6.1", "linux".parse().unwrap(), "/modules/6.1".into()).unwrap(),
            InstalledKernel::new("6.2", "linux-lts".parse().unwrap(), "/modules/6.2".into())
                .unwrap(),
        ])
        .unwrap();
        let install = Cli::try_parse_from(["bootsmith", "install"]).unwrap();
        assert!(publication_phase(&install.command, true).is_none());
        assert!(publication_phase(&install.command, false).is_some());
        for command in [
            vec!["bootsmith", "update"],
            vec!["bootsmith", "hook", "bootstrap"],
        ] {
            let args = Cli::try_parse_from(command).unwrap();
            let phase = publication_phase(&args.command, true).unwrap();
            let targets = hook_targets(phase, false, &inventory, None, io::empty()).unwrap();
            assert_eq!(
                inventory
                    .kernels()
                    .filter(|k| targets.request.selects(k))
                    .count(),
                2
            );
        }
    }

    #[test]
    fn only_install_and_bootstrap_request_priority_on_an_owned_system() {
        use firmware::Priority::{First, Preserve};
        for command in [
            vec!["bootsmith", "install"],
            vec!["bootsmith", "hook", "bootstrap"],
        ] {
            let args = Cli::try_parse_from(command).unwrap();
            assert_eq!(
                registration_priority(&args.command, false, true, None),
                Some(First)
            );
        }
        for command in [
            vec!["bootsmith", "update"],
            vec!["bootsmith", "hook", "rebuild"],
        ] {
            let args = Cli::try_parse_from(command).unwrap();
            assert_eq!(
                registration_priority(&args.command, false, true, None),
                None
            );
            assert_eq!(
                registration_priority(&args.command, true, true, None),
                Some(Preserve)
            );
            assert_eq!(
                registration_priority(&args.command, true, false, None),
                Some(First)
            );
        }
    }

    #[test]
    fn recovery_uses_ownership_before_the_interrupted_switch() {
        for command in [
            vec!["bootsmith", "update"],
            vec!["bootsmith", "hook", "rebuild"],
        ] {
            let args = Cli::try_parse_from(command).unwrap();
            for (kind, priority) in [
                (PendingInstallation::First, firmware::Priority::First),
                (PendingInstallation::Repair, firmware::Priority::Preserve),
            ] {
                assert_eq!(
                    registration_priority(&args.command, true, true, Some(kind)),
                    Some(priority)
                );
            }
        }
    }

    #[test]
    fn registration_preserves_advice_and_reports_failure_after_publication() {
        let args = Cli::try_parse_from(["bootsmith", "update"]).unwrap();
        let result = || HookResult {
            built: 1,
            warnings: vec!["could not delete an expired backup".into()],
            failures: vec![],
            unavailable: Default::default(),
            summary: Default::default(),
            publication: PublishReport::default(),
            recovery: None,
            retained_removals: Default::default(),
            cleanup_failures: vec![],
        };
        let mut called = false;
        let output = finish_hook(&args, result(), Some(firmware::Priority::First), |_| {
            called = true;
            Ok(firmware::Registration {
                id: 8,
                first: true,
                warnings: vec![],
                priority_command: None,
            })
        })
        .unwrap();
        assert!(called && !output.partial);
        assert_eq!(output.data["firmware"]["first"], true);
        let command = "sudo efibootmgr --bootorder 0008,0000";
        let output = finish_hook(&args, result(), Some(firmware::Priority::First), |_| {
            Ok(firmware::Registration {
                id: 8,
                first: false,
                warnings: vec![format!("To prioritize Bootsmith, run {command}")],
                priority_command: Some(command.into()),
            })
        })
        .unwrap();
        assert!(!output.partial);
        assert!(output.human.contains("Boot0008 registered"));
        assert_eq!(output.data["firmware"]["priority_command"], command);
        assert!(output.data.get("registration_retry").is_none());
        assert!(output.warnings.iter().all(|w| !w.contains("pending")));
        let output = finish_hook(&args, result(), Some(firmware::Priority::Preserve), |_| {
            Err(io::Error::other("NVRAM unavailable").into())
        })
        .unwrap();
        assert!(output.partial);
        let retry = output.data["registration_retry"].as_str().unwrap();
        assert_eq!(retry, "limine-bootsmith install --preserve-boot-order");
        assert!(output.warnings[1].contains(retry));
        let retry_args = Cli::try_parse_from(retry.split_whitespace()).unwrap();
        assert_eq!(
            registration_priority(&retry_args.command, false, true, None),
            Some(firmware::Priority::Preserve)
        );
        let pending = registration_pending(
            &args,
            firmware::Priority::Preserve,
            Box::new(PublishError::StaleConfig),
        );
        assert!(pending.to_string().contains(retry));
        let args = Cli::try_parse_from([
            "bootsmith",
            "--settings",
            "/other/host.toml",
            "update",
            "--boot-root",
            "/other/boot",
            "--boot-config",
            "/other/boot/limine.conf",
            "--efi-loader",
            "/other/boot/loader.efi",
            "--boot-target",
            "UEFI/x86-64/x86-64",
            "--generator",
            "booster",
        ])
        .unwrap();
        let mut recovered = result();
        recovered.recovery = Some(PublishReport::default());
        recovered
            .failures
            .push(limine_bootsmith::arch::KernelFailure {
                pkgbase: "linux".parse().unwrap(),
                version: "6.2".into(),
                retained_entry: true,
                error: HookError::DuplicatePkgbase,
            });
        let output = finish_hook(&args, recovered, Some(firmware::Priority::First), |_| {
            panic!("incomplete update must defer registration")
        })
        .unwrap();
        let prefix = "limine-bootsmith --settings /other/host.toml --boot-root /other/boot --boot-config /other/boot/limine.conf --efi-loader /other/boot/loader.efi --boot-target UEFI/x86-64/x86-64";
        let install = format!("{prefix} install");
        assert!(output.partial);
        assert_eq!(output.data["registration_retry"], install);
        assert_eq!(
            output.data["failures"][0]["retry"],
            format!("{prefix} --generator booster rebuild linux")
        );
        assert!(
            output
                .warnings
                .iter()
                .any(|w| w.contains("registration is pending") && w.contains(&install))
        );
        let fatal = registration_pending(
            &args,
            firmware::Priority::First,
            Box::new(PublishError::StaleConfig),
        );
        assert!(fatal.to_string().contains(&install));
        assert!(fatal.source().unwrap().is::<PublishError>());

        let mut unsafe_result = result();
        unsafe_result
            .cleanup_failures
            .push(limine_bootsmith::arch::HookCleanupFailure::Retention(
                PublishError::StaleConfig,
            ));
        let output = finish_hook(
            &args,
            unsafe_result,
            Some(firmware::Priority::First),
            |_| panic!("stale publication must not register"),
        )
        .unwrap();
        assert!(output.partial);
    }

    #[test]
    fn menu_hook_only_selects_build_inputs_when_restoring_a_missing_menu() {
        let inventory = KernelInventory::new([InstalledKernel::new(
            "6.1",
            "linux".parse().unwrap(),
            "/modules/6.1".into(),
        )
        .unwrap()])
        .unwrap();
        for rebuild_all in [false, true] {
            let targets = hook_targets(
                HookPhase::UpdateMenu,
                rebuild_all,
                &inventory,
                None,
                io::empty(),
            )
            .unwrap();
            assert_eq!(
                inventory.kernels().any(|k| targets.request.selects(k)),
                rebuild_all
            );
        }
    }

    #[test]
    fn owned_bootstrap_rebuilds_every_kernel_without_first_install_mode() {
        let inventory = KernelInventory::new([InstalledKernel::new(
            "6.1",
            "linux".parse().unwrap(),
            "/modules/6.1".into(),
        )
        .unwrap()])
        .unwrap();
        let targets =
            hook_targets(HookPhase::Bootstrap, false, &inventory, None, io::empty()).unwrap();
        assert_eq!(targets.request, RebuildRequest::All);
    }

    #[test]
    fn installing_from_a_rebuild_hook_widens_the_request_and_keeps_missing_targets() {
        let inventory = KernelInventory::new([
            InstalledKernel::new("6.1", "linux".parse().unwrap(), "/modules/6.1".into()).unwrap(),
            InstalledKernel::new("6.2", "linux-lts".parse().unwrap(), "/modules/6.2".into())
                .unwrap(),
        ])
        .unwrap();
        let input = "usr/lib/modules/6.1/vmlinuz\nusr/lib/modules/6.3/vmlinuz\n";
        let targets =
            hook_targets(HookPhase::Rebuild, true, &inventory, None, input.as_bytes()).unwrap();
        assert_eq!(targets.request, RebuildRequest::All);
        assert_eq!(targets.unavailable, BTreeSet::from(["6.3".into()]));
    }
}
