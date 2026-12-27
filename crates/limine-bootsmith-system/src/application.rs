use limine_bootsmith_core::managed::ChangeKind;
use limine_config::semantic::Firmware;
pub mod args;
mod assets;
mod boot_options;

mod checksums;
#[cfg(test)]
mod default_tests;
mod entries;
pub mod firmware;
mod globals;
mod history;
mod host;
pub use host::Host;
pub mod inspection;
mod manual;
pub mod verification;
pub use history::RestoreFailure;
pub use manual::offline;

mod recovery;
pub mod settings;

use std::collections::BTreeSet;
use std::error::Error;

use std::io;
use std::path::Path;

use crate::arch::{
    KernelBuildPlan, KernelInventory, Pkgbase, PreparedUpdate, RebuildRequest, UpdateCandidate,
    UpdateError, UpdateRequest, UpdateResult, UpdateTargets, read_targets, record_removals,
    run_update_with_build_inputs, validate_update_menu,
};
use limine_bootsmith_core::deployment::*;
use limine_bootsmith_core::managed::{MenuUpdatePolicy, MenuUpdateSummary};
use limine_bootsmith_core::manifest::{
    ManifestInput, ManifestPublication, plan_manifest_deployment, plan_produced_entries,
};

pub use self::{args::*, assets::AssetSource};
use self::{
    assets::BootFiles,
    manual::{EditResult, edit},
    settings::{EnrollmentSettings, Settings},
};
use limine_config::{
    Document,
    semantic::{BootTarget, DefaultPolicy},
};
use std::path::PathBuf;
pub type Outcome<T> = Result<T, Box<dyn Error>>;
pub struct Published {
    pub report: Option<PublishReport>,
    pub recovery: Option<PublishReport>,
    pub preview: Option<bool>,
    pub candidate: Option<String>,
    pub warnings: Vec<String>,
    pub efi_images: Vec<EfiVerification>,
    pub generation: Option<String>,
    pub summary: Option<MenuUpdateSummary>,
    pub defaults: Vec<BootTarget>,
    pub snapshot_source: Option<String>,
    pub restored: Option<String>,
}
impl Published {
    fn new(
        report: Option<PublishReport>,
        preview: Option<bool>,
        recovery: Option<PublishReport>,
    ) -> Self {
        Self {
            report,
            preview,
            recovery,
            candidate: None,
            warnings: vec![],
            efi_images: vec![],
            generation: None,
            summary: None,
            defaults: vec![],
            snapshot_source: None,
            restored: None,
        }
    }
}
pub enum RegistrationOutcome {
    Registered(firmware::Registration),
    Pending(firmware::Priority, String),
}
pub enum ResultData {
    Backups {
        records: Vec<BackupRecord>,
        active_error: Option<String>,
    },
    SavedConfig {
        config: String,
        active: Option<String>,
        active_error: Option<String>,
    },
    FormatCheck(bool),
    Queued(Vec<Pkgbase>),
    SnapshotValidated,
    Installed(PathBuf, firmware::Priority, Option<firmware::Registration>),
    Published(Box<Published>, Option<RegistrationOutcome>),
    Updated(Box<UpdateResult>, Option<RegistrationOutcome>),
    Storage(StorageReport),
    Pruned(Box<PruneReport>),
    Preview(Box<BuildPreview>),
}
impl From<Published> for ResultData {
    fn from(p: Published) -> Self {
        Self::Published(Box::new(p), None)
    }
}
pub struct BuildPreview {
    pub boot: PathBuf,
    pub config: PathBuf,
    pub loader: Option<PathBuf>,
    pub targets: Vec<String>,
    pub generators: Vec<String>,
    pub producer_store: PathBuf,
    pub command_line: Option<String>,
    pub builds: Vec<PlannedBuild>,
    pub discovered_entries: usize,
    pub deferred_default: Option<String>,
    pub removed_entries: Vec<String>,
    pub candidate_config: Option<String>,
    pub fresh: Option<(Document, BootTarget, bool)>,
    pub installation: Option<InstallationPreview>,
    pub register: Option<firmware::Priority>,
    pub warnings: Vec<String>,
    pub issues: Vec<crate::arch::DiscoveryIssue>,
    pub partial: bool,
}
pub struct InstallationPreview {
    pub source: PathBuf,
    pub replacement: bool,
    pub owned: bool,
    pub enrolled: bool,
    pub fallback: bool,
}
pub struct PlannedBuild {
    pub kernel: String,
    pub version: String,
    pub image: PathBuf,
    pub generator: String,
    pub variant: limine_bootsmith_core::managed::BootVariant,
    pub command_line: Option<String>,
    pub early_initrds: Vec<PathBuf>,
}
#[derive(Debug, thiserror::Error)]
#[error("{source}. Installation recovered but firmware registration is pending")]
pub struct RegistrationPending {
    pub priority: firmware::Priority,
    #[source]
    pub source: Box<dyn Error>,
}
fn registration_pending(priority: firmware::Priority, source: Box<dyn Error>) -> Box<dyn Error> {
    Box::new(RegistrationPending { priority, source })
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum MenuSource {
    Existing,
    CreateIfMissing,
    Reset,
}

impl Request {
    pub fn bind(&self) -> Outcome<Settings> {
        if matches!(
            self.command,
            Operation::Maintenance(_) | Operation::RecoveryRollback { .. }
        ) && (self.boot_root.is_some()
            || self.boot_config.is_some()
            || self.efi_loader.is_some()
            || !self.boot_target.is_empty())
        {
            return Err("deployment overrides are unsupported for maintenance and recovery".into());
        }
        if let Operation::Menu(menu) = &self.command {
            menu.validate()?;
        }
        let loaded = match (&self.settings, self.host) {
            (None, Host::Offline { .. }) => None,
            (path, _) => Settings::load(path.as_deref())?,
        };
        let configured = loaded.is_some();
        let mut settings = loaded.unwrap_or_default();
        settings.host = self.host;
        match (&self.destination, &self.command) {
            (Destination::SnapshotOverlay, Operation::RecoveryRollback { .. }) => Ok(settings),
            (_, Operation::RecoveryRollback { .. }) | (Destination::SnapshotOverlay, _) => {
                Err(io::Error::other(
                    "snapshot rollback requires the recovery overlay and rejects local output",
                )
                .into())
            }
            (Destination::LocalOutput(_), Operation::Install { .. }) => {
                Err(io::Error::other("install requires a mounted EFI System Partition").into())
            }
            (Destination::LocalOutput(path), _) => settings.for_local_output(self, path),
            (
                Destination::Installed,
                Operation::List(i) | Operation::Show { inspection: i, .. },
            ) => settings.read_binding(self, i.target.is_none()),
            (Destination::Installed, Operation::Check(i)) => {
                settings.read_binding(self, !i.syntax_only && i.target.is_empty())
            }
            (Destination::Installed, Operation::Maintenance(_)) => settings
                .for_maintenance(configured, &self.command)?
                .ok_or_else(|| {
                    io::Error::other("supply a TOML settings file with --settings FILE").into()
                }),
            (Destination::Installed, _) => settings.for_bound_command(self),
        }
    }
    pub fn run(&self, input: &mut dyn io::BufRead) -> Outcome<ResultData> {
        self.run_with_path(input, |_| {})
    }
    pub fn run_with_path(
        &self,
        input: &mut dyn io::BufRead,
        bound: impl FnOnce(&Path),
    ) -> Outcome<ResultData> {
        let settings = self.bind()?;
        bound(&settings.config);
        if matches!(
            self.command,
            Operation::List(_) | Operation::Show { .. } | Operation::Check(_)
        ) {
            return Err("use the read binding for inspections".into());
        }
        if let Operation::RecoveryRollback { phase } = &self.command {
            return recovery::run(settings, self, phase);
        }
        mutate(self, settings, input)
    }
}
// Only NeedsTargets phases require input. Read the entire stream before
// changing the queue so that an I/O failure cannot commit a partial list.
fn required_targets(
    mut input: impl io::BufRead,
    phase: &str,
) -> io::Result<std::io::Cursor<String>> {
    let mut targets = String::new();
    let failure = |reason: &str| {
        let action = if phase == "capture-removals" {
            "Check pacman target delivery and retry the transaction"
        } else {
            "Packages have changed. Run limine-bootsmith update before rebooting"
        };
        io::Error::other(format!(
            "hook {phase} could not read package targets ({reason}). {action}"
        ))
    };
    input
        .read_to_string(&mut targets)
        .map_err(|error| failure(&error.to_string()))?;
    if targets.trim().is_empty() {
        return Err(failure("empty input"));
    }
    Ok(io::Cursor::new(targets))
}
fn capture_removals(
    settings: &Settings,
    input: impl io::BufRead,
    inventory: impl FnOnce(&Path) -> Result<KernelInventory, UpdateError>,
) -> Outcome<ResultData> {
    let lock = settings.lock()?;
    let input = required_targets(input, "capture-removals")?;
    let hook = settings.hook.as_ref().expect("hook defaults");
    let machine = hook.machine(settings.host)?;
    let inventory = inventory(&hook.modules)?;
    let queued = record_removals(&lock, machine, input, &inventory)?;
    Ok(ResultData::Queued(queued.into_iter().collect()))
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

fn mutate(
    args: &Request,
    mut settings: Settings,
    input: &mut dyn io::BufRead,
) -> Outcome<ResultData> {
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
        return Ok(Published::new(report, None, None).into());
    }
    if matches!(
        operation,
        Operation::Hook {
            phase: HookPhase::CaptureRemovals
        }
    ) {
        return capture_removals(&settings, input, KernelInventory::pacman);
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
                return Ok(ResultData::Installed(settings.config, priority, None));
            }
            let lock = settings.lock()?;
            settings.bind_installed_loader(&lock)?;
            let registration = settings.register_installation(priority)?;
            return Ok(ResultData::Installed(
                settings.config,
                priority,
                Some(registration),
            ));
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
                    registration_pending(register.expect("recovered installation"), error)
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
        input,
    );
    if recovered {
        result
            .map_err(|error| registration_pending(register.expect("recovered installation"), error))
    } else {
        result
    }
}

fn publish_request(
    args: &Request,
    settings: &Settings,
    install_lock: Option<LockedConfig>,
    recovered_installation: Option<PublishReport>,
    register: Option<firmware::Priority>,
    input: &mut dyn io::BufRead,
) -> Outcome<ResultData> {
    let operation = &args.command;
    let dry_run = operation.dry_run();
    let phase = publication_phase(operation, recovered_installation.is_some());
    if recovered_installation.is_some() && phase.is_none() {
        let registration =
            register.map(|p| registration_result(p, settings.register_installation(p)));
        return Ok(ResultData::Published(
            Box::new(Published::new(recovered_installation, None, None)),
            registration,
        ));
    }
    let config_only = matches!(operation, Operation::Format { .. } | Operation::Backup(_));
    let refresh = config_only
        || matches!(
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
    if let Operation::Backup(action) = operation
        && dry_run
    {
        return history::inspect(settings, context, action);
    }
    if let Operation::Storage { .. } = operation {
        let report = storage(
            &settings.boot,
            &settings.config,
            context,
            &settings.retention_for(operation)?,
        )?;
        return Ok(ResultData::Storage(report));
    }
    if let Operation::Maintenance(Maintenance::Prune { .. }) | Operation::Cleanup { .. } = operation
    {
        let retention = settings.retention_for(operation)?;
        let report = if dry_run {
            preview_prune(&settings.boot, &settings.config, context, &retention)?
        } else {
            settings
                .lock()?
                .prune(context, &retention, false, &mut NoObserver)?
        };
        return Ok(ResultData::Pruned(Box::new(report)));
    }
    if !config_only && let Some(enrollment) = &settings.enrollment {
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
        let preview = preview_update(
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
        )?;
        return Ok(preview);
    }
    if let Operation::Deploy { manifests, .. } = operation
        && manifests.iter().any(|path| path == Path::new("-"))
    {
        input.read_to_string(&mut manifest_text)?;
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
        return execute_update(
            lock.as_ref().expect("hook always uses the writer lock"),
            settings,
            UpdateInvocation {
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
            input,
        );
    }
    let (document, recovery) = match &lock {
        Some(lock) if config_only => {
            let (document, recovery) = lock.begin_config_edit(&mode, context, &mut NoObserver)?;
            if recovery.is_some()
                && matches!(
                    operation,
                    Operation::Backup(Backup::Restore(BackupSelector::Previous))
                )
            {
                let mut out = Published::new(recovery, None, None);
                out.warnings.push("Finished pending publication. Inspect menu backup list before selecting another generation.".into());
                return Ok(out.into());
            }
            (document, recovery)
        }
        Some(lock) if refresh => {
            let recovery = lock.finish_pending(&mode, &mut NoObserver)?;
            (lock.read()?, recovery)
        }
        Some(lock) => lock.begin(&mode, &mut NoObserver)?,
        None => (
            inspect_config(Some(&settings.boot), &settings.config)?,
            None,
        ),
    };
    if let Operation::Backup(Backup::Restore(selector)) = operation {
        return history::restore(
            lock.as_ref().expect("restore takes a lock"),
            settings,
            &document,
            selector,
            context,
            recovery,
            mode,
        );
    }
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
        let plan = plan_manifest_deployment(
            &document,
            &scope,
            &inputs,
            &policy,
            Some((&settings.boot, &settings.config, lock.as_ref())),
        )?;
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
                Published::new(Some(durable.report), None, recovery)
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
                let mut output = Published::new(None, Some(preview.would_change), None);
                output.warnings.extend(preview.warnings);
                output.efi_images = preview.efi_images;
                if preview.would_change {
                    output.candidate = Some(plan.candidate().to_string());
                }
                output
            }
        };
        let text = plan.candidate().to_string();
        let report = limine_config::check::check(
            text.as_bytes(),
            limine_config::check::CheckMode::Semantic(scope.targets()),
        );
        if report
            .diagnostics
            .iter()
            .any(|d| d.finding.code == "autoboot_unavailable")
        {
            result.warnings.push("Automatic boot is unavailable. Select a bootable entry with limine-bootsmith menu default ENTRY".into());
        }
        result.generation = Some(plan.generation().to_string());
        result.summary = Some(plan.summary().clone());
        return Ok(result.into());
    }
    let target = settings.primary()?;
    let mut files = BootFiles::new(
        settings.asset_location(context.scope, lock.as_ref()),
        context,
        &settings.assets,
    );
    let EditResult {
        warnings,
        candidate,
        implicit_default_changed,
    } = match operation {
        Operation::Format { check } => {
            let candidate = limine_bootsmith_core::ownership::format(&document, scope.targets())?;
            let changed = candidate.to_string() != document.to_string();
            if *check {
                return Ok(ResultData::FormatCheck(changed));
            }
            if !changed {
                lock.as_ref()
                    .expect("format takes a lock")
                    .sync_unchanged_config(&document, &mut NoObserver)?;
                return Ok(Published::new(None, None, recovery).into());
            }
            if let Some(enrollment) = &settings.enrollment {
                enrollment.check_inferred_signer()?;
            }
            candidate.into()
        }
        Operation::Refresh(args) => checksums::refresh(
            &document,
            context,
            target,
            args,
            &ManagedDigests::read(&settings.boot, &settings.config)?,
            &mut files.dependencies,
        )?
        .into(),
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
        let prepared = if refresh && !config_only {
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
        let mut report = prepared
            .with_dependencies(files.dependencies)
            .apply(&mut NoObserver)?;
        record_backup_rotation(lock, &mut report.report, context, settings);
        Published::new(Some(report.report), None, recovery)
    } else {
        preview_output(settings, request, refresh)?
    };
    if config_only {
        output
            .warnings
            .push("Formatting changes the config bytes measured at boot.".into());
    }
    output.defaults = implicit_default_changed;
    output.warnings.extend(files.warnings);
    output.warnings.extend(warnings);
    Ok(output.into())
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
        Ok(backups) => report.record_retention(backups),
        Err(error) => report.warnings.push(error.to_string()),
    }
}

fn preview_output(
    settings: &Settings,
    request: PublicationRequest<'_>,
    edited: bool,
) -> Outcome<Published> {
    let (would_change, warnings) = if edited {
        preview_edited_publication(&settings.boot, &settings.config, &request)?
    } else {
        preview_publication_status(&settings.boot, &settings.config, &request)?
    };
    let mut output = Published::new(None, Some(would_change), None);
    if would_change {
        output.candidate = Some(request.candidate.to_string());
    }
    output.warnings.extend(warnings);
    Ok(output)
}

fn discover_entries(
    settings: &Settings,
    current: &Document,
    context: DeploymentContext<'_>,
    boot: &Path,
    options: &mut crate::arch::UpdateOptions,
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
    options: &crate::arch::UpdateOptions,
    configured: &BootFiles<'_>,
) -> Outcome<(UpdateCandidate, Vec<StagedArtifact>, Vec<String>)> {
    let plan = plan_produced_entries(
        current,
        configured.context.scope,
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
    let menu = crate::arch::protect_selected_default(
        plan.candidate(),
        &options.menu_update.default_entry,
    )?;
    let candidate = finish_menu(settings, &menu, current, configured, plan.artifacts())?;
    let artifacts = plan
        .artifacts()
        .iter()
        .chain(&candidate.assets)
        .cloned()
        .collect::<Vec<_>>();
    let removed_entries = plan
        .summary()
        .entries
        .iter()
        .filter(|change| change.kind == ChangeKind::Removed)
        .map(|change| change.key.menu_id())
        .collect();

    Ok((candidate, artifacts, removed_entries))
}

fn preview_candidate(
    settings: &Settings,
    before: &Document,
    candidate: &mut UpdateCandidate,
    artifacts: &[StagedArtifact],
    mut deployment: ManifestPublication<'_>,
    fresh: bool,
) -> Outcome<()> {
    let request = PublicationRequest {
        before,
        candidate: &candidate.menu,
        artifacts,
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
    Ok(())
}

fn preview_update(
    settings: &Settings,
    register: Option<firmware::Priority>,
    default: DefaultPolicy,
    package: Option<&Pkgbase>,
    source: MenuSource,
    deployment: ManifestPublication<'_>,
) -> Outcome<ResultData> {
    let hook = settings.hook.as_ref().expect("hook defaults");
    let inventory = KernelInventory::pacman(&hook.modules)?;
    if settings.initial_installation {
        inventory.complete()?;
    }
    if settings.initial_installation && inventory.kernels().next().is_none() {
        return Err(io::Error::other("installation requires an installed Linux kernel").into());
    }
    let request = update_build_request(&inventory, package);
    let selected = inventory.kernels().filter(|kernel| request.selects(kernel));

    let mut options = settings.update_options(
        hook.machine(settings.host)?,
        None,
        selected.map(|kernel| kernel.pkgbase()),
    )?;

    check_package(&inventory, package)?;
    let before = if source == MenuSource::Reset {
        require_no_pending_enrollment(Some(&settings.boot), &settings.config)?;
        inspect_config(Some(&settings.boot), &settings.config).ok()
    } else {
        match inspect_config(Some(&settings.boot), &settings.config) {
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
    if fresh {
        inventory.complete()?;
    }
    let empty = Document::parse(if fresh { "timeout: 5\n" } else { "" })?;
    let current = if fresh {
        &empty
    } else {
        before.as_ref().expect("active config")
    };
    if !fresh {
        validate_source(current).map_err(update_config_error)?;
    }
    let mut selection = KernelBuildPlan::new(
        &inventory,
        &request,
        &options,
        deployment.context.scope,
        &[],
    )?;
    if fresh || settings.initial_installation {
        selection.require_unique()?;
    }
    let mut configured = BootFiles::new(
        settings.asset_location(deployment.context.scope, None),
        deployment.context,
        &settings.assets,
    );
    if selection.has_builds() {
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
    let mut warnings = discover_entries(
        settings,
        &current,
        deployment.context,
        &settings.boot,
        &mut options,
    )?;

    let previous = selection.check_menu(&current, deployment.context.scope, &BTreeSet::new())?;
    let queued = crate::arch::preview_removals(
        &settings.boot,
        &settings.config,
        settings.esp.as_ref(),
        options.group.machine(),
    )?;
    let mut default = default;
    let removals = selection.removals(
        &queued,
        &previous,
        &current,
        deployment.context,
        &mut default,
    )?;
    if !removals.keys.is_empty() {
        options
            .additional_entries
            .push(limine_bootsmith_core::manifest::AdditionalEntries {
                group: options.group.clone(),
                entries: vec![],
                removals: removals.keys,
            });
    }
    let issues = selection.discovery_issues(&queued);
    let mut blockers = Vec::new();
    let mut builds = Vec::new();
    let mut generators = Vec::new();
    for unit in selection.units {
        let kernel = unit.kernel;
        if unit.duplicate {
            blockers.push(format!(
                "{}: {}",
                kernel.pkgbase(),
                UpdateError::DuplicatePkgbase
            ));
            continue;
        }
        for generator in unit.generators {
            if !generators.contains(&generator) {
                generators.push(generator.clone());
            }
            for &variant in &unit.variants {
                let (command_line, early_initrds) =
                    options.build_inputs(&settings.boot, kernel.pkgbase(), &generator, variant)?;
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
    let include_candidate = removals.default.is_some()
        || fresh
        || !settings.entries.is_empty()
        || before
            .as_ref()
            .map(entries::has_section)
            .transpose()?
            .unwrap_or(false);
    let context = deployment.context;
    let (mut candidate, artifacts, removed_entries) =
        preview_discovered_entries(settings, &current, &options, &configured)?;
    if let Some(old) = removals.default {
        match crate::arch::reconciliation::choose_replacement(
            &candidate.menu,
            options.group.machine(),
            &inventory,
            &settings.boot,
            &settings.config,
            context,
            artifacts.iter(),
        )? {
            Some((menu, label, _)) => {
                candidate.menu = menu;
                warnings.push(format!("Planned replacement for removed default {old}: {label}. Rechecked after building."));
            }
            None if builds.iter().any(|build| {
                build.variant == limine_bootsmith_core::managed::BootVariant::Normal
            }) =>
            {
                warnings.push(format!(
                    "Replacing removed default {old} requires a verified new build"
                ));
            }
            None => return Err(crate::arch::reconciliation::no_replacement(&old).into()),
        }
    }
    if builds.is_empty() {
        validate_update_menu(&candidate.menu, configured.context.scope)?;
    }
    preview_candidate(
        settings,
        before.as_ref().unwrap_or(&current),
        &mut candidate,
        &artifacts,
        deployment,
        fresh,
    )?;
    warnings.extend(candidate.warnings);

    let partial = !blockers.is_empty() || !issues.is_empty() || !candidate.damage.is_empty();
    warnings.extend(candidate.damage);
    warnings.extend(blockers);
    let installation = if settings.initial_installation {
        Some(InstallationPreview {
            source: settings.installation_source()?,
            replacement: settings.replacement.is_some(),
            owned: settings.owned_installation,
            enrolled: settings.enrollment.is_some(),
            fallback: settings.maintains_fallback(),
        })
    } else {
        None
    };
    Ok(ResultData::Preview(Box::new(BuildPreview {
        installation,
        register,
        partial,
        warnings,
        issues,
        fresh: if fresh {
            Some((
                candidate.menu.clone(),
                settings.primary()?,
                source == MenuSource::Reset,
            ))
        } else {
            None
        },
        boot: settings.boot.clone(),
        config: settings.config.clone(),
        loader: settings.loader_path().map(Path::to_owned),
        targets: settings.targets.clone(),
        generators,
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
    })))
}
fn check_package(inventory: &KernelInventory, package: Option<&Pkgbase>) -> Outcome<()> {
    if let Some(package) = package
        && !inventory
            .kernels()
            .any(|kernel| kernel.pkgbase() == package)
    {
        inventory.complete()?;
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
    options: &mut crate::arch::UpdateOptions,
) -> Result<Vec<String>, UpdateError> {
    let mut files = BootFiles::new(configured.location, configured.context, configured.named);
    settings
        .prepare_early_initrds(options, &mut files)
        .map_err(|error| io::Error::other(error.to_string()))?;
    Ok(files.warnings)
}

fn validate_source(document: &Document) -> Result<(), UpdateError> {
    if let Some(problem) = document.diagnostics().first() {
        return Err(UpdateError::InvalidConfig(problem.to_string()));
    }
    Ok(())
}

fn finish_menu(
    settings: &Settings,
    menu: &Document,
    settings_menu: &Document,
    configured: &BootFiles<'_>,
    staged: &[StagedArtifact],
) -> Result<UpdateCandidate, UpdateError> {
    let context = configured.context;
    let boot = configured.location.boot;
    let menu = entries::protect_section(settings_menu, menu.clone())
        .map_err(|error| UpdateError::InvalidConfig(error.to_string()))?;
    let mut globals = settings
        .limine
        .apply(
            &menu,
            configured.location,
            configured.named,
            Some(context.resolver),
        )
        .map_err(|error| UpdateError::InvalidConfig(error.to_string()))?;
    globals
        .artifacts
        .extend(configured.artifacts.iter().cloned());
    globals.warnings.extend(configured.warnings.iter().cloned());
    let artifacts = staged
        .iter()
        .chain(&globals.artifacts)
        .cloned()
        .collect::<Vec<_>>();
    let inventory = ManagedDigests::read(boot, configured.location.config)?;
    let mut damage = Vec::new();
    let mut dependencies = DigestDependencies::default();
    globals.document = checksums::automatic(
        &globals.document,
        context,
        boot,
        &artifacts,
        &inventory,
        &mut dependencies,
        &mut damage,
    )
    .map_err(|error| UpdateError::InvalidConfig(error.to_string()))?;
    Ok(UpdateCandidate {
        dependencies,
        damage,
        menu: globals.document,
        assets: globals.artifacts,
        warnings: globals.warnings,
    })
}

#[derive(Clone, Copy)]
enum UpdateKind {
    Build,
    PackageTargets,
    Reconcile,
}
struct UpdateInvocation<'a> {
    args: &'a Request,
    phase: UpdateKind,
    default: DefaultPolicy,
    package: Option<&'a Pkgbase>,
    source: MenuSource,
    installation: bool,
    register: Option<firmware::Priority>,
}

// Finishing an interrupted install satisfies install, but updates and hooks
// still have to reconcile the current package inventory.
fn publication_phase(operation: &Operation, installed: bool) -> Option<UpdateKind> {
    match operation {
        Operation::Install { .. } if installed => None,
        Operation::Hook {
            phase: HookPhase::Rebuild,
        } => Some(UpdateKind::PackageTargets),
        Operation::Hook {
            phase: HookPhase::UpdateMenu,
        } => Some(UpdateKind::Reconcile),
        Operation::Hook {
            phase: HookPhase::Bootstrap,
        }
        | Operation::Install { .. }
        | Operation::Update { .. }
        | Operation::Rebuild { .. }
        | Operation::Reset { .. } => Some(UpdateKind::Build),
        _ => None,
    }
}

fn update_targets(
    phase: UpdateKind,
    rebuild_all: bool,
    inventory: &KernelInventory,
    package: Option<&Pkgbase>,
    input: impl io::BufRead,
) -> Outcome<UpdateTargets> {
    let mut targets = match phase {
        UpdateKind::PackageTargets => read_targets(required_targets(input, "rebuild")?, inventory)?,
        UpdateKind::Build => UpdateTargets {
            request: update_build_request(inventory, package),
            unavailable: BTreeSet::new(),
        },
        UpdateKind::Reconcile => UpdateTargets {
            request: RebuildRequest::Kernels(BTreeSet::new()),
            unavailable: BTreeSet::new(),
        },
    };
    if rebuild_all {
        targets.request = RebuildRequest::All;
    }
    Ok(targets)
}

fn execute_update(
    lock: &LockedConfig,
    settings: &Settings,
    invocation: UpdateInvocation<'_>,
    deployment: ManifestPublication<'_>,
    recovered_installation: Option<PublishReport>,
    input: &mut dyn io::BufRead,
) -> Outcome<ResultData> {
    let UpdateInvocation {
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
    let retention = settings.retention_for(&args.command)?;
    let inventory = KernelInventory::pacman(&hook.modules)?;
    if installation || source == MenuSource::Reset {
        inventory.complete()?;
    }
    if installation && inventory.kernels().next().is_none() {
        return Err(io::Error::other("installation requires an installed Linux kernel").into());
    }
    let machine = hook.machine(settings.host)?;
    check_package(&inventory, package)?;
    let recovered = lock.finish_pending(&deployment.mode, &mut NoObserver)?;
    let bytes = lock.config_bytes()?;
    let rebuild_all = installation
        || (settings.owned_installation
            && source == MenuSource::CreateIfMissing
            && bytes.is_none());
    let targets = update_targets(phase, rebuild_all, &inventory, package, input)?;
    if installation && !targets.unavailable.is_empty() {
        return Err(io::Error::other(format!(
            "cannot complete installation because the pacman kernel targets are missing from the installed inventory: {}",
            targets.unavailable.iter().cloned().collect::<Vec<_>>().join(", ")
        ))
        .into());
    }
    let fresh =
        source == MenuSource::Reset || (source == MenuSource::CreateIfMissing && bytes.is_none());
    if fresh && source != MenuSource::Reset {
        inventory.complete()?;
    }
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
    let selected = inventory
        .kernels()
        .filter(|kernel| targets.request.selects(kernel));
    let mut options =
        settings.update_options(machine, Some(lock), selected.map(|kernel| kernel.pkgbase()))?;
    options.observer = args.observer.clone();
    options.menu_update.default_entry = default;
    let warnings = discover_entries(
        settings,
        &current,
        deployment.context,
        lock.boot_directory(),
        &mut options,
    )?;
    let mut generators = settings.generators(&options);
    let mut runners: Vec<&mut dyn crate::arch::BuildRunner> = generators
        .iter_mut()
        .map(|runner| runner.as_mut() as &mut dyn crate::arch::BuildRunner)
        .collect();
    let context = deployment.context;
    let result = run_update_with_build_inputs(
        lock,
        UpdateRequest {
            inventory: &inventory,
            targets,
            options: &options,
            deployment,
            retention: &retention,
            producer_directory: &hook.producer_store,
        },
        &mut runners,
        &mut NoObserver,
        PreparedUpdate {
            reserved: &configured.artifacts,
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
            UpdateError::InvalidConfig(_) | UpdateError::InvalidMetadata(_)
        ) {
            update_config_error(error)
        } else {
            error.into()
        }
    })?;
    let mut result = result;
    if result.built > 0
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
    let registration = register.map(|priority| {
        if update_complete(&result) {
            registration_result(priority, settings.register_installation(priority))
        } else {
            RegistrationOutcome::Pending(priority, "The update is incomplete".into())
        }
    });
    Ok(ResultData::Updated(Box::new(result), registration))
}
pub fn update_complete(result: &UpdateResult) -> bool {
    result.damage.is_empty()
        && result.discovery_issues.is_empty()
        && result.failures.is_empty()
        && result.unavailable.is_empty()
        && result.cleanup_failures.is_empty()
}
fn registration_result(
    priority: firmware::Priority,
    result: Outcome<firmware::Registration>,
) -> RegistrationOutcome {
    match result {
        Ok(r) => RegistrationOutcome::Registered(r),
        Err(e) => RegistrationOutcome::Pending(priority, e.to_string()),
    }
}
fn update_config_error(error: impl std::fmt::Display) -> Box<dyn Error> {
    io::Error::other(format!("{error}. Correct limine.conf and rerun update, or preview a fresh menu with 'limine-bootsmith reset --dry-run'.")).into()
}

#[cfg(test)]
fn install() -> Operation {
    Operation::Install {
        force: false,
        preserve_boot_order: false,
        dry_run: false,
    }
}
#[cfg(test)]
fn update() -> Operation {
    Operation::Update {
        reuse_matching_entries: false,
        dry_run: false,
        default: Default::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::InstalledKernel;

    fn rejects_before_binding(mut request: Request, message: &str) {
        let temp = tempfile::tempdir().unwrap();
        request.settings = Some(temp.path().join("nonexistent.toml"));
        let error = request
            .run_with_path(&mut io::empty(), |_| panic!("unexpected binding"))
            .err()
            .unwrap();
        assert!(error.to_string().contains(message), "{error}");
    }

    #[test]
    fn maintenance_rejects_each_deployment_override() {
        for field in 0..4 {
            for command in [
                Operation::Maintenance(Maintenance::Prune { dry_run: false }),
                Operation::Maintenance(Maintenance::Recover {
                    restore_previous: true,
                }),
                Operation::RecoveryRollback {
                    phase: RecoveryPhase::Publish,
                },
            ] {
                let mut request = Request::new(command);
                match field {
                    0 => request.boot_config = Some("alternate.conf".into()),
                    1 => request.boot_root = Some("/alternate".into()),
                    2 => request.efi_loader = Some("alternate.efi".into()),
                    _ => request
                        .boot_target
                        .push("UEFI/x86-64/x86-64".parse().unwrap()),
                }
                rejects_before_binding(request, "deployment overrides");
            }
        }
    }

    #[test]
    fn menu_actions_require_an_explicit_exclusive_choice() {
        for conflict in [false, true] {
            let selection = || Selection {
                entry: Some("Linux".parse().unwrap()),
                id: None,
            };
            let options = || EditOptions {
                dry_run: false,
                default: DefaultFlags::default(),
            };
            for (menu, message) in [
                (
                    Menu::Default {
                        entry: conflict.then(|| "Linux".parse().unwrap()),
                        clear: conflict,
                        dry_run: false,
                    },
                    "default entry",
                ),
                (
                    Menu::Module {
                        selection: selection(),
                        index: 1,
                        action: ModuleAction {
                            before: None,
                            to_end: conflict,
                            remove: conflict,
                        },
                        options: options(),
                    },
                    "module action",
                ),
                (
                    Menu::Move {
                        selection: selection(),
                        position: Position {
                            before: None,
                            after: conflict.then(|| "Other".parse().unwrap()),
                            into: None,
                            to_root: conflict,
                        },
                        options: options(),
                    },
                    "destination",
                ),
                (
                    Menu::Timeout {
                        seconds: conflict.then(|| "5".parse().unwrap()),
                        clear: conflict,
                        dry_run: false,
                    },
                    "timeout",
                ),
            ] {
                rejects_before_binding(Request::new(Operation::Menu(menu)), message);
            }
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
            KernelInventory::authoritative([InstalledKernel::new(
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
        assert!(matches!(out,ResultData::Queued(q) if q[0].as_str()=="linux-lts"));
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
        let inventory = KernelInventory::authoritative([
            InstalledKernel::new("6.1", "linux".parse().unwrap(), "/modules/6.1".into()).unwrap(),
            InstalledKernel::new("6.2", "linux-lts".parse().unwrap(), "/modules/6.2".into())
                .unwrap(),
        ])
        .unwrap();
        let install = Request::new(install());
        assert!(publication_phase(&install.command, true).is_none());
        assert!(publication_phase(&install.command, false).is_some());
        for command in [
            update(),
            Operation::Hook {
                phase: HookPhase::Bootstrap,
            },
        ] {
            let args = Request::new(command);
            let phase = publication_phase(&args.command, true).unwrap();
            let targets = update_targets(phase, false, &inventory, None, io::empty()).unwrap();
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
            install(),
            Operation::Hook {
                phase: HookPhase::Bootstrap,
            },
        ] {
            let args = Request::new(command);
            assert_eq!(
                registration_priority(&args.command, false, true, None),
                Some(First)
            );
        }
        for command in [
            update(),
            Operation::Hook {
                phase: HookPhase::Rebuild,
            },
        ] {
            let args = Request::new(command);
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
            update(),
            Operation::Hook {
                phase: HookPhase::Rebuild,
            },
        ] {
            let args = Request::new(command);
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
    fn needs_targets_rejects_empty_and_interrupted_delivery() {
        for phase in ["capture-removals", "rebuild"] {
            for input in ["", "  \n\t"] {
                let error = required_targets(input.as_bytes(), phase).unwrap_err();
                assert!(error.to_string().contains(phase));
            }
            struct Broken;
            impl io::Read for Broken {
                fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                    Err(io::Error::other("broken pipe"))
                }
            }
            let input = io::BufReader::new(io::Read::chain("linux\n".as_bytes(), Broken));
            assert!(
                required_targets(input, phase)
                    .unwrap_err()
                    .to_string()
                    .contains("broken pipe")
            );
        }
    }

    #[test]
    fn menu_hook_only_selects_build_inputs_when_restoring_a_missing_menu() {
        let inventory = KernelInventory::authoritative([InstalledKernel::new(
            "6.1",
            "linux".parse().unwrap(),
            "/modules/6.1".into(),
        )
        .unwrap()])
        .unwrap();
        for rebuild_all in [false, true] {
            let targets = update_targets(
                UpdateKind::Reconcile,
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
        let inventory = KernelInventory::authoritative([InstalledKernel::new(
            "6.1",
            "linux".parse().unwrap(),
            "/modules/6.1".into(),
        )
        .unwrap()])
        .unwrap();
        let targets =
            update_targets(UpdateKind::Build, false, &inventory, None, io::empty()).unwrap();
        assert_eq!(targets.request, RebuildRequest::All);
    }

    #[test]
    fn installing_from_a_rebuild_hook_widens_the_request_and_keeps_missing_targets() {
        let inventory = KernelInventory::authoritative([
            InstalledKernel::new("6.1", "linux".parse().unwrap(), "/modules/6.1".into()).unwrap(),
            InstalledKernel::new("6.2", "linux-lts".parse().unwrap(), "/modules/6.2".into())
                .unwrap(),
        ])
        .unwrap();
        let input = "usr/lib/modules/6.1/vmlinuz\nusr/lib/modules/6.3/vmlinuz\n";
        let targets = update_targets(
            UpdateKind::PackageTargets,
            true,
            &inventory,
            None,
            input.as_bytes(),
        )
        .unwrap();
        assert_eq!(targets.request, RebuildRequest::All);
        assert_eq!(targets.unavailable, BTreeSet::from(["6.3".into()]));
    }
}
