mod args;
mod check;
mod inspection;
mod output;
mod standalone;
use self::{
    args::{Color, Invocation},
    inspection::{inspect_entry, inspect_list},
    output::{
        JsonDetails, PlannedBuild, ResultOutput, UpdatePreview, heading, terminal, write_output,
    },
};
use limine_bootsmith_core::{
    deployment::*,
    managed::{ChangeKind, MenuUpdateSummary},
};
use limine_bootsmith_system::{
    application::{
        self as app, Operation, Outcome, RegistrationOutcome, Request, ResultData, Selection,
        firmware, settings::OUTPUT_DIR_ENV,
    },
    arch::{Pkgbase, UpdateResult},
    build::build_variant_suffix,
};
use limine_config::{
    Document,
    semantic::{BootTarget, DefaultEntry, FileRole, Firmware, Timeout},
};
use serde_json::json;
use std::{
    collections::BTreeSet, error::Error, fmt::Write as _, io, path::Path, process::ExitCode,
};
pub(super) fn run(host: app::Host) -> ExitCode {
    let mut args = match Invocation::parse_from(std::env::args_os()) {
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
    args.request.host = host;
    args.request.observer = limine_bootsmith_system::build::Observer::new(output::progress);
    args.color = output::configure_color(
        args.color,
        matches!(args.request.command, Operation::Hook { .. }),
    );
    if let Operation::Check(check) = &args.request.command {
        return check::run(&args, check);
    }
    let mut path = args.file.clone();
    let result = (|| -> Outcome<ResultOutput> {
        if let Some(path) = &args.file {
            return standalone::run(&args, path);
        }
        if let Operation::RecoveryRollback {
            phase: app::RecoveryPhase::Prepare(paths),
        } = &mut args.request.command
            && matches!(args.request.destination, app::Destination::SnapshotOverlay)
        {
            *paths = io::stdin()
                .lines()
                .map(|line| line.map(Into::into))
                .collect::<io::Result<_>>()?;
        }
        let request = &args.request;

        match &request.command {
            Operation::List(i) | Operation::Show { inspection: i, .. } => {
                let settings = request.bind()?;
                path = Some(settings.config.clone());
                let target = i.target.map_or_else(|| settings.primary(), Ok)?;
                let view =
                    inspect_config(Some(&settings.boot), &settings.config)?.semantic(target)?;
                if let Operation::Show {
                    selection, resolve, ..
                } = &request.command
                {
                    let resolver = resolve.then(|| settings.resolver(&[target])).transpose()?;
                    inspect_entry(&view, selection, resolver.as_ref())
                } else {
                    inspect_list(&view)
                }
            }
            _ => {
                let result = request
                    .run_with_path(&mut io::stdin().lock(), |config| {
                        path = Some(config.to_owned())
                    })
                    .map_err(|error| match error.downcast::<app::RegistrationPending>() {
                        Ok(e) => registration_pending(request, e.priority, e.source),
                        Err(e) => match e.downcast::<app::RestoreFailure>() {
                            Ok(e) => Box::new(RestoreError {
                                retry: retry_command(request, Retry::Restore(&e.id)),
                                failure: *e,
                            }) as Box<dyn Error>,
                            Err(e) => e,
                        },
                    })?;
                render(request, result)
            }
        }
    })();
    let check_error =
        matches!(args.request.command, Operation::Format { check: true }) && result.is_err();
    let code = write_output(result, path.as_deref(), args.json, args.color);
    if check_error { ExitCode::from(2) } else { code }
}
fn registration(output: &mut ResultOutput, args: &Request, value: Option<RegistrationOutcome>) {
    match value {
        Some(RegistrationOutcome::Registered(r)) => report_registration(output, r),
        Some(RegistrationOutcome::Pending(priority, message)) => {
            report_pending_registration(output, args, priority, &message)
        }
        None => {}
    }
}
fn render(args: &Request, result: ResultData) -> Outcome<ResultOutput> {
    match result {
        ResultData::FormatCheck(changed) => Ok(standalone::check(changed)),
        ResultData::Backups {
            records,
            active_error,
        } => {
            let mut text = String::new();
            for record in &records {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(&record.id);
                if record.staged {
                    text.push_str("  staged (unpublished)");
                } else if record.rank.is_none() {
                    text.push_str("  unverified order");
                }
                if record.active {
                    text.push_str("  active config")
                }
                if record.pinned {
                    text.push_str("  pinned")
                }
                if let Some(error) = &record.error {
                    write!(text, "  invalid: {}", terminal(error))?;
                }
            }
            if records.is_empty() {
                text = "No retained backups".into()
            }
            let mut out = ResultOutput::new(text, json!({"backups":records}));
            out.warnings.extend(active_error);
            out.partial = records
                .iter()
                .any(|r| r.error.is_some() || (!r.staged && r.rank.is_none()));
            Ok(out)
        }
        ResultData::SavedConfig {
            config,
            active,
            active_error,
        } => {
            if let Some(active) = active {
                let diff = standalone::diff(&active, &config);
                Ok(standalone::raw(diff.clone(), json!({"diff":diff})))
            } else {
                let mut out = standalone::raw(config.clone(), json!({"config":config}));
                out.warnings.extend(active_error);
                Ok(out)
            }
        }
        ResultData::Queued(queued) => Ok(ResultOutput::new(
            "Recorded kernel removal intent",
            json!({"queued":queued.into_iter().map(|base|base.to_string()).collect::<Vec<_>>()}),
        )),
        ResultData::SnapshotValidated => Ok(ResultOutput::new(
            "Validated the snapshot kernel",
            json!({}),
        )),
        ResultData::Installed(config, priority, registered) => {
            if let Some(r) = registered {
                let mut out = ResultOutput::new(
                    "Verified installed menu",
                    json!({"config":config,"rebuilt":false}),
                );
                report_registration(&mut out, r);
                Ok(out)
            } else {
                Ok(ResultOutput::new(
                    format!("Checked installed menu\n  {}", priority.description()),
                    json!({"config":config,"rebuilt":false,"firmware":priority.plan()}),
                ))
            }
        }
        ResultData::Preview(preview) => preview_output(args, *preview),
        ResultData::Updated(result, registered) => {
            let mut out = finish_update(args, *result)?;
            registration(&mut out, args, registered);
            Ok(out)
        }
        ResultData::Published(p, registered) => {
            let mut out = publication_output(p.report, p.preview, p.recovery)?;
            if let Some(config) = p.candidate {
                out.data["candidate_config"] = json!(config);
            }
            if let Some(g) = p.generation {
                out.data["generation"] = json!(g);
                if p.preview.is_some() {
                    out.json_details = Some(JsonDetails::EfiImages(p.efi_images));
                }
            }
            if let Some(summary) = p.summary {
                include_menu_changes(&mut out, &summary)
            } else if matches!(
                args.command,
                Operation::Add(_)
                    | Operation::Edit(_)
                    | Operation::Remove { .. }
                    | Operation::Menu(_)
                    | Operation::Refresh(_)
                    | Operation::Checksums(_)
            ) {
                include_default_changes(&mut out, &p.defaults);
            }
            if let Some(source) = p.snapshot_source {
                out.human = format!("Used the {source}\n{}", out.human);
                out.data["menu_source"] = json!(source);
            }
            if let Some(id) = p.restored {
                out.human.push_str(&format!("\nConfig backup  {id}"));
                out.data["backup"] = json!(id);
            }
            out.warnings.extend(p.warnings);
            registration(&mut out, args, registered);
            Ok(out)
        }
        ResultData::Pruned(report) => prune_output(
            *report,
            args.command.dry_run(),
            !matches!(args.command, Operation::Cleanup { details: false, .. }),
            args.command.prune_all(),
        ),
        ResultData::Storage(report) => {
            let details = matches!(args.command, Operation::Storage { details: true });
            let mut human = heading("Managed boot artifacts");
            for (label, bytes) in [
                ("Active", report.active),
                ("Rollback only", report.rollback_only),
                ("Reclaimable", report.reclaimable),
                ("Unverifiable", report.unverifiable),
                ("Total", report.total),
            ] {
                write!(human, "\n  {label:<16} {bytes:>12} bytes")?;
            }
            write!(human, "\n  Shared files     {}", report.shared_files)?;
            if details {
                for file in &report.files {
                    write!(
                        human,
                        "\n  {}  {} bytes  {}",
                        file.status,
                        file.bytes,
                        file.path.display()
                    )?;
                    for (menu, offset) in &file.consumers {
                        write!(
                            human,
                            "\n    {} at byte {offset}",
                            terminal(&menu.display().to_string())
                        )?;
                    }
                }
            }
            let mut data = serde_json::to_value(&report)?;
            if !details {
                data.as_object_mut().unwrap().remove("files");
            }
            let mut output = ResultOutput::new(human, data);
            output.warnings.extend(report.blockers);
            Ok(output)
        }
    }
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
                "id": format!("{}/{}", change.machine, change.key.menu_id()),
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

fn cleanup_summary(report: &PruneReport, preview: bool) -> String {
    let verb = if preview { "Would remove" } else { "Removed" };
    let counts = [
        (
            report.assets.removed.len(),
            "managed artifact",
            "managed artifacts",
        ),
        (
            report.retired_pairs.len() + usize::from(report.repair_backup.is_some()),
            "backup",
            "backups",
        ),
        (
            usize::from(report.backup_store.is_some()),
            "backup directory",
            "backup directories",
        ),
        (
            usize::from(report.orphaned_receipt.is_some()),
            "orphaned repair receipt",
            "orphaned repair receipts",
        ),
        (report.builds.len(), "build generation", "build generations"),
        (
            report.temporary.len(),
            "temporary directory",
            "temporary directories",
        ),
        (
            report.stale_records.len(),
            "stale inventory record",
            "stale inventory records",
        ),
    ];
    let items = counts
        .into_iter()
        .filter(|(count, _, _)| *count > 0)
        .map(|(count, singular, plural)| {
            format!("{count} {}", if count == 1 { singular } else { plural })
        })
        .collect::<Vec<_>>();
    if items.is_empty() {
        return "No files eligible for cleanup".into();
    }
    format!(
        "{verb} {} ({} bytes)",
        items.join(", "),
        report.reclaimed_bytes
    )
}

fn prune_output(
    report: PruneReport,
    preview: bool,
    details: bool,
    all: bool,
) -> Outcome<ResultOutput> {
    let mut human = heading(if preview {
        "Cleanup preview"
    } else {
        "Cleanup"
    });
    if report.changed() {
        write!(human, "\n  {}", cleanup_summary(&report, preview))?;
    } else {
        human.push_str(if preview {
            "\n  No files eligible for cleanup"
        } else {
            "\n  No files removed"
        });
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
            ("Backup directory and index", report.backup_store.as_slice()),
            ("Repair backup", report.repair_backup.as_slice()),
            (
                "Orphaned repair receipt",
                report.orphaned_receipt.as_slice(),
            ),
            ("Build generations", report.builds.as_slice()),
            ("Temporary directories", report.temporary.as_slice()),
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
    data[if preview { "would_change" } else { "changed" }] = json!(report.changed());
    let mut output = ResultOutput::new(human, data);
    output.warnings.extend(retention_warnings(&report));
    output.partial = all && !preview && !output.warnings.is_empty();
    output.json_details = Some(JsonDetails::Prune(Box::new(report)));
    Ok(output)
}

fn cleanup_path(path: &Path) -> String {
    let relative = path
        .ancestors()
        .find(|p| p.ends_with(layout::ROOT))
        .and_then(|root| path.strip_prefix(root).ok());
    terminal(&relative.unwrap_or(path).display().to_string())
}

fn preview_output(args: &Request, preview: app::BuildPreview) -> Outcome<ResultOutput> {
    let builds = preview
        .builds
        .into_iter()
        .map(|b| PlannedBuild {
            kernel: b.kernel,
            version: b.version,
            image: b.image,
            generator: b.generator,
            variant: b.variant,
            command_line: b.command_line,
            early_initrds: b.early_initrds,
        })
        .collect::<Vec<_>>();
    let mut human = if let Some((candidate, target, reset)) = &preview.fresh {
        fresh_menu_preview_text(&preview.config, *target, candidate, &builds, *reset)?
    } else {
        format!(
            "Checked {} on {}\nPlanned {} kernel builds",
            terminal(&preview.config.display().to_string()),
            terminal(&preview.boot.display().to_string()),
            builds.len(),
        )
    };
    if let Some(install) = &preview.installation {
        let loader = preview.loader.as_ref().expect("installation loader bound");
        let source = &install.source;
        if install.replacement {
            write!(
                human,
                "\n  Replace {} loader and sibling menu. All previous menu entries will be absent.\n  Backup  {}/\n  Signing  {}\n  Create fallback only in an empty location. Builds are planned only",
                if install.owned { "owned" } else { "unowned" },
                terminal(
                    &layout::state(&preview.boot, loader.parent().unwrap())
                        .join(layout::REPLACEMENTS)
                        .display()
                        .to_string()
                ),
                if install.enrolled {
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
    let deferred_default = preview.deferred_default;
    let removed_entries = preview.removed_entries;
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
            boot: preview.boot.clone(),
            config: preview.config.clone(),
            loader: preview.loader,
            targets: preview.targets,
            generators: preview.generators,
            producer_store: preview.producer_store,
            command_line: preview.command_line,
            builds,
            candidate_config: preview.candidate_config,
            deferred_default,
            removed_entries,
            discovered_entries: preview.discovered_entries,
        },
    );
    if let Some(install) = preview.installation {
        output.data["installation"] = json!({
            "replacement": install.replacement,
            "owned": install.owned,
            "enroll_and_sign": install.enrolled,
            "backup_directory": install.replacement.then(|| layout::state(&preview.boot,preview.config.parent().unwrap()).join(layout::REPLACEMENTS)),
            "fallback_if_free": install.fallback,
            "builds_verified": false,
        });
    }
    if let Some(priority) = preview.register {
        output.preview_firmware(priority);
    }
    output.partial = preview.partial;
    output.warnings = preview.warnings;
    report_discovery(&mut output, &preview.issues);
    if args.command.prune_all() {
        output.human.push_str("\n  After publication, remove the repair copy, unused managed files and obsolete builds. Remove all unpinned backups, including backups of the live menu and loader. Exact candidates depend on the new menu.");
        output.data["prune_after_publication"] = json!(true);
    }
    Ok(output)
}
fn fresh_menu_preview_text(
    config: &Path,
    target: BootTarget,
    candidate: &Document,
    builds: &[PlannedBuild],
    reset: bool,
) -> Outcome<String> {
    let view = candidate.semantic(target)?;
    let mut human = heading(if reset {
        "Reset preview"
    } else {
        "Preview new menu"
    });
    write!(
        human,
        "\n  Config  {}",
        terminal(&config.display().to_string())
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

fn retention_warnings(report: &PruneReport) -> impl Iterator<Item = String> {
    let mut reasons = report
        .blockers
        .iter()
        .map(String::as_str)
        .filter(|reason| !matches!(*reason, INCOMPLETE_INVENTORY | REFERENCED_BACKUP))
        .collect::<BTreeSet<_>>();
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
    Restore(&'a str),
    Register(firmware::Priority),
    Rebuild(&'a Pkgbase),
}

fn retry_command(args: &Request, retry: Retry<'_>) -> String {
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
        Retry::Restore(id) => format!("menu backup restore {id}"),
        Retry::Register(firmware::Priority::First) => "install".to_owned(),
        Retry::Register(firmware::Priority::Preserve) => "install --preserve-boot-order".to_owned(),
        Retry::Rebuild(base) => format!("rebuild {base}"),
    };
    let render = || -> Option<String> {
        let mut words = Vec::new();
        if let app::Destination::LocalOutput(dir) = &args.destination {
            words.push(format!("{OUTPUT_DIR_ENV}={}", path(Path::new(&dir))?));
        }
        words.push("limine-bootsmith".into());
        words.push(action.clone());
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
        if matches!(retry, Retry::Rebuild(_) | Retry::Register(_)) {
            if let Some(generator) = &args.generator {
                words.push(format!("--generator {}", quote(generator)?));
            }
            if let Some(jobs) = args.jobs {
                words.push(format!("--jobs {jobs}"));
            }
        }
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
    args: &Request,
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
    args: &Request,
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

fn report_discovery(
    output: &mut ResultOutput,
    issues: &[limine_bootsmith_system::arch::DiscoveryIssue],
) {
    if issues.is_empty() {
        return;
    }
    output.data["discovery_issues"] = json!(
        issues
            .iter()
            .map(|issue| json!({
                "path":issue.path.display().to_string(),
                "version":issue.version,
                "pkgbase":issue.base.as_ref().map(Pkgbase::as_str),
                "message":issue.source.to_string()
            }))
            .collect::<Vec<_>>()
    );
    output
        .warnings
        .extend(issues.iter().map(ToString::to_string));
    output.warnings.push(
        "Kernel discovery was incomplete. Queued removals are deferred. Repair the affected kernel files and retry.".into()
    );
}

fn finish_update(args: &Request, result: UpdateResult) -> Outcome<ResultOutput> {
    let complete = app::update_complete(&result);
    let retention_warnings = result
        .publication
        .retention
        .iter()
        .flat_map(retention_warnings)
        .collect::<Vec<_>>();
    let cleanup = result
        .publication
        .retention
        .as_ref()
        .filter(|_| args.command.prune_all())
        .map(|report| (report.changed(), cleanup_summary(report, false)));
    let mut output = publication_output(Some(result.publication), None, result.recovery)?;
    if !complete && output.data["changed"] == false {
        output.human = "Menu unchanged".into();
    }
    if let Some((changed, summary)) = cleanup {
        if changed {
            output.data["changed"] = json!(true);
        }
        write!(output.human, "\n{summary}")?;
    }
    let result_was_blocked = !retention_warnings.is_empty();
    output.warnings.extend(retention_warnings);
    output.data["integrity_errors"] = json!(result.damage);
    output.warnings.extend(result.damage);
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
            "{} ({}, {}): {}. {retained} Retry with {retry}",
            failure.pkgbase, failure.version, failure.generator, failure.error
        ));
        failures.push(json!({
            "pkgbase": failure.pkgbase.to_string(), "version": failure.version, "message": failure.error.to_string(),
            "generator": failure.generator, "retained_entry": failure.retained_entry, "retry":retry,
        }));
    }
    output.data["failures"] = serde_json::Value::Array(failures);
    report_discovery(&mut output, &result.discovery_issues);
    output.data["unavailable"] = json!(result.unavailable);
    output.data["retained_removals"] = json!(
        result
            .retained_removals
            .iter()
            .map(Pkgbase::as_str)
            .collect::<Vec<_>>()
    );
    output.data["cleanup_failures"] = json!(
        result
            .cleanup_failures
            .iter()
            .map(|failure| json!({
                "step": failure.step(), "message": failure.to_string(),
            }))
            .collect::<Vec<_>>()
    );
    output.partial = !complete || (args.command.prune_all() && result_was_blocked);
    if output.partial {
        output.human = format!("Update incomplete\n{}", output.human);
        if matches!(args.command, Operation::Hook { .. }) {
            output.warnings.push("Packages have changed. Resolve the reported problems and run limine-bootsmith update before rebooting.".into());
        }
    }
    if args.command.prune_all() && output.partial {
        output.warnings.push("The fresh menu was published. Resolve the cleanup issue and retry cleanup --all with the same settings.".into());
    }
    output
        .warnings
        .extend(result.cleanup_failures.iter().map(ToString::to_string));
    for unavailable in result.unavailable {
        output.warnings.push(format!(
            "kernel directory {unavailable} is absent from the installed inventory"
        ));
    }
    Ok(output)
}

#[derive(Debug, thiserror::Error)]
#[error("{failure}. Retry with {retry}")]
struct RestoreError {
    #[source]
    failure: app::RestoreFailure,
    retry: String,
}

#[test]
fn retries_round_trip_through_shell_and_scoped_parser() {
    use std::process::Command;
    let original = Invocation::parse_from([
        "limine-bootsmith",
        "install",
        "--force",
        "--preserve-boot-order",
        "--settings",
        "/tmp/it's here.toml",
        "--boot-target",
        "UEFI/x86-64/x86-64",
        "--jobs",
        "3",
        "--generator",
        "booster",
    ])
    .unwrap()
    .request;
    let parse = |command: String| {
        assert!(!command.contains("--force") && !command.contains("--reuse-matching-entries"));
        let shell = format!(
            "limine-bootsmith() {{ printf '%s\\0' \"$LIMINE_BOOTSMITH_OUTPUT_DIR\" limine-bootsmith \"$@\"; }}\n{command}"
        );
        let out = Command::new("bash").args(["-c", &shell]).output().unwrap();
        assert!(out.status.success());
        let mut words = std::str::from_utf8(&out.stdout)
            .unwrap()
            .split_terminator('\0');
        let output = words.next().unwrap();
        let parsed = Invocation::parse_from(words).unwrap().request;
        assert_eq!(original.settings, parsed.settings);
        assert_eq!(original.boot_target, parsed.boot_target);
        (output.to_owned(), parsed)
    };
    let (_, registered) = parse(retry_command(
        &original,
        Retry::Register(firmware::Priority::Preserve),
    ));
    assert!(matches!(
        registered.command,
        Operation::Install {
            force: false,
            preserve_boot_order: true,
            ..
        }
    ));
    let mut local = Request::new(Operation::Storage { details: false });
    local.destination = app::Destination::LocalOutput("/tmp/it's local".into());
    local.settings = original.settings.clone();
    local.boot_target = original.boot_target.clone();
    local.generator = original.generator.clone();
    local.jobs = original.jobs;
    let (dir, rebuilt) = parse(retry_command(
        &local,
        Retry::Rebuild(&"linux+debug".parse().unwrap()),
    ));
    assert_eq!(dir, "/tmp/it's local");
    assert_eq!(rebuilt.generator, local.generator);
    assert_eq!(rebuilt.jobs, local.jobs);
    let id = "261221-abcdef00";
    let (_, restore) = parse(retry_command(&local, Retry::Restore(id)));
    assert!(
        matches!(restore.command,Operation::Backup(app::Backup::Restore(app::BackupSelector::Id(selected))) if selected==id)
    );
}

#[test]
fn registration_preserves_advice_and_reports_failure_after_publication() {
    let args = Invocation::parse_from(["bootsmith", "update"])
        .unwrap()
        .request;
    let finish = |registered| {
        let result = UpdateResult {
            damage: Vec::new(),
            built: 1,
            warnings: vec!["could not delete an expired backup".into()],
            failures: vec![],
            unavailable: Default::default(),
            discovery_issues: vec![],
            summary: Default::default(),
            publication: PublishReport::default(),
            recovery: None,
            retained_removals: Default::default(),
            cleanup_failures: vec![],
        };
        render(
            &args,
            ResultData::Updated(Box::new(result), Some(registered)),
        )
        .unwrap()
    };
    let command = "sudo efibootmgr --bootorder 0008,0000";
    let success = finish(RegistrationOutcome::Registered(firmware::Registration {
        id: 8,
        first: false,
        warnings: vec![format!("To prioritize Bootsmith, run {command}")],
        priority_command: Some(command.into()),
    }));
    assert!(!success.partial);
    assert!(success.human.contains("Boot0008 registered"));
    assert_eq!(success.data["firmware"]["priority_command"], command);
    assert!(success.data.get("registration_retry").is_none());
    let pending = finish(RegistrationOutcome::Pending(
        firmware::Priority::Preserve,
        "NVRAM unavailable".into(),
    ));
    assert!(pending.partial);
    assert_eq!(pending.data["built"], 1);
    assert_eq!(
        pending.data["registration_retry"],
        "limine-bootsmith install --preserve-boot-order"
    );
}

#[test]
fn unavailable_hook_target_is_reported_as_pending_work() {
    let args = Invocation::parse_from(["bootsmith", "hook", "rebuild"])
        .unwrap()
        .request;
    let result = UpdateResult {
        damage: vec![],
        built: 0,
        warnings: vec![],
        failures: vec![],
        unavailable: BTreeSet::from(["old-version".into()]),
        discovery_issues: vec![],
        summary: Default::default(),
        publication: PublishReport::default(),
        recovery: None,
        retained_removals: Default::default(),
        cleanup_failures: vec![],
    };
    let output = finish_update(&args, result).unwrap();
    assert!(output.partial);
    assert!(output.human.starts_with("Update incomplete"));
    assert!(!output.human.contains("Already current"));
    assert_eq!(output.data["unavailable"], json!(["old-version"]));
    assert!(
        output
            .warnings
            .iter()
            .any(|message| message.contains("limine-bootsmith update"))
    );
}
