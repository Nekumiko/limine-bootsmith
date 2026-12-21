use std::error::Error;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anstream::{AutoStream, ColorChoice};
use anstyle::{AnsiColor, Style};
use limine_bootsmith_core::deployment::{
    DigestError, EfiVerification, PruneReport, PublishError, PublishReport, ResolveError,
};
use limine_bootsmith_core::managed::{BootVariant, ManagedError};
use limine_bootsmith_core::manifest::ManifestError;
use limine_bootsmith_system::arch::UpdateError;
use limine_config::semantic::{Origin, SemanticEditError, SemanticError};
use miette::{GraphicalReportHandler, GraphicalTheme, LabeledSpan, MietteDiagnostic, Report};
use serde::Serialize;
use serde_json::{Value, json};

use super::{Outcome, args::Color};
pub fn status_mark(success: bool) -> String {
    use anstyle::{AnsiColor, Style};
    let (mark, color) = if success {
        ('✓', AnsiColor::Green)
    } else {
        ('✗', AnsiColor::Red)
    };
    let style = Style::new().fg_color(Some(color.into())).bold();
    format!("{style}{mark}{style:#}")
}

pub(super) fn progress(event: limine_bootsmith_system::build::Progress<'_>) {
    use limine_bootsmith_system::build::Progress;
    let mut stream = AutoStream::auto(io::stderr().lock());
    let _ = match event {
        Progress::Output { label, line } => writeln!(stream, "{label}: {line}"),
        Progress::Finished { label, success } => writeln!(
            stream,
            "{} {label} {}",
            status_mark(success),
            if success { "built" } else { "failed" }
        ),
        Progress::Warning(message) => writeln!(stream, "{}", terminal(&message)),
    };
}

#[derive(Serialize)]
pub(super) struct UpdatePreview<P = PathBuf> {
    pub boot: P,
    pub config: P,
    pub loader: Option<P>,
    pub targets: Vec<String>,
    pub generators: Vec<String>,
    pub producer_store: P,
    pub command_line: Option<String>,
    pub builds: Vec<PlannedBuild<P>>,
    pub discovered_entries: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deferred_default: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub removed_entries: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_config: Option<String>,
}

#[derive(Serialize)]
pub(super) struct PlannedBuild<P = PathBuf> {
    pub kernel: String,
    pub version: String,
    pub image: P,
    pub generator: String,
    pub variant: BootVariant,
    pub command_line: Option<String>,
    pub early_initrds: Vec<P>,
}

impl UpdatePreview {
    fn into_json(self) -> Outcome<Value> {
        let path = |path: PathBuf| json_path(&path).map(str::to_owned);
        let builds = self
            .builds
            .into_iter()
            .map(|build| {
                Ok(PlannedBuild {
                    kernel: build.kernel,
                    version: build.version,
                    image: path(build.image)?,
                    generator: build.generator,
                    variant: build.variant,
                    command_line: build.command_line,
                    early_initrds: build
                        .early_initrds
                        .into_iter()
                        .map(path)
                        .collect::<Outcome<_>>()?,
                })
            })
            .collect::<Outcome<_>>()?;
        Ok(serde_json::to_value(UpdatePreview {
            boot: path(self.boot)?,
            config: path(self.config)?,
            loader: self.loader.map(path).transpose()?,
            targets: self.targets,
            generators: self.generators,
            producer_store: path(self.producer_store)?,
            command_line: self.command_line,
            builds,
            discovered_entries: self.discovered_entries,
            deferred_default: self.deferred_default,
            removed_entries: self.removed_entries,
            candidate_config: self.candidate_config,
        })?)
    }
}

pub(super) enum JsonDetails {
    UpdatePreview(Box<UpdatePreview>),
    Publication {
        report: Option<Box<PublishReport>>,
        recovery: Option<Box<PublishReport>>,
    },
    EfiImages(Vec<EfiVerification>),
    Prune(Box<PruneReport>),
}

fn path_values(paths: &[std::path::PathBuf]) -> Outcome<Vec<&str>> {
    paths.iter().map(|path| json_path(path)).collect()
}

fn efi_images_value(images: &[EfiVerification]) -> Outcome<Value> {
    let images = images
        .iter()
        .map(|image| {
            Ok(json!({
                "image": json_path(&image.image)?,
                "uki": image.uki,
                "signed": image.signed,
                "verified": image.verified,
            }))
        })
        .collect::<Outcome<Vec<_>>>()?;
    Ok(json!(images))
}

fn report_value(report: &PublishReport) -> Outcome<Value> {
    Ok(json!({
        "config_changed": report.config_changed,
        "binary_changed": report.binary_changed,
        "rollback_image": report.rollback_image.as_deref().map(json_path).transpose()?,
        "rollback_config": report.rollback_config.as_deref().map(json_path).transpose()?,
        "published": path_values(&report.published)?,
        "reused": path_values(&report.reused)?,
        "efi_images": efi_images_value(&report.efi_images)?,
        "notes": report.notes,
        "retention": report.retention.as_ref().map(prune_data).transpose()?,
    }))
}

fn prune_data(report: &PruneReport) -> Outcome<Value> {
    let retained = report
        .assets
        .retained
        .iter()
        .map(|(path, reason)| Ok(json!({"path": json_path(path)?, "reason": reason})))
        .collect::<Outcome<Vec<_>>>()?;
    Ok(json!({
        "artifacts": path_values(&report.assets.removed)?,
        "generations": path_values(&report.retired_pairs)?,
        "retained": retained,
        "stale_records": path_values(&report.stale_records)?,
        "backup_store": report.backup_store.as_deref().map(json_path).transpose()?,
        "orphaned_receipt": report.orphaned_receipt.as_deref().map(json_path).transpose()?,
        "repair_backup": report.repair_backup.as_deref().map(json_path).transpose()?,
        "builds": path_values(&report.builds)?,
        "temporary": path_values(&report.temporary)?,
        "reclaimed_bytes": report.reclaimed_bytes,
        "blockers": report.blockers,
    }))
}

// Omit the final period on standalone status lines, labels, and short
// diagnostics. Use full punctuation in explanations with multiple sentences.
pub(super) struct ResultOutput {
    pub human: String,
    pub raw: bool,
    pub format_difference: bool,
    pub data: Value,
    pub warnings: Vec<String>,
    pub partial: bool,
    pub publication_mark: bool,
    pub notes: Vec<String>,
    pub json_details: Option<JsonDetails>,
}

impl ResultOutput {
    pub fn new(human: impl Into<String>, data: Value) -> Self {
        Self {
            human: human.into(),
            raw: false,
            format_difference: false,
            data,
            warnings: Vec::new(),
            partial: false,
            publication_mark: false,
            notes: Vec::new(),
            json_details: None,
        }
    }

    pub fn update_preview(human: String, preview: UpdatePreview) -> Self {
        let mut output = Self::new(human, Value::Null);
        output.json_details = Some(JsonDetails::UpdatePreview(Box::new(preview)));
        output
    }
    pub fn preview_firmware(
        &mut self,
        priority: limine_bootsmith_system::application::firmware::Priority,
    ) {
        self.human.push_str("\n  ");
        self.human.push_str(priority.description());
        self.data["installation"]["firmware"] = json!(priority.plan());
    }

    fn for_format(mut self, json: bool) -> Outcome<Self> {
        if json && let Some(details) = self.json_details.take() {
            match details {
                JsonDetails::UpdatePreview(preview) => {
                    let Value::Object(mut data) = preview.into_json()? else {
                        unreachable!("update preview is an object")
                    };
                    // Keep all supplemental results added by the command.
                    if let Value::Object(extra) = self.data {
                        data.extend(extra);
                    }
                    self.data = Value::Object(data);
                }
                JsonDetails::Publication { report, recovery } => {
                    self.data["publication"] =
                        json!(report.as_deref().map(report_value).transpose()?);
                    self.data["recovery"] =
                        json!(recovery.as_deref().map(report_value).transpose()?);
                }
                JsonDetails::EfiImages(images) => {
                    self.data["efi_images"] = efi_images_value(&images)?
                }
                JsonDetails::Prune(report) => {
                    let Value::Object(data) = prune_data(&report)? else {
                        unreachable!("prune report is an object")
                    };
                    self.data
                        .as_object_mut()
                        .expect("prune output object")
                        .extend(data);
                }
            }
        }
        Ok(self)
    }
}

pub(super) fn write_output(
    outcome: Outcome<ResultOutput>,
    path: Option<&Path>,
    json: bool,
    color: Color,
) -> ExitCode {
    let outcome = outcome.and_then(|result| result.for_format(json));
    let choice = color_choice(color);
    let mut output = AutoStream::new(io::stdout().lock(), choice);
    let mut errors = AutoStream::new(io::stderr().lock(), choice);
    let (result, code) = match outcome {
        Ok(result) => {
            for note in result.notes {
                let _ = writeln!(errors, "{}", terminal(&note));
            }
            for warning in &result.warnings {
                let style = Style::new().fg_color(Some(AnsiColor::Yellow.into()));
                let _ = writeln!(errors, "{style}warning{style:#}: {}", terminal(warning));
            }
            let code = if result.format_difference || result.partial {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
            let written = if json {
                let mut value = json!({
                    "schema_version": 1,
                    "status": if result.partial { "partial" } else { "ok" },
                    "warnings": result.warnings,
                    "result": result.data
                });
                if result.format_difference {
                    value["status"] = json!("error");
                    value["error"] =
                        json!({"code":"format_required","message":"formatting required"});
                } else if result.partial {
                    value["error"] = json!({
                        "code": "partial_failure",
                        "message": "one or more requested operations failed",
                    });
                }
                json_line(&mut output, &value)
            } else if result.raw {
                io::stdout().lock().write_all(result.human.as_bytes())
            } else if result.human.is_empty() {
                Ok(())
            } else {
                if result.publication_mark && !result.partial {
                    let mark = status_mark(true);
                    writeln!(output, "{mark} {}", result.human)
                } else {
                    writeln!(output, "{}", result.human)
                }
            };
            (written, code)
        }
        Err(error) => {
            let code = error_code(error.as_ref());
            let origin = error_origin(error.as_ref());
            let message = error.to_string();
            let style = Style::new().fg_color(Some(AnsiColor::Red.into())).bold();
            let mark = status_mark(false);
            let _ = writeln!(
                errors,
                "{mark} {style}error{style:#}: {}",
                terminal(&message)
            );
            if let Some((origin, path)) = origin.zip(path) {
                let colored = errors.current_choice() != ColorChoice::Never;
                let candidate = chain(error.as_ref()).find_map(|source| {
                    match source.downcast_ref::<PublishError>() {
                        Some(PublishError::EnrollmentReference { candidate_text, .. }) => {
                            Some(candidate_text.as_ref())
                        }
                        _ => None,
                    }
                });
                render_source(&mut errors, origin, path, candidate, colored);
            }
            let written = if json {
                let mut data = json!({
                    "code": code, "message": message,
                    "source": origin.map(|origin| json!({
                        "start": u32::from(origin.line.start()),
                        "end": u32::from(origin.line.end())
                    }))
                });
                if let Some(restore) = error.downcast_ref::<super::RestoreError>() {
                    data["backup"] = json!(restore.failure.id);
                    data["retry"] = json!(restore.retry);
                }
                for source in chain(error.as_ref()) {
                    if let Some(
                        SelectionError::Missing(selector, target)
                        | SelectionError::Ambiguous(selector, target),
                    ) = source.downcast_ref::<SelectionError>()
                    {
                        data["target"] = json!(target.to_string());
                        data["selector"] = json!(selector);
                    }
                    if let Some(PublishError::EnrollmentReference { target, .. }) =
                        source.downcast_ref::<PublishError>()
                    {
                        data["target"] = json!(target.to_string());
                    }
                }
                json_line(
                    &mut output,
                    &json!({"schema_version": 1, "status": "error", "error": data}),
                )
            } else {
                Ok(())
            };
            let exit = if code == "invalid_usage" {
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            };
            (written, exit)
        }
    };
    if let Err(error) = result.and_then(|()| output.flush())
        && error.kind() != io::ErrorKind::BrokenPipe
    {
        let _ = writeln!(errors, "error: could not write result: {error}");
        return ExitCode::FAILURE;
    }
    code
}

pub(super) fn heading(text: &str) -> String {
    let style = Style::new().bold().fg_color(Some(AnsiColor::Cyan.into()));
    format!("{style}{text}{style:#}")
}

pub(super) fn json_line(output: &mut impl Write, value: &Value) -> io::Result<()> {
    let mut encoded = serde_json::to_vec(value)?;
    encoded.push(b'\n');
    output.write_all(&encoded)
}

pub(super) fn configure_color(color: Color, hook: bool) -> Color {
    let selected = match color {
        Color::Auto if hook => hook_color().unwrap_or(Color::Auto),
        _ => color,
    };
    color_choice(selected).write_global();
    selected
}

fn hook_color() -> Option<Color> {
    use std::{
        ffi::OsStr,
        os::unix::{ffi::OsStrExt, fs::OpenOptionsExt},
        process::Command,
    };
    let parent = PathBuf::from(format!(
        "/proc/{}",
        rustix::process::getppid()?.as_raw_nonzero()
    ));
    let name = std::fs::read_to_string(parent.join("comm")).ok()?;
    if !matches!(name.trim_end(), "pacman" | "pacman-static") {
        return None;
    }
    let bytes = std::fs::read(parent.join("cmdline")).ok()?;
    let mut args = bytes.split(|byte| *byte == 0).skip(1);
    let mut color = None;
    let mut config = None;
    let mut sysroot = None;
    let mut root = None;
    while let Some(arg) = args.next() {
        match arg {
            b"--" => break,
            b"--color" => color = args.next(),
            b"--config" => config = args.next(),
            b"--sysroot" => sysroot = args.next(),
            b"--root" | b"-r" => root = args.next(),
            _ => {
                if let Some(value) = arg.strip_prefix(b"--color=") {
                    color = Some(value);
                }
                if let Some(value) = arg.strip_prefix(b"--config=") {
                    config = Some(value);
                }
                if let Some(value) = arg.strip_prefix(b"--sysroot=") {
                    sysroot = Some(value);
                }
                if let Some(value) = arg.strip_prefix(b"--root=") {
                    root = Some(value);
                }
            }
        }
    }
    match color {
        Some(b"always") => return Some(Color::Always),
        Some(b"never") => return Some(Color::Never),
        _ => {}
    }
    let terminal = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(parent.join("fd/1"))
        .is_ok_and(|file| file.is_terminal());
    if !terminal
        || std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty())
        || std::env::var_os("TERM").is_some_and(|term| term == "dumb")
    {
        return Some(Color::Never);
    }
    if color == Some(b"auto") {
        return Some(Color::Always);
    }
    let mut query = Command::new("/usr/bin/pacman-conf");
    for (flag, value) in [
        ("--config", config),
        ("--sysroot", sysroot),
        ("--rootdir", root),
    ] {
        if let Some(value) = value {
            query.args([OsStr::new(flag), OsStr::from_bytes(value)]);
        }
    }
    let output = query.arg("Color").output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(if output.stdout == b"Color\n" {
        Color::Always
    } else {
        Color::Never
    })
}

pub(super) fn color_choice(color: Color) -> ColorChoice {
    match color {
        Color::Auto => ColorChoice::Auto,
        Color::Always => ColorChoice::Always,
        Color::Never => ColorChoice::Never,
    }
}

pub(super) fn diagnostic_theme(colored: bool) -> GraphicalTheme {
    if colored {
        GraphicalTheme::unicode()
    } else {
        GraphicalTheme::unicode_nocolor()
    }
}

// Neutralize terminal controls while retaining authored byte offsets.
pub(super) fn safe_source(source: &str) -> String {
    let mut safe = String::with_capacity(source.len());
    for ch in source.chars() {
        if ch.is_control() && !matches!(ch, '\n' | '\t') {
            safe.extend(std::iter::repeat_n('?', ch.len_utf8()));
        } else {
            safe.push(ch);
        }
    }
    safe
}

pub(super) fn terminal(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() {
            safe.extend(ch.escape_default());
        } else {
            safe.push(ch);
        }
    }
    safe
}

pub(super) fn json_path(path: &Path) -> Outcome<&str> {
    path.to_str()
        .ok_or_else(|| OutputPathError(path.into()).into())
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(super) struct UsageError(pub String);

#[derive(Debug, thiserror::Error)]
#[error("path cannot be encoded as UTF-8: {0}")]
struct OutputPathError(std::path::PathBuf);

use limine_bootsmith_system::application::inspection::SelectionError;
fn chain<'a>(error: &'a (dyn Error + 'static)) -> impl Iterator<Item = &'a (dyn Error + 'static)> {
    std::iter::successors(Some(error), |&error| error.source())
}

fn error_code(error: &(dyn Error + 'static)) -> &'static str {
    for error in chain(error) {
        if let Some(error) = error.downcast_ref::<PublishError>() {
            return match error {
                PublishError::PendingEnrollment => "recovery_pending",
                PublishError::RecoveryIdentity => "recovery_identity",
                PublishError::StaleConfig => "stale_state",
                PublishError::InsufficientSpace { .. } => "insufficient_space",
                PublishError::Io(error) | PublishError::Step { error, .. }
                    if error.kind() == io::ErrorKind::StorageFull =>
                {
                    "insufficient_space"
                }
                PublishError::EnrollmentReference { .. } => "enrollment_reference",
                _ => continue,
            };
        }
        if matches!(
            error.downcast_ref::<SemanticEditError>(),
            Some(SemanticEditError::StaleRevision)
        ) || matches!(
            error.downcast_ref::<ManifestError>(),
            Some(ManifestError::Stale(_))
        ) {
            return "stale_state";
        }
        if error.is::<ResolveError>()
            || matches!(
                error.downcast_ref::<DigestError>(),
                Some(DigestError::Unresolved { .. })
            )
        {
            return "unresolved_file";
        }
        if error.is::<SelectionError>() {
            return "entry_selection";
        }
        if error.is::<UsageError>() {
            return "invalid_usage";
        }
        if error.is::<OutputPathError>() {
            return "path_encoding";
        }
        if matches!(
            error.downcast_ref::<UpdateError>(),
            Some(UpdateError::UkiOnBios)
        ) {
            return "uki_on_bios";
        }
    }
    "operation_failed"
}

fn error_origin<'a>(error: &'a (dyn Error + 'static)) -> Option<&'a Origin> {
    chain(error).find_map(|error| {
        if let Some(error) = error.downcast_ref::<SemanticError>() {
            Some(&error.origin)
        } else if let Some(PublishError::EnrollmentReference { origin, .. }) =
            error.downcast_ref::<PublishError>()
        {
            Some(origin)
        } else {
            match error.downcast_ref::<ManagedError>() {
                Some(ManagedError::GroupClaim { origin, .. }) => Some(origin),
                Some(
                    ManagedError::Ambiguous { origins, .. }
                    | ManagedError::Collision { origins, .. },
                ) => origins.first(),
                _ => None,
            }
        }
    })
}

fn render_source(
    output: &mut impl Write,
    origin: &Origin,
    path: &Path,
    candidate: Option<&str>,
    colored: bool,
) {
    let on_disk;
    let source = if let Some(candidate) = candidate {
        candidate
    } else {
        let Ok(source) = std::fs::read_to_string(path) else {
            return;
        };
        on_disk = source;
        &on_disk
    };
    let start = u32::from(origin.line.start()) as usize;
    let end = u32::from(origin.line.end()) as usize;
    if end > source.len() || !source.is_char_boundary(start) || !source.is_char_boundary(end) {
        return;
    }
    let safe = safe_source(source);
    let report = Report::new(
        MietteDiagnostic::new(if candidate.is_some() {
            "candidate configuration"
        } else {
            "authored configuration"
        })
        .with_label(LabeledSpan::at(start..end, "referenced here")),
    )
    .with_source_code(miette::NamedSource::new(
        terminal(&path.display().to_string()),
        safe,
    ));
    let theme = diagnostic_theme(colored);
    let mut rendered = String::new();
    if GraphicalReportHandler::new_themed(theme)
        .render_report(&mut rendered, report.as_ref())
        .is_ok()
    {
        let _ = write!(output, "{rendered}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::OsString, fs, os::unix::ffi::OsStringExt};

    fn preview() -> UpdatePreview {
        UpdatePreview {
            boot: "/boot".into(),
            config: "/boot/limine.conf".into(),
            loader: Some("/boot/limine_x64.efi".into()),
            targets: vec!["UEFI/x86-64/x86-64".into()],
            generators: vec!["booster".into()],
            producer_store: "/var/lib/bootsmith".into(),
            command_line: None,
            builds: vec![PlannedBuild {
                kernel: "linux".into(),
                version: "6.8".into(),
                image: "/usr/lib/modules/6.8/vmlinuz".into(),
                generator: "booster".into(),
                variant: BootVariant::Normal,
                command_line: Some("root=UUID=example".into()),
                early_initrds: vec!["/boot/early.img".into()],
            }],
            discovered_entries: 0,
            deferred_default: None,
            removed_entries: Vec::new(),
            candidate_config: None,
        }
    }

    #[test]
    fn update_preview_keeps_the_version_one_json_result_shape() {
        let expected = json!({
            "boot": "/boot",
            "config": "/boot/limine.conf",
            "loader": "/boot/limine_x64.efi",
            "targets": ["UEFI/x86-64/x86-64"],
            "generators": ["booster"],
            "producer_store": "/var/lib/bootsmith",
            "command_line": null,
            "builds": [{
                "kernel": "linux",
                "version": "6.8",
                "image": "/usr/lib/modules/6.8/vmlinuz",
                "generator": "booster",
                "variant": "normal",
                "command_line": "root=UUID=example",
                "early_initrds": ["/boot/early.img"],
            }],
            "discovered_entries": 0,
        });
        let result = ResultOutput::update_preview("Checked".into(), preview());
        assert_eq!(result.for_format(true).unwrap().data, expected);
    }

    #[test]
    fn missing_menu_preview_reports_priority_without_a_loader_installation() {
        let mut result = ResultOutput::update_preview("Checked".into(), preview());
        result.preview_firmware(limine_bootsmith_system::application::firmware::Priority::First);
        assert!(result.human.contains("first in UEFI BootOrder"));
        assert_eq!(
            result.for_format(true).unwrap().data["installation"]["firmware"],
            "prioritize"
        );
    }

    #[test]
    fn non_utf8_preview_paths_are_encoded_only_in_json_mode() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(OsString::from_vec(b"test-\xff".to_vec()));
        fs::write(&path, b"fixture").unwrap();
        let fields: [fn(&mut UpdatePreview, PathBuf); 3] = [
            |preview, path| preview.producer_store = path,
            |preview, path| preview.builds[0].image = path,
            |preview, path| preview.builds[0].early_initrds.push(path),
        ];
        for field in fields {
            let result = || {
                let mut preview = preview();
                field(&mut preview, path.clone());
                ResultOutput::update_preview("Checked".into(), preview)
            };
            assert_eq!(result().for_format(false).unwrap().human, "Checked");
            let error = result().for_format(true).err().unwrap();
            assert_eq!(error_code(error.as_ref()), "path_encoding");
        }
    }
}
