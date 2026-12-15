use std::collections::BTreeSet;
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use anstream::{AutoStream, ColorChoice};
use limine_bootsmith::{
    config::{
        TextRange,
        check::{self, CheckDiagnostic, CheckMode, CheckReport, Severity},
        semantic::BootTarget,
    },
    deployment::{PublishError, require_no_pending_enrollment},
};
use miette::{GraphicalReportHandler, LabeledSpan, MietteDiagnostic, NamedSource, Report};
use rustix::fs::{Mode, OFlags};
use serde::Serialize;
use serde_json::json;

use super::{
    Outcome,
    args::{Check, Cli, Color},
    output::{
        UsageError, color_choice, diagnostic_theme, json_line, json_path, safe_source, terminal,
        write_output,
    },
    settings::Settings,
};

const SOURCE_LIMIT: usize = 1024 * 1024;
const DEFAULT_CONFIG: &str = "/boot/limine.conf";

pub(super) fn run(args: &Cli, check: &Check, output_dir: Option<&Path>) -> ExitCode {
    match execute(args, check, output_dir) {
        Ok(code) => code,
        Err(error) => write_output(Err(error), check.config.as_deref(), args.json, args.color),
    }
}

fn execute(args: &Cli, check: &Check, output_dir: Option<&Path>) -> Outcome<ExitCode> {
    let path = check.config.as_deref();
    let stdin = path == Some(Path::new("-"));
    let mut settings = settings_for(args.settings.as_deref(), path, Settings::load)?;
    if let Some(output_dir) = output_dir {
        settings = Some(
            settings
                .unwrap_or_default()
                .for_local_output(args, output_dir)?,
        );
    }
    if output_dir.is_none() && !stdin {
        let infer = !check.syntax_only && check.target.is_empty();
        if path.is_none() {
            settings = Some(settings.unwrap_or_default().read_binding(args, infer)?);
        } else if settings
            .as_ref()
            .is_none_or(|s| s.config.as_os_str().is_empty())
        {
            let mut candidate = settings.take().unwrap_or_default();
            if candidate.boot.as_os_str().is_empty() {
                candidate.boot = "/boot".into();
            }
            settings = candidate.read_binding(args, infer).ok();
        }
    }
    let active = active_config(settings.as_ref());
    let source = path.unwrap_or(active);
    let is_active = !stdin && (path.is_none() || aliases_active(source, active));
    let targets = selected_targets(check, settings.as_ref(), is_active)?;
    let mode = if check.syntax_only {
        CheckMode::SyntaxOnly
    } else {
        CheckMode::Semantic(&targets)
    };

    let name = if stdin {
        "<stdin>".into()
    } else if args.json {
        json_path(source)?.into()
    } else {
        source.display().to_string()
    };
    let bytes = if stdin {
        // Use an unbuffered descriptor so a producer cannot make us consume
        // bytes past the limit by filling the standard input buffer.
        read_snapshot(File::from(rustix::io::dup(io::stdin())?), source)?
    } else {
        read_file(
            source,
            active,
            is_active,
            settings.as_ref().map(|s| s.boot.as_path()),
        )?
    };
    let report = check::check(&bytes, mode);
    let counts = Counts::from_report(&report);
    let failed = counts.errors > 0 || check.warnings_as_errors && counts.warnings > 0;
    let targets: Vec<_> = targets.iter().map(ToString::to_string).collect();
    let mode = if check.syntax_only {
        ReportMode::SyntaxOnly
    } else {
        ReportMode::Semantic
    };
    if args.json {
        let report = JsonReport {
            source: &name,
            mode,
            targets: &targets,
            diagnostics: report
                .diagnostics
                .iter()
                .map(JsonDiagnostic::from)
                .collect(),
            counts,
        };
        let value = if failed {
            json!({"schema_version": 1, "status": "error", "error": {
                "code": "config_check_failed", "message": "configuration check failed", "details": report,
            }})
        } else {
            json!({"schema_version": 1, "status": "ok", "result": report})
        };
        let mut output = io::stdout().lock();
        write_result(json_line(&mut output, &value).and_then(|()| output.flush()))?;
    } else {
        render_human(&name, &report, counts, mode, &targets, args.color)?;
    }
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn settings_for(
    explicit: Option<&Path>,
    config: Option<&Path>,
    load: impl FnOnce(Option<&Path>) -> Outcome<Option<Settings>>,
) -> Outcome<Option<Settings>> {
    match (explicit, config) {
        (Some(_), _) | (None, None) => load(explicit),
        (None, Some(path)) if path == Path::new("-") => Ok(None),
        (None, Some(_)) => Ok(load(None).unwrap_or_default()),
    }
}

fn active_config(settings: Option<&Settings>) -> &Path {
    settings
        .map(|settings| settings.config.as_path())
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new(DEFAULT_CONFIG))
}

fn aliases_active(path: &Path, active: &Path) -> bool {
    path == active
        || path
            .canonicalize()
            .ok()
            .zip(active.canonicalize().ok())
            .is_some_and(|(path, active)| path == active)
        || fs::metadata(path)
            .ok()
            .zip(fs::metadata(active).ok())
            .is_some_and(|(path, active)| same_regular_file(&path, &active))
}

fn same_regular_file(path: &Metadata, active: &Metadata) -> bool {
    path.is_file() && active.is_file() && path.dev() == active.dev() && path.ino() == active.ino()
}

fn selected_targets(
    check: &Check,
    settings: Option<&Settings>,
    active: bool,
) -> Outcome<Vec<BootTarget>> {
    if check.syntax_only {
        return Ok(Vec::new());
    }
    let declared = match (check.target.as_slice(), settings) {
        ([], Some(settings)) if active => settings.targets.as_slice(),
        (targets, _) => targets,
    };
    if declared.is_empty() {
        return Err(UsageError(
            "no boot targets selected. Supply '--target FIRMWARE/CPU/LOADER' or use '--syntax-only'."
                .into(),
        )
        .into());
    }
    let targets = declared.iter().map(|value| {
        value.parse::<BootTarget>().ok().filter(|target| target.is_supported())
            .ok_or_else(|| UsageError(format!("invalid Limine boot target {value:?}. Expected a supported FIRMWARE/CPU/LOADER tuple.")))
    }).collect::<Result<BTreeSet<_>, _>>()?;
    Ok(targets.into_iter().collect())
}

fn read_file(path: &Path, active: &Path, is_active: bool, boot: Option<&Path>) -> Outcome<Vec<u8>> {
    if is_active {
        require_no_pending_enrollment(boot, active)?;
    }
    let file_error = |error: io::Error| {
        io::Error::new(
            error.kind(),
            format!("could not read {}: {error}", path.display()),
        )
    };
    if !fs::metadata(path).map_err(file_error)?.is_file() {
        return Err(PublishError::InvalidPath(path.into()).into());
    }
    // NONBLOCK prevents a swapped-in FIFO from blocking before the descriptor
    // can be verified as regular.
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|error| file_error(error.into()))?;
    let file = File::from(fd);
    let metadata = file.metadata().map_err(file_error)?;
    if !metadata.is_file() {
        return Err(PublishError::InvalidPath(path.into()).into());
    }
    let active_identity =
        || fs::metadata(active).is_ok_and(|meta| same_regular_file(&metadata, &meta));
    let guarded = is_active || active_identity();
    if guarded && !is_active {
        require_no_pending_enrollment(boot, active)?;
    }
    let bytes = read_snapshot(file, path)?;
    if guarded || active_identity() {
        require_no_pending_enrollment(boot, active)?;
    }
    Ok(bytes)
}

fn read_snapshot(reader: impl Read, path: &Path) -> Outcome<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(SOURCE_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("could not read {}: {error}", path.display()),
            )
        })?;
    if bytes.len() > SOURCE_LIMIT {
        return Err(io::Error::other(format!(
            "configuration source {} exceeds the {SOURCE_LIMIT}-byte limit",
            path.display()
        ))
        .into());
    }
    Ok(bytes)
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReportMode {
    SyntaxOnly,
    Semantic,
}

#[derive(Clone, Copy, Serialize)]
struct Counts {
    errors: usize,
    warnings: usize,
}

impl Counts {
    fn from_report(report: &CheckReport<'_>) -> Self {
        let errors = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.finding.severity == Severity::Error)
            .count();
        Self {
            errors,
            warnings: report.diagnostics.len() - errors,
        }
    }
}

#[derive(Serialize)]
struct JsonReport<'a> {
    source: &'a str,
    mode: ReportMode,
    targets: &'a [String],
    diagnostics: Vec<JsonDiagnostic<'a>>,
    counts: Counts,
}

#[derive(Serialize)]
struct JsonDiagnostic<'a> {
    code: &'static str,
    severity: JsonSeverity,
    message: &'a str,
    span: Option<JsonSpan>,
    related: Vec<JsonRelated>,
    targets: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum JsonSeverity {
    Error,
    Warning,
}

#[derive(Serialize)]
struct JsonRelated {
    label: &'static str,
    span: JsonSpan,
}

#[derive(Serialize)]
struct JsonSpan {
    start: u32,
    end: u32,
}

impl From<TextRange> for JsonSpan {
    fn from(span: TextRange) -> Self {
        Self {
            start: span.start().into(),
            end: span.end().into(),
        }
    }
}

impl<'a> From<&'a CheckDiagnostic> for JsonDiagnostic<'a> {
    fn from(diagnostic: &'a CheckDiagnostic) -> Self {
        let finding = &diagnostic.finding;
        Self {
            code: finding.code,
            severity: match finding.severity {
                Severity::Error => JsonSeverity::Error,
                Severity::Warning => JsonSeverity::Warning,
            },
            message: &finding.message,
            span: finding.span.map(JsonSpan::from),
            related: finding
                .related
                .iter()
                .map(|related| JsonRelated {
                    label: related.label,
                    span: related.span.into(),
                })
                .collect(),
            targets: diagnostic.targets.iter().map(ToString::to_string).collect(),
        }
    }
}

fn render_human(
    name: &str,
    report: &CheckReport<'_>,
    counts: Counts,
    mode: ReportMode,
    targets: &[String],
    color: Color,
) -> io::Result<()> {
    let choice = color_choice(color);
    let mut errors = AutoStream::new(io::stderr().lock(), choice);
    let mut output = AutoStream::new(io::stdout().lock(), choice);
    let handler = GraphicalReportHandler::new_themed(diagnostic_theme(
        errors.current_choice() != ColorChoice::Never,
    ));
    let name = terminal(name);
    let source: Option<Arc<str>> = report.source.map(|source| Arc::from(safe_source(source)));
    for diagnostic in &report.diagnostics {
        let finding = &diagnostic.finding;
        let mut annotation = MietteDiagnostic::new(terminal(&finding.message))
            .with_code(finding.code)
            .with_severity(match finding.severity {
                Severity::Error => miette::Severity::Error,
                Severity::Warning => miette::Severity::Warning,
            });
        if !diagnostic.targets.is_empty() {
            annotation = annotation.with_help(format!(
                "Targets: {}",
                diagnostic
                    .targets
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let mut report = if source.is_some() {
            annotation = annotation.with_labels(
                finding
                    .span
                    .into_iter()
                    .map(|span| label(span, "here"))
                    .chain(
                        finding
                            .related
                            .iter()
                            .map(|related| label(related.span, related.label)),
                    ),
            );
            Report::new(annotation)
        } else {
            Report::new(annotation)
        };
        if let Some(source) = &source {
            report = report.with_source_code(NamedSource::new(&name, Arc::clone(source)));
        }
        let mut rendered = String::new();
        handler
            .render_report(&mut rendered, report.as_ref())
            .map_err(|_| io::Error::other("could not render configuration diagnostic"))?;
        write_result(write!(errors, "{rendered}"))?;
    }
    let scope = match mode {
        ReportMode::SyntaxOnly => "syntax only".into(),
        ReportMode::Semantic => targets.join(", "),
    };
    write_result(writeln!(
        output,
        "Checked {name} ({scope}) — {} error(s), {} warning(s)",
        counts.errors, counts.warnings
    ))
}

fn label(span: TextRange, text: &str) -> LabeledSpan {
    LabeledSpan::at(usize::from(span.start())..usize::from(span.end()), text)
}

fn write_result(result: io::Result<()>) -> io::Result<()> {
    result.or_else(|error| {
        if error.kind() == io::ErrorKind::BrokenPipe {
            Ok(())
        } else {
            Err(error)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_fallback_and_implicit_settings_precedence() {
        let source = Path::new("standalone.conf");
        let malformed = |_: Option<&Path>| -> Outcome<Option<Settings>> {
            Err(io::Error::other("malformed settings").into())
        };
        let settings = settings_for(None, Some(source), malformed).unwrap();
        assert_eq!(
            active_config(settings.as_ref()),
            Path::new("/boot/limine.conf")
        );
        assert!(aliases_active(
            Path::new("/boot/limine.conf"),
            active_config(settings.as_ref())
        ));
        assert_eq!(
            active_config(Some(&Settings::default())),
            Path::new("/boot/limine.conf")
        );
        assert!(settings_for(None, None, malformed).is_err());
        assert!(settings_for(Some(Path::new("explicit")), Some(source), malformed).is_err());
        assert!(
            settings_for(None, Some(Path::new("-")), |_| panic!(
                "stdin consulted implicit settings"
            ))
            .unwrap()
            .is_none()
        );
    }
}
