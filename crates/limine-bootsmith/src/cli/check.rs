use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use anstream::{AutoStream, ColorChoice};
use limine_bootsmith_core::deployment::{PublishError, require_no_pending_enrollment};
use limine_config::{
    TextRange,
    check::{self, CheckDiagnostic, CheckMode, CheckReport, Severity},
    semantic::BootTarget,
};
use miette::{GraphicalReportHandler, LabeledSpan, MietteDiagnostic, NamedSource, Report};
use rustix::fs::{Mode, OFlags};
use serde::Serialize;
use serde_json::json;

use super::{
    Outcome,
    args::{Color, Invocation},
    output::{
        UsageError, color_choice, diagnostic_theme, json_line, json_path, safe_source, terminal,
        write_output,
    },
};
use limine_bootsmith_system::application::{Check, settings::Settings};

const SOURCE_LIMIT: usize = 1024 * 1024;

pub(super) fn run(args: &Invocation, check: &Check) -> ExitCode {
    match execute(args, check) {
        Ok(code) => code,
        Err(error) => write_output(Err(error), args.file.as_deref(), args.json, args.color),
    }
}

fn execute(args: &Invocation, check: &Check) -> Outcome<ExitCode> {
    let path = args.file.as_deref();
    let stdin = path == Some(Path::new("-"));
    let settings = if path.is_some() {
        None
    } else {
        Some(args.request.bind()?)
    };
    let source = path
        .or_else(|| settings.as_ref().map(|s| s.config.as_path()))
        .ok_or("missing config path")?;
    let targets = selected_targets(check, settings.as_ref())?;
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
        read_file(source, settings.as_ref().map(|s| s.boot.as_path()))?
    };
    let mut report = check::check(&bytes, mode);
    if check.verify
        && let Some(settings) = &settings
        && let Some(text) = report.source
    {
        verify_files(settings, text, &targets, &mut report)?;
    }
    let counts = Counts::from_report(&report);
    let failed = counts.errors > 0 || check.warnings_as_errors && counts.warnings > 0;
    let targets: Vec<_> = targets.iter().map(ToString::to_string).collect();
    let mode = if check.syntax_only {
        ReportMode::SyntaxOnly
    } else if check.verify {
        ReportMode::Verify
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

fn verify_files(
    settings: &Settings,
    text: &str,
    targets: &[BootTarget],
    report: &mut CheckReport<'_>,
) -> Outcome<()> {
    use limine_bootsmith_core::deployment::ManagedDigests;
    use limine_config::{
        Document,
        semantic::{AuthoredDigest, ResourceRef},
    };
    let Ok(document) = Document::parse(text) else {
        return Ok(());
    };
    let resolver = settings.resolver(targets)?;
    let inventory = ManagedDigests::read(&settings.boot, &settings.config)?;
    for &target in targets {
        let Ok(view) = document.semantic(target) else {
            continue;
        };
        for file in view.files() {
            if let Some(entry) = file.option().entry()
                && !entry.visible()?
            {
                continue;
            }
            // Invalid URIs already have a source diagnostic from the static pass.
            let Ok(locator) = file.checksum_target() else {
                continue;
            };
            let path = locator.path();
            let mut add = |code, severity, message| {
                report.diagnostics.push(CheckDiagnostic {
                    finding: check::Finding {
                        code,
                        severity,
                        message,
                        span: Some(file.origin().line),
                        related: vec![],
                    },
                    targets: vec![target],
                })
            };
            if matches!(locator.resource(), ResourceRef::Tftp(_)) {
                add(
                    "remote_file",
                    Severity::Warning,
                    format!("{path} is remote and was not verified"),
                );
                continue;
            }
            let binding = match resolver.bind_existing(target, locator) {
                Ok(Some(binding)) => binding,
                Ok(None) => {
                    add(
                        "missing_file",
                        Severity::Error,
                        format!("{path} is missing from its bound volume"),
                    );
                    continue;
                }
                Err(error) => {
                    add(
                        "unresolved_file",
                        Severity::Error,
                        format!("cannot resolve {path}: {error}"),
                    );
                    continue;
                }
            };
            let digest = match binding.hash() {
                Ok(digest) => digest,
                Err(error) => {
                    add(
                        "unreadable_file",
                        Severity::Error,
                        format!("cannot read {path}: {error}"),
                    );
                    continue;
                }
            };
            match inventory.expected(binding.identity()) {
                Ok(Some(expected)) if expected != digest => add(
                    "inventory_mismatch",
                    Severity::Error,
                    format!(
                        "{path} differs from its managed inventory. Rebuild the kernel or redeploy the original manifest"
                    ),
                ),
                Err(error) => add("unresolved_inventory", Severity::Error, error.to_string()),
                _ => {}
            }
            match file.authored_digest()? {
                AuthoredDigest::Missing => add(
                    "missing_checksum",
                    Severity::Warning,
                    format!("{path} has no menu checksum"),
                ),
                AuthoredDigest::Valid(expected) if expected != digest => add(
                    "checksum_mismatch",
                    Severity::Error,
                    format!("{path} differs from its menu checksum"),
                ),
                _ => {}
            }
        }
    }
    Ok(())
}

fn selected_targets(check: &Check, settings: Option<&Settings>) -> Outcome<Vec<BootTarget>> {
    if check.syntax_only {
        return Ok(Vec::new());
    }
    let declared = match (check.target.as_slice(), settings) {
        ([], Some(settings)) => settings.targets.as_slice(),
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

fn read_file(path: &Path, boot: Option<&Path>) -> Outcome<Vec<u8>> {
    if boot.is_some() {
        require_no_pending_enrollment(boot, path)?;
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
    let bytes = read_snapshot(file, path)?;
    if boot.is_some() {
        require_no_pending_enrollment(boot, path)?;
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
    Verify,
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
        ReportMode::Verify => format!("{}, including local files", targets.join(", ")),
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
