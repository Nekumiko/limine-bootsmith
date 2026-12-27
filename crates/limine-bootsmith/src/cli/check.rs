mod verify;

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

use self::verify::{Reference, Verification, verify_files};
use super::{
    Outcome,
    args::{Color, Invocation},
    output::{
        UsageError, color_choice, diagnostic_theme, json_path, safe_source, terminal, write_output,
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
    let (report, verification) = if check.verify {
        verify_files(
            settings
                .as_ref()
                .ok_or("verification requires installed settings")?,
            &bytes,
            &targets,
        )?
    } else {
        (check::check(&bytes, mode), None)
    };
    let verification = verification.as_ref();
    let mut counts = Counts::default();
    for (diagnostic, _) in diagnostics(&report, verification) {
        match diagnostic.finding.severity {
            Severity::Error => counts.errors += 1,
            Severity::Warning => counts.warnings += 1,
        }
    }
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
            verification,
            diagnostics: diagnostics(&report, verification)
                .map(JsonDiagnostic::from)
                .collect(),
            counts,
        };
        let response = if failed {
            JsonResponse::Error {
                schema_version: 1,
                error: JsonFailure {
                    code: "config_check_failed",
                    message: "configuration check failed",
                    details: report,
                },
            }
        } else {
            JsonResponse::Ok {
                schema_version: 1,
                result: report,
            }
        };
        // Stream large reference lists without constructing a second JSON
        // tree and an encoded copy of the complete report.
        let mut output = io::BufWriter::new(io::stdout().lock());
        write_result(
            serde_json::to_writer(&mut output, &response)
                .map_err(io::Error::from)
                .and_then(|()| output.write_all(b"\n"))
                .and_then(|()| output.flush()),
        )?;
    } else {
        render_human(
            &name,
            &report,
            verification,
            counts,
            mode,
            &targets,
            args.color,
        )?;
    }
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn diagnostics<'a>(
    report: &'a CheckReport<'_>,
    verification: Option<&'a Verification>,
) -> impl Iterator<Item = (&'a CheckDiagnostic, &'a [Reference])> {
    report.diagnostics.iter().map(|d| (d, &[][..])).chain(
        verification
            .into_iter()
            .flat_map(|v| v.issues.iter().map(|(d, refs)| (d, refs.as_slice()))),
    )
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

#[derive(Default, Clone, Copy, Serialize)]
struct Counts {
    errors: usize,
    warnings: usize,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum JsonResponse<'a> {
    Ok {
        schema_version: u32,
        result: JsonReport<'a>,
    },
    Error {
        schema_version: u32,
        error: JsonFailure<'a>,
    },
}

#[derive(Serialize)]
struct JsonFailure<'a> {
    code: &'static str,
    message: &'static str,
    details: JsonReport<'a>,
}

#[derive(Serialize)]
struct JsonReport<'a> {
    source: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification: Option<&'a Verification>,
    mode: ReportMode,
    targets: &'a [String],
    diagnostics: Vec<JsonDiagnostic<'a>>,
    counts: Counts,
}

#[derive(Serialize)]
struct JsonDiagnostic<'a> {
    #[serde(skip_serializing_if = "<[Reference]>::is_empty")]
    references: &'a [Reference],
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

impl<'a> From<(&'a CheckDiagnostic, &'a [Reference])> for JsonDiagnostic<'a> {
    fn from((diagnostic, references): (&'a CheckDiagnostic, &'a [Reference])) -> Self {
        let finding = &diagnostic.finding;
        Self {
            references,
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
    verification: Option<&Verification>,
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
    let line_breaks = report
        .source
        .filter(|_| verification.is_some())
        .into_iter()
        .flat_map(|text| text.match_indices('\n').map(|(index, _)| index))
        .collect::<Vec<_>>();
    for (diagnostic, references) in diagnostics(report, verification) {
        let finding = &diagnostic.finding;
        let mut annotation = MietteDiagnostic::new(terminal(&finding.message))
            .with_code(finding.code)
            .with_severity(match finding.severity {
                Severity::Error => miette::Severity::Error,
                Severity::Warning => miette::Severity::Warning,
            });
        if !references.is_empty() {
            let mut context = String::new();
            for reference in references {
                if !context.is_empty() {
                    context.push('\n');
                }
                context.push_str(&reference.display(targets.len() > 1, &line_breaks));
            }
            annotation = annotation.with_help(context);
        } else if !diagnostic.targets.is_empty() {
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
        // File diagnostics already name every consumer and its source line.
        // Avoid printing adjacent command lines and long hexadecimal digests.
        let report = if let Some(source) = &source
            && references.is_empty()
        {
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
            Report::new(annotation).with_source_code(NamedSource::new(&name, Arc::clone(source)))
        } else {
            Report::new(annotation)
        };
        let mut rendered = String::new();
        handler
            .render_report(&mut rendered, report.as_ref())
            .map_err(|_| io::Error::other("could not render configuration diagnostic"))?;
        write_result(write!(errors, "{rendered}"))?;
    }
    if let Some(verification) = verification {
        write_result(writeln!(output, "Menu     {name}"))?;
        for default in &verification.defaults {
            write_result(writeln!(output, "Target   {}", default.target))?;
            write_result(writeln!(output, "Default  {}", default.selection.display()))?;
        }
        let c = &verification.coverage;
        let mut files = vec![format!("{} verified", c.verified_files)];
        if c.unchecked_files > 0 {
            files.push(format!("{} without a digest", c.unchecked_files));
        }
        if c.failed_files > 0 {
            files.push(format!("{} failed", c.failed_files));
        }
        write_result(writeln!(output, "Files    {}", files.join(", ")))?;
        let mut skipped = Vec::new();
        for (n, label) in [
            (c.missing_references, "missing"),
            (c.unresolved_references, "unresolved"),
            (c.remote_references, "remote"),
        ] {
            if n > 0 {
                skipped.push(format!("{n} {label}"));
            }
        }
        if !skipped.is_empty() {
            write_result(writeln!(output, "Other references  {}", skipped.join(", ")))?;
        }
        return write_result(writeln!(
            output,
            "{} error{}, {} warning{}",
            counts.errors,
            if counts.errors == 1 { "" } else { "s" },
            counts.warnings,
            if counts.warnings == 1 { "" } else { "s" }
        ));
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
