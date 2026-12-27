//! Static checks against Limine v12.11.3. All locations refer to the authored bytes.
//!
//! [check] accepts raw bytes so a caller can report encoding problems along
//! with syntax failures. Inspect [CheckReport::diagnostics] even when the
//! buffer decoded successfully. [CheckDiagnostic::targets] can be empty
//! for problems independent of firmware or architecture.
//!
//! ```
//! use limine_config::check::{check, CheckMode, Severity};
//!
//! let report = check(b"/Linux\npath: boot():/bad\0path\n", CheckMode::SyntaxOnly);
//! assert!(report.source.is_some());
//! assert!(report.diagnostics.iter().any(|d| d.finding.severity == Severity::Error));
//! ```

mod rules;
mod uri;

use std::collections::{BTreeSet, HashMap};

use super::expand::{ExpansionFailure, ExpansionSource};
use super::semantic::{BootTarget, Origin, SemanticConfig};
use super::{Diagnostic, DiagnosticKind, Document, ExpansionError, MacroContext, TextRange, range};

/// Scope of static analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckMode<'a> {
    /// Check source syntax without choosing a boot environment.
    SyntaxOnly,
    /// Also evaluate the configuration for each supplied target.
    Semantic(&'a [BootTarget]),
}

/// How a finding affects validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severity {
    /// A failure of a checked rule.
    Error,
    /// A potential problem the caller can choose to reject.
    Warning,
}

/// Additional location explaining a finding.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RelatedSpan {
    /// Relationship to the primary location.
    pub label: &'static str,
    /// Location in the original input, in bytes.
    pub span: TextRange,
}

/// A reported problem with its primary and related locations.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Finding {
    /// Machine-readable identifier for the rule.
    pub code: &'static str,
    /// Classification for filtering or failing a check.
    pub severity: Severity,
    /// Explanation suitable for displaying to the author.
    pub message: String,
    /// Location in the original input, in bytes.
    pub span: Option<TextRange>,
    /// Other contributing locations such as macro definitions.
    pub related: Vec<RelatedSpan>,
}

impl Finding {
    fn new(code: &'static str, severity: Severity, message: impl Into<String>) -> Self {
        Self {
            code,
            severity,
            message: message.into(),
            span: None,
            related: Vec::new(),
        }
    }

    fn at(mut self, span: TextRange) -> Self {
        self.span = Some(span);
        self
    }

    fn related(mut self, label: &'static str, span: TextRange) -> Self {
        let related = RelatedSpan { label, span };
        if !self.related.contains(&related) {
            self.related.push(related);
        }
        self
    }

    fn with_origin(mut self, origin: Origin) -> Self {
        self.span = origin
            .literal
            .or_else(|| origin.macros.first().map(|reference| reference.use_site))
            .or(Some(origin.line));
        for reference in origin.macros {
            if Some(reference.use_site) != self.span {
                self = self.related("macro reference", reference.use_site);
            }
            if let Some(definition) = reference.definition {
                self = self.related("macro definition", definition);
            }
        }
        self
    }
}

/// A finding grouped across affected targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckDiagnostic {
    /// Shared diagnostic and source locations.
    pub finding: Finding,
    /// Boot environments covered by this result.
    pub targets: Vec<BootTarget>,
}

/// Result of checking a single byte buffer.
#[derive(Debug)]
pub struct CheckReport<'a> {
    /// The decoded snapshot, available for rendering if the input was valid UTF-8.
    pub source: Option<&'a str>,
    /// Encoding, syntax and requested semantic findings.
    pub diagnostics: Vec<CheckDiagnostic>,
}

/// Check one snapshot. Select valid targets with [BootTarget::is_supported] before
/// calling with semantic scope. Repeated targets are evaluated once.
pub fn check<'a>(source: &'a [u8], mode: CheckMode<'_>) -> CheckReport<'a> {
    analyze(source, mode, None)
}

/// Check every applicable file locator and digest strictly, including optional
/// resources and extensions. Visit each structurally valid view once, in target
/// order, so the caller can verify files against the same expanded snapshot.
/// Invalid locators, malformed digests and visibility errors are reported even
/// when other entries can still be checked.
pub fn check_for_verification<'a>(
    source: &'a [u8],
    targets: &[BootTarget],
    mut visit: impl FnMut(&SemanticConfig),
) -> CheckReport<'a> {
    analyze(source, CheckMode::Semantic(targets), Some(&mut visit))
}

fn analyze<'a>(
    source: &'a [u8],
    mode: CheckMode<'_>,
    mut visit: Option<&mut dyn FnMut(&SemanticConfig)>,
) -> CheckReport<'a> {
    let source = match std::str::from_utf8(source) {
        Ok(source) => source,
        Err(error) => {
            let offset = error.valid_up_to();
            let finding = Finding::new(
                "invalid_utf8",
                Severity::Error,
                format!("invalid UTF-8 at byte {offset}"),
            );
            return CheckReport {
                source: None,
                diagnostics: vec![CheckDiagnostic {
                    finding: if offset < u32::MAX as usize {
                        finding.at(range(offset, offset + 1))
                    } else {
                        finding
                    },
                    targets: Vec::new(),
                }],
            };
        }
    };
    let mut findings = Findings::new(source, visit.is_some());
    let Ok(document) = Document::parse(source) else {
        findings.add(Finding::new(
            "parser_size_limit",
            Severity::Error,
            super::InputTooLarge.to_string(),
        ));
        return findings.finish();
    };
    for &diagnostic in document.diagnostics() {
        if matches!(
            diagnostic.kind,
            DiagnosticKind::Nul | DiagnosticKind::BareCarriageReturn
        ) {
            findings.add(syntax_finding(diagnostic.kind).at(diagnostic.range));
        }
    }

    // Macro boundaries are determined after removing carriage returns, just as
    // they are during expansion. Source line structure is checked separately.
    let mut invalid = Vec::new();
    let prepared = ExpansionSource::new(source, |error| invalid.push(error));
    prepared.inspect_references(
        |error| invalid.push(error),
        |name, span| {
            findings.add(
                Finding::new(
                    "undefined_macro",
                    Severity::Warning,
                    format!("undefined macro ${{{name}}} expands to empty text"),
                )
                .at(span),
            )
        },
    );
    for error in invalid {
        findings.add(expansion_finding(error.into()));
    }
    if findings
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.finding.severity == Severity::Error)
    {
        return findings.finish();
    }

    match mode {
        CheckMode::SyntaxOnly => check_syntax(&prepared, &mut findings),
        CheckMode::Semantic(targets) => {
            for target in targets.iter().copied().collect::<BTreeSet<_>>() {
                findings.target = Some(target);
                let expanded = match prepared.expand(&target.macro_context()) {
                    Ok(expanded) => expanded,
                    Err(failure) => {
                        findings.add(expansion_finding(failure));
                        continue;
                    }
                };
                let view = SemanticConfig::from_expanded(expanded, target, document.revision);
                let mut valid = true;
                for record in view.diagnostics() {
                    let mut finding =
                        syntax_finding(record.diagnostic.kind).with_origin(record.origin.clone());
                    let span = record.diagnostic.range;
                    match record.diagnostic.kind {
                        DiagnosticKind::UnrecognizedLine => {
                            let text = &view.expanded_text()[super::semantic::indices(span)];
                            finding.message.push_str(&format!(" {text:?}"));
                        }
                        DiagnosticKind::OrphanEntry | DiagnosticKind::EntryTooDeep => {
                            finding
                                .message
                                .push_str(&format!(" (depth {})", u32::from(span.len())));
                        }
                        _ => {}
                    }
                    valid &= finding.severity != Severity::Error;
                    findings.add(finding);
                }
                if valid {
                    rules::check(&view, &mut findings);
                    if let Some(visit) = &mut visit {
                        visit(&view);
                    }
                }
            }
        }
    }
    findings.finish()
}

fn check_syntax(prepared: &ExpansionSource<'_>, findings: &mut Findings<'_>) {
    let expanded = match prepared.expand(&MacroContext::syntax_only()) {
        Ok(expanded) => expanded,
        Err(failure) => {
            findings.add(expansion_finding(failure));
            return;
        }
    };
    let mut records = expanded.diagnostics().iter().peekable();
    for line in &expanded.trace.lines {
        while records
            .peek()
            .is_some_and(|record| line.output.contains(record.range.start()))
        {
            let record = records.next().expect("peeked record");
            findings.add(syntax_finding(record.kind).with_origin(line.origin(record.range)));
        }
    }
}

fn syntax_finding(kind: DiagnosticKind) -> Finding {
    use DiagnosticKind::*;
    let (code, severity) = match kind {
        UnrecognizedLine => ("ignored_line", Severity::Warning),
        OrphanEntry => ("orphan_entry", Severity::Error),
        EntryTooDeep => ("entry_too_deep", Severity::Error),
        UnclosedMacro => ("unclosed_macro", Severity::Error),
        MacroNameTooLong => ("macro_name_too_long", Severity::Error),
        MacroValueTooLong => ("macro_value_too_long", Severity::Error),
        BareCarriageReturn => ("bare_carriage_return", Severity::Warning),
        Nul => ("nul_byte", Severity::Error),
    };
    let message = match kind {
        BareCarriageReturn => "Limine removes this carriage return".into(),
        UnrecognizedLine => "Limine ignores this unrecognized configuration line".into(),
        _ => kind.to_string(),
    };
    Finding::new(code, severity, message)
}

fn expansion_finding(failure: ExpansionFailure) -> Finding {
    match failure.error {
        ExpansionError::InvalidSource(Diagnostic { kind, range }) => syntax_finding(kind).at(range),
        error => {
            let mut finding = Finding::new("expansion_failed", Severity::Error, error.to_string());
            finding.span = failure.span;
            if let Some(definition) = failure.definition {
                finding = finding.related("macro definition", definition);
            }
            finding
        }
    }
}

struct Findings<'a> {
    verifying: bool,
    source: &'a str,
    target: Option<BootTarget>,
    indices: HashMap<Finding, usize>,
    diagnostics: Vec<CheckDiagnostic>,
}

impl<'a> Findings<'a> {
    fn new(source: &'a str, verifying: bool) -> Self {
        Self {
            verifying,
            source,
            target: None,
            indices: HashMap::new(),
            diagnostics: Vec::new(),
        }
    }

    fn add(&mut self, mut finding: Finding) {
        // A byte-limited value can end within a multibyte character. Include
        // the whole authored character when a label covers that boundary.
        let align = |span: TextRange| {
            let mut start = usize::from(span.start());
            let mut end = usize::from(span.end());
            while !self.source.is_char_boundary(start) {
                start -= 1;
            }
            while !self.source.is_char_boundary(end) {
                end += 1;
            }
            range(start, end)
        };
        finding.span = finding.span.map(align);
        for related in &mut finding.related {
            related.span = align(related.span);
        }
        let index = *self.indices.entry(finding.clone()).or_insert_with(|| {
            let index = self.diagnostics.len();
            self.diagnostics.push(CheckDiagnostic {
                finding,
                targets: Vec::new(),
            });
            index
        });
        if let Some(target) = self.target {
            let targets = &mut self.diagnostics[index].targets;
            if targets.last() != Some(&target) {
                targets.push(target);
            }
        }
    }

    fn finish(mut self) -> CheckReport<'a> {
        self.diagnostics.sort_by_key(|diagnostic| {
            diagnostic
                .finding
                .span
                .map_or(u32::MAX, |span| span.start().into())
        });
        CheckReport {
            source: Some(self.source),
            diagnostics: self.diagnostics,
        }
    }
}
