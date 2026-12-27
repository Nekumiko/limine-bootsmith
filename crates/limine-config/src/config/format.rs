//! Whole-document formatting. Only replace whitespace at parsed boundaries.
use super::{
    AstNode, DiagnosticKind, Document, Entry, Line, MacroContext, SyntaxKind,
    semantic::{BootTarget, OptionOccurrence, SemanticConfig},
};
use std::ops::Range;

/// The formatter could not return a stable, equivalent document.
#[derive(Debug, thiserror::Error)]
pub enum FormatError {
    /// Malformed input prevents formatting at this range.
    #[error("cannot format malformed configuration at {0:?}")]
    Invalid(super::TextRange),
    /// The expanded menu may change on the specified target.
    #[error("cannot prove that formatting preserves the menu for {0}")]
    Changed(BootTarget),
    /// Formatting would not be stable.
    #[error("formatting would not be stable")]
    Unstable,
    /// Expansion failed while evaluating a boot environment.
    #[error(transparent)]
    Expansion(#[from] super::ExpansionError),
    /// Formatted text exceeded the syntax tree size limit.
    #[error(transparent)]
    Size(#[from] super::InputTooLarge),
}

impl Document {
    /// Preserve opaque authored ranges and compare the entire expanded menu for
    /// each supplied target. With no targets, only literal separators are edited.
    pub fn formatted(
        &self,
        targets: &[BootTarget],
        opaque: &[Range<usize>],
    ) -> Result<Self, FormatError> {
        let original = self.to_string();
        let text = render(self, &original, opaque)?;
        let result = Document::parse(&text)?;
        // The first pass can change offsets. Map protected lines by ordinal.
        let protected = original.split_inclusive('\n').scan(0, |offset, line| {
            let start = *offset;
            *offset += line.len();
            Some(opaque.iter().any(|r| r.start < *offset && start < r.end))
        });
        let mut offset = 0;
        let mut mapped: Vec<Range<usize>> = Vec::new();
        for (line, skip) in text.split_inclusive('\n').zip(protected) {
            let start = offset;
            offset += line.len();
            if skip {
                if let Some(last) = mapped.last_mut()
                    && last.end == start
                {
                    last.end = offset;
                } else {
                    mapped.push(start..offset);
                }
            }
        }
        if render(&result, &text, &mapped)? != text {
            return Err(FormatError::Unstable);
        }
        for &target in targets {
            let before = self.semantic(target)?;
            let after = result.semantic(target)?;
            if !equivalent(&before, &after) {
                return Err(FormatError::Changed(target));
            }
        }
        Ok(result)
    }
}

fn option(o: OptionOccurrence<'_>) -> (&str, &str) {
    (o.key(), o.expanded_value())
}

fn equivalent(a: &SemanticConfig, b: &SemanticConfig) -> bool {
    a.diagnostics().is_empty()
        && b.diagnostics().is_empty()
        && a.globals().map(option).eq(b.globals().map(option))
        && a.entries().count() == b.entries().count()
        && a.entries().zip(b.entries()).all(|(l, r)| {
            let depth = |e: super::semantic::EntryRef<'_>| {
                std::iter::successors(e.parent(), |p| p.parent()).count()
            };
            depth(l) == depth(r)
                && l.title() == r.title()
                && l.expanded() == r.expanded()
                && l.options().map(option).eq(r.options().map(option))
                && l.annotations()
                    .map(|a| a.value)
                    .eq(r.annotations().map(|a| a.value))
        })
}

fn render(doc: &Document, source: &str, opaque: &[Range<usize>]) -> Result<String, FormatError> {
    if let Some(d) = doc
        .diagnostics()
        .iter()
        .find(|d| d.kind != DiagnosticKind::OrphanEntry)
    {
        return Err(FormatError::Invalid(d.range));
    }
    // A macro can supply a missing parent. Check nesting after substitution,
    // including for standalone formatting without a target.
    if let Some(d) = doc.diagnostics().first()
        && !doc
            .expand(&MacroContext::syntax_only())?
            .diagnostics()
            .is_empty()
    {
        return Err(FormatError::Invalid(d.range));
    }
    let mut out = String::with_capacity(source.len());
    let mut cursor = 0;
    let mut ambiguous = false;
    for line in doc.config().syntax().descendants().filter_map(Line::cast) {
        let range = line.content_range();
        let start = usize::from(range.start());
        let end = usize::from(range.end());
        if let Line::Recovery(raw) = &line {
            if !raw.is_deferred() {
                return Err(FormatError::Invalid(range));
            }
            ambiguous = true;
        }
        if matches!(&line, Line::Header(h) if h.slash_count() == 1) {
            ambiguous = false;
        }
        if ambiguous || opaque.iter().any(|r| r.start < end && start < r.end) {
            continue;
        }
        let replacement = match line {
            Line::Header(h) => {
                // A macro can expand to '/' or '+'. Keep its original separation.
                if h.title()
                    .syntax()
                    .descendants()
                    .any(|n| n.kind() == SyntaxKind::Reference)
                {
                    source[start..end]
                        .trim_start_matches([' ', '\t'])
                        .to_string()
                } else {
                    super::edit::formatted_header(&h)
                }
            }
            Line::Option(o) => {
                // Leading indentation is stripped before expansion. A literal
                // key guarantees the colon is the same delimiter after expansion.
                let indent = if o.syntax().parent().and_then(Entry::cast).is_some() {
                    "    "
                } else {
                    ""
                };
                if o.key()
                    .syntax()
                    .descendants()
                    .any(|n| n.kind() == SyntaxKind::Reference)
                {
                    continue;
                }
                let value = o.value().to_string();
                let space = if value.is_empty() { "" } else { " " };
                format!("{indent}{}:{space}{value}", o.key())
            }
            _ => continue,
        };
        out.push_str(&source[cursor..start]);
        out.push_str(&replacement);
        cursor = end;
    }
    out.push_str(&source[cursor..]);
    Ok(out)
}
