use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;

use thiserror::Error;

use super::parser::{self, MAX_MACRO_NAME, MAX_MACRO_VALUE, Mode, PhysicalLine};
use super::{Config, Diagnostic, DiagnosticKind, Document, InputTooLarge, TextRange, range};

pub(super) const BUILTIN_NAMES: [&str; 3] = ["ARCH", "FW_TYPE", "LOADER_ARCH"];
pub(super) type Definitions<'a> = HashMap<Cow<'a, str>, Cow<'a, str>>;

/// The built-in values Limine would supply for the target boot environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacroContext<'a> {
    /// Value substituted for `${ARCH}`.
    pub arch: &'a str,
    /// Value substituted for `${FW_TYPE}`.
    pub fw_type: &'a str,
    /// Value substituted for `${LOADER_ARCH}`.
    pub loader_arch: &'a str,
    /// Maximum expanded size before parsing.
    pub max_output_bytes: usize,
}

impl<'a> MacroContext<'a> {
    /// Default expansion budget of 16 MiB.
    pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

    /// Supply built-in values with the default expansion limit.
    pub fn new(arch: &'a str, fw_type: &'a str, loader_arch: &'a str) -> Self {
        Self {
            arch,
            fw_type,
            loader_arch,
            max_output_bytes: Self::DEFAULT_MAX_OUTPUT_BYTES,
        }
    }

    // Built-in values are nonempty tokens without Limine syntax delimiters.
    pub(super) fn syntax_only() -> Self {
        Self::new("x", "x", "x")
    }

    /// Override the output budget for this context.
    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }
}

/// A snapshot of the configuration after substitution, before option semantics.
#[derive(Debug, Clone)]
pub struct ExpandedConfig {
    document: Document,
    pub(super) trace: ExpansionTrace,
}

#[derive(Debug, Clone)]
pub(super) struct ExpansionTrace {
    pub text: String,
    pub lines: Vec<ExpandedLine>,
}

#[derive(Debug, Clone)]
pub(super) struct ExpandedLine {
    pub output: TextRange,
    pub source: TextRange,
    pub end: usize,
    pub pieces: Vec<ExpansionPiece>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ExpansionPiece {
    pub output: TextRange,
    pub source: TextRange,
    pub literal: bool,
    pub definition: Option<TextRange>,
}

impl ExpandedConfig {
    /// Root of this snapshot's syntax tree.
    pub fn config(&self) -> &Config {
        self.document.config()
    }

    /// Ranges in these diagnostics refer to the expanded text.
    pub fn diagnostics(&self) -> &[Diagnostic] {
        self.document.diagnostics()
    }
}

impl fmt::Display for ExpandedConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.trace.text.fmt(formatter)
    }
}

/// The source could not be expanded within the configured limits.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExpansionError {
    /// A built-in value contains a line break or NUL.
    #[error("invalid built-in macro value for {0}")]
    InvalidBuiltin(&'static str),
    /// Expanded text would exceed the byte budget.
    #[error("macro expansion exceeds the {limit}-byte output limit")]
    OutputLimit {
        /// Maximum permitted expanded size in bytes.
        limit: usize,
    },
    /// A source diagnostic prevented expansion.
    #[error("{0}")]
    InvalidSource(Diagnostic),
    /// The text exceeds the 32-bit syntax tree size limit.
    #[error(transparent)]
    InputTooLarge(#[from] InputTooLarge),
}

pub(super) struct ExpansionSource<'a> {
    source: &'a str,
    definitions: Definitions<'a>,
    origins: HashMap<String, TextRange>,
}

pub(super) struct ExpansionFailure {
    pub error: ExpansionError,
    pub span: Option<TextRange>,
    pub definition: Option<TextRange>,
}

impl ExpansionFailure {
    fn at(error: ExpansionError, span: TextRange, definition: Option<TextRange>) -> Self {
        Self {
            error,
            span: Some(span),
            definition,
        }
    }
}

impl From<ExpansionError> for ExpansionFailure {
    fn from(error: ExpansionError) -> Self {
        Self {
            error,
            span: None,
            definition: None,
        }
    }
}

impl Document {
    /// Expands macros once. Malformed source errors point into the written document.
    pub fn expand(&self, context: &MacroContext<'_>) -> Result<ExpandedConfig, ExpansionError> {
        let source = self.to_string();
        if let Some(offset) = source.find('\0') {
            return Err(ExpansionError::InvalidSource(Diagnostic {
                kind: DiagnosticKind::Nul,
                range: range(offset, offset + 1),
            }));
        }
        let mut failure = None;
        let prepared = ExpansionSource::new(&source, |error| {
            failure.get_or_insert(error);
        });
        if let Some(error) = failure {
            return Err(error);
        }
        prepared.expand(context).map_err(|failure| failure.error)
    }
}

impl<'a> ExpansionSource<'a> {
    pub fn new(source: &'a str, mut invalid_definition: impl FnMut(ExpansionError)) -> Self {
        let mut definitions = Definitions::new();
        let mut origins = HashMap::new();
        for line in parser::lines(source).map(NormalizedLine::new) {
            let text = line.text();
            if let Some(close) = parser::definition(text) {
                let name = &text[2..close];
                let value = &text[close + 2..];
                if name.len() > MAX_MACRO_NAME {
                    invalid_definition(line.error(DiagnosticKind::MacroNameTooLong, 2, close));
                }
                if value.len() > MAX_MACRO_VALUE {
                    invalid_definition(line.error(
                        DiagnosticKind::MacroValueTooLong,
                        close + 2,
                        text.len(),
                    ));
                }
                origins.insert(name.to_owned(), line.source_range());
                let (name, value) = line.into_definition(close);
                definitions.remove(name.as_ref());
                definitions.insert(name, value);
            }
        }
        Self {
            source,
            definitions,
            origins,
        }
    }

    pub fn inspect_references(
        &self,
        mut invalid: impl FnMut(ExpansionError),
        mut undefined: impl FnMut(&str, TextRange),
    ) {
        for line in parser::lines(self.source).map(NormalizedLine::new) {
            if parser::definition(line.text()).is_some() {
                continue;
            }
            for reference in line.references() {
                match reference {
                    Err(error) => invalid(error),
                    Ok((start, end, name))
                        if !self.definitions.contains_key(name)
                            && !BUILTIN_NAMES.contains(&name) =>
                    {
                        undefined(name, line.map_range(start, end));
                    }
                    Ok(_) => {}
                }
            }
        }
    }

    pub fn expand(&self, context: &MacroContext<'_>) -> Result<ExpandedConfig, ExpansionFailure> {
        let builtin_values = [context.arch, context.fw_type, context.loader_arch];
        for (name, value) in BUILTIN_NAMES.into_iter().zip(builtin_values) {
            if value.contains(['\r', '\n', '\0']) {
                return Err(ExpansionError::InvalidBuiltin(name).into());
            }
        }

        let limit = context.max_output_bytes.min(u32::MAX as usize);
        let mut output = String::new();
        let mut lines = Vec::new();
        for line in parser::lines(self.source).map(NormalizedLine::new) {
            let text = line.text();
            if parser::definition(text).is_some() {
                continue;
            }

            let line_start = output.len();
            let mut pieces = Vec::new();
            let mut cursor = 0;
            for reference in line.references() {
                let (start, end, name) = reference?;
                line.literal(&mut output, &mut pieces, cursor, start, limit)?;
                let from = output.len();
                let builtin = BUILTIN_NAMES.iter().position(|&builtin| builtin == name);
                let authored = self.definitions.get(name);
                let value = authored
                    .map(Cow::as_ref)
                    .or_else(|| builtin.map(|index| builtin_values[index]))
                    .unwrap_or("");
                let source = line.map_range(start, end);
                let definition = self.origins.get(name).copied();
                push(&mut output, value, limit)
                    .map_err(|error| ExpansionFailure::at(error, source, definition))?;
                pieces.push(ExpansionPiece {
                    output: range(from, output.len()),
                    source,
                    literal: false,
                    definition,
                });
                cursor = end;
            }
            line.literal(&mut output, &mut pieces, cursor, text.len(), limit)?;
            lines.push(ExpandedLine {
                output: range(line_start, output.len()),
                source: line.source_range(),
                end: line.source_offset(text.len().saturating_sub(1))
                    + usize::from(!text.is_empty()),
                pieces,
            });
            if !line.raw.ending.is_empty() {
                push(&mut output, "\n", limit)
                    .map_err(|error| ExpansionFailure::at(error, line.source_range(), None))?;
            }
        }

        Ok(ExpandedConfig {
            document: parser::parse(&output, Mode::Expanded).map_err(ExpansionError::from)?,
            trace: ExpansionTrace {
                text: output,
                lines,
            },
        })
    }
}

pub(super) struct NormalizedLine<'a> {
    raw: PhysicalLine<'a>,
    without_cr: Cow<'a, str>,
    retained_offsets: Vec<usize>,
    leading: usize,
    end: usize,
}

impl<'a> NormalizedLine<'a> {
    pub(super) fn new(raw: PhysicalLine<'a>) -> Self {
        let mut retained_offsets = Vec::new();
        let without_cr = if raw.text.contains('\r') {
            retained_offsets.extend(
                raw.text
                    .bytes()
                    .enumerate()
                    .filter_map(|(offset, byte)| (byte != b'\r').then_some(offset)),
            );
            Cow::Owned(raw.text.replace('\r', ""))
        } else {
            Cow::Borrowed(raw.text)
        };
        let trimmed = parser::trim_horizontal(&without_cr);
        let leading = without_cr.len() - without_cr.trim_start_matches([' ', '\t']).len();
        let end = leading + trimmed.len();
        Self {
            raw,
            without_cr,
            retained_offsets,
            leading,
            end,
        }
    }

    fn references(&self) -> impl Iterator<Item = Result<(usize, usize, &str), ExpansionError>> {
        let text = self.text();
        parser::references(text).map(move |(start, close)| {
            let Some(close) = close else {
                return Err(self.error(DiagnosticKind::UnclosedMacro, start, text.len()));
            };
            let name = &text[start + 2..close];
            if name.len() > MAX_MACRO_NAME {
                return Err(self.error(DiagnosticKind::MacroNameTooLong, start + 2, close));
            }
            Ok((start, close + 1, name))
        })
    }

    pub(super) fn text(&self) -> &str {
        &self.without_cr[self.leading..self.end]
    }

    pub(super) fn into_definition(self, close: usize) -> (Cow<'a, str>, Cow<'a, str>) {
        match self.without_cr {
            Cow::Borrowed(text) => {
                let text = parser::trim_horizontal(text);
                (
                    Cow::Borrowed(&text[2..close]),
                    Cow::Borrowed(&text[close + 2..]),
                )
            }
            Cow::Owned(text) => {
                let text = parser::trim_horizontal(&text);
                (
                    Cow::Owned(text[2..close].into()),
                    Cow::Owned(text[close + 2..].into()),
                )
            }
        }
    }

    fn source_offset(&self, index: usize) -> usize {
        let index = self.leading + index;
        let source_index = if matches!(self.without_cr, Cow::Borrowed(_)) {
            index
        } else {
            self.retained_offsets
                .get(index)
                .copied()
                .unwrap_or(self.raw.text.len())
        };
        self.raw.offset + source_index
    }

    fn source_range(&self) -> TextRange {
        range(
            self.raw.offset,
            self.raw.offset + self.raw.text.len() + self.raw.ending.len(),
        )
    }

    fn map_range(&self, start: usize, end: usize) -> TextRange {
        let from = self.source_offset(start);
        range(
            from,
            if start == end {
                from
            } else {
                self.source_offset(end - 1) + 1
            },
        )
    }

    fn literal(
        &self,
        output: &mut String,
        pieces: &mut Vec<ExpansionPiece>,
        start: usize,
        end: usize,
        limit: usize,
    ) -> Result<(), ExpansionFailure> {
        let from = output.len();
        push(output, &self.text()[start..end], limit)
            .map_err(|error| ExpansionFailure::at(error, self.map_range(start, end), None))?;
        if start == end {
            return Ok(());
        }
        let source = self.map_range(start, end);
        if usize::from(source.len()) == end - start {
            pieces.push(ExpansionPiece {
                output: range(from, output.len()),
                source,
                literal: true,
                definition: None,
            });
        } else {
            let mut offset = usize::from(source.start());
            let mut position = from;
            let end = usize::from(source.end());
            while offset < end {
                let rest = &self.raw.text[offset - self.raw.offset..end - self.raw.offset];
                let len = rest.find('\r').unwrap_or(rest.len());
                if len != 0 {
                    pieces.push(ExpansionPiece {
                        output: range(position, position + len),
                        source: range(offset, offset + len),
                        literal: true,
                        definition: None,
                    });
                    position += len;
                }
                offset += len + 1;
            }
        }
        Ok(())
    }

    fn error(&self, kind: DiagnosticKind, start: usize, end: usize) -> ExpansionError {
        ExpansionError::InvalidSource(Diagnostic {
            kind,
            range: self.map_range(start, end),
        })
    }
}

fn push(output: &mut String, text: &str, limit: usize) -> Result<(), ExpansionError> {
    if text.len() > limit - output.len() {
        return Err(ExpansionError::OutputLimit { limit });
    }
    output.push_str(text);
    Ok(())
}
