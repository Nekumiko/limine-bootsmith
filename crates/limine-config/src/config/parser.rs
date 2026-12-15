use rowan::{GreenNodeBuilder, TextSize};
use std::sync::atomic::{AtomicU64, Ordering};

use super::{
    AstNode, Config, Diagnostic, DiagnosticKind, Document, EntryDepth, InputTooLarge, SyntaxKind,
    SyntaxNode, range,
};

pub(super) const MAX_MACRO_NAME: usize = 1023;
pub(super) const MAX_MACRO_VALUE: usize = 2047;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Source,
    Expanded,
}

#[derive(Clone, Copy)]
pub(super) struct PhysicalLine<'a> {
    pub text: &'a str,
    pub ending: &'a str,
    pub offset: usize,
}

pub(super) fn lines(source: &str) -> impl Iterator<Item = PhysicalLine<'_>> {
    source.split_inclusive('\n').scan(0, |offset, raw| {
        let (text, ending) = if let Some(text) = raw.strip_suffix("\r\n") {
            (text, "\r\n")
        } else if let Some(text) = raw.strip_suffix('\n') {
            (text, "\n")
        } else {
            (raw, "")
        };
        let line = PhysicalLine {
            text,
            ending,
            offset: *offset,
        };
        *offset += raw.len();
        Some(line)
    })
}

pub(super) fn trim_horizontal(text: &str) -> &str {
    text.trim_matches([' ', '\t'])
}

fn trim_start(text: &str) -> &str {
    text.trim_start_matches([' ', '\t'])
}

pub(super) fn initial_slashes(text: &str) -> usize {
    text.bytes().take_while(|byte| *byte == b'/').count()
}

/// Delimiters in a reference name are text until its first closing brace.
pub(super) fn references(text: &str) -> impl Iterator<Item = (usize, Option<usize>)> + '_ {
    let mut cursor = 0;
    std::iter::from_fn(move || {
        let start = cursor + text[cursor..].find("${")?;
        let close = text[start + 2..].find('}').map(|end| start + 2 + end);
        cursor = close.map_or(text.len(), |end| end + 1);
        Some((start, close))
    })
}

/// Returns the closing brace of an assignment beginning at the start of a line.
pub(super) fn definition(text: &str) -> Option<usize> {
    let tail = text.strip_prefix("${")?;
    let close = tail.find('}')? + 2;
    (text.as_bytes().get(close + 1) == Some(&b'=')).then_some(close)
}

fn option_delimiter(text: &str, mode: Mode) -> Option<usize> {
    let mut cursor = 0;
    if mode == Mode::Source {
        for (start, close) in references(text) {
            if let Some(relative) = text[cursor..start].find(':') {
                return Some(cursor + relative);
            }
            cursor = close? + 1;
        }
    }
    text[cursor..].find(':').map(|relative| cursor + relative)
}

fn key_text(text: &str, mode: Mode) -> bool {
    if text.is_empty() {
        return false;
    }
    let has_whitespace = |part: &str| part.contains([' ', '\t']);
    let mut cursor = 0;
    if mode == Mode::Source {
        for (start, close) in references(text) {
            if has_whitespace(&text[cursor..start]) {
                return false;
            }
            let Some(close) = close else { return false };
            cursor = close + 1;
        }
    }
    !has_whitespace(&text[cursor..])
}

pub(super) fn valid_template(text: &str) -> bool {
    !text.contains(['\r', '\n', '\0'])
        && references(text)
            .all(|(start, close)| close.is_some_and(|close| close - start - 2 <= MAX_MACRO_NAME))
}

pub(super) fn valid_key(text: &str) -> bool {
    !text.starts_with(['/', '#'])
        && valid_template(text)
        && definition(text).is_none()
        && option_delimiter(text, Mode::Source).is_none()
        && key_text(text, Mode::Source)
}

pub(super) fn parse(source: &str, mode: Mode) -> Result<Document, InputTooLarge> {
    static NEXT_REVISION: AtomicU64 = AtomicU64::new(1);
    TextSize::try_from(source.len()).map_err(|_| InputTooLarge)?;
    let mut parser = Parser {
        builder: GreenNodeBuilder::new(),
        diagnostics: Vec::new(),
        mode,
    };
    parser.start(SyntaxKind::Config);
    let mut open_depth = 0;
    let mut recovered_entry = false;
    let mut trivia_start = None;

    for line in lines(source) {
        let significant = match mode {
            Mode::Source => trim_start(line.text),
            Mode::Expanded => line.text,
        };
        if trim_horizontal(significant).is_empty() || significant.starts_with('#') {
            // An annotation belongs to the open entry even before its first
            // child or at EOF. Ordinary boundary comments stay in the container.
            if open_depth > 0 && significant.starts_with("#@") {
                parser.flush_trivia(
                    source,
                    trivia_start.take().or(Some(line.offset)),
                    line.offset + line.text.len() + line.ending.len(),
                );
            } else {
                trivia_start.get_or_insert(line.offset);
            }
            continue;
        }

        if significant.starts_with('/') {
            let slashes = initial_slashes(significant);
            if recovered_entry {
                parser.finish();
            }
            while open_depth >= slashes {
                parser.finish();
                open_depth -= 1;
            }
            // Before a header, standalone trivia belongs to the common container.
            parser.flush_trivia(source, trivia_start.take(), line.offset);
            parser.start(SyntaxKind::Entry);
            let error = if slashes > EntryDepth::MAX {
                Some(DiagnosticKind::EntryTooDeep)
            } else if slashes != open_depth + 1 {
                Some(DiagnosticKind::OrphanEntry)
            } else {
                None
            };
            recovered_entry = error.is_some();
            if let Some(error) = error {
                let start = line.offset + line.text.len() - significant.len();
                parser.diagnose(error, start, start + slashes);
            } else {
                open_depth += 1;
            }
            parser.header(line, significant, slashes);
        } else {
            parser.flush_trivia(source, trivia_start.take(), line.offset);
            parser.body_line(line, significant);
        }
    }
    for _ in 0..open_depth + usize::from(recovered_entry) {
        parser.finish();
    }
    parser.flush_trivia(source, trivia_start, source.len());
    parser.finish();
    parser
        .diagnostics
        .sort_by_key(|diagnostic| diagnostic.range.start());
    let root = SyntaxNode::new_root(parser.builder.finish());
    Ok(Document {
        root: Config::cast(root).expect("parser built a config"),
        diagnostics: parser.diagnostics,
        revision: NEXT_REVISION.fetch_add(1, Ordering::Relaxed),
    })
}

struct Parser {
    builder: GreenNodeBuilder<'static>,
    diagnostics: Vec<Diagnostic>,
    mode: Mode,
}

impl Parser {
    fn start(&mut self, kind: SyntaxKind) {
        self.builder.start_node(rowan::SyntaxKind(kind as u16));
    }

    fn finish(&mut self) {
        self.builder.finish_node();
    }

    fn token(&mut self, kind: SyntaxKind, text: &str) {
        if !text.is_empty() {
            self.builder.token(rowan::SyntaxKind(kind as u16), text);
        }
    }

    fn diagnose(&mut self, kind: DiagnosticKind, start: usize, end: usize) {
        self.diagnostics.push(Diagnostic {
            kind,
            range: range(start, end),
        });
    }

    fn check_bytes(&mut self, line: PhysicalLine<'_>) {
        for (index, byte) in line.text.bytes().enumerate() {
            let kind = match byte {
                b'\r' => DiagnosticKind::BareCarriageReturn,
                b'\0' => DiagnosticKind::Nul,
                _ => continue,
            };
            self.diagnose(kind, line.offset + index, line.offset + index + 1);
        }
    }

    fn begin_line(&mut self, kind: SyntaxKind, line: PhysicalLine<'_>, significant: &str) -> usize {
        self.check_bytes(line);
        self.start(kind);
        let indent = line.text.len() - significant.len();
        self.token(SyntaxKind::Whitespace, &line.text[..indent]);
        line.offset + indent
    }

    fn end_line(&mut self, line: PhysicalLine<'_>) {
        self.token(SyntaxKind::Newline, line.ending);
        self.finish();
    }

    fn flush_trivia(&mut self, source: &str, start: Option<usize>, end: usize) {
        let Some(start) = start else { return };
        for line in lines(&source[start..end]) {
            let line = PhysicalLine {
                offset: start + line.offset,
                ..line
            };
            if trim_horizontal(line.text).is_empty() {
                self.begin_line(SyntaxKind::Blank, line, "");
            } else {
                let content = trim_start(line.text);
                let offset = self.begin_line(SyntaxKind::Comment, line, content);
                self.token(SyntaxKind::Hash, "#");
                self.template(SyntaxKind::CommentText, &content[1..], offset + 1);
            }
            self.end_line(line);
        }
    }

    fn header(&mut self, line: PhysicalLine<'_>, text: &str, slashes: usize) {
        let offset = self.begin_line(SyntaxKind::Header, line, text);
        self.token(SyntaxKind::SlashRun, &text[..slashes]);
        let text = &text[slashes..];
        let expanded = text.starts_with('+');
        if expanded {
            self.token(SyntaxKind::Plus, "+");
        }
        self.field(
            SyntaxKind::Title,
            &text[usize::from(expanded)..],
            offset + slashes + usize::from(expanded),
        );
        self.end_line(line);
    }

    fn body_line(&mut self, line: PhysicalLine<'_>, text: &str) {
        if self.mode == Mode::Source
            && let Some(close) = definition(text)
        {
            let offset = self.begin_line(SyntaxKind::Definition, line, text);
            self.macro_head(&text[..=close], offset);
            self.token(SyntaxKind::Equals, "=");
            let value = &text[close + 2..];
            let literal = value.trim_end_matches([' ', '\t']);
            self.start(SyntaxKind::DefinitionValue);
            self.token(SyntaxKind::Text, literal);
            self.finish();
            if literal.len() > MAX_MACRO_VALUE {
                self.diagnose(
                    DiagnosticKind::MacroValueTooLong,
                    offset + close + 2,
                    offset + close + 2 + literal.len(),
                );
            }
            self.token(SyntaxKind::Whitespace, &value[literal.len()..]);
        } else if let Some(colon) = option_delimiter(text, self.mode)
            && key_text(&text[..colon], self.mode)
        {
            let offset = self.begin_line(SyntaxKind::Option, line, text);
            self.template(SyntaxKind::Key, &text[..colon], offset);
            self.token(SyntaxKind::Colon, ":");
            self.field(SyntaxKind::Value, &text[colon + 1..], offset + colon + 1);
        } else {
            let has_reference = self.mode == Mode::Source && text.contains("${");
            let deferred = has_reference && references(text).all(|(_, close)| close.is_some());
            let kind = if deferred {
                SyntaxKind::Deferred
            } else {
                SyntaxKind::Recovery
            };
            let offset = self.begin_line(kind, line, text);
            if !deferred && !has_reference {
                self.diagnose(
                    DiagnosticKind::UnrecognizedLine,
                    offset,
                    offset + text.len(),
                );
            }
            self.template(SyntaxKind::RawText, text, offset);
        }
        self.end_line(line);
    }

    fn field(&mut self, kind: SyntaxKind, text: &str, offset: usize) {
        let after_space = trim_start(text);
        let leading = text.len() - after_space.len();
        let body = match self.mode {
            Mode::Source => after_space.trim_end_matches([' ', '\t']),
            Mode::Expanded => after_space,
        };
        self.token(SyntaxKind::Whitespace, &text[..leading]);
        self.template(kind, body, offset + leading);
        self.token(SyntaxKind::Whitespace, &after_space[body.len()..]);
    }

    fn template(&mut self, kind: SyntaxKind, text: &str, offset: usize) {
        self.start(kind);
        let mut cursor = 0;
        if self.mode == Mode::Source {
            for (start, close) in references(text) {
                self.token(SyntaxKind::Text, &text[cursor..start]);
                if let Some(close) = close {
                    self.start(SyntaxKind::Reference);
                    self.macro_head(&text[start..=close], offset + start);
                    self.finish();
                    cursor = close + 1;
                } else {
                    self.diagnose(
                        DiagnosticKind::UnclosedMacro,
                        offset + start,
                        offset + text.len(),
                    );
                    self.token(SyntaxKind::Invalid, &text[start..]);
                    cursor = text.len();
                }
            }
        }
        self.token(SyntaxKind::Text, &text[cursor..]);
        self.finish();
    }

    fn macro_head(&mut self, text: &str, offset: usize) {
        let name = &text[2..text.len() - 1];
        self.token(SyntaxKind::MacroOpen, "${");
        self.token(SyntaxKind::Name, name);
        self.token(SyntaxKind::MacroClose, "}");
        if name.len() > MAX_MACRO_NAME {
            self.diagnose(
                DiagnosticKind::MacroNameTooLong,
                offset + 2,
                offset + 2 + name.len(),
            );
        }
    }
}
