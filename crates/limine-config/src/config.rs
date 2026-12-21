//! Lossless parsing, macro expansion, and editing for modern `limine.conf` files.
//!
//! ```
//! use limine_config::Document;
//!
//! let document = Document::parse("/Linux\n    Protocol: linux\n")?;
//! let edited = document.edit(|editor| {
//!     let linux = editor.config().entries().next().unwrap();
//!     let protocol = linux.options_named("protocol").next().unwrap();
//!     editor.set_option_value(&protocol, "efi")
//! })?;
//! assert_eq!(edited.to_string(), "/Linux\n    Protocol: efi\n");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod ast;
pub mod check;
mod edit;
mod format;
pub use format::FormatError;
mod expand;
mod parser;
pub mod semantic;

use std::fmt;

pub use ast::{
    BlankLine, Comment, Config, Entry, EntryHeader, Item, Line, MacroDefinition, MacroReference,
    OptionLine, RecoveryLine, Template, TemplatePart,
};
pub use edit::{
    EditError, Editor, EntryBoundaryOrigin, EntryParent, EntryPosition, LineEnding, LinePosition,
};
pub use expand::{ExpandedConfig, ExpansionError, MacroContext};
pub use rowan::ast::AstNode;
pub use rowan::{TextRange, TextSize};
use thiserror::Error;

macro_rules! syntax_kinds {
    ($($kind:ident),+ $(,)?) => {
        /// The kinds of nodes and tokens in a Limine concrete syntax tree.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        #[repr(u16)]
        pub enum SyntaxKind { $($kind),+ }

        const SYNTAX_KINDS: &[SyntaxKind] = &[$(SyntaxKind::$kind),+];
    };
}

syntax_kinds! {
    Config, Entry, Header, Title, Option, Key, Value, Definition, DefinitionValue,
    Reference, Comment, CommentText, Blank, Recovery, Deferred, RawText,
    Whitespace, Newline, SlashRun, Plus, Colon, Hash, Equals, MacroOpen,
    MacroClose, Name, Text, Invalid,
}

/// Connects Limine syntax kinds to Rowan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LimineLanguage {}

impl rowan::Language for LimineLanguage {
    type Kind = SyntaxKind;

    fn kind_from_raw(raw: rowan::SyntaxKind) -> SyntaxKind {
        SYNTAX_KINDS[usize::from(raw.0)]
    }

    fn kind_to_raw(kind: SyntaxKind) -> rowan::SyntaxKind {
        rowan::SyntaxKind(kind as u16)
    }
}

pub type SyntaxNode = rowan::SyntaxNode<LimineLanguage>;
pub type SyntaxToken = rowan::SyntaxToken<LimineLanguage>;

/// A parsed source snapshot. Its tree and diagnostics refer to the same text.
#[derive(Debug, Clone)]
pub struct Document {
    root: Config,
    diagnostics: Vec<Diagnostic>,
    pub(crate) revision: u64,
}

/// An opaque identity shared by clones of a document snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revision(u64);

impl Document {
    /// Parses UTF-8 source, retaining malformed lines and trivia.
    pub fn parse(source: &str) -> Result<Self, InputTooLarge> {
        parser::parse(source, parser::Mode::Source)
    }

    pub fn revision(&self) -> Revision {
        Revision(self.revision)
    }

    pub fn config(&self) -> &Config {
        &self.root
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }
}

impl fmt::Display for Document {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.root.syntax().fmt(formatter)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Diagnostic {
    pub kind: DiagnosticKind,
    pub range: TextRange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DiagnosticKind {
    #[error("unrecognized configuration line")]
    UnrecognizedLine,
    #[error("written entry has no parent at the preceding slash depth")]
    OrphanEntry,
    #[error("entries may be nested at most 64 levels deep")]
    EntryTooDeep,
    #[error("macro reference is missing its closing brace")]
    UnclosedMacro,
    #[error("a macro name may contain at most 1023 bytes")]
    MacroNameTooLong,
    #[error("a macro definition value may contain at most 2047 bytes")]
    MacroValueTooLong,
    #[error("bare carriage return")]
    BareCarriageReturn,
    #[error("NUL byte in configuration")]
    Nul,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(formatter)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("configuration exceeds Rowan's 32-bit text size limit")]
pub struct InputTooLarge;

/// A depth usable by a written entry header. The top-level depth is 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryDepth(u8);

impl EntryDepth {
    pub const MAX: usize = 64;

    pub fn new(depth: usize) -> Option<Self> {
        (1..=Self::MAX)
            .contains(&depth)
            .then_some(Self(depth as u8))
    }

    pub fn get(self) -> usize {
        usize::from(self.0)
    }
}

/// A literal option key. Comparisons in the configuration use ASCII case folding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OptionName<'a>(&'a str);

impl<'a> OptionName<'a> {
    pub fn new(text: &'a str) -> Result<Self, InvalidField> {
        if text.contains("${") || !parser::valid_key(text) {
            return Err(InvalidField::OptionName);
        }
        Ok(Self(text))
    }

    pub fn as_str(self) -> &'a str {
        self.0
    }
}

/// A case-sensitive name written between a macro's braces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacroName<'a>(&'a str);

impl<'a> MacroName<'a> {
    pub fn new(text: &'a str) -> Result<Self, InvalidField> {
        if text.len() > parser::MAX_MACRO_NAME || text.contains(['}', '\r', '\n', '\0']) {
            return Err(InvalidField::MacroName);
        }
        Ok(Self(text))
    }

    pub fn as_str(self) -> &'a str {
        self.0
    }
}

/// The title field of an entry header, including any written macro references.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryTitle<'a>(&'a str);

impl<'a> EntryTitle<'a> {
    pub fn new(text: &'a str) -> Result<Self, InvalidField> {
        if parser::trim_horizontal(text) != text || !parser::valid_template(text) {
            return Err(InvalidField::EntryTitle);
        }
        Ok(Self(text))
    }

    pub fn as_str(self) -> &'a str {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InvalidField {
    #[error("expected a literal option name without whitespace or delimiters")]
    OptionName,
    #[error("expected a single-line macro name of at most 1023 bytes without a closing brace")]
    MacroName,
    #[error("expected a single-line title with well-formed references and no surrounding spaces")]
    EntryTitle,
}

fn range(start: usize, end: usize) -> TextRange {
    TextRange::new(
        TextSize::try_from(start).expect("input size was checked"),
        TextSize::try_from(end).expect("input size was checked"),
    )
}
