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
    ($($kind:ident => $doc:literal),+ $(,)?) => {
        /// The kinds of nodes and tokens in a Limine concrete syntax tree.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        #[repr(u16)]
        pub enum SyntaxKind { $(#[doc = $doc] $kind),+ }

        const SYNTAX_KINDS: &[SyntaxKind] = &[$(SyntaxKind::$kind),+];
    };
}

syntax_kinds! {
    Config => "Root of the document.",
    Entry => "Entry subtree.",
    Header => "Entry header.",
    Title => "Title template.",
    Option => "Option line.",
    Key => "Option name.",
    Value => "Option value.",
    Definition => "Macro definition.",
    DefinitionValue => "Literal macro value.",
    Reference => "Macro reference.",
    Comment => "Comment line.",
    CommentText => "Text after the comment marker.",
    Blank => "Blank line.",
    Recovery => "Unrecognized source line.",
    Deferred => "Line awaiting macro expansion.",
    RawText => "Unparsed line body.",
    Whitespace => "Horizontal spacing.",
    Newline => "Line terminator.",
    SlashRun => "Nesting depth marker.",
    Plus => "Expanded directory marker.",
    Colon => "Option separator.",
    Hash => "Comment marker.",
    Equals => "Definition separator.",
    MacroOpen => "Opening macro delimiter.",
    MacroClose => "Closing macro delimiter.",
    Name => "Macro identifier.",
    Text => "Literal fragment.",
    Invalid => "Malformed token.",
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

/// Rowan node in a Limine syntax tree.
pub type SyntaxNode = rowan::SyntaxNode<LimineLanguage>;
/// Leaf token, including whitespace and line endings.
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

    /// Identity used to reject edits prepared on another snapshot.
    pub fn revision(&self) -> Revision {
        Revision(self.revision)
    }

    /// Root of this snapshot's syntax tree.
    pub fn config(&self) -> &Config {
        &self.root
    }

    /// Problems found while parsing this snapshot.
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }
}

impl fmt::Display for Document {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.root.syntax().fmt(formatter)
    }
}

/// Syntax problem at a byte range in the parsed input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Diagnostic {
    /// Category of the reported problem.
    pub kind: DiagnosticKind,
    /// Half-open byte range of the affected text.
    pub range: TextRange,
}

/// Reason the parser could not interpret the source as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DiagnosticKind {
    /// Unrecognized configuration line.
    #[error("unrecognized configuration line")]
    UnrecognizedLine,
    /// Written entry has no parent at the preceding slash depth.
    #[error("written entry has no parent at the preceding slash depth")]
    OrphanEntry,
    /// Entries may be nested at most 64 levels deep.
    #[error("entries may be nested at most 64 levels deep")]
    EntryTooDeep,
    /// Macro reference is missing its closing brace.
    #[error("macro reference is missing its closing brace")]
    UnclosedMacro,
    /// A macro name may contain at most 1023 bytes.
    #[error("a macro name may contain at most 1023 bytes")]
    MacroNameTooLong,
    /// A macro definition value may contain at most 2047 bytes.
    #[error("a macro definition value may contain at most 2047 bytes")]
    MacroValueTooLong,
    /// Bare carriage return.
    #[error("bare carriage return")]
    BareCarriageReturn,
    /// NUL byte in configuration.
    #[error("NUL byte in configuration")]
    Nul,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(formatter)
    }
}

/// Configuration exceeds Rowan's 32-bit text size limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("configuration exceeds Rowan's 32-bit text size limit")]
pub struct InputTooLarge;

/// A depth usable by a written entry header. The top-level depth is 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryDepth(u8);

impl EntryDepth {
    /// Maximum number of leading slashes in a valid header.
    pub const MAX: usize = 64;

    /// Accept a depth from one through 64.
    pub fn new(depth: usize) -> Option<Self> {
        (1..=Self::MAX)
            .contains(&depth)
            .then_some(Self(depth as u8))
    }

    /// Number of slashes represented by this depth.
    pub fn get(self) -> usize {
        usize::from(self.0)
    }
}

/// A literal option key. Comparisons in the configuration use ASCII case folding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OptionName<'a>(&'a str);

impl<'a> OptionName<'a> {
    /// Validates the supplied text and borrows it without copying.
    pub fn new(text: &'a str) -> Result<Self, InvalidField> {
        if text.contains("${") || !parser::valid_key(text) {
            return Err(InvalidField::OptionName);
        }
        Ok(Self(text))
    }

    /// Returns the field's spelling without allocating.
    pub fn as_str(self) -> &'a str {
        self.0
    }
}

/// A case-sensitive name written between a macro's braces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacroName<'a>(&'a str);

impl<'a> MacroName<'a> {
    /// Validates the supplied text and borrows it without copying.
    pub fn new(text: &'a str) -> Result<Self, InvalidField> {
        if text.len() > parser::MAX_MACRO_NAME || text.contains(['}', '\r', '\n', '\0']) {
            return Err(InvalidField::MacroName);
        }
        Ok(Self(text))
    }

    /// Returns the field's spelling without allocating.
    pub fn as_str(self) -> &'a str {
        self.0
    }
}

/// The title field of an entry header, including any written macro references.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryTitle<'a>(&'a str);

impl<'a> EntryTitle<'a> {
    /// Validates the supplied text and borrows it without copying.
    pub fn new(text: &'a str) -> Result<Self, InvalidField> {
        if parser::trim_horizontal(text) != text || !parser::valid_template(text) {
            return Err(InvalidField::EntryTitle);
        }
        Ok(Self(text))
    }

    /// Returns the field's spelling without allocating.
    pub fn as_str(self) -> &'a str {
        self.0
    }
}

/// A field cannot be written in the requested syntactic position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InvalidField {
    /// Expected a literal option name without whitespace or delimiters.
    #[error("expected a literal option name without whitespace or delimiters")]
    OptionName,
    /// Expected a single-line macro name of at most 1023 bytes without a closing brace.
    #[error("expected a single-line macro name of at most 1023 bytes without a closing brace")]
    MacroName,
    /// Expected a single-line title with well-formed references and no surrounding spaces.
    #[error("expected a single-line title with well-formed references and no surrounding spaces")]
    EntryTitle,
}

fn range(start: usize, end: usize) -> TextRange {
    TextRange::new(
        TextSize::try_from(start).expect("input size was checked"),
        TextSize::try_from(end).expect("input size was checked"),
    )
}
