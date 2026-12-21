//! Lossless parsing and target-aware editing for Limine boot configurations.

mod config;

pub use config::{
    AstNode, BlankLine, Comment, Config, Diagnostic, DiagnosticKind, Document, EditError, Editor,
    Entry, EntryBoundaryOrigin, EntryDepth, EntryHeader, EntryParent, EntryPosition, EntryTitle,
    ExpandedConfig, ExpansionError, FormatError, InputTooLarge, InvalidField, Item, LimineLanguage,
    Line, LineEnding, LinePosition, MacroContext, MacroDefinition, MacroName, MacroReference,
    OptionLine, OptionName, RecoveryLine, Revision, SyntaxKind, SyntaxNode, SyntaxToken, Template,
    TemplatePart, TextRange, TextSize, check, semantic,
};
