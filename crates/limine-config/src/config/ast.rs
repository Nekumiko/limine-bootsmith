use std::fmt;

use rowan::ast::support;
use rowan::{NodeOrToken, SyntaxText};

use super::{AstNode, EntryDepth, LimineLanguage, SyntaxKind, SyntaxNode, SyntaxToken, TextRange};

macro_rules! node {
    ($(#[$meta:meta])* $name:ident = $first:pat_param $(| $other:pat_param)*) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub struct $name(SyntaxNode);

        impl AstNode for $name {
            type Language = LimineLanguage;

            fn can_cast(kind: SyntaxKind) -> bool {
                matches!(kind, $first $(| $other)*)
            }

            fn cast(syntax: SyntaxNode) -> Option<Self> {
                Self::can_cast(syntax.kind()).then_some(Self(syntax))
            }

            fn syntax(&self) -> &SyntaxNode {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.syntax().fmt(formatter)
            }
        }
    };
}

node!(
    #[doc = "Root of a lossless configuration tree."]
    Config = SyntaxKind::Config
);
node!(
    #[doc = "An authored header, body and nested entries."]
    Entry = SyntaxKind::Entry
);
node!(
    #[doc = "Entry depth, expansion marker and title."]
    EntryHeader = SyntaxKind::Header
);
node!(
    #[doc = "A key and value including their original separators."]
    OptionLine = SyntaxKind::Option
);
node!(
    #[doc = "A macro name and literal replacement text."]
    MacroDefinition = SyntaxKind::Definition
);
node!(
    #[doc = "One use of a named substitution."]
    MacroReference = SyntaxKind::Reference
);
node!(
    #[doc = "A comment including its marker."]
    Comment = SyntaxKind::Comment
);
node!(
    #[doc = "A line containing no non-whitespace text."]
    BlankLine = SyntaxKind::Blank
);
node!(
    #[doc = "Unrecognized or deferred source preserved by the parser."]
    RecoveryLine = SyntaxKind::Recovery | SyntaxKind::Deferred
);
node!(
    #[doc = "Field containing literal text and optional macro references."]
    Template = SyntaxKind::Title
        | SyntaxKind::Key
        | SyntaxKind::Value
        | SyntaxKind::CommentText
        | SyntaxKind::RawText
);

impl Config {
    /// Immediate lines and nested entries in source order.
    pub fn items(&self) -> impl Iterator<Item = Item> + use<> {
        self.syntax().children().filter_map(Item::cast)
    }

    /// Direct child entries in source order.
    pub fn entries(&self) -> impl Iterator<Item = Entry> + use<> {
        support::children(self.syntax())
    }

    /// Option lines in this scope, excluding child entries.
    pub fn options(&self) -> impl Iterator<Item = OptionLine> + use<> {
        support::children(self.syntax())
    }

    /// Direct options with this literal key, ignoring ASCII case.
    pub fn options_named<'a>(&self, name: &'a str) -> impl Iterator<Item = OptionLine> + use<'a> {
        self.options().filter(move |option| option.has_name(name))
    }

    /// Lists written definitions in source order, including definitions inside entries.
    pub fn macro_definitions(&self) -> impl Iterator<Item = MacroDefinition> + use<> {
        self.syntax()
            .descendants()
            .filter_map(MacroDefinition::cast)
    }

    /// Lists references in source order. A definition's value is literal text.
    pub fn macro_references(&self) -> impl Iterator<Item = MacroReference> + use<> {
        self.syntax().descendants().filter_map(MacroReference::cast)
    }
}

impl Entry {
    /// The line that opens this entry.
    pub fn header(&self) -> EntryHeader {
        required(self.syntax())
    }

    /// Enclosing entry, or none at the top level.
    pub fn parent(&self) -> Option<Entry> {
        self.syntax().parent().and_then(Entry::cast)
    }

    /// Immediate lines and nested entries in source order.
    pub fn items(&self) -> impl Iterator<Item = Item> + use<> {
        self.syntax().children().filter_map(Item::cast)
    }

    /// Direct child entries in source order.
    pub fn entries(&self) -> impl Iterator<Item = Entry> + use<> {
        support::children(self.syntax())
    }

    /// Option lines in this scope, excluding child entries.
    pub fn options(&self) -> impl Iterator<Item = OptionLine> + use<> {
        support::children(self.syntax())
    }

    /// Direct options with this literal key, ignoring ASCII case.
    pub fn options_named<'a>(&self, name: &'a str) -> impl Iterator<Item = OptionLine> + use<'a> {
        self.options().filter(move |option| option.has_name(name))
    }

    /// Source annotations written as `#@...` in this entry's own body.
    /// They stay with the entry when it moves, including at the end of a file.
    pub fn annotations(&self) -> impl Iterator<Item = Comment> + use<> {
        support::children(self.syntax()).filter(Comment::is_annotation)
    }

    /// Whether this entry has child entries.
    pub fn is_directory(&self) -> bool {
        self.entries().next().is_some()
    }

    /// Whether this header has a usable depth in its written hierarchy.
    pub fn has_valid_depth(&self) -> bool {
        self.header().depth().is_some_and(|depth| {
            depth.get()
                == self
                    .syntax()
                    .ancestors()
                    .filter(|node| node.kind() == SyntaxKind::Entry)
                    .count()
        })
    }
}

impl EntryHeader {
    /// Title template without the depth and expansion markers.
    pub fn title(&self) -> Template {
        required(self.syntax())
    }

    /// Number of written slashes, including invalid depths.
    pub fn slash_count(&self) -> usize {
        self.slashes().text().len()
    }

    /// Checked depth, if the slash count is in range.
    pub fn depth(&self) -> Option<EntryDepth> {
        EntryDepth::new(self.slash_count())
    }

    /// Whether the header has a plus marker.
    pub fn is_expanded(&self) -> bool {
        self.plus().is_some()
    }

    pub(super) fn slashes(&self) -> SyntaxToken {
        token(self.syntax(), SyntaxKind::SlashRun).expect("a header always has slashes")
    }

    pub(super) fn plus(&self) -> Option<SyntaxToken> {
        token(self.syntax(), SyntaxKind::Plus)
    }
}

impl OptionLine {
    /// Option name before macro expansion.
    pub fn key(&self) -> Template {
        Template::cast(child_of_kind(self.syntax(), SyntaxKind::Key))
            .expect("option key is a template")
    }

    /// Value as written before substitution.
    pub fn value(&self) -> Template {
        Template::cast(child_of_kind(self.syntax(), SyntaxKind::Value))
            .expect("option value is a template")
    }

    /// Checks a literal key with Limine's ASCII case-insensitive comparison.
    pub fn has_name(&self, name: &str) -> bool {
        self.key()
            .literal()
            .is_some_and(|key| key.text().eq_ignore_ascii_case(name))
    }
}

impl MacroDefinition {
    /// Macro name without delimiters.
    pub fn name(&self) -> String {
        macro_name(self.syntax())
    }

    /// Value as written before substitution.
    pub fn value(&self) -> SyntaxText {
        self.value_node().text()
    }

    pub(super) fn name_range(&self) -> TextRange {
        macro_name_range(self.syntax())
    }

    pub(super) fn value_node(&self) -> SyntaxNode {
        child_of_kind(self.syntax(), SyntaxKind::DefinitionValue)
    }
}

impl MacroReference {
    /// Macro name without delimiters.
    pub fn name(&self) -> String {
        macro_name(self.syntax())
    }
}

impl Template {
    /// Original text including any unexpanded references.
    pub fn text(&self) -> SyntaxText {
        self.syntax().text()
    }

    /// Walks literal fragments, references and malformed tokens in order.
    pub fn parts(&self) -> impl Iterator<Item = TemplatePart> + use<> {
        self.syntax()
            .children_with_tokens()
            .map(|element| match element {
                NodeOrToken::Node(node) => TemplatePart::Reference(
                    MacroReference::cast(node).expect("template children are references"),
                ),
                NodeOrToken::Token(token) if token.kind() == SyntaxKind::Invalid => {
                    TemplatePart::Invalid(token)
                }
                NodeOrToken::Token(token) => TemplatePart::Literal(token),
            })
    }

    /// Returns the single literal token for a nonempty field without references.
    pub fn literal(&self) -> Option<SyntaxToken> {
        let mut parts = self.parts();
        match (parts.next(), parts.next()) {
            (Some(TemplatePart::Literal(token)), None) => Some(token),
            _ => None,
        }
    }
}

/// One fragment of a field before substitution.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TemplatePart {
    /// Literal text between references.
    Literal(SyntaxToken),
    /// A macro use in the field.
    Reference(MacroReference),
    /// Malformed text preserved for recovery.
    Invalid(SyntaxToken),
}

impl Comment {
    /// Whether the comment begins with `#@`.
    pub fn is_annotation(&self) -> bool {
        self.text().text().char_at(0.into()) == Some('@')
    }

    /// The text after the comment marker, including its original spacing.
    pub fn text(&self) -> Template {
        required(self.syntax())
    }
}

impl RecoveryLine {
    /// Original text including any unexpanded references.
    pub fn text(&self) -> Template {
        required(self.syntax())
    }

    /// Indicates that the line could become an entry or option after expansion.
    pub fn is_deferred(&self) -> bool {
        self.syntax().kind() == SyntaxKind::Deferred
    }
}

/// Immediate child of a configuration or entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Item {
    /// An entry subtree.
    Entry(Entry),
    /// One physical line.
    Line(Line),
}

impl Item {
    fn cast(node: SyntaxNode) -> Option<Self> {
        if Entry::can_cast(node.kind()) {
            Entry::cast(node).map(Self::Entry)
        } else {
            Line::cast(node).map(Self::Line)
        }
    }
}

/// A physical source line with its indentation and optional line terminator.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Line {
    /// Entry title and nesting markers.
    Header(EntryHeader),
    /// A key and its value.
    Option(OptionLine),
    /// A named substitution.
    MacroDefinition(MacroDefinition),
    /// A line starting with a comment marker after indentation.
    Comment(Comment),
    /// Empty or whitespace-only line.
    Blank(BlankLine),
    /// Unrecognized line or one deferred until expansion.
    Recovery(RecoveryLine),
}

macro_rules! line_conversions {
    ($($name:ident => $variant:ident),+ $(,)?) => {
        impl Line {
            /// Wraps a syntax node if it represents a physical line.
            pub fn cast(node: SyntaxNode) -> Option<Self> {
                match node.kind() {
                    $(kind if $name::can_cast(kind) => $name::cast(node).map(Self::$variant),)+
                    _ => None,
                }
            }

            /// Borrows the underlying syntax node.
            pub fn syntax(&self) -> &SyntaxNode {
                match self { $(Self::$variant(line) => line.syntax(),)+ }
            }
        }

        $(impl From<$name> for Line {
            fn from(line: $name) -> Self {
                Self::$variant(line)
            }
        })+
    };
}

line_conversions! {
    EntryHeader => Header,
    OptionLine => Option,
    MacroDefinition => MacroDefinition,
    Comment => Comment,
    BlankLine => Blank,
    RecoveryLine => Recovery,
}

impl Line {
    /// Original text including any unexpanded references.
    pub fn text(&self) -> SyntaxText {
        self.syntax().text()
    }

    /// Terminator token, absent on an unterminated last line.
    pub fn ending(&self) -> Option<SyntaxToken> {
        token(self.syntax(), SyntaxKind::Newline)
    }

    /// Byte range including indentation but excluding the line ending.
    pub fn content_range(&self) -> TextRange {
        let range = self.syntax().text_range();
        let end = self
            .ending()
            .map_or(range.end(), |ending| ending.text_range().start());
        TextRange::new(range.start(), end)
    }
}

fn required<N: AstNode<Language = LimineLanguage>>(syntax: &SyntaxNode) -> N {
    support::child(syntax).expect("parser built the required child")
}

fn child_of_kind(syntax: &SyntaxNode, kind: SyntaxKind) -> SyntaxNode {
    syntax
        .children()
        .find(|child| child.kind() == kind)
        .expect("parser built the required child")
}

pub(super) fn token(syntax: &SyntaxNode, kind: SyntaxKind) -> Option<SyntaxToken> {
    support::token(syntax, kind)
}

fn macro_name(syntax: &SyntaxNode) -> String {
    token(syntax, SyntaxKind::Name).map_or_else(String::new, |name| name.text().to_owned())
}

fn macro_name_range(syntax: &SyntaxNode) -> TextRange {
    let open = token(syntax, SyntaxKind::MacroOpen).expect("macro has an opening marker");
    let close = token(syntax, SyntaxKind::MacroClose).expect("macro has a closing marker");
    TextRange::new(open.text_range().end(), close.text_range().start())
}
