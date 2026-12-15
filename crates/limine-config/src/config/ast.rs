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

node!(Config = SyntaxKind::Config);
node!(Entry = SyntaxKind::Entry);
node!(EntryHeader = SyntaxKind::Header);
node!(OptionLine = SyntaxKind::Option);
node!(MacroDefinition = SyntaxKind::Definition);
node!(MacroReference = SyntaxKind::Reference);
node!(Comment = SyntaxKind::Comment);
node!(BlankLine = SyntaxKind::Blank);
node!(RecoveryLine = SyntaxKind::Recovery | SyntaxKind::Deferred);
node!(
    Template = SyntaxKind::Title
        | SyntaxKind::Key
        | SyntaxKind::Value
        | SyntaxKind::CommentText
        | SyntaxKind::RawText
);

impl Config {
    pub fn items(&self) -> impl Iterator<Item = Item> + use<> {
        self.syntax().children().filter_map(Item::cast)
    }

    pub fn entries(&self) -> impl Iterator<Item = Entry> + use<> {
        support::children(self.syntax())
    }

    pub fn options(&self) -> impl Iterator<Item = OptionLine> + use<> {
        support::children(self.syntax())
    }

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
    pub fn header(&self) -> EntryHeader {
        required(self.syntax())
    }

    pub fn parent(&self) -> Option<Entry> {
        self.syntax().parent().and_then(Entry::cast)
    }

    pub fn items(&self) -> impl Iterator<Item = Item> + use<> {
        self.syntax().children().filter_map(Item::cast)
    }

    pub fn entries(&self) -> impl Iterator<Item = Entry> + use<> {
        support::children(self.syntax())
    }

    pub fn options(&self) -> impl Iterator<Item = OptionLine> + use<> {
        support::children(self.syntax())
    }

    pub fn options_named<'a>(&self, name: &'a str) -> impl Iterator<Item = OptionLine> + use<'a> {
        self.options().filter(move |option| option.has_name(name))
    }

    /// Source annotations written as `#@...` in this entry's own body.
    /// They stay with the entry when it moves, including at the end of a file.
    pub fn annotations(&self) -> impl Iterator<Item = Comment> + use<> {
        support::children(self.syntax()).filter(Comment::is_annotation)
    }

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
    pub fn title(&self) -> Template {
        required(self.syntax())
    }

    pub fn slash_count(&self) -> usize {
        self.slashes().text().len()
    }

    pub fn depth(&self) -> Option<EntryDepth> {
        EntryDepth::new(self.slash_count())
    }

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
    pub fn key(&self) -> Template {
        Template::cast(child_of_kind(self.syntax(), SyntaxKind::Key))
            .expect("option key is a template")
    }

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
    pub fn name(&self) -> String {
        macro_name(self.syntax())
    }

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
    pub fn name(&self) -> String {
        macro_name(self.syntax())
    }
}

impl Template {
    pub fn text(&self) -> SyntaxText {
        self.syntax().text()
    }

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

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TemplatePart {
    Literal(SyntaxToken),
    Reference(MacroReference),
    Invalid(SyntaxToken),
}

impl Comment {
    pub fn is_annotation(&self) -> bool {
        self.text().text().char_at(0.into()) == Some('@')
    }

    /// The text after the comment marker, including its original spacing.
    pub fn text(&self) -> Template {
        required(self.syntax())
    }
}

impl RecoveryLine {
    pub fn text(&self) -> Template {
        required(self.syntax())
    }

    /// Indicates that the line could become an entry or option after expansion.
    pub fn is_deferred(&self) -> bool {
        self.syntax().kind() == SyntaxKind::Deferred
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Item {
    Entry(Entry),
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
    Header(EntryHeader),
    Option(OptionLine),
    MacroDefinition(MacroDefinition),
    Comment(Comment),
    Blank(BlankLine),
    Recovery(RecoveryLine),
}

macro_rules! line_conversions {
    ($($name:ident => $variant:ident),+ $(,)?) => {
        impl Line {
            pub fn cast(node: SyntaxNode) -> Option<Self> {
                match node.kind() {
                    $(kind if $name::can_cast(kind) => $name::cast(node).map(Self::$variant),)+
                    _ => None,
                }
            }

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
    pub fn text(&self) -> SyntaxText {
        self.syntax().text()
    }

    pub fn ending(&self) -> Option<SyntaxToken> {
        token(self.syntax(), SyntaxKind::Newline)
    }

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
