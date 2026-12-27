use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;

use rowan::TextSize;
use thiserror::Error;

use super::ast::token;
use super::expand::{BUILTIN_NAMES, Definitions, NormalizedLine};
use super::parser::{self, MAX_MACRO_NAME, MAX_MACRO_VALUE, PhysicalLine};
use super::{
    AstNode, Comment, Config, Diagnostic, Document, Entry, EntryDepth, EntryHeader, EntryTitle,
    InputTooLarge, Line, MacroDefinition, MacroName, MacroReference, OptionLine, OptionName,
    SyntaxKind, SyntaxNode, TextRange, range,
};

/// An entry's immediate container, or the scope for inserting option lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryParent {
    /// The document root, outside all entries.
    Config(Config),
    /// An entry subtree.
    Entry(Entry),
}

impl From<Config> for EntryParent {
    fn from(config: Config) -> Self {
        Self::Config(config)
    }
}

impl From<Entry> for EntryParent {
    fn from(entry: Entry) -> Self {
        Self::Entry(entry)
    }
}

impl EntryParent {
    fn syntax(&self) -> &SyntaxNode {
        match self {
            Self::Config(config) => config.syntax(),
            Self::Entry(entry) => entry.syntax(),
        }
    }

    fn child_depth(&self) -> Result<EntryDepth, EditError> {
        let depth = match self {
            Self::Config(_) => 1,
            Self::Entry(entry) if entry.has_valid_depth() => entry.header().slash_count() + 1,
            Self::Entry(_) => return Err(EditError::InvalidPlacement),
        };
        EntryDepth::new(depth).ok_or(EditError::EntryTooDeep)
    }
}

/// Destination for a new or relocated subtree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryPosition {
    /// Place before all existing children.
    FirstChild(EntryParent),
    /// Place after all existing children.
    LastChild(EntryParent),
    /// Immediately precede the supplied sibling.
    Before(Entry),
    /// Immediately follow the supplied sibling.
    After(Entry),
}

/// Insertion point for one physical line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinePosition {
    /// Before other lines in the preamble or directly after an entry's header.
    FirstIn(EntryParent),
    /// After the scope's body lines, before any child headers or boundary trivia.
    LastIn(EntryParent),
    /// Immediately precede the supplied sibling.
    Before(Line),
    /// Immediately follow the supplied sibling.
    After(Line),
}

/// Terminator used when writing a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineEnding {
    /// Unix newline.
    Lf,
    /// Carriage return followed by a newline.
    CrLf,
}

impl LineEnding {
    /// Return the exact newline sequence.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lf => "\n",
            Self::CrLf => "\r\n",
        }
    }
}

/// A source operation could not produce a valid change.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum EditError {
    /// The target belongs to another configuration snapshot.
    #[error("the target belongs to another configuration snapshot")]
    StaleTarget,
    /// The target cannot be placed there.
    #[error("the target cannot be placed there")]
    InvalidPlacement,
    /// Expansion may change which lines belong to the subtree.
    #[error("macro expansion can change the entry boundary at {range:?} ({origin:?})")]
    AmbiguousEntryBoundary {
        /// Half-open byte range of the affected text.
        range: TextRange,
        /// Snapshot in which the reported range is measured.
        origin: EntryBoundaryOrigin,
    },
    /// Entries may be nested at most 64 levels deep.
    #[error("entries may be nested at most 64 levels deep")]
    EntryTooDeep,
    /// Repair the subtree's invalid header depth before moving or copying it.
    #[error("repair the subtree's invalid header depth before moving or copying it")]
    InvalidSubtreeDepth,
    /// Expected one entry subtree without surrounding lines.
    #[error("expected one entry subtree without surrounding lines")]
    InvalidSubtree,
    /// The replacement would violate the named field’s syntax.
    #[error("edit would create an invalid {0}")]
    InvalidText(&'static str),
    /// The text exceeds the 32-bit syntax tree size limit.
    #[error(transparent)]
    InputTooLarge(#[from] InputTooLarge),
}

/// The text in which an ambiguous boundary's physical line range is measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryBoundaryOrigin {
    /// Range belongs to the current document.
    Document,
    /// The supplied subtree, or the header assembled from an inserted title.
    Fragment,
}

struct EntryLocation {
    offset: usize,
    parent: EntryParent,
    scope: Range<usize>,
}

struct EntryInsertion<'a> {
    offset: usize,
    text: &'a str,
    origin: EntryBoundaryOrigin,
    origin_offset: usize,
}

impl<'a> EntryInsertion<'a> {
    fn fragment(offset: usize, text: &'a str) -> Self {
        Self {
            offset,
            text,
            origin: EntryBoundaryOrigin::Fragment,
            origin_offset: 0,
        }
    }

    fn from_document(offset: usize, source: &'a str, range: Range<usize>) -> Self {
        Self {
            offset,
            text: &source[range.clone()],
            origin: EntryBoundaryOrigin::Document,
            origin_offset: range.start,
        }
    }
}

/// A working source snapshot inside an atomic edit transaction.
///
/// After a change, obtain targets again from [Self::config]. Each successful
/// command reparses the source. A failed command keeps the prior snapshot.
#[derive(Clone)]
pub struct Editor {
    working: Document,
    source: String,
    tracked_lines: Vec<Option<usize>>,
    tracked_ids: HashMap<usize, usize>,
    validate_expansion_after_edit: bool,
}

impl Document {
    /// Applies a series of typed operations and returns the resulting snapshot.
    pub fn edit(
        &self,
        edit: impl FnOnce(&mut Editor) -> Result<(), EditError>,
    ) -> Result<Self, EditError> {
        let mut editor = Editor {
            working: self.clone(),
            source: self.to_string(),
            tracked_lines: Vec::new(),
            tracked_ids: HashMap::new(),
            validate_expansion_after_edit: false,
        };
        edit(&mut editor)?;
        Ok(editor.working)
    }
}

impl Editor {
    pub(crate) fn tracked(document: &Document) -> Self {
        let source = document.to_string();
        let tracked_lines: Vec<_> = parser::lines(&source)
            .map(|line| Some(line.offset))
            .collect();
        let tracked_ids = tracked_lines
            .iter()
            .enumerate()
            .filter_map(|(id, offset)| offset.map(|offset| (offset, id)))
            .collect();
        Self {
            working: document.clone(),
            source,
            tracked_lines,
            tracked_ids,
            validate_expansion_after_edit: true,
        }
    }

    pub(crate) fn document(&self) -> &Document {
        &self.working
    }

    pub(crate) fn track_line(&mut self, line: usize) -> usize {
        if let Some(id) = self.line_id(line) {
            return id;
        }
        let id = self.tracked_lines.len();
        self.tracked_lines.push(Some(line));
        self.tracked_ids.insert(line, id);
        id
    }

    pub(crate) fn line_id(&self, line: usize) -> Option<usize> {
        self.tracked_ids.get(&line).copied()
    }

    pub(crate) fn line_offset(&self, id: usize) -> Option<usize> {
        self.tracked_lines.get(id).copied().flatten()
    }

    /// Root of this snapshot's syntax tree.
    pub fn config(&self) -> &Config {
        self.working.config()
    }

    /// Problems found while parsing this snapshot.
    pub fn diagnostics(&self) -> &[Diagnostic] {
        self.working.diagnostics()
    }

    /// Current source including all successful edits.
    pub fn source(&self) -> &str {
        &self.source
    }

    pub(crate) fn format_entry_lines(
        &mut self,
        lines: &BTreeSet<usize>,
    ) -> Result<Vec<usize>, EditError> {
        let mut edits = Vec::new();
        for line in self.config().syntax().descendants().filter_map(Line::cast) {
            let range = indices(line.content_range());
            if !lines.contains(&range.start) {
                continue;
            }
            let text = match line {
                Line::Header(header) => formatted_header(&header),
                Line::Option(option) => {
                    let value = option.value();
                    let separator = if value.syntax().text_range().is_empty() {
                        ""
                    } else {
                        " "
                    };
                    format!("{ENTRY_OPTION_INDENT}{}:{separator}{value}", option.key())
                }
                _ => continue,
            };
            if self.source[range.clone()] != text {
                edits.push((range, text));
            }
        }
        if edits.is_empty() {
            return Ok(Vec::new());
        }
        let changed = edits.iter().map(|(range, _)| range.start).collect();
        self.apply(&mut edits, true)?;
        Ok(changed)
    }

    /// Replace the title while retaining depth and expansion state.
    pub fn rename_entry(&mut self, entry: &Entry, title: EntryTitle<'_>) -> Result<(), EditError> {
        self.check(entry.syntax())?;
        let header = entry.header();
        let field = header.title();
        let range = indices(field.syntax().text_range());
        let title = title.as_str();
        let needs_separator = !header.is_expanded()
            && range.start == usize::from(header.slashes().text_range().end())
            && title.starts_with(['/', '+']);
        self.change(
            range,
            if needs_separator {
                format!(" {title}")
            } else {
                title.into()
            },
        )
    }

    /// Add or remove the plus marker in the header.
    pub fn set_expanded(&mut self, entry: &Entry, expanded: bool) -> Result<(), EditError> {
        self.check(entry.syntax())?;
        let header = entry.header();
        match (header.plus(), expanded) {
            (None, true) => {
                let offset = usize::from(header.slashes().text_range().end());
                self.change(offset..offset, "+".into())
            }
            (Some(marker), false) => {
                let range = indices(marker.text_range());
                let replacement = if self.source[range.end..].starts_with(['/', '+']) {
                    " "
                } else {
                    ""
                };
                self.change(range, replacement.into())
            }
            _ => Ok(()),
        }
    }

    /// Inserts an empty entry at the requested position.
    pub fn insert_entry(
        &mut self,
        position: EntryPosition,
        title: EntryTitle<'_>,
        expanded: bool,
    ) -> Result<(), EditError> {
        let location = self.entry_location(position)?;
        let depth = location.parent.child_depth()?.get();
        let indent = self.entry_indent(&location.parent, location.offset);
        let title = title.as_str();
        let separator = if !expanded && title.starts_with(['/', '+']) {
            " "
        } else {
            ""
        };
        let expanded = if expanded { "+" } else { "" };
        let header = format!("{indent}{}{expanded}{separator}{title}", "/".repeat(depth));
        self.check_entry_boundaries(
            None,
            Some(&location),
            None,
            Some(EntryInsertion::fragment(location.offset, &header)),
        )?;
        self.insert_new_line(location.offset, header)
    }

    /// Inserts one written subtree. Its root starts at depth 1 in the fragment.
    pub fn insert_subtree(
        &mut self,
        position: EntryPosition,
        source: &str,
    ) -> Result<(), EditError> {
        let location = self.entry_location(position)?;
        let fragment = Self::subtree(source, location.parent.child_depth()?)?;
        self.check_entry_boundaries(
            None,
            Some(&location),
            None,
            Some(EntryInsertion::fragment(location.offset, source)),
        )?;
        self.insert_existing(location.offset, &fragment)
    }

    /// Replaces an entry with one written subtree, retaining the target slot.
    pub fn replace_subtree(&mut self, entry: &Entry, source: &str) -> Result<(), EditError> {
        self.check(entry.syntax())?;
        let parent = self.parent_of(entry);
        let fragment = Self::subtree(source, parent.child_depth()?)?;
        let range = indices(entry.syntax().text_range());
        self.check_entry_boundaries(
            Some(entry),
            None,
            Some(&range),
            Some(EntryInsertion::fragment(range.start, source)),
        )?;
        let text = self.separate(range.clone(), &fragment);
        self.change(range, text)
    }

    /// Delete this entry and its descendants.
    pub fn remove_entry(&mut self, entry: &Entry) -> Result<(), EditError> {
        self.check(entry.syntax())?;
        let range = indices(entry.syntax().text_range());
        self.check_entry_boundaries(Some(entry), None, Some(&range), None)?;
        self.change(range, String::new())
    }

    /// Duplicate a subtree and adjust its depth at the destination.
    pub fn copy_entry(&mut self, entry: &Entry, position: EntryPosition) -> Result<(), EditError> {
        self.check(entry.syntax())?;
        let location = self.entry_location(position)?;
        let text = Self::rebase(entry, &self.source, location.parent.child_depth()?)?;
        let insertion = EntryInsertion::from_document(
            location.offset,
            &self.source,
            indices(entry.syntax().text_range()),
        );
        self.check_entry_boundaries(Some(entry), Some(&location), None, Some(insertion))?;
        self.insert_existing(location.offset, &text)
    }

    /// Relocate a subtree and adjust its nesting depth.
    pub fn move_entry(&mut self, entry: &Entry, position: EntryPosition) -> Result<(), EditError> {
        self.check(entry.syntax())?;
        let location = self.entry_location(position)?;
        let range = indices(entry.syntax().text_range());
        if (range.contains(&location.offset) && location.offset != range.start)
            || location
                .parent
                .syntax()
                .ancestors()
                .any(|ancestor| &ancestor == entry.syntax())
        {
            return Err(EditError::InvalidPlacement);
        }
        let text = Self::rebase(entry, &self.source, location.parent.child_depth()?)?;
        let insertion = EntryInsertion::from_document(location.offset, &self.source, range.clone());
        self.check_entry_boundaries(Some(entry), Some(&location), Some(&range), Some(insertion))?;
        self.relocate(range, location.offset, &text)
    }

    /// Replace only the key of this option.
    pub fn rename_option(
        &mut self,
        option: &OptionLine,
        name: OptionName<'_>,
    ) -> Result<(), EditError> {
        self.set_option_key(option, name.as_str())
    }

    /// Replaces an option key with authored text that may include macro references.
    pub fn set_option_key(&mut self, option: &OptionLine, template: &str) -> Result<(), EditError> {
        self.check(option.syntax())?;
        if !parser::valid_key(template) {
            return Err(EditError::InvalidText("option key"));
        }
        self.change(indices(option.key().syntax().text_range()), template.into())
    }

    /// Replace the value with a single-line template.
    pub fn set_option_value(&mut self, option: &OptionLine, value: &str) -> Result<(), EditError> {
        self.check(option.syntax())?;
        Self::check_template(value, "option value")?;
        self.change(indices(option.value().syntax().text_range()), value.into())
    }

    /// Insert a literal key and a possibly templated value.
    pub fn insert_option(
        &mut self,
        position: LinePosition,
        name: OptionName<'_>,
        value: &str,
    ) -> Result<(), EditError> {
        self.insert_option_template(position, name.as_str(), value)
    }

    /// Insert an option whose key may contain macro references.
    pub fn insert_option_template(
        &mut self,
        position: LinePosition,
        key: &str,
        value: &str,
    ) -> Result<(), EditError> {
        if !parser::valid_key(key) {
            return Err(EditError::InvalidText("option key"));
        }
        Self::check_template(value, "option value")?;
        let offset = self.line_location(position)?;
        let scope = self.physical_scope(offset);
        let (indent, spacing) = self.option_style(&scope, offset);
        self.insert_new_line(offset, format!("{indent}{key}:{spacing}{value}"))
    }

    /// Rename the definition without rewriting references.
    pub fn rename_macro_definition(
        &mut self,
        definition: &MacroDefinition,
        name: MacroName<'_>,
    ) -> Result<(), EditError> {
        self.check(definition.syntax())?;
        self.change(indices(definition.name_range()), name.as_str().into())
    }

    /// Change the literal replacement text of a definition.
    pub fn set_macro_value(
        &mut self,
        definition: &MacroDefinition,
        value: &str,
    ) -> Result<(), EditError> {
        self.check(definition.syntax())?;
        Self::check_macro_value(value)?;
        self.change(indices(definition.value_node().text_range()), value.into())
    }

    /// Define a substitution at the chosen line position.
    pub fn insert_macro_definition(
        &mut self,
        position: LinePosition,
        name: MacroName<'_>,
        value: &str,
    ) -> Result<(), EditError> {
        Self::check_macro_value(value)?;
        let offset = self.line_location(position)?;
        let scope = self.physical_scope(offset);
        let indent = self.line_indent(&scope, SyntaxKind::Definition, offset);
        self.insert_new_line(offset, format!("{indent}${{{}}}={value}", name.as_str()))
    }

    /// Retarget this use without changing its definition.
    pub fn rename_macro_reference(
        &mut self,
        reference: &MacroReference,
        name: MacroName<'_>,
    ) -> Result<(), EditError> {
        self.replace_macro_reference(reference, &format!("${{{}}}", name.as_str()))
    }

    /// Replaces a reference with a single-line literal or another template.
    pub fn replace_macro_reference(
        &mut self,
        reference: &MacroReference,
        text: &str,
    ) -> Result<(), EditError> {
        self.check(reference.syntax())?;
        Self::check_template(text, "macro replacement")?;
        let field = reference
            .syntax()
            .parent()
            .expect("references occur inside a template");
        let range = indices(reference.syntax().text_range());
        let field_range = indices(field.text_range());
        let mut candidate = self.replacement_text(field_range.clone(), range, text);
        if field.kind() == SyntaxKind::Key {
            if !parser::valid_key(&candidate) {
                return Err(EditError::InvalidText("option key"));
            }
        } else {
            Self::check_template(&candidate, "macro replacement")?;
        }
        if field.kind() == SyntaxKind::Title {
            let header = EntryHeader::cast(field.parent().expect("title is inside a header"))
                .expect("title owner is a header");
            if !header.is_expanded()
                && field.text_range().start() == header.slashes().text_range().end()
                && candidate.starts_with(['/', '+'])
            {
                candidate.insert(0, ' ');
            }
        }
        self.change(field_range, candidate)
    }

    /// Insert a comment line at the chosen position.
    pub fn insert_comment(&mut self, position: LinePosition, text: &str) -> Result<(), EditError> {
        Self::check_template(text, "comment")?;
        let offset = self.line_location(position)?;
        let scope = self.physical_scope(offset);
        let indent = self.line_indent(&scope, SyntaxKind::Comment, offset);
        self.insert_new_line(offset, format!("{indent}#{text}"))
    }

    /// Replaces the text after the comment marker, including its initial spacing.
    pub fn set_comment_text(&mut self, comment: &Comment, text: &str) -> Result<(), EditError> {
        self.check(comment.syntax())?;
        Self::check_template(text, "comment")?;
        self.change(indices(comment.text().syntax().text_range()), text.into())
    }

    /// Insert an empty line.
    pub fn insert_blank_line(&mut self, position: LinePosition) -> Result<(), EditError> {
        self.insert_line(position, "")
    }

    /// Inserts a physical line exactly as supplied, using the nearby line ending.
    pub fn insert_line(&mut self, position: LinePosition, text: &str) -> Result<(), EditError> {
        Self::check_line(text)?;
        let offset = self.line_location(position)?;
        self.insert_new_line(offset, text.into())
    }

    /// Replaces a line's contents and preserves its terminator. This can repair a header.
    pub fn replace_line(&mut self, line: &Line, text: &str) -> Result<(), EditError> {
        self.check(line.syntax())?;
        Self::check_line(text)?;
        self.change(indices(line.content_range()), text.into())
    }

    /// Replace leading horizontal whitespace.
    pub fn set_indentation(&mut self, line: &Line, indentation: &str) -> Result<(), EditError> {
        self.check(line.syntax())?;
        if !parser::trim_horizontal(indentation).is_empty() {
            return Err(EditError::InvalidText("indentation"));
        }
        let start = usize::from(line.content_range().start());
        let end = start + self.indentation(line.syntax()).len();
        self.change(start..end, indentation.into())
    }

    /// Changes a physical line ending. Only the final line may be unterminated.
    pub fn set_line_ending(
        &mut self,
        line: &Line,
        ending: Option<LineEnding>,
    ) -> Result<(), EditError> {
        self.check(line.syntax())?;
        let end = usize::from(line.syntax().text_range().end());
        let content = line.content_range();
        if ending.is_none() && (end != self.source.len() || content.is_empty()) {
            return Err(EditError::InvalidPlacement);
        }
        if ending == Some(LineEnding::Lf) && self.source[indices(content)].ends_with('\r') {
            return Err(EditError::InvalidText("line ending"));
        }
        let start = usize::from(content.end());
        self.change(start..end, ending.map_or("", LineEnding::as_str).into())
    }

    /// Delete one line subject to structural checks.
    pub fn remove_line(&mut self, line: &Line) -> Result<(), EditError> {
        self.check_movable_line(line)?;
        self.change(indices(line.syntax().text_range()), String::new())
    }

    /// Duplicate a line at the specified position.
    pub fn copy_line(&mut self, line: &Line, position: LinePosition) -> Result<(), EditError> {
        self.check_movable_line(line)?;
        let offset = self.line_location(position)?;
        let text = self.source[indices(line.syntax().text_range())].to_owned();
        self.insert_existing(offset, &text)
    }

    /// Relocate a line within the current document.
    pub fn move_line(&mut self, line: &Line, position: LinePosition) -> Result<(), EditError> {
        self.check_movable_line(line)?;
        let offset = self.line_location(position)?;
        let range = indices(line.syntax().text_range());
        let text = self.source[range.clone()].to_owned();
        self.relocate(range, offset, &text)
    }

    fn check(&self, node: &SyntaxNode) -> Result<(), EditError> {
        if &node.tree_top() == self.config().syntax() {
            Ok(())
        } else {
            Err(EditError::StaleTarget)
        }
    }

    fn check_movable_line(&self, line: &Line) -> Result<(), EditError> {
        self.check(line.syntax())?;
        if matches!(line, Line::Header(_)) {
            return Err(EditError::InvalidPlacement);
        }
        Ok(())
    }

    fn check_template(text: &str, field: &'static str) -> Result<(), EditError> {
        if !parser::valid_template(text) {
            return Err(EditError::InvalidText(field));
        }
        Ok(())
    }

    fn check_macro_value(text: &str) -> Result<(), EditError> {
        if text.contains(['\n', '\r', '\0'])
            || text.trim_end_matches([' ', '\t']).len() > MAX_MACRO_VALUE
        {
            return Err(EditError::InvalidText("macro definition value"));
        }
        Ok(())
    }

    fn check_line(text: &str) -> Result<(), EditError> {
        if text.contains(['\r', '\n', '\0']) {
            return Err(EditError::InvalidText("physical line"));
        }
        Ok(())
    }

    fn parent_of(&self, entry: &Entry) -> EntryParent {
        entry
            .parent()
            .map_or_else(|| self.config().clone().into(), EntryParent::from)
    }

    fn entry_location(&self, position: EntryPosition) -> Result<EntryLocation, EditError> {
        let (offset, parent, scope) = match position {
            EntryPosition::Before(entry) => {
                self.check(entry.syntax())?;
                if !entry.has_valid_depth() {
                    return Err(EditError::InvalidPlacement);
                }
                (
                    indices(entry.syntax().text_range()).start,
                    self.parent_of(&entry),
                    entry_scope(&entry),
                )
            }
            EntryPosition::After(entry) => {
                self.check(entry.syntax())?;
                (
                    indices(entry.syntax().text_range()).end,
                    self.parent_of(&entry),
                    entry_scope(&entry),
                )
            }
            EntryPosition::FirstChild(parent) => {
                self.check(parent.syntax())?;
                let first = Self::children(&parent).next();
                if first.as_ref().is_some_and(|entry| !entry.has_valid_depth()) {
                    return Err(EditError::InvalidPlacement);
                }
                let offset = first.as_ref().map_or_else(
                    || self.body_end(&parent),
                    |entry| usize::from(entry.syntax().text_range().start()),
                );
                let scope = match &parent {
                    EntryParent::Entry(entry) => entry_scope(entry),
                    EntryParent::Config(_) => {
                        0..first
                            .as_ref()
                            .map_or(self.source.len(), |entry| entry_scope(entry).end)
                    }
                };
                (offset, parent, scope)
            }
            EntryPosition::LastChild(parent) => {
                self.check(parent.syntax())?;
                let last = Self::children(&parent).last();
                let offset = last.as_ref().map_or_else(
                    || {
                        if matches!(parent, EntryParent::Config(_)) {
                            self.source.len()
                        } else {
                            self.body_end(&parent)
                        }
                    },
                    |entry| usize::from(entry.syntax().text_range().end()),
                );
                let scope = match &parent {
                    EntryParent::Entry(entry) => entry_scope(entry),
                    EntryParent::Config(_) => {
                        last.as_ref().map_or(0..self.source.len(), entry_scope)
                    }
                };
                (offset, parent, scope)
            }
        };
        Ok(EntryLocation {
            offset,
            parent,
            scope,
        })
    }

    fn check_entry_boundaries(
        &self,
        source: Option<&Entry>,
        destination: Option<&EntryLocation>,
        removal: Option<&Range<usize>>,
        insertion: Option<EntryInsertion<'_>>,
    ) -> Result<(), EditError> {
        // The semantic transaction compares the actual old and new hierarchy
        // in every declared boot environment before returning a document.
        if self.validate_expansion_after_edit {
            return Ok(());
        }
        let source_scope = source.map(entry_scope);
        let source_subtree = source.map(|entry| indices(entry.syntax().text_range()));
        let mut definitions = Definitions::new();
        let mut changed_names = HashSet::new();
        let added = insertion
            .as_ref()
            .map(|insertion| insertion.text)
            .unwrap_or("");
        TextSize::try_from(added.len()).map_err(|_| InputTooLarge)?;
        changed_names.extend(macro_definitions(added).map(|(_, name, _)| name));
        for (offset, name, value) in macro_definitions(&self.source) {
            if removal.is_some_and(|range| range.contains(&offset)) {
                changed_names.insert(name.clone());
            }
            definitions.insert(name, value);
        }

        for line in parser::lines(&self.source) {
            let check_depth = source_scope
                .as_ref()
                .is_some_and(|scope| scope.contains(&line.offset))
                || destination.is_some_and(|location| location.scope.contains(&line.offset));
            let check_definitions = !changed_names.is_empty()
                && !source_subtree
                    .as_ref()
                    .is_some_and(|range| range.contains(&line.offset));
            if (check_depth || check_definitions)
                && ambiguous_boundary(
                    line,
                    &definitions,
                    check_depth,
                    check_definitions.then_some(&changed_names),
                )
            {
                return Err(boundary_error(line, EntryBoundaryOrigin::Document, 0));
            }
        }

        if let Some(insertion) = insertion {
            if !changed_names.is_empty() {
                // Resolve the inserted text with file-wide precedence at its new position.
                let remaining = macro_definitions(&self.source)
                    .filter(|(offset, ..)| !removal.is_some_and(|range| range.contains(offset)));
                let mut remaining = remaining.peekable();
                definitions.clear();
                while let Some((_, name, value)) =
                    remaining.next_if(|(offset, ..)| *offset < insertion.offset)
                {
                    definitions.insert(name, value);
                }
                definitions.extend(
                    macro_definitions(insertion.text).map(|(_, name, value)| (name, value)),
                );
                definitions.extend(remaining.map(|(_, name, value)| (name, value)));
            }
            // Rebasing changes only the number of literal slashes before the title.
            for line in parser::lines(insertion.text) {
                if ambiguous_boundary(line, &definitions, true, None) {
                    return Err(boundary_error(
                        line,
                        insertion.origin,
                        insertion.origin_offset,
                    ));
                }
            }
        }
        Ok(())
    }

    fn children(parent: &EntryParent) -> impl Iterator<Item = Entry> {
        parent.syntax().children().filter_map(Entry::cast)
    }

    fn body_start(&self, parent: &EntryParent) -> usize {
        match parent {
            EntryParent::Config(_) => 0,
            EntryParent::Entry(entry) => usize::from(entry.header().syntax().text_range().end()),
        }
    }

    fn body_end(&self, parent: &EntryParent) -> usize {
        parent
            .syntax()
            .children()
            .take_while(|node| node.kind() != SyntaxKind::Entry)
            .filter(|node| match node.kind() {
                SyntaxKind::Blank => false,
                SyntaxKind::Comment => {
                    matches!(parent, EntryParent::Entry(_))
                        && Comment::cast(node.clone())
                            .is_some_and(|comment| comment.is_annotation())
                }
                _ => true,
            })
            .last()
            .map_or_else(
                || self.body_start(parent),
                |node| usize::from(node.text_range().end()),
            )
    }

    fn line_location(&self, position: LinePosition) -> Result<usize, EditError> {
        match position {
            LinePosition::FirstIn(parent) => {
                self.check(parent.syntax())?;
                Ok(self.body_start(&parent))
            }
            LinePosition::LastIn(parent) => {
                self.check(parent.syntax())?;
                Ok(self.body_end(&parent))
            }
            LinePosition::Before(line) => {
                self.check(line.syntax())?;
                Ok(usize::from(line.syntax().text_range().start()))
            }
            LinePosition::After(line) => {
                self.check(line.syntax())?;
                Ok(usize::from(line.syntax().text_range().end()))
            }
        }
    }

    fn physical_scope(&self, offset: usize) -> EntryParent {
        self.config()
            .syntax()
            .descendants()
            .take_while(|node| usize::from(node.text_range().start()) < offset)
            .filter(|node| node.kind() == SyntaxKind::Header)
            .last()
            .and_then(|header| header.parent().and_then(Entry::cast))
            .map_or_else(|| self.config().clone().into(), EntryParent::from)
    }

    fn entry_indent(&self, parent: &EntryParent, offset: usize) -> String {
        Self::children(parent)
            .map(|entry| entry.header())
            .min_by_key(|header| distance(header.syntax(), offset))
            .map_or_else(String::new, |header| self.indentation(header.syntax()))
    }

    fn line_indent(&self, parent: &EntryParent, kind: SyntaxKind, offset: usize) -> String {
        self.nearest_line(parent, kind, offset).map_or_else(
            || default_indent(parent).into(),
            |line| self.indentation(&line),
        )
    }

    fn option_style(&self, parent: &EntryParent, offset: usize) -> (String, String) {
        let Some(node) = self.nearest_line(parent, SyntaxKind::Option, offset) else {
            return (default_indent(parent).into(), " ".into());
        };
        let colon = token(&node, SyntaxKind::Colon).expect("options always have a colon");
        let option = OptionLine::cast(node).expect("the nearest node is an option");
        let start = usize::from(colon.text_range().end());
        let end = usize::from(option.value().syntax().text_range().start());
        (
            self.indentation(option.syntax()),
            self.source[start..end].into(),
        )
    }

    fn nearest_line(
        &self,
        parent: &EntryParent,
        kind: SyntaxKind,
        offset: usize,
    ) -> Option<SyntaxNode> {
        parent
            .syntax()
            .children()
            .filter(|line| line.kind() == kind)
            .min_by_key(|line| distance(line, offset))
    }

    fn indentation(&self, node: &SyntaxNode) -> String {
        node.first_child_or_token()
            .and_then(rowan::NodeOrToken::into_token)
            .filter(|token| token.kind() == SyntaxKind::Whitespace)
            .map_or_else(String::new, |token| token.text().into())
    }

    fn newline(&self, offset: usize) -> &'static str {
        let before = self.source[..offset].rfind('\n');
        let after = self.source[offset..].find('\n').map(|index| offset + index);
        let nearest = [before, after]
            .into_iter()
            .flatten()
            .min_by_key(|index| index.abs_diff(offset));
        if nearest.is_some_and(|index| index > 0 && self.source.as_bytes()[index - 1] == b'\r') {
            "\r\n"
        } else {
            "\n"
        }
    }

    fn insert_new_line(&mut self, offset: usize, mut line: String) -> Result<(), EditError> {
        if offset < self.source.len()
            || self.source.ends_with('\n')
            || self.source.is_empty()
            || line.is_empty()
        {
            line.push_str(self.newline(offset));
        }
        self.insert_existing(offset, &line)
    }

    fn insert_existing(&mut self, offset: usize, text: &str) -> Result<(), EditError> {
        self.change(offset..offset, self.separate(offset..offset, text))
    }

    fn separate(&self, range: Range<usize>, text: &str) -> String {
        let mut separated = String::new();
        let before = &self.source[..range.start];
        if !before.is_empty() && !before.ends_with('\n') {
            separated.push_str(self.separator(range.start, before));
        }
        separated.push_str(text);
        if range.end < self.source.len() && !text.ends_with('\n') {
            separated.push_str(self.separator(range.end, text));
        }
        separated
    }

    fn separator(&self, offset: usize, preceding: &str) -> &'static str {
        if preceding.ends_with('\r') {
            "\r\n"
        } else {
            self.newline(offset)
        }
    }

    fn replacement_text(&self, outer: Range<usize>, inner: Range<usize>, text: &str) -> String {
        let mut result = self.source[outer.start..inner.start].to_owned();
        result.push_str(text);
        result.push_str(&self.source[inner.end..outer.end]);
        result
    }

    fn subtree(source: &str, depth: EntryDepth) -> Result<String, EditError> {
        let fragment = Document::parse(source)?;
        let entry = fragment
            .config()
            .entries()
            .next()
            .ok_or(EditError::InvalidSubtree)?;
        if indices(entry.syntax().text_range()) != (0..source.len()) {
            return Err(EditError::InvalidSubtree);
        }
        Self::rebase(&entry, source, depth)
    }

    fn rebase(entry: &Entry, source: &str, depth: EntryDepth) -> Result<String, EditError> {
        if !entry.has_valid_depth() {
            return Err(EditError::InvalidSubtreeDepth);
        }
        let original_depth = entry.header().slash_count();
        let range = indices(entry.syntax().text_range());
        let mut output = String::new();
        let mut cursor = range.start;
        for header in entry.syntax().descendants().filter_map(EntryHeader::cast) {
            let owner = header
                .syntax()
                .parent()
                .and_then(Entry::cast)
                .expect("header has an entry");
            if !owner.has_valid_depth() {
                return Err(EditError::InvalidSubtreeDepth);
            }
            let new_depth = depth.get() + header.slash_count() - original_depth;
            let new_depth = EntryDepth::new(new_depth).ok_or(EditError::EntryTooDeep)?;
            let slashes = indices(header.slashes().text_range());
            output.push_str(&source[cursor..slashes.start]);
            output.extend(std::iter::repeat_n('/', new_depth.get()));
            cursor = slashes.end;
        }
        output.push_str(&source[cursor..range.end]);
        Ok(output)
    }

    fn relocate(
        &mut self,
        range: Range<usize>,
        offset: usize,
        text: &str,
    ) -> Result<(), EditError> {
        if offset != range.start && range.contains(&offset) {
            return Err(EditError::InvalidPlacement);
        }
        let same_place = offset == range.start || offset == range.end;
        let slot = if same_place {
            range.clone()
        } else {
            offset..offset
        };
        let insertion = self.separate(slot.clone(), text);
        let before = &self.source[..slot.start];
        let prefix = if !before.is_empty() && !before.ends_with('\n') {
            self.separator(slot.start, before).len()
        } else {
            0
        };
        let destination = if offset >= range.end {
            offset - range.len()
        } else {
            offset
        };
        let moved: Vec<_> = if self.tracked_lines.is_empty() {
            Vec::new()
        } else {
            parser::lines(&self.source[range.clone()])
                .zip(parser::lines(text))
                .filter_map(|(old, new)| {
                    self.line_id(range.start + old.offset)
                        .map(|id| (id, destination + prefix + new.offset))
                })
                .collect()
        };
        if same_place {
            self.change(range, insertion)?;
        } else {
            self.apply(&mut [(range, String::new()), (slot, insertion)], false)?;
        }
        for (id, offset) in moved {
            self.tracked_lines[id] = Some(offset);
            self.tracked_ids.insert(offset, id);
        }
        Ok(())
    }

    fn change(&mut self, range: Range<usize>, text: String) -> Result<(), EditError> {
        self.apply(&mut [(range, text)], false)
    }

    fn apply(
        &mut self,
        edits: &mut [(Range<usize>, String)],
        retain_line_starts: bool,
    ) -> Result<(), EditError> {
        edits.sort_by_key(|(range, _)| range.start);
        let removed: usize = edits.iter().map(|(range, _)| range.len()).sum();
        let mut size = self.source.len() - removed;
        for (_, text) in edits.iter() {
            size = size.checked_add(text.len()).ok_or(InputTooLarge)?;
        }
        TextSize::try_from(size).map_err(|_| InputTooLarge)?;

        let mut result = String::with_capacity(size);
        let mut cursor = 0;
        for (range, text) in edits.iter() {
            result.push_str(&self.source[cursor..range.start]);
            result.push_str(text);
            cursor = range.end;
        }
        result.push_str(&self.source[cursor..]);
        if result != self.source {
            let parsed = Document::parse(&result)?;
            for tracked in &mut self.tracked_lines {
                let Some(original) = *tracked else { continue };
                let mut offset = original;
                for (range, replacement) in edits.iter() {
                    if range.contains(&original) {
                        if !retain_line_starts || range.start != original {
                            *tracked = None;
                        }
                        break;
                    }
                    if range.end <= original {
                        offset = offset - range.len() + replacement.len();
                    }
                }
                if tracked.is_some() {
                    *tracked = Some(offset);
                }
            }
            self.tracked_ids.clear();
            self.tracked_ids.extend(
                self.tracked_lines
                    .iter()
                    .enumerate()
                    .filter_map(|(id, offset)| offset.map(|offset| (offset, id))),
            );
            self.source = result;
            self.working = parsed;
        }
        Ok(())
    }
}

fn indices(range: TextRange) -> Range<usize> {
    usize::from(range.start())..usize::from(range.end())
}

fn entry_scope(entry: &Entry) -> Range<usize> {
    let outermost = entry
        .syntax()
        .ancestors()
        .filter(|node| node.kind() == SyntaxKind::Entry)
        .last()
        .expect("an entry is its own ancestor");
    indices(outermost.text_range())
}

fn macro_definitions(source: &str) -> impl Iterator<Item = (usize, Cow<'_, str>, Cow<'_, str>)> {
    parser::lines(source).filter_map(|raw| {
        let line = NormalizedLine::new(raw);
        let close = parser::definition(line.text())?;
        let (name, value) = line.into_definition(close);
        Some((raw.offset, name, value))
    })
}

fn ambiguous_boundary(
    raw: PhysicalLine<'_>,
    definitions: &Definitions<'_>,
    check_depth: bool,
    changed_names: Option<&HashSet<Cow<'_, str>>>,
) -> bool {
    let line = NormalizedLine::new(raw);
    let text = line.text();
    if parser::definition(text).is_some() {
        return false;
    }

    let written_depth = parser::initial_slashes(raw.text.trim_start_matches([' ', '\t']));
    let mut depth = 0;
    let mut cursor = 0;
    for (start, close) in parser::references(text) {
        let literal = &text[cursor..start];
        let slashes = parser::initial_slashes(literal);
        depth += slashes;
        if slashes < literal.len() {
            return check_depth && cursor != 0 && depth != written_depth;
        }
        let Some(close) = close else {
            return check_depth;
        };
        let name = &text[start + 2..close];
        if changed_names.is_some_and(|names| names.contains(name)) {
            return true;
        }
        if check_depth && name.len() > MAX_MACRO_NAME {
            return true;
        }
        let value = match definitions.get(name) {
            Some(value) => value.as_ref(),
            None if check_depth && BUILTIN_NAMES.contains(&name) => return true,
            // An unknown built-in may be empty, so a later reference can still
            // depend on a changed definition when checking other entries.
            None => "",
        };
        let slashes = parser::initial_slashes(value);
        depth += slashes;
        if slashes < value.len() {
            return check_depth && depth != written_depth;
        }
        cursor = close + 1;
    }
    check_depth && cursor != 0 && depth + parser::initial_slashes(&text[cursor..]) != written_depth
}

fn boundary_error(
    line: PhysicalLine<'_>,
    origin: EntryBoundaryOrigin,
    origin_offset: usize,
) -> EditError {
    let start = origin_offset + line.offset;
    EditError::AmbiguousEntryBoundary {
        range: range(start, start + line.text.len() + line.ending.len()),
        origin,
    }
}

fn distance(node: &SyntaxNode, offset: usize) -> (usize, bool) {
    let candidate = usize::from(node.text_range().start());
    (candidate.abs_diff(offset), candidate > offset)
}

const ENTRY_OPTION_INDENT: &str = "    ";

fn default_indent(parent: &EntryParent) -> &'static str {
    match parent {
        EntryParent::Config(_) => "",
        EntryParent::Entry(_) => ENTRY_OPTION_INDENT,
    }
}

pub(super) fn formatted_header(header: &EntryHeader) -> String {
    let slashes = header.slashes();
    let expanded = header.plus();
    let title = header.title();
    let separated = slashes.text_range().end() != title.syntax().text_range().start();
    let title = title.to_string();
    let separator = if expanded.is_none()
        && (title.starts_with(['/', '+']) || (separated && title.starts_with("${")))
    {
        " "
    } else {
        ""
    };
    let plus = if expanded.is_some() { "+" } else { "" };
    format!("{}{plus}{separator}{title}", slashes.text())
}
