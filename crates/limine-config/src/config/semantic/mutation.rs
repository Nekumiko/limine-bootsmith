use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::spec::{validate_file, validate_literal, validate_title};
use super::*;
use crate::config::{
    Editor, EntryParent, EntryPosition, EntryTitle, Line, LinePosition, OptionName,
};

/// One structural or field change to an effective menu.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum EntryEdit<'a> {
    /// Add a new entry at a chosen position.
    Insert {
        /// Destination relative to existing entries.
        position: EntryPlacement<EntryRef<'a>>,
        /// Title and boot details of the new entry.
        spec: EntrySpec,
    },
    /// Modify selected fields of an existing entry.
    Update {
        /// Entry to modify in the current view.
        entry: EntryRef<'a>,
        /// Apply only the specified field changes.
        patch: EntryPatch,
    },
    /// Replace the entry title.
    Rename {
        /// Entry to modify in the current view.
        entry: EntryRef<'a>,
        /// Replacement title.
        title: EntryTitle<'a>,
    },
    /// Relocate the entry and its subtree.
    Move {
        /// Entry to modify in the current view.
        entry: EntryRef<'a>,
        /// Destination relative to existing entries.
        position: EntryPlacement<EntryRef<'a>>,
    },
    /// Delete the selected item.
    Remove(EntryRef<'a>),
}

/// Placement in an effective menu. The editor resolves anchors against its
/// current authored snapshot and checks the requested position on every target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntryPlacement<T> {
    /// Before the first top-level entry.
    FirstRoot,
    /// After the last top-level entry.
    LastRoot,
    /// Place before all existing children.
    FirstChild(T),
    /// Place after all existing children.
    LastChild(T),
    /// Immediately precede the supplied sibling.
    Before(T),
    /// Immediately follow the supplied sibling.
    After(T),
}

impl<T> EntryPlacement<T> {
    fn try_map<U>(
        self,
        mut map: impl FnMut(T) -> Result<U, SemanticEditError>,
    ) -> Result<EntryPlacement<U>, SemanticEditError> {
        Ok(match self {
            Self::FirstRoot => EntryPlacement::FirstRoot,
            Self::LastRoot => EntryPlacement::LastRoot,
            Self::FirstChild(entry) => EntryPlacement::FirstChild(map(entry)?),
            Self::LastChild(entry) => EntryPlacement::LastChild(map(entry)?),
            Self::Before(entry) => EntryPlacement::Before(map(entry)?),
            Self::After(entry) => EntryPlacement::After(map(entry)?),
        })
    }
}

/// A tracked entry identity valid only in the batch that created it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryAnchor {
    batch: u64,
    line: usize,
}

/// Builds one candidate across all operations, preserving the configured default
/// and validating the complete candidate before returning it.
pub struct EditBatch<'scope> {
    transaction: Transaction<'scope>,
    id: u64,
    failed: bool,
}

impl<'scope> EditBatch<'scope> {
    /// Start a transaction on the supplied revision and target scope.
    pub fn new(
        current: &Document,
        scope: &'scope ValidationScope,
    ) -> Result<Self, SemanticEditError> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Ok(Self {
            transaction: Transaction::new(current, scope)?,
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            failed: false,
        })
    }

    /// Current authored snapshot.
    pub fn document(&self) -> &Document {
        self.transaction.document()
    }

    /// Evaluate the current candidate for all targets in scope.
    pub fn views(&self) -> Result<Vec<SemanticConfig>, SemanticEditError> {
        self.transaction.views()
    }

    /// Track an entry through subsequent edits in this batch.
    pub fn anchor(&self, entry: EntryRef<'_>) -> Result<EntryAnchor, SemanticEditError> {
        Ok(self.make_anchor(self.transaction.handle(self.document(), entry)?))
    }

    /// Resolve a tracked entry in a current target view.
    pub fn effective_entry<'view>(
        &self,
        view: &'view SemanticConfig,
        anchor: EntryAnchor,
    ) -> Result<EntryRef<'view>, SemanticEditError> {
        check_revision(self.document(), view.revision)?;
        self.transaction.scope.require_target(view.target())?;
        self.transaction.entry_in(view, self.line(anchor)?)
    }

    /// Verify that the anchor identifies an authored entry.
    pub fn check_authored(&self, anchor: EntryAnchor) -> Result<(), SemanticEditError> {
        self.authored_entry(anchor).map(|_| ())
    }

    /// Find the physical entry represented by the anchor.
    pub fn authored_entry(
        &self,
        anchor: EntryAnchor,
    ) -> Result<crate::config::Entry, SemanticEditError> {
        self.transaction.entry(self.line(anchor)?)
    }

    /// Enumerate directly nested authored entries.
    pub fn authored_children(
        &self,
        anchor: EntryAnchor,
    ) -> Result<Vec<EntryAnchor>, SemanticEditError> {
        let group = self.transaction.entry(self.line(anchor)?)?;
        group
            .entries()
            .map(|entry| {
                self.transaction
                    .id(node_start(entry.header().syntax()))
                    .map(|line| self.make_anchor(line))
                    .ok_or_else(|| crate::config::EditError::InvalidPlacement.into())
            })
            .collect()
    }

    /// Add an entry and return its batch-local anchor.
    pub fn insert(
        &mut self,
        position: EntryPlacement<EntryAnchor>,
        title: EntryTitle<'_>,
        expanded: bool,
    ) -> Result<EntryAnchor, SemanticEditError> {
        let position = self.position(position)?;
        let line = self.mutate(|transaction| transaction.insert(position, title, expanded))?;
        Ok(self.make_anchor(line))
    }

    /// Move a tracked subtree to the requested position.
    pub fn move_to(
        &mut self,
        anchor: EntryAnchor,
        position: EntryPlacement<EntryAnchor>,
    ) -> Result<(), SemanticEditError> {
        let line = self.line(anchor)?;
        let position = self.position(position)?;
        self.mutate(|transaction| transaction.move_to(line, position))
    }

    /// Replace a tracked entry's title.
    pub fn rename(
        &mut self,
        anchor: EntryAnchor,
        title: EntryTitle<'_>,
    ) -> Result<(), SemanticEditError> {
        let line = self.line(anchor)?;
        self.mutate(|transaction| transaction.rename(line, title))
    }

    /// Remove a tracked subtree.
    pub fn remove(&mut self, anchor: EntryAnchor) -> Result<(), SemanticEditError> {
        let line = self.line(anchor)?;
        self.mutate(|transaction| transaction.remove(line))
    }

    /// Set the tracked entry's title and boot specification.
    pub fn set_spec(
        &mut self,
        anchor: EntryAnchor,
        spec: &EntrySpec,
    ) -> Result<(), SemanticEditError> {
        let line = self.line(anchor)?;
        self.mutate(|transaction| transaction.set_spec(line, spec))
    }

    /// Apply only the specified field changes.
    pub fn patch(
        &mut self,
        anchor: EntryAnchor,
        patch: &EntryPatch,
    ) -> Result<(), SemanticEditError> {
        let line = self.line(anchor)?;
        self.mutate(|transaction| transaction.patch(line, patch))
    }

    /// Append a `#@` annotation to the entry body. It moves with the entry
    /// and is independent of Limine's visible `comment:` option.
    pub fn add_annotation(
        &mut self,
        anchor: EntryAnchor,
        value: &str,
    ) -> Result<(), SemanticEditError> {
        let line = self.line(anchor)?;
        self.mutate(|transaction| {
            validate_literal(value)?;
            let entry = transaction.entry(line)?;
            transaction
                .editor
                .insert_comment(LinePosition::LastIn(entry.into()), &format!("@{value}"))?;
            Ok(())
        })
    }

    /// Set the first visible comment without disturbing any additional comments.
    pub fn set_comment(
        &mut self,
        anchor: EntryAnchor,
        value: &str,
    ) -> Result<(), SemanticEditError> {
        let line = self.line(anchor)?;
        self.mutate(|transaction| {
            validate_literal(value)?;
            transaction.set_scalar(Some(line), &["comment"], Some(value), |a, b| a == b)
        })
    }

    /// Append a visible comment option.
    pub fn add_comment(
        &mut self,
        anchor: EntryAnchor,
        value: &str,
    ) -> Result<(), SemanticEditError> {
        let line = self.line(anchor)?;
        self.mutate(|transaction| transaction.add_comment(line, value))
    }

    /// Restrict a tracked entry to the specified target environments.
    pub fn set_applicability(
        &mut self,
        anchor: EntryAnchor,
        targets: &BTreeSet<BootTarget>,
    ) -> Result<(), SemanticEditError> {
        let line = self.line(anchor)?;
        self.mutate(|transaction| transaction.set_applicability(line, targets))
    }

    /// Normalize the authored headers and options owned by these entries on
    /// every target. Lines supplied by macro expansion keep their templates.
    pub fn format_entries(
        &mut self,
        entries: impl IntoIterator<Item = EntryAnchor>,
    ) -> Result<Vec<EntryAnchor>, SemanticEditError> {
        let entries = entries
            .into_iter()
            .map(|anchor| self.line(anchor))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let changed = self.mutate(|transaction| transaction.format_entries(&entries))?;
        Ok(changed.into_iter().map(|id| self.make_anchor(id)).collect())
    }

    /// Validate the candidate and reconcile defaults under the requested policy.
    pub fn finish(self, default: &DefaultPolicy) -> Result<MenuEditResult, SemanticEditError> {
        if self.failed {
            return Err(conflict(
                self.transaction.scope.targets().iter().copied(),
                "an operation in this batch failed",
            ));
        }
        self.transaction.finish(default)
    }

    /// Validate a candidate with additional edits, leaving this batch
    /// available if the candidate cannot be applied.
    pub fn try_finish_with<E>(
        &self,
        default: &DefaultPolicy,
        edit: impl FnOnce(&mut Self) -> Result<(), E>,
    ) -> Option<MenuEditResult> {
        let mut candidate = Self {
            transaction: self.transaction.clone(),
            id: self.id,
            failed: self.failed,
        };
        edit(&mut candidate).ok()?;
        candidate.finish(default).ok()
    }

    fn mutate<T>(
        &mut self,
        edit: impl FnOnce(&mut Transaction<'scope>) -> Result<T, SemanticEditError>,
    ) -> Result<T, SemanticEditError> {
        let result = edit(&mut self.transaction);
        self.failed |= result.is_err();
        result
    }

    fn make_anchor(&self, line: usize) -> EntryAnchor {
        EntryAnchor {
            batch: self.id,
            line,
        }
    }

    fn line(&self, anchor: EntryAnchor) -> Result<usize, SemanticEditError> {
        if anchor.batch != self.id {
            return Err(SemanticEditError::StaleRevision);
        }
        Ok(anchor.line)
    }

    fn position(
        &self,
        position: EntryPlacement<EntryAnchor>,
    ) -> Result<EntryPosition, SemanticEditError> {
        let position = position.try_map(|anchor| self.transaction.entry(self.line(anchor)?))?;
        Ok(match position {
            EntryPlacement::FirstRoot => {
                EntryPosition::FirstChild(self.document().config().clone().into())
            }
            EntryPlacement::LastRoot => {
                EntryPosition::LastChild(self.document().config().clone().into())
            }
            EntryPlacement::FirstChild(entry) => EntryPosition::FirstChild(entry.into()),
            EntryPlacement::LastChild(entry) => EntryPosition::LastChild(entry.into()),
            EntryPlacement::Before(entry) => EntryPosition::Before(entry),
            EntryPlacement::After(entry) => EntryPosition::After(entry),
        })
    }
}

/// One change to a module and its associated argument.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum ModuleEdit<'a> {
    /// Delete the selected item.
    Remove(ModuleRef<'a>),
    /// Move a module ahead of another.
    MoveBefore {
        /// Module to relocate.
        module: ModuleRef<'a>,
        /// Module that should immediately follow the moved module.
        before: ModuleRef<'a>,
    },
    /// Place this module last.
    MoveToEnd(ModuleRef<'a>),
}

/// Validated snapshot and effects on implicit boot selection.
#[derive(Debug)]
pub struct MenuEditResult {
    /// Current authored snapshot.
    pub document: Document,
    /// Environments where the implicit selection changed.
    pub implicit_default_changed: Vec<BootTarget>,
}

/// Apply a single menu edit and check the resulting default.
pub fn edit_entry(
    current: &Document,
    scope: &ValidationScope,
    command: EntryEdit<'_>,
    default: &DefaultPolicy,
) -> Result<MenuEditResult, SemanticEditError> {
    match &command {
        EntryEdit::Insert { .. } => {}
        EntryEdit::Update { entry, .. }
        | EntryEdit::Rename { entry, .. }
        | EntryEdit::Move { entry, .. }
        | EntryEdit::Remove(entry) => {
            check_revision(current, entry.revision())?;
            scope.require_target(entry.target())?;
        }
    }
    let mut batch = EditBatch::new(current, scope)?;
    match command {
        EntryEdit::Insert { position, spec } => {
            let position = position.try_map(|entry| batch.anchor(entry))?;
            let id = batch.insert(position, spec.title(), false)?;
            batch.set_spec(id, &spec)?;
        }
        EntryEdit::Update { entry, patch } => batch.patch(batch.anchor(entry)?, &patch)?,
        EntryEdit::Rename { entry, title } => batch.rename(batch.anchor(entry)?, title)?,
        EntryEdit::Move { entry, position } => {
            let position = position.try_map(|entry| batch.anchor(entry))?;
            batch.move_to(batch.anchor(entry)?, position)?;
        }
        EntryEdit::Remove(entry) => batch.remove(batch.anchor(entry)?)?,
    }
    batch.finish(default)
}

/// Change the configured default across the validation scope.
pub fn set_default(
    current: &Document,
    scope: &ValidationScope,
    default: &DefaultPolicy,
) -> Result<MenuEditResult, SemanticEditError> {
    EditBatch::new(current, scope)?.finish(default)
}

/// Change the countdown across the validation scope.
pub fn set_timeout(
    current: &Document,
    scope: &ValidationScope,
    timeout: FieldPatch<Timeout>,
) -> Result<Document, SemanticEditError> {
    let mut transaction = Transaction::new(current, scope)?;
    let wanted = match timeout {
        FieldPatch::Keep => return Ok(current.clone()),
        FieldPatch::Set(value) => {
            let text = value.to_string();
            if text.parse::<Timeout>() != Ok(value) {
                return Err(ValueError::Invalid("timeout").into());
            }
            Some((text, value))
        }
        FieldPatch::Clear => None,
    };
    transaction.set_scalar(
        None,
        &["timeout"],
        wanted.as_ref().map(|(text, _)| text.as_str()),
        |a, b| read_timeout_value(a) == read_timeout_value(b),
    )?;
    for view in scope.views(transaction.document())? {
        if view.timeout()?.map(|value| value.value) != wanted.as_ref().map(|(_, value)| *value) {
            return Err(conflict([view.target], "could not set timeout"));
        }
    }
    Ok(transaction.finish(&DefaultPolicy::Preserve)?.document)
}

fn read_timeout_value(text: &str) -> Timeout {
    super::menu::read_timeout(text)
}

#[derive(Clone)]
struct Transaction<'a> {
    editor: Editor,
    scope: &'a ValidationScope,
    original_ids: BTreeMap<usize, usize>,
    initial: Arc<[SemanticConfig]>,
    changed: BTreeSet<usize>,
    removed: BTreeSet<usize>,
    moved: BTreeSet<usize>,
    renamed: BTreeSet<usize>,
    inserted: BTreeSet<usize>,
}

impl<'a> Transaction<'a> {
    pub(crate) fn new(
        current: &Document,
        scope: &'a ValidationScope,
    ) -> Result<Self, SemanticEditError> {
        let editor = Editor::tracked(current);
        let original_ids = crate::config::parser::lines(editor.source())
            .enumerate()
            .map(|(id, line)| (line.offset, id))
            .collect();
        Ok(Self {
            editor,
            scope,
            original_ids,
            initial: scope.views(current)?.into(),
            changed: BTreeSet::new(),
            removed: BTreeSet::new(),
            moved: BTreeSet::new(),
            renamed: BTreeSet::new(),
            inserted: BTreeSet::new(),
        })
    }

    pub(crate) fn document(&self) -> &Document {
        self.editor.document()
    }
    pub(crate) fn views(&self) -> Result<Vec<SemanticConfig>, SemanticEditError> {
        self.scope.views(self.document())
    }
    pub(crate) fn id(&self, source_line: usize) -> Option<usize> {
        self.editor.line_id(source_line)
    }
    pub(crate) fn offset(&self, id: usize) -> Option<usize> {
        self.editor.line_offset(id)
    }

    fn handle(&self, current: &Document, entry: EntryRef<'_>) -> Result<usize, SemanticEditError> {
        check_revision(current, entry.revision())?;
        self.scope.require_target(entry.target())?;
        self.id(entry.source_line())
            .ok_or_else(|| source_error(entry.origin()).into())
    }

    pub(crate) fn entry(&self, id: usize) -> Result<Entry, SemanticEditError> {
        let line = self
            .offset(id)
            .ok_or(crate::config::EditError::StaleTarget)?;
        self.editor
            .config()
            .syntax()
            .descendants()
            .filter_map(Entry::cast)
            .find(|entry| node_start(entry.header().syntax()) == line)
            .ok_or_else(|| {
                self.initial
                    .iter()
                    .find_map(|view| {
                        let line = self
                            .original_ids
                            .iter()
                            .find_map(|(&line, &original)| (original == id).then_some(line))?;
                        view.entry_at_line(line)
                            .map(|entry| source_error(entry.origin()).into())
                    })
                    .unwrap_or_else(|| {
                        conflict(
                            self.scope.targets().iter().copied(),
                            "entry has no writable authored header",
                        )
                    })
            })
    }

    pub(crate) fn insert(
        &mut self,
        position: EntryPosition,
        title: EntryTitle<'_>,
        expanded: bool,
    ) -> Result<usize, SemanticEditError> {
        validate_title(title)?;
        let placement = self.placement(&position)?;
        let prior: BTreeSet<_> = self
            .editor
            .config()
            .syntax()
            .descendants()
            .filter_map(Entry::cast)
            .filter_map(|entry| self.id(node_start(entry.header().syntax())))
            .collect();
        self.editor.insert_entry(position, title, expanded)?;
        let new: Vec<_> = self
            .editor
            .config()
            .syntax()
            .descendants()
            .filter_map(Entry::cast)
            .map(|entry| node_start(entry.header().syntax()))
            .filter(|&offset| self.id(offset).is_none_or(|id| !prior.contains(&id)))
            .collect();
        if new.len() != 1 {
            return Err(conflict(
                self.scope.targets().iter().copied(),
                "could not identify the inserted entry",
            ));
        }
        let id = self.editor.track_line(new[0]);
        self.inserted.insert(id);
        for view in self.views()? {
            if view
                .entry_at_line(new[0])
                .is_none_or(|entry| entry.title() != title.as_str() || entry.expanded() != expanded)
            {
                return Err(conflict(
                    [view.target],
                    "the generated header has a different effective meaning",
                ));
            }
        }
        self.verify_placement(id, placement)?;
        Ok(id)
    }

    pub(crate) fn add_comment(&mut self, id: usize, value: &str) -> Result<(), SemanticEditError> {
        validate_literal(value)?;
        self.insert_option(Some(id), "comment", value)
    }

    pub(crate) fn rename(
        &mut self,
        id: usize,
        title: EntryTitle<'_>,
    ) -> Result<(), SemanticEditError> {
        validate_title(title)?;
        let entry = self.entry(id)?;
        self.editor.rename_entry(&entry, title)?;
        self.renamed.insert(id);
        self.changed.insert(id);
        for view in self.views()? {
            if self.entry_in(&view, id)?.title() != title.as_str() {
                return Err(conflict(
                    [view.target],
                    "the renamed entry has a different effective title",
                ));
            }
        }
        Ok(())
    }

    fn format_entries(
        &mut self,
        entries: &BTreeSet<usize>,
    ) -> Result<BTreeSet<usize>, SemanticEditError> {
        if entries.is_empty() {
            return Ok(BTreeSet::new());
        }
        let before = self.views()?;
        let mut common: Option<BTreeMap<usize, usize>> = None;
        for view in &before {
            let mut lines = BTreeMap::new();
            for entry in view.entries() {
                if let Some(id) = self.id(entry.source_line())
                    && entries.contains(&id)
                {
                    lines.insert(entry.source_line(), id);
                    lines.extend(
                        entry
                            .options()
                            .filter(|option| option.has_authored_delimiter())
                            .map(|option| (option.source_line(), id)),
                    );
                }
            }
            common = Some(match common {
                None => lines,
                Some(mut previous) => {
                    previous.retain(|line, owner| lines.get(line) == Some(owner));
                    previous
                }
            });
        }
        let lines = common.expect("nonempty scope");
        let entry_offsets: BTreeMap<_, _> = entries
            .iter()
            .filter_map(|&id| self.offset(id).map(|offset| (id, offset)))
            .collect();
        let tracked: BTreeMap<_, _> = lines
            .keys()
            .map(|&line| (line, self.editor.track_line(line)))
            .collect();
        let changed = self
            .editor
            .format_entry_lines(&lines.keys().copied().collect())?;
        let owners: BTreeSet<_> = changed.iter().map(|line| lines[line]).collect();
        if !owners.is_empty() {
            for (old, new) in before.iter().zip(self.views()?) {
                for &id in &owners {
                    let previous = old
                        .entry_at_line(entry_offsets[&id])
                        .expect("formatted line belongs to a shared entry");
                    let current = self.entry_in(&new, id)?;
                    if previous.title() != current.title()
                        || previous.expanded() != current.expanded()
                        || !previous
                            .options()
                            .map(formatted_option)
                            .eq(current.options().map(formatted_option))
                    {
                        return Err(conflict(
                            [new.target],
                            "formatting would change the effective entry",
                        ));
                    }
                }
            }
            self.changed
                .extend(changed.iter().map(|line| tracked[line]));
        }
        Ok(owners)
    }

    pub(crate) fn move_to(
        &mut self,
        id: usize,
        position: EntryPosition,
    ) -> Result<(), SemanticEditError> {
        let placement = self.placement(&position)?;
        let entry = self.entry(id)?;
        let moved_headers: Vec<_> = entry
            .syntax()
            .descendants()
            .filter_map(crate::config::EntryHeader::cast)
            .filter_map(|header| self.id(node_start(header.syntax())))
            .collect();
        self.editor.move_entry(&entry, position)?;
        self.changed.extend(moved_headers);
        self.moved.insert(id);
        self.verify_placement(id, placement)
    }

    fn placement(&self, position: &EntryPosition) -> Result<Placement, SemanticEditError> {
        let entry_id = |entry: &Entry| {
            self.id(node_start(entry.header().syntax()))
                .ok_or(crate::config::EditError::StaleTarget)
        };
        let parent_id = |parent: &EntryParent| match parent {
            EntryParent::Config(_) => Ok(None),
            EntryParent::Entry(entry) => entry_id(entry).map(Some),
        };
        Ok(match position {
            EntryPosition::Before(anchor) => Placement::Before(entry_id(anchor)?),
            EntryPosition::After(anchor) => Placement::After(entry_id(anchor)?),
            EntryPosition::FirstChild(parent) => Placement::First(parent_id(parent)?),
            EntryPosition::LastChild(parent) => Placement::Last(parent_id(parent)?),
        })
    }

    fn verify_placement(&self, id: usize, placement: Placement) -> Result<(), SemanticEditError> {
        for view in self.views()? {
            let entry = self.entry_in(&view, id)?;
            let parent = entry.parent();
            let siblings: Vec<_> = if let Some(parent) = parent {
                parent.children().collect()
            } else {
                view.roots().collect()
            };
            let index = siblings
                .iter()
                .position(|row| row.index == entry.index)
                .expect("entry is its own sibling");
            let is_anchor = |row: &EntryRef<'_>, anchor| self.id(row.source_line()) == Some(anchor);
            let resolved_parent = parent.and_then(|parent| self.id(parent.source_line()));
            let matches = match placement {
                Placement::Before(anchor) => siblings
                    .get(index + 1)
                    .is_some_and(|row| is_anchor(row, anchor)),
                Placement::After(anchor) => index
                    .checked_sub(1)
                    .and_then(|index| siblings.get(index))
                    .is_some_and(|row| is_anchor(row, anchor)),
                Placement::First(parent) => resolved_parent == parent && index == 0,
                Placement::Last(parent) => resolved_parent == parent && index + 1 == siblings.len(),
            };
            if !matches {
                return Err(conflict(
                    [view.target],
                    "the authored placement has a different effective position",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn remove(&mut self, id: usize) -> Result<(), SemanticEditError> {
        let entry = self.entry(id)?;
        let span = indices(entry.syntax().text_range());
        let removed: Vec<_> = crate::config::parser::lines(&self.editor.source()[span.clone()])
            .filter_map(|line| self.id(span.start + line.offset))
            .collect();
        self.removed.extend(removed);
        self.editor.remove_entry(&entry)?;
        Ok(())
    }

    pub(crate) fn set_spec(
        &mut self,
        id: usize,
        spec: &EntrySpec,
    ) -> Result<(), SemanticEditError> {
        let (boot, initrds, command_line) = match spec.boot() {
            BootSpec::Linux(spec) => (
                BootPatch::Linux {
                    kernel: spec.kernel().clone(),
                },
                FieldPatch::Set(spec.initrds().to_vec()),
                spec.command_line(),
            ),
            BootSpec::EfiChainload(spec) => (
                BootPatch::EfiChainload {
                    image: spec.image().clone(),
                },
                FieldPatch::Clear,
                spec.command_line(),
            ),
            BootSpec::EfiBootEntry {
                description,
                fingerprint,
            } => {
                return self.set_firmware_entry(id, description, *fingerprint);
            }
        };
        self.patch(
            id,
            &EntryPatch {
                boot,
                initrds,
                command_line: command_line
                    .cloned()
                    .map_or(FieldPatch::Clear, FieldPatch::Set),
            },
        )?;
        if let BootSpec::EfiChainload(spec) = spec.boot() {
            let addon = spec.recovery_addon().map(ToString::to_string);
            self.set_scalar(
                Some(id),
                &["bootsmith_recovery_addon"],
                addon.as_deref(),
                same_file,
            )?;
        }
        Ok(())
    }

    fn set_firmware_entry(
        &mut self,
        id: usize,
        description: &str,
        fingerprint: super::Blake2bDigest,
    ) -> Result<(), SemanticEditError> {
        let mut replaces_chainload = false;
        for view in self.views()? {
            let entry = self.entry_in(&view, id)?;
            match entry.kind() {
                EntryKind::Unspecified | EntryKind::EfiBootEntry => {}
                EntryKind::EfiChainload => replaces_chainload = true,
                _ => {
                    return Err(conflict(
                        [view.target],
                        "a firmware option cannot replace a different boot protocol",
                    ));
                }
            }
        }
        if replaces_chainload {
            self.set_scalar(
                Some(id),
                &[
                    "path",
                    "image_path",
                    "kernel_cmdline",
                    "cmdline",
                    "bootsmith_recovery_addon",
                ],
                None,
                |a, b| a == b,
            )?;
        }
        self.set_scalar(Some(id), &["protocol"], Some("efi_boot_entry"), |a, b| {
            a == b
        })?;
        self.set_scalar(Some(id), &["entry"], Some(description), |a, b| a == b)?;
        self.set_scalar(
            Some(id),
            &["bootsmith_firmware"],
            Some(&fingerprint.to_string()),
            |a, b| a == b,
        )
    }

    pub(crate) fn patch(&mut self, id: usize, patch: &EntryPatch) -> Result<(), SemanticEditError> {
        let mut initrds = match &patch.initrds {
            FieldPatch::Keep => None,
            FieldPatch::Set(files) => Some(files.as_slice()),
            FieldPatch::Clear => Some(&[][..]),
        };
        let command = match &patch.command_line {
            FieldPatch::Keep => None,
            FieldPatch::Set(value) => Some(Some(value.as_str())),
            FieldPatch::Clear => Some(None),
        };
        let (boot, file) = match &patch.boot {
            BootPatch::Keep => (None, None),
            BootPatch::ReplaceFile(file) => (None, Some(file)),
            BootPatch::Linux { kernel } => (Some(EntryKind::Linux), Some(kernel)),
            BootPatch::EfiChainload { image } => {
                initrds = initrds.or(Some(&[]));
                (Some(EntryKind::EfiChainload), Some(image))
            }
        };
        if let Some(file) = file {
            validate_file(file)?;
        }
        if let Some(files) = initrds {
            for file in files {
                validate_file(file)?;
            }
        }

        let old_views = self.views()?;
        let old_offset = self
            .offset(id)
            .ok_or(crate::config::EditError::StaleTarget)?;
        let mut shared_file_key = None;
        let mut mode_changes = false;
        for view in &old_views {
            let entry = self.entry_in(view, id)?;
            let intended = boot.unwrap_or_else(|| entry.kind());
            mode_changes |= boot.is_some() && entry.kind() != intended;
            if !matches!(intended, EntryKind::Linux | EntryKind::EfiChainload) {
                if boot.is_some() || file.is_some() || initrds.is_some() {
                    return Err(conflict(
                        [view.target],
                        "this operation requires Linux or EFI chainload",
                    ));
                }
                if command.is_some()
                    && (entry.is_directory()
                        || matches!(
                            entry.kind(),
                            EntryKind::BiosChainload | EntryKind::EfiBootEntry
                        ))
                {
                    return Err(conflict(
                        [view.target],
                        "the protocol does not accept a command line",
                    ));
                }
            }
            if entry.is_directory() {
                return Err(conflict(
                    [view.target],
                    "a directory cannot be updated as a boot entry",
                ));
            }
            if intended == EntryKind::EfiChainload && initrds.is_some_and(|files| !files.is_empty())
            {
                return Err(conflict(
                    [view.target],
                    "EFI chainload does not accept initrds",
                ));
            }
            let alias = if intended == EntryKind::EfiChainload {
                "image_path"
            } else {
                "kernel_path"
            };
            if file.is_some()
                && shared_file_key
                    .replace(alias)
                    .is_some_and(|old| old != alias)
            {
                // A common path option works with both protocols. Specialized aliases
                // can be shadowed without changing their written values.
                shared_file_key = Some("path");
            }
        }

        if let Some(kind) = boot {
            let (protocol, unused) = if kind == EntryKind::Linux {
                ("linux", "image_path")
            } else {
                ("efi", "kernel_path")
            };
            self.set_scalar(Some(id), &["protocol"], Some(protocol), |a, b| {
                a == b || (b == "efi" && matches!(a, "uefi" | "efi_chainload"))
            })?;
            if mode_changes {
                self.set_scalar(Some(id), &[unused], None, |a, b| a == b)?;
                if old_views.iter().any(|view| {
                    view.entry_at_line(old_offset)
                        .is_some_and(|entry| entry.kind() == EntryKind::EfiBootEntry)
                }) {
                    self.set_scalar(Some(id), &["entry", "bootsmith_firmware"], None, |a, b| {
                        a == b
                    })?;
                }
            }
        }
        if let Some(file) = file {
            let alias = shared_file_key.expect("scope contains a target");
            let names: &[&str] = if alias == "path" {
                &["path"]
            } else {
                &["path", alias]
            };
            self.set_scalar(Some(id), names, Some(&file.to_string()), same_file)?;
        }
        if let Some(files) = initrds {
            self.set_repeated(
                id,
                "module_path",
                &files.iter().map(ToString::to_string).collect::<Vec<_>>(),
                same_file,
            )?;
        }
        if let Some(command) = command {
            self.set_scalar(Some(id), &["kernel_cmdline", "cmdline"], command, |a, b| {
                a == b
            })?;
        }

        for (old, view) in old_views.iter().zip(self.views()?) {
            let current = self.entry_in(&view, id)?;
            let previous = old
                .entry_at_line(old_offset)
                .expect("entry validated before editing");
            let mismatch = || {
                conflict(
                    [view.target],
                    "the requested boot fields cannot be represented in this target",
                )
            };
            if let Some(kind) = boot
                && current.kind() != kind
            {
                return Err(mismatch());
            }
            if let Some(file) = file {
                let found = if current.kind() == EntryKind::EfiChainload {
                    current.image()?
                } else {
                    current.kernel()?
                };
                if !found.is_some_and(|found| {
                    same_file(&found.value.uri().to_string(), &file.to_string())
                }) {
                    return Err(mismatch());
                }
            } else {
                let keys = if previous.kind() == EntryKind::EfiChainload {
                    &["path", "image_path"][..]
                } else {
                    &["path", "kernel_path"]
                };
                if effective(previous, keys) != effective(current, keys) {
                    return Err(mismatch());
                }
            }
            if let Some(files) = initrds {
                let actual = current.initrds().collect::<Result<Vec<_>, _>>()?;
                if actual.len() != files.len()
                    || !actual
                        .iter()
                        .zip(files)
                        .all(|(a, b)| same_file(&a.uri().to_string(), &b.to_string()))
                {
                    return Err(mismatch());
                }
            } else if previous
                .file_occurrences()
                .filter(|file| file.role() == FileRole::Initrd)
                .map(|file| file.option().expanded_value())
                .ne(current
                    .file_occurrences()
                    .filter(|file| file.role() == FileRole::Initrd)
                    .map(|file| file.option().expanded_value()))
            {
                return Err(mismatch());
            }
            if let Some(command) = command {
                if current.command_line()?.map(|value| value.value) != command {
                    return Err(mismatch());
                }
            } else if effective(previous, &["kernel_cmdline", "cmdline"])
                != effective(current, &["kernel_cmdline", "cmdline"])
            {
                return Err(mismatch());
            }
        }
        Ok(())
    }

    fn set_applicability(
        &mut self,
        id: usize,
        wanted: &BTreeSet<BootTarget>,
    ) -> Result<(), SemanticEditError> {
        let views = self.views()?;
        let mut available = BTreeSet::new();
        for view in &views {
            let entry = self.entry_in(view, id)?;
            if entry.is_directory() {
                return Err(conflict(
                    [view.target],
                    "a directory cannot have boot applicability",
                ));
            }
            if !(matches!(
                entry.kind(),
                EntryKind::EfiChainload | EntryKind::EfiBootEntry
            ) && view.target.firmware() == Firmware::Bios)
                && !(matches!(entry.kind(), EntryKind::BiosChainload)
                    && view.target.firmware() == Firmware::Uefi)
            {
                available.insert(view.target);
            }
        }
        let incompatible = || {
            conflict(
                self.scope.targets().iter().copied(),
                "entry applicability cannot be expressed for the configured targets",
            )
        };
        if wanted.is_empty() || !wanted.is_subset(&available) {
            return Err(incompatible());
        }
        let match_axis = |target: BootTarget, axis: fn(BootTarget) -> &'static str| {
            wanted.iter().any(|wanted| axis(*wanted) == axis(target))
        };
        type VisibilityAxis = (&'static str, fn(BootTarget) -> &'static str);
        let axes: [VisibilityAxis; 3] = [
            ("if_fw_type", |target| target.firmware().as_str()),
            ("if_arch", |target| target.cpu().as_str()),
            ("if_loader_arch", |target| target.loader().as_str()),
        ];
        if available
            .iter()
            .copied()
            .filter(|target| axes.iter().all(|(_, axis)| match_axis(*target, *axis)))
            .ne(wanted.iter().copied())
        {
            return Err(incompatible());
        }
        for (key, axis) in axes {
            let value = available
                .iter()
                .any(|target| !match_axis(*target, axis))
                .then(|| {
                    wanted
                        .iter()
                        .map(|target| axis(*target))
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect::<Vec<_>>()
                        .join(" ")
                });
            self.set_scalar(Some(id), &[key], value.as_deref(), |a, b| a == b)?;
        }
        for view in self.views()? {
            if self.entry_in(&view, id)?.visible()? != wanted.contains(&view.target) {
                return Err(incompatible());
            }
        }
        Ok(())
    }

    fn entry_in<'view>(
        &self,
        view: &'view SemanticConfig,
        id: usize,
    ) -> Result<EntryRef<'view>, SemanticEditError> {
        self.offset(id)
            .and_then(|offset| view.entry_at_line(offset))
            .ok_or_else(|| {
                conflict(
                    [view.target],
                    "the entry has no effective header in this target",
                )
            })
    }

    fn select<'view>(
        &self,
        view: &'view SemanticConfig,
        id: Option<usize>,
        keys: &[&str],
    ) -> Result<Vec<OptionOccurrence<'view>>, SemanticEditError> {
        let all: Vec<_> = if let Some(id) = id {
            self.entry_in(view, id)?.options().collect()
        } else {
            view.globals().collect()
        };
        Ok(all
            .into_iter()
            .filter(|option| {
                keys.iter()
                    .any(|key| option.key().eq_ignore_ascii_case(key))
            })
            .collect())
    }

    fn set_scalar(
        &mut self,
        id: Option<usize>,
        keys: &[&str],
        wanted: Option<&str>,
        equivalent: fn(&str, &str) -> bool,
    ) -> Result<(), SemanticEditError> {
        let views = self.views()?;
        let mut selected = BTreeMap::new();
        let mut missing = false;
        for view in &views {
            let options = self.select(view, id, keys)?;
            if let Some(wanted) = wanted {
                let first = keys.iter().find_map(|key| {
                    options
                        .iter()
                        .copied()
                        .find(|option| option.key().eq_ignore_ascii_case(key))
                });
                if let Some(option) = first {
                    if !option.text().is_ok_and(|text| equivalent(text, wanted)) {
                        selected.insert(self.option_id(option)?, option.origin());
                    }
                } else {
                    missing = true;
                }
            } else {
                for option in options {
                    selected.insert(self.option_id(option)?, option.origin());
                }
            }
        }
        for &line in selected.keys() {
            self.require_field_in_views(&views, id, line, keys)?;
        }
        for (line, origin) in selected {
            self.change_option(line, &origin, wanted)?;
        }
        if let Some(value) = wanted
            && missing
        {
            let key = if keys == ["kernel_cmdline", "cmdline"] {
                "cmdline"
            } else {
                keys[0]
            };
            self.insert_option(id, key, value)?;
        }
        Ok(())
    }

    fn set_repeated(
        &mut self,
        id: usize,
        key: &str,
        values: &[String],
        equivalent: fn(&str, &str) -> bool,
    ) -> Result<(), SemanticEditError> {
        let mut layout = None;
        let mut edits = BTreeMap::new();
        let views = self.views()?;
        for view in &views {
            let options = self.select(view, Some(id), &[key])?;
            let mut ids = Vec::new();
            for (index, option) in options.iter().copied().enumerate() {
                let line = self.editor.track_line(option.source_line());
                ids.push(line);
                let wanted = values.get(index).map(String::as_str);
                if wanted
                    .is_none_or(|value| !option.text().is_ok_and(|text| equivalent(text, value)))
                {
                    edits.insert(line, (option.origin(), wanted));
                }
            }
            if !values.is_empty() && layout.as_ref().is_some_and(|layout| *layout != ids) {
                return Err(conflict(
                    self.scope.targets().iter().copied(),
                    "the repeated field has different authored occurrences across targets",
                ));
            }
            layout = Some(ids);
        }
        for &line in edits.keys() {
            self.require_field_in_views(&views, Some(id), line, &[key])?;
        }
        for (line, (origin, value)) in edits {
            self.change_option(line, &origin, value)?;
        }
        for value in values.iter().skip(layout.map_or(0, |ids| ids.len())) {
            self.insert_option(Some(id), key, value)?;
        }
        Ok(())
    }

    fn option_id(&mut self, option: OptionOccurrence<'_>) -> Result<usize, SemanticEditError> {
        let origin = option.origin();
        self.option_at(option.source_line())
            .ok_or_else(|| source_error(origin))?;
        Ok(self.editor.track_line(option.source_line()))
    }

    fn require_field_in_views(
        &self,
        views: &[SemanticConfig],
        id: Option<usize>,
        line: usize,
        keys: &[&str],
    ) -> Result<(), SemanticEditError> {
        let offset = self
            .offset(line)
            .ok_or(crate::config::EditError::StaleTarget)?;
        for view in views {
            let allowed = self
                .select(view, id, keys)?
                .iter()
                .any(|option| option.source_line() == offset);
            if !allowed {
                return Err(conflict(
                    [view.target],
                    "one authored line supplies a different option in this target",
                ));
            }
        }
        Ok(())
    }

    fn option_at(&self, offset: usize) -> Option<OptionLine> {
        self.editor
            .config()
            .syntax()
            .descendants()
            .filter_map(OptionLine::cast)
            .find(|option| node_start(option.syntax()) == offset)
    }

    fn change_option(
        &mut self,
        line: usize,
        origin: &Origin,
        value: Option<&str>,
    ) -> Result<(), SemanticEditError> {
        let option = self
            .offset(line)
            .and_then(|offset| self.option_at(offset))
            .ok_or_else(|| source_error(origin.clone()))?;
        if let Some(value) = value {
            validate_literal(value)?;
            let old = option.value();
            let text = old.to_string();
            // The CST stores whitespace around the value separately. If an
            // empty option has no separator, keep its existing style.
            if text != value {
                self.editor.set_option_value(&option, value)?;
            }
            self.changed.insert(line);
        } else {
            self.editor.remove_line(&Line::Option(option))?;
            self.removed.insert(line);
        }
        Ok(())
    }

    fn insert_option(
        &mut self,
        id: Option<usize>,
        key: &str,
        value: &str,
    ) -> Result<(), SemanticEditError> {
        let parent = id.map_or_else(
            || Ok(EntryParent::Config(self.editor.config().clone())),
            |id| self.entry(id).map(Into::into),
        )?;
        // Keep a restored description next to its annotation even when the
        // entry already has protocol and file options.
        let annotation = if key == "comment"
            && let EntryParent::Entry(entry) = &parent
            && entry.options_named("comment").next().is_none()
        {
            entry.annotations().last()
        } else {
            None
        };
        let position = annotation.map_or_else(
            || LinePosition::LastIn(parent),
            |line| LinePosition::After(line.into()),
        );
        self.editor.insert_option(
            position,
            OptionName::new(key).expect("known literal key"),
            value,
        )?;
        Ok(())
    }

    pub(crate) fn finish(
        mut self,
        policy: &DefaultPolicy,
    ) -> Result<MenuEditResult, SemanticEditError> {
        let implicit_default_changed = self.preserve_default(policy)?;
        self.validate_unchanged()?;
        Ok(MenuEditResult {
            document: self.document().clone(),
            implicit_default_changed,
        })
    }

    fn preserve_default(
        &mut self,
        policy: &DefaultPolicy,
    ) -> Result<Vec<BootTarget>, SemanticEditError> {
        let mut wanted = Vec::new();
        for view in self.initial.iter() {
            wanted.push(match view.default_entry() {
                DefaultEntry::Absent => ExpectedDefault::Absent,
                DefaultEntry::Resolved { entry, .. } => {
                    ExpectedDefault::Entry(self.original_ids[&entry.source_line()])
                }
                DefaultEntry::Unresolved { value, origin, .. } => ExpectedDefault::Unresolved {
                    value: value.to_owned(),
                    line: self.original_ids[&usize::from(origin.line.start())],
                },
            });
        }
        match policy {
            DefaultPolicy::AllowChange => {}
            DefaultPolicy::Clear => {
                self.set_scalar(None, &["default_entry"], None, |a, b| a == b)?;
                if self
                    .views()?
                    .iter()
                    .any(|view| !matches!(view.default_entry(), DefaultEntry::Absent))
                {
                    return Err(conflict(
                        self.scope.targets().iter().copied(),
                        "could not clear the explicit default",
                    ));
                }
            }
            DefaultPolicy::Select(value) => {
                let text = value.to_string();
                validate_literal(&text)?;
                self.set_scalar(None, &["default_entry"], Some(&text), |a, b| a == b)?;
                for view in self.views()? {
                    if !matches!(view.default_entry(), DefaultEntry::Resolved { selector, .. } if selector.value == *value)
                    {
                        return Err(conflict(
                            [view.target],
                            "the explicit selector does not name a bootable entry",
                        ));
                    }
                }
            }
            DefaultPolicy::Preserve => {
                let views = self.views()?;
                if !views
                    .iter()
                    .zip(&wanted)
                    .all(|(view, expected)| self.default_matches(view, expected))
                {
                    let mut selectors = Vec::new();
                    for (view, expected) in views.iter().zip(&wanted) {
                        if let ExpectedDefault::Entry(id) = *expected {
                            let entry = self.entry_in(view, id).map_err(|error| {
                                if let Some(initial) =
                                    self.initial.iter().find(|v| v.target() == view.target())
                                    && let DefaultEntry::Resolved { selector, .. } =
                                        initial.default_entry()
                                {
                                    SemanticEditError::RemovedDefault(selector.value.to_string())
                                } else {
                                    error
                                }
                            })?;
                            if let Ok(path) = view.path_for(entry) {
                                selectors.push(path);
                            }
                            for (index, row) in view.visible_rows().enumerate() {
                                if row?.index == entry.index {
                                    selectors.push(DefaultEntrySelector::VisibleRow(
                                        (index + 1).try_into().expect("nonzero"),
                                    ));
                                    break;
                                }
                            }
                        }
                    }
                    let mut shared = None;
                    if wanted
                        .iter()
                        .all(|expected| matches!(expected, ExpectedDefault::Entry(_)))
                    {
                        for value in selectors {
                            let text = value.to_string();
                            if validate_literal(&text).is_err() {
                                continue;
                            }
                            let mut matches = true;
                            for (view, expected) in views.iter().zip(&wanted) {
                                let actual = view
                                    .select_entry(&value)?
                                    .and_then(|entry| self.id(entry.source_line()));
                                matches &= matches!(expected, ExpectedDefault::Entry(id) if Some(*id) == actual);
                            }
                            if matches {
                                shared = Some(text);
                                break;
                            }
                        }
                    }
                    let shared = shared.ok_or_else(|| {
                        conflict(
                            self.scope.targets().iter().copied(),
                            "no shared selector preserves the configured default",
                        )
                    })?;
                    self.set_scalar(None, &["default_entry"], Some(&shared), |a, b| a == b)?;
                    if !self
                        .views()?
                        .iter()
                        .zip(&wanted)
                        .all(|(view, expected)| self.default_matches(view, expected))
                    {
                        return Err(conflict(
                            self.scope.targets().iter().copied(),
                            "rewriting the selector changes the configured default",
                        ));
                    }
                }
            }
        }
        let mut changed = Vec::new();
        for (old, new) in self.initial.iter().zip(self.views()?) {
            if matches!(old.default_entry(), DefaultEntry::Absent)
                && matches!(new.default_entry(), DefaultEntry::Absent)
            {
                let before = old
                    .visible_rows()
                    .next()
                    .transpose()?
                    .map(|entry| self.original_ids[&entry.source_line()]);
                let after = new
                    .visible_rows()
                    .next()
                    .transpose()?
                    .and_then(|entry| self.id(entry.source_line()));
                if before != after || (after.is_none() && new.visible_rows().next().is_some()) {
                    changed.push(new.target);
                }
            }
        }
        Ok(changed)
    }

    fn default_matches(&self, view: &SemanticConfig, expected: &ExpectedDefault) -> bool {
        match (view.default_entry(), expected) {
            (DefaultEntry::Absent, ExpectedDefault::Absent) => true,
            (DefaultEntry::Resolved { entry, .. }, ExpectedDefault::Entry(id)) => {
                self.id(entry.source_line()) == Some(*id)
            }
            (
                DefaultEntry::Unresolved { value, origin, .. },
                ExpectedDefault::Unresolved { value: old, line },
            ) => value == old && self.id(origin.line.start().into()) == Some(*line),
            _ => false,
        }
    }

    fn validate_unchanged(&self) -> Result<(), SemanticEditError> {
        for (old, new) in self.initial.iter().zip(self.views()?) {
            let mismatch = || {
                conflict(
                    [new.target],
                    "the edit changes unrelated expanded content or entry boundaries",
                )
            };
            let by_source: HashMap<_, _> = new
                .lines
                .iter()
                .map(|line| (usize::from(line.source.start()), line))
                .collect();
            for before in &old.lines {
                let id = self.original_ids[&usize::from(before.source.start())];
                if self.removed.contains(&id) || self.changed.contains(&id) {
                    continue;
                }
                let after = self
                    .offset(id)
                    .and_then(|offset| by_source.get(&offset))
                    .ok_or_else(mismatch)?;
                if old.slice(before.output) != new.slice(after.output) {
                    return Err(mismatch());
                }
            }
            let original_entries: HashSet<_> = old
                .entries()
                .map(|entry| self.original_ids[&entry.source_line()])
                .collect();
            for entry in old.entries() {
                let id = self.original_ids[&entry.source_line()];
                if self.removed.contains(&id) {
                    continue;
                }
                let after = self.entry_in(&new, id)?;
                if !self.renamed.contains(&id) && after.title() != entry.title()
                    || after.expanded() != entry.expanded()
                {
                    return Err(mismatch());
                }
                let before_parent = entry
                    .parent()
                    .map(|parent| self.original_ids[&parent.source_line()]);
                let after_parent = after
                    .parent()
                    .and_then(|parent| self.id(parent.source_line()));
                if !self.moved.contains(&id) && before_parent != after_parent {
                    return Err(mismatch());
                }
                if !entry.is_directory()
                    && after.is_directory()
                    && entry.kind() != EntryKind::Unspecified
                {
                    return Err(mismatch());
                }
            }
            for entry in new.entries() {
                let id = self.id(entry.source_line()).ok_or_else(mismatch)?;
                if !self.inserted.contains(&id) && !original_entries.contains(&id) {
                    return Err(mismatch());
                }
            }
            let owners: HashMap<_, _> = new
                .globals()
                .chain(new.entries().flat_map(EntryRef::options))
                .map(|option| {
                    (
                        option.source_line(),
                        option
                            .entry()
                            .and_then(|entry| self.id(entry.source_line())),
                    )
                })
                .collect();
            for option in old
                .globals()
                .chain(old.entries().flat_map(EntryRef::options))
            {
                let id = self.original_ids[&option.source_line()];
                if self.removed.contains(&id) {
                    continue;
                }
                let owner = option
                    .entry()
                    .map(|entry| self.original_ids[&entry.source_line()]);
                if self.offset(id).and_then(|offset| owners.get(&offset)) != Some(&owner) {
                    return Err(mismatch());
                }
            }
            let original_diagnostics: BTreeSet<_> = old
                .diagnostics()
                .iter()
                .filter_map(|error| {
                    let line = *self
                        .original_ids
                        .get(&usize::from(error.origin.line.start()))?;
                    (!self.removed.contains(&line))
                        .then_some((line, format!("{:?}", error.diagnostic.kind)))
                })
                .collect();
            for error in new.diagnostics() {
                let id = self
                    .id(error.origin.line.start().into())
                    .ok_or_else(mismatch)?;
                if !original_diagnostics.contains(&(id, format!("{:?}", error.diagnostic.kind))) {
                    return Err(mismatch());
                }
            }
        }
        Ok(())
    }
}

fn formatted_option(option: OptionOccurrence<'_>) -> (&str, &str) {
    (option.key(), option.expanded_value())
}

enum ExpectedDefault {
    Absent,
    Entry(usize),
    Unresolved { value: String, line: usize },
}

#[derive(Clone, Copy)]
enum Placement {
    Before(usize),
    After(usize),
    First(Option<usize>),
    Last(Option<usize>),
}

fn node_start(node: &crate::config::SyntaxNode) -> usize {
    node.text_range().start().into()
}
fn source_error(origin: Origin) -> SemanticError {
    SemanticError {
        kind: SemanticErrorKind::AmbiguousSource,
        origin,
    }
}
fn effective<'a>(entry: EntryRef<'a>, keys: &[&str]) -> Option<&'a str> {
    entry.lookup(keys).map(OptionOccurrence::expanded_value)
}

fn same_file(a: &str, b: &str) -> bool {
    match (a.parse::<FileUri>(), b.parse::<FileUri>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Reorder or remove modules together with their arguments.
pub fn edit_modules(
    current: &Document,
    scope: &ValidationScope,
    command: ModuleEdit<'_>,
    default: &DefaultPolicy,
) -> Result<MenuEditResult, SemanticEditError> {
    let (module, destination) = match command {
        ModuleEdit::Remove(module) => (module, None),
        ModuleEdit::MoveBefore { module, before } => (module, Some(Some(before))),
        ModuleEdit::MoveToEnd(module) => (module, Some(None)),
    };
    let path = module.path();
    check_revision(current, path.0.view.revision)?;
    scope.require_target(path.target())?;
    let owner = path.option().entry().expect("module has an entry");
    if let Some(Some(before)) = destination {
        let other = before.path();
        check_revision(current, other.0.view.revision)?;
        scope.require_target(other.target())?;
        if other
            .option()
            .entry()
            .is_none_or(|entry| entry.source_line() != owner.source_line())
        {
            return Err(crate::config::EditError::InvalidPlacement.into());
        }
    }

    let mut transaction = Transaction::new(current, scope)?;
    let owner_id = transaction.handle(current, owner)?;
    let module_id = transaction
        .id(path.option().source_line())
        .ok_or_else(|| source_error(path.origin()))?;
    let anchor_id = destination
        .flatten()
        .and_then(|before| transaction.id(before.path().option().source_line()));
    let mut expected = Vec::new();
    let mut grouped: Option<Vec<(usize, Origin)>> = None;
    let views = transaction.views()?;
    for view in &views {
        let entry = transaction.entry_in(view, owner_id)?;
        let modules = collect_module_states(&transaction, entry);
        let from = modules
            .iter()
            .position(|state| state.path == Some(module_id))
            .ok_or_else(|| conflict([view.target], "the module is not effective in this target"))?;
        let file = entry.modules().nth(from).expect("known module").path();
        let group = module_group(&transaction, entry, file);
        if grouped.as_ref().is_some_and(|grouped| {
            grouped
                .iter()
                .map(|(id, _)| id)
                .ne(group.iter().map(|(id, _)| id))
        }) {
            return Err(conflict(
                scope.targets().iter().copied(),
                "targets disagree on which options belong to the module",
            ));
        }
        grouped = Some(group);
        let mut wanted = modules;
        if destination.is_none() {
            wanted.remove(from);
        } else if anchor_id != Some(module_id) {
            let item = wanted.remove(from);
            let to = if let Some(anchor) = anchor_id {
                wanted
                    .iter()
                    .position(|item| item.path == Some(anchor))
                    .ok_or_else(|| {
                        conflict(
                            [view.target],
                            "the destination module is not effective in this target",
                        )
                    })?
            } else {
                wanted.len()
            };
            wanted.insert(to, item);
        }
        expected.push(wanted);
    }

    let group = grouped.expect("nonempty scope");
    if destination.is_none() {
        for (line, origin) in group {
            transaction.change_option(line, &origin, None)?;
        }
    } else if anchor_id != Some(module_id) {
        for (line, origin) in group {
            let option = transaction
                .offset(line)
                .and_then(|offset| transaction.option_at(offset))
                .ok_or_else(|| source_error(origin))?;
            let position = if let Some(anchor) = anchor_id {
                let anchor = transaction
                    .offset(anchor)
                    .and_then(|offset| transaction.option_at(offset))
                    .ok_or(crate::config::EditError::StaleTarget)?;
                LinePosition::Before(Line::Option(anchor))
            } else {
                LinePosition::LastIn(transaction.entry(owner_id)?.into())
            };
            transaction
                .editor
                .move_line(&Line::Option(option), position)?;
        }
    }
    for (view, wanted) in transaction.views()?.iter().zip(expected) {
        if collect_module_states(&transaction, transaction.entry_in(view, owner_id)?) != wanted {
            return Err(conflict(
                [view.target],
                "the module edit changes a path or argument association",
            ));
        }
    }
    transaction.finish(default)
}

#[derive(Debug, PartialEq, Eq)]
struct ModuleState<'a> {
    path: Option<usize>,
    value: &'a str,
    argument: Option<(Option<usize>, &'a str)>,
}

fn collect_module_states<'view>(
    transaction: &Transaction<'_>,
    entry: EntryRef<'view>,
) -> Vec<ModuleState<'view>> {
    entry
        .modules()
        .map(|module| {
            let path = module.path().option();
            ModuleState {
                path: transaction.id(path.source_line()),
                value: path.expanded_value(),
                argument: module
                    .argument_occurrence()
                    .map(|arg| (transaction.id(arg.source_line()), arg.expanded_value())),
            }
        })
        .collect()
}

fn module_group(
    transaction: &Transaction<'_>,
    entry: EntryRef<'_>,
    path: FileOccurrence<'_>,
) -> Vec<(usize, Origin)> {
    let path = path.option();
    let mut group = vec![(
        transaction.id(path.source_line()).expect("tracked path"),
        path.origin(),
    )];
    if entry.kind() == EntryKind::Linux {
        return group;
    }
    for option in entry
        .options()
        .skip_while(|option| option.index <= path.index)
    {
        if option.key().eq_ignore_ascii_case("module_path") {
            break;
        }
        if option.key().eq_ignore_ascii_case("module_string")
            || (entry.kind() == EntryKind::Limine
                && option.key().eq_ignore_ascii_case("module_cmdline"))
        {
            group.push((
                transaction
                    .id(option.source_line())
                    .expect("tracked argument"),
                option.origin(),
            ));
        }
    }
    group
}
