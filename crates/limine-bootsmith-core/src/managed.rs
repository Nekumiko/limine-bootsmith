//! Update managed kernel entries by their identity.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use thiserror::Error;

use crate::config::semantic::{
    BootTarget, DefaultPolicy, EditBatch, EntryAnchor, EntryKind, EntryPatch, EntryPlacement,
    EntryRef, EntrySpec, Origin, SemanticConfig, SemanticEditError, ValidationScope, ValueError,
    conflict,
};
use crate::config::{Document, EntryTitle, Revision};

const ENCODED_PREFIX: &str = "pkgbase-hex-";
const FALLBACK_SUFFIX: &str = "-fallback";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MachineId([u8; 16]);

impl FromStr for MachineId {
    type Err = ValueError;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0; 16];
        if text.len() != 32 || hex::decode_to_slice(text, &mut bytes).is_err() {
            return Err(ValueError::Invalid("machine ID"));
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for MachineId {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&hex::encode(self.0))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelId(String);

impl KernelId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn kernel_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

impl FromStr for KernelId {
    type Err = ValueError;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.is_empty()
            || text.len() + FALLBACK_SUFFIX.len() > 4000
            || !text.bytes().all(kernel_char)
        {
            return Err(ValueError::Invalid("kernel ID"));
        }
        Ok(Self(text.into()))
    }
}

impl fmt::Display for KernelId {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum BootVariant {
    Normal,
    Fallback,
}

impl fmt::Display for BootVariant {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Normal => "normal",
            Self::Fallback => "fallback",
        })
    }
}

impl FromStr for BootVariant {
    type Err = ValueError;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "normal" => Ok(Self::Normal),
            "fallback" => Ok(Self::Fallback),
            _ => Err(ValueError::Invalid("boot variant")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelKey {
    kernel: KernelId,
    variant: BootVariant,
    generator: Option<String>,
    legacy_id: bool,
}

impl KernelKey {
    pub fn new(kernel: KernelId, variant: BootVariant) -> Self {
        Self {
            kernel,
            variant,
            generator: None,
            legacy_id: false,
        }
    }
    pub fn kernel(&self) -> &KernelId {
        &self.kernel
    }
    pub fn variant(&self) -> BootVariant {
        self.variant
    }

    fn is_cachyos_recovery(&self) -> bool {
        self.kernel.as_str() == "cachyos-recovery"
            && self.variant == BootVariant::Normal
            && self.generator.is_none()
    }
    pub fn with_generator(mut self, generator: &str, legacy_id: bool) -> Result<Self, ValueError> {
        Self::validate_generator(generator)?;
        self.generator = Some(generator.into());
        self.legacy_id = legacy_id;
        Ok(self)
    }

    pub fn validate_generator(generator: &str) -> Result<(), ValueError> {
        if generator
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            && generator
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            Ok(())
        } else {
            Err(ValueError::Invalid("initramfs generator"))
        }
    }

    pub fn generator(&self) -> Option<&str> {
        self.generator.as_deref()
    }

    pub fn preserves_legacy_id(&self) -> bool {
        self.legacy_id
    }

    fn can_migrate(&self, legacy: &Self) -> bool {
        self.legacy_id
            && self.generator.is_some()
            && legacy.generator.is_none()
            && self.kernel == legacy.kernel
            && self.variant == legacy.variant
    }

    fn tag_for_kernel(&self, kernel: &str) -> String {
        match self.variant {
            BootVariant::Normal => kernel.to_owned(),
            BootVariant::Fallback => format!("{kernel}{FALLBACK_SUFFIX}"),
        }
    }

    pub fn legacy_tag(&self) -> String {
        if let Some(generator) = &self.generator
            && !self.legacy_id
        {
            return self.tag_for_kernel(&format!("{}.{}", self.kernel, generator));
        }
        self.tag_for_kernel(self.kernel.as_str())
    }

    fn legacy(tag: &KernelId) -> Self {
        if let Some(base) = tag
            .as_str()
            .strip_suffix(FALLBACK_SUFFIX)
            .filter(|base| !base.is_empty())
        {
            Self::new(KernelId(base.into()), BootVariant::Fallback)
        } else {
            Self::new(tag.clone(), BootVariant::Normal)
        }
    }

    fn needs_discriminator(&self) -> bool {
        self.generator.is_some()
            || self.kernel.as_str().starts_with(ENCODED_PREFIX)
            || (self.variant == BootVariant::Normal
                && self.kernel.as_str().ends_with(FALLBACK_SUFFIX))
    }

    fn metadata(&self) -> Result<String, ManagedError> {
        let tag = self.legacy_tag();
        let mut text = format!("kernel-id={tag}");
        if self.needs_discriminator() {
            text.push_str(&format!(
                " bootsmith-base={} bootsmith-variant={}",
                self.kernel, self.variant
            ));
        }
        if let Some(generator) = &self.generator {
            text.push_str(&format!(" bootsmith-generator={generator}"));
        }
        if legacy_value(&text, "kernel-id=", kernel_char) != Some(tag.as_str()) || text.len() > 4095
        {
            return Err(ValueError::Invalid("legacy kernel tag cannot be represented").into());
        }
        Ok(text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedGroup {
    machine: MachineId,
    title: String,
    priority: u32,
}

impl ManagedGroup {
    pub fn new(machine: MachineId, title: EntryTitle<'_>) -> Result<Self, ValueError> {
        if title.as_str().is_empty() || title.as_str().contains("${") {
            return Err(ValueError::InvalidLiteral);
        }
        Ok(Self {
            machine,
            title: title.as_str().into(),
            priority: 50,
        })
    }
    pub fn with_priority(mut self, priority: u32) -> Self {
        self.priority = priority;
        self
    }
    pub fn priority(&self) -> u32 {
        self.priority
    }
    pub fn machine(&self) -> MachineId {
        self.machine
    }
    pub fn title(&self) -> EntryTitle<'_> {
        EntryTitle::new(&self.title).expect("validated title")
    }
}

#[derive(Debug, Clone)]
pub struct ManagedEntry {
    group: ManagedGroup,
    key: KernelKey,
    spec: EntrySpec,
    targets: Option<BTreeSet<BootTarget>>,
    generated_title: bool,
}

impl ManagedEntry {
    pub fn new(group: ManagedGroup, key: KernelKey, spec: EntrySpec) -> Self {
        Self {
            group,
            key,
            spec,
            targets: None,
            generated_title: false,
        }
    }

    pub fn with_generated_title(mut self, enabled: bool) -> Self {
        self.generated_title = enabled;
        self
    }
    pub fn for_targets(mut self, targets: impl IntoIterator<Item = BootTarget>) -> Self {
        self.targets = Some(targets.into_iter().collect());
        self
    }
}

#[derive(Debug, Clone)]
enum Operation {
    Upsert(EntrySpec, Option<BTreeSet<BootTarget>>, bool),
    Patch(EntryPatch),
    Remove,
}

#[derive(Debug, Clone)]
struct Change {
    group: ManagedGroup,
    key: KernelKey,
    operation: Operation,
}

#[derive(Debug, Clone, Default)]
pub struct ManagedChanges {
    changes: Vec<Change>,
    installed: Vec<(MachineId, KernelKey)>,
}

impl ManagedChanges {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert(mut self, entry: ManagedEntry) -> Self {
        self.push_upsert(entry);
        self
    }

    pub fn push_upsert(&mut self, entry: ManagedEntry) {
        self.changes.push(Change {
            group: entry.group,
            key: entry.key,
            operation: Operation::Upsert(entry.spec, entry.targets, entry.generated_title),
        });
    }

    pub fn patch(mut self, group: ManagedGroup, key: KernelKey, patch: EntryPatch) -> Self {
        self.changes.push(Change {
            group,
            key,
            operation: Operation::Patch(patch),
        });
        self
    }

    pub fn remove(mut self, group: ManagedGroup, key: KernelKey) -> Self {
        self.push_remove(group, key);
        self
    }

    pub fn push_remove(&mut self, group: ManagedGroup, key: KernelKey) {
        self.changes.push(Change {
            group,
            key,
            operation: Operation::Remove,
        });
    }

    pub fn add_installed(&mut self, group: MachineId, key: KernelKey) {
        self.installed.push((group, key));
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdoptionPolicy {
    #[default]
    ExplicitIdentity,
    UniqueLegacyTitle,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ManagedOrder {
    #[default]
    Preserve,
    Priority,
    /// First matching pattern takes precedence. Ties are stable in priority order.
    BootOrder(Vec<String>),
    KernelOrder {
        first: Vec<KernelId>,
        standard: Vec<KernelId>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct MenuUpdatePolicy {
    pub adoption: AdoptionPolicy,
    pub ordering: ManagedOrder,
    pub default_entry: DefaultPolicy,
    pub group_order: Vec<String>,
    /// Order managed groups with no explicit rank by their authored priority.
    pub order_groups_by_priority: bool,
    /// Normalize formatting on managed headers and their authored options.
    pub format_entries: bool,
    /// Keep this managed group last unless its title appears in `group_order`.
    pub trailing_group: Option<MachineId>,
    pub generator_order: Vec<String>,
    pub kernel_generator_order: BTreeMap<KernelId, Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangeKind {
    Inserted,
    Updated,
    Removed,
    AlreadyCurrent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryChange {
    pub machine: MachineId,
    pub key: KernelKey,
    pub kind: ChangeKind,
}

#[derive(Debug, Clone, Default)]
pub struct MenuUpdateSummary {
    pub entries: Vec<EntryChange>,
    pub implicit_default_changed: Vec<BootTarget>,
}

#[derive(Debug)]
pub struct MenuUpdatePlan {
    revision: Revision,
    candidate: Document,
    summary: MenuUpdateSummary,
}

impl MenuUpdatePlan {
    pub fn summary(&self) -> &MenuUpdateSummary {
        &self.summary
    }
    pub fn apply(&self, current: &Document) -> Result<Document, ManagedError> {
        if current.revision() != self.revision {
            return Err(SemanticEditError::StaleRevision.into());
        }
        Ok(self.candidate.clone())
    }
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ManagedError {
    #[error("{0}")]
    Semantic(#[from] SemanticEditError),
    #[error(transparent)]
    Value(#[from] ValueError),
    #[error("machines {previous} and {requested} both claim the OS group at {origin:?}")]
    GroupClaim {
        previous: MachineId,
        requested: MachineId,
        origin: Origin,
    },
    #[error("duplicate requested ID {tag} in group {machine}")]
    Duplicate { machine: MachineId, tag: String },
    #[error("legacy tag {tag} collides in group {machine} at {origins:?}")]
    Collision {
        machine: MachineId,
        tag: String,
        origins: Vec<Origin>,
    },
    #[error("ambiguous {what} in {target} at {origins:?}")]
    Ambiguous {
        what: &'static str,
        target: BootTarget,
        origins: Vec<Origin>,
    },
    #[error("no managed entry {tag} in group {machine}")]
    Missing { machine: MachineId, tag: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryMetadata {
    pub machine_id: Option<MachineId>,
    pub kernel_tag: Option<KernelId>,
    pub kernel: Option<KernelKey>,
    pub order_priority: u32,
    discriminator: bool,
}

type MetadataField = (&'static str, fn(u8) -> bool);

impl EntryMetadata {
    pub fn read(entry: EntryRef<'_>) -> Result<Self, ManagedError> {
        let mut machine = None;
        let mut tag: Option<KernelId> = None;
        let mut base = None;
        let mut variant = None;
        let mut generator: Option<String> = None;
        let mut priority = None;
        let mut origins = Vec::new();
        let ambiguous = |origins| ManagedError::Ambiguous {
            what: "managed metadata",
            target: entry.target(),
            origins,
        };

        for option in entry
            .options()
            .filter(|option| option.key().eq_ignore_ascii_case("comment"))
        {
            let Ok(value) = option.text() else {
                if [
                    "machine-id=",
                    "kernel-id=",
                    "order-priority=",
                    "bootsmith-base=",
                    "bootsmith-variant=",
                    "bootsmith-generator=",
                ]
                .iter()
                .any(|key| option.expanded_value().to_ascii_lowercase().contains(key))
                {
                    return Err(ambiguous(vec![option.origin()]));
                }
                continue;
            };
            let lower = value.to_ascii_lowercase();
            let fields: [MetadataField; 6] = [
                ("machine-id=", |byte| byte.is_ascii_hexdigit()),
                ("kernel-id=", kernel_char),
                ("bootsmith-base=", kernel_char),
                ("bootsmith-variant=", kernel_char),
                ("bootsmith-generator=", kernel_char),
                ("order-priority=", |byte| byte.is_ascii_digit()),
            ];
            let has_metadata = fields.iter().any(|(key, _)| lower.contains(key));
            if has_metadata {
                origins.push(option.origin());
            }
            for (key, valid) in fields {
                for (offset, _) in lower.match_indices(key) {
                    let offset = offset + key.len();
                    let len = value[offset..]
                        .bytes()
                        .take_while(|byte| valid(*byte))
                        .count();
                    let text = &value[offset..offset + len];
                    let okay = match key {
                        "machine-id=" => merge(&mut machine, text.parse()),
                        "kernel-id=" => merge(&mut tag, text.parse()),
                        "bootsmith-base=" => merge(&mut base, text.parse()),
                        "bootsmith-variant=" => merge(&mut variant, text.parse()),
                        "bootsmith-generator=" => merge(&mut generator, Ok(text.into())),
                        _ => merge(
                            &mut priority,
                            text.parse::<u32>()
                                .map_err(|_| ValueError::Invalid("order priority")),
                        ),
                    };
                    if !okay {
                        return Err(ambiguous(origins));
                    }
                }
            }
        }

        let discriminator = base.is_some() || variant.is_some() || generator.is_some();
        let kernel = match (base, variant, &tag) {
            (Some(base), Some(variant), Some(tag)) => {
                let mut key = KernelKey::new(base, variant);
                if let Some(generator) = generator {
                    let legacy_id = key.legacy_tag() == tag.as_str();
                    key = key
                        .with_generator(&generator, legacy_id)
                        .map_err(|_| ambiguous(origins.clone()))?;
                }
                if key.legacy_tag() != tag.as_str() {
                    return Err(ambiguous(origins));
                }
                Some(key)
            }
            (None, None, tag) if generator.is_none() => tag.as_ref().map(KernelKey::legacy),
            _ => return Err(ambiguous(origins)),
        };
        Ok(Self {
            machine_id: machine,
            kernel_tag: tag,
            kernel,
            order_priority: priority.unwrap_or(50),
            discriminator,
        })
    }
}

fn merge<T: Eq>(slot: &mut Option<T>, value: Result<T, ValueError>) -> bool {
    let Ok(value) = value else {
        return false;
    };
    if slot.as_ref().is_some_and(|existing| existing != &value) {
        return false;
    }
    *slot = Some(value);
    true
}

fn legacy_value<'a>(input: &'a str, key: &str, allowed: impl Fn(u8) -> bool) -> Option<&'a str> {
    let offset = input.to_ascii_lowercase().find(key)? + key.len();
    let len = input[offset..]
        .bytes()
        .take_while(|byte| allowed(*byte))
        .count();
    (len > 0).then(|| &input[offset..offset + len])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Match {
    id: EntryAnchor,
    adopt: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Selection {
    group: Option<Match>,
    entries: Vec<Option<Match>>,
}

pub fn plan_menu_update(
    document: &Document,
    scope: &ValidationScope,
    updates: &ManagedChanges,
    policy: &MenuUpdatePolicy,
) -> Result<MenuUpdatePlan, ManagedError> {
    let installed = check_requests(updates)?;
    let mut transaction = EditBatch::new(document, scope)?;
    let views = transaction.views()?;
    let mut grouped: BTreeMap<MachineId, Vec<(usize, &Change)>> = BTreeMap::new();
    for (index, change) in updates.changes.iter().enumerate() {
        grouped
            .entry(change.group.machine)
            .or_default()
            .push((index, change));
    }
    let mut selections = BTreeMap::new();
    let mut owners = BTreeMap::new();
    for (machine, changes) in &grouped {
        let specs: Vec<_> = changes.iter().map(|(_, change)| *change).collect();
        let mut hits = None;
        for view in &views {
            let selection = select(
                &transaction,
                view,
                &specs,
                &installed[machine],
                policy.adoption,
            )?;
            if hits.as_ref().is_some_and(|hits| *hits != selection) {
                return Err(conflict(
                    scope.targets().iter().copied(),
                    "targets disagree on managed entry identity",
                )
                .into());
            }
            hits = Some(selection);
        }
        let selection = hits.expect("nonempty scope");
        if let Some(group) = selection.group
            && let Some(previous) = owners.insert(group.id, *machine)
        {
            let view = &views[0];
            return Err(ManagedError::GroupClaim {
                previous,
                requested: *machine,
                origin: transaction.effective_entry(view, group.id)?.origin(),
            });
        }
        selections.insert(*machine, selection);
    }

    let mut report: Vec<Option<EntryChange>> = vec![None; updates.changes.len()];
    let mut touched = Vec::new();
    for (machine, changes) in grouped {
        let selection = &selections[&machine];
        let group = &changes[0].1.group;
        let has_upsert = changes
            .iter()
            .any(|(_, change)| matches!(change.operation, Operation::Upsert(..)));
        let group_id = match selection.group {
            Some(matched) => {
                if matched.adopt && has_upsert {
                    stamp_group(&mut transaction, matched.id, group)?;
                }
                Some(matched.id)
            }
            None if has_upsert => {
                let position = group_position(&transaction, group)?;
                let id = transaction.insert(position, group.title(), true)?;
                stamp_group(&mut transaction, id, group)?;
                Some(id)
            }
            None => None,
        };

        // Removals precede inserts so a shared default is checked against the
        // final state and the original source entry identities remain available.
        let mut operations: Vec<_> = changes.into_iter().zip(&selection.entries).collect();
        operations.sort_by_key(|((_, change), _)| !matches!(change.operation, Operation::Remove));
        let can_remove_group = if let Some(group) = group_id
            && operations.iter().any(|((_, change), matched)| {
                matched.is_some() && matches!(change.operation, Operation::Remove)
            }) {
            group_metadata_only(&transaction.authored_entry(group)?, machine)
        } else {
            false
        };
        let mut removed_child = false;
        for ((index, change), matched) in operations {
            let before = transaction.document().to_string();
            let kind = match (&change.operation, matched) {
                (Operation::Remove, Some(matched)) => {
                    transaction.remove(matched.id)?;
                    removed_child = true;
                    ChangeKind::Removed
                }
                (Operation::Remove, None) => ChangeKind::AlreadyCurrent,
                (Operation::Upsert(spec, targets, generated_title), Some(matched)) => {
                    if matched.adopt {
                        transaction.add_comment(matched.id, &change.key.metadata()?)?;
                    }
                    transaction.set_spec(matched.id, spec)?;
                    if *generated_title
                        && transaction.views()?.iter().any(|view| {
                            transaction
                                .effective_entry(view, matched.id)
                                .is_ok_and(|entry| entry.title() != spec.title().as_str())
                        })
                    {
                        transaction.rename(matched.id, spec.title())?;
                    }
                    if let Some(targets) = targets {
                        transaction.set_applicability(matched.id, targets)?;
                    }
                    changed(&transaction, &before)
                }
                (Operation::Upsert(spec, targets, _), None) => {
                    let group = group_id.expect("upsert group");
                    let id = transaction.insert(
                        EntryPlacement::LastChild(group),
                        spec.title(),
                        false,
                    )?;
                    transaction.add_comment(id, &change.key.metadata()?)?;
                    transaction.set_spec(id, spec)?;
                    if let Some(targets) = targets {
                        transaction.set_applicability(id, targets)?;
                    }
                    ChangeKind::Inserted
                }
                (Operation::Patch(patch), Some(matched)) => {
                    if matched.adopt {
                        transaction.add_comment(matched.id, &change.key.metadata()?)?;
                    }
                    transaction.patch(matched.id, patch)?;
                    changed(&transaction, &before)
                }
                (Operation::Patch(_), None) => {
                    return Err(ManagedError::Missing {
                        machine,
                        tag: change.key.legacy_tag(),
                    });
                }
            };
            report[index] = Some(EntryChange {
                machine,
                key: change.key.clone(),
                kind,
            });
        }
        if let Some(group) = group_id {
            if removed_child && can_remove_group && removable_group(&transaction, group, machine)? {
                transaction.remove(group)?;
            } else {
                touched.extend(sort_group(&mut transaction, group, machine, policy)?);
            }
        }
    }

    if policy.format_entries {
        touched.extend(format_managed_entries(&mut transaction)?);
    }

    let trailing = policy
        .trailing_group
        .map(|machine| trailing_group_to_move(&transaction, machine, &policy.group_order))
        .transpose()?
        .flatten();
    let finish_ordered = |move_trailing, by_priority| {
        transaction.try_finish_with(&policy.default_entry, |batch| {
            if move_trailing && let Some((group, _)) = trailing {
                batch.move_to(group, EntryPlacement::LastRoot)?;
            }
            sort_roots(
                batch,
                &policy.group_order,
                by_priority,
                trailing.map(|(group, _)| group),
            )
        })
    };
    let with_trailing = trailing
        .filter(|(_, needs_move)| *needs_move)
        .and_then(|_| {
            if policy.order_groups_by_priority
                && let Some(candidate) = finish_ordered(true, true)
            {
                return Some(candidate);
            }
            finish_ordered(true, false)
        });
    let result = if let Some(candidate) = with_trailing.or_else(|| {
        if policy.order_groups_by_priority {
            finish_ordered(false, true)
        } else {
            None
        }
    }) {
        candidate
    } else {
        sort_roots(
            &mut transaction,
            &policy.group_order,
            false,
            trailing.map(|(group, _)| group),
        )?;
        transaction.finish(&policy.default_entry)?
    };
    let mut entries: Vec<_> = report
        .into_iter()
        .flatten()
        .map(|mut entry| {
            if entry.kind == ChangeKind::AlreadyCurrent
                && touched.contains(&(entry.machine, entry.key.clone()))
            {
                entry.kind = ChangeKind::Updated;
            }
            entry
        })
        .collect();
    for (machine, key) in touched {
        if !entries
            .iter()
            .any(|entry| entry.machine == machine && entry.key == key)
        {
            entries.push(EntryChange {
                machine,
                key,
                kind: ChangeKind::Updated,
            });
        }
    }
    Ok(MenuUpdatePlan {
        revision: document.revision(),
        candidate: result.document,
        summary: MenuUpdateSummary {
            entries,
            implicit_default_changed: result.implicit_default_changed,
        },
    })
}

fn removable_group(
    transaction: &EditBatch<'_>,
    anchor: EntryAnchor,
    machine: MachineId,
) -> Result<bool, ManagedError> {
    let authored = transaction.authored_entry(anchor)?;
    if authored.entries().next().is_some() {
        return Ok(false);
    }
    if !group_metadata_only(&authored, machine) {
        return Ok(false);
    }
    for view in transaction.views()? {
        let group = transaction.effective_entry(&view, anchor)?;
        if group.children().next().is_some()
            || EntryMetadata::read(group)?.machine_id != Some(machine)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn group_metadata_only(authored: &crate::config::Entry, machine: MachineId) -> bool {
    use crate::config::{Item, Line};
    if authored.header().to_string().contains("${") {
        return false;
    }
    let owner = format!("machine-id={machine}");
    let mut owned = false;
    for item in authored.items() {
        let option = match item {
            Item::Entry(_) | Item::Line(Line::Blank(_) | Line::Header(_)) => continue,
            Item::Line(Line::Option(option)) if option.has_name("comment") => option,
            _ => return false,
        };
        let value = option.value().text().to_string();
        for field in value.split_ascii_whitespace() {
            if field.eq_ignore_ascii_case(&owner) {
                owned = true;
            } else if field
                .to_ascii_lowercase()
                .strip_prefix("order-priority=")
                .is_none_or(|value| value.parse::<u32>().is_err())
            {
                return false;
            }
        }
        if value.trim().is_empty() {
            return false;
        }
    }
    owned
}

fn changed(transaction: &EditBatch<'_>, before: &str) -> ChangeKind {
    if transaction.document().to_string() == before {
        ChangeKind::AlreadyCurrent
    } else {
        ChangeKind::Updated
    }
}

fn check_requests(
    updates: &ManagedChanges,
) -> Result<BTreeMap<MachineId, BTreeMap<String, KernelKey>>, ManagedError> {
    let mut grouped = BTreeMap::<MachineId, BTreeMap<String, KernelKey>>::new();
    let mut requested = BTreeSet::new();
    let mut groups = BTreeMap::new();
    for change in &updates.changes {
        let machine = change.group.machine;
        let tag = change.key.legacy_tag();
        change.key.metadata()?;
        if !requested.insert((machine, &change.key)) {
            return Err(ManagedError::Duplicate { machine, tag });
        }
        if groups
            .insert(machine, &change.group)
            .is_some_and(|group| *group != change.group)
        {
            return Err(
                ValueError::Invalid("conflicting descriptions of the same managed group").into(),
            );
        }
    }
    for (machine, key) in updates
        .installed
        .iter()
        .map(|(machine, key)| (*machine, key))
        .chain(
            updates
                .changes
                .iter()
                .map(|change| (change.group.machine, &change.key)),
        )
    {
        let tag = key.legacy_tag();
        if grouped
            .entry(machine)
            .or_default()
            .insert(tag.clone(), key.clone())
            .is_some_and(|previous| previous != *key)
        {
            return Err(ManagedError::Collision {
                machine,
                tag,
                origins: Vec::new(),
            });
        }
    }
    Ok(grouped)
}

fn select(
    transaction: &EditBatch<'_>,
    view: &SemanticConfig,
    changes: &[&Change],
    expected_tags: &BTreeMap<String, KernelKey>,
    adoption: AdoptionPolicy,
) -> Result<Selection, ManagedError> {
    let group = &changes[0].group;
    let machine = group.machine;
    let roots = read_siblings(view.roots())?;
    let explicit: Vec<_> = roots
        .iter()
        .filter(|(_, meta)| meta.machine_id == Some(machine))
        .collect();
    let candidates: Vec<_> = if explicit.is_empty() && adoption == AdoptionPolicy::UniqueLegacyTitle
    {
        roots
            .iter()
            .filter(|(entry, _)| entry.title() == group.title)
            .collect()
    } else {
        explicit
    };
    let group_match = unique(view, "OS group", candidates.iter().map(|(entry, _)| *entry))?;
    let Some((group_entry, group_meta)) = candidates.first().copied() else {
        return Ok(Selection {
            group: None,
            entries: vec![None; changes.len()],
        });
    };
    if group_meta.machine_id.is_some_and(|id| id != machine)
        || group_meta.kernel.is_some()
        || (!group_entry.is_directory()
            && group_entry
                .protocol()
                .map_err(SemanticEditError::from)?
                .is_some())
    {
        return Err(ManagedError::Ambiguous {
            what: "OS group metadata",
            target: view.target(),
            origins: vec![group_entry.origin()],
        });
    }
    let mut existing = BTreeMap::<&str, Vec<(EntryRef<'_>, &EntryMetadata)>>::new();
    let children = read_siblings(group_entry.children())?;
    for (entry, meta) in &children {
        if let Some(tag) = &meta.kernel_tag {
            existing
                .entry(tag.as_str())
                .or_default()
                .push((*entry, meta));
        }
    }
    for (tag, entries) in &existing {
        let collision = entries.len() > 1
            || expected_tags.get(*tag).is_some_and(|key| {
                let meta = entries[0].1;
                !meta.kernel.as_ref().is_some_and(|existing| {
                    key.can_migrate(existing)
                        || (existing == key && (!key.needs_discriminator() || meta.discriminator))
                })
            });
        if collision {
            return Err(ManagedError::Collision {
                machine,
                tag: (*tag).into(),
                origins: entries.iter().map(|(entry, _)| entry.origin()).collect(),
            });
        }
    }

    let mut matches = Vec::new();
    let mut claimed = BTreeSet::new();
    for change in changes {
        let tag = change.key.legacy_tag();
        let tagged = existing.get(tag.as_str());
        let title = match &change.operation {
            Operation::Upsert(spec, ..) => spec.title().as_str(),
            _ => &tag,
        };
        let legacy: Vec<_> = if tagged.is_none()
            && adoption == AdoptionPolicy::UniqueLegacyTitle
            && !change.key.is_cachyos_recovery()
        {
            children
                .iter()
                .filter(|(entry, _)| entry.title() == title || entry.title() == tag)
                .collect()
        } else {
            Vec::new()
        };
        unique(
            view,
            "legacy entry title",
            legacy.iter().map(|(entry, _)| *entry),
        )?;
        let matched = tagged
            .and_then(|entries| entries.first().copied())
            .or_else(|| legacy.first().map(|(entry, meta)| (*entry, meta)));
        let mut hit = None;
        if let Some((entry, meta)) = matched {
            let id = entry_id(transaction, entry)?;
            if entry.is_directory()
                || meta.machine_id.is_some_and(|id| id != machine)
                || meta
                    .kernel
                    .as_ref()
                    .is_some_and(|key| *key != change.key && !change.key.can_migrate(key))
                || !claimed.insert(id)
            {
                return Err(ManagedError::Ambiguous {
                    what: "managed entry selection",
                    target: view.target(),
                    origins: vec![entry.origin()],
                });
            }
            hit = Some(Match {
                id,
                adopt: tagged.is_none()
                    || meta
                        .kernel
                        .as_ref()
                        .is_some_and(|key| change.key.can_migrate(key)),
            });
        }
        matches.push(hit);
    }
    let group_id = entry_id(transaction, group_match.expect("nonempty selection"))?;
    Ok(Selection {
        group: Some(Match {
            id: group_id,
            adopt: group_meta.machine_id.is_none(),
        }),
        entries: matches,
    })
}

fn entry_id(transaction: &EditBatch<'_>, entry: EntryRef<'_>) -> Result<EntryAnchor, ManagedError> {
    Ok(transaction.anchor(entry)?)
}

fn unique<'a>(
    view: &SemanticConfig,
    what: &'static str,
    entries: impl Iterator<Item = EntryRef<'a>>,
) -> Result<Option<EntryRef<'a>>, ManagedError> {
    let entries: Vec<_> = entries.collect();
    if entries.len() > 1 {
        return Err(ManagedError::Ambiguous {
            what,
            target: view.target(),
            origins: entries.iter().map(|entry| entry.origin()).collect(),
        });
    }
    Ok(entries.first().copied())
}

fn read_siblings<'a>(
    entries: impl Iterator<Item = EntryRef<'a>>,
) -> Result<Vec<(EntryRef<'a>, EntryMetadata)>, ManagedError> {
    entries
        .map(|entry| Ok((entry, EntryMetadata::read(entry)?)))
        .collect()
}

fn stamp_group(
    transaction: &mut EditBatch<'_>,
    id: EntryAnchor,
    group: &ManagedGroup,
) -> Result<(), ManagedError> {
    let views = transaction.views()?;
    let mut priority = String::new();
    if views.iter().all(|view| {
        transaction.effective_entry(view, id).is_ok_and(|entry| {
            !entry.options().any(|option| {
                option.key().eq_ignore_ascii_case("comment")
                    && option
                        .expanded_value()
                        .to_ascii_lowercase()
                        .contains("order-priority=")
            })
        })
    }) {
        priority = format!(" order-priority={}", group.priority);
    }
    transaction.add_comment(id, &format!("machine-id={}{priority}", group.machine))?;
    Ok(())
}

fn group_position(
    transaction: &EditBatch<'_>,
    group: &ManagedGroup,
) -> Result<EntryPlacement<EntryAnchor>, ManagedError> {
    let views = transaction.views()?;
    let mut slot = None;
    for view in &views {
        let before = read_siblings(view.roots())?
            .into_iter()
            .find(|(_, meta)| group.priority > meta.order_priority)
            .map(|(entry, _)| entry_id(transaction, entry))
            .transpose()?;
        if slot.is_some_and(|slot| slot != before) {
            return Err(conflict(
                views.iter().map(SemanticConfig::target),
                "targets disagree on OS group ordering",
            )
            .into());
        }
        slot = Some(before);
    }
    if let Some(Some(id)) = slot {
        Ok(EntryPlacement::Before(id))
    } else {
        Ok(EntryPlacement::LastRoot)
    }
}

fn sort_group(
    transaction: &mut EditBatch<'_>,
    group: EntryAnchor,
    machine: MachineId,
    policy: &MenuUpdatePolicy,
) -> Result<Vec<(MachineId, KernelKey)>, ManagedError> {
    let ordering = &policy.ordering;
    if *ordering == ManagedOrder::Preserve {
        return Ok(Vec::new());
    }
    let views = transaction.views()?;
    let mut chosen = None;
    for view in &views {
        let entry = transaction.effective_entry(view, group)?;
        let mut all = Vec::new();
        let mut managed = Vec::new();
        let mut recovery = None;
        let mut kernels = BTreeSet::new();
        for (child, meta) in read_siblings(entry.children())? {
            let id = entry_id(transaction, child)?;
            if let Some(key) = meta.kernel.as_ref().filter(|key| key.is_cachyos_recovery()) {
                recovery = Some((id, key.clone()));
                all.push((id, false));
                continue;
            }
            all.push((id, meta.kernel.is_some()));
            if child.kind() == EntryKind::Linux
                || (child.kind() == EntryKind::EfiChainload && meta.kernel.is_some())
            {
                kernels.insert(id);
            }
            if let (Some(key), Some(tag)) = (meta.kernel, meta.kernel_tag) {
                let rank = match ordering {
                    ManagedOrder::BootOrder(patterns) => patterns
                        .iter()
                        .position(|pattern| glob_match(pattern, tag.as_str()))
                        .unwrap_or(patterns.len()),
                    ManagedOrder::KernelOrder { first, .. } => first
                        .iter()
                        .position(|wanted| wanted == key.kernel())
                        .unwrap_or(first.len()),
                    _ => 0,
                };
                managed.push((rank, std::cmp::Reverse(meta.order_priority), id, key));
            }
        }
        if let ManagedOrder::KernelOrder { standard, .. } = ordering {
            let mut authored_generators = BTreeMap::<KernelId, Vec<String>>::new();
            for (_, _, _, key) in &managed {
                if let Some(generator) = key.generator() {
                    let generators = authored_generators.entry(key.kernel().clone()).or_default();
                    if !generators.iter().any(|name| name == generator) {
                        generators.push(generator.into());
                    }
                }
            }
            let generator_rank = |key: &KernelKey| {
                let order = policy
                    .kernel_generator_order
                    .get(key.kernel())
                    .unwrap_or(&policy.generator_order);
                // A failed or incomplete switch can leave a disabled build in
                // the menu. Preserve its generator order until it is retired.
                let order = authored_generators
                    .get(key.kernel())
                    .filter(|authored| {
                        !order.is_empty() && authored.iter().any(|name| !order.contains(name))
                    })
                    .unwrap_or(order);
                order
                    .iter()
                    .position(|name| key.generator() == Some(name.as_str()))
                    .unwrap_or(order.len())
            };
            managed.sort_by(|(rank_a, _, _, a), (rank_b, _, _, b)| {
                rank_a
                    .cmp(rank_b)
                    .then_with(|| {
                        kernel_rank(a.kernel(), standard).cmp(&kernel_rank(b.kernel(), standard))
                    })
                    .then_with(|| a.kernel().cmp(b.kernel()))
                    .then_with(|| generator_rank(a).cmp(&generator_rank(b)))
                    .then_with(|| a.generator().cmp(&b.generator()))
                    .then_with(|| a.variant().cmp(&b.variant()))
            });
        } else {
            managed.sort_by_key(|(rank, priority, _, _)| (*rank, *priority));
        }
        let mut managed = managed.into_iter();
        let mut sequence: Vec<_> = all
            .iter()
            .map(|(id, is_managed)| {
                if *is_managed {
                    let (_, _, sorted_id, key) = managed.next().expect("managed slot");
                    (sorted_id, Some(key))
                } else {
                    let key = recovery
                        .as_ref()
                        .filter(|(entry, _)| entry == id)
                        .map(|(_, key)| key.clone());
                    (*id, key)
                }
            })
            .collect();
        if let Some((recovery, _)) = recovery
            && let Some(index) = sequence.iter().position(|(id, _)| *id == recovery)
            && let Some(last_kernel) = sequence.iter().rposition(|(id, _)| kernels.contains(id))
            && index < last_kernel
        {
            sequence[index..=last_kernel].rotate_left(1);
        }
        if chosen
            .as_ref()
            .is_some_and(|(previous, _)| *previous != sequence)
        {
            return Err(conflict(
                views.iter().map(SemanticConfig::target),
                "targets disagree on managed entry ordering",
            )
            .into());
        }
        chosen = Some((
            sequence,
            all.into_iter().map(|(id, _)| id).collect::<Vec<_>>(),
        ));
    }

    let (sequence, mut old) = chosen.expect("nonempty scope");
    if sequence.iter().map(|(id, _)| id).eq(&old) {
        return Ok(Vec::new());
    }

    // Preflight semantic children against authored anchors before any move.
    if transaction.authored_children(group)? != old {
        for view in &views {
            for entry in transaction.effective_entry(view, group)?.children() {
                let anchor = transaction.anchor(entry)?;
                transaction.check_authored(anchor)?;
            }
        }
        return Err(conflict(
            views.iter().map(SemanticConfig::target),
            "the authored order does not represent the effective group",
        )
        .into());
    }
    let mut moved = Vec::new();
    for (index, (id, key)) in sequence.iter().enumerate() {
        if let Some(key) = key
            && old[index] != *id
        {
            moved.push((machine, key.clone()));
        }
        if old[index] != *id {
            let from = old.iter().position(|old| old == id).ok_or_else(|| {
                conflict(
                    views.iter().map(SemanticConfig::target),
                    "managed order lost an entry anchor",
                )
            })?;
            transaction.move_to(*id, EntryPlacement::Before(old[index]))?;
            old.remove(from);
            old.insert(index, *id);
        }
    }
    Ok(moved)
}

fn kernel_rank(kernel: &KernelId, standard: &[KernelId]) -> usize {
    if let Some(position) = standard.iter().position(|name| name == kernel) {
        return position;
    }
    let release_candidate = kernel
        .as_str()
        .split(['-', '_', '.'])
        .any(|part| part == "rc");
    if kernel.as_str() == "cachyos-recovery" {
        return standard.len() + 2;
    }
    standard.len() + usize::from(release_candidate)
}

fn format_managed_entries(
    transaction: &mut EditBatch<'_>,
) -> Result<Vec<(MachineId, KernelKey)>, ManagedError> {
    let views = transaction.views()?;
    let mut shared: Option<BTreeMap<EntryAnchor, Option<(MachineId, KernelKey)>>> = None;
    for view in &views {
        let mut owned = BTreeMap::new();
        for root in view.roots() {
            if let Some(machine) = EntryMetadata::read(root)?.machine_id {
                owned.insert(transaction.anchor(root)?, None);
                for child in root.children() {
                    if let Some(kernel) = EntryMetadata::read(child)?.kernel {
                        owned.insert(transaction.anchor(child)?, Some((machine, kernel)));
                    }
                }
            }
        }
        shared = Some(match shared {
            None => owned,
            Some(mut previous) => {
                previous.retain(|entry, owner| owned.get(entry) == Some(owner));
                previous
            }
        });
    }
    let owned = shared.expect("nonempty scope");
    let formatted = transaction.format_entries(owned.keys().copied())?;
    Ok(formatted
        .into_iter()
        .filter_map(|entry| owned[&entry].clone())
        .collect())
}

fn trailing_group_to_move(
    transaction: &EditBatch<'_>,
    machine: MachineId,
    order: &[String],
) -> Result<Option<(EntryAnchor, bool)>, ManagedError> {
    let views = transaction.views()?;
    let mut group = None;
    let mut needs_move = false;
    for view in &views {
        let entries = read_siblings(view.roots().filter(|root| root.is_directory()))?;
        let matching = unique(
            view,
            "managed group",
            entries
                .into_iter()
                .filter(|(_, meta)| meta.machine_id == Some(machine))
                .map(|(root, _)| root),
        )?
        .filter(|root| !order.iter().any(|name| name == root.title()));
        let anchor = matching.and_then(|root| transaction.anchor(root).ok());
        if group.is_some_and(|group| group != anchor) {
            return Ok(None);
        }
        group = Some(anchor);
        needs_move |= matching
            .is_some_and(|root| view.roots().last().map(EntryRef::origin) != Some(root.origin()));
    }
    Ok(group.flatten().map(|anchor| (anchor, needs_move)))
}

fn sort_roots(
    transaction: &mut EditBatch<'_>,
    order: &[String],
    by_priority: bool,
    trailing: Option<EntryAnchor>,
) -> Result<(), ManagedError> {
    if order.is_empty() && !by_priority {
        return Ok(());
    }
    let mut before = None;
    let mut after = None;
    let views = transaction.views()?;
    for view in &views {
        let roots = view
            .roots()
            .map(|root| {
                let id = transaction.anchor(root)?;
                let rank = order
                    .iter()
                    .position(|name| name == root.title())
                    .unwrap_or(order.len());
                let metadata = EntryMetadata::read(root)?;
                let sortable = Some(id) != trailing
                    && (metadata.machine_id.is_some()
                        || (rank < order.len() && root.kind() == EntryKind::Directory));
                let priority = if by_priority {
                    metadata.order_priority
                } else {
                    0
                };
                Ok((id, sortable, rank, std::cmp::Reverse(priority)))
            })
            .collect::<Result<Vec<_>, ManagedError>>()?;
        let current: Vec<_> = roots.iter().map(|(id, ..)| *id).collect();
        let mut groups: Vec<_> = roots.iter().filter(|(_, sortable, ..)| *sortable).collect();
        groups.sort_by_key(|(_, _, rank, priority)| (*rank, *priority));
        let mut groups = groups.into_iter();
        let wanted: Vec<_> = roots
            .iter()
            .map(|(id, sortable, ..)| {
                let id = if *sortable {
                    groups.next().expect("group slot").0
                } else {
                    *id
                };
                (id, *sortable)
            })
            .collect();
        if before.as_ref().is_some_and(|before| *before != current)
            || after.as_ref().is_some_and(|after| *after != wanted)
        {
            return Err(conflict(
                views.iter().map(SemanticConfig::target),
                "targets disagree on top-level group order",
            )
            .into());
        }
        before = Some(current);
        after = Some(wanted);
    }
    let mut current = before.expect("declared target");
    let mut next = None;
    // Place groups from right to left so adjacent unmanaged roots, including
    // the entries inside a settings block, never move independently.
    for (group, sortable) in after.expect("declared target").into_iter().rev() {
        if sortable {
            let index = current
                .iter()
                .position(|id| *id == group)
                .expect("known entry");
            if current.get(index + 1).copied() != next {
                let position = next.map_or(EntryPlacement::LastRoot, EntryPlacement::Before);
                transaction.move_to(group, position)?;
                current.remove(index);
                let destination = next.map_or(current.len(), |next| {
                    current
                        .iter()
                        .position(|id| *id == next)
                        .expect("known next entry")
                });
                current.insert(destination, group);
            }
        }
        next = Some(group);
    }
    Ok(())
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let mut reachable = vec![false; text.len() + 1];
    reachable[0] = true;
    for pattern in pattern.bytes() {
        if pattern == b'*' {
            for index in 1..reachable.len() {
                reachable[index] |= reachable[index - 1];
            }
        } else {
            for (index, byte) in text.bytes().enumerate().rev() {
                reachable[index + 1] = reachable[index] && (pattern == b'?' || pattern == byte);
            }
            reachable[0] = false;
        }
    }
    reachable[text.len()]
}
