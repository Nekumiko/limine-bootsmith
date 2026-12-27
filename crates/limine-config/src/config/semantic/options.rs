use super::{EntryKind, EntryRef, OptionOccurrence, OptionStatus, SemanticConfig};
use std::collections::HashMap;

const GLOBALS: &[&[&str]] = &[
    &["timeout"],
    &["default_entry"],
    &["term_font"],
    &["global_dtb"],
];

#[derive(Debug, Clone, Copy)]
pub(in crate::config) enum IgnoreReason {
    GlobalInEntry,
    EntryInGlobal,
    Protocol,
    UnboundModule,
}

#[derive(Debug, Clone, Copy)]
pub(in crate::config) enum OptionDisposition<'a> {
    Effective,
    Shadowed(OptionOccurrence<'a>),
    Ignored(IgnoreReason),
    Uninterpreted,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum StoredDisposition {
    Effective,
    Shadowed(usize),
    Ignored(IgnoreReason),
    Uninterpreted,
}

impl<'a> OptionOccurrence<'a> {
    pub(in crate::config) fn disposition(self) -> OptionDisposition<'a> {
        match self.record().disposition {
            StoredDisposition::Effective => OptionDisposition::Effective,
            StoredDisposition::Shadowed(index) => {
                OptionDisposition::Shadowed(Self { index, ..self })
            }
            StoredDisposition::Ignored(reason) => OptionDisposition::Ignored(reason),
            StoredDisposition::Uninterpreted => OptionDisposition::Uninterpreted,
        }
    }

    /// Report how the interpreter treats this occurrence.
    pub fn status(self) -> OptionStatus {
        match self.disposition() {
            OptionDisposition::Effective => OptionStatus::Effective,
            OptionDisposition::Shadowed(_) => OptionStatus::Shadowed,
            OptionDisposition::Ignored(_) => OptionStatus::Ignored,
            OptionDisposition::Uninterpreted => OptionStatus::Uninterpreted,
        }
    }
}

impl SemanticConfig {
    pub(super) fn index_option_dispositions(&mut self) {
        let mut dispositions = Vec::with_capacity(self.options.len());
        dispositions.extend(scope_dispositions(self.globals(), None));
        for entry in self.entries() {
            dispositions.extend(scope_dispositions(entry.options(), Some(entry)));
        }
        for (record, disposition) in self.options.iter_mut().zip(dispositions) {
            record.disposition = disposition;
        }
    }
}

// These groups cover scope and cardinality verified against Limine v12.11.3.
// Keys outside the catalog remain available to newer versions and extensions.
fn singleton_groups(entry: Option<EntryRef<'_>>) -> Vec<&'static [&'static str]> {
    let Some(entry) = entry else {
        return GLOBALS.to_vec();
    };
    let kind = entry.kind();
    let mut groups = vec![&["comment"][..]];
    if kind != EntryKind::Directory {
        groups.extend([
            &["protocol"][..],
            &["if_fw_type"],
            &["if_arch"],
            &["if_loader_arch"],
        ]);
    }
    if kind.kernel() {
        groups.push(&["path", "kernel_path"]);
    }
    if kind == EntryKind::EfiChainload {
        groups.push(&["path", "image_path"]);
    }
    if kind.kernel() || kind == EntryKind::EfiChainload {
        groups.push(&["kernel_cmdline", "cmdline"]);
    }
    if entry.can_use_device_tree() {
        groups.push(&["dtb_path"]);
    }
    match kind {
        EntryKind::EfiBootEntry => groups.push(&["entry"]),
        EntryKind::BiosChainload => groups.extend([
            &["drive"][..],
            &["partition"],
            &["gpt_guid", "gpt_uuid"],
            &["mbr_id"],
        ]),
        EntryKind::Limine => groups.push(&["randomise_hhdm_base", "randomize_hhdm_base"]),
        _ => {}
    }
    groups
}

fn scope_dispositions<'a>(
    options: impl Iterator<Item = OptionOccurrence<'a>> + Clone + 'a,
    entry: Option<EntryRef<'a>>,
) -> impl Iterator<Item = StoredDisposition> + 'a {
    let mut first = HashMap::new();
    for option in options.clone() {
        first
            .entry(option.key().to_ascii_lowercase())
            .or_insert(option.index);
    }
    let mut selected = HashMap::new();
    for names in singleton_groups(entry) {
        if let Some(&winner) = names.iter().find_map(|name| first.get(*name)) {
            selected.extend(names.iter().map(|&name| (name, winner)));
        }
    }
    let kind = entry.map(EntryRef::kind);
    let mut modules = entry.into_iter().flat_map(EntryRef::modules).peekable();
    let mut binding = None;
    options.map(move |option| {
        let lower = option.key().to_ascii_lowercase();
        let key = lower.as_str();
        if let Some(&winner) = selected.get(key) {
            return selected_option(option.index, winner);
        }
        if modules
            .peek()
            .is_some_and(|module| module.path().option().index == option.index)
        {
            binding = modules.next();
        }
        if option.file().is_some() {
            return StoredDisposition::Effective;
        }
        let Some(kind) = kind else {
            return if entry_only(key) {
                StoredDisposition::Ignored(IgnoreReason::EntryInGlobal)
            } else {
                StoredDisposition::Uninterpreted
            };
        };
        if key == "wallpaper" || GLOBALS.iter().any(|names| names.contains(&key)) {
            StoredDisposition::Ignored(IgnoreReason::GlobalInEntry)
        } else if module_argument(kind, key) {
            match binding.and_then(|module| module.argument_occurrence()) {
                Some(winner) => selected_option(option.index, winner.index),
                None => StoredDisposition::Ignored(IgnoreReason::UnboundModule),
            }
        } else if entry_only(key) {
            StoredDisposition::Ignored(IgnoreReason::Protocol)
        } else {
            StoredDisposition::Uninterpreted
        }
    })
}

fn selected_option(index: usize, winner: usize) -> StoredDisposition {
    if index == winner {
        StoredDisposition::Effective
    } else {
        StoredDisposition::Shadowed(winner)
    }
}

fn module_argument(kind: EntryKind<'_>, key: &str) -> bool {
    match kind {
        EntryKind::Limine => matches!(key, "module_string" | "module_cmdline"),
        EntryKind::Multiboot1 | EntryKind::Multiboot2 => key == "module_string",
        _ => false,
    }
}

fn entry_only(key: &str) -> bool {
    matches!(
        key,
        "protocol"
            | "if_fw_type"
            | "if_arch"
            | "if_loader_arch"
            | "cmdline"
            | "kernel_cmdline"
            | "path"
            | "kernel_path"
            | "module_path"
            | "image_path"
            | "module_string"
            | "module_cmdline"
            | "dtb_path"
            | "entry"
            | "drive"
            | "partition"
            | "gpt_guid"
            | "gpt_uuid"
            | "mbr_id"
            | "randomise_hhdm_base"
            | "randomize_hhdm_base"
    )
}
