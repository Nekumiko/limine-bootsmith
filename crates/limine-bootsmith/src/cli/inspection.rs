use std::{collections::HashMap, fmt::Write as _};

use anstyle::{AnsiColor, Style};
use limine_bootsmith_core::deployment::{ArtifactResolver, DiskResolver, ResolveError};

use limine_config::semantic::*;
use serde_json::json;

use super::{
    Outcome, Selection,
    output::{ResultOutput, json_path, terminal},
};

use limine_bootsmith_system::application::inspection::{managed_id, select};

fn invalid_kind(kind: EntryKind<'_>) -> bool {
    matches!(
        kind,
        EntryKind::Unsupported(_) | EntryKind::Unspecified | EntryKind::InvalidProtocol
    )
}

fn entry_path(view: &SemanticConfig, entry: EntryRef<'_>) -> Option<String> {
    if invalid_kind(entry.kind()) {
        return None;
    }
    let path = cli_path(&view.path_for(entry).ok()?)?;
    let selector = path.parse().ok()?;
    let selected = view.lookup_entry(&selector).ok().flatten()?;
    (entry.origin() == selected.origin() && matches!(entry.visible(), Ok(true))).then_some(path)
}

pub(super) fn cli_path(selector: &DefaultEntrySelector) -> Option<String> {
    let mut path = selector.to_string();
    if path.starts_with('-') {
        path.insert(0, '\\');
        // Escaping a dash adds a byte to the selector's path length.
        path.parse::<DefaultEntrySelector>().ok()?;
    }
    Some(path)
}

#[derive(serde::Serialize)]
pub(super) struct MenuDefault {
    status: &'static str,
    selector: Option<String>,
    entry: Option<String>,
    title: Option<String>,
    directory: bool,
    autoboot_disabled: bool,
    #[serde(skip)]
    pub(super) line: Option<limine_config::TextRange>,
}

impl MenuDefault {
    pub(super) fn read(view: &SemanticConfig) -> Self {
        let (status, selector, row) = match view.default_row() {
            DefaultEntry::Resolved { selector, entry } => {
                ("resolved", Some(selector.value.to_string()), Some(entry))
            }
            DefaultEntry::Unresolved { value, .. } => ("unresolved", Some(value.into()), None),
            DefaultEntry::Absent => match view.visible_rows().next().transpose() {
                Ok(first) => ("implicit", None, first),
                Err(_) => ("unresolved", None, None),
            },
            _ => ("unresolved", None, None),
        };
        let entry = row.and_then(|entry| entry_path(view, entry));
        Self {
            status,
            selector: selector.or_else(|| entry.clone()),
            entry,
            title: row.map(|entry| entry.title().into()),
            directory: row.is_some_and(EntryRef::is_directory),
            autoboot_disabled: view.autoboot_timeout() == Timeout::Disabled,
            line: row.map(|entry| entry.origin().line),
        }
    }

    pub(super) fn display(&self) -> String {
        let name = self
            .entry
            .as_ref()
            .or(self.selector.as_ref())
            .or(self.title.as_ref())
            .map_or("none", String::as_str);
        let mut text = format!("{} ({})", terminal(name), self.status);
        if self.directory {
            text.push_str(" · directory");
        }
        if self.autoboot_disabled {
            text.push_str(" · autoboot disabled");
        }
        text
    }
}

pub(super) fn inspect_list(view: &SemanticConfig) -> Outcome<ResultOutput> {
    let ids = view
        .entries()
        .filter_map(managed_id)
        .fold(HashMap::new(), |mut counts, id| {
            *counts.entry(id).or_insert(0_u32) += 1;
            counts
        });
    let mut human = String::new();
    let mut entries = Vec::new();
    let default = MenuDefault::read(view);
    let heading = Style::new().fg_color(Some(AnsiColor::Cyan.into())).bold();
    writeln!(human, "{heading}Default{heading:#}  {}", default.display())?;
    for (entry, selector) in view.entry_selectors() {
        let visibility = match entry.visible() {
            Ok(true) if invalid_kind(entry.kind()) => "invalid",
            Ok(true) => "visible",
            Ok(false) => "hidden",
            Err(_) => "invalid",
        };
        let selector = selector
            .filter(|_| visibility == "visible")
            .as_ref()
            .and_then(cli_path);
        let id = managed_id(entry)
            .filter(|id| ids.get(id) == Some(&1))
            .map(|(owner, entry)| format!("{owner}/{entry}"));
        let depth = std::iter::successors(entry.parent(), |entry| entry.parent()).count();
        let kind = kind(entry.kind());
        writeln!(
            human,
            "{}{}  [{}{}]{}",
            "  ".repeat(depth),
            terminal(entry.title()),
            kind,
            if visibility == "visible" {
                String::new()
            } else {
                format!(", {visibility}")
            },
            selector
                .as_ref()
                .map_or_else(String::new, |path| format!("  {}", terminal(path)))
        )?;
        entries.push(json!({"title": entry.title(), "depth": depth, "kind": kind, "visibility": visibility, "selector": selector, "id": id}));
    }
    let mut result = ResultOutput::new(
        human.trim_end(),
        json!({"target": view.target().to_string(), "default": default, "entries": entries}),
    );
    for diagnostic in view.diagnostics() {
        result.warnings.push(diagnostic.diagnostic.to_string());
    }
    Ok(result)
}

fn kind(kind: EntryKind<'_>) -> &'static str {
    match kind {
        EntryKind::Directory => "directory",
        EntryKind::Linux => "linux",
        EntryKind::EfiChainload => "efi",
        EntryKind::Limine => "limine",
        EntryKind::Multiboot1 => "multiboot1",
        EntryKind::Multiboot2 => "multiboot2",
        EntryKind::BiosChainload => "bios",
        EntryKind::EfiBootEntry => "efi-boot-entry",
        EntryKind::Unsupported(_) => "unsupported",
        EntryKind::InvalidProtocol => "invalid",
        _ => "unspecified",
    }
}

pub(super) fn inspect_entry(
    view: &SemanticConfig,
    selection: &Selection,
    resolver: Option<&DiskResolver>,
) -> Outcome<ResultOutput> {
    let entry = select(view, selection.entry.as_ref(), selection.id.as_ref())?;
    let mut human = format!("{}  [{}]\n", terminal(entry.title()), kind(entry.kind()));
    let mut files = Vec::new();
    for file in entry.file_occurrences() {
        let uri = file.option().expanded_value();
        let (status, digest) = match file.authored_digest()? {
            AuthoredDigest::Valid(digest) => ("present", Some(digest.to_string())),
            AuthoredDigest::Malformed { .. } => ("malformed", None),
            _ => ("missing", None),
        };
        let binding = resolver
            .map(|resolver| {
                resolver.bind(
                    view.target(),
                    file.checksum_target()
                        .map_err(|error| ResolveError(error.to_string()))?,
                )
            })
            .transpose()?;
        let path = binding
            .as_ref()
            .map(|binding| json_path(binding.host_path()))
            .transpose()?;
        let role = format!("{:?}", file.role());
        writeln!(human, "{role}  {} ({status} checksum)", terminal(uri))?;
        if let Some(path) = path {
            writeln!(human, "  {}", terminal(path))?;
        }
        files.push(json!({"role": role, "uri": uri, "checksum_status": status, "checksum": digest, "local_path": path}));
    }
    let mut command_line = None;
    let mut options = Vec::new();
    for option in entry
        .options()
        .filter(|option| option.status() == OptionStatus::Effective)
    {
        if ["cmdline", "kernel_cmdline"]
            .iter()
            .any(|key| option.key().eq_ignore_ascii_case(key))
        {
            command_line = Some(option.text()?);
        }
        options.push(json!({"key": option.key(), "value": option.expanded_value()}));
        if option.file().is_none() {
            writeln!(
                human,
                "{}  {}",
                terminal(option.key()),
                terminal(option.expanded_value())
            )?;
        }
    }
    Ok(ResultOutput::new(
        human.trim_end(),
        json!({
            "target": view.target().to_string(), "selector": entry_path(view, entry),
            "title": entry.title(), "kind": kind(entry.kind()), "command_line": command_line,
            "files": files, "options": options,
        }),
    ))
}
