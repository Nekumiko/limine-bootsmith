use std::{collections::HashMap, fmt::Write as _};

use anstyle::{AnsiColor, Style};
use limine_bootsmith::{
    config::semantic::*,
    deployment::{ArtifactResolver, DiskResolver, ResolveError},
    managed::{EntryMetadata, MachineId},
};
use serde_json::json;

use super::{
    Outcome,
    args::{ManagedId, Selection},
    output::{ResultOutput, SelectionError, json_path, terminal},
};

pub(super) fn select_path<'a>(
    view: &'a SemanticConfig,
    selector: &DefaultEntrySelector,
) -> Outcome<EntryRef<'a>> {
    Ok(view
        .lookup_entry(selector)?
        .ok_or_else(|| SelectionError::Missing(selector.to_string(), view.target()))?)
}

pub(super) fn select<'a>(
    view: &'a SemanticConfig,
    selector: Option<&DefaultEntrySelector>,
    id: Option<&ManagedId>,
) -> Outcome<EntryRef<'a>> {
    if let Some(selector) = selector {
        return select_path(view, selector);
    }
    let id = id.expect("selection is required");
    let matches: Vec<_> = view
        .entries()
        .filter(|&entry| {
            managed_id(entry).is_some_and(|candidate| candidate == (id.owner, id.entry.clone()))
        })
        .collect();
    let name = || format!("{}/{}", id.owner, id.entry);
    match matches.as_slice() {
        [entry] => Ok(*entry),
        [] => Err(SelectionError::Missing(name(), view.target()).into()),
        _ => Err(SelectionError::Ambiguous(name(), view.target()).into()),
    }
}

fn managed_id(entry: EntryRef<'_>) -> Option<(MachineId, String)> {
    let owner = EntryMetadata::read(entry.parent()?).ok()?.machine_id?;
    let metadata = EntryMetadata::read(entry).ok()?;
    let tag = match (metadata.kernel, metadata.kernel_tag) {
        (Some(key), _) => key.legacy_tag(),
        (None, Some(tag)) => tag.to_string(),
        _ => return None,
    };
    Some((owner, tag))
}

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
    let path = cli_path(view.path_for(entry).ok()?)?;
    let selector = path.parse().ok()?;
    let selected = view.lookup_entry(&selector).ok().flatten()?;
    (entry.origin() == selected.origin() && matches!(entry.visible(), Ok(true))).then_some(path)
}

fn cli_path(selector: DefaultEntrySelector) -> Option<String> {
    let mut path = selector.to_string();
    if path.starts_with('-') {
        path.insert(0, '\\');
        // Escaping a dash adds a byte to the selector's path length.
        path.parse::<DefaultEntrySelector>().ok()?;
    }
    Some(path)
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
    let default = match view.default_entry() {
        DefaultEntry::Resolved { selector, entry } => json!({
            "status": "resolved", "selector": selector.value.to_string(), "entry": entry_path(view, entry)
        }),
        DefaultEntry::Unresolved { value, .. } => {
            json!({"status": "unresolved", "selector": value})
        }
        _ => {
            let first = view.visible_rows().next().and_then(Result::ok);
            json!({"status": "implicit", "selector": first.and_then(|entry| entry_path(view, entry)),
                "title": first.map(EntryRef::title)})
        }
    };
    let heading = Style::new().fg_color(Some(AnsiColor::Cyan.into())).bold();
    let selected = default["entry"]
        .as_str()
        .or(default["selector"].as_str())
        .or(default["title"].as_str())
        .unwrap_or("none");
    writeln!(
        human,
        "{heading}Default{heading:#}  {} ({})",
        terminal(selected),
        default["status"].as_str().unwrap()
    )?;
    for (entry, selector) in view.entry_selectors() {
        let visibility = match entry.visible() {
            Ok(true) if invalid_kind(entry.kind()) => "invalid",
            Ok(true) => "visible",
            Ok(false) => "hidden",
            Err(_) => "invalid",
        };
        let selector = selector
            .filter(|_| visibility == "visible")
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
