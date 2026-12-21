use super::{Outcome, args::ManagedId};
use limine_bootsmith_core::managed::{EntryMetadata, MachineId};
use limine_config::semantic::*;
#[derive(Debug, thiserror::Error)]
pub enum SelectionError {
    #[error("no entry matches {0} in {1}")]
    Missing(String, limine_config::semantic::BootTarget),
    #[error("more than one authored entry matches {0} in {1}")]
    Ambiguous(String, limine_config::semantic::BootTarget),
}

pub fn select_path<'a>(
    view: &'a SemanticConfig,
    selector: &DefaultEntrySelector,
) -> Outcome<EntryRef<'a>> {
    Ok(view
        .lookup_entry(selector)?
        .ok_or_else(|| SelectionError::Missing(selector.to_string(), view.target()))?)
}

pub fn select<'a>(
    view: &'a SemanticConfig,
    selector: Option<&DefaultEntrySelector>,
    id: Option<&ManagedId>,
) -> Outcome<EntryRef<'a>> {
    if let Some(selector) = selector {
        return select_path(view, selector);
    }
    let id = id.ok_or("selection is required")?;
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

pub fn managed_id(entry: EntryRef<'_>) -> Option<(MachineId, String)> {
    let owner = EntryMetadata::read(entry.parent()?).ok()?.machine_id?;
    let metadata = EntryMetadata::read(entry).ok()?;
    let tag = metadata.kernel?.menu_id();
    Some((owner, tag))
}
