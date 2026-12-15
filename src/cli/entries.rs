use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::Path;

use limine_bootsmith::{
    config::{
        Document, EntryTitle,
        semantic::{
            BootTarget, CommandLine, DefaultEntry, DefaultEntrySelector, DefaultPolicy, EditBatch,
            EfiChainloadSpec, EntryPlacement, EntryRef, EntrySpec, Firmware, LinuxSpec,
            ValidationScope, set_default,
        },
    },
    deployment::ConfiguredAssetRole,
};
use serde::Deserialize;

use super::{
    Outcome,
    assets::{AssetSource, BootFiles, NamedAssets, invalid, valid_name},
};

const BEGIN: &str = "# Begin Bootsmith settings entries";
const END: &str = "# End Bootsmith settings entries";
const DECLARATION: &str = "bootsmith-settings ";

#[derive(Default, Deserialize)]
#[serde(transparent)]
pub(super) struct Entries(BTreeMap<String, toml::Spanned<Declaration>>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
    title: Option<String>,
    kernel: Option<AssetSource>,
    efi: Option<AssetSource>,
    #[serde(default)]
    initrds: Vec<AssetSource>,
    cmdline: Option<String>,
    targets: Option<Vec<String>>,
}

impl Entries {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn absolutize(&mut self, directory: &Path) {
        for value in self.0.values_mut() {
            let entry = value.get_mut();
            for source in entry
                .kernel
                .iter_mut()
                .chain(&mut entry.efi)
                .chain(&mut entry.initrds)
            {
                source.absolutize(directory);
            }
        }
    }

    pub fn validate(&self, assets: &NamedAssets) -> Outcome<()> {
        for (id, value) in &self.0 {
            let entry = value.get_ref();
            let check = || -> Outcome<()> {
                if !valid_name(id) {
                    return Err(invalid(
                        "entry IDs may contain letters, digits, underscores, and hyphens",
                    )
                    .into());
                }
                if entry.kernel.is_some() == entry.efi.is_some()
                    || (entry.efi.is_some() && !entry.initrds.is_empty())
                {
                    return Err(
                        invalid("specify either kernel with optional initrds, or efi").into(),
                    );
                }
                EntryTitle::new(entry.title.as_deref().unwrap_or(id))?;
                if let Some(cmdline) = &entry.cmdline {
                    cmdline.parse::<CommandLine>()?;
                }
                entry.explicit_targets()?;
                for source in entry.kernel.iter().chain(&entry.efi).chain(&entry.initrds) {
                    source.resolve(assets)?;
                }
                Ok(())
            };
            check().map_err(|error| invalid(format!("entries.{id}: {error}")))?;
        }
        Ok(())
    }

    pub fn render(&self, files: &mut BootFiles<'_>, skip_unavailable: bool) -> Outcome<String> {
        if self.is_empty() {
            return Ok(String::new());
        }
        let empty = Document::parse("")?;
        let scope = files.context.scope;
        let mut batch = EditBatch::new(&empty, scope)?;
        let mut declarations: Vec<_> = self.0.iter().collect();
        declarations.sort_by_key(|(_, entry)| entry.span().start);
        for (id, entry) in declarations {
            let entry = entry.get_ref();
            let artifact_count = files.artifacts.len();
            let warning_count = files.warnings.len();
            let result = (|| -> Outcome<_> {
                let targets = entry.targets(scope)?;
                let cmdline = entry.cmdline.as_deref().map(str::parse).transpose()?;
                let spec = if let Some(kernel) = &entry.kernel {
                    let kernel = files.file(kernel, ConfiguredAssetRole::Kernel, &targets)?;
                    let initrds = entry
                        .initrds
                        .iter()
                        .map(|source| files.file(source, ConfiguredAssetRole::Initrd, &targets))
                        .collect::<Outcome<Vec<_>>>()?;
                    let mut spec = LinuxSpec::new(kernel).with_initrds(initrds);
                    if let Some(cmdline) = cmdline {
                        spec = spec.with_command_line(cmdline);
                    }
                    EntrySpec::new(EntryTitle::new(entry.title.as_deref().unwrap_or(id))?, spec)?
                } else {
                    let image = files.file(
                        entry.efi.as_ref().expect("validated EFI entry"),
                        ConfiguredAssetRole::Efi,
                        &targets,
                    )?;
                    let mut spec = EfiChainloadSpec::new(image);
                    if let Some(cmdline) = cmdline {
                        spec = spec.with_command_line(cmdline);
                    }
                    EntrySpec::new(EntryTitle::new(entry.title.as_deref().unwrap_or(id))?, spec)?
                };
                Ok((spec, targets))
            })();
            let (spec, targets) = match result {
                Ok(result) => result,
                Err(error) if skip_unavailable => {
                    files.artifacts.truncate(artifact_count);
                    files.warnings.truncate(warning_count);
                    files
                        .warnings
                        .push(format!("skipping entries.{id} during recovery: {error}"));
                    continue;
                }
                Err(error) => return Err(invalid(format!("entries.{id}: {error}")).into()),
            };
            let anchor = batch.insert(EntryPlacement::LastRoot, spec.title(), false)?;
            batch.set_spec(anchor, &spec)?;
            batch.set_applicability(anchor, &targets.into_iter().collect())?;
            batch.add_annotation(anchor, &format!("{DECLARATION}{id}"))?;
        }
        Ok(batch
            .finish(&DefaultPolicy::AllowChange)?
            .document
            .to_string())
    }
}

impl Declaration {
    fn explicit_targets(&self) -> Outcome<Option<BTreeSet<BootTarget>>> {
        let Some(values) = &self.targets else {
            return Ok(None);
        };
        let targets = values
            .iter()
            .map(|value| value.parse())
            .collect::<Result<BTreeSet<_>, _>>()?;
        if targets.is_empty() || targets.len() != values.len() {
            return Err(invalid("targets must be nonempty and distinct").into());
        }
        Ok(Some(targets))
    }

    fn targets(&self, scope: &ValidationScope) -> Outcome<Vec<BootTarget>> {
        let compatible: BTreeSet<_> = scope
            .targets()
            .iter()
            .copied()
            .filter(|target| self.efi.is_none() || target.firmware() == Firmware::Uefi)
            .collect();
        let targets = self
            .explicit_targets()?
            .unwrap_or_else(|| compatible.clone());
        if targets.is_empty() || !targets.is_subset(&compatible) {
            return Err(invalid("entry targets must be compatible with the deployment").into());
        }
        Ok(targets.into_iter().collect())
    }
}

fn section(source: &str) -> Outcome<Option<Range<usize>>> {
    let mut section = None;
    let mut start = None;
    let mut offset = 0;
    for line in source.split_inclusive('\n') {
        match line.trim_end_matches(['\r', '\n']) {
            BEGIN if section.is_none() && start.is_none() => start = Some(offset),
            END if start.is_some() => section = Some(start.take().unwrap()..offset + line.len()),
            BEGIN | END => return Err(invalid("invalid Bootsmith settings entry markers").into()),
            _ => {}
        }
        offset += line.len();
    }
    if start.is_some() {
        return Err(invalid("unterminated Bootsmith settings entries").into());
    }
    Ok(section)
}

pub(super) fn replace(document: &Document, body: &str) -> Outcome<Document> {
    let mut source = document.to_string();
    let existing = section(&source)?;
    if body.is_empty() && existing.is_none() {
        return Ok(document.clone());
    }
    let newline = if source.lines().next().is_some()
        && source
            .split_inclusive('\n')
            .next()
            .is_some_and(|line| line.ends_with("\r\n"))
    {
        "\r\n"
    } else {
        "\n"
    };
    let block = if body.is_empty() {
        String::new()
    } else {
        let body = body.trim_matches(['\r', '\n']).replace('\n', newline);
        format!("{BEGIN}{newline}{body}{newline}{END}{newline}")
    };
    if let Some(existing) = existing {
        source.replace_range(existing, &block);
    } else {
        if !source.is_empty() && !source.ends_with('\n') {
            source.push_str(newline);
        }
        source.push_str(&block);
    }
    Ok(Document::parse(&source)?)
}

pub(super) fn has_section(document: &Document) -> Outcome<bool> {
    Ok(section(&document.to_string())?.is_some())
}

pub(super) fn replace_with_default(
    document: &Document,
    body: &str,
    scope: &ValidationScope,
    policy: &DefaultPolicy,
    clear_unavailable: bool,
) -> Outcome<Document> {
    let updated = replace(document, body)?;
    if *policy != DefaultPolicy::Preserve {
        return Ok(updated);
    }
    let source = document.to_string();
    let replacement = updated.to_string();
    if source == replacement {
        return Ok(updated);
    }
    let old_section = section(&source)?;
    let new_section = section(&replacement)?;
    let views = scope
        .targets()
        .iter()
        .map(|&target| updated.semantic(target))
        .collect::<Result<Vec<_>, _>>()?;
    let mut wanted = Vec::new();
    let mut selectors = Vec::new();
    let mut changed = false;
    for view in &views {
        let before = document.semantic(view.target())?;
        let entry = match before.default_entry() {
            DefaultEntry::Resolved { entry, .. } => entry,
            DefaultEntry::Unresolved { .. } if clear_unavailable => {
                return Ok(set_default(&updated, scope, &DefaultPolicy::Clear)?.document);
            }
            _ => {
                wanted.push(None);
                continue;
            }
        };
        let start = usize::from(entry.origin().line.start());
        let selected = if old_section
            .as_ref()
            .is_some_and(|range| range.contains(&start))
        {
            // A declaration can move or change its title while retaining its ID.
            declaration_id(entry).and_then(|id| {
                let mut matches = view.entries().filter(|entry| {
                    new_section
                        .as_ref()
                        .is_some_and(|range| range.contains(&entry.origin().line.start().into()))
                        && declaration_id(*entry) == Some(id)
                });
                let matched = matches.next()?;
                matches.next().is_none().then_some(matched)
            })
        } else {
            // The authored lines outside the section survive byte-for-byte.
            let offset = match &old_section {
                Some(range) if start >= range.end => {
                    start - range.len() + new_section.as_ref().map_or(0, Range::len)
                }
                _ => start,
            };
            let ordinal = before
                .entries()
                .filter(|other| other.origin().line == entry.origin().line)
                .take_while(|other| other.origin().expanded != entry.origin().expanded)
                .count();
            view.entries()
                .filter(|entry| usize::from(entry.origin().line.start()) == offset)
                .nth(ordinal)
        };
        let Some(selected) = selected else {
            if clear_unavailable {
                return Ok(set_default(&updated, scope, &DefaultPolicy::Clear)?.document);
            }
            return Err(invalid(format!(
                "{}: replacing settings entries removes the configured default {:?}; select another default explicitly",
                view.target(), entry.title()
            ))
            .into());
        };
        if selected.is_directory() || !selected.visible()? {
            if clear_unavailable {
                return Ok(set_default(&updated, scope, &DefaultPolicy::Clear)?.document);
            }
            return Err(invalid(format!(
                "{}: the configured default {:?} would no longer be bootable",
                view.target(),
                entry.title()
            ))
            .into());
        }
        let origin = selected.origin().expanded;
        wanted.push(Some(origin));
        if !matches!(view.default_entry(), DefaultEntry::Resolved { entry, .. } if entry.origin().expanded == origin)
        {
            changed = true;
        }
        if let Ok(path) = view.path_for(selected) {
            selectors.push(path);
        }
        for (index, row) in view.visible_rows().enumerate() {
            if row?.origin().expanded == origin {
                selectors.push(DefaultEntrySelector::VisibleRow(
                    (index + 1).try_into().expect("nonzero row"),
                ));
                break;
            }
        }
    }
    if !changed {
        return Ok(updated);
    }
    for selector in selectors {
        if views.iter().zip(&wanted).all(|(view, expected)| {
            expected.is_some_and(|origin| {
                view.select_entry(&selector)
                    .is_ok_and(|entry| entry.is_some_and(|entry| entry.origin().expanded == origin))
            })
        }) {
            return Ok(set_default(&updated, scope, &DefaultPolicy::Select(selector))?.document);
        }
    }
    Err(invalid("no shared selector preserves the configured default across boot targets").into())
}

fn declaration_id(entry: EntryRef<'_>) -> Option<&str> {
    let mut ids = entry.annotations().filter_map(|annotation| {
        let name = annotation.value.strip_prefix(DECLARATION)?;
        (annotation.origin.literal.is_some() && valid_name(name)).then_some(name)
    });
    let id = ids.next()?;
    ids.next().is_none().then_some(id)
}

pub(super) fn require_manual<'a>(
    document: &Document,
    entry: EntryRef<'a>,
) -> Outcome<EntryRef<'a>> {
    if section(&document.to_string())?
        .is_some_and(|range| range.contains(&entry.origin().line.start().into()))
    {
        return Err(invalid("edit the entry under [entries] in settings.toml").into());
    }
    Ok(entry)
}

/// A root insertion can land before the trailing comment that closes the
/// settings section. Keep that insertion outside the unchanged declarations.
pub(super) fn protect_section(before: &Document, candidate: Document) -> Outcome<Document> {
    let before = before.to_string();
    let Some(previous) = section(&before)? else {
        return Ok(candidate);
    };
    let mut source = candidate.to_string();
    let current =
        section(&source)?.ok_or_else(|| invalid("the edit removed the settings entry markers"))?;
    let inner = |block: &str| {
        let start = block.find('\n').expect("section contains multiple lines") + 1;
        let end = block[..block.trim_end_matches(['\r', '\n']).len()]
            .rfind('\n')
            .expect("section contains an end line")
            + 1;
        start..end
    };
    let previous = &before[previous];
    let authored = previous[inner(previous)].trim_matches(['\r', '\n']);
    let block = &source[current.clone()];
    let body = inner(block);
    let Some((head, tail)) = block[body.clone()].split_once(authored) else {
        return Err(invalid("edit the entry under [entries] in settings.toml").into());
    };
    if head.trim().is_empty() && tail.trim().is_empty() {
        return Ok(candidate);
    }
    let line_end = if block[..body.start].ends_with("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let closing = &block[body.end..];
    let mut replacement = String::new();
    if !head.trim().is_empty() {
        replacement.push_str(head);
        if !head.ends_with('\n') {
            replacement.push_str(line_end);
        }
    }
    replacement.push_str(&block[..body.start]);
    replacement.push_str(authored);
    replacement.push_str(line_end);
    replacement.push_str(closing);
    if !tail.trim().is_empty() {
        if !closing.ends_with('\n') {
            replacement.push_str(line_end);
        }
        replacement.push_str(tail.trim_start_matches(['\r', '\n']));
    }
    source.replace_range(current, &replacement);
    Ok(Document::parse(&source)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_skips_an_unavailable_declaration_without_staging_its_files() {
        use crate::cli::settings::Settings;
        use limine_bootsmith::deployment::{DeploymentContext, DiskResolver};
        use std::fs;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let boot = root.join("boot");
        fs::create_dir(&boot).unwrap();
        let unused = root.join("unused");
        let kernel = root.join("kernel");
        fs::write(&unused, b"unused kernel").unwrap();
        fs::write(&kernel, b"valid kernel").unwrap();
        let settings: Settings = toml::from_str(&format!(
            "boot = {boot:?}\nconfig = {:?}\n\
             [entries.unavailable]\nkernel = {unused:?}\ninitrds = [{:?}]\n\
             [entries.available]\nkernel = {kernel:?}\n",
            boot.join("limine.conf"),
            root.join("missing"),
        ))
        .unwrap();
        let scope = ValidationScope::Single("UEFI/x86-64/x86-64".parse().unwrap());
        let resolver = DiskResolver::new();
        let context = DeploymentContext {
            scope: &scope,
            resolver: &resolver,
        };
        let mut files = BootFiles::new(
            settings.asset_location(&scope, None),
            context,
            &settings.assets,
        );
        let menu = settings.entries.render(&mut files, true).unwrap();

        assert!(menu.contains("/available"));
        assert!(!menu.contains("/unavailable"));
        assert_eq!(files.artifacts.len(), 1);
        assert_eq!(files.artifacts[0].source(), kernel);
        assert_eq!(files.warnings.len(), 1);
        assert!(files.warnings[0].contains("skipping entries.unavailable"));
    }

    #[test]
    fn removing_declarations_preserves_a_default_outside_the_section() {
        let current = Document::parse(concat!(
            "default_entry: 2\n",
            "# Begin Bootsmith settings entries\n",
            "/Declared\nprotocol: linux\npath: boot():/configured\n",
            "#@bootsmith-settings declared\n",
            "# End Bootsmith settings entries\n",
            "/Manual\nprotocol: linux\npath: boot():/manual\n",
        ))
        .unwrap();
        let target = "UEFI/x86-64/x86-64".parse().unwrap();
        let scope = ValidationScope::Single(target);
        let next =
            replace_with_default(&current, "", &scope, &DefaultPolicy::Preserve, false).unwrap();
        let view = next.semantic(target).unwrap();
        assert!(
            matches!(view.default_entry(), DefaultEntry::Resolved { entry, .. } if entry.title() == "Manual")
        );
        assert!(!next.to_string().contains("/Declared"));
    }
}
