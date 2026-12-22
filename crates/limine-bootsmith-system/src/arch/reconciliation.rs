use super::*;

pub(super) fn queued_removals(
    inventory: CompleteInventory<'_>,
    queue: &BTreeSet<Pkgbase>,
) -> Vec<Pkgbase> {
    let installed: BTreeSet<_> = inventory.installed().collect();
    queue
        .iter()
        .filter(|base| !installed.contains(*base))
        .cloned()
        .collect()
}

pub(super) fn snapshot_removals(
    inventory: CompleteInventory<'_>,
    previous: &BTreeMap<KernelId, BTreeSet<KernelKey>>,
) -> BTreeSet<KernelKey> {
    let installed: BTreeSet<_> = inventory.installed().map(Pkgbase::kernel_id).collect();
    previous
        .iter()
        .filter(|(id, _)| !installed.contains(id))
        .flat_map(|(_, keys)| keys.iter().cloned())
        .collect()
}

pub(super) fn retired_variants(
    previous: &BTreeSet<KernelKey>,
    rebuilt: &BTreeSet<KernelKey>,
    complete: bool,
) -> BTreeSet<KernelKey> {
    previous
        .difference(rebuilt)
        .filter(|old| complete || rebuilt.iter().any(|key| key.generator() == old.generator()))
        .cloned()
        .collect()
}

pub(crate) struct RemovalPlan {
    pub eligible: Vec<Pkgbase>,
    pub keys: Vec<KernelKey>,
    pub default: Option<String>,
}

impl KernelBuildPlan<'_> {
    pub(crate) fn removals(
        &self,
        queue: &BTreeSet<Pkgbase>,
        previous: &BTreeMap<KernelId, BTreeSet<KernelKey>>,
        current: &Document,
        context: DeploymentContext<'_>,
        policy: &mut DefaultPolicy,
    ) -> Result<RemovalPlan, UpdateError> {
        let eligible = self
            .inventory
            .complete()
            .map(|complete| queued_removals(complete, queue))
            .unwrap_or_default();
        let mut keys = Vec::new();
        for base in &eligible {
            let id = base.kernel_id();
            if self.track_generator {
                keys.extend(previous.get(&id).into_iter().flatten().cloned());
            } else {
                keys.extend(
                    [BootVariant::Normal, BootVariant::Fallback]
                        .map(|v| KernelKey::new(id.clone(), v)),
                );
            }
        }
        let mut default = None;
        if !keys.is_empty() && *policy == DefaultPolicy::Preserve {
            let mut affected = 0;
            for &target in context.scope.targets() {
                let view = current.semantic(target).map_err(io::Error::other)?;
                if let DefaultEntry::Resolved { entry, selector } = view.default_entry()
                    && let Some(group) = entry.parent()
                    && EntryMetadata::read(group)?.machine_id == Some(self.machine)
                    && EntryMetadata::read(entry)?
                        .kernel
                        .is_some_and(|key| keys.contains(&key))
                {
                    affected += 1;
                    default = Some(selector.value.to_string());
                }
            }
            if affected > 0 {
                if affected != context.scope.targets().len() {
                    return Err(io::Error::other("removing this default would change a valid selection on another target. Choose a shared default with update --select-default ENTRY").into());
                }
                // Do not let an ordinal selector silently transfer to a different row.
                *policy = DefaultPolicy::Clear;
            }
        }
        Ok(RemovalPlan {
            eligible,
            keys,
            default,
        })
    }
}

pub(crate) fn choose_replacement<'a>(
    menu: &Document,
    machine: MachineId,
    inventory: &KernelInventory,
    boot: &Path,
    config: &Path,
    context: DeploymentContext<'_>,
    artifacts: impl Iterator<Item = &'a StagedArtifact> + Clone,
) -> Result<
    Option<(
        Document,
        String,
        limine_bootsmith_core::deployment::DigestDependencies,
    )>,
    UpdateError,
> {
    let digests = limine_bootsmith_core::deployment::ManagedDigests::read(boot, config)?;
    let views = context
        .scope
        .targets()
        .iter()
        .map(|&target| menu.semantic(target).map_err(io::Error::other))
        .collect::<Result<Vec<_>, _>>()?;
    for group in views[0].roots() {
        if EntryMetadata::read(group)?.machine_id != Some(machine) {
            continue;
        }
        'candidate: for entry in group.children() {
            let Some(key) = EntryMetadata::read(entry)?.kernel else {
                continue;
            };
            if key.variant() != BootVariant::Normal
                || inventory
                    .kernels()
                    .filter(|k| k.pkgbase().kernel_id() == *key.kernel())
                    .count()
                    != 1
            {
                continue;
            }
            let Ok(path) = views[0].path_for(entry) else {
                continue;
            };
            let mut retained = Vec::new();
            for view in &views {
                let Some(other) = view.select_entry(&path).map_err(io::Error::other)? else {
                    continue 'candidate;
                };
                if EntryMetadata::read(other)?.kernel.as_ref() != Some(&key)
                    || other.origin().line != entry.origin().line
                    || !other.visible().map_err(io::Error::other)?
                    || !matches!(other.kind(), EntryKind::Linux | EntryKind::EfiChainload)
                    || !other
                        .file_occurrences()
                        .any(|file| matches!(file.role(), FileRole::Kernel | FileRole::EfiImage))
                    || verify_snapshot_entry(other, boot, context, artifacts.clone()).is_err()
                {
                    continue 'candidate;
                }
                for file in other.file_occurrences() {
                    let Ok(reference) = file.strict() else {
                        continue 'candidate;
                    };
                    let uri = reference.uri();
                    let Some(digest) = uri.digest() else {
                        continue 'candidate;
                    };
                    let locator = uri.checksum_target();
                    let Ok((_, volume, relative)) =
                        context.resolver.destination(view.target(), locator)
                    else {
                        continue 'candidate;
                    };
                    let primary = matches!(file.role(), FileRole::Kernel | FileRole::EfiImage);
                    if volume == boot
                        && let Some(asset) =
                            artifacts.clone().find(|a| a.relative_path() == relative)
                    {
                        if asset.digest() != digest
                            || (primary && !asset.matches_kernel(machine, &key, file.role()))
                        {
                            continue 'candidate;
                        }
                        continue;
                    }
                    let Ok(binding) = context.resolver.bind(view.target(), locator) else {
                        continue 'candidate;
                    };
                    if digests.check(binding.identity(), digest).is_err()
                        || (primary
                            && !digests.matches_kernel(
                                binding.identity(),
                                machine,
                                &key,
                                file.role(),
                            ))
                    {
                        continue 'candidate;
                    }
                    retained.push((
                        view.target(),
                        file.detach().map_err(io::Error::other)?,
                        binding,
                        digest,
                    ));
                }
            }
            let mut dependencies = limine_bootsmith_core::deployment::DigestDependencies::default();
            for (target, file, binding, digest) in retained {
                dependencies.retain_digest(target, file, binding, digest)?;
            }
            let label = path.to_string();
            let selected = set_default(menu, context.scope, &DefaultPolicy::Select(path))
                .map_err(io::Error::other)?;
            return Ok(Some((
                protect_default(selected.document)?,
                label,
                dependencies,
            )));
        }
    }
    Ok(None)
}
pub(crate) fn no_replacement(old: &str) -> io::Error {
    io::Error::other(format!(
        "the removed default {old} has no verified replacement. Choose a bootable entry from menu list and retry with limine-bootsmith update --select-default ENTRY"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    proptest! {
        #[test]
        fn retirement_requires_complete_selection_or_a_rebuilt_generator(
            rebuilt in prop::collection::btree_set(0..10u8,0..10),
            complete in any::<bool>()) {
            let key=|i| KernelKey::new("linux".parse().unwrap(), BootVariant::Normal)
                .with_generator(&format!("generator-{i}")).unwrap();
            let previous=(0..10).map(key).collect();
            let ready=rebuilt.into_iter().map(key).collect();
            let retired=retired_variants(&previous,&ready,complete);
            prop_assert!(retired.is_disjoint(&ready));
            prop_assert!(retired.is_subset(&previous));
            if !complete { prop_assert!(retired.is_empty()); }
            let all = retired_variants(&previous,&ready,true);
            prop_assert!(retired.is_subset(&all));
        }
    }
}
