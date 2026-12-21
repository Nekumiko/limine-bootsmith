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
