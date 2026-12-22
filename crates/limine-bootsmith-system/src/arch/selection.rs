use super::*;
use limine_config::semantic::ValidationScope;

/// Shared, side-effect-free decisions for a kernel and all its variants.
pub struct BuildUnit<'a> {
    pub kernel: &'a InstalledKernel,
    pub generators: Vec<String>,
    pub variants: Vec<BootVariant>,
    pub duplicate: bool,
}

pub struct KernelBuildPlan<'a> {
    pub units: Vec<BuildUnit<'a>>,
    pub(super) inventory: &'a KernelInventory,
    request: &'a RebuildRequest,
    pub(super) machine: MachineId,
    snapshot: bool,
    pub(super) track_generator: bool,
}

impl<'a> KernelBuildPlan<'a> {
    pub fn has_builds(&self) -> bool {
        self.units.iter().any(|u| !u.duplicate)
    }

    /// Check existing ownership before planning changes to generator identities.
    pub fn check_menu(
        &mut self,
        current: &Document,
        scope: &ValidationScope,
        unavailable: &BTreeSet<String>,
    ) -> Result<BTreeMap<KernelId, BTreeSet<KernelKey>>, UpdateError> {
        let mut previous = BTreeMap::<KernelId, BTreeSet<KernelKey>>::new();
        if self.track_generator || self.snapshot {
            for &target in scope.targets() {
                let view = current.semantic(target).map_err(io::Error::other)?;
                for root in view.roots() {
                    if EntryMetadata::read(root)?.machine_id != Some(self.machine) {
                        continue;
                    }
                    for entry in root.children() {
                        if let Some(key) = EntryMetadata::read(entry)?.kernel
                            && (!self.snapshot || snapshot_kernel(&key, entry.kind()))
                        {
                            previous
                                .entry(key.kernel().clone())
                                .or_default()
                                .insert(key);
                        }
                    }
                }
            }
        }

        if !unavailable.is_empty() {
            self.units.retain(|unit| {
                previous
                    .get(&unit.kernel.base.kernel_id())
                    .into_iter()
                    .flatten()
                    .all(|key| {
                        key.generator()
                            .is_none_or(|name| unit.generators.iter().any(|g| g == name))
                    })
            });
        }
        if self.track_generator {
            for unit in &self.units {
                for key in previous
                    .get(&unit.kernel.base.kernel_id())
                    .into_iter()
                    .flatten()
                {
                    if key.generator().is_none() {
                        return Err(io::Error::other(format!(
                            "managed entry for {} lacks generator metadata. Review the menu before running reset",
                            key.kernel()
                        )).into());
                    }
                }
            }
        }
        Ok(previous)
    }

    pub fn new(
        inventory: &'a KernelInventory,
        request: &'a RebuildRequest,
        options: &UpdateOptions,
        scope: &ValidationScope,
        defaults: &[&str],
    ) -> Result<Self, UpdateError> {
        let mut counts = BTreeMap::new();
        for kernel in inventory.kernels() {
            *counts.entry(kernel.pkgbase()).or_insert(0usize) += 1;
        }
        // An unknown base could collide with any of the selected identities.
        for issue in inventory.issues() {
            let Some(base) = &issue.base else {
                return Err(UpdateError::IncompleteInventory(issue.to_string()));
            };
            *counts.entry(base).or_default() += 1;
        }
        let mut units = Vec::new();
        for kernel in inventory.kernels().filter(|k| request.selects(k)) {
            let configured = options.generator_order(kernel.pkgbase());
            let generators = if configured.is_empty() {
                defaults.iter().map(|name| (*name).to_owned()).collect()
            } else {
                configured.to_vec()
            };
            units.push(BuildUnit {
                kernel,
                generators,
                variants: options.variants(kernel.pkgbase()).collect(),
                duplicate: counts[kernel.pkgbase()] > 1,
            });
        }
        if !units.is_empty() {
            options.validate_build_scope(scope)?;
        }
        Ok(Self {
            units,
            inventory,
            request,
            machine: options.group.machine(),
            snapshot: matches!(request, RebuildRequest::Snapshot),
            track_generator: options.track_generator || defaults.len() > 1,
        })
    }

    /// Reconciliation needs inventory-wide evidence whenever a removal is queued,
    /// even if only one kernel was selected for rebuilding.
    pub fn discovery_issues(&self, queued: &BTreeSet<Pkgbase>) -> Vec<DiscoveryIssue> {
        self.inventory
            .issues()
            .iter()
            .filter(|issue| match self.request {
                RebuildRequest::Kernels(versions) if queued.is_empty() => {
                    issue
                        .version
                        .as_ref()
                        .is_some_and(|version| versions.contains(version))
                        || self
                            .units
                            .iter()
                            .any(|unit| issue.base.as_ref() == Some(unit.kernel.pkgbase()))
                }
                _ => true,
            })
            .cloned()
            .collect()
    }

    pub fn require_unique(&self) -> Result<(), UpdateError> {
        if self.units.iter().any(|unit| unit.duplicate) {
            return Err(UpdateError::DuplicatePkgbase);
        }
        Ok(())
    }
}
