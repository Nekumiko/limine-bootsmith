use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::disk::identity;
use super::enrollment::{BACKUPS, RollbackRecord};
use super::publish::{
    CleanupReport, DurablePublication, LockedConfig, PublishError, PublishObserver, PublishStep,
    StagedArtifact, deployment_paths, observe, sync_directory, write_atomic,
};
use super::volume::{MountedRoot, descriptor_path};
use super::{DeploymentContext, ReferenceCoverage, RetainedConfig, enrolled_digest};
use crate::config::semantic::Blake2bDigest;
use crate::managed::MachineId;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionPolicy {
    /// Reserve this capacity after publication's peak staging requirement.
    pub minimum_free_bytes: u64,
    /// Number of inactive backups to keep in addition to the active generation.
    pub keep_previous: usize,
    /// The caller has enumerated every retained config using these artifacts.
    pub complete_inventory: bool,
    pub pinned_backups: Vec<PathBuf>,
    pub additional_configs: Vec<PathBuf>,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self::new(64 * 1024 * 1024, 2)
    }
}

impl RetentionPolicy {
    pub fn new(minimum_free_bytes: u64, keep_previous: usize) -> Self {
        Self {
            minimum_free_bytes,
            keep_previous,
            complete_inventory: false,
            pinned_backups: Vec::new(),
            additional_configs: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), PublishError> {
        if self.minimum_free_bytes == 0 || self.keep_previous == 0 {
            return Err(PublishError::Configuration(
                "retention requires positive free-space and rollback budgets".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AssetInventory {
    assets: BTreeMap<String, String>,
}

impl AssetInventory {
    pub(super) fn digest(&self, relative: &str) -> Option<Blake2bDigest> {
        self.assets.get(relative)?.parse().ok()
    }

    pub(super) fn read(volume: &MountedRoot, directory: &Path) -> Result<Self, PublishError> {
        let path = directory.join(".limine-bootsmith.assets.toml");
        match volume.text(&path) {
            Ok(text) => toml::from_str(&text).map_err(|error| {
                PublishError::Configuration(format!("invalid managed asset inventory: {error}"))
            }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn track(&mut self, artifacts: &[StagedArtifact]) -> bool {
        let mut changed = false;
        for artifact in artifacts {
            let path = artifact.relative_path().to_string_lossy();
            let digest = artifact.digest().to_string();
            if self.assets.get(path.as_ref()) != Some(&digest) {
                self.assets.insert(path.into_owned(), digest);
                changed = true;
            }
        }
        changed
    }

    pub(super) fn size(&self) -> Result<u64, PublishError> {
        Ok(toml::to_string(self).map_err(io::Error::other)?.len() as u64)
    }

    pub(super) fn write(
        &self,
        lock: &LockedConfig,
        observer: &mut impl PublishObserver,
    ) -> Result<(), PublishError> {
        let path = lock.directory.join(".limine-bootsmith.assets.toml");
        let text = toml::to_string(self).map_err(io::Error::other)?;
        write_atomic(
            &lock.volume,
            &path,
            text.as_bytes(),
            None,
            [
                PublishStep::JournalStaged,
                PublishStep::JournalNamed,
                PublishStep::InventorySynced,
            ],
            observer,
        )
    }
}

/// A generation is eligible only inside the managed namespace and with its
/// role, extension, owner, and full digest encoded in the expected shape.
fn valid_asset(relative: &Path, digest: Blake2bDigest) -> bool {
    if relative
        .components()
        .any(|part| !matches!(part, Component::Normal(_)))
    {
        return false;
    }
    if let Ok(rest) = relative.strip_prefix("EFI/Bootsmith/Media") {
        let parts: Vec<_> = rest.iter().filter_map(|part| part.to_str()).collect();
        return match parts.as_slice() {
            [file] | [_, file] => {
                (parts.len() == 1 || parts[0].parse::<Blake2bDigest>().is_ok())
                    && ["bmp", "png", "jpg", "qoi", "font"]
                        .iter()
                        .any(|extension| *file == format!("{digest}.{extension}"))
            }
            _ => false,
        };
    }
    if relative.starts_with("EFI/Bootsmith/Files") {
        return super::ConfiguredAssetRole::matches_path(relative, digest);
    }
    let Some(rest) = relative.strip_prefix("EFI/Bootsmith/Assets").ok() else {
        return false;
    };
    let parts: Vec<_> = rest.iter().filter_map(|part| part.to_str()).collect();
    let [owner, key, file] = parts.as_slice() else {
        return false;
    };
    owner.parse::<MachineId>().is_ok()
        && key.parse::<Blake2bDigest>().is_ok()
        && [
            ("kernel", "bin"),
            ("initramfs", "img"),
            ("uki", "efi"),
            ("early", "img"),
        ]
        .into_iter()
        .any(|(role, extension)| *file == format!("{role}-{digest}.{extension}"))
}

#[derive(Debug, Default)]
pub struct PruneReport {
    pub retired_pairs: Vec<PathBuf>,
    pub assets: CleanupReport,
    pub stale_records: Vec<PathBuf>,
    pub blockers: Vec<String>,
}

impl DurablePublication<'_> {
    pub fn prune(
        mut self,
        context: DeploymentContext<'_>,
        policy: &RetentionPolicy,
        observer: &mut impl PublishObserver,
    ) -> Result<Self, PublishError> {
        self.prune_in_place(context, policy, observer)?;
        Ok(self)
    }

    /// Keep the publication report available even if retention cleanup fails.
    pub fn prune_in_place(
        &mut self,
        context: DeploymentContext<'_>,
        policy: &RetentionPolicy,
        observer: &mut impl PublishObserver,
    ) -> Result<(), PublishError> {
        // The retention proof handles backup rotation independently of the
        // inventory requirement for shared assets.
        self.report.retention = Some(self.lock.prune(context, policy, false, observer)?);
        Ok(())
    }
}

type BackupAge = (Option<u64>, std::time::SystemTime);
const ORDER: &str = ".order.toml";

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BackupOrder {
    generations: BTreeMap<String, u64>,
}

impl BackupOrder {
    fn read(volume: &MountedRoot, store: &Path) -> Result<Self, PublishError> {
        match volume.text(&store.join(ORDER)) {
            Ok(text) => {
                let order: Self = toml::from_str(&text).map_err(|error| {
                    PublishError::Configuration(format!("invalid backup order: {error}"))
                })?;
                if order.generations.keys().any(|name| !backup_key(name)) {
                    return Err(PublishError::Configuration(
                        "invalid backup name in backup order".into(),
                    ));
                }
                Ok(order)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
    }

    fn write(
        &self,
        volume: &MountedRoot,
        store: &Path,
        observer: &mut impl PublishObserver,
    ) -> Result<(), PublishError> {
        let text = toml::to_string(self).map_err(io::Error::other)?;
        write_atomic(
            volume,
            &store.join(ORDER),
            text.as_bytes(),
            None,
            [
                PublishStep::BackupOrderStaged,
                PublishStep::BackupOrderNamed,
                PublishStep::BackupOrderSynced,
            ],
            observer,
        )
    }
}

pub(super) fn backup_directories(
    volume: &MountedRoot,
    parent: &Path,
) -> Result<Vec<(BackupAge, PathBuf)>, PublishError> {
    let store = parent.join(BACKUPS);
    let handle = match volume.directory(&store) {
        Ok(handle) => handle,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let order = BackupOrder::read(volume, &store)?;
    let mut directories = Vec::new();
    for entry in fs::read_dir(descriptor_path(&handle))? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            let path = store.join(entry.file_name());
            let rank = entry
                .file_name()
                .to_str()
                .and_then(|name| order.generations.get(name))
                .copied();
            let time = volume.directory(&path)?.metadata()?.modified()?;
            directories.push(((rank, time), path));
        }
    }
    directories.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    Ok(directories)
}

pub(super) fn plain_backup_path(parent: &Path, bytes: &[u8]) -> PathBuf {
    let digest = super::hash_bytes(bytes).to_string();
    parent
        .join(BACKUPS)
        .join(format!("plain-{}", &digest[..32]))
}

impl LockedConfig {
    pub(super) fn backup_directories(&self) -> Result<Vec<(BackupAge, PathBuf)>, PublishError> {
        backup_directories(&self.volume, &self.directory)
    }

    pub(super) fn remember_backup(
        &self,
        directory: &Path,
        observer: &mut impl PublishObserver,
    ) -> Result<(), PublishError> {
        let store = directory.parent().expect("backup store");
        let name = directory
            .file_name()
            .and_then(|name| name.to_str())
            .expect("backup name");
        let mut order = BackupOrder::read(&self.volume, store)?;
        let newest = order.generations.values().max().copied();
        if newest.is_some() && order.generations.get(name).copied() == newest {
            return Ok(());
        }
        let next = newest.unwrap_or(0).checked_add(1).ok_or_else(|| {
            PublishError::Configuration("backup order has reached its limit".into())
        })?;
        order.generations.insert(name.into(), next);
        order.write(&self.volume, store, observer)
    }

    pub(super) fn store_plain_backup(
        &self,
        bytes: &[u8],
        observer: &mut impl PublishObserver,
    ) -> Result<PathBuf, PublishError> {
        let directory = plain_backup_path(&self.directory, bytes);
        let store = directory.parent().expect("backup store");
        let path = directory.join("limine.conf");
        super::publish::create_directories(&self.volume, store, observer)?;
        match self.volume.directory(&directory) {
            Ok(_) => {
                if self.volume.read(&path)? != bytes {
                    return Err(PublishError::Collision(path));
                }
                self.volume.file(&path)?.sync_all()?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let parent = self.volume.directory(store)?;
                let temp = tempfile::Builder::new()
                    .prefix(".staging-")
                    .tempdir_in(descriptor_path(&parent))?;
                let staging = store.join(temp.path().file_name().expect("staging directory name"));
                write_atomic(
                    &self.volume,
                    &staging.join("limine.conf"),
                    bytes,
                    self.config_permissions()?,
                    super::publish::rollback_steps(),
                    observer,
                )?;
                self.volume.rename_noreplace(&staging, &directory)?;
                let _ = temp.keep();
            }
            Err(error) => return Err(error.into()),
        }
        sync_directory(&self.volume, store, PublishStep::RollbackSynced, observer)?;
        self.remember_backup(&directory, observer)?;
        Ok(path)
    }

    /// Rebuilds the proof under this lock for every retained document.
    pub fn prune(
        &self,
        context: DeploymentContext<'_>,
        policy: &RetentionPolicy,
        preview: bool,
        observer: &mut impl PublishObserver,
    ) -> Result<PruneReport, PublishError> {
        let result = self.prune_inner(context, policy, preview, true, observer);
        if matches!(result, Err(PublishError::DeferredDeletion { .. })) {
            self.verify_volume()?;
        }
        result
    }

    pub fn rotate_backups(
        &self,
        context: DeploymentContext<'_>,
        policy: &RetentionPolicy,
        observer: &mut impl PublishObserver,
    ) -> Result<PruneReport, PublishError> {
        self.prune_inner(context, policy, false, false, observer)
    }

    fn prune_inner(
        &self,
        context: DeploymentContext<'_>,
        policy: &RetentionPolicy,
        preview: bool,
        remove_assets: bool,
        observer: &mut impl PublishObserver,
    ) -> Result<PruneReport, PublishError> {
        self.verify_volume()?;
        self.check_binding(Some(context))?;
        let resolver = self.checked_resolver(context.resolver);
        let context = DeploymentContext {
            scope: context.scope,
            resolver: &resolver,
        };
        let scan = RetentionScan {
            volume: &self.volume,
            boot: &self.boot,
            config: &self.config,
            directory: &self.directory,
        };
        let (paths, mut inventory, coverage, report) = scan.plan(context, policy, remove_assets)?;
        if preview
            || paths.fallback_gap.is_some()
            || (report.retired_pairs.is_empty()
                && report.assets.removed.is_empty()
                && report.stale_records.is_empty()
                && paths.tombstones.is_empty())
        {
            self.verify_volume()?;
            return Ok(report);
        }

        let retiring = !report.retired_pairs.is_empty()
            || !report.assets.removed.is_empty()
            || !paths.tombstones.is_empty();
        if retiring {
            // Standalone cleanup also needs the durability barrier.
            for path in &paths.configs {
                self.volume.file(path)?.sync_all()?;
                let directory = path.parent().expect("retained config directory");
                if let Some(binary) = paths.binaries.get(directory) {
                    self.volume.file(binary)?.sync_all()?;
                }
                sync_directory(
                    &self.volume,
                    directory,
                    PublishStep::RollbackSynced,
                    observer,
                )?;
            }
        }
        observe(PublishStep::BeforeCleanup, &self.boot, observer)?;
        self.verify_volume()?;
        if retiring && !coverage.still_current() {
            return Err(PublishError::StaleConfig);
        }
        for pair in &paths.tombstones {
            remove_tombstone(&self.volume, pair, observer)?;
        }
        for pair in &report.retired_pairs {
            // Remove the generation from the retained set with one durable
            // rename. Interrupted tombstone cleanup is safe to retry.
            let name = pair
                .file_name()
                .and_then(|name| name.to_str())
                .expect("validated pair name");
            let tombstone = pair.with_file_name(format!(".retired-{name}"));
            self.volume.directory(pair)?;
            self.volume.rename_noreplace(pair, &tombstone)?;
            sync_directory(
                &self.volume,
                pair.parent().expect("pair store"),
                PublishStep::CleanupSynced,
                observer,
            )?;
            remove_tombstone(&self.volume, &tombstone, observer)?;
        }
        if !report.retired_pairs.is_empty() || !paths.tombstones.is_empty() {
            let store = self.directory.join(BACKUPS);
            let mut order = BackupOrder::read(&self.volume, &store)?;
            let previous = order.generations.len();
            for entry in order.generations.keys().cloned().collect::<Vec<_>>() {
                match self.volume.directory(&store.join(&entry)) {
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        order.generations.remove(&entry);
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            if order.generations.len() != previous {
                order.write(&self.volume, &store, observer)?;
            }
        }
        for path in &report.assets.removed {
            let relative = self.volume.relative(path)?;
            let recorded = inventory.assets.get(relative.to_string_lossy().as_ref());
            let current = self.digest(path)?.to_string();
            if recorded != Some(&current) {
                return Err(PublishError::Collision(path.clone()));
            }
            delete_retired(&self.volume, path, false, observer)?;
            sync_directory(
                &self.volume,
                path.parent().expect("artifact directory"),
                PublishStep::CleanupSynced,
                observer,
            )?;
            if let Ok(relative) = path.strip_prefix(&self.boot) {
                inventory.assets.remove(relative.to_string_lossy().as_ref());
            }
        }
        for path in &report.stale_records {
            if !self.volume.exists(path)?
                && let Ok(relative) = path.strip_prefix(&self.boot)
            {
                inventory.assets.remove(relative.to_string_lossy().as_ref());
            }
        }
        if !report.assets.removed.is_empty() || !report.stale_records.is_empty() {
            inventory.write(self, observer)?;
        }
        self.verify_volume()?;
        Ok(report)
    }
}

pub fn preview_prune(
    boot: &Path,
    config: &Path,
    context: DeploymentContext<'_>,
    policy: &RetentionPolicy,
) -> Result<PruneReport, PublishError> {
    let (boot, directory, config) = deployment_paths(boot, config)?;
    let resolver = context.resolver.in_transaction();
    let volume = resolver.open_checked_root(&boot, resolver.expected_esp())?;
    let context = DeploymentContext {
        scope: context.scope,
        resolver: &resolver,
    };
    let scan = RetentionScan {
        volume: &volume,
        boot: &boot,
        config: &config,
        directory: &directory,
    };
    let (_, _, _, report) = scan.plan(context, policy, true)?;
    volume.verify()?;
    resolver.verify_checked_volumes(&boot)?;
    Ok(report)
}

struct RetentionScan<'a> {
    volume: &'a MountedRoot,
    boot: &'a Path,
    config: &'a Path,
    directory: &'a Path,
}

impl RetentionScan<'_> {
    fn plan(
        &self,
        context: DeploymentContext<'_>,
        policy: &RetentionPolicy,
        remove_assets: bool,
    ) -> Result<
        (
            RetentionPaths,
            AssetInventory,
            ReferenceCoverage,
            PruneReport,
        ),
        PublishError,
    > {
        policy.validate()?;
        if self
            .volume
            .exists(&self.config.with_file_name(".limine-bootsmith.enrollment"))?
        {
            return Err(PublishError::PendingEnrollment);
        }

        let mut paths = self.retention_paths(policy)?;
        let inventory = if remove_assets {
            AssetInventory::read(self.volume, self.directory)?
        } else {
            AssetInventory::default()
        };
        let mut paths_promoted = false;
        let mut coverage = loop {
            let claims = paths
                .configs
                .iter()
                .map(|path| RetainedConfig {
                    path,
                    scope: context.scope,
                    resolver: context.resolver,
                })
                .collect::<Vec<_>>();
            let count = claims.len();
            let coverage = ReferenceCoverage::analyze(&claims);
            if !coverage.gaps().is_empty() {
                break coverage;
            }
            let mut candidates = Vec::new();
            for generation in std::mem::take(&mut paths.expired_pairs) {
                let config = generation.join("limine.conf");
                let handle = self.volume.directory(&generation)?;
                let mut referenced = false;
                let mut binary = None;
                for child in fs::read_dir(descriptor_path(&handle))? {
                    let path = generation.join(child?.file_name());
                    let metadata = self.volume.file(&path)?.metadata()?;
                    if let Ok(file) = identity(self.boot, &path, &metadata) {
                        referenced |= coverage.references(&file);
                    }
                    if path != config {
                        binary = Some(path);
                    }
                }
                if referenced {
                    paths.configs.push(config);
                    if let Some(binary) = binary {
                        paths.binaries.insert(generation, binary);
                    }
                } else {
                    candidates.push(generation);
                }
            }
            let promoted = count != paths.configs.len();
            paths.expired_pairs = candidates;
            if !promoted {
                break coverage;
            }
            paths_promoted = true;
        };
        if let Some(gap) = &paths.fallback_gap {
            coverage.add_gap(gap.clone());
        }
        if !coverage.still_current()
            || paths
                .configs
                .iter()
                .any(|path| !coverage.covers(path, context.scope, context.resolver))
        {
            coverage.add_gap(
                "at least one retained config or target volume is outside the reference proof",
            );
        }
        let mut report = PruneReport::default();
        if paths_promoted {
            report
                .blockers
                .push("a retained config references an older backup".into());
        }
        if self
            .volume
            .directory(&self.directory.join(super::fallback::REPLACEMENTS))
            .is_ok()
        {
            coverage.add_gap("replacement backups may reference managed assets");
        }
        if coverage.gaps().is_empty() {
            report.retired_pairs.clone_from(&paths.expired_pairs);
        }
        if remove_assets && !policy.complete_inventory && !inventory.assets.is_empty() {
            coverage.add_gap("the retained config and volume inventory is incomplete");
        }

        for (relative, value) in &inventory.assets {
            let relative = Path::new(relative);
            let digest: Blake2bDigest = value
                .parse()
                .map_err(|_| PublishError::InvalidAsset(relative.into()))?;
            if !valid_asset(relative, digest) {
                return Err(PublishError::InvalidPath(relative.into()));
            }
            let path = self.boot.join(relative);
            let file = match self.volume.file(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    if paths.fallback_gap.is_none()
                        && context.scope.targets().iter().all(|target| {
                            context
                                .resolver
                                .config_volume(*target)
                                .is_ok_and(|volume| volume == self.boot)
                        })
                    {
                        report.stale_records.push(path);
                    }
                    continue;
                }
                Err(error) => {
                    report.assets.retained.push((path, error.to_string()));
                    continue;
                }
            };
            let observed = identity(self.boot, &path, &file.metadata()?).ok();
            let reason = if observed
                .as_ref()
                .is_some_and(|file| coverage.references(file))
            {
                Some("a retained config references this artifact".to_owned())
            } else if !coverage.gaps().is_empty() {
                Some(coverage.gaps().join("; "))
            } else if observed.is_none() || super::hash_reader(file)? != digest {
                Some("managed artifact identity or bytes could not be verified".into())
            } else {
                None
            };
            if let Some(reason) = reason {
                report.assets.retained.push((path, reason));
            } else {
                report.assets.removed.push(path);
            }
        }
        let coverage_blocked_assets = report.assets.retained.iter().any(|(_, reason)| {
            coverage
                .gaps()
                .iter()
                .any(|gap| reason.contains(gap.as_str()))
        });
        if coverage_blocked_assets
            || (report.retired_pairs.is_empty() && !paths.expired_pairs.is_empty())
        {
            report.blockers.extend(coverage.gaps().iter().cloned());
            report.blockers.sort();
            report.blockers.dedup();
        }
        Ok((paths, inventory, coverage, report))
    }

    fn retention_paths(&self, policy: &RetentionPolicy) -> Result<RetentionPaths, PublishError> {
        let mut paths = RetentionPaths {
            configs: vec![self.config.to_owned()],
            fallback_gap: None,
            expired_pairs: Vec::new(),
            binaries: BTreeMap::new(),
            tombstones: Vec::new(),
        };
        let fallback = self.directory.join(super::fallback::PREVIOUS_CONFIG);
        if self.volume.exists(&fallback)? {
            paths.configs.push(fallback);
        }
        match super::fallback::owned_paths(self.volume, self.boot, self.directory)? {
            super::fallback::OwnedFallback::Absent => {}
            super::fallback::OwnedFallback::Verified { config, binary } => {
                paths.binaries.insert(
                    config.parent().expect("fallback config parent").to_owned(),
                    binary,
                );
                if config != self.config {
                    paths.configs.push(config);
                }
            }
            super::fallback::OwnedFallback::Mismatch(warning) => paths.fallback_gap = Some(warning),
        }
        for path in &policy.additional_configs {
            let path = if path.is_absolute() {
                path.clone()
            } else {
                self.boot.join(path)
            };
            paths.configs.push(path.canonicalize()?);
        }

        let directories = backup_directories(self.volume, self.directory)?;
        if directories.is_empty() {
            return Ok(paths);
        }
        let marker = self.directory.join(".limine-bootsmith.enrolled");
        let active_config_hash = super::hash_reader(self.volume.file(self.config)?)?;
        let enrollment = match self.volume.text(&marker) {
            Ok(name) => {
                if !super::enrollment::valid_efi_name(&name) {
                    return Err(PublishError::InvalidEnrollment);
                }
                let active_image = self.directory.join(&name);
                let active_image_hash = super::hash_reader(self.volume.file(&active_image)?)?;
                let record = self
                    .volume
                    .text(&self.directory.join(RollbackRecord::NAME))
                    .ok()
                    .and_then(|text| toml::from_str::<RollbackRecord>(&text).ok());
                let predecessor = record.and_then(|record| {
                    record.predecessor(self.directory, &name, active_config_hash, active_image_hash)
                });
                paths
                    .binaries
                    .insert(self.directory.to_owned(), active_image);
                Some((name, active_image_hash, predecessor))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let pins = policy
            .pinned_backups
            .iter()
            .map(|path| {
                let path = if path.is_absolute() {
                    path.clone()
                } else {
                    self.boot.join(path)
                };
                path.canonicalize()
            })
            .collect::<io::Result<BTreeSet<_>>>()?;
        let mut old = Vec::new();
        let mut protected = false;
        for (time, directory) in directories {
            let name = directory
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if name.strip_prefix(".retired-").is_some_and(backup_key)
                || name.strip_prefix(".staging-").is_some_and(|key| {
                    key.len() == 6 && key.bytes().all(|byte| byte.is_ascii_alphanumeric())
                })
            {
                paths.tombstones.push(directory);
                continue;
            }
            let config = directory.join("limine.conf");
            let handle = self.volume.directory(&directory)?;
            let (active, immediate, binary) = if name.starts_with("plain-") {
                let bytes = self.volume.read(&config)?;
                if fs::read_dir(descriptor_path(&handle))?.count() != 1
                    || plain_backup_path(self.directory, &bytes) != directory
                {
                    return Err(PublishError::InvalidEnrollment);
                }
                (super::hash_bytes(&bytes) == active_config_hash, false, None)
            } else if backup_key(name) {
                let Some((binary_name, active_image_hash, predecessor)) = &enrollment else {
                    return Err(PublishError::InvalidEnrollment);
                };
                let binary = directory.join(binary_name);
                if fs::read_dir(descriptor_path(&handle))?.count() != 2 {
                    return Err(PublishError::InvalidEnrollment);
                }
                let bytes = self.volume.read(&config)?;
                let image = self.volume.read(&binary)?;
                let generation = super::enrollment::Pair::new(&bytes, &image);
                let embedded = enrolled_digest(&image)?;
                if generation.directory(self.directory) != directory
                    || (embedded != generation.config
                        && embedded != Blake2bDigest::from_bytes([0; 64]))
                {
                    return Err(PublishError::InvalidEnrollment);
                }
                (
                    generation.config == active_config_hash
                        && generation.binary == *active_image_hash,
                    predecessor.as_ref() == Some(&directory),
                    Some(binary),
                )
            } else {
                continue;
            };
            let pinned = pins.contains(&directory) || paths.configs.contains(&config);
            protected |= immediate;
            if active || pinned || immediate {
                paths.configs.push(config);
                if let Some(binary) = binary {
                    paths.binaries.insert(directory, binary);
                }
            } else {
                old.push((time, directory, config, binary));
            }
        }
        let budget = policy.keep_previous.saturating_sub(usize::from(protected));
        let last_retained = budget
            .checked_sub(1)
            .and_then(|index| old.get(index))
            .map(|pair| pair.0);
        for (index, (time, directory, config, binary)) in old.into_iter().enumerate() {
            // FAT modification times can tie. Keep the whole boundary tie.
            if (enrollment.is_some() && !protected) || index < budget || last_retained == Some(time)
            {
                paths.configs.push(config);
                if let Some(binary) = binary {
                    paths.binaries.insert(directory, binary);
                }
            } else {
                paths.expired_pairs.push(directory);
            }
        }
        paths.configs.sort();
        paths.configs.dedup();
        Ok(paths)
    }
}

fn backup_key(name: &str) -> bool {
    let key = name.strip_prefix("plain-").unwrap_or(name);
    key.len() == 32 && key.bytes().all(|byte| byte.is_ascii_hexdigit())
}

struct RetentionPaths {
    configs: Vec<PathBuf>,
    fallback_gap: Option<String>,
    expired_pairs: Vec<PathBuf>,
    binaries: BTreeMap<PathBuf, PathBuf>,
    tombstones: Vec<PathBuf>,
}

// Only failures removing an already retired or unreferenced file can be
// deferred. Verification, renames and durability barriers remain mandatory.
fn delete_retired(
    volume: &MountedRoot,
    path: &Path,
    directory: bool,
    observer: &mut impl PublishObserver,
) -> Result<(), PublishError> {
    observer
        .after(PublishStep::BeforeDeletion, path)
        .and_then(|()| volume.unlink(path, directory))
        .map_err(|error| match error.kind() {
            io::ErrorKind::PermissionDenied
            | io::ErrorKind::ResourceBusy
            | io::ErrorKind::WouldBlock => PublishError::DeferredDeletion {
                path: path.into(),
                error,
            },
            _ => PublishError::Io(error),
        })
}

fn remove_tombstone(
    volume: &MountedRoot,
    path: &Path,
    observer: &mut impl PublishObserver,
) -> Result<(), PublishError> {
    let handle = volume.directory(path)?;
    for entry in fs::read_dir(descriptor_path(&handle))? {
        let entry = entry?;
        let child = path.join(entry.file_name());
        if !entry.file_type()?.is_file() {
            return Err(PublishError::InvalidPath(child));
        }
        delete_retired(volume, &child, false, observer)?;
    }
    delete_retired(volume, path, true, observer)?;
    sync_directory(
        volume,
        path.parent().expect("pair store"),
        PublishStep::CleanupSynced,
        observer,
    )
}
