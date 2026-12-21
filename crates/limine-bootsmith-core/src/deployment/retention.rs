use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::disk::identity;
use super::enrollment::{BACKUPS, RollbackRecord};
use super::layout::{self, AssetRecord};
use super::publish::{
    CleanupReport, DurablePublication, LockedConfig, PublishError, PublishObserver, PublishReport,
    PublishStep, StagedArtifact, deployment_paths, observe, sync_directory, write_atomic,
};
use super::volume::{MountedRoot, descriptor_path};
use super::{DeploymentContext, ReferenceCoverage, RetainedConfig, enrolled_digest};
use crate::config::semantic::Blake2bDigest;
use crate::managed::MachineId;

mod history;
mod producer;
pub use history::{BackupHistory, BackupRecord, backup_history};

pub(super) const REPAIR_DIGEST: &str = "before-repair.digest";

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
    #[serde(skip)]
    full_cleanup: Option<(PathBuf, MachineId)>,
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
            full_cleanup: None,
        }
    }

    pub fn prune_all(&mut self, store: PathBuf, machine: MachineId) {
        self.keep_previous = 0;
        self.complete_inventory = true;
        self.full_cleanup = Some((store, machine));
    }

    pub fn is_full_cleanup(&self) -> bool {
        self.full_cleanup.is_some()
    }

    pub fn validate(&self) -> Result<(), PublishError> {
        if self.minimum_free_bytes == 0 {
            return Err(PublishError::Configuration(
                "retention requires a positive free-space budget".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AssetInventory {
    installation: String,
    // Most recent first. Older copies can still be in the active menu after
    // interrupted publication, or in a retained backup.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) sources: BTreeMap<String, Vec<String>>,
    pub(super) assets: BTreeMap<String, AssetRecord>,
}

impl AssetInventory {
    pub(super) fn digest(&self, relative: &str) -> Option<Blake2bDigest> {
        self.assets.get(relative).map(|record| record.digest)
    }

    pub(super) fn read(volume: &MountedRoot, directory: &Path) -> Result<Self, PublishError> {
        let (state, installation) = volume.installation(directory)?;
        let path = state.join(layout::INVENTORY);
        match volume.text(&path) {
            Ok(text) => {
                let inventory: Self = toml::from_str(&text).map_err(|error| {
                    PublishError::Configuration(format!("invalid managed asset inventory: {error}"))
                })?;
                if inventory.installation != installation {
                    return Err(PublishError::RecoveryIdentity);
                }
                for (path, record) in &inventory.assets {
                    record.validate(Path::new(path))?;
                }
                for (origin, paths) in &inventory.sources {
                    if origin.parse::<Blake2bDigest>().is_err()
                        || paths
                            .iter()
                            .any(|path| !inventory.assets.contains_key(path))
                    {
                        return Err(PublishError::Configuration(
                            "invalid configured asset association".into(),
                        ));
                    }
                }
                Ok(inventory)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self {
                installation,
                ..Default::default()
            }),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn track(
        &mut self,
        volume: &MountedRoot,
        artifacts: &[StagedArtifact],
    ) -> Result<bool, PublishError> {
        let mut changed = false;
        for artifact in artifacts {
            let path = artifact.relative_path();
            artifact.record.validate(path)?;
            let key = path.to_str().unwrap();
            if let Some(record) = self.assets.get(key) {
                if !record.compatible(&artifact.record) {
                    return Err(PublishError::Collision(path.into()));
                }
            } else {
                // Never turn a pre-existing, untracked file into a deletion candidate.
                let full = volume.path().join(path);
                if volume.exists(&full)? {
                    return Err(PublishError::Collision(full));
                }
                self.assets.insert(key.into(), artifact.record.clone());
                changed = true;
            }
            if let Some(origin) = artifact.origin {
                let paths = self.sources.entry(origin.to_string()).or_default();
                if paths.first().map(String::as_str) != Some(key) {
                    paths.retain(|path| path != key);
                    paths.insert(0, key.to_owned());
                    changed = true;
                }
            }
        }
        Ok(changed)
    }

    pub(super) fn size(&self) -> Result<u64, PublishError> {
        Ok(toml::to_string(self).map_err(io::Error::other)?.len() as u64)
    }

    pub(super) fn write(
        &self,
        lock: &LockedConfig,
        observer: &mut impl PublishObserver,
    ) -> Result<(), PublishError> {
        let path = lock.state_dir().join(layout::INVENTORY);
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

#[derive(Debug, Default)]
pub struct PruneReport {
    pub retired_pairs: Vec<PathBuf>,
    pub assets: CleanupReport,
    pub stale_records: Vec<PathBuf>,
    pub blockers: Vec<String>,
    pub repair_backup: Option<PathBuf>,
    pub orphaned_receipt: Option<PathBuf>,
    pub backup_store: Option<PathBuf>,
    pub builds: Vec<PathBuf>,
    pub temporary: Vec<PathBuf>,
    pub reclaimed_bytes: u64,
}

impl PruneReport {
    pub fn changed(&self) -> bool {
        self.repair_backup.is_some()
            || self.orphaned_receipt.is_some()
            || self.backup_store.is_some()
            || !self.builds.is_empty()
            || !self.temporary.is_empty()
            || !self.retired_pairs.is_empty()
            || !self.assets.removed.is_empty()
            || !self.stale_records.is_empty()
    }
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
        let result = self.lock.prune(context, policy, false, observer);
        if result.is_err() {
            // An error may have occurred after the rollback directory was retired.
            for path in [
                &mut self.report.rollback_config,
                &mut self.report.rollback_image,
            ] {
                if path
                    .as_ref()
                    .is_some_and(|file| !self.lock.volume.exists(file).unwrap_or(false))
                {
                    *path = None;
                }
            }
        }
        self.report.record_retention(result?);
        Ok(())
    }
}

impl PublishReport {
    pub fn record_retention(&mut self, report: PruneReport) {
        for path in [&mut self.rollback_config, &mut self.rollback_image] {
            if path
                .as_deref()
                .and_then(Path::parent)
                .is_some_and(|parent| report.retired_pairs.iter().any(|pair| pair == parent))
            {
                *path = None;
            }
        }
        self.retention = Some(report);
    }
}

type BackupAge = (Option<u64>, std::time::SystemTime);
const ORDER: &str = ".order.toml";

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BackupOrder {
    generations: BTreeMap<String, Generation>,
}
#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Generation {
    rank: u64,
    #[serde(with = "crate::serde_digest")]
    digest: Blake2bDigest,
    plain: bool,
    state: BackupState,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum BackupState {
    Committed,
    /// Indexed for recovery, but never published. Has no publication rank.
    Staged,
}

impl Generation {
    fn verify_pair(
        &self,
        bytes: &[u8],
        image: &[u8],
    ) -> Result<super::enrollment::Pair, PublishError> {
        let pair = super::enrollment::Pair::new(bytes, image);
        let embedded = enrolled_digest(image)?;
        // The outgoing loader at first enrollment still has an empty digest.
        if pair.digest() != self.digest
            || (embedded != pair.config && embedded != Blake2bDigest::from_bytes([0; 64]))
        {
            return Err(PublishError::InvalidEnrollment);
        }
        Ok(pair)
    }
}

impl BackupOrder {
    fn read(volume: &MountedRoot, store: &Path) -> Result<Self, PublishError> {
        match volume.text(&store.join(ORDER)) {
            Ok(text) => {
                let order: Self = toml::from_str(&text).map_err(|error| {
                    PublishError::Configuration(format!("invalid backup order: {error}"))
                })?;
                if order
                    .generations
                    .iter()
                    .any(|(name, entry)| !layout::matches(name, entry.digest))
                {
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
    let store = volume.state(parent).join(BACKUPS);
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
                .map(|entry| entry.rank);
            let time = volume.directory(&path)?.metadata()?.modified()?;
            directories.push(((rank, time), path));
        }
    }
    directories.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    Ok(directories)
}

pub(super) fn lookup_backup(
    volume: &MountedRoot,
    parent: &Path,
    digest: Blake2bDigest,
    plain: bool,
) -> Result<Option<PathBuf>, PublishError> {
    let store = volume.state(parent).join(BACKUPS);
    let order = BackupOrder::read(volume, &store)?;

    Ok(order
        .generations
        .into_iter()
        .find(|(_, record)| record.plain == plain && record.digest == digest)
        .map(|(name, _)| store.join(name)))
}

impl LockedConfig {
    pub(super) fn backup_path(
        &self,
        digest: Blake2bDigest,
        plain: bool,
        allocate: bool,
    ) -> Result<PathBuf, PublishError> {
        if let Some(path) = lookup_backup(&self.volume, &self.directory, digest, plain)? {
            return Ok(path);
        }
        if !allocate {
            return Err(PublishError::InvalidEnrollment);
        }
        let store = self.state_dir().join(BACKUPS);
        super::publish::create_directories(&self.volume, &store, &mut super::NoObserver)?;
        let order = BackupOrder::read(&self.volume, &store)?;
        let handle = self.volume.directory(&store)?;
        let occupied = fs::read_dir(descriptor_path(&handle))?
            .map(|e| e.map(|e| e.file_name().to_string_lossy().to_ascii_lowercase()))
            .collect::<io::Result<BTreeSet<_>>>()?;
        for name in self.day.names(digest) {
            let path = store.join(&name);
            if !plain
                && self
                    .volume
                    .relative(&path.join("limine.conf"))?
                    .as_os_str()
                    .len()
                    >= 128
            {
                break;
            }
            if !occupied.contains(&name) && !order.generations.contains_key(&name) {
                return Ok(path);
            }
        }
        Err(PublishError::Collision(store))
    }

    pub(super) fn backup_directories(&self) -> Result<Vec<(BackupAge, PathBuf)>, PublishError> {
        backup_directories(&self.volume, &self.directory)
    }

    pub(super) fn remember_backup(
        &self,
        directory: &Path,
        digest: Blake2bDigest,
        plain: bool,
        state: BackupState,
        observer: &mut impl PublishObserver,
    ) -> Result<(), PublishError> {
        let store = directory.parent().expect("backup store");
        let name = directory
            .file_name()
            .and_then(|name| name.to_str())
            .expect("backup name");
        let mut order = BackupOrder::read(&self.volume, store)?;
        let existing = order.generations.get(name);
        let rank = if state == BackupState::Staged {
            // Reusing a retained pair must not change its earlier publication rank.
            if existing.is_some() {
                return Ok(());
            }
            0
        } else {
            let newest = order
                .generations
                .values()
                .map(|g| g.rank)
                .max()
                .unwrap_or(0);
            if existing.is_some_and(|g| g.state == state && g.rank == newest && newest != 0) {
                // A retry can observe the promoted rank before its directory sync.
                return sync_directory(
                    &self.volume,
                    store,
                    PublishStep::BackupOrderSynced,
                    observer,
                );
            }
            newest.checked_add(1).ok_or_else(|| {
                PublishError::Configuration("backup order has reached its limit".into())
            })?
        };
        order.generations.insert(
            name.into(),
            Generation {
                rank,
                digest,
                plain,
                state,
            },
        );
        order.write(&self.volume, store, observer)
    }

    pub(super) fn store_plain_backup(
        &self,
        bytes: &[u8],
        observer: &mut impl PublishObserver,
    ) -> Result<PathBuf, PublishError> {
        self.store_plain_copy(bytes, BackupState::Committed, observer)
    }

    pub(super) fn store_plain_copy(
        &self,
        bytes: &[u8],
        state: BackupState,
        observer: &mut impl PublishObserver,
    ) -> Result<PathBuf, PublishError> {
        let digest = super::hash_bytes(bytes);
        let directory = self.backup_path(digest, true, true)?;
        let store = directory.parent().expect("backup store");
        let path = directory.join("limine.conf");
        super::publish::create_directories(&self.volume, store, observer)?;
        match self.volume.directory(&directory) {
            Ok(_) => {
                if self.volume.read(&path)? != bytes {
                    return Err(PublishError::Collision(path));
                }
                self.volume.file(&path)?.sync_all()?;
                self.remember_backup(&directory, digest, true, state, observer)?;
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
                self.remember_backup(&directory, digest, true, state, observer)?;
                self.volume.rename_noreplace(&staging, &directory)?;
                let _ = temp.keep();
            }
            Err(error) => return Err(error.into()),
        }
        sync_directory(&self.volume, store, PublishStep::RollbackSynced, observer)?;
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
        if preview || paths.retention_gap.is_some() || !report.changed() {
            self.verify_volume()?;
            return Ok(report);
        }

        let retiring = report.backup_store.is_some()
            || !report.retired_pairs.is_empty()
            || !report.assets.removed.is_empty()
            || !report.temporary.is_empty()
            || !report.builds.is_empty()
            || report.repair_backup.is_some()
            || report.orphaned_receipt.is_some();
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
        if report.repair_backup.is_some() || report.orphaned_receipt.is_some() {
            let receipt = self.state_dir().join(REPAIR_DIGEST);
            let repair = self.state_dir().join(layout::REPAIR);
            let digest = paths.repair_digest.expect("verified repair receipt");
            if self.volume.text(&receipt)? != digest.to_string() {
                return Err(PublishError::Collision(receipt));
            }
            if report.repair_backup.is_some() {
                if self.digest(&repair)? != digest {
                    return Err(PublishError::Collision(repair));
                }
                delete_retired(&self.volume, &repair, false, observer)?;
            } else if self.volume.exists(&repair)? {
                return Err(PublishError::Collision(repair));
            }
            delete_retired(&self.volume, &receipt, false, observer)?;
            sync_directory(
                &self.volume,
                &self.state_dir(),
                PublishStep::CleanupSynced,
                observer,
            )?;
        }
        if paths
            .predecessor
            .as_ref()
            .is_some_and(|pair| report.retired_pairs.contains(pair))
        {
            delete_retired(
                &self.volume,
                &self.state_dir().join(RollbackRecord::NAME),
                false,
                observer,
            )?;
            sync_directory(
                &self.volume,
                &self.state_dir(),
                PublishStep::CleanupSynced,
                observer,
            )?;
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
        if let Some(store) = &report.backup_store {
            let index = store.join(ORDER);
            if self.volume.exists(&index)? {
                delete_retired(&self.volume, &index, false, observer)?;
                sync_directory(&self.volume, store, PublishStep::CleanupSynced, observer)?;
            }
            delete_retired(&self.volume, store, true, observer)?;
            sync_directory(
                &self.volume,
                &self.state_dir(),
                PublishStep::CleanupSynced,
                observer,
            )?;
        } else if !report.retired_pairs.is_empty() || !paths.tombstones.is_empty() {
            let store = self.state_dir().join(BACKUPS);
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
            let recorded = inventory
                .assets
                .get(relative.to_string_lossy().as_ref())
                .map(|r| &r.digest);
            let current = self.digest(path)?;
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
            // Only consider directories identified by this inventory. Leave
            // the stable category directories and any extra files.
            let mut parents = BTreeSet::new();
            for path in report.assets.removed.iter().chain(&report.stale_records) {
                let relative = self.volume.relative(path)?;
                for parent in relative
                    .ancestors()
                    .skip(1)
                    .take_while(|dir| dir.components().count() > 3)
                {
                    parents.insert(self.boot.join(parent));
                }
            }
            for path in parents.into_iter().rev() {
                let handle = match self.volume.directory(&path) {
                    Ok(handle) => handle,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.into()),
                };
                if fs::read_dir(descriptor_path(&handle))?.next().is_none() {
                    delete_retired(&self.volume, &path, true, observer)?;
                    sync_directory(
                        &self.volume,
                        path.parent().expect("asset parent"),
                        PublishStep::CleanupSynced,
                        observer,
                    )?;
                }
            }
            inventory.sources.retain(|_, paths| {
                paths.retain(|path| inventory.assets.contains_key(path));
                !paths.is_empty()
            });
            inventory.write(self, observer)?;
        }
        if let Some(plan) = paths.producer {
            plan.apply(observer)?;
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

#[derive(Serialize, Debug)]
pub struct StorageFile {
    pub path: PathBuf,
    pub bytes: u64,
    pub status: &'static str,
    pub consumers: BTreeSet<(PathBuf, usize)>,
}

#[derive(Default, Serialize, Debug)]
pub struct StorageReport {
    pub active: u64,
    pub rollback_only: u64,
    pub reclaimable: u64,
    pub unverifiable: u64,
    pub total: u64,
    pub shared_files: usize,
    pub files: Vec<StorageFile>,
    pub blockers: Vec<String>,
}

/// Inspect the selected installation's managed payloads without opening a writer.
pub fn storage(
    boot: &Path,
    config: &Path,
    context: DeploymentContext<'_>,
    policy: &RetentionPolicy,
) -> Result<StorageReport, PublishError> {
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
        directory: &directory,
        config: &config,
    };
    let (_, inventory, coverage, prune) = scan.plan(context, policy, true)?;
    let mut report = StorageReport {
        blockers: prune.blockers,
        ..Default::default()
    };
    let backups = volume.state(&directory).join(BACKUPS);
    let repair = volume.state(&directory).join(layout::REPAIR);
    for (relative, record) in inventory.assets {
        let path = boot.join(&relative);
        let mut consumers = BTreeSet::new();
        let mut bytes = 0;
        let verified = if let Ok(file) = volume.file(&path) {
            let metadata = file.metadata()?;
            bytes = metadata.len();
            if let Ok(id) = identity(&boot, &path, &metadata) {
                consumers = coverage.consumers(&id);
            }
            super::hash_reader(file).is_ok_and(|hash| hash == record.digest)
        } else {
            false
        };
        let (status, bucket) = if !verified {
            ("unverifiable", &mut report.unverifiable)
        } else if consumers
            .iter()
            .any(|(menu, _)| !menu.starts_with(&backups) && menu != &repair)
        {
            ("active", &mut report.active)
        } else if !consumers.is_empty() {
            ("rollback_only", &mut report.rollback_only)
        } else if prune.assets.removed.contains(&path) {
            ("reclaimable", &mut report.reclaimable)
        } else {
            ("unverifiable", &mut report.unverifiable)
        };
        *bucket += bytes;
        report.total += bytes;
        report.shared_files += usize::from(consumers.len() > 1);
        report.files.push(StorageFile {
            path: relative.into(),
            bytes,
            status,
            consumers,
        });
    }
    if !coverage.still_current() {
        return Err(PublishError::StaleConfig);
    }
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
            .exists(&self.volume.state(self.directory).join(layout::JOURNAL))?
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
            if paths.repair_digest.is_some() {
                let state = self.volume.state(self.directory);
                let repair = state.join(layout::REPAIR);
                if paths.configs.contains(&state.join(REPAIR_DIGEST))
                    || self.referenced(&coverage, &repair)?
                    || self.referenced(&coverage, &state.join(REPAIR_DIGEST))?
                {
                    paths.configs.push(repair);
                    paths.repair_digest = None;
                }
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
        if let Some(gap) = &paths.retention_gap {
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
            .directory(
                &self
                    .volume
                    .state(self.directory)
                    .join(super::fallback::REPLACEMENTS),
            )
            .is_ok()
        {
            coverage.add_gap("replacement backups may reference managed assets");
        }
        if coverage.gaps().is_empty() {
            report.retired_pairs.clone_from(&paths.expired_pairs);
            if let Some(digest) = paths.repair_digest {
                let path = self.volume.state(self.directory).join(layout::REPAIR);
                report.reclaimed_bytes +=
                    self.volume.file(&path)?.metadata()?.len() + digest.to_string().len() as u64;
                report.repair_backup = Some(path);
            } else if policy.is_full_cleanup() {
                // A previous run may have removed the copy but stopped before its receipt.
                let state = self.volume.state(self.directory);
                let receipt = state.join(REPAIR_DIGEST);
                if !self.volume.exists(&state.join(layout::REPAIR))?
                    && self.volume.exists(&receipt)?
                    && !paths.configs.contains(&receipt)
                    && !self.referenced(&coverage, &receipt)?
                    && let Ok(text) = self.volume.text(&receipt)
                    && let Ok(digest) = text.parse::<Blake2bDigest>()
                    && text == digest.to_string()
                {
                    paths.repair_digest = Some(digest);
                    report.reclaimed_bytes += text.len() as u64;
                    report.orphaned_receipt = Some(receipt);
                }
            }
        }
        if remove_assets && !policy.complete_inventory && !inventory.assets.is_empty() {
            coverage.add_gap("the retained config and volume inventory is incomplete");
        }

        for (relative, value) in &inventory.assets {
            let relative = Path::new(relative);
            let digest = value.digest;
            let path = self.boot.join(relative);
            let file = match self.volume.file(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    if paths.retention_gap.is_none()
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
        if policy.is_full_cleanup()
            || coverage_blocked_assets
            || (report.retired_pairs.is_empty() && !paths.expired_pairs.is_empty())
        {
            report.blockers.extend(coverage.gaps().iter().cloned());
            report.blockers.sort();
            report.blockers.dedup();
        }
        paths.tombstones.retain(|dir| {
            !coverage
                .referenced_paths()
                .any(|path| path.starts_with(dir))
        });
        if policy.is_full_cleanup() && !coverage.gaps().is_empty() {
            paths.tombstones.clear();
        }
        if paths.retention_gap.is_none() {
            report.temporary.clone_from(&paths.tombstones);
        }
        if policy.is_full_cleanup() && coverage.gaps().is_empty() {
            self.plan_backup_store(&coverage, &mut report)?;
        }
        for pair in report.retired_pairs.iter().chain(&report.temporary) {
            let handle = self.volume.directory(pair)?;
            for child in fs::read_dir(descriptor_path(&handle))? {
                report.reclaimed_bytes += self
                    .volume
                    .file(&pair.join(child?.file_name()))?
                    .metadata()?
                    .len();
            }
        }
        for file in &report.assets.removed {
            report.reclaimed_bytes += self.volume.file(file)?.metadata()?.len();
        }
        if remove_assets
            && coverage.gaps().is_empty()
            && let Some((store, machine)) = &policy.full_cleanup
        {
            if store.try_exists()? && self.volume.contains_staging_path(&store.canonicalize()?)? {
                return Err(PublishError::InvalidPath(store.clone()));
            }
            let blockers_before = report.blockers.len();
            let mut live = std::collections::HashSet::new();
            for path in coverage.referenced_paths().collect::<BTreeSet<_>>() {
                let Ok(relative) = path.strip_prefix(self.boot) else {
                    continue;
                };
                if !relative
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .starts_with("efi/bootsmith/")
                {
                    continue;
                }
                let Some(digest) = relative.to_str().and_then(|key| inventory.digest(key)) else {
                    report
                        .blockers
                        .push(format!("cannot identify build for {}", path.display()));
                    continue;
                };
                if self.volume.file(path).and_then(super::hash_reader).ok() != Some(digest) {
                    report
                        .blockers
                        .push(format!("cannot verify build for {}", path.display()));
                    continue;
                }
                live.insert(digest);
            }
            if report.blockers.len() == blockers_before {
                paths.producer =
                    producer::Plan::scan(store, self.boot, *machine, &live, &mut report)?;
            }
        }
        Ok((paths, inventory, coverage, report))
    }

    fn referenced(&self, coverage: &ReferenceCoverage, path: &Path) -> io::Result<bool> {
        let metadata = self.volume.file(path)?.metadata()?;
        Ok(identity(self.boot, path, &metadata).map_or(true, |id| coverage.references(&id)))
    }

    // Also handle retries after the final generation or index was removed.
    fn plan_backup_store(
        &self,
        coverage: &ReferenceCoverage,
        report: &mut PruneReport,
    ) -> Result<(), PublishError> {
        let store = self.volume.state(self.directory).join(BACKUPS);
        let handle = match self.volume.directory(&store) {
            Ok(handle) => handle,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        if coverage
            .referenced_paths()
            .any(|path| path.starts_with(&store))
        {
            return Ok(());
        }
        let retiring = report
            .retired_pairs
            .iter()
            .chain(&report.temporary)
            .collect::<BTreeSet<_>>();
        let mut index_bytes = 0;
        for entry in fs::read_dir(descriptor_path(&handle))? {
            let name = entry?.file_name();
            if name == ORDER {
                index_bytes = self.volume.file(&store.join(ORDER))?.metadata()?.len();
            } else if !retiring.contains(&store.join(name)) {
                return Ok(());
            }
        }
        report.reclaimed_bytes += index_bytes;
        report.backup_store = Some(store);
        Ok(())
    }

    fn retention_paths(&self, policy: &RetentionPolicy) -> Result<RetentionPaths, PublishError> {
        let mut paths = RetentionPaths {
            configs: vec![self.config.to_owned()],
            retention_gap: None,
            expired_pairs: Vec::new(),
            binaries: BTreeMap::new(),
            tombstones: Vec::new(),
            predecessor: None,
            repair_digest: None,
            producer: None,
        };
        let fallback = self
            .volume
            .state(self.directory)
            .join(super::fallback::PREVIOUS_CONFIG);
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
            super::fallback::OwnedFallback::Mismatch(warning) => {
                paths.retention_gap = Some(warning)
            }
        }
        for path in &policy.additional_configs {
            let path = if path.is_absolute() {
                path.clone()
            } else {
                self.boot.join(path)
            };
            paths.configs.push(path.canonicalize()?);
        }

        let pins = policy
            .pinned_backups
            .iter()
            .map(|path| {
                let path = if path.is_absolute() {
                    path.clone()
                } else {
                    self.boot.join(path)
                };
                match path.canonicalize() {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(path),
                    result => result,
                }
            })
            .collect::<io::Result<BTreeSet<_>>>()?;
        let repair = self.volume.state(self.directory).join(layout::REPAIR);
        if self.volume.exists(&repair)? && !paths.configs.contains(&repair) {
            // A retained repair copy can be the last menu using an old artifact.
            if policy.is_full_cleanup() && !pins.contains(&repair) {
                let digest = super::hash_reader(self.volume.file(&repair)?)?;
                if self
                    .volume
                    .text(&self.volume.state(self.directory).join(REPAIR_DIGEST))
                    .is_ok_and(|text| text == digest.to_string())
                {
                    paths.repair_digest = Some(digest);
                }
            }
            if paths.repair_digest.is_none() {
                paths.configs.push(repair);
            }
        }
        let directories = backup_directories(self.volume, self.directory)?;
        if directories.is_empty() {
            return Ok(paths);
        }
        let marker = self
            .volume
            .state(self.directory)
            .join(super::install::ENROLLED);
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
                    .text(&self.volume.state(self.directory).join(RollbackRecord::NAME))
                    .ok()
                    .and_then(|text| toml::from_str::<RollbackRecord>(&text).ok());
                let predecessor = record.and_then(|record| {
                    record.predecessor(&name, active_config_hash, active_image_hash)
                });
                paths
                    .binaries
                    .insert(self.directory.to_owned(), active_image);
                Some((name, active_image_hash, predecessor))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let order = BackupOrder::read(
            self.volume,
            &self.volume.state(self.directory).join(BACKUPS),
        )?;
        let mut old = Vec::new();
        let mut protected = false;
        for (time, directory) in directories {
            let name = directory
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if pins.contains(&directory) && !order.generations.contains_key(name) {
                paths.retention_gap.get_or_insert_with(|| {
                    format!(
                        "pinned backup {} is missing from the backup index",
                        directory.display()
                    )
                });
                continue;
            }
            if name.strip_prefix(".retired-").is_some_and(backup_key)
                || name.strip_prefix(".staging-").is_some_and(|key| {
                    key.len() == 6 && key.bytes().all(|byte| byte.is_ascii_alphanumeric())
                })
            {
                let handle = self.volume.directory(&directory)?;
                let mut managed = true;
                for child in fs::read_dir(descriptor_path(&handle))? {
                    let child = child?;
                    let file = child.file_name();
                    let name = file.to_str().unwrap_or_default();
                    managed &= child.file_type()?.is_file()
                        && (name == "limine.conf"
                            || super::enrollment::valid_efi_name(name)
                            || name.strip_prefix(".tmp").is_some_and(|id| {
                                id.len() == 6 && id.bytes().all(|b| b.is_ascii_alphanumeric())
                            }));
                }
                if managed
                    && !pins.contains(&directory)
                    && !paths
                        .configs
                        .iter()
                        .any(|config| config.starts_with(&directory))
                {
                    paths.tombstones.push(directory);
                }
                continue;
            }
            let Some(entry) = order.generations.get(name) else {
                continue;
            };
            let config = directory.join("limine.conf");
            let handle = self.volume.directory(&directory)?;
            let (active, immediate, binary) = if entry.plain {
                let bytes = self.volume.read(&config)?;
                if fs::read_dir(descriptor_path(&handle))?.count() != 1
                    || super::hash_bytes(&bytes) != entry.digest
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
                let generation = entry.verify_pair(&bytes, &image)?;
                (
                    generation.config == active_config_hash
                        && generation.binary == *active_image_hash,
                    *predecessor == Some(generation.digest()),
                    Some(binary),
                )
            } else {
                continue;
            };
            let pinned = pins.contains(&directory) || paths.configs.contains(&config);
            protected |= immediate;
            if immediate {
                paths.predecessor = Some(directory.clone());
            }
            if pinned
                || (active && !policy.is_full_cleanup())
                || (immediate && policy.keep_previous > 0)
            {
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
            if (policy.keep_previous > 0 && enrollment.is_some() && !protected)
                || index < budget
                || last_retained == Some(time)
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
    layout::prefix(name).is_some()
}

struct RetentionPaths {
    configs: Vec<PathBuf>,
    retention_gap: Option<String>,
    expired_pairs: Vec<PathBuf>,
    binaries: BTreeMap<PathBuf, PathBuf>,
    tombstones: Vec<PathBuf>,
    predecessor: Option<PathBuf>,
    repair_digest: Option<Blake2bDigest>,
    producer: Option<producer::Plan>,
}

// Only failures removing an already retired or unreferenced file can be
// deferred. Verification, renames and durability barriers remain mandatory.
fn delete_retired(
    volume: &MountedRoot,
    path: &Path,
    directory: bool,
    observer: &mut impl PublishObserver,
) -> Result<(), PublishError> {
    delete_checked(volume, path, directory, observer, || Ok(()))
}

fn delete_checked(
    volume: &MountedRoot,
    path: &Path,
    directory: bool,
    observer: &mut impl PublishObserver,
    revalidate: impl FnOnce() -> Result<(), PublishError>,
) -> Result<(), PublishError> {
    let deletion = match observer.after(PublishStep::BeforeDeletion, path) {
        Ok(()) => {
            revalidate()?;
            volume.unlink(path, directory)
        }
        Err(e) => Err(e),
    };
    deletion.map_err(|error| match error.kind() {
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
