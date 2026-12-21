//! Read-only backup inventory. Resolve only indexed IDs, never user paths.
use super::*;
use crate::deployment::{hash_bytes, require_no_pending_enrollment};

#[derive(Debug, Serialize)]
pub struct BackupRecord {
    pub id: String,
    pub rank: Option<u64>,
    pub paired: bool,
    pub staged: bool,
    pub pinned: bool,
    pub active: bool,
    pub error: Option<String>,
    #[serde(skip)]
    config: Option<String>,
}
pub struct BackupHistory {
    pub active: Result<String, String>,
    pub records: Vec<BackupRecord>,
}
impl BackupRecord {
    pub fn config(&self) -> Result<&str, PublishError> {
        self.config.as_deref().ok_or_else(|| {
            PublishError::Configuration(format!(
                "backup {}: {}",
                self.id,
                self.error.as_deref().unwrap_or("unavailable")
            ))
        })
    }
}
impl BackupHistory {
    pub fn find(&self, id: &str) -> Result<&BackupRecord, PublishError> {
        self.records.iter().find(|r| r.id == id).ok_or_else(|| {
            PublishError::Configuration(format!("no retained backup with ID {id:?}"))
        })
    }
    pub fn active_config(&self) -> Result<&str, PublishError> {
        self.active
            .as_deref()
            .map_err(|error| PublishError::Configuration(error.clone()))
    }
    pub fn previous(&self) -> Result<&BackupRecord, PublishError> {
        let active = self.active_config()?;
        let mut ranks = BTreeSet::new();
        if self
            .records
            .iter()
            .any(|r| !r.staged && r.rank.is_none_or(|rank| rank == 0 || !ranks.insert(rank)))
        {
            return Err(PublishError::Configuration("ambiguous backup order".into()));
        }
        for r in &self.records {
            if !r.staged && r.config()? != active {
                return Ok(r);
            }
        }
        Err(PublishError::Configuration(
            "no previous distinct config is retained".into(),
        ))
    }
}

fn verified(
    volume: &MountedRoot,
    path: &Path,
    generation: &Generation,
) -> Result<String, PublishError> {
    let dir = volume.directory(path)?;
    let names = fs::read_dir(descriptor_path(&dir))?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    let config = volume.text(&path.join("limine.conf"))?;
    let bytes = config.as_bytes();
    if generation.plain {
        if names.len() != 1 || hash_bytes(bytes) != generation.digest {
            return Err(PublishError::InvalidEnrollment);
        }
    } else {
        let name = names
            .iter()
            .filter_map(|s| s.to_str())
            .find(|s| super::super::enrollment::valid_efi_name(s))
            .ok_or(PublishError::InvalidEnrollment)?;
        let image = volume.read(&path.join(name))?;
        if names.len() != 2 {
            return Err(PublishError::InvalidEnrollment);
        }
        generation.verify_pair(bytes, &image)?;
    }
    Ok(config)
}

pub fn backup_history(
    boot: &Path,
    config: &Path,
    context: DeploymentContext<'_>,
    policy: &RetentionPolicy,
) -> Result<BackupHistory, PublishError> {
    let (boot, directory, config) = deployment_paths(boot, config)?;
    for &target in context.scope.targets() {
        if context
            .resolver
            .config_volume(target)
            .map_err(|e| PublishError::Configuration(e.to_string()))?
            != boot
        {
            return Err(PublishError::Configuration(format!(
                "{target}: wrong config volume"
            )));
        }
    }
    let volume = context
        .resolver
        .open_checked_root(&boot, context.resolver.expected_esp())?;
    read_history(&volume, &boot, &directory, &config, policy)
}

impl LockedConfig {
    /// Select against the same mounted root and active revision as publication.
    pub fn backup_history(
        &self,
        before: &crate::config::Document,
        policy: &RetentionPolicy,
    ) -> Result<BackupHistory, PublishError> {
        let history = read_history(
            &self.volume,
            &self.boot,
            &self.directory,
            &self.config,
            policy,
        )?;
        if history.active_config()? != before.to_string() {
            return Err(PublishError::StaleConfig);
        }
        Ok(history)
    }
}

fn read_history(
    volume: &MountedRoot,
    boot: &Path,
    directory: &Path,
    config: &Path,
    policy: &RetentionPolicy,
) -> Result<BackupHistory, PublishError> {
    require_no_pending_enrollment(Some(boot), config)?;
    // A damaged or absent live menu does not invalidate retained copies.
    let read_active = || {
        volume
            .text(config)
            .map_err(|error| format!("cannot read active menu {}: {error}", config.display()))
    };
    let active = read_active();
    let store = volume.state(directory).join(BACKUPS);
    let order = BackupOrder::read(volume, &store)?;
    let mut ids = order.generations.keys().cloned().collect::<BTreeSet<_>>();
    match volume.directory(&store) {
        Ok(dir) => {
            for entry in fs::read_dir(descriptor_path(&dir))? {
                if let Some(name) = entry?.file_name().to_str()
                    && layout::prefix(name).is_some()
                {
                    ids.insert(name.into());
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let mut ranks = BTreeSet::new();
    let mut ambiguous = BTreeSet::new();
    for generation in order
        .generations
        .values()
        .filter(|g| g.state == BackupState::Committed)
    {
        if generation.rank == 0 || !ranks.insert(generation.rank) {
            ambiguous.insert(generation.rank);
        }
    }
    let mut records = Vec::new();
    for id in ids {
        let path = store.join(&id);
        let generation = order.generations.get(&id);
        let result = generation
            .ok_or_else(|| PublishError::Configuration("missing from backup order".into()))
            .and_then(|g| verified(volume, &path, g));
        records.push(BackupRecord {
            id,
            rank: generation
                .filter(|g| g.state == BackupState::Committed && !ambiguous.contains(&g.rank))
                .map(|g| g.rank),
            paired: generation.is_some_and(|g| !g.plain),
            staged: generation.is_some_and(|g| g.state == BackupState::Staged),
            pinned: policy.pinned_backups.iter().any(|p| boot.join(p) == path),
            active: result
                .as_ref()
                .is_ok_and(|s| Some(s) == active.as_ref().ok()),
            error: result.as_ref().err().map(ToString::to_string),
            config: result.ok(),
        });
    }
    records.sort_by_key(|r| std::cmp::Reverse(r.rank));
    require_no_pending_enrollment(Some(boot), config)?;
    volume.verify()?;
    if active != read_active()
        || order.generations != BackupOrder::read(volume, &store)?.generations
    {
        return Err(PublishError::StaleConfig);
    }
    Ok(BackupHistory { active, records })
}
