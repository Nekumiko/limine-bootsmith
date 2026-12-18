//! Producer location, lock and disposable allocation boundary.
use super::{PublishError, volume::MountedRoot};
use crate::managed::MachineId;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

pub fn resolve_prospective_path(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    for ancestor in path.ancestors() {
        match ancestor.canonicalize() {
            Ok(base) => {
                let remainder = path.strip_prefix(ancestor).expect("ancestor prefix");
                if remainder
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))
                {
                    return Ok(base.join(remainder));
                }
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other(format!(
        "cannot resolve {} to a directory",
        path.display()
    )))
}

const WORK: &str = ".bootsmith-work";
const OWNER: &str = ".owner";
pub(super) const INIT: &str = ".init-";
pub(super) const BUILD: &str = "build-";
pub(super) const STAGE: &str = "stage-";

pub(super) fn work_path(root: &MountedRoot, machine: MachineId) -> PathBuf {
    root.path().join(WORK).join(machine.to_string())
}

fn marker(machine: MachineId) -> String {
    format!("limine-bootsmith\n{machine}\n")
}

pub(super) fn verify_workspace(
    root: &MountedRoot,
    path: &Path,
    machine: MachineId,
) -> Result<(), PublishError> {
    root.directory(path)?;
    if root.text(&path.join(OWNER))? != marker(machine) {
        return Err(PublishError::Collision(path.into()));
    }
    Ok(())
}

pub(super) fn open_root(path: &Path) -> Result<MountedRoot, PublishError> {
    let directory = path.canonicalize()?;
    if directory.parent().is_none() || path.symlink_metadata()?.is_symlink() {
        return Err(PublishError::InvalidPath(path.into()));
    }
    MountedRoot::open(&directory, None)
}

fn initialize(root: &MountedRoot, machine: MachineId) -> Result<PathBuf, PublishError> {
    let workspace = work_path(root, machine);
    let parent = root.path().join(WORK);
    match root.mkdir(&parent) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let handle = root.directory(&parent)?;
    match root.directory(&workspace) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let init = tempfile::Builder::new()
                .prefix(INIT)
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in(&parent)?;
            let receipt = init.path().join(OWNER);
            fs::write(&receipt, marker(machine))?;
            root.file(&receipt)?.sync_all()?;
            root.directory(init.path())?.sync_all()?;
            match root.rename_noreplace(init.path(), &workspace) {
                Ok(()) => {
                    let _ = init.keep();
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(e) => return Err(e.into()),
    }
    verify_workspace(root, &workspace, machine)?;
    // A previous creator may have stopped just after creating or renaming a directory.
    // Retry both durability barriers even when the workspace already exists.
    handle.sync_all()?;
    root.directory(root.path())?.sync_all()?;
    Ok(workspace)
}

/// Producers hold the store lock until publication finishes.
pub struct ProducerStore {
    root: MountedRoot,
    guard: File,
    workspace: PathBuf,
    machine: MachineId,
}

/// A producer cannot release its lock while a build still owns scratch space.
///
/// ```compile_fail
/// use limine_bootsmith_core::manifest::ProducerStore;
/// fn release(store: ProducerStore) {
///     let build = store.build_directory().unwrap();
///     drop(store);
///     let _ = build.path();
/// }
/// ```
pub struct BuildDirectory<'store> {
    directory: tempfile::TempDir,
    _store: &'store ProducerStore,
}

impl BuildDirectory<'_> {
    pub fn path(&self) -> &Path {
        self.directory.path()
    }
}

impl ProducerStore {
    pub fn open_for_update(
        lock: &super::LockedConfig,
        directory: &Path,
        machine: MachineId,
    ) -> Result<Self, PublishError> {
        let resolved = resolve_prospective_path(directory)?;
        if lock.boot_directory().starts_with(&resolved) || lock.contains_staging_path(&resolved)? {
            return Err(PublishError::Configuration(format!(
                "the producer store must be outside the boot volume: {}",
                directory.display()
            )));
        }
        // Validate the actual binding before creating a workspace.
        fs::create_dir_all(directory)?;
        let root = open_root(directory)?;
        if root.path() != resolved || lock.contains_staging_path(root.path())? {
            return Err(PublishError::InvalidPath(directory.into()));
        }
        Self::acquire(root, machine)
    }

    pub fn open(directory: &Path, machine: MachineId) -> Result<Self, PublishError> {
        fs::create_dir_all(directory)?;
        Self::acquire(open_root(directory)?, machine)
    }

    fn acquire(root: MountedRoot, machine: MachineId) -> Result<Self, PublishError> {
        let guard = root.directory(root.path())?;
        guard.lock_shared()?;
        root.verify()?;
        let workspace = initialize(&root, machine)?;
        Ok(Self {
            root,
            guard,
            workspace,
            machine,
        })
    }

    pub fn directory(&self) -> &Path {
        self.root.path()
    }

    fn allocate(&self, prefix: &str) -> Result<tempfile::TempDir, PublishError> {
        self.root.verify()?;
        verify_workspace(&self.root, &self.workspace, self.machine)?;
        Ok(tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(&self.workspace)?)
    }

    pub fn build_directory(&self) -> Result<BuildDirectory<'_>, PublishError> {
        Ok(BuildDirectory {
            directory: self.allocate(BUILD)?,
            _store: self,
        })
    }

    pub(crate) fn stage(&self) -> Result<tempfile::TempDir, PublishError> {
        self.allocate(STAGE)
    }

    pub(crate) fn commit(
        &self,
        stage: tempfile::TempDir,
        generation: &Path,
    ) -> Result<(), PublishError> {
        self.root.verify()?;
        verify_workspace(&self.root, &self.workspace, self.machine)?;
        match self.root.rename_noreplace(stage.path(), generation) {
            Ok(()) => {
                let _ = stage.keep();
            }
            // A concurrent producer may have published the same generation.
            // The caller verifies the winning manifest and all its payloads.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    pub(crate) fn sync(&self) -> Result<(), PublishError> {
        self.root.verify()?;
        self.guard.sync_all()?;
        self.root.directory(&self.workspace)?.sync_all()?;
        Ok(())
    }
}

// A generator may outlive its parent. A lock on the producer alone cannot
// prove inactivity once the parent dies. Record a dedicated process group.
const RUNNING: &str = ".generator-";

pub struct GeneratorActivity(tempfile::NamedTempFile);

impl GeneratorActivity {
    pub fn starting(workspace: &Path) -> io::Result<Self> {
        let mut file = tempfile::Builder::new()
            .prefix(RUNNING)
            .tempfile_in(workspace)?;
        writeln!(
            file,
            "{}",
            fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()
        )?;
        writeln!(file, "{}", fs::read_link("/proc/self/ns/pid")?.display())?;
        Ok(Self(file))
    }
    pub fn started(&mut self, group: u32) -> io::Result<()> {
        writeln!(self.0, "{group}")
    }
}

pub(super) fn check_activity(root: &MountedRoot, path: &Path) -> Result<(), PublishError> {
    if !path
        .file_name()
        .is_some_and(|n| n.as_encoded_bytes().starts_with(RUNNING.as_bytes()))
    {
        return Ok(());
    }
    let text = root.text(path)?;
    let mut lines = text.lines();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let namespace = fs::read_link("/proc/self/ns/pid")?;
    let recorded = lines.next().unwrap_or_default();
    if recorded.len() == 36
        && recorded.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        && recorded != boot.trim()
    {
        return Ok(());
    }
    if recorded == boot.trim()
        && text.ends_with('\n')
        && lines.next() == namespace.to_str()
        && let Some(group) = lines
            .next()
            .and_then(|id| id.parse::<i32>().ok())
            .filter(|id| *id > 1)
            .and_then(rustix::process::Pid::from_raw)
        && lines.next().is_none()
        && rustix::process::test_kill_process_group(group) == Err(rustix::io::Errno::SRCH)
    {
        return Ok(());
    }
    Err(PublishError::Configuration(format!(
        "cannot confirm generator has stopped for {}",
        path.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn interrupted_manifest_commit_reuses_only_verified_generations() {
        use crate::config::EntryTitle;
        use crate::managed::{BootVariant, KernelKey, ManagedGroup};
        let temp = tempfile::tempdir().unwrap();
        let machine = "1234567890abcdef1234567890abcdef".parse().unwrap();
        let store = ProducerStore::open(temp.path(), machine).unwrap();
        let group = ManagedGroup::new(machine, EntryTitle::new("Test").unwrap()).unwrap();
        let keys = [KernelKey::new(
            "linux".parse().unwrap(),
            BootVariant::Normal,
        )];
        let manifest = store.persist(&group, &[], &keys).unwrap();
        let bytes = fs::read(&manifest).unwrap();
        let generation = manifest.parent().unwrap();
        let stage = store.workspace.join("stage-interrupted");
        fs::rename(generation, &stage).unwrap();
        // An abandoned stage cannot hide a missing generation.
        let retry = store.persist(&group, &[], &keys).unwrap();
        assert_eq!(retry, manifest);
        assert_eq!(bytes, fs::read(&retry).unwrap());
        // Replay a completed rename before the parent sync.
        fs::rename(generation, store.workspace.join("stage-second")).unwrap();
        store.root.rename_noreplace(&stage, generation).unwrap();
        assert_eq!(store.persist(&group, &[], &keys).unwrap(), manifest);
        let next = store.stage().unwrap();
        fs::write(next.path().join("entries.toml"), b"other").unwrap();
        store.commit(next, generation).unwrap();
        assert_eq!(bytes, fs::read(&retry).unwrap());
        fs::write(&manifest, b"damaged").unwrap();
        assert!(store.persist(&group, &[], &keys).is_err());
        assert_eq!(fs::read(&manifest).unwrap(), b"damaged");
    }

    #[test]
    fn prospective_paths_resolve_only_existing_ancestors() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        symlink(&base, base.join("link")).unwrap();
        assert_eq!(
            resolve_prospective_path(&base.join("link/missing/store")).unwrap(),
            base.join("missing/store")
        );
        assert!(resolve_prospective_path(&base.join("missing/../store")).is_err());
        assert_eq!(
            resolve_prospective_path(Path::new(".")).unwrap(),
            fs::canonicalize(".").unwrap()
        );
    }
}
