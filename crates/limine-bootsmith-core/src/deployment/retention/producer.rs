use super::super::producer as workspace;
use super::super::{hash_bytes, hash_reader};
use super::*;
use std::os::unix::fs::MetadataExt;

const RETIRED: &str = ".bootsmith-retired-";

pub(super) struct Plan {
    root: MountedRoot,
    // Producers hold a shared lock from staging through publication.
    _guard: fs::File,
    candidates: Vec<Candidate>,
}

#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Generation(Blake2bDigest),
    RetiredEmpty,
    Workspace(MachineId),
    Initialization(MachineId),
}

struct Candidate {
    directory: PathBuf,
    files: BTreeMap<PathBuf, Blake2bDigest>,
    directories: Vec<(PathBuf, u64)>,
    kind: Kind,
    bytes: u64,
}

impl Plan {
    pub(super) fn scan(
        store: &Path,
        boot: &Path,
        machine: MachineId,
        live: &std::collections::HashSet<Blake2bDigest>,
        report: &mut PruneReport,
    ) -> Result<Option<Self>, PublishError> {
        if !store.try_exists()? {
            return Ok(None);
        }
        let root = workspace::open_root(store)?;
        let directory = root.path();
        if directory.starts_with(boot) || boot.starts_with(directory) {
            return Err(PublishError::InvalidPath(store.into()));
        }
        let guard = root.directory(directory)?;
        guard.try_lock().map_err(|error| {
            PublishError::Configuration(format!(
                "could not lock build store {} for cleanup: {error}",
                directory.display()
            ))
        })?;
        let mut candidates = Vec::new();
        for entry in fs::read_dir(descriptor_path(&guard))? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let path = directory.join(entry.file_name());
            match Candidate::inspect(&root, &path, machine, live) {
                Ok(Some(candidate)) => {
                    report.reclaimed_bytes += candidate.bytes;
                    if matches!(candidate.kind, Kind::Generation(_)) {
                        report.builds.push(path);
                    } else {
                        report.temporary.push(path);
                    }
                    candidates.push(candidate);
                }
                Ok(None) => {}
                Err(error) => report
                    .blockers
                    .push(format!("kept unverified build {}: {error}", path.display())),
            }
        }
        let work = workspace::work_path(&root, machine);
        let parent = work.parent().expect("machine workspace");
        match root.directory(parent) {
            Ok(handle) => {
                for entry in fs::read_dir(descriptor_path(&handle))? {
                    let entry = entry?;
                    let name = entry.file_name();
                    let path = parent.join(&name);
                    if path == work {
                        workspace::verify_workspace(&root, &path, machine)?;
                        let handle = root.directory(&path)?;
                        for allocation in fs::read_dir(descriptor_path(&handle))? {
                            let allocation = allocation?;
                            let name = allocation.file_name();
                            if !name.to_str().is_some_and(|s| {
                                s.starts_with(workspace::BUILD) || s.starts_with(workspace::STAGE)
                            }) {
                                continue;
                            }
                            Candidate::plan_work(
                                &root,
                                path.join(name),
                                Kind::Workspace(machine),
                                report,
                                &mut candidates,
                            );
                        }
                    } else if name
                        .as_encoded_bytes()
                        .starts_with(workspace::INIT.as_bytes())
                        && workspace::verify_workspace(&root, &path, machine).is_ok()
                    {
                        Candidate::plan_work(
                            &root,
                            path,
                            Kind::Initialization(machine),
                            report,
                            &mut candidates,
                        );
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        root.verify()?;
        Ok(Some(Self {
            root,
            _guard: guard,
            candidates,
        }))
    }

    pub(super) fn apply(self, observer: &mut impl PublishObserver) -> Result<(), PublishError> {
        let root = &self.root;
        root.verify()?;
        for candidate in self.candidates {
            let mut directory = candidate.directory;
            let manifest = match candidate.kind {
                Kind::Workspace(machine) | Kind::Initialization(machine) => {
                    let owner = if matches!(candidate.kind, Kind::Initialization(_)) {
                        directory.clone()
                    } else {
                        workspace::work_path(root, machine)
                    };
                    workspace::verify_workspace(root, &owner, machine)?;
                    let now = Candidate::work(root, directory.clone(), candidate.kind)?;
                    if now.directories != candidate.directories || now.files != candidate.files {
                        return Err(PublishError::Collision(directory));
                    }
                    None
                }
                Kind::RetiredEmpty => None,
                Kind::Generation(digest) => {
                    if hash_reader(root.file(&directory.join("entries.toml"))?)? != digest {
                        return Err(PublishError::Collision(directory));
                    }
                    let retired = root.path().join(format!("{RETIRED}{digest}"));
                    if directory != retired {
                        root.rename_noreplace(&directory, &retired)?;
                        sync_directory(root, root.path(), PublishStep::CleanupSynced, observer)?;
                        directory = retired;
                    }
                    // Keep the manifest until all payloads are gone so a retry
                    // can still validate a partially retired generation.
                    Some((PathBuf::from("entries.toml"), digest))
                }
            };
            for (file, digest) in candidate.files.into_iter().chain(manifest) {
                let path = directory.join(file);
                delete_checked(root, &path, false, observer, || {
                    if hash_reader(root.file(&path)?)? != digest {
                        return Err(PublishError::Collision(path.clone()));
                    }
                    Ok(())
                })?;
            }
            if candidate.directories.is_empty() {
                delete_retired(root, &directory, true, observer)?;
            } else {
                for (relative, inode) in candidate.directories.into_iter().rev() {
                    let path = directory.join(relative);
                    delete_checked(root, &path, true, observer, || {
                        if root.directory(&path)?.metadata()?.ino() != inode {
                            return Err(PublishError::Collision(path.clone()));
                        }
                        Ok(())
                    })?;
                }
            }
            sync_directory(
                root,
                directory.parent().expect("store child"),
                PublishStep::CleanupSynced,
                observer,
            )?;
        }
        Ok(())
    }
}

impl Candidate {
    fn plan_work(
        root: &MountedRoot,
        path: PathBuf,
        kind: Kind,
        report: &mut PruneReport,
        candidates: &mut Vec<Self>,
    ) {
        match Self::work(root, path.clone(), kind) {
            Ok(candidate) => {
                report.reclaimed_bytes += candidate.bytes;
                report.temporary.push(path);
                candidates.push(candidate);
            }
            Err(error) => report.blockers.push(format!(
                "kept unverified workspace {}: {error}",
                path.display()
            )),
        }
    }

    // Only descend into verified disposable allocations, never through links
    // or across mounts. Record directories in parent-first order for retry.
    fn work(root: &MountedRoot, directory: PathBuf, kind: Kind) -> Result<Self, PublishError> {
        let mut files = BTreeMap::new();
        let mut directories = Vec::new();
        let mut bytes = 0;
        let mut pending = vec![PathBuf::new()];
        while let Some(relative) = pending.pop() {
            let handle = root.directory(&directory.join(&relative))?;
            let children = fs::read_dir(descriptor_path(&handle))?
                .map(|child| child.map(|e| relative.join(e.file_name())))
                .collect::<io::Result<BTreeSet<_>>>()?;
            directories.push((relative, handle.metadata()?.ino()));
            for child in children {
                let path = directory.join(&child);
                match root.directory(&path) {
                    Ok(_) => pending.push(child),
                    Err(e) if e.kind() == io::ErrorKind::NotADirectory => {
                        workspace::check_activity(root, &path)?;
                        let handle = root.file(&path)?;
                        bytes += handle.metadata()?.len();
                        files.insert(child, hash_reader(handle)?);
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(Self {
            directory,
            files,
            directories,
            kind,
            bytes,
        })
    }

    fn inspect(
        root: &MountedRoot,
        directory: &Path,
        machine: MachineId,
        live: &std::collections::HashSet<Blake2bDigest>,
    ) -> Result<Option<Self>, PublishError> {
        let name = directory
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let retired = name.starts_with(RETIRED);
        let digest = name
            .strip_prefix(RETIRED)
            .unwrap_or(name)
            .parse::<Blake2bDigest>()
            .ok();
        let Some(hash) = digest else { return Ok(None) };
        let handle = root.directory(directory)?;
        let mut entries = fs::read_dir(descriptor_path(&handle))?
            .map(|e| e.map(|e| PathBuf::from(e.file_name())))
            .collect::<io::Result<BTreeSet<_>>>()?;
        let mut candidate = Self {
            directory: directory.into(),
            files: BTreeMap::new(),
            kind: Kind::Generation(hash),
            directories: Vec::new(),
            bytes: 0,
        };
        if retired && entries.is_empty() {
            candidate.kind = Kind::RetiredEmpty;
            return Ok(Some(candidate));
        }
        let source = root.text(&directory.join("entries.toml"))?;
        if hash_bytes(source.as_bytes()) != hash {
            return Err(PublishError::Collision(directory.into()));
        }
        let Some(mut files) = crate::manifest::obsolete_build(&source, machine, live)
            .map_err(|e| PublishError::Configuration(e.to_string()))?
        else {
            return Ok(None);
        };
        entries.remove(Path::new("entries.toml"));
        if retired {
            files.retain(|file, _| entries.contains(file));
        }
        if !entries.iter().eq(files.keys()) {
            return Err(PublishError::InvalidPath(directory.into()));
        }
        candidate.files = files;

        candidate.bytes += source.len() as u64;
        for file in entries {
            let path = directory.join(&file);
            let handle = root.file(&path)?;
            candidate.bytes += handle.metadata()?.len();
            let hash = hash_reader(handle)?;
            if candidate
                .files
                .insert(file, hash)
                .is_some_and(|expected| expected != hash)
            {
                return Err(PublishError::Collision(path));
            }
        }
        Ok(Some(candidate))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{deployment::NoObserver, manifest::ProducerStore};
    use std::os::unix::fs::symlink;

    fn machine() -> MachineId {
        "1234567890abcdef1234567890abcdef".parse().unwrap()
    }

    fn scan(store: &Path) -> Result<(Plan, PruneReport), PublishError> {
        let mut report = PruneReport::default();
        let plan = Plan::scan(
            store,
            &store.with_file_name("boot"),
            machine(),
            &Default::default(),
            &mut report,
        )?
        .unwrap();
        Ok((plan, report))
    }

    #[test]
    fn concurrent_initialization_and_replaced_roots() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("store");
        let barrier = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    barrier.wait();
                    let store = ProducerStore::open(&path, machine()).unwrap();
                    let build = store.build_directory().unwrap();
                    assert!(build.path().is_dir());
                    assert!(scan(&path).is_err());
                });
            }
        });
        let store = ProducerStore::open(&path, machine()).unwrap();
        fs::rename(&path, temp.path().join("old")).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(store.build_directory().is_err());
    }

    #[test]
    fn ownership_and_symlinks_bound_reclamation() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("store");
        let work = path.join(".bootsmith-work");
        let foreign = work.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/build-other");
        fs::create_dir_all(&foreign).unwrap();
        let mine = work.join(machine().to_string());
        fs::create_dir(&mine).unwrap();
        assert!(ProducerStore::open(&path, machine()).is_err());
        fs::write(mine.join(".owner"), "incorrect").unwrap();
        assert!(ProducerStore::open(&path, machine()).is_err());
        fs::rename(&mine, work.join("quarantined")).unwrap();
        let store = ProducerStore::open(&path, machine()).unwrap();
        let stage = store.stage().unwrap().keep();
        let nested = stage.join("nested");
        fs::create_dir(&nested).unwrap();
        symlink(&foreign, nested.join("outside")).unwrap();
        drop(store);
        let (plan, report) = scan(&path).unwrap();
        assert!(!report.blockers.is_empty());
        plan.apply(&mut NoObserver).unwrap();
        assert!(foreign.exists() && stage.exists());
        fs::remove_file(nested.join("outside")).unwrap();
        let (plan, report) = scan(&path).unwrap();
        assert_eq!(report.temporary, std::slice::from_ref(&stage));
        fs::write(stage.join("new"), "changed").unwrap();
        assert!(plan.apply(&mut NoObserver).is_err());
        assert!(stage.join("new").exists());
        let changed = stage.join("new");
        let result = scan(&path).unwrap().0.apply(&mut |step, path: &Path| {
            if step == PublishStep::BeforeDeletion && path == changed {
                fs::write(path, "replaced")?;
            }
            Ok(())
        });
        assert!(matches!(result, Err(PublishError::Collision(_))));
        assert_eq!(fs::read_to_string(&changed).unwrap(), "replaced");
        scan(&path).unwrap().0.apply(&mut NoObserver).unwrap();
        assert!(foreign.exists() && !stage.exists());
    }

    #[test]
    fn interrupted_initialization_and_nested_cleanup_are_retryable() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("store");
        let store = ProducerStore::open(&path, machine()).unwrap();
        let stage = store.stage().unwrap().keep();
        drop(store);
        let work = path.join(".bootsmith-work");
        let init = work.join(".init-interrupted");
        fs::create_dir(&init).unwrap();
        fs::copy(
            work.join(machine().to_string()).join(".owner"),
            init.join(".owner"),
        )
        .unwrap();
        let unmarked = work.join(".init-unknown");
        fs::create_dir(&unmarked).unwrap();
        fs::create_dir(stage.join("nested")).unwrap();
        fs::write(stage.join("nested/output"), "first").unwrap();
        fs::write(stage.join("nested/second"), "second").unwrap();
        let mut count = 0;
        let result = scan(&path).unwrap().0.apply(&mut |step, path: &Path| {
            if step == PublishStep::BeforeDeletion && path.starts_with(&stage) {
                count += 1;
                if count == 2 {
                    return Err(io::Error::other("interrupted"));
                }
            }
            Ok(())
        });
        assert!(result.is_err() && stage.exists());
        scan(&path).unwrap().0.apply(&mut NoObserver).unwrap();
        assert!(unmarked.exists() && !init.exists() && !stage.exists());
        assert!(scan(&path).unwrap().1.temporary.is_empty());
    }
}
