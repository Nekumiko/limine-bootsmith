use super::super::{hash_bytes, hash_reader};
use super::*;

const RETIRED: &str = ".bootsmith-retired-";

pub(super) struct Plan {
    root: MountedRoot,
    // Producers hold a shared lock from staging through publication.
    _guard: fs::File,
    candidates: Vec<Candidate>,
}

struct Candidate {
    directory: PathBuf,
    files: BTreeMap<PathBuf, Blake2bDigest>,
    manifest: Option<Blake2bDigest>,
    bytes: u64,
}

fn temporary(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|suffix| {
        suffix.len() == 6 && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
    })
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
        let directory = store.canonicalize()?;
        if directory.starts_with(boot)
            || boot.starts_with(&directory)
            || directory.parent().is_none()
            || store.symlink_metadata()?.is_symlink()
        {
            return Err(PublishError::InvalidPath(store.into()));
        }
        let root = MountedRoot::open(&directory, None)?;
        let guard = root.directory(&directory)?;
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
                    if candidate.manifest.is_some() {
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
            if let Some(digest) = candidate.manifest {
                let retired = root.path().join(format!("{RETIRED}{digest}"));
                if directory != retired {
                    root.rename_noreplace(&directory, &retired)?;
                    sync_directory(root, root.path(), PublishStep::CleanupSynced, observer)?;
                    directory = retired;
                }
            }
            // Keep the manifest until all payloads are gone so a retry can
            // validate the remaining files even after an interrupted unlink.
            let manifest = candidate
                .manifest
                .map(|hash| (PathBuf::from("entries.toml"), hash));
            for (file, digest) in candidate.files.into_iter().chain(manifest) {
                let path = directory.join(file);
                if hash_reader(root.file(&path)?)? != digest {
                    return Err(PublishError::Collision(path));
                }
                delete_retired(root, &path, false, observer)?;
            }
            delete_retired(root, &directory, true, observer)?;
            sync_directory(root, root.path(), PublishStep::CleanupSynced, observer)?;
        }
        Ok(())
    }
}

impl Candidate {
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
        let build = temporary(name, ".bootsmith-build-");
        let stage = temporary(name, ".bootsmith-stage-");
        let retired = name.starts_with(RETIRED);
        let digest = name
            .strip_prefix(RETIRED)
            .unwrap_or(name)
            .parse::<Blake2bDigest>()
            .ok();
        if !build && !stage && digest.is_none() {
            return Ok(None);
        }
        let handle = root.directory(directory)?;
        let mut entries = fs::read_dir(descriptor_path(&handle))?
            .map(|e| e.map(|e| PathBuf::from(e.file_name())))
            .collect::<io::Result<BTreeSet<_>>>()?;
        let mut candidate = Self {
            directory: directory.into(),
            files: BTreeMap::new(),
            manifest: None,
            bytes: 0,
        };
        if let Some(hash) = digest {
            if retired && entries.is_empty() {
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
            candidate.manifest = Some(hash);
            candidate.bytes += source.len() as u64;
        }
        for file in entries {
            let path = directory.join(&file);
            let name = file.to_str().unwrap_or_default();
            if build && !matches!(name, "vmlinuz" | "normal-output" | "fallback-output") {
                return Ok(None);
            }
            let handle = root.file(&path)?;
            candidate.bytes += handle.metadata()?.len();
            let hash = hash_reader(handle)?;
            if stage && name != "entries.toml" && name != format!("{hash}.bin") {
                return Ok(None);
            }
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
