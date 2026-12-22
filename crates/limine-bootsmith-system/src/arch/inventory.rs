//! Installed kernel evidence, including incomplete discovery.
use super::*;
use std::process::Command;

#[derive(Debug, Clone, Error)]
#[error("cannot establish kernel inventory at {path}: {source}")]
pub struct DiscoveryIssue {
    pub path: PathBuf,
    #[source]
    pub source: std::sync::Arc<io::Error>,
    pub version: Option<String>,
    pub owner: Option<Pkgbase>,
    pub base: Option<Pkgbase>,
}

#[derive(Debug)]
pub struct KernelInventory {
    kernels: BTreeMap<String, InstalledKernel>,
    issues: Vec<DiscoveryIssue>,
}

/// Evidence for decisions that infer removal from absence.
pub struct CompleteInventory<'a>(&'a KernelInventory);

impl CompleteInventory<'_> {
    pub(super) fn installed(&self) -> impl Iterator<Item = &Pkgbase> {
        self.0.kernels().map(InstalledKernel::pkgbase)
    }
}

impl KernelInventory {
    /// The caller attests that these are all installed kernels in scope.
    pub fn authoritative(
        kernels: impl IntoIterator<Item = InstalledKernel>,
    ) -> Result<Self, UpdateError> {
        let mut inventory = Self {
            kernels: BTreeMap::new(),
            issues: Vec::new(),
        };
        for kernel in kernels {
            let version = kernel.version.clone();
            if inventory.kernels.insert(version.clone(), kernel).is_some() {
                return Err(UpdateError::InvalidTarget(version));
            }
        }
        Ok(inventory)
    }

    pub fn complete(&self) -> Result<CompleteInventory<'_>, UpdateError> {
        if self.issues.is_empty() {
            Ok(CompleteInventory(self))
        } else {
            Err(UpdateError::IncompleteInventory(
                self.issues
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; "),
            ))
        }
    }

    pub fn issues(&self) -> &[DiscoveryIssue] {
        &self.issues
    }

    // A failed probe may still establish a target's package identity.
    // These records can capture removal intent, but cannot authorize removal.
    pub(super) fn package_members<'a>(
        &'a self,
        package: &'a Pkgbase,
    ) -> impl Iterator<Item = (&'a str, &'a Pkgbase)> {
        let installed = self
            .kernels()
            .filter(move |kernel| {
                kernel.pkgbase() == package || kernel.owner.as_ref() == Some(package)
            })
            .map(|kernel| (kernel.version(), kernel.pkgbase()));
        let partial = self
            .issues
            .iter()
            .filter(move |issue| {
                issue.base.as_ref() == Some(package) || issue.owner.as_ref() == Some(package)
            })
            .filter_map(|issue| Some((issue.version.as_deref()?, issue.base.as_ref()?)));
        installed.chain(partial)
    }

    pub(super) fn base_for_version(&self, version: &str) -> Option<&Pkgbase> {
        self.kernels
            .get(version)
            .map(InstalledKernel::pkgbase)
            .or_else(|| {
                self.issues
                    .iter()
                    .find(|issue| issue.version.as_deref() == Some(version))?
                    .base
                    .as_ref()
            })
    }

    pub fn kernels(&self) -> impl Iterator<Item = &InstalledKernel> {
        self.kernels.values()
    }

    pub fn discover(modules: &Path) -> Result<Self, UpdateError> {
        Self::scan(modules, None)
    }

    pub fn pacman(modules: &Path) -> Result<Self, UpdateError> {
        let output = Command::new("pacman")
            .arg("-Ql")
            .output()
            .map_err(|error| {
                io::Error::other(format!(
                    "could not run pacman -Ql to scan installed file ownership: {error}"
                ))
            })?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "pacman -Ql could not scan installed file ownership ({}). Check the package database and retry. {}",
                output.status, String::from_utf8_lossy(&output.stderr).trim()
            ))
            .into());
        }
        let modules = modules.canonicalize()?;
        let mut owners = BTreeMap::<PathBuf, Pkgbase>::new();
        let output = String::from_utf8_lossy(&output.stdout);
        for line in output.lines() {
            let (package, path) = line
                .split_once(' ')
                .ok_or_else(|| io::Error::other("malformed pacman ownership record"))?;
            let path = Path::new(path);
            if path.parent().and_then(Path::parent) == Some(modules.as_path())
                && matches!(
                    path.file_name().and_then(|name| name.to_str()),
                    Some("pkgbase" | "modules.builtin" | "vmlinuz")
                )
            {
                let owner = package.parse()?;
                if owners.insert(path.into(), owner).is_some() {
                    return Err(io::Error::other(format!(
                        "multiple installed packages own {}",
                        path.display()
                    ))
                    .into());
                }
            }
        }

        Self::scan(&modules, Some(&owners))
    }

    fn scan(
        modules: &Path,
        owners: Option<&BTreeMap<PathBuf, Pkgbase>>,
    ) -> Result<Self, UpdateError> {
        let mut directories = BTreeSet::new();
        for entry in fs::read_dir(modules)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                directories.insert(entry.path());
            }
        }
        // A missing package-owned directory must not disappear from the scan.
        if let Some(owners) = owners {
            directories.extend(owners.keys().filter_map(|p| p.parent().map(Path::to_owned)));
        }
        let mut inventory = Self::authoritative([])?;
        for directory in directories {
            let owner = owners
                .and_then(|map| {
                    ["pkgbase", "modules.builtin", "vmlinuz"]
                        .iter()
                        .find_map(|name| map.get(&directory.join(name)))
                })
                .cloned();
            if owners.is_some() && owner.is_none() {
                continue;
            }
            match inspect(&directory, owners, owner) {
                Ok(Some(kernel)) => {
                    inventory.kernels.insert(kernel.version.clone(), kernel);
                }
                Ok(None) => {}
                Err(issue) => inventory.issues.push(issue),
            }
        }
        Ok(inventory)
    }
}

fn inspect(
    directory: &Path,
    owners: Option<&BTreeMap<PathBuf, Pkgbase>>,
    owner: Option<Pkgbase>,
) -> Result<Option<InstalledKernel>, DiscoveryIssue> {
    let issue = |path: &Path, base: Option<&Pkgbase>, source| DiscoveryIssue {
        path: path.into(),
        base: base.cloned(),
        source: std::sync::Arc::new(source),
        owner: owner.clone(),
        version: directory
            .file_name()
            .and_then(|v| v.to_str())
            .map(str::to_owned),
    };
    let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidData, msg.to_owned());
    let present = |name: &str, base: Option<&Pkgbase>| {
        let path = directory.join(name);
        match fs::metadata(&path) {
            Ok(meta) if meta.is_file() => Ok(true),
            Ok(_) => Err(issue(&path, base, invalid("expected a regular file"))),
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && !owners.is_some_and(|map| map.contains_key(&path)) =>
            {
                match path.symlink_metadata() {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                    Err(e) => Err(issue(&path, base, e)),
                    Ok(_) => Err(issue(&path, base, error)),
                }
            }
            Err(error) => Err(issue(&path, base, error)),
        }
    };
    if !directory
        .symlink_metadata()
        .map_err(|e| issue(directory, None, e))?
        .is_dir()
    {
        return Err(issue(
            directory,
            None,
            invalid("expected a kernel directory"),
        ));
    }
    let path = directory.join("pkgbase");
    if !present("pkgbase", None)? {
        if owner.is_some() || present("vmlinuz", None)? || present("modules.builtin", None)? {
            return Err(issue(&path, None, invalid("missing package base")));
        }
        return Ok(None);
    }
    let base: Pkgbase = fs::read_to_string(&path)
        .map_err(|e| issue(&path, None, e))?
        .trim()
        .parse()
        .map_err(|e| issue(&path, None, io::Error::new(io::ErrorKind::InvalidData, e)))?;
    let image = present("vmlinuz", Some(&base))?;
    let builtin = present("modules.builtin", Some(&base))?;
    if !image && !builtin {
        return Err(issue(
            directory,
            Some(&base),
            invalid("missing kernel image and modules.builtin"),
        ));
    }
    let version = directory
        .file_name()
        .and_then(|v| v.to_str())
        .filter(|v| valid_version(v))
        .ok_or_else(|| issue(directory, Some(&base), invalid("invalid kernel version")))?;
    Ok(Some(InstalledKernel {
        version: version.into(),
        base,
        directory: directory.into(),
        owner,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use limine_config::semantic::ValidationScope;

    #[test]
    fn package_evidence_survives_missing_directories_and_hidden_duplicates() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::create_dir(root.join("unrelated")).unwrap();
        assert!(KernelInventory::discover(root).unwrap().complete().is_ok());
        let mut owners = BTreeMap::new();
        for version in ["6.1", "6.2"] {
            let path = root.join(version);
            owners.insert(path.join("pkgbase"), "pkg".parse().unwrap());
            owners.insert(path.join("vmlinuz"), "pkg".parse().unwrap());
        }
        let missing = KernelInventory::scan(root, Some(&owners)).unwrap();
        assert_eq!(missing.issues().len(), 2);
        for version in ["6.1", "6.2"] {
            let path = root.join(version);
            fs::create_dir(&path).unwrap();
            fs::write(path.join("pkgbase"), "linux").unwrap();
        }
        fs::write(root.join("6.1/vmlinuz"), "kernel").unwrap();
        let inventory = KernelInventory::scan(root, Some(&owners)).unwrap();
        assert_eq!(inventory.kernels().count(), 1);
        assert!(inventory.complete().is_err());
        let group = ManagedGroup::new(
            "1234567890abcdef1234567890abcdef".parse().unwrap(),
            EntryTitle::new("Test").unwrap(),
        )
        .unwrap();
        let options = UpdateOptions::new(group);
        let scope = ValidationScope::Single("UEFI/x86-64/x86-64".parse().unwrap());
        let plan = KernelBuildPlan::new(
            &inventory,
            &RebuildRequest::All,
            &options,
            &scope,
            &["booster"],
        )
        .unwrap();
        assert!(!plan.has_builds());
        assert!(matches!(
            plan.require_unique(),
            Err(UpdateError::DuplicatePkgbase)
        ));
    }
}
