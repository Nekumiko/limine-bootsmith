//! Compare resolved artifacts with the installation's ownership records.
use super::{
    ArtifactIdentity, PublishError, disk::identity, layout, publish::deployment_paths,
    retention::AssetInventory, volume::MountedRoot,
};
use crate::{
    config::semantic::{Blake2bDigest, FileRole},
    managed::{KernelKey, MachineId},
};
use std::{
    io,
    path::{Path, PathBuf},
};

#[derive(Default, PartialEq, Eq)]
pub struct ManagedDigests {
    boot: PathBuf,
    records: Vec<(PathBuf, Option<ArtifactIdentity>, layout::AssetRecord)>,
}
impl ManagedDigests {
    pub fn read(boot: &Path, config: &Path) -> Result<Self, PublishError> {
        // A preview of a new output directory has no deployed files yet.
        if !boot.try_exists()? {
            return Ok(Self::default());
        }
        let (boot, directory, _) = deployment_paths(boot, config)?;
        let volume = MountedRoot::open(&boot, None)?;
        let inventory = AssetInventory::read(&volume, &directory)?;
        let mut records = Vec::new();
        for (relative, record) in inventory.assets {
            let path = boot.join(relative);
            let id = match volume.regular_handle(&path) {
                Ok(file) => Some(identity(&boot, &path, &file.metadata()?)?),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            records.push((path, id, record));
        }
        volume.verify()?;
        Ok(Self { boot, records })
    }

    pub fn tracks(&self, volume: &Path, relative: &Path) -> bool {
        volume == self.boot
            && self
                .records
                .iter()
                .any(|(path, _, _)| path.strip_prefix(volume) == Ok(relative))
    }

    /// Content equality alone cannot establish the owner of a boot entry.
    pub fn matches_kernel(
        &self,
        id: &ArtifactIdentity,
        machine: MachineId,
        key: &KernelKey,
        role: FileRole,
    ) -> bool {
        if id.volume() != self.boot {
            return false;
        }
        let mut found = false;
        for (_, identity, record) in &self.records {
            if identity.as_ref().is_some_and(|other| other.same_file(id)) {
                if !record.matches_kernel(machine, key, role) {
                    return false;
                }
                found = true;
            }
        }
        found
    }

    pub fn expected(&self, id: &ArtifactIdentity) -> io::Result<Option<Blake2bDigest>> {
        let mut expected = None;
        for (path, record, asset) in &self.records {
            let digest = &asset.digest;
            let matches = (id.volume() == self.boot && id.file() == path)
                || record.as_ref().is_some_and(|other| other.same_file(id));
            if matches && expected.replace(*digest).is_some_and(|old| old != *digest) {
                return Err(io::Error::other(format!(
                    "conflicting inventory records for {}",
                    id.file().display()
                )));
            }
        }
        if expected.is_none()
            && id.volume() == self.boot
            && id.file().strip_prefix(&self.boot).is_ok_and(|relative| {
                relative.starts_with(layout::ROOT)
                    && relative
                        .file_stem()
                        .and_then(|v| v.to_str())
                        .and_then(layout::prefix)
                        .is_some()
            })
        {
            return Err(io::Error::other(format!(
                "no managed inventory record for {}. Rebuild the owning kernel or redeploy its manifest",
                id.file().display()
            )));
        }
        Ok(expected)
    }

    pub fn check(&self, id: &ArtifactIdentity, digest: Blake2bDigest) -> io::Result<()> {
        if self.expected(id)?.is_some_and(|value| value != digest) {
            return Err(io::Error::other(format!(
                "{} differs from the managed inventory. Rebuild the owning kernel with limine-bootsmith rebuild or redeploy the original manifest",
                id.file().display()
            )));
        }
        Ok(())
    }
}
