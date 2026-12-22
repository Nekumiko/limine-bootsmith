use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use rustix::fs::{
    AtFlags, Mode, OFlags, RenameFlags, ResolveFlags, StatxFlags, mkdirat, openat2, renameat_with,
    statx, unlinkat,
};
use serde::{Deserialize, Serialize};

use super::PublishError;

/// Identifiers obtained independently from the installation's ESP.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EspIdentity {
    pub filesystem_uuid: String,
    pub partition_uuid: Option<String>,
}

pub fn verify_esp_volume(path: &Path, expected: &EspIdentity) -> Result<(), PublishError> {
    let path = path.canonicalize()?;
    MountedRoot::open(&path, Some(expected))?.verify()
}

impl EspIdentity {
    pub(super) fn same_volume(&self, other: &Self) -> bool {
        self.filesystem_uuid
            .eq_ignore_ascii_case(&other.filesystem_uuid)
            && match (&self.partition_uuid, &other.partition_uuid) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                (None, None) => true,
                _ => false,
            }
    }

    fn verify(&self, boot: &Path, mount_id: u64, root: &File) -> Result<(), PublishError> {
        let mounts = fs::read_to_string("/proc/thread-self/mountinfo")?;
        let mount = mounts.lines().find(|line| {
            line.split_ascii_whitespace()
                .next()
                .and_then(|id| id.parse().ok())
                == Some(mount_id)
        });
        let mismatch = |reason: &str| {
            PublishError::Configuration(format!(
                "{}: expected ESP UUID {}{}; observed mount {}; {reason}",
                boot.display(),
                self.filesystem_uuid,
                self.partition_uuid
                    .as_ref()
                    .map_or_else(String::new, |uuid| format!(" PARTUUID {uuid}")),
                mount.unwrap_or("<unavailable>")
            ))
        };
        let (fields, filesystem) = mount
            .and_then(|line| line.split_once(" - "))
            .ok_or_else(|| mismatch("mount disappeared"))?;
        let mut fields = fields.split_ascii_whitespace().skip(3);
        let mount_root = fields.next();
        let mount_point = fields.next().and_then(unescape_mount);
        if mount_root != Some("/") || mount_point.as_deref() != Some(boot) {
            return Err(mismatch("deployment requires the filesystem root"));
        }
        let mut filesystem = filesystem.split_ascii_whitespace();
        if filesystem.next() != Some("vfat") {
            return Err(mismatch("the mounted source is not a FAT filesystem"));
        }
        let source = filesystem
            .next()
            .ok_or_else(|| mismatch("no mount source"))?;
        let source = unescape_mount(source).ok_or_else(|| mismatch("invalid mount source"))?;
        let device = fs::metadata(&source).map_err(|error| mismatch(&error.to_string()))?;
        if !device.file_type().is_block_device() || device.rdev() != root.metadata()?.dev() {
            return Err(mismatch("mount source is not the observed block device"));
        }
        let probe = Command::new("blkid")
            .args(["-p", "-o", "export"])
            .arg(&source)
            .output()?;
        let values =
            std::str::from_utf8(&probe.stdout).map_err(|_| mismatch("invalid blkid output"))?;
        let value = |key: &str| {
            values.lines().find_map(|line| {
                let (name, value) = line.split_once('=')?;
                (name == key && !value.is_empty()).then_some(value)
            })
        };
        let uuid = value("UUID")
            .filter(|uuid| uuid.eq_ignore_ascii_case(&self.filesystem_uuid))
            .ok_or_else(|| mismatch("mounted source has a different identity"))?;
        if !probe.status.success()
            || self.partition_uuid.as_ref().is_some_and(|uuid| {
                !value("PART_ENTRY_UUID").is_some_and(|actual| actual.eq_ignore_ascii_case(uuid))
            })
        {
            return Err(mismatch("mounted source has a different identity"));
        }

        // A cloned ESP can have the same filesystem UUID. Match the available
        // device inventory, filtering by partition UUID when one was recorded.
        // blkid's implicit inventory may omit whole devices such as
        // unpartitioned loop disks. Probe the live block nodes explicitly.
        let mut nodes = std::collections::BTreeSet::from([source]);
        for entry in fs::read_dir("/sys/class/block")? {
            let node = Path::new("/dev").join(entry?.file_name());
            match fs::metadata(&node) {
                Ok(metadata) if metadata.file_type().is_block_device() => {
                    nodes.insert(node);
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(mismatch(&error.to_string())),
            }
        }
        let listing = Command::new("blkid")
            .args(["-c", "/dev/null", "-o", "device", "-t"])
            .arg(format!("UUID={uuid}"))
            .args(nodes)
            .output()?;
        let names = std::str::from_utf8(&listing.stdout)
            .map_err(|_| mismatch("invalid device inventory"))?;
        let mut devices = std::collections::BTreeSet::new();
        for name in names.lines() {
            let metadata = fs::metadata(name).map_err(|error| mismatch(&error.to_string()))?;
            if !metadata.file_type().is_block_device() {
                return Err(mismatch("device inventory contains a non-block source"));
            }
            if let Some(uuid) = &self.partition_uuid {
                let output = Command::new("blkid")
                    .args(["-p", "-o", "value", "-s", "PART_ENTRY_UUID"])
                    .arg(name)
                    .output()?;
                if !output.status.success()
                    || !String::from_utf8_lossy(&output.stdout)
                        .trim()
                        .eq_ignore_ascii_case(uuid)
                {
                    continue;
                }
            }
            devices.insert(metadata.rdev());
        }
        if !listing.status.success() || devices.len() != 1 || !devices.contains(&device.rdev()) {
            return Err(mismatch(
                "the persistent identity does not uniquely identify the mounted source",
            ));
        }
        Ok(())
    }
}

fn unescape_mount(text: &str) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut decoded = Vec::new();
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'\\' {
            let mut value = 0u8;
            for _ in 0..3 {
                value = value
                    .checked_mul(8)?
                    .checked_add(bytes.next()?.checked_sub(b'0').filter(|digit| *digit < 8)?)?;
            }
            decoded.push(value);
        } else {
            decoded.push(byte);
        }
    }
    Some(std::ffi::OsString::from_vec(decoded).into())
}

fn mount_id(file: &File) -> io::Result<u64> {
    let stat = statx(file, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)?;
    if stat.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err(io::Error::other("the kernel did not provide a mount ID"));
    }
    Ok(stat.stx_mnt_id)
}

#[derive(Debug)]
pub(super) struct MountedRoot {
    fat: bool,
    root: File,
    path: PathBuf,
    mount_id: u64,
    expected: Option<EspIdentity>,
}

impl MountedRoot {
    pub(super) fn contains_staging_path(&self, path: &Path) -> Result<bool, PublishError> {
        self.verify()?;
        if path.starts_with(self.path()) {
            return Ok(true);
        }
        if self.expected().is_none() {
            return Ok(false);
        }
        let esp = self.directory(self.path())?.metadata()?.dev();
        for ancestor in path.ancestors() {
            match ancestor.metadata() {
                Ok(metadata) => return Ok(metadata.dev() == esp),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(PublishError::InvalidPath(path.into()))
    }

    pub(super) fn require_mount_id(&self, expected: u64) -> Result<(), PublishError> {
        if self.mount_id != expected {
            return Err(PublishError::Configuration(format!(
                "{} changed after mount validation",
                self.path.display()
            )));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn set_test_identity(&mut self, identity: EspIdentity) {
        self.expected = Some(identity);
    }

    pub(super) fn open(path: &Path, expected: Option<&EspIdentity>) -> Result<Self, PublishError> {
        let root = File::open(path)?;
        if !root.metadata()?.is_dir() {
            return Err(PublishError::InvalidPath(path.into()));
        }
        let mount_id = mount_id(&root)?;
        if let Some(expected) = expected {
            expected.verify(path, mount_id, &root)?;
        }
        let mounted = Self {
            fat: super::layout::is_fat(&rustix::fs::fstatfs(&root).map_err(io::Error::from)?),
            root,
            path: path.into(),
            mount_id,
            expected: expected.cloned(),
        };
        mounted.verify()?;
        Ok(mounted)
    }

    pub(super) fn installation(&self, directory: &Path) -> io::Result<(PathBuf, String)> {
        Ok(super::layout::installation_paths(
            &self.path,
            self.relative(directory)?,
            self.fat,
        ))
    }

    pub(super) fn state(&self, directory: &Path) -> PathBuf {
        self.installation(directory)
            .expect("validated deployment directory")
            .0
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            root: self.root.try_clone()?,
            fat: self.fat,
            path: self.path.clone(),
            mount_id: self.mount_id,
            expected: self.expected.clone(),
        })
    }

    pub(super) fn verify(&self) -> Result<(), PublishError> {
        let current = File::open(&self.path)?;
        let before = self.root.metadata()?;
        let after = current.metadata()?;
        if mount_id(&current)? != self.mount_id
            || (before.dev(), before.ino()) != (after.dev(), after.ino())
        {
            return Err(PublishError::Configuration(format!(
                "{}: the opened directory or mount changed during the operation",
                self.path.display()
            )));
        }
        Ok(())
    }

    pub(super) fn expected(&self) -> Option<&EspIdentity> {
        self.expected.as_ref()
    }

    pub(super) fn matches(&self, expected: &EspIdentity) -> bool {
        self.expected()
            .is_some_and(|identity| identity.same_volume(expected))
    }

    pub(super) fn relative<'a>(&self, path: &'a Path) -> io::Result<&'a Path> {
        path.strip_prefix(&self.path)
            .ok()
            .filter(|path| {
                path.components()
                    .all(|part| matches!(part, Component::Normal(_)))
            })
            .ok_or_else(|| {
                io::Error::other(format!("{} is outside the deployment root", path.display()))
            })
    }

    fn open_relative(
        parent: &File,
        path: impl AsRef<Path>,
        flags: OFlags,
        mode: Mode,
    ) -> io::Result<File> {
        openat2(
            parent,
            path.as_ref(),
            flags | OFlags::CLOEXEC,
            mode,
            ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
        )
        .map(File::from)
        .map_err(io::Error::from)
    }

    pub(super) fn directory(&self, path: &Path) -> io::Result<File> {
        let relative = self.relative(path)?;
        if relative.as_os_str().is_empty() {
            return self.root.try_clone();
        }
        Self::open_relative(
            &self.root,
            relative,
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
    }

    pub(super) fn file(&self, path: &Path) -> io::Result<File> {
        let file = self.regular_handle(path)?;
        File::open(descriptor_path(&file))
    }

    pub(super) fn regular_handle(&self, path: &Path) -> io::Result<File> {
        let file = self.open_file(path, OFlags::PATH, Mode::empty())?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        Ok(file)
    }

    pub(super) fn open_file(&self, path: &Path, flags: OFlags, mode: Mode) -> io::Result<File> {
        Self::open_relative(&self.root, self.relative(path)?, flags, mode)
    }

    pub(super) fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.file(path)?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    pub(super) fn text(&self, path: &Path) -> io::Result<String> {
        let mut text = String::new();
        self.file(path)?.read_to_string(&mut text)?;
        Ok(text)
    }

    pub(super) fn exists(&self, path: &Path) -> io::Result<bool> {
        match self.regular_handle(path) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(super) fn parent<'a>(&self, path: &'a Path) -> io::Result<(File, &'a OsStr)> {
        let _ = self.relative(path)?;
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("missing parent"))?;
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("missing filename"))?;
        Ok((self.directory(parent)?, name))
    }

    pub(super) fn mkdir(&self, path: &Path) -> io::Result<()> {
        let (parent, name) = self.parent(path)?;
        mkdirat(&parent, name, Mode::from_bits_truncate(0o755))?;
        Ok(())
    }

    pub(super) fn unlink(&self, path: &Path, directory: bool) -> io::Result<()> {
        let (parent, name) = self.parent(path)?;
        if directory {
            self.directory(path)?;
        } else {
            self.file(path)?;
        }
        unlinkat(
            &parent,
            name,
            if directory {
                AtFlags::REMOVEDIR
            } else {
                AtFlags::empty()
            },
        )?;
        Ok(())
    }

    pub(super) fn rename_noreplace(&self, source: &Path, destination: &Path) -> io::Result<()> {
        self.rename(source, destination, RenameFlags::NOREPLACE)
    }

    pub(super) fn rename(
        &self,
        source: &Path,
        destination: &Path,
        flags: RenameFlags,
    ) -> io::Result<()> {
        let (old_parent, old_name) = self.parent(source)?;
        let (new_parent, new_name) = self.parent(destination)?;
        renameat_with(&old_parent, old_name, &new_parent, new_name, flags)?;
        Ok(())
    }
}

pub(super) fn descriptor_path(directory: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()))
}
