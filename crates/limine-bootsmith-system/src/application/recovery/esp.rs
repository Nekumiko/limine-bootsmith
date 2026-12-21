use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use limine_bootsmith_core::deployment::{EspIdentity, verify_esp_volume};
use rustix::fs::{
    AtFlags, CWD, Mode, OFlags, ResolveFlags, StatVfsMountFlags, StatxFlags, fstatvfs, openat,
    openat2, readlinkat, statx,
};
use rustix::mount::{MountPropagationFlags, UnmountFlags, mount_change, unmount};
use rustix::process::getppid;
use rustix::thread::{UnshareFlags, unshare_unsafe};
use serde::Deserialize;

const BOOT: &str = "/boot";

#[derive(Debug)]
pub(super) struct Overlay {
    pub id: u64,
    parent: u64,
    upper: PathBuf,
}

impl Overlay {
    pub fn open() -> io::Result<Self> {
        let invalid =
            || io::Error::other("this callback requires the CachyOS Recovery /boot overlay");
        if Path::new(BOOT).canonicalize()? != Path::new(BOOT) {
            return Err(invalid());
        }
        let mounts = fs::read_to_string("/proc/thread-self/mountinfo")?;
        recovery_mount(&mounts, mount_id()?).ok_or_else(invalid)
    }

    pub fn inspect_esp(
        &self,
        expected: Option<&EspIdentity>,
        copy: Option<CopyBudget<'_>>,
    ) -> io::Result<Destination> {
        std::thread::scope(|scope| {
            scope
                .spawn(|| self.inspect_in_private_namespace(expected, copy))
                .join()
                .map_err(|_| io::Error::other("Recovery ESP inspection stopped unexpectedly"))?
        })
    }

    fn inspect_in_private_namespace(
        &self,
        expected: Option<&EspIdentity>,
        copy: Option<CopyBudget<'_>>,
    ) -> io::Result<Destination> {
        if Self::open()?.id != self.id {
            return Err(io::Error::other(
                "the Recovery overlay changed during staging",
            ));
        }
        let copy = copy
            .map(|budget| self.open_upper().map(|upper| (budget, upper)))
            .transpose()?;
        // Only this thread gets a new mount namespace and filesystem context.
        // Leave the descriptor table shared and make mount events private
        // before uncovering the parent mount.
        unsafe { unshare_unsafe(UnshareFlags::NEWNS) }?;
        mount_change(
            "/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )?;
        let overlay = Self::open()?;
        if overlay.upper != self.upper {
            return Err(io::Error::other(
                "the Recovery overlay changed during inspection",
            ));
        }
        unmount(BOOT, UnmountFlags::DETACH)?;
        if mount_id()? != overlay.parent {
            return Err(io::Error::other(
                "Recovery's original ESP is not mounted under the overlay",
            ));
        }

        let mounts = fs::read_to_string("/proc/thread-self/mountinfo")?;
        if !is_fat_root(&mounts, overlay.parent) {
            return Err(io::Error::other(
                "Recovery's underlying /boot is not a FAT filesystem root",
            ));
        }
        let boot = File::open(BOOT)?;
        let device = boot.metadata()?.dev();
        let source_path = fstab_device()?;
        let source = fs::metadata(&source_path)?;
        if !source.file_type().is_block_device() || source.rdev() != device {
            return Err(io::Error::other(
                "Recovery's mounted ESP differs from the snapshot's fstab source",
            ));
        }
        let identity = probe_identity(&source_path)?;
        verify_esp_volume(Path::new(BOOT), expected.unwrap_or(&identity))
            .map_err(io::Error::other)?;
        let destination = Destination { device, identity };
        let stat = fstatvfs(&boot)?;
        if stat.f_flag.contains(StatVfsMountFlags::RDONLY) {
            return Err(io::Error::other(
                "Recovery's underlying ESP is mounted read-only",
            ));
        }
        if let Some((copy, upper)) = copy {
            if &destination != copy.destination {
                return Err(io::Error::other(
                    "Recovery's underlying ESP changed during staging",
                ));
            }
            let required = copy_footprint(&upper, stat.f_frsize)?.saturating_add(copy.reserve);
            check_copy_space(required, stat.f_bavail.saturating_mul(stat.f_frsize))?;
        }
        Ok(destination)
    }

    fn open_upper(&self) -> io::Result<File> {
        // Recovery's non-recursive /tmp bind leaves the nested upper mount
        // visible only from the caller's root. Open it before cloning the namespace.
        let pid = getppid().ok_or_else(|| io::Error::other("Recovery's caller is unavailable"))?;
        let caller = File::open(format!("/proc/{}", pid.as_raw_pid()))?;
        if readlinkat(&caller, "ns/mnt", Vec::new())?
            != readlinkat(CWD, "/proc/thread-self/ns/mnt", Vec::new())?
        {
            return Err(io::Error::other(
                "Recovery's caller is in a different mount namespace",
            ));
        }
        let root = openat(
            &caller,
            "root",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let path = self
            .upper
            .strip_prefix("/")
            .expect("absolute Recovery path");
        let upper = openat2(
            &root,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        )?;
        Ok(upper.into())
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Destination {
    device: u64,
    pub identity: EspIdentity,
}

pub(super) struct CopyBudget<'a> {
    pub destination: &'a Destination,
    pub reserve: u64,
}

fn probe_identity(path: &Path) -> io::Result<EspIdentity> {
    let result = Command::new("blkid")
        .args(["-p", "-o", "export"])
        .arg(path)
        .output()?;
    let fields = std::str::from_utf8(&result.stdout).map_err(io::Error::other)?;
    let value = |key| {
        fields.lines().find_map(|line| {
            let (name, value) = line.split_once('=')?;
            (name == key && !value.is_empty()).then_some(value)
        })
    };
    let uuid = value("UUID")
        .filter(|_| result.status.success() && value("TYPE") == Some("vfat"))
        .ok_or_else(|| io::Error::other("cannot read the FAT identity of Recovery's ESP"))?;
    Ok(EspIdentity {
        filesystem_uuid: uuid.into(),
        partition_uuid: value("PART_ENTRY_UUID").map(str::to_owned),
    })
}

fn mount_id() -> io::Result<u64> {
    let stat = statx(CWD, BOOT, AtFlags::empty(), StatxFlags::MNT_ID)?;
    if stat.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err(io::Error::other(
            "the kernel did not provide the /boot mount ID",
        ));
    }
    Ok(stat.stx_mnt_id)
}

fn fstab_device() -> io::Result<PathBuf> {
    #[derive(Deserialize)]
    struct Inventory {
        filesystems: Vec<FstabMount>,
    }

    #[derive(Deserialize)]
    struct FstabMount {
        source: Option<PathBuf>,
        fstype: String,
    }

    let invalid =
        || io::Error::other("the snapshot must define one resolvable FAT /boot in /etc/fstab");
    let result = Command::new("findmnt")
        .args([
            "--fstab",
            "--evaluate",
            "--json",
            "--list",
            "--mountpoint",
            BOOT,
            "--output",
            "SOURCE,FSTYPE",
        ])
        .output()?;
    if !result.status.success() {
        return Err(invalid());
    }
    let inventory: Inventory = serde_json::from_slice(&result.stdout)?;
    let [mount] = inventory.filesystems.as_slice() else {
        return Err(invalid());
    };
    mount
        .source
        .as_ref()
        .filter(|_| mount.fstype == "vfat")
        .cloned()
        .ok_or_else(invalid)
}

fn mount_record(mounts: &str, id: u64) -> Option<(&str, &str)> {
    mounts
        .lines()
        .filter_map(|line| line.split_once(" - "))
        .find(|(mount, _)| {
            mount
                .split_ascii_whitespace()
                .next()
                .and_then(|value| value.parse().ok())
                == Some(id)
        })
}

fn is_fat_root(mounts: &str, id: u64) -> bool {
    mount_record(mounts, id).is_some_and(|(mount, filesystem)| {
        let mut fields = mount.split_ascii_whitespace().skip(3);
        fields.next() == Some("/")
            && fields.next() == Some(BOOT)
            && filesystem.split_ascii_whitespace().next() == Some("vfat")
    })
}

fn recovery_mount(mounts: &str, id: u64) -> Option<Overlay> {
    let (mount, filesystem) = mount_record(mounts, id)?;
    let mut mount = mount.split_ascii_whitespace().skip(1);
    let parent = mount.next()?.parse().ok()?;
    let mut mount = mount.skip(1);
    if mount.next()? != "/"
        || mount.next()? != BOOT
        || !mount.next()?.split(',').any(|flag| flag == "rw")
    {
        return None;
    }
    let mut fields = filesystem.split_ascii_whitespace();
    if fields.next()? != "overlay" || fields.next()? != "overlay" {
        return None;
    }
    let options = fields.next()?;
    let option = |key| options.split(',').find_map(|value| value.strip_prefix(key));
    let stage = option("lowerdir=")?.strip_suffix("/content")?;
    let directory = Path::new(stage);
    let suffix = directory.file_name()?.to_str()?.strip_prefix("boot.")?;
    let upper = directory.join("overlay/upper");
    if !directory.is_absolute()
        || directory
            .components()
            .skip(1)
            .any(|component| !matches!(component, Component::Normal(_)))
        || stage.contains(':')
        || suffix.len() != 6
        || !suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
        || option("upperdir=")? != upper.to_str()?
        || Path::new(option("workdir=")?) != directory.join("overlay/work")
    {
        return None;
    }
    Some(Overlay { id, parent, upper })
}

fn copy_footprint(upper: &File, cluster: u64) -> io::Result<u64> {
    if cluster == 0 {
        return Err(io::Error::other("the ESP reported a zero allocation size"));
    }
    let round_up = |size: u64| size.div_ceil(cluster).saturating_mul(cluster);
    // A FAT long name can use 20 directory slots plus the short-name slot.
    // Budget growth of the directory as well as storage for each copied file.
    let directory_entry = round_up(21 * 32);
    let mut required = 0u64;
    let mut pending = vec![PathBuf::from(format!(
        "/proc/thread-self/fd/{}",
        upper.as_raw_fd()
    ))];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            if metadata.is_dir() {
                required = required
                    .saturating_add(directory_entry)
                    .saturating_add(cluster);
                pending.push(entry.path());
            } else if metadata.is_file() {
                if metadata.len() > u64::from(u32::MAX) {
                    return Err(io::Error::other(format!(
                        "{} is too large for FAT",
                        entry.path().display()
                    )));
                }
                required = required
                    .saturating_add(directory_entry)
                    .saturating_add(round_up(metadata.len()));
            } else if !metadata.file_type().is_char_device() || metadata.rdev() != 0 {
                return Err(io::Error::other(format!(
                    "{} cannot be copied to FAT",
                    entry.path().display()
                )));
            }
        }
    }
    // Existing files and whiteouts may free space during copy-back. Budget
    // without relying on their order.
    Ok(required)
}

fn check_copy_space(required: u64, free: u64) -> io::Result<()> {
    if required > free {
        return Err(io::Error::other(format!(
            "Recovery copy-back needs {required} bytes on the real ESP including the reserve, but only {free} bytes are free"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_mount_requires_the_actual_recovery_layout() {
        let mount = "91 42 0:32 / /boot rw - overlay overlay rw,lowerdir=/tmp/boot.XYZ123/content,upperdir=/tmp/boot.XYZ123/overlay/upper,workdir=/tmp/boot.XYZ123/overlay/work";
        let overlay = recovery_mount(mount, 91).unwrap();
        assert_eq!(overlay.parent, 42);
        assert!(recovery_mount(mount, 42).is_none());
        for (old, new) in [
            (" /boot rw ", " /boot ro "),
            (" / /boot ", " /subdir /boot "),
            ("/tmp/boot.XYZ123/content", "/boot"),
            ("/tmp/boot.XYZ123", "/tmp/../tmp/boot.XYZ123"),
            (
                "/tmp/boot.XYZ123/overlay/work",
                "/tmp/boot.ABC123/overlay/work",
            ),
            ("overlay overlay", "vfat /dev/sda1"),
        ] {
            assert!(recovery_mount(&mount.replace(old, new), 91).is_none());
        }
    }

    #[test]
    fn copy_budget_includes_cluster_rounding_and_the_reserve() {
        let upper = tempfile::tempdir().unwrap();
        fs::create_dir(upper.path().join("EFI")).unwrap();
        fs::write(upper.path().join("EFI/image"), vec![0; 513]).unwrap();
        let required = copy_footprint(&File::open(upper.path()).unwrap(), 512).unwrap() + 16 * 1024;
        assert_eq!(required, 16 * 1024 + 7 * 512);
        assert!(check_copy_space(required, required - 1).is_err());
        assert!(check_copy_space(required, required).is_ok());
    }
}
