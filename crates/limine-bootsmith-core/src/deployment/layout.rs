//! Names are hints. Ownership, integrity and retention come from records and references.
use super::{PublishError, hash_bytes};
use crate::config::semantic::Blake2bDigest;
use crate::managed::MachineId;
use serde::{Deserialize, Serialize};
use std::path::Component;
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct AssetRecord {
    #[serde(with = "crate::serde_digest")]
    pub digest: Blake2bDigest,
    pub role: String,
    pub owner: Option<String>,
}

impl AssetRecord {
    pub(super) fn compatible(&self, other: &Self) -> bool {
        self.digest == other.digest && self.owner == other.owner && self.role == other.role
    }
    pub(super) fn validate(&self, path: &Path) -> Result<(), PublishError> {
        let invalid = || PublishError::InvalidPath(path.into());
        let name = path
            .file_stem()
            .and_then(|n| n.to_str())
            .ok_or_else(invalid)?;
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .ok_or_else(invalid)?;
        let parts = self.role.split('/').collect::<Vec<_>>();
        let supported = match parts.as_slice() {
            ["kernels", _, "vmlinuz"] => ext == "bin",
            ["kernels", _, _] => matches!(ext, "img" | "efi"),
            ["shared", _] => ext == "img",
            ["media", "wallpaper"] => matches!(ext, "qoi" | "bmp" | "jpg" | "png"),
            ["media", "font"] => ext == "font",
            ["configured", "kernel"] => ext == "bin",
            ["configured", "initrd"] => ext == "img",
            ["configured", "efi"] => ext == "efi",
            ["configured", "dtb"] => ext == "dtb",
            _ => false,
        };
        if !supported
            || !matches(name, self.digest)
            || self.owner.is_some() != matches!(parts[0], "kernels" | "shared")
            || self
                .owner
                .as_ref()
                .is_some_and(|o| o.parse::<MachineId>().is_err())
            || parts.iter().any(|part| {
                part.is_empty()
                    || part.starts_with('.')
                    || part.ends_with('.')
                    || !part.bytes().all(|b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'-' | b'_' | b'.')
                    })
            })
            || path.parent() != Some(Path::new(ROOT).join(&self.role).as_path())
            || path
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(invalid());
        }
        Ok(())
    }
}

pub const ROOT: &str = "EFI/Bootsmith";
pub const STATE: &str = "EFI/Bootsmith/.state";
pub const JOURNAL: &str = "pending.toml";
pub const INVENTORY: &str = "inventory.toml";
pub const REPAIR: &str = "before-repair.conf";
pub const BACKUPS: &str = "backups";
pub const REPLACEMENTS: &str = "replacements";
pub const FALLBACK: &str = "fallback.toml";

/// The standard installation occupies the primary namespace. Other menu
/// directories on this ESP get distinct state, with one volume-wide lock.
pub fn state(boot: &Path, directory: &Path) -> PathBuf {
    let relative = directory
        .strip_prefix(boot)
        .expect("validated deployment directory");
    let fat = rustix::fs::statfs(boot).is_ok_and(|fs| is_fat(&fs));
    installation_paths(boot, relative, fat).0
}

pub(super) fn is_fat(fs: &rustix::fs::StatFs) -> bool {
    const MSDOS_SUPER_MAGIC: u32 = 0x4d44;
    fs.f_type as u32 == MSDOS_SUPER_MAGIC
}

// VFAT preserves spelling but ignores case. Local output directories on
// case-sensitive filesystems can hold separate menus differing only by case.
pub(super) fn installation_paths(boot: &Path, relative: &Path, fat: bool) -> (PathBuf, String) {
    let root = boot.join(STATE);
    let mut relative = relative.components().collect::<PathBuf>();
    if fat {
        relative = match relative.to_str() {
            Some(name) => PathBuf::from(name.to_lowercase()),
            None => PathBuf::from(relative.as_os_str().to_ascii_lowercase()),
        };
    }
    let identity = hash_bytes(relative.as_os_str().as_encoded_bytes()).to_string();
    let state = if relative.as_os_str().is_empty() {
        root.join("root")
    } else if relative == Path::new(if fat { "efi/limine" } else { "EFI/limine" }) {
        root
    } else {
        root.join("menus").join(&identity[..32])
    };
    (state, identity)
}

pub fn component(value: &str) -> String {
    let upper = value.to_ascii_uppercase();
    let stem = upper.split('.').next().unwrap_or("");
    let reserved = matches!(stem, "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit());
    if !reserved
        && !value.is_empty()
        && value.len() <= 72
        && !value.starts_with("item-")
        && !value.starts_with('.')
        && !value.ends_with('.')
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        return value.to_owned();
    }
    let readable: String = value
        .bytes()
        .take(48)
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                b.to_ascii_lowercase() as char
            } else {
                '-'
            }
        })
        .collect();
    format!(
        "item-{readable}-{}",
        &hash_bytes(value.as_bytes()).to_string()[..16]
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Day(u64);
impl Day {
    pub fn now() -> Self {
        Self::at(SystemTime::now())
    }
    pub fn at(time: SystemTime) -> Self {
        Self(
            time.duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                / 86400,
        )
    }
    // Gregorian 400-year cycles starting in March. UTC only, independent of TZ.
    fn label(self) -> String {
        let days = self.0 + 719468;
        let d = days % 146097;
        let y = (d - d / 1460 + d / 36524 - d / 146096) / 365;
        let ordinal = d - (365 * y + y / 4 - y / 100);
        let m = (5 * ordinal + 2) / 153;
        let day = ordinal - (153 * m + 2) / 5 + 1;
        let month = (m + 2) % 12 + 1;
        let year = (y + u64::from(month <= 2)) % 100;
        format!("{year:02}{month:02}{day:02}")
    }
    pub(super) fn names(self, digest: Blake2bDigest) -> impl Iterator<Item = String> {
        let day = self.label();
        let hash = digest.to_string();
        (8..=128)
            .step_by(2)
            .map(move |n| format!("{day}-{}", &hash[..n]))
    }
}

pub(super) fn prefix(name: &str) -> Option<&str> {
    let (date, hash) = name.split_once('-')?;
    (date.len() == 6
        && date.bytes().all(|b| b.is_ascii_digit())
        && (8..=128).contains(&hash.len())
        && hash.len().is_multiple_of(2)
        && hash
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    .then_some(hash)
}

pub(super) fn matches(name: &str, digest: Blake2bDigest) -> bool {
    prefix(name).is_some_and(|h| digest.to_string().starts_with(h))
}

pub(super) fn generation(
    parent: &Path,
    day: Day,
    digest: Blake2bDigest,
    ext: &str,
    mut available: impl FnMut(&Path) -> Result<bool, PublishError>,
) -> Result<PathBuf, PublishError> {
    for name in day.names(digest) {
        let path = parent.join(format!("{name}.{ext}"));
        if available(&path)? {
            return Ok(path);
        }
    }
    Err(PublishError::Collision(parent.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn state_and_inventory_use_the_same_directory_identity() {
        let boot = Path::new("/boot");
        for (original, alias) in [("EFI/limine", "efi/LIMINE"), ("EFI/Custom", "EFI/custom")] {
            let paths = |name: &str, fat| installation_paths(boot, Path::new(name), fat);
            assert_eq!(paths(original, true), paths(alias, true));
            assert_ne!(paths(original, false).0, paths(alias, false).0);
            assert_ne!(paths(original, false).1, paths(alias, false).1);
        }
    }

    #[test]
    fn generation_names_are_utc_and_extend_on_collision() {
        let day = Day::at(UNIX_EPOCH + std::time::Duration::from_secs(1709164800));
        assert_eq!(day.label(), "240229");
        let digest = hash_bytes(b"kernel");
        let mut lengths = Vec::new();
        let path = generation(Path::new("vmlinuz"), day, digest, "bin", |path| {
            lengths.push(
                prefix(path.file_stem().unwrap().to_str().unwrap())
                    .unwrap()
                    .len(),
            );
            Ok(lengths.len() == 3)
        })
        .unwrap();
        assert_eq!(lengths, [8, 10, 12]);
        assert!(matches(path.file_stem().unwrap().to_str().unwrap(), digest));
        assert!(generation(Path::new("vmlinuz"), day, digest, "bin", |_| Ok(false)).is_err());
    }
    #[test]
    fn bounds_names() {
        for value in [
            "..",
            "con",
            "aux.txt",
            "A/b",
            "linux.",
            "a:b",
            &"x".repeat(500),
        ] {
            let name = component(value);
            assert!(name.len() <= 72 && name.starts_with("item-") && !name.contains('/'));
        }
        assert_ne!(component("Linux"), component("linux"));
    }
}

#[cfg(test)]
mod publication_tests {
    use super::*;
    use crate::deployment::{ConfiguredAssetRole, LockedConfig, NoObserver, StagedArtifact};
    use std::fs;

    #[test]
    fn reserve_colliding_prefixes_and_reuse_across_midnight() {
        let temp = tempfile::tempdir().unwrap();
        let boot = temp.path().join("esp");
        fs::create_dir(&boot).unwrap();
        let config = boot.join("limine.conf");
        fs::write(&config, "# active\n").unwrap();
        let mut lock = LockedConfig::acquire(&boot, &config).unwrap();
        lock.day = Day::at(UNIX_EPOCH);
        let stage = |value: &str| {
            let path = temp.path().join(value);
            fs::write(&path, value).unwrap();
            StagedArtifact::configured(&path, &path, ConfiguredAssetRole::Initrd, None).unwrap()
        };
        // Real BLAKE2b-512 digests with the same first 32 bits.
        let a = lock.resolve_asset_collision(stage("29544")).unwrap();
        let b = lock
            .resolve_in_batch(stage("101170"), std::slice::from_ref(&a))
            .unwrap();
        assert_ne!(a.digest(), b.digest());
        assert_eq!(
            a.relative_path().file_name().unwrap(),
            "700101-db0202df.img"
        );
        assert_eq!(b.relative_path().file_stem().unwrap().len(), 17);
        let backup = lock
            .store_plain_backup(b"# before", &mut NoObserver)
            .unwrap();
        lock.publish_assets(std::slice::from_ref(&a), &mut NoObserver)
            .unwrap();
        let from_disk = lock.resolve_asset_collision(stage("101170")).unwrap();
        assert_eq!(from_disk.relative_path(), b.relative_path());
        fs::write(boot.join(b.relative_path()), "101170").unwrap();
        let foreign = lock.resolve_asset_collision(stage("101170")).unwrap();
        assert_eq!(foreign.relative_path().file_stem().unwrap().len(), 19);
        lock.day = Day::at(UNIX_EPOCH + std::time::Duration::from_secs(86400));
        assert_eq!(
            backup,
            lock.store_plain_backup(b"# before", &mut NoObserver)
                .unwrap()
        );
        assert_eq!(
            lock.resolve_asset_collision(stage("29544"))
                .unwrap()
                .relative_path(),
            a.relative_path()
        );
        fs::write(boot.join(a.relative_path()), "101170").unwrap();
        let repaired = lock.resolve_asset_collision(stage("29544")).unwrap();
        assert_ne!(repaired.relative_path(), a.relative_path());
        assert!(repaired.relative_path().ends_with("700102-db0202df.img"));
        lock.publish_assets(std::slice::from_ref(&repaired), &mut NoObserver)
            .unwrap();
        lock.day = Day::at(UNIX_EPOCH);
        assert_eq!(
            lock.resolve_asset_collision(stage("29544"))
                .unwrap()
                .relative_path(),
            repaired.relative_path()
        );
        assert_eq!(fs::read(boot.join(a.relative_path())).unwrap(), b"101170");
    }

    #[test]
    fn enrolled_recovery_and_republication_across_midnight() {
        use crate::config::{Document, semantic::*};
        use crate::deployment::*;
        use std::io;
        struct Enroll;
        impl EnrollmentRunner for Enroll {
            fn prepare(&mut self, path: &Path, digest: Blake2bDigest) -> io::Result<()> {
                fs::write(
                    path,
                    format!("EFI data++CONFIG_B2SUM_SIGNATURE++{digest}signed"),
                )
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let boot = temp.path().join("esp");
        fs::create_dir(&boot).unwrap();
        let config = boot.join("limine.conf");
        let binary = boot.join("BOOTX64.EFI");
        fs::write(&config, "# active\n").unwrap();
        Enroll.prepare(&binary, hash_bytes(b"# active\n")).unwrap();
        let mut lock = LockedConfig::acquire(&boot, &config).unwrap();
        lock.day = Day::at(UNIX_EPOCH);
        let target = BootTarget::new(Firmware::Uefi, Architecture::X86_64, Architecture::X86_64);
        let scope = ValidationScope::Single(target);
        let coord = DiskCoordinate::new(false, 1, 1).unwrap();
        let mut resolver = DiskResolver::new();
        resolver
            .add_target(
                target,
                BootMedium::Disk {
                    config: coord,
                    boot: coord,
                },
                [LocalVolume::new(coord, &boot).unwrap()],
            )
            .unwrap();
        let publish = |lock: &LockedConfig, initrd: &str, interrupt: bool| {
            let stage = |name: &str, contents: &str, role| {
                let path = temp.path().join(name);
                fs::write(&path, contents).unwrap();
                lock.resolve_asset_collision(
                    StagedArtifact::configured(&path, &path, role, None).unwrap(),
                )
                .unwrap()
            };
            let kernel = stage("vmlinuz", "kernel", ConfiguredAssetRole::Kernel);
            let image = stage("initrd", initrd, ConfiguredAssetRole::Initrd);
            let candidate = Document::parse(&format!(
                "/Linux\nprotocol: linux\npath: {}\nmodule_path: {}\n",
                kernel.uri().unwrap(),
                image.uri().unwrap()
            ))
            .unwrap();
            lock.prepare(PublicationRequest {
                before: &lock.read().unwrap(),
                candidate: &candidate,
                artifacts: &[kernel, image],
                mode: PublicationMode::Enrolled {
                    binary: &binary,
                    runner: &mut Enroll,
                },
                context: Some(DeploymentContext {
                    scope: &scope,
                    resolver: &resolver,
                }),
                minimum_free_bytes: 0,
                generation: None,
            })
            .unwrap()
            .apply(&mut |step, path: &Path| {
                if interrupt
                    && step == PublishStep::JournalSynced
                    && path.join("pending.toml").is_file()
                {
                    return Err(io::Error::other("power lost"));
                }
                Ok(())
            })
            .map(|result| result.report)
        };
        assert!(publish(&lock, "one", true).is_err());
        drop(lock);
        let mut lock = LockedConfig::acquire(&boot, &config).unwrap();
        lock.day = Day::at(UNIX_EPOCH + std::time::Duration::from_secs(86400));
        lock.recover_enrollment(RecoveryAction::Finish, &mut NoObserver)
            .unwrap()
            .unwrap();
        let recovered = fs::read_to_string(&config).unwrap();
        assert_eq!(recovered.matches("700101-").count(), 2);
        let same = publish(&lock, "one", false).unwrap();
        assert!(!same.config_changed && !same.binary_changed && same.published.is_empty());
        assert_eq!(fs::read_to_string(&config).unwrap(), recovered);
        let changed = publish(&lock, "two", false).unwrap();
        assert_eq!(changed.published.len(), 1);
        assert!(
            changed.published[0]
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("700102-")
        );
    }
}
