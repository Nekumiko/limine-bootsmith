use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use limine_bootsmith_core::deployment::{
    ArtifactResolver, DeploymentContext, EfiImage, EspIdentity, hash_bytes, verify_esp_volume,
};
use limine_bootsmith_core::managed::{EntryMetadata, ManagedGroup};
use limine_bootsmith_core::manifest::{ProducedBoot, ProducedEntry};
use limine_config::{Document, EntryTitle, semantic::BootTarget};
use serde::Deserialize;

use super::{
    ADDON, Outcome, RECOVERY, applicable, efi_entry_matches, firmware, recovery_key,
    uri_with_digest,
};

pub(super) enum RecoveryUpdate {
    Publish(Box<ProducedEntry>),
    UseExisting,
    Omit,
}

#[derive(Debug)]
pub(super) struct RecoveryEsp {
    pub root: PathBuf,
    pub partition: Option<String>,
}

#[derive(Deserialize)]
struct Mount {
    source: Option<PathBuf>,
    target: PathBuf,
    fstype: String,
    uuid: Option<String>,
    partuuid: Option<String>,
}

fn mounts(args: &[&str]) -> io::Result<Vec<Mount>> {
    #[derive(Deserialize)]
    struct Inventory {
        filesystems: Vec<Mount>,
    }

    let output = Command::new("findmnt")
        .args(["--json", "--list"])
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other("findmnt could not resolve the ESP"));
    }
    let inventory: Inventory = serde_json::from_slice(&output.stdout)?;
    Ok(inventory.filesystems)
}

fn installer_mount(mounts: &[Mount]) -> Option<&Mount> {
    mounts.iter().find(|mount| {
        mount.fstype == "vfat"
            && matches!(mount.target.to_str(), Some("/boot" | "/boot/efi" | "/efi"))
    })
}

impl RecoveryEsp {
    pub fn find() -> Outcome<Self> {
        let fstab = mounts(&[
            "--fstab",
            "--tab-file",
            "/etc/fstab",
            "--evaluate",
            "--types",
            "vfat",
            "--output",
            "SOURCE,TARGET,FSTYPE",
        ])?;
        let expected = installer_mount(&fstab)
            .ok_or_else(|| io::Error::other("no Recovery installer ESP is configured in fstab"))?;
        let target = expected
            .target
            .to_str()
            .expect("known installer mountpoint");
        let actual = mounts(&[
            "--mountpoint",
            target,
            "--output",
            "SOURCE,TARGET,FSTYPE,UUID,PARTUUID",
        ])?;
        let unavailable = || {
            io::Error::other(format!(
                "the fstab ESP at {target} is not mounted from its configured device"
            ))
        };
        let [actual] = actual.as_slice() else {
            return Err(unavailable().into());
        };
        let device = |mount: &Mount| {
            mount
                .source
                .as_ref()
                .and_then(|path| path.canonicalize().ok())
        };
        if actual.fstype != "vfat"
            || actual.target != expected.target
            || !device(expected)
                .zip(device(actual))
                .is_some_and(|(expected, actual)| expected == actual)
        {
            return Err(unavailable().into());
        }
        let identity = EspIdentity {
            filesystem_uuid: actual.uuid.clone().ok_or_else(unavailable)?,
            partition_uuid: actual.partuuid.clone(),
        };
        verify_esp_volume(&actual.target, &identity)?;
        Ok(Self {
            root: actual.target.canonicalize()?,
            partition: actual.partuuid.clone(),
        })
    }

    pub fn matches_option(&self, option: &firmware::LoadOption) -> bool {
        self.partition
            .as_ref()
            .is_some_and(|partition| partition.eq_ignore_ascii_case(&option.partition))
            && option
                .file
                .to_str()
                .is_some_and(|path| path.eq_ignore_ascii_case(RECOVERY))
    }

    pub fn entry(
        &self,
        current: &Document,
        group: &ManagedGroup,
        boot: &Path,
        context: DeploymentContext<'_>,
        uefi: &[BootTarget],
        warnings: &mut Vec<String>,
    ) -> Outcome<RecoveryUpdate> {
        let path = firmware::case_path(&self.root, Path::new(RECOVERY))?;
        let addon = firmware::case_path(&self.root, Path::new(ADDON))?;
        for (path, component) in [(&path, RECOVERY), (&addon, ADDON)] {
            if path.is_none() {
                warnings.push(format!(
                    "CachyOS Recovery is missing {}",
                    self.root.join(component).display()
                ));
            }
        }
        let (Some(path), Some(addon)) = (path, addon) else {
            return Ok(RecoveryUpdate::Omit);
        };
        let bytes = fs::read(&path)?;
        let addon_bytes = fs::read(&addon)?;
        let (Ok(image), Ok(addon_image)) = (EfiImage::parse(&bytes), EfiImage::parse(&addon_bytes))
        else {
            warnings.push("CachyOS Recovery has an invalid EFI image or root.addon.efi".into());
            return Ok(RecoveryUpdate::Omit);
        };
        let targets = applicable(uefi, &image);
        if targets.is_empty()
            || !image.is_uki()
            || addon_image.architecture != image.architecture
            || addon_image.is_uki()
            || !addon_image.section(".cmdline").is_some_and(|line| {
                line.iter()
                    .any(|byte| !byte.is_ascii_whitespace() && *byte != 0)
            })
        {
            warnings.push("CachyOS Recovery has an incompatible UKI or root.addon.efi".into());
            return Ok(RecoveryUpdate::Omit);
        }
        if context
            .resolver
            .uki_policy()
            .is_some_and(|policy| policy.secure_boot == Some(true))
            && (!image.signed || !addon_image.signed)
        {
            warnings.push("CachyOS Recovery requires signatures on the UKI and root.addon.efi while Secure Boot is enabled".into());
            return Ok(RecoveryUpdate::Omit);
        }
        if manual_entry_covers(current, group, context, &targets, &path)? {
            return Ok(RecoveryUpdate::UseExisting);
        }
        let partition = if self.root == boot {
            ""
        } else {
            self.partition
                .as_deref()
                .ok_or_else(|| io::Error::other("the Recovery ESP has no partition UUID"))?
        };
        let image_uri = uri_with_digest(partition, &self.root, &path, hash_bytes(&bytes))?;
        let addon_uri = uri_with_digest(partition, &self.root, &addon, hash_bytes(&addon_bytes))?;
        for &target in &targets {
            for (file, path) in [(&image_uri, &path), (&addon_uri, &addon)] {
                let binding = context
                    .resolver
                    .bind(target, file.as_ref().checksum_target())?;
                if binding.host_path() != path {
                    return Err(io::Error::other(
                        "the Recovery URI resolves to a different ESP file",
                    )
                    .into());
                }
            }
        }
        Ok(RecoveryUpdate::Publish(Box::new(ProducedEntry::new(
            recovery_key()?,
            EntryTitle::new("CachyOS Recovery")?,
            &targets,
            ProducedBoot::Recovery {
                image: image_uri,
                addon: addon_uri,
            },
        ))))
    }
}

fn manual_entry_covers(
    current: &Document,
    group: &ManagedGroup,
    context: DeploymentContext<'_>,
    targets: &[BootTarget],
    path: &Path,
) -> Outcome<bool> {
    let key = recovery_key()?;
    for &target in targets {
        let view = current.semantic(target)?;
        for root in view.roots() {
            if EntryMetadata::read(root)?.machine_id == Some(group.machine()) {
                for entry in root.children() {
                    if EntryMetadata::read(entry)?.kernel.as_ref() == Some(&key) {
                        return Ok(false);
                    }
                }
            }
        }

        let mut covered = false;
        for entry in view.entries() {
            if efi_entry_matches(entry, context, path, None)?
                && EntryMetadata::read(entry)?.kernel.is_none()
            {
                covered = true;
                break;
            }
        }
        if !covered {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Identify the product from mkosi's UKI metadata, independently of its signing state.
pub(super) fn is_recovery_image(image: &EfiImage<'_>) -> bool {
    if !image.is_uki() {
        return false;
    }
    let Some(release) = image
        .section(".osrel")
        .and_then(|data| std::str::from_utf8(data).ok())
    else {
        return false;
    };
    let release = release.trim_end_matches('\0');
    let mut ids = release
        .lines()
        .filter_map(|line| line.strip_prefix("IMAGE_ID="));
    !release.contains('\0')
        && matches!(
            ids.next(),
            Some("cachyos-recovery" | "\"cachyos-recovery\"" | "'cachyos-recovery'")
        )
        && ids.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installer_esp_matches_the_first_supported_fat_mount_in_fstab_order() {
        let fstab = serde_json::from_str::<Vec<Mount>>(
            r#"[
            {"target": "/boot", "fstype": "ext4"},
            {"target": "/mnt/esp", "fstype": "vfat"},
            {"target": "/boot/efi", "fstype": "vfat"},
            {"target": "/efi", "fstype": "vfat"}
        ]"#,
        )
        .unwrap();
        assert_eq!(
            installer_mount(&fstab).unwrap().target,
            Path::new("/boot/efi")
        );
    }
}
