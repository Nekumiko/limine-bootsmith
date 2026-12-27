mod recovery;
#[cfg(test)]
mod recovery_tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::arch::AdditionalEntries;
use limine_bootsmith_core::deployment::{
    ArtifactResolver, DeploymentContext, EfiImage, hash_bytes, hash_file,
};
use limine_bootsmith_core::managed::{
    BootVariant, EntryMetadata, KernelKey, MachineId, ManagedGroup,
};
use limine_bootsmith_core::manifest::{ProducedBoot, ProducedEntry};
use limine_config::{
    Document, EntryTitle,
    semantic::{
        Blake2bDigest, BootTarget, CommandLine, DefaultEntry, EntryKind, EntryRef, FileUri,
        Firmware,
    },
};

use self::recovery::{RecoveryEsp, RecoveryUpdate, is_recovery_image};
use super::{Outcome, firmware};

const WINDOWS: &str = "EFI/Microsoft/Boot/bootmgfw.efi";
const RECOVERY: &str = "EFI/Linux/cachyos-recovery.efi";
const ADDON: &str = "EFI/Linux/cachyos-recovery.efi.extra.d/root.addon.efi";
const RECOVERY_KEY: &str = "cachyos-recovery";

#[derive(Default)]
pub(super) struct Discovery {
    pub batches: Vec<AdditionalEntries>,
    pub warnings: Vec<String>,
    os_removals: Vec<KernelKey>,
}

struct UefiDiscovery<'a> {
    targets: &'a [BootTarget],
    boot: &'a Path,
    recovery_esp: Option<&'a RecoveryEsp>,
    require_bindings: bool,
    owner: MachineId,
}

struct DiscoveryInputs {
    os: bool,
    recovery: bool,
    esps: BTreeMap<String, PathBuf>,
    inventory: Option<String>,
    recovery_esp: Option<Outcome<RecoveryEsp>>,
    firmware: Vec<firmware::LoadOption>,
    require_bindings: bool,
}

fn recovery_key() -> Outcome<KernelKey> {
    Ok(KernelKey::new(RECOVERY_KEY.parse()?, BootVariant::Normal))
}

fn windows_key(partition: &str) -> Outcome<KernelKey> {
    let id = if partition.is_empty() {
        "windows-current-esp".parse()?
    } else {
        format!("windows-{partition}").parse()?
    };
    Ok(KernelKey::new(id, BootVariant::Normal))
}

pub(super) fn discovered_os_id(machine: MachineId) -> MachineId {
    let owner = hash_bytes(format!("{machine}/discovered-os").as_bytes()).to_string();
    owner[..32].parse().expect("16 bytes of hexadecimal digest")
}

fn discovered_os_group(group: &ManagedGroup) -> Outcome<ManagedGroup> {
    Ok(ManagedGroup::new(
        discovered_os_id(group.machine()),
        EntryTitle::new("Other operating systems")?,
    )?)
}

impl Discovery {
    pub(super) fn find(
        current: &Document,
        context: DeploymentContext<'_>,
        boot: &Path,
        loader: Option<&Path>,
        group: &ManagedGroup,
        recovery_line: Option<&CommandLine>,
        settings: &super::settings::Settings,
    ) -> Outcome<Self> {
        let require_bindings = settings.is_recovery();
        let os = settings.discover_os.unwrap_or(true);
        let recovery = settings.discover_recovery.unwrap_or(true);
        if !os && !recovery {
            return Ok(Self::default());
        }
        let mut warnings = Vec::new();
        let boot = boot.canonicalize()?;
        let mut esps: BTreeMap<_, _> = settings
            .host
            .mounted_esps()
            .unwrap_or_else(|e| {
                warnings.push(format!("ESP scan incomplete: {e}"));
                Vec::new()
            })
            .into_iter()
            .map(|(guid, root, _)| (guid.to_ascii_lowercase(), root))
            .collect();
        if !esps.values().any(|root| root == &boot) {
            esps.insert(String::new(), boot.clone());
        }
        let inventory = recovery
            .then(|| {
                Command::new("pacman")
                    .arg("-Qq")
                    .output()
                    .ok()
                    .filter(|output| output.status.success())
                    .and_then(|output| String::from_utf8(output.stdout).ok())
            })
            .flatten();
        let uefi = context
            .scope
            .targets()
            .iter()
            .any(|target| target.firmware() == Firmware::Uefi);
        let recovery_esp = (recovery
            && uefi
            && inventory
                .as_ref()
                .is_some_and(|packages| packages.lines().any(|package| package == RECOVERY_KEY)))
        .then(|| {
            let owner = Command::new("pacman")
                .args(["-Qqo", "/usr/lib/cachyos-recovery/cachyos-recovery.efi"])
                .output()?;
            if !owner.status.success() || owner.stdout != b"cachyos-recovery\n" {
                return Err(io::Error::other(
                    "cannot verify package ownership of the Recovery UKI",
                )
                .into());
            }
            RecoveryEsp::find()
        });
        let firmware = if os && uefi {
            settings
                .host
                .options()
                .unwrap_or_else(|e| {
                    warnings.push(format!("firmware scan incomplete: {e}"));
                    Vec::new()
                })
                .into_iter()
                .filter_map(|(_, option)| option)
                .collect()
        } else {
            Vec::new()
        };
        let mut result = Self::plan(
            current,
            context,
            &boot,
            loader,
            group,
            recovery_line,
            DiscoveryInputs {
                os,
                recovery,
                esps,
                inventory: if recovery { inventory } else { None },
                recovery_esp,
                firmware,
                require_bindings,
            },
        )?;
        result.warnings.extend(warnings);
        Ok(result)
    }

    fn plan(
        current: &Document,
        context: DeploymentContext<'_>,
        boot: &Path,
        loader: Option<&Path>,
        group: &ManagedGroup,
        recovery_line: Option<&CommandLine>,
        inputs: DiscoveryInputs,
    ) -> Outcome<Self> {
        let DiscoveryInputs {
            os,
            recovery,
            mut esps,
            inventory,
            recovery_esp: installer_esp,
            firmware,
            require_bindings,
        } = inputs;
        let mut result = Self::default();
        let uefi: Vec<_> = context
            .scope
            .targets()
            .iter()
            .copied()
            .filter(|target| target.firmware() == Firmware::Uefi)
            .collect();
        let recovery_esp = match installer_esp {
            _ if !recovery => None,
            Some(Ok(esp)) => {
                if let Some(partition) = &esp.partition {
                    esps.entry(partition.to_ascii_lowercase())
                        .or_insert_with(|| esp.root.clone());
                }
                match esp.entry(current, group, boot, context, &uefi, &mut result.warnings) {
                    Ok(RecoveryUpdate::Publish(entry)) => {
                        result.add_recovery(group, (Some(*entry), None))
                    }
                    Ok(RecoveryUpdate::UseExisting) => {}
                    Ok(RecoveryUpdate::Omit) => {
                        result.add_recovery(group, (None, Some(recovery_key()?)))
                    }
                    Err(error) => result.warnings.push(format!(
                        "CachyOS Recovery bundle could not be inspected: {error}"
                    )),
                }
                Some(esp)
            }
            Some(Err(error)) => {
                result
                    .warnings
                    .push(format!("CachyOS Recovery ESP is unavailable: {error}"));
                None
            }
            None => {
                if let Some(inventory) = inventory {
                    let recovery =
                        result.legacy_recovery(current, context, recovery_line, &inventory)?;
                    result.add_recovery(group, recovery);
                } else {
                    result
                        .warnings
                        .push("CachyOS Recovery package inventory is unavailable".into());
                }
                None
            }
        };
        if os && !uefi.is_empty() {
            let scope = UefiDiscovery {
                targets: &uefi,
                boot,
                recovery_esp: recovery_esp.as_ref(),
                require_bindings,
                owner: discovered_os_id(group.machine()),
            };
            let entries =
                result.firmware_entries(current, context, &esps, loader, scope, firmware)?;
            if !entries.is_empty() || !result.os_removals.is_empty() {
                result.batches.push(AdditionalEntries {
                    group: discovered_os_group(group)?,
                    entries,
                    removals: std::mem::take(&mut result.os_removals),
                });
            }
        }
        Ok(result)
    }

    fn add_recovery(
        &mut self,
        group: &ManagedGroup,
        (entry, remove): (Option<ProducedEntry>, Option<KernelKey>),
    ) {
        if entry.is_some() || remove.is_some() {
            self.batches.push(AdditionalEntries {
                group: group.clone(),
                entries: entry.into_iter().collect(),
                removals: remove.into_iter().collect(),
            });
        }
    }

    fn optional_path(&mut self, root: &Path, path: &Path) -> Option<PathBuf> {
        firmware::case_path(root, path).unwrap_or_else(|error| {
            self.warnings.push(format!(
                "cannot inspect {}: {error}",
                root.join(path).display()
            ));
            None
        })
    }

    fn firmware_entries(
        &mut self,
        current: &Document,
        context: DeploymentContext<'_>,
        esps: &BTreeMap<String, PathBuf>,
        loader: Option<&Path>,
        scope: UefiDiscovery<'_>,
        options: Vec<firmware::LoadOption>,
    ) -> Outcome<Vec<ProducedEntry>> {
        let uefi = scope.targets;
        let mut entries = Vec::new();
        let mut behaviors = BTreeSet::new();
        let mut windows_firmware = BTreeSet::new();
        let mut reconciled_windows = BTreeSet::new();
        for option in options {
            let relative = option.file.to_string_lossy();
            let lower = relative.to_ascii_lowercase();
            if lower.starts_with("efi/boot/")
                || scope
                    .recovery_esp
                    .is_some_and(|esp| esp.matches_option(&option))
            {
                continue;
            }
            let fingerprint = option.fingerprint();
            let partition = option.partition.to_ascii_lowercase();
            let Some(root) = esps.get(&partition) else {
                if firmware_entry_exists(current, uefi, &option.description, Some(fingerprint))? {
                    self.warnings.push(format!(
                        "{}: firmware option retained while its ESP is unavailable for inspection",
                        option.description
                    ));
                }
                continue;
            };
            let Some(path) = self.optional_path(root, &option.file) else {
                continue;
            };
            if loader == Some(path.as_path()) {
                continue;
            }
            let bytes = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(e) => {
                    self.warnings
                        .push(format!("cannot inspect {}: {e}", path.display()));
                    continue;
                }
            };
            let Ok(image) = EfiImage::parse(&bytes) else {
                continue;
            };
            if is_recovery_image(&image) {
                continue;
            }
            let targets = applicable(uefi, &image);
            if targets.is_empty()
                || limine_bootsmith_core::deployment::enrolled_digest(&bytes).is_ok()
            {
                continue;
            }
            let windows = lower == WINDOWS.to_ascii_lowercase()
                && windows_evidence(root, &image).unwrap_or_else(|error| {
                    self.warnings.push(format!(
                        "cannot verify Windows on {}: {error}",
                        root.display()
                    ));
                    false
                });
            if windows {
                windows_firmware.insert(root);
            }
            let known_os = windows
                || image.is_uki()
                || image.section(".sbat").is_some_and(|sbat| {
                    sbat.split(|byte| *byte == b'\n')
                        .any(|line| line.starts_with(b"shim,") || line.starts_with(b"grub,"))
                });
            if !known_os || !behaviors.insert(fingerprint.to_string()) {
                continue;
            }
            let command = if option.optional_data.is_empty() {
                Some(None)
            } else {
                firmware::load_options_text(&option.optional_data).map(Some)
            };
            let delegates = context
                .resolver
                .matches_firmware_option(&option.description, fingerprint);
            let mut key = KernelKey::new(
                format!("firmware-{}", &fingerprint.to_string()[..32]).parse()?,
                BootVariant::Normal,
            );
            let targets = uncovered_targets(current, &targets, scope.owner, |entry| {
                if delegates && firmware_entry_matches(entry, &option.description, None)? {
                    return Ok(true);
                }
                match &command {
                    Some(command) => efi_entry_matches(entry, context, &path, command.as_deref()),
                    None => Ok(false),
                }
            })?;
            if targets.is_empty() {
                self.os_removals.push(key);
                continue;
            }
            let boot = if delegates
                && option.description.trim() == option.description
                && !option.description.contains(['\n', '\r', '\0'])
                && !option.description.contains("${")
                && !option.description.is_empty()
            {
                ProducedBoot::Firmware {
                    description: option.description.clone(),
                    fingerprint,
                }
            } else if let Some(command) = command {
                let uri = uri(&option.partition, root, &path)?;
                if scope.require_bindings
                    && !self.verify_external_efi(context, &targets, &uri, &path)
                {
                    continue;
                }
                ProducedBoot::ExternalEfi {
                    uri,
                    command_line: command.map(|text| text.parse()).transpose()?,
                }
            } else {
                self.warnings.push(format!(
                    "{}: firmware load options cannot be reproduced by this menu",
                    option.description
                ));
                continue;
            };
            if let Ok(title) = EntryTitle::new(&option.description) {
                if windows
                    && option.optional_data.is_empty()
                    && reconciled_windows.insert(partition.clone())
                {
                    let mut fallbacks = vec![windows_key(&partition)?];
                    if root == scope.boot {
                        fallbacks.push(windows_key("")?);
                    }
                    // The existing row can be the explicit default. Reuse its
                    // identity so replacing the boot protocol preserves that selection.
                    if let Some(selected) =
                        selected_windows_fallback(current, &targets, scope.owner, &fallbacks)?
                    {
                        self.os_removals.push(key);
                        key = selected;
                    }
                    self.os_removals
                        .extend(fallbacks.into_iter().filter(|fallback| fallback != &key));
                }
                entries.push(ProducedEntry::new(key, title, &targets, boot));
            }
        }
        for (partition, root) in esps {
            if windows_firmware.contains(root) {
                continue;
            }
            let Some(path) = self.optional_path(root, Path::new(WINDOWS)) else {
                continue;
            };
            let bytes = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(e) => {
                    self.warnings
                        .push(format!("cannot inspect {}: {e}", path.display()));
                    continue;
                }
            };
            let Ok(image) = EfiImage::parse(&bytes) else {
                continue;
            };
            if is_recovery_image(&image)
                || !windows_evidence(root, &image).unwrap_or_else(|error| {
                    self.warnings.push(format!(
                        "cannot verify Windows on {}: {error}",
                        root.display()
                    ));
                    false
                })
            {
                continue;
            }
            let targets = applicable(uefi, &image);
            if targets.is_empty() {
                continue;
            }
            let key = windows_key(partition)?;
            let targets = uncovered_targets(current, &targets, scope.owner, |entry| {
                efi_entry_matches(entry, context, &path, None)
            })?;
            if targets.is_empty() {
                self.os_removals.push(key);
                continue;
            }
            let uri = uri(partition, root, &path)?;
            if scope.require_bindings && !self.verify_external_efi(context, &targets, &uri, &path) {
                continue;
            }
            entries.push(ProducedEntry::new(
                key,
                EntryTitle::new("Windows Boot Manager")?,
                &targets,
                ProducedBoot::ExternalEfi {
                    uri,
                    command_line: None,
                },
            ));
        }
        Ok(entries)
    }

    fn verify_external_efi(
        &mut self,
        context: DeploymentContext<'_>,
        targets: &[BootTarget],
        uri: &FileUri,
        path: &Path,
    ) -> bool {
        for &target in targets {
            match context
                .resolver
                .bind(target, uri.as_ref().checksum_target())
            {
                Ok(binding) if binding.host_path() == path => {}
                Ok(_) => {
                    self.warnings.push(format!(
                        "skipping {}: its boot URI resolves to a different file for {target}",
                        path.display()
                    ));
                    return false;
                }
                Err(error) => {
                    self.warnings
                        .push(format!("skipping {}: {error}", path.display()));
                    return false;
                }
            }
        }
        true
    }

    fn legacy_recovery(
        &mut self,
        current: &Document,
        context: DeploymentContext<'_>,
        fallback_line: Option<&CommandLine>,
        inventory: &str,
    ) -> Outcome<(Option<ProducedEntry>, Option<KernelKey>)> {
        let key = recovery_key()?;
        let installed = |name| inventory.lines().any(|package| package == name);
        let package = Path::new("/usr/lib/cachyos-recovery");
        let bios: Vec<_> = context
            .scope
            .targets()
            .iter()
            .copied()
            .filter(|target| target.firmware() == Firmware::Bios)
            .collect();
        let title = EntryTitle::new("CachyOS Recovery")?;
        if installed("cachyos-recovery-legacy") && !bios.is_empty() {
            let kernel = package.join("cachyos-recovery.vmlinuz");
            let initrd = package.join("cachyos-recovery.initrd");
            let (true, true) = (kernel.is_file(), initrd.is_file()) else {
                self.warnings
                    .push("CachyOS Recovery legacy kernel or initrd is missing".into());
                return Ok((None, None));
            };
            if manual_recovery_linux(current, context, &bios, &kernel, &initrd)? {
                return Ok((None, None));
            }
            let command_line = Some(recovery_command_line().or_else(|_| {
                fallback_line.cloned().ok_or_else(|| {
                    io::Error::other("cannot determine the recovery kernel command line")
                })
            })?);
            return Ok((
                Some(ProducedEntry::new(
                    key,
                    title,
                    &bios,
                    ProducedBoot::Linux {
                        kernel,
                        initrds: vec![initrd],
                        command_line,
                    },
                )),
                None,
            ));
        }
        Ok((None, Some(key)))
    }
}

fn selected_windows_fallback(
    document: &Document,
    targets: &[BootTarget],
    owner: MachineId,
    fallbacks: &[KernelKey],
) -> Outcome<Option<KernelKey>> {
    for &target in targets {
        let view = document.semantic(target)?;
        if let DefaultEntry::Resolved { entry, .. } = view.default_entry()
            && let Some(parent) = entry.parent()
            && EntryMetadata::read(parent)?.machine_id == Some(owner)
            && let Some(key) = EntryMetadata::read(entry)?.kernel
            && fallbacks.contains(&key)
        {
            return Ok(Some(key));
        }
    }
    Ok(None)
}

fn manual_recovery_linux(
    document: &Document,
    context: DeploymentContext<'_>,
    targets: &[BootTarget],
    kernel: &Path,
    initrd: &Path,
) -> Outcome<bool> {
    let kernel_hash = hash_file(kernel)?;
    let initrd_hash = hash_file(initrd)?;
    for &target in targets {
        let view = document.semantic(target)?;
        for entry in view
            .entries()
            .filter(|entry| entry.kind() == EntryKind::Linux)
        {
            if !entry.visible()? || EntryMetadata::read(entry)?.kernel.is_some() {
                continue;
            }
            let matches = |uri: limine_config::semantic::FileUriRef<'_>, digest| {
                context
                    .resolver
                    .bind(target, uri.checksum_target())
                    .is_ok_and(|binding| {
                        hash_file(binding.host_path()).is_ok_and(|hash| hash == digest)
                    })
            };
            if let Some(kernel) = entry.kernel()?
                && matches(kernel.value.uri(), kernel_hash)
                && entry
                    .initrds()
                    .flatten()
                    .any(|file| matches(file.uri(), initrd_hash))
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn applicable(targets: &[BootTarget], image: &EfiImage<'_>) -> Vec<BootTarget> {
    targets
        .iter()
        .copied()
        .filter(|target| target.loader() == image.architecture)
        .collect()
}

fn windows_evidence(root: &Path, image: &EfiImage<'_>) -> io::Result<bool> {
    let Some(bcd) = firmware::case_path(root, Path::new("EFI/Microsoft/Boot/BCD"))? else {
        return Ok(false);
    };
    let mut magic = [0; 4];
    if std::fs::File::open(bcd)?.read(&mut magic)? != magic.len() || &magic != b"regf" {
        return Ok(false);
    }
    Ok(image.is_windows_boot_manager())
}

fn uri(partition: &str, root: &Path, path: &Path) -> Outcome<FileUri> {
    uri_with_digest(partition, root, path, hash_file(path)?)
}

fn uri_with_digest(
    partition: &str,
    root: &Path,
    path: &Path,
    digest: Blake2bDigest,
) -> Outcome<FileUri> {
    let relative = path
        .strip_prefix(root)?
        .to_str()
        .ok_or_else(|| io::Error::other("EFI filename is not Unicode"))?;
    let resource = if partition.is_empty() {
        "boot()".to_owned()
    } else {
        format!("guid({partition})")
    };
    Ok(format!("{resource}:/{relative}#{digest}").parse()?)
}

fn firmware_entry_exists(
    document: &Document,
    targets: &[BootTarget],
    description: &str,
    fingerprint: Option<limine_config::semantic::Blake2bDigest>,
) -> Outcome<bool> {
    for &target in targets {
        let view = document.semantic(target)?;
        for entry in view.entries() {
            if firmware_entry_matches(entry, description, fingerprint)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn firmware_entry_matches(
    entry: EntryRef<'_>,
    description: &str,
    fingerprint: Option<Blake2bDigest>,
) -> Outcome<bool> {
    Ok(entry.kind() == EntryKind::EfiBootEntry
        && entry.visible()?
        && entry.options().any(|option| {
            option.key().eq_ignore_ascii_case("entry")
                && option.expanded_value().eq_ignore_ascii_case(description)
        })
        && fingerprint.is_none_or(|fingerprint| {
            entry.options().any(|option| {
                option.key().eq_ignore_ascii_case("bootsmith_firmware")
                    && option.expanded_value().parse().ok() == Some(fingerprint)
            })
        }))
}

fn uncovered_targets(
    document: &Document,
    targets: &[BootTarget],
    owner: MachineId,
    equivalent: impl Fn(EntryRef<'_>) -> Outcome<bool>,
) -> Outcome<Vec<BootTarget>> {
    let mut uncovered = Vec::new();
    for &target in targets {
        let view = document.semantic(target)?;
        let mut covered = false;
        for entry in view.entries() {
            if equivalent(entry)? {
                if let Some(parent) = entry.parent()
                    && EntryMetadata::read(parent)?.machine_id == Some(owner)
                {
                    continue;
                }
                covered = true;
                break;
            }
        }
        if !covered {
            uncovered.push(target);
        }
    }
    Ok(uncovered)
}

fn efi_entry_matches(
    entry: EntryRef<'_>,
    context: DeploymentContext<'_>,
    path: &Path,
    command: Option<&str>,
) -> Outcome<bool> {
    if entry.kind() != EntryKind::EfiChainload
        || !entry.visible()?
        || entry
            .command_line()?
            .map(|line| line.value)
            .filter(|line| !line.is_empty())
            != command
    {
        return Ok(false);
    }
    Ok(entry.image()?.is_some_and(|image| {
        context
            .resolver
            .bind(entry.target(), image.value.uri().checksum_target())
            .is_ok_and(|binding| binding.host_path() == path)
    }))
}

fn recovery_command_line() -> io::Result<CommandLine> {
    let output = Command::new("findmnt")
        .args([
            "--json",
            "--target",
            "/",
            "--output",
            "SOURCE,UUID,PARTUUID,FSROOT,FSTYPE",
        ])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            "cannot inspect the recovery root filesystem",
        ));
    }
    #[derive(serde::Deserialize)]
    struct Inventory {
        filesystems: Vec<Root>,
    }
    #[derive(serde::Deserialize)]
    struct Root {
        source: String,
        uuid: Option<String>,
        partuuid: Option<String>,
        fsroot: String,
        fstype: String,
    }
    let inventory: Inventory = serde_json::from_slice(&output.stdout).map_err(io::Error::other)?;
    let [root] = inventory.filesystems.as_slice() else {
        return Err(io::Error::other("ambiguous root filesystem"));
    };
    let mut line = if root.fstype == "zfs" {
        format!("zfs={}", root.source)
    } else if let Some(uuid) = &root.uuid {
        format!("root=UUID={uuid}")
    } else if let Some(partuuid) = &root.partuuid {
        format!("root=PARTUUID={partuuid}")
    } else if root.source.starts_with("/dev/") {
        format!("root={}", root.source)
    } else {
        return Err(io::Error::other("unsupported recovery root filesystem"));
    };
    if root.fstype == "btrfs" {
        line.push_str(&format!(" rootflags=subvol={}", root.fsroot));
    }
    if let Some(uuid) = &root.uuid {
        let output = Command::new("lsblk")
            .args([
                "--inverse",
                "--noheadings",
                "--list",
                "--output",
                "NAME,TYPE",
            ])
            .arg(Path::new("/dev/disk/by-uuid").join(uuid))
            .output()?;
        if output.status.success() {
            let devices = String::from_utf8(output.stdout).map_err(io::Error::other)?;
            if let Some(mapper) = devices
                .lines()
                .filter_map(|line| {
                    let mut fields = line.split_ascii_whitespace();
                    let name = fields.next()?;
                    (fields.next() == Some("crypt")).then_some(name)
                })
                .next()
            {
                let crypt = Command::new("cryptsetup")
                    .args(["status", mapper])
                    .output()?;
                let status = String::from_utf8(crypt.stdout).map_err(io::Error::other)?;
                let device = status
                    .lines()
                    .find_map(|line| line.trim().strip_prefix("device:").map(str::trim))
                    .filter(|_| crypt.status.success())
                    .ok_or_else(|| {
                        io::Error::other("cannot determine the recovery encryption device")
                    })?;
                let result = Command::new("blkid")
                    .args(["-s", "UUID", "-o", "value", device])
                    .output()?;
                let luks = String::from_utf8(result.stdout).map_err(io::Error::other)?;
                let luks = luks.trim();
                if !result.status.success() || luks.is_empty() {
                    return Err(io::Error::other("cannot determine the recovery LUKS UUID"));
                }
                line.push_str(&format!(
                    " cryptdevice=UUID={luks}:{mapper} rd.luks.name={luks}={mapper}"
                ));
            }
        }
    }
    line.parse().map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use limine_bootsmith_core::deployment::DiskResolver;
    use limine_bootsmith_core::manifest::ProducerStore;
    use limine_config::semantic::ValidationScope;

    #[test]
    fn update_preview_and_enrolled_apply_remove_uninstalled_recovery() {
        use crate::application::{
            preview_candidate, preview_discovered_entries, settings::Settings,
        };
        use crate::arch::{
            BuildRequest, BuildRunner, KernelInventory, RebuildRequest, UpdateOptions,
            UpdateRequest, UpdateTargets, run_update,
        };
        use limine_bootsmith_core::deployment::{
            BootMedium, DiskCoordinate, EnrollmentRunner, LocalVolume, LockedConfig, NoObserver,
            PublicationMode, RetentionPolicy, validate_enrollment,
        };
        use limine_bootsmith_core::manifest::{ManifestPublication, plan_produced_entries};

        struct Enroll;
        impl EnrollmentRunner for Enroll {
            fn prepare(
                &mut self,
                path: &Path,
                hash: limine_config::semantic::Blake2bDigest,
            ) -> io::Result<()> {
                fs::write(path, format!("++CONFIG_B2SUM_SIGNATURE++{hash}"))
            }
        }
        impl BuildRunner for Enroll {
            fn build(&mut self, _: &BuildRequest<'_>) -> io::Result<()> {
                panic!("there are no installed kernels in this fixture")
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let boot = temp.path().join("esp");
        fs::create_dir(&boot).unwrap();
        let mut settings = Settings::default();
        settings.boot.clone_from(&boot);
        settings.config = boot.join("limine.conf");
        let binary = boot.join("limine_x64.efi");
        let kept = boot.join("kept.efi");
        fs::write(&kept, b"kept").unwrap();
        let target: BootTarget = "UEFI/x86-64/x86-64".parse().unwrap();
        let scope = ValidationScope::Single(target);
        let coordinate = DiskCoordinate::new(false, 1, 1).unwrap();
        let mut resolver = DiskResolver::new();
        resolver
            .add_target(
                target,
                BootMedium::Disk {
                    boot: coordinate,
                    config: coordinate,
                },
                [LocalVolume::new(coordinate, &boot).unwrap()],
            )
            .unwrap();
        let context = DeploymentContext {
            scope: &scope,
            resolver: &resolver,
        };
        let group = ManagedGroup::new(
            "1234567890abcdef1234567890abcdef".parse().unwrap(),
            EntryTitle::new("CachyOS").unwrap(),
        )
        .unwrap();
        let mut options = UpdateOptions::new(group.clone());
        let manual = Document::parse("/Kept\nprotocol: efi\npath: boot():/kept.efi\n").unwrap();
        let hash = hash_bytes(b"removed by package");
        let recovery = [ProducedEntry::new(
            KernelKey::new(RECOVERY_KEY.parse().unwrap(), BootVariant::Normal),
            EntryTitle::new("CachyOS Recovery").unwrap(),
            &[target],
            ProducedBoot::Recovery {
                image: format!("boot():/{RECOVERY}#{hash}").parse().unwrap(),
                addon: format!("boot():/{ADDON}#{hash}").parse().unwrap(),
            },
        )];
        let current = plan_produced_entries(
            &manual,
            &scope,
            [(&group, recovery.as_slice(), &[][..])],
            &options.menu_update,
            &[],
        )
        .unwrap()
        .candidate()
        .clone();
        assert!(validate_enrollment(&boot, &current, context, &[]).is_err());
        let original = current.to_string();
        let enrolled = format!(
            "++CONFIG_B2SUM_SIGNATURE++{}",
            hash_bytes(original.as_bytes())
        );
        fs::write(&settings.config, &original).unwrap();
        fs::write(&binary, &enrolled).unwrap();

        let mut discovery = Discovery::default();
        let discovered = discovery
            .legacy_recovery(&current, context, None, "linux\n")
            .unwrap();
        discovery.add_recovery(&group, discovered);
        options.additional_entries = discovery.batches;
        let mut signer = Enroll;
        let mut deployment = ManifestPublication {
            context,
            mode: PublicationMode::Enrolled {
                binary: &binary,
                runner: &mut signer,
            },
            minimum_free_bytes: 1,
        };
        let configured = crate::application::assets::BootFiles::new(
            settings.asset_location(context.scope, None),
            context,
            &settings.assets,
        );
        let mut preview = || -> crate::application::Outcome<_> {
            let (mut candidate, artifacts, removals) =
                preview_discovered_entries(&settings, &current, &options, &configured)?;
            preview_candidate(
                &settings,
                &current,
                &mut candidate,
                &artifacts,
                ManifestPublication {
                    context,
                    mode: deployment.mode.reborrow(),
                    minimum_free_bytes: 1,
                },
                false,
            )?;
            Ok((candidate, removals))
        };
        let (candidate, removals) = preview().unwrap();
        assert!(candidate.warnings.is_empty());
        assert_eq!(removals, ["cachyos-recovery"]);
        fs::remove_file(&kept).unwrap();
        let error = preview().err().unwrap().to_string();
        assert!(error.contains("kept.efi"), "{error}");
        fs::write(&kept, b"kept").unwrap();
        assert_eq!(fs::read_to_string(&settings.config).unwrap(), original);
        assert_eq!(fs::read_to_string(&binary).unwrap(), enrolled);
        assert_eq!(fs::read_dir(&boot).unwrap().count(), 3);

        let store = temp.path().join("kernels");
        let lock = LockedConfig::acquire(&boot, &settings.config).unwrap();
        let result = run_update(
            &lock,
            UpdateRequest {
                inventory: &KernelInventory::authoritative([]).unwrap(),
                targets: UpdateTargets {
                    request: RebuildRequest::All,
                    unavailable: BTreeSet::new(),
                },
                options: &options,
                deployment,
                retention: &RetentionPolicy::new(1, 1),
                producer_directory: &store,
            },
            &mut Enroll,
            &mut NoObserver,
        )
        .unwrap();
        assert!(result.publication.config_changed);
        assert!(result.summary.entries.iter().any(|change| {
            change.kind == limine_bootsmith_core::managed::ChangeKind::Removed
                && change.key.kernel().as_str() == RECOVERY_KEY
        }));
        let published = lock.read().unwrap().to_string();
        assert!(published.contains("kept.efi"));
        assert!(!published.contains("cachyos-recovery"));
    }

    #[test]
    fn ambiguous_firmware_names_preserve_distinct_text_options_and_skip_opaque_options() {
        let temp = tempfile::tempdir().unwrap();
        let partition = "71a90102-801d-4c63-8198-a42c18a02222";
        let second_esp = temp.path().join("windows");
        let loader = second_esp.join(WINDOWS);
        fs::create_dir_all(loader.parent().unwrap()).unwrap();
        fs::write(loader.with_file_name("BCD"), b"regf").unwrap();

        // A PE application with the version resources used to identify Windows.
        let mut executable = vec![0u8; 512];
        executable[..2].copy_from_slice(b"MZ");
        executable[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        executable[0x40..0x44].copy_from_slice(b"PE\0\0");
        executable[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
        executable[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
        executable[0x54..0x56].copy_from_slice(&112u16.to_le_bytes());
        executable[0x58..0x5a].copy_from_slice(&0x20bu16.to_le_bytes());
        executable[0x9c] = 10;
        executable[200..205].copy_from_slice(b".rsrc");
        let resources: Vec<_> = "Microsoft Corporation\0Windows Boot Manager"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        for offset in [208, 216] {
            executable[offset..offset + 4].copy_from_slice(&(resources.len() as u32).to_le_bytes());
        }
        executable[220..224].copy_from_slice(&256u32.to_le_bytes());
        executable[256..256 + resources.len()].copy_from_slice(&resources);
        fs::write(loader, executable).unwrap();

        let option = |id, data| firmware::LoadOption {
            active: true,
            description: "Windows Boot Manager".into(),
            device_path: vec![id],
            optional_data: data,
            partition: partition.into(),
            partition_number: 1,
            file: WINDOWS.into(),
        };
        let mut resolver = DiskResolver::new();
        let options: Vec<_> = [
            "root=first\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
            "root=second\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
            vec![1, 2, 3],
        ]
        .into_iter()
        .enumerate()
        .map(|(index, data)| {
            let option = option(index as u8, data);
            resolver.record_firmware_option(&option.description, Some(option.fingerprint()));
            option
        })
        .collect();
        let target = "UEFI/x86-64/x86-64".parse().unwrap();
        let scope = ValidationScope::Single(target);
        let current = Document::parse(
            "/Manual Windows\nprotocol: efi_boot_entry\nentry: Windows Boot Manager\n",
        )
        .unwrap();
        let esps = [(partition.into(), second_esp.clone())].into();
        let mut discovery = Discovery::default();
        let entries = discovery
            .firmware_entries(
                &current,
                DeploymentContext {
                    scope: &scope,
                    resolver: &resolver,
                },
                &esps,
                None,
                UefiDiscovery {
                    targets: &[target],
                    boot: temp.path(),
                    recovery_esp: None,
                    require_bindings: false,
                    owner: "1234567890abcdef1234567890abcdef".parse().unwrap(),
                },
                options,
            )
            .unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(discovery.warnings.len(), 1);
        use limine_bootsmith_core::deployment::{BootMedium, DiskCoordinate, LocalVolume};
        let primary = DiskCoordinate::new(false, 1, 1).unwrap();
        let secondary = DiskCoordinate::new(false, 1, 2).unwrap();
        let boot = LocalVolume::new(primary, temp.path()).unwrap();
        let win = LocalVolume::new(secondary, &second_esp)
            .unwrap()
            .with_guid(partition.parse().unwrap());
        for bound in [false, true] {
            let volumes = [boot.clone()]
                .into_iter()
                .chain(bound.then_some(win.clone()));
            let mut resolver = DiskResolver::new();
            resolver
                .add_target(
                    target,
                    BootMedium::Disk {
                        boot: primary,
                        config: primary,
                    },
                    volumes,
                )
                .unwrap();
            let mut recovery = Discovery::default();
            let entries = recovery
                .firmware_entries(
                    &Document::parse("").unwrap(),
                    DeploymentContext {
                        scope: &scope,
                        resolver: &resolver,
                    },
                    &esps,
                    None,
                    UefiDiscovery {
                        targets: &[target],
                        boot: temp.path(),
                        recovery_esp: None,
                        require_bindings: true,
                        owner: "1234567890abcdef1234567890abcdef".parse().unwrap(),
                    },
                    Vec::new(),
                )
                .unwrap();
            assert_eq!(entries.len(), usize::from(bound));
            assert_eq!(
                recovery
                    .warnings
                    .iter()
                    .any(|message| message.contains("no matching volume")),
                !bound
            );
        }
        let host_group = ManagedGroup::new(
            "1234567890abcdef1234567890abcdef".parse().unwrap(),
            EntryTitle::new("Host").unwrap(),
        )
        .unwrap();
        let mut disk = DiskResolver::new();
        disk.add_target(
            target,
            BootMedium::Disk {
                boot: primary,
                config: primary,
            },
            [boot, win],
        )
        .unwrap();
        let windows = || option(1, Vec::new());
        disk.record_firmware_option(&windows().description, Some(windows().fingerprint()));
        let context = DeploymentContext {
            scope: &scope,
            resolver: &disk,
        };
        let run = |current: &Document, firmware| {
            let discovery = Discovery::plan(
                current,
                context,
                temp.path(),
                None,
                &host_group,
                None,
                DiscoveryInputs {
                    os: true,
                    recovery: true,
                    esps: esps.clone(),
                    inventory: Some("linux\n".into()),
                    recovery_esp: None,
                    firmware,
                    require_bindings: true,
                },
            )
            .unwrap();
            limine_bootsmith_core::manifest::plan_produced_entries(
                current,
                &scope,
                discovery.batches.iter().map(|batch| {
                    (
                        &batch.group,
                        batch.entries.as_slice(),
                        batch.removals.as_slice(),
                    )
                }),
                &limine_bootsmith_core::managed::MenuUpdatePolicy::default(),
                &[],
            )
            .unwrap()
            .candidate()
            .clone()
        };
        let automatic = run(&Document::parse("").unwrap(), Vec::new());
        assert!(automatic.to_string().contains("//Windows Boot Manager"));
        let switched = run(&automatic, vec![windows()]).to_string();
        assert_eq!(switched.matches("//Windows Boot Manager").count(), 1);
        assert!(switched.contains("protocol: efi_boot_entry"));
        assert!(!switched.contains("#@bootsmith entry windows-"));

        let selected = Document::parse(&format!(
            "default_entry: Other operating systems/Windows Boot Manager\n{automatic}"
        ))
        .unwrap();
        let switched = run(&selected, vec![windows()]);
        let view = switched.semantic(target).unwrap();
        assert!(matches!(
            view.default_entry(),
            DefaultEntry::Resolved { entry, .. }
                if entry.title() == "Windows Boot Manager" && entry.kind() == EntryKind::EfiBootEntry
        ));
        assert_eq!(
            switched
                .to_string()
                .matches("//Windows Boot Manager")
                .count(),
            1
        );
        assert_eq!(
            run(&switched, vec![windows()]).to_string(),
            switched.to_string()
        );
        assert!(!switched.to_string().contains(WINDOWS));
        let fallback = run(&switched, Vec::new());
        assert!(fallback.to_string().contains(WINDOWS));
        assert!(!fallback.to_string().contains("bootsmith_firmware"));
        let explicit = crate::application::entries::replace(
            &automatic,
            &format!("/My Windows\nprotocol: efi\npath: guid({partition}):/{WINDOWS}\n"),
        )
        .unwrap();
        let explicit = run(&explicit, Vec::new());
        assert!(explicit.to_string().contains("/My Windows"));
        assert!(!explicit.to_string().contains("//Windows Boot Manager"));
        let removed = crate::application::entries::replace(&explicit, "").unwrap();
        assert!(
            run(&removed, Vec::new())
                .to_string()
                .contains("//Windows Boot Manager")
        );
        let equivalent_options = || {
            [1, 2]
                .into_iter()
                .map(|id| option(id, Vec::new()))
                .collect()
        };
        let first = run(&Document::parse("").unwrap(), equivalent_options());
        assert_eq!(
            first.to_string().matches("//Windows Boot Manager").count(),
            2
        );
        let next = run(&first, equivalent_options());
        assert_eq!(next.to_string(), first.to_string());
        let group = ManagedGroup::new(
            "1234567890abcdef1234567890abcdef".parse().unwrap(),
            EntryTitle::new("Other operating systems").unwrap(),
        )
        .unwrap();
        let manifest = ProducerStore::open(&temp.path().join("kernels"), group.machine())
            .unwrap()
            .persist(&group, &entries, &[])
            .unwrap();
        let text = fs::read_to_string(manifest).unwrap();
        for cmdline in ["root=first", "root=second"] {
            assert!(text.contains(cmdline));
        }
    }
}
