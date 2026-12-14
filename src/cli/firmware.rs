use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use limine_bootsmith::{
    config::semantic::{Architecture, BootTarget, Firmware},
    deployment::{EfiImage, EspIdentity, enrolled_digest},
};
use serde::Deserialize;

const VARS: &str = "/sys/firmware/efi/efivars";
const EFI_GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const LOADER_INTERFACE: &str = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

fn variable(name: &str, guid: &str) -> io::Result<Vec<u8>> {
    let bytes = fs::read(Path::new(VARS).join(format!("{name}-{guid}")))
        .map_err(|e| io::Error::new(e.kind(), format!("EFI variable {name}: {e}")))?;
    bytes
        .get(4..)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| invalid("truncated firmware variable"))
}

fn invalid(message: &str) -> io::Error {
    io::Error::other(message.to_string())
}

pub(super) fn host_architecture() -> io::Result<Architecture> {
    Ok(match std::env::consts::ARCH {
        "x86_64" => Architecture::X86_64,
        "x86" => Architecture::Ia32,
        "aarch64" => Architecture::Aarch64,
        "riscv64" => Architecture::Riscv64,
        "loongarch64" => Architecture::LoongArch64,
        _ => return Err(invalid("the host CPU architecture is unsupported")),
    })
}

pub(super) fn secure_boot() -> Option<bool> {
    match (
        variable("SecureBoot", EFI_GLOBAL).ok()?.as_slice(),
        variable("SetupMode", EFI_GLOBAL).ok()?.as_slice(),
    ) {
        ([0], [0] | [1]) => Some(false),
        ([1], [0]) => Some(true),
        _ => None,
    }
}

pub(super) fn running_partition() -> io::Result<String> {
    let text = utf16(&variable("LoaderDevicePartUUID", LOADER_INTERFACE)?)?;
    Ok(text.trim_end_matches('\0').into())
}

pub(super) fn boot_order() -> io::Result<Vec<u16>> {
    let bytes = variable("BootOrder", EFI_GLOBAL)?;
    if !bytes.len().is_multiple_of(2) {
        return Err(invalid("invalid BootOrder"));
    }
    Ok(bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect())
}

fn utf16(bytes: &[u8]) -> io::Result<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(invalid("invalid firmware text"));
    }
    let text = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    String::from_utf16(&text).map_err(io::Error::other)
}

#[derive(Debug)]
pub(super) struct LoadOption {
    pub active: bool,
    pub description: String,
    pub device_path: Vec<u8>,
    pub optional_data: Vec<u8>,
    pub partition: String,
    pub partition_number: u32,
    pub file: PathBuf,
}

impl LoadOption {
    pub(super) fn fingerprint(&self) -> limine_bootsmith::config::semantic::Blake2bDigest {
        let mut bytes = (self.device_path.len() as u64).to_le_bytes().to_vec();
        bytes.extend_from_slice(&self.device_path);
        bytes.extend_from_slice(&self.optional_data);
        limine_bootsmith::deployment::hash_bytes(&bytes)
    }

    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let header = bytes
            .get(..6)
            .ok_or_else(|| invalid("truncated firmware load option"))?;
        let path_len = u16::from_le_bytes([header[4], header[5]]) as usize;
        let name_end = bytes[6..]
            .as_chunks::<2>()
            .0
            .iter()
            .position(|chunk| *chunk == [0, 0])
            .ok_or_else(|| invalid("unterminated firmware load option description"))?
            * 2
            + 6;
        let description = utf16(&bytes[6..name_end])?;
        let end = (name_end + 2)
            .checked_add(path_len)
            .ok_or_else(|| invalid("invalid device path length"))?;
        let device_path = bytes
            .get(name_end + 2..end)
            .ok_or_else(|| invalid("truncated EFI device path"))?;
        let mut nodes = device_path;
        let mut partition = None;
        let mut file = PathBuf::new();
        loop {
            let header = nodes
                .get(..4)
                .ok_or_else(|| invalid("EFI device path has no end node"))?;
            let len = u16::from_le_bytes([header[2], header[3]]) as usize;
            if len < 4 || len > nodes.len() {
                return Err(invalid("invalid EFI device path node"));
            }
            let node = &nodes[..len];
            nodes = &nodes[len..];
            match (header[0], header[1]) {
                (0x7f, 0xff) if len == 4 && nodes.is_empty() => break,
                (4, 1) if len == 42 && partition.is_none() && node[40..] == [2, 2] => {
                    let number =
                        u32::from_le_bytes(node[4..8].try_into().expect("GPT partition number"));
                    let mut guid = node[24..40].to_vec();
                    guid[0..4].reverse();
                    guid[4..6].reverse();
                    guid[6..8].reverse();
                    let text = hex::encode(guid);
                    let guid = format!(
                        "{}-{}-{}-{}-{}",
                        &text[..8],
                        &text[8..12],
                        &text[12..16],
                        &text[16..20],
                        &text[20..]
                    );
                    partition = Some((guid, number));
                }
                (4, 4) if partition.is_some() => {
                    let text = utf16(&node[4..])?;
                    let text = text
                        .strip_suffix('\0')
                        .ok_or_else(|| invalid("unterminated EFI filename"))?;
                    if text.contains('\0') {
                        return Err(invalid("invalid EFI filename"));
                    }
                    let path = text.replace('\\', "/");
                    let relative = Path::new(path.trim_start_matches('/'));
                    if relative.as_os_str().is_empty()
                        || relative
                            .components()
                            .any(|part| !matches!(part, Component::Normal(_)))
                    {
                        return Err(invalid("invalid EFI filename"));
                    }
                    file.push(relative);
                }
                (1..=3, _) if partition.is_none() => {}
                _ => {
                    return Err(invalid(
                        "firmware option does not directly load a file on a GPT partition",
                    ));
                }
            }
        }
        let (partition, partition_number) =
            partition.ok_or_else(|| invalid("firmware option has no GPT partition"))?;
        if file.as_os_str().is_empty() {
            return Err(invalid("firmware option has no EFI filename"));
        }
        Ok(Self {
            active: header[0] & 1 != 0,
            description,
            partition,
            partition_number,
            file,
            optional_data: bytes[end..].to_vec(),
            device_path: device_path.to_vec(),
        })
    }

    pub(super) fn read(number: u16) -> io::Result<Self> {
        Self::parse(&variable(&format!("Boot{number:04X}"), EFI_GLOBAL)?)
    }
}

pub(super) fn options() -> io::Result<Vec<(String, Option<LoadOption>)>> {
    read_options(boot_order()?, |number| {
        variable(&format!("Boot{number:04X}"), EFI_GLOBAL)
    })
}

fn read_options(
    order: Vec<u16>,
    mut read: impl FnMut(u16) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<(String, Option<LoadOption>)>> {
    let mut options = Vec::new();
    for number in order {
        let raw = match read(number) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let name = raw
            .get(6..)
            .ok_or_else(|| invalid("invalid firmware option"))?;
        let length = name
            .as_chunks::<2>()
            .0
            .iter()
            .position(|pair| *pair == [0, 0])
            .ok_or_else(|| invalid("invalid firmware option description"))?
            * 2;
        options.push((utf16(&name[..length])?, LoadOption::parse(&raw).ok()));
    }
    Ok(options)
}

pub(super) fn fingerprints() -> io::Result<
    Vec<(
        String,
        Option<limine_bootsmith::config::semantic::Blake2bDigest>,
    )>,
> {
    Ok(options()?
        .into_iter()
        .map(|(name, option)| (name, option.map(|option| option.fingerprint())))
        .collect())
}

pub(super) fn load_options_text(bytes: &[u8]) -> Option<String> {
    let text = utf16(bytes).ok()?;
    let text = text.strip_suffix('\0')?;
    (!text.is_empty()
        && text.trim() == text
        && !text.contains(['\n', '\r', '\0'])
        && !text.contains("${")
        && text.len() <= 4095)
        .then(|| text.into())
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct BlockVolume {
    #[serde(rename = "type")]
    pub kind: String,
    pub path: PathBuf,
    pub partuuid: Option<String>,
    pub uuid: Option<String>,
    pub pkname: Option<String>,
    pub partn: Option<u16>,
    pub parttype: Option<String>,
    pub mountpoints: Vec<Option<PathBuf>>,
    pub fstype: Option<String>,
}

pub(super) fn volumes() -> io::Result<Vec<BlockVolume>> {
    #[derive(Deserialize)]
    struct Inventory {
        blockdevices: Vec<BlockVolume>,
    }
    let listing = Command::new("lsblk")
        .args([
            "--json",
            "--list",
            "--output",
            "PATH,TYPE,PARTUUID,UUID,PKNAME,PARTN,PARTTYPE,MOUNTPOINTS,FSTYPE",
        ])
        .output()?;
    if !listing.status.success() {
        return Err(invalid("cannot enumerate block volumes with lsblk"));
    }
    let mut inventory: Inventory =
        serde_json::from_slice(&listing.stdout).map_err(io::Error::other)?;
    for volume in &mut inventory.blockdevices {
        if volume.kind == "part"
            && (volume.partuuid.is_none()
                || volume.uuid.is_none()
                || volume.partn.is_none()
                || volume.parttype.is_none()
                || volume.fstype.is_none())
        {
            volume.probe();
        }
    }
    Ok(inventory.blockdevices)
}

impl BlockVolume {
    fn probe(&mut self) {
        let Ok(output) = Command::new("blkid")
            .args(["-p", "-o", "export"])
            .arg(&self.path)
            .output()
        else {
            return;
        };
        if !output.status.success() {
            return;
        }
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key {
                "PART_ENTRY_UUID" => self.partuuid = Some(value.into()),
                "PART_ENTRY_NUMBER" => self.partn = value.parse().ok(),
                "PART_ENTRY_TYPE" => self.parttype = Some(value.into()),
                "UUID" => self.uuid = Some(value.into()),
                "TYPE" => self.fstype = Some(value.into()),
                _ => {}
            }
        }
    }
}

pub(super) fn installation_esp(boot: &Path) -> io::Result<Option<BlockVolume>> {
    let disks = volumes()?;
    let mut candidates = disks.iter().filter(|volume| {
        volume.kind == "part"
            && volume.fstype.as_deref() == Some("vfat")
            && volume.parttype.as_deref().is_some_and(|kind| {
                kind.eq_ignore_ascii_case("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
            })
            && volume
                .mountpoints
                .iter()
                .flatten()
                .any(|mount| mount == boot)
    });
    let result = candidates.next();
    if candidates.next().is_some() {
        return Err(invalid("the ESP mount identifies multiple partitions"));
    }
    if let Some(selected) = result
        && (selected.mountpoints.iter().flatten().count() != 1
            || disks.iter().any(|other| {
                other.path != selected.path
                    && (other
                        .uuid
                        .as_ref()
                        .zip(selected.uuid.as_ref())
                        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                        || other
                            .partuuid
                            .as_ref()
                            .zip(selected.partuuid.as_ref())
                            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b)))
            }))
    {
        return Err(invalid("ambiguous ESP mount, UUID or PARTUUID"));
    }
    Ok(result.cloned())
}

pub(super) fn register_limine(
    boot: &Path,
    binary: &Path,
    identity: &EspIdentity,
) -> io::Result<()> {
    if let Some(mut command) = limine_registration(boot, binary, identity)? {
        efibootmgr(&mut command)?;
        if limine_registration(boot, binary, identity)?.is_some() {
            return Err(invalid(
                "firmware did not retain the active BootOrder entry",
            ));
        }
    }
    Ok(())
}

/// Check the first active route independently of whether a matching entry exists.
pub(super) fn check_next_route(
    boot: &Path,
    binary: &Path,
    identity: &EspIdentity,
) -> io::Result<()> {
    let next = match variable("BootNext", EFI_GLOBAL) {
        Ok(bytes) => Some(u16::from_le_bytes(
            bytes.try_into().map_err(|_| invalid("invalid BootNext"))?,
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    for id in next.into_iter().chain(boot_order()?) {
        let option = match LoadOption::read(id) {
            Ok(option) => option,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(io::Error::other(format!(
                    "cannot verify next boot through Boot{id:04X}: {error}"
                )));
            }
        };
        if !option.active && next != Some(id) {
            continue;
        }
        let same_partition = identity
            .partition_uuid
            .as_ref()
            .is_some_and(|uuid| uuid.eq_ignore_ascii_case(&option.partition));
        if same_partition && option.optional_data.is_empty() {
            let relative = binary.strip_prefix(boot).map_err(io::Error::other)?;
            if option
                .file
                .as_os_str()
                .eq_ignore_ascii_case(relative.as_os_str())
            {
                return Ok(());
            }
            if option
                .file
                .as_os_str()
                .eq_ignore_ascii_case("EFI/BOOT/BOOTX64.EFI")
            {
                let config = config_on(boot, &option.file.with_file_name("limine.conf"))?;
                if let Some(config) = config {
                    if fs::read(boot.join(&option.file))? == fs::read(binary)?
                        && fs::read(&config)? == fs::read(binary.with_file_name("limine.conf"))?
                    {
                        return Ok(());
                    }
                    return Err(io::Error::other(format!(
                        "Boot{id:04X} uses {} with {}. Select {} in firmware to boot the new menu",
                        option.file.display(),
                        config.display(),
                        binary.display()
                    )));
                }
            }
        }
        return Err(io::Error::other(format!(
            "Boot{id:04X} precedes Bootsmith and loads {}. Choose {} in firmware to boot the new menu",
            option.file.display(),
            binary.display()
        )));
    }
    Err(invalid("no active EFI boot route found"))
}

pub(super) fn check_limine_registration(
    boot: &Path,
    binary: &Path,
    identity: &EspIdentity,
) -> io::Result<()> {
    if limine_registration(boot, binary, identity)?.is_some() {
        efibootmgr(Command::new("efibootmgr").arg("--version"))?;
    }
    Ok(())
}

fn limine_registration(
    boot: &Path,
    binary: &Path,
    identity: &EspIdentity,
) -> io::Result<Option<Command>> {
    let partition = identity
        .partition_uuid
        .as_deref()
        .ok_or_else(|| invalid("firmware registration requires an ESP partition UUID"))?;
    let relative = binary.strip_prefix(boot).map_err(io::Error::other)?;
    let firmware_path = relative
        .to_str()
        .ok_or_else(|| invalid("EFI loader path must be Unicode"))?;
    limine_bootsmith::deployment::verify_esp_volume(boot, identity).map_err(io::Error::other)?;
    let order = match boot_order() {
        Ok(order) => order,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error),
    };
    let dir = Path::new(VARS);
    let mut unlisted = None;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|name| name.strip_prefix("Boot"))
            .and_then(|name| name.strip_suffix(EFI_GLOBAL))
            .and_then(|name| name.strip_suffix('-'))
            .filter(|id| id.len() == 4)
            .and_then(|id| u16::from_str_radix(id, 16).ok())
        else {
            continue;
        };
        if let Ok(option) = LoadOption::read(id)
            && option.active
            && option.partition.eq_ignore_ascii_case(partition)
            && option
                .file
                .to_str()
                .is_some_and(|path| path.eq_ignore_ascii_case(firmware_path))
            && option.optional_data.is_empty()
        {
            if order.contains(&id) {
                return Ok(None);
            }
            unlisted = Some(id);
        }
    }
    if let Some(id) = unlisted {
        let order = order
            .iter()
            .copied()
            .chain([id])
            .map(|id| format!("{id:04X}"))
            .collect::<Vec<_>>()
            .join(",");
        let mut command = Command::new("efibootmgr");
        command.args(["--bootorder", &order]);
        return Ok(Some(command));
    }
    let volume =
        installation_esp(boot)?.ok_or_else(|| invalid("the installed ESP is unavailable"))?;
    if volume
        .partuuid
        .as_deref()
        .is_none_or(|actual| !actual.eq_ignore_ascii_case(partition))
    {
        return Err(invalid("the ESP changed before firmware registration"));
    }
    limine_bootsmith::deployment::verify_esp_volume(boot, identity).map_err(io::Error::other)?;
    let disk = volume
        .pkname
        .ok_or_else(|| invalid("cannot find the ESP's parent disk"))?;
    let number = volume
        .partn
        .ok_or_else(|| invalid("cannot find the ESP's partition number"))?;
    let mut command = Command::new("efibootmgr");
    command
        .args(["--create", "--index", &order.len().to_string(), "--disk"])
        .arg(Path::new("/dev").join(disk))
        .args([
            "--part",
            &number.to_string(),
            "--label",
            "Limine Bootsmith",
            "--loader",
            &format!("\\{}", firmware_path.replace('/', "\\")),
        ]);
    Ok(Some(command))
}

fn efibootmgr(command: &mut Command) -> io::Result<()> {
    let output = command.output().map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            invalid("install efibootmgr to register the Limine loader with UEFI")
        } else {
            io::Error::other(format!("cannot run efibootmgr: {error}"))
        }
    })?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "efibootmgr: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

pub(super) fn mounted_esps() -> io::Result<Vec<(String, PathBuf, EspIdentity)>> {
    Ok(volumes()?
        .into_iter()
        .filter_map(|volume| {
            if volume.fstype.as_deref() != Some("vfat")
                || !volume
                    .parttype
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case("c12a7328-f81f-11d2-ba4b-00a0c93ec93b"))
            {
                return None;
            }
            let partuuid = volume.partuuid?;
            let uuid = volume.uuid?;
            let mut mounts = volume.mountpoints.into_iter().flatten();
            let root = mounts.next()?;
            if mounts.next().is_some() {
                return None;
            }
            let identity = EspIdentity {
                filesystem_uuid: uuid,
                partition_uuid: Some(partuuid.clone()),
            };
            limine_bootsmith::deployment::verify_esp_volume(&root, &identity).ok()?;
            Some((partuuid, root.canonicalize().ok()?, identity))
        })
        .collect())
}

fn reject_smbios(bytes: &[u8]) -> io::Result<()> {
    let mut remaining = bytes;
    loop {
        let header = remaining
            .get(..4)
            .ok_or_else(|| invalid("cannot find the end of the SMBIOS table"))?;
        let length = usize::from(header[1]);
        if length < 4 || length > remaining.len() {
            return Err(invalid("malformed SMBIOS table"));
        }
        let kind = header[0];
        remaining = &remaining[length..];
        let end = remaining
            .windows(2)
            .position(|bytes| bytes == [0, 0])
            .ok_or_else(|| invalid("unterminated SMBIOS strings"))?;
        if kind == 11
            && remaining[..end]
                .split(|byte| *byte == 0)
                .next()
                .is_some_and(|text| {
                    text.strip_prefix(b"limine:config:")
                        .is_some_and(|config| !config.is_empty())
                })
        {
            return Err(invalid(
                "SMBIOS provides the Limine menu; editing a disk config will not update the running menu",
            ));
        }
        if kind == 127 {
            return Ok(());
        }
        remaining = &remaining[end + 2..];
    }
}

pub(super) fn require_disk_menu() -> io::Result<()> {
    reject_smbios(&fs::read("/sys/firmware/dmi/tables/DMI").map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot check SMBIOS boot configuration: {error}"),
        )
    })?)
}

/// Follow the case-insensitive lookup used for Limine's config candidates.
pub(super) fn case_path(root: &Path, path: &Path) -> io::Result<Option<PathBuf>> {
    let mut current = root.to_path_buf();
    let mut components = path.iter().peekable();
    while let Some(component) = components.next() {
        let name = component
            .to_str()
            .ok_or_else(|| invalid("non-Unicode boot path"))?;
        let mut matching = None;
        for entry in fs::read_dir(&current)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|actual| actual.eq_ignore_ascii_case(name))
            {
                let kind = entry.file_type()?;
                if kind.is_symlink() {
                    return Err(invalid("firmware path contains a symbolic link"));
                }
                if matching.replace((entry.path(), kind)).is_some() {
                    return Err(invalid("ambiguous case-insensitive boot path"));
                }
            }
        }
        let Some((path, kind)) = matching else {
            return Ok(None);
        };
        if components.peek().is_some() {
            if !kind.is_dir() {
                return Ok(None);
            }
        } else if !kind.is_file() {
            return Ok(None);
        }
        current = path;
    }
    Ok((current != root).then_some(current))
}

pub(super) fn config_on(root: &Path, sibling: &Path) -> io::Result<Option<PathBuf>> {
    for candidate in [
        sibling,
        Path::new("boot/limine/limine.conf"),
        Path::new("boot/limine.conf"),
        Path::new("limine/limine.conf"),
        Path::new("limine.conf"),
    ] {
        if let Some(path) = case_path(root, candidate)? {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

pub(super) struct Detected {
    pub boot: PathBuf,
    pub loader: PathBuf,
    pub config: PathBuf,
    pub identity: EspIdentity,
    pub target: BootTarget,
    pub partition: u16,
}

pub(super) fn detect() -> io::Result<Detected> {
    detect_installation(false)
}

pub(super) fn detect_for_update() -> io::Result<Detected> {
    match detect_installation(true) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            require_disk_menu()?;
            let boot = Path::new("/boot").canonicalize()?;
            let Some(volume) = installation_esp(&boot)? else {
                return Err(error);
            };
            let identity = EspIdentity {
                filesystem_uuid: volume.uuid.ok_or_else(|| invalid("missing ESP UUID"))?,
                partition_uuid: Some(
                    volume
                        .partuuid
                        .ok_or_else(|| invalid("missing ESP PARTUUID"))?,
                ),
            };
            limine_bootsmith::deployment::verify_esp_volume(&boot, &identity)
                .map_err(io::Error::other)?;
            if let Ok(partition) = running_partition()
                && !partition.eq_ignore_ascii_case(identity.partition_uuid.as_ref().unwrap())
            {
                return Err(invalid(
                    "running partition disagrees with /boot. Specify the deployment binding",
                ));
            }
            let mut candidates = Vec::new();
            for relative in ["EFI/limine/limine_x64.efi", "EFI/BOOT/BOOTX64.EFI"] {
                let Some(loader) = case_path(&boot, Path::new(relative))? else {
                    continue;
                };
                let bytes = fs::read(&loader)?;
                if enrolled_digest(&bytes).is_err() {
                    continue;
                }
                let pe = EfiImage::parse(&bytes)?;
                let target = BootTarget::new(Firmware::Uefi, host_architecture()?, pe.architecture);
                let config = config_on(&boot, &Path::new(relative).with_file_name("limine.conf"))?
                    .unwrap_or_else(|| loader.with_file_name("limine.conf"));
                candidates.push((loader, target, config));
            }
            if candidates.len() > 1 {
                return Err(invalid(
                    "multiple Limine loaders without direct boot evidence. Specify boot, loader, config, targets and ESP identity",
                ));
            }
            let Some((loader, target, config)) = candidates.pop() else {
                return Err(error);
            };
            Ok(Detected {
                boot,
                loader,
                config,
                target,
                identity,
                partition: volume
                    .partn
                    .ok_or_else(|| invalid("missing ESP partition number"))?,
            })
        }
        other => other,
    }
}

fn detect_installation(allow_missing_config: bool) -> io::Result<Detected> {
    require_disk_menu()?;
    let info = utf16(&variable("LoaderInfo", LOADER_INTERFACE)?)?;
    let version = info
        .trim_end_matches('\0')
        .strip_prefix("Limine 12.")
        .filter(|tail| {
            tail.split('.')
                .next()
                .is_some_and(|minor| minor.parse::<u32>().is_ok_and(|minor| minor >= 11))
        })
        .ok_or_else(|| invalid("the running loader does not have a supported Limine 12 layout"))?;
    let current = variable("BootCurrent", EFI_GLOBAL)?;
    let option = LoadOption::read(u16::from_le_bytes(
        current
            .try_into()
            .map_err(|_| invalid("invalid BootCurrent"))?,
    ))?;
    let bound = running_partition()?;
    if !option.partition.eq_ignore_ascii_case(&bound) || !option.optional_data.is_empty() {
        return Err(invalid(
            "BootCurrent and Limine's boot volume do not establish a direct boot",
        ));
    }
    let disks = volumes()?;
    let mut matching = disks.iter().filter(|disk| {
        disk.partuuid
            .as_ref()
            .is_some_and(|uuid| uuid.eq_ignore_ascii_case(&option.partition))
    });
    let disk = matching
        .next()
        .ok_or_else(|| invalid("the firmware ESP is unavailable"))?;
    if matching.next().is_some()
        || disk.kind != "part"
        || disk.fstype.as_deref() != Some("vfat")
        || disk.partn.map(u32::from) != Some(option.partition_number)
    {
        return Err(invalid(
            "the firmware partition does not uniquely identify a FAT ESP",
        ));
    }
    let mounts: Vec<_> = disk.mountpoints.iter().flatten().collect();
    let [boot] = mounts.as_slice() else {
        return Err(invalid("mount the firmware ESP at one path"));
    };
    let boot = boot.canonicalize()?;
    installation_esp(&boot)?
        .ok_or_else(|| invalid("the firmware volume is not a mounted GPT ESP"))?;
    let identity = EspIdentity {
        filesystem_uuid: disk
            .uuid
            .clone()
            .ok_or_else(|| invalid("the ESP has no filesystem UUID"))?,
        partition_uuid: Some(option.partition),
    };
    limine_bootsmith::deployment::verify_esp_volume(&boot, &identity).map_err(io::Error::other)?;
    let loader = case_path(&boot, &option.file)?
        .ok_or_else(|| invalid("the BootCurrent EFI file is missing"))?;
    let image = fs::read(&loader)?;
    let pe = EfiImage::parse(&image)?;
    let branding = format!("Limine 12.{version}");
    let encoded = branding
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    if enrolled_digest(&image).is_err()
        || !image.windows(encoded.len()).any(|window| window == encoded)
    {
        return Err(invalid(
            "BootCurrent does not identify the running Limine binary",
        ));
    }
    let cpu = host_architecture()?;
    let target = BootTarget::new(Firmware::Uefi, cpu, pe.architecture);
    let sibling = option.file.with_file_name("limine.conf");
    let sibling = if sibling.as_os_str().len() >= 126 {
        Path::new("EFI/BOOT/limine.conf")
    } else {
        &sibling
    };
    let config = match config_on(&boot, sibling)? {
        Some(config) => config,
        None => {
            let mut candidates: Vec<_> = disks
                .iter()
                .filter(|other| {
                    other.pkname == disk.pkname && other.path != disk.path && other.partn.is_some()
                })
                .collect();
            candidates.sort_by_key(|candidate| candidate.partn);
            for candidate in candidates {
                let mount = candidate
                    .mountpoints
                    .iter()
                    .flatten()
                    .next()
                    .ok_or_else(|| {
                        io::Error::other(format!(
                            "cannot rule out an earlier Limine config on {}",
                            candidate.path.display()
                        ))
                    })?;
                if let Some(path) = config_on(mount, sibling)? {
                    return Err(io::Error::other(format!(
                        "Limine uses a config on a different partition at {}; configure explicit bindings",
                        path.display()
                    )));
                }
            }
            if !allow_missing_config {
                return Err(invalid("no readable config on the booted ESP"));
            }
            if sibling == Path::new("EFI/BOOT/limine.conf") {
                boot.join("EFI/BOOT").canonicalize()?.join("limine.conf")
            } else {
                loader.with_file_name("limine.conf")
            }
        }
    };
    Ok(Detected {
        boot,
        loader,
        config,
        target,
        identity,
        partition: disk.partn.expect("partition number verified"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_order_skips_only_missing_variables() {
        let record = |name: &str| {
            let mut raw = vec![0; 6];
            raw.extend(name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
            raw
        };
        let options = read_options(vec![3, 42, 1], |number| match number {
            3 => Ok(record("First")),
            1 => Ok(record("Last")),
            _ => Err(io::ErrorKind::NotFound.into()),
        })
        .unwrap();
        assert_eq!(
            options
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["First", "Last"]
        );
        let error = read_options(vec![3, 42, 1], |number| match number {
            3 => Ok(record("First")),
            42 => Err(io::ErrorKind::PermissionDenied.into()),
            _ => panic!("a read error must stop inventory"),
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn config_search_prefers_the_case_insensitive_sibling_and_skips_non_directories() {
        let esp = tempfile::tempdir().unwrap();
        let root = esp.path();
        fs::create_dir_all(root.join("EFI/Limine")).unwrap();
        let sibling = root.join("EFI/Limine/LIMINE.CONF");
        let root_config = root.join("Limine.conf");
        fs::write(&sibling, b"booted config").unwrap();
        fs::write(&root_config, b"shadowed config").unwrap();
        fs::write(root.join("BOOT"), b"irrelevant non-directory").unwrap();

        let candidate = Path::new("efi/limine/limine.conf");
        assert_eq!(config_on(root, candidate).unwrap(), Some(sibling.clone()));
        fs::remove_file(sibling).unwrap();
        assert_eq!(config_on(root, candidate).unwrap(), Some(root_config));
        fs::write(root.join("LIMINE.CONF"), b"ambiguous config").unwrap();
        assert!(config_on(root, candidate).is_err());
    }

    #[test]
    fn only_a_first_smbios_oem_string_with_a_limine_config_blocks_discovery() {
        let table = |strings: &[u8]| {
            let mut table = vec![11, 5, 0, 0, 2];
            table.extend_from_slice(strings);
            table.extend_from_slice(&[127, 4, 0, 0, 0, 0]);
            table
        };
        assert!(reject_smbios(&table(b"limine:config:/SMBIOS\0other\0\0")).is_err());
        assert!(reject_smbios(&table(b"other\0limine:config:/SMBIOS\0\0")).is_ok());
        assert!(reject_smbios(&table(b"limine:config:\0other\0\0")).is_ok());
    }

    #[test]
    fn missing_efibootmgr_reports_the_registration_prerequisite() {
        let directory = tempfile::tempdir().unwrap();
        let error = efibootmgr(Command::new(directory.path().join("efibootmgr")).arg("--version"))
            .unwrap_err();
        assert!(error.to_string().contains("install efibootmgr"));
    }
}
