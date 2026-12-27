//! Discovery used to complete settings for a deployment. Only the application
//! chooses a provider. Neither settings files nor environment variables can
//! override the running machine's identity or firmware observations.
use super::firmware;
use limine_bootsmith_core::{
    deployment::{DiskResolver, EspIdentity},
    managed::MachineId,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Default, Clone, Copy)]
pub enum Host {
    #[default]
    System,
    Offline {
        machine: MachineId,
        name: &'static str,
        cpu_vendor: fn() -> Option<String>,
    },
}

impl Host {
    #[cfg(test)]
    pub(super) fn fixture() -> Self {
        Self::Offline {
            machine: "1234567890abcdef1234567890abcdef".parse().unwrap(),
            name: "Demo Linux",
            cpu_vendor: || None,
        }
    }

    pub(super) fn machine_id(self) -> io::Result<String> {
        match self {
            Self::System => fs::read_to_string("/etc/machine-id"),
            Self::Offline { machine, .. } => Ok(machine.to_string()),
        }
    }

    pub(super) fn os_release(self, key: &str) -> Option<String> {
        if let Self::Offline { name, .. } = self {
            return (key == "PRETTY_NAME").then(|| name.to_owned());
        }
        let release = fs::read_to_string("/etc/os-release").ok()?;
        release.lines().find_map(|line| {
            let (candidate, value) = line.split_once('=')?;
            (candidate == key).then(|| value.trim_matches(['"', '\'']).into())
        })
    }

    pub(super) fn cpu_vendor(self) -> fn() -> Option<String> {
        match self {
            Self::System => crate::generators::cpu_vendor,
            Self::Offline { cpu_vendor, .. } => cpu_vendor,
        }
    }

    pub(super) fn detect(self) -> io::Result<firmware::Detected> {
        match self {
            Self::System => firmware::detect(),
            Self::Offline { .. } => Err(io::ErrorKind::NotFound.into()),
        }
    }

    pub(super) fn detect_for_update(self) -> io::Result<firmware::Detected> {
        match self {
            Self::System => firmware::detect_for_update(),
            Self::Offline { .. } => Err(io::ErrorKind::NotFound.into()),
        }
    }

    pub(super) fn installation_esp(self, boot: &Path) -> io::Result<Option<firmware::BlockVolume>> {
        match self {
            Self::System => firmware::installation_esp(boot),
            Self::Offline { .. } => Ok(None),
        }
    }

    pub(super) fn mounted_esps(self) -> io::Result<Vec<(String, PathBuf, EspIdentity)>> {
        match self {
            Self::System => firmware::mounted_esps(),
            Self::Offline { .. } => Ok(Vec::new()),
        }
    }

    pub(super) fn options(self) -> io::Result<Vec<(String, Option<firmware::LoadOption>)>> {
        match self {
            Self::System => firmware::options(),
            Self::Offline { .. } => Ok(Vec::new()),
        }
    }

    pub(super) fn running_partition(self) -> io::Result<String> {
        match self {
            Self::System => firmware::running_partition(),
            Self::Offline { .. } => Err(io::ErrorKind::NotFound.into()),
        }
    }

    pub(super) fn secure_boot(self) -> Option<bool> {
        match self {
            Self::System => firmware::secure_boot(),
            Self::Offline { .. } => None,
        }
    }

    pub(super) fn bind_firmware_options(self, resolver: &mut DiskResolver) {
        resolver.read_firmware_options_with(match self {
            Self::System => firmware::fingerprints,
            Self::Offline { .. } => || Ok(Vec::new()),
        });
    }
}
