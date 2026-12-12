use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::config::semantic::{Architecture, Blake2bDigest, Compression};

#[derive(Clone, Debug)]
pub struct EfiSigner {
    pub key: PathBuf,
    pub certificate: PathBuf,
}

impl EfiSigner {
    pub fn sign(&self, image: &Path) -> io::Result<()> {
        let signed = NamedTempFile::new_in(
            image
                .parent()
                .ok_or_else(|| io::Error::other("missing image directory"))?,
        )?;
        run(Command::new("sbsign")
            .arg("--key")
            .arg(&self.key)
            .arg("--cert")
            .arg(&self.certificate)
            .arg("--output")
            .arg(signed.path())
            .arg(image))?;
        self.verify(signed.path())?;
        fs::copy(signed.path(), image)?;
        Ok(())
    }

    pub fn verify(&self, image: &Path) -> io::Result<()> {
        verify_signature(image, &self.certificate)
    }
}

pub fn verify_signature(image: &Path, certificate: &Path) -> io::Result<()> {
    run(Command::new("sbverify")
        .arg("--cert")
        .arg(certificate)
        .arg(image))
}

pub(super) fn run(command: &mut Command) -> io::Result<()> {
    let output = command.output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{:?} ({}): {} {}",
            command.get_program(),
            output.status,
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim(),
        )));
    }
    Ok(())
}

pub struct EfiImage<'a> {
    pub architecture: Architecture,
    pub signed: bool,
    sections: BTreeMap<&'a str, &'a [u8]>,
}

impl<'a> EfiImage<'a> {
    pub fn parse(image: &'a [u8]) -> io::Result<Self> {
        let invalid = || io::Error::other("invalid or unsupported EFI executable");
        let u16_at = |offset: usize| -> Option<u16> {
            Some(u16::from_le_bytes(
                image.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
            ))
        };
        let u32_at = |offset: usize| -> Option<usize> {
            Some(
                u32::from_le_bytes(image.get(offset..offset.checked_add(4)?)?.try_into().ok()?)
                    as usize,
            )
        };
        if !image.starts_with(b"MZ") {
            return Err(invalid());
        }
        let pe = u32_at(0x3c).ok_or_else(invalid)?;
        if pe > image.len().saturating_sub(24) || image.get(pe..pe + 4) != Some(b"PE\0\0") {
            return Err(invalid());
        }
        let architecture = match u16_at(pe + 4) {
            Some(0x8664) => Architecture::X86_64,
            Some(0x14c) => Architecture::Ia32,
            Some(0xaa64) => Architecture::Aarch64,
            Some(0x5064) => Architecture::Riscv64,
            Some(0x6264) => Architecture::LoongArch64,
            _ => return Err(invalid()),
        };
        let count = u16_at(pe + 6).ok_or_else(invalid)? as usize;
        let size = u16_at(pe + 20).ok_or_else(invalid)? as usize;
        let optional = pe + 24;
        let cert = match u16_at(optional) {
            Some(0x10b) => 96 + 32,
            Some(0x20b) => 112 + 32,
            _ => return Err(invalid()),
        };
        if size < cert - 32 || u16_at(optional + 68) != Some(10) {
            return Err(invalid());
        }
        let signed = if size >= cert + 8 {
            let start = u32_at(optional + cert).ok_or_else(invalid)?;
            let length = u32_at(optional + cert + 4).ok_or_else(invalid)?;
            if (start == 0) != (length == 0)
                || start
                    .checked_add(length)
                    .is_none_or(|end| end > image.len())
            {
                return Err(invalid());
            }
            start != 0
        } else {
            false
        };
        let mut sections = BTreeMap::new();
        for index in 0..count {
            let offset = optional + size + index * 40;
            let name = image.get(offset..offset + 8).ok_or_else(invalid)?;
            let name = std::str::from_utf8(name)
                .map_err(|_| invalid())?
                .trim_end_matches('\0');
            let virtual_len = u32_at(offset + 8).ok_or_else(invalid)?;
            let physical_len = u32_at(offset + 16).ok_or_else(invalid)?;
            let start = u32_at(offset + 20).ok_or_else(invalid)?;
            let end = start
                .checked_add(physical_len.min(virtual_len))
                .ok_or_else(invalid)?;
            let contents = image.get(start..end).ok_or_else(invalid)?;
            if sections.insert(name, contents).is_some() {
                return Err(invalid());
            }
        }
        Ok(Self {
            architecture,
            signed,
            sections,
        })
    }

    pub fn section(&self, name: &str) -> Option<&'a [u8]> {
        self.sections.get(name).copied()
    }

    pub fn is_uki(&self) -> bool {
        self.section(".linux")
            .is_some_and(|linux| !linux.is_empty())
    }

    pub fn is_windows_boot_manager(&self) -> bool {
        let Some(resources) = self.section(".rsrc") else {
            return false;
        };
        let matches = |text: &str| {
            let bytes: Vec<_> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            resources
                .windows(bytes.len())
                .any(|window| window.eq_ignore_ascii_case(&bytes))
        };
        matches("Microsoft Corporation")
            && (matches("bootmgfw.efi") || matches("Windows Boot Manager"))
    }

    pub(super) fn same_limine_content(&self, other: &Self) -> bool {
        const MARKER: &[u8] = b"++CONFIG_B2SUM_SIGNATURE++";
        let equal = |a: &[u8], b: &[u8]| {
            if a == b {
                return true;
            }
            let Some(start) = a.windows(MARKER.len()).position(|window| window == MARKER) else {
                return false;
            };
            let text = start + MARKER.len();
            a.get(..text) == b.get(..text) && a.get(text + 128..) == b.get(text + 128..)
        };
        self.architecture == other.architecture
            && self.sections.contains_key(".text")
            && self.sections.len() == other.sections.len()
            && self.sections.iter().all(|(name, bytes)| {
                other
                    .sections
                    .get(name)
                    .is_some_and(|other| equal(bytes, other))
            })
    }

    fn is_known_chainloader(&self, image: &[u8]) -> bool {
        self.section(".linux").is_none()
            && (super::enrolled_digest(image).is_ok()
                || self.section(".sbat").is_some_and(|sbat| {
                    sbat.split(|byte| *byte == b'\n').any(|line| {
                        [
                            b"shim,".as_slice(),
                            b"grub,",
                            b"systemd.boot,",
                            b"systemd-boot,",
                        ]
                        .iter()
                        .any(|name| line.starts_with(name))
                    })
                })
                || self.is_windows_boot_manager())
    }
}

#[derive(Clone, Debug, Default)]
pub struct UkiPolicy {
    pub signer: Option<EfiSigner>,
    pub secure_boot: Option<bool>,
    pub allow_unsigned: bool,
}

#[derive(Clone, Debug)]
pub struct EfiVerification {
    pub image: PathBuf,
    pub uki: bool,
    pub signed: bool,
    pub verified: bool,
}

impl UkiPolicy {
    fn required_signer(&self) -> io::Result<Option<&EfiSigner>> {
        match (&self.signer, self.secure_boot, self.allow_unsigned) {
            (Some(signer), _, _) => Ok(Some(signer)),
            (None, Some(false), _) | (None, None, true) => Ok(None),
            _ => Err(io::Error::other(
                "UKI signature policy requires a key and certificate",
            )),
        }
    }

    pub fn verify_configured_image(&self, image: &[u8]) -> io::Result<()> {
        if let Some(signer) = self.required_signer()? {
            verify_image_bytes(signer, image)?;
        }
        Ok(())
    }

    pub fn verify_build(
        &self,
        image: &Path,
        architecture: Architecture,
        kernel: &[u8],
        command_line: &str,
        initrd: Option<&[u8]>,
    ) -> io::Result<()> {
        let bytes = fs::read(image)?;
        let pe = EfiImage::parse(&bytes)?;
        let cmdline = pe.section(".cmdline").unwrap_or_default();
        let command = std::str::from_utf8(cmdline)
            .map_err(io::Error::other)?
            .trim_end_matches('\0');
        let embedded_initrd = pe.section(".initrd").unwrap_or_default();
        if pe.architecture != architecture
            || !pe.is_uki()
            || pe.section(".linux") != Some(kernel)
            || command.trim_ascii() != command_line.trim_ascii()
            || embedded_initrd.is_empty()
            || initrd.is_some_and(|expected| embedded_initrd != expected)
        {
            return Err(io::Error::other(
                "UKI is missing the requested architecture, kernel, initramfs or command line",
            ));
        }
        if let Some(signer) = self.required_signer()? {
            if pe.signed {
                signer.verify(image)?;
            } else {
                signer.sign(image)?;
            }
        }
        Ok(())
    }
}

pub fn decode_boot_file(stored: Vec<u8>, compression: Compression) -> io::Result<Vec<u8>> {
    match compression {
        Compression::None => Ok(stored),
        Compression::Gzip => {
            let mut decoded = Vec::new();
            MultiGzDecoder::new(stored.as_slice()).read_to_end(&mut decoded)?;
            Ok(decoded)
        }
        _ => Err(io::Error::other("unsupported boot file compression")),
    }
}

fn verify_image_bytes(signer: &EfiSigner, image: &[u8]) -> io::Result<()> {
    let mut verified = NamedTempFile::new_in("/tmp")?;
    verified.write_all(image)?;
    signer.verify(verified.path())
}

/// Verify the stored manifest artifact and inspect the same executable bytes
/// Limine will load. Signature checks are an additional policy decision.
pub(crate) fn check_efi_replay(
    image: &Path,
    digest: Blake2bDigest,
    compression: Compression,
    declared_uki: bool,
    architectures: impl IntoIterator<Item = Architecture>,
    policy: Option<&UkiPolicy>,
) -> io::Result<EfiVerification> {
    let stored = fs::read(image)?;
    if super::hash_bytes(&stored) != digest {
        return Err(io::Error::other(
            "EFI executable changed after the manifest was compiled",
        ));
    }
    let bytes = decode_boot_file(stored, compression)?;
    let pe = EfiImage::parse(&bytes);
    let uki = pe.as_ref().is_ok_and(EfiImage::is_uki);
    if declared_uki && !uki {
        return Err(io::Error::other(
            "UKI manifest does not contain a recognized UKI",
        ));
    }
    if let Ok(pe) = &pe
        && architectures
            .into_iter()
            .any(|arch| arch != pe.architecture)
    {
        return Err(io::Error::other(
            "EFI executable architecture does not match the deployment target",
        ));
    }
    let mut result = EfiVerification {
        image: image.into(),
        uki,
        signed: pe.as_ref().is_ok_and(|pe| pe.signed),
        verified: false,
    };
    // Opaque legacy records still follow a configured UKI policy unless
    // the executable establishes that it is an ordinary chainloader.
    if !uki && pe.as_ref().is_ok_and(|pe| pe.is_known_chainloader(&bytes)) {
        return Ok(result);
    }
    if let Some(policy) = policy
        && let Some(signer) = policy.required_signer()?
    {
        verify_image_bytes(signer, &bytes)?;
        result.signed = true;
        result.verified = true;
    }
    Ok(result)
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UkiSigningSettings {
    pub key: Option<PathBuf>,
    pub certificate: Option<PathBuf>,
    #[serde(default)]
    pub allow_unsigned: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_replay_recognizes_a_uki_without_os_release_metadata() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("legacy.efi");
        let mut bytes = vec![0u8; 512];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[70..72].copy_from_slice(&1u16.to_le_bytes());
        bytes[84..86].copy_from_slice(&112u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[156] = 10;
        bytes[200..206].copy_from_slice(b".linux");
        bytes[208..212].copy_from_slice(&4u32.to_le_bytes());
        bytes[216..220].copy_from_slice(&4u32.to_le_bytes());
        bytes[220..224].copy_from_slice(&256u32.to_le_bytes());
        bytes[256..260].copy_from_slice(b"test");
        fs::write(&path, &bytes).unwrap();
        let digest = crate::deployment::hash_bytes(&bytes);
        let permitted = UkiPolicy {
            secure_boot: Some(false),
            ..UkiPolicy::default()
        };
        let image = check_efi_replay(
            &path,
            digest,
            Compression::None,
            false,
            [Architecture::X86_64],
            Some(&permitted),
        )
        .unwrap();
        assert!(image.uki && !image.signed);
        let required = UkiPolicy {
            secure_boot: Some(true),
            allow_unsigned: true,
            ..UkiPolicy::default()
        };
        let error = check_efi_replay(
            &path,
            digest,
            Compression::None,
            false,
            [Architecture::X86_64],
            Some(&required),
        )
        .unwrap_err();
        assert!(error.to_string().contains("requires a key and certificate"));
    }
}
