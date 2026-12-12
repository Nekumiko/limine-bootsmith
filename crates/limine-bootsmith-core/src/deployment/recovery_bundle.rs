use std::collections::BTreeSet;
use std::path::Path;

use crate::config::Document;
use crate::config::semantic::{
    Architecture, Blake2bDigest, BootTarget, DefaultEntry, FileRole, Firmware, ResourceRef,
};

use super::volume::MountedRoot;
use super::{
    ArtifactResolver, DeploymentContext, LockedConfig, PublishError, hash_file, hash_reader,
};

#[derive(Default)]
pub(super) struct BundleReport {
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
}

pub(super) fn restoring(
    lock: &LockedConfig,
    config: &[u8],
    require_default: bool,
) -> Result<BundleReport, PublishError> {
    let source = std::str::from_utf8(config).map_err(std::io::Error::other)?;
    let document = Document::parse(source)?;
    let context = lock
        .recovery_context
        .as_ref()
        .map(|(scope, resolver)| DeploymentContext { scope, resolver });
    inspect(
        &lock.volume,
        &lock.boot,
        &document,
        context,
        require_default,
    )
}

pub(super) fn inspect(
    volume: &MountedRoot,
    boot: &Path,
    document: &Document,
    context: Option<DeploymentContext<'_>>,
    require_default: bool,
) -> Result<BundleReport, PublishError> {
    if !document
        .to_string()
        .to_ascii_lowercase()
        .contains("bootsmith_recovery_addon")
    {
        return Ok(BundleReport::default());
    }
    // Older journals have no declared targets. Check all UEFI architectures
    // when an offline caller has not attached its target bindings.
    let all = [
        Architecture::X86_64,
        Architecture::Ia32,
        Architecture::Aarch64,
        Architecture::Riscv64,
        Architecture::LoongArch64,
    ]
    .map(|architecture| BootTarget::new(Firmware::Uefi, architecture, architecture));
    let targets = context.map_or(all.as_slice(), |context| context.scope.targets());
    let mut warnings = BTreeSet::new();
    let mut notes = BTreeSet::new();
    for &target in targets
        .iter()
        .filter(|target| target.firmware() == Firmware::Uefi)
    {
        let view = document.semantic(target).map_err(std::io::Error::other)?;
        let default = match view.default_entry() {
            DefaultEntry::Resolved { entry, .. } => Some(entry.origin().line),
            DefaultEntry::Absent => view
                .entries()
                .find(|entry| !entry.is_directory() && entry.visible().unwrap_or(false))
                .map(|entry| entry.origin().line),
            _ => None,
        };
        for entry in view.entries() {
            let files: Vec<_> = entry.file_occurrences().collect();
            if !files
                .iter()
                .any(|file| file.role() == FileRole::RecoveryAddon)
                || !entry.visible().unwrap_or(false)
            {
                continue;
            }
            let mut changed = false;
            let mut missing = false;
            for file in files
                .iter()
                .filter(|file| matches!(file.role(), FileRole::EfiImage | FileRole::RecoveryAddon))
            {
                let locator = file.checksum_target().map_err(std::io::Error::other)?;
                let expected = file.strict().map_err(std::io::Error::other)?.uri().digest();
                let observed: Option<Blake2bDigest> =
                    if matches!(locator.resource(), ResourceRef::Boot(_)) {
                        context
                            .and_then(|context| context.resolver.destination(target, locator).ok())
                            .filter(|(_, location, _)| *location != boot)
                            .map_or_else(
                                || {
                                    volume
                                        .file(&boot.join(locator.path().trim_start_matches('/')))
                                        .and_then(hash_reader)
                                        .ok()
                                },
                                |_| None,
                            )
                    } else if let Some(context) = context {
                        context
                            .resolver
                            .bind(target, locator)
                            .ok()
                            .and_then(|binding| {
                                if binding.host_path().starts_with(boot) {
                                    volume.file(binding.host_path()).and_then(hash_reader).ok()
                                } else {
                                    hash_file(binding.host_path()).ok()
                                }
                            })
                    } else {
                        None
                    };
                match observed {
                    Some(digest) => changed |= Some(digest) != expected,
                    None => missing = true,
                }
            }
            if require_default && missing && default == Some(entry.origin().line) {
                return Err(PublishError::Configuration(format!(
                    "the restored default '{}' requires missing CachyOS Recovery files; install a usable recovery image and add-on before restoring",
                    entry.title()
                )));
            }
            if missing {
                warnings.insert(format!(
                    "{}: the package-owned recovery bundle is missing or unavailable",
                    entry.title()
                ));
            } else if changed && require_default {
                notes.insert(format!(
                    "{}: the package-owned recovery bundle has changed. The restored menu uses the package's currently installed files.",
                    entry.title()
                ));
            }
        }
    }
    Ok(BundleReport {
        warnings: warnings.into_iter().collect(),
        notes: notes.into_iter().collect(),
    })
}
