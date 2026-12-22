use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use limine_bootsmith_core::deployment::{
    ArtifactResolver, ConfiguredAssetRole, DeploymentContext, DiskResolver, EfiImage, LockedConfig,
    StagedArtifact, decode_boot_file, deployed_configured_asset, hash_file,
};
use limine_bootsmith_core::manifest::ProducedInitrd;
use limine_config::semantic::{BootTarget, Compression, FileUri, ResourceRef, ValidationScope};
use serde::Deserialize;

use super::Outcome;

#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "String")]
pub enum AssetSource {
    Uri(String),
    Host(PathBuf),
    Named(String),
}

pub(super) type NamedAssets = BTreeMap<String, AssetSource>;

impl TryFrom<String> for AssetSource {
    type Error = io::Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.is_empty() || value.contains(['\n', '\r', '\0']) {
            return Err(invalid("expected a file path, Limine URI, or asset:name"));
        }
        if let Some(name) = value.strip_prefix("asset:") {
            return valid_name(name)
                .then(|| Self::Named(name.into()))
                .ok_or_else(|| invalid(format!("invalid asset name {name:?}")));
        }
        let explicit_path = value.starts_with(['/', '.']);
        let uri_like = value.split_once(':').is_some_and(|(resource, _)| {
            !resource.contains('/') && (resource.contains('(') || value.contains(":/"))
        });
        if !explicit_path && uri_like {
            if !value.contains("${") {
                value
                    .parse::<FileUri>()
                    .map_err(|error| invalid(format!("invalid Limine URI {value:?}: {error}")))?;
            }
            return Ok(Self::Uri(value));
        }
        Ok(Self::Host(value.into()))
    }
}

impl FromStr for AssetSource {
    type Err = io::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_from(value.to_owned())
    }
}

impl AssetSource {
    pub fn absolutize(&mut self, directory: &Path) {
        if let Self::Host(path) = self
            && path.is_relative()
        {
            *path = directory.join(&*path);
        }
    }

    pub fn resolve<'a>(&'a self, assets: &'a NamedAssets) -> Result<&'a Self, io::Error> {
        match self {
            Self::Named(name) => match assets.get(name) {
                Some(Self::Named(_)) => Err(invalid(format!("asset:{name} names another asset"))),
                Some(source) => Ok(source),
                None => Err(invalid(format!("undefined asset:{name}"))),
            },
            source => Ok(source),
        }
    }
}

pub(super) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(super) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

pub(super) fn required_reference(
    resolver: &DiskResolver,
    target: BootTarget,
    uri: &FileUri,
) -> Outcome<PathBuf> {
    let binding = resolver.bind(target, uri.as_ref().checksum_target())?;
    let path = binding.host_path();
    let metadata = path.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err(invalid(format!(
            "required boot file {uri} is unavailable for {target}"
        ))
        .into());
    }
    if let Some(expected) = uri.digest()
        && hash_file(path)? != expected
    {
        return Err(invalid(format!(
            "required boot file {uri} failed digest verification for {target}"
        ))
        .into());
    }
    Ok(path.to_path_buf())
}

#[derive(Clone, Copy)]
pub(super) struct AssetLocation<'a> {
    pub day: limine_bootsmith_core::deployment::layout::Day,
    pub boot: &'a Path,
    pub config: &'a Path,
    pub enrolled_binary: Option<&'a Path>,
    pub scope: &'a ValidationScope,
    pub lock: Option<&'a LockedConfig>,
}

pub(super) enum HostFile {
    Source(PathBuf),
    Deployed(FileUri, PathBuf),
    Missing,
}

pub(super) struct BootFiles<'a> {
    pub dependencies: limine_bootsmith_core::deployment::DigestDependencies,
    pub location: AssetLocation<'a>,
    pub context: DeploymentContext<'a>,
    pub named: &'a NamedAssets,
    pub artifacts: Vec<StagedArtifact>,
    pub warnings: Vec<String>,
}

impl<'a> BootFiles<'a> {
    pub fn new(
        location: AssetLocation<'a>,
        context: DeploymentContext<'a>,
        named: &'a NamedAssets,
    ) -> Self {
        Self {
            location,
            dependencies: Default::default(),
            context,
            named,
            artifacts: Vec::new(),
            warnings: Vec::new(),
        }
    }

    pub fn file(
        &mut self,
        input: &AssetSource,
        role: ConfiguredAssetRole,
        targets: &[BootTarget],
    ) -> Outcome<FileUri> {
        if targets.is_empty() {
            return Err(invalid("the boot file has no compatible deployment target").into());
        }
        match input.resolve(self.named)? {
            AssetSource::Uri(uri) => {
                let uri: FileUri = uri.parse()?;
                if !matches!(uri.as_ref().resource(), ResourceRef::Tftp(_)) {
                    for &target in targets {
                        let file = required_reference(self.context.resolver, target, &uri)?;
                        if role == ConfiguredAssetRole::Efi {
                            validate_efi(
                                self.context.resolver,
                                &file,
                                uri.compression(),
                                &[target],
                            )?;
                        }
                    }
                }
                Ok(uri)
            }
            AssetSource::Host(path) => {
                let origin = std::path::absolute(path)?;
                match self.location.host_file(&origin, role)? {
                    HostFile::Missing => Err(invalid(format!(
                        "required boot file {} is unavailable",
                        origin.display()
                    ))
                    .into()),
                    HostFile::Deployed(uri, file) => {
                        if role == ConfiguredAssetRole::Efi {
                            validate_efi(self.context.resolver, &file, uri.compression(), targets)?;
                        }
                        self.warnings.push(format!(
                            "{} is missing; using the deployed copy",
                            origin.display()
                        ));
                        Ok(uri)
                    }
                    HostFile::Source(file) => {
                        let artifact =
                            self.location
                                .stage(&file, &origin, role, None, &self.artifacts)?;
                        if role == ConfiguredAssetRole::Efi {
                            validate_efi(self.context.resolver, &file, Compression::None, targets)?;
                        }
                        let uri = artifact.uri()?;
                        self.artifacts.push(artifact);
                        Ok(uri)
                    }
                }
            }
            AssetSource::Named(_) => unreachable!("a resolved asset is a path or URI"),
        }
    }

    pub fn early_initrds(
        &mut self,
        sources: &[AssetSource],
    ) -> Outcome<Vec<(PathBuf, ProducedInitrd)>> {
        let mut prepared = Vec::new();
        for source in sources {
            let (path, publication) =
                match source.resolve(self.named)? {
                    AssetSource::Uri(uri) => {
                        let mut uri: FileUri = uri.parse()?;
                        let mut paths =
                            self.context.scope.targets().iter().map(|&target| {
                                required_reference(self.context.resolver, target, &uri)
                            });
                        let path = paths.next().expect("nonempty target scope")?;
                        for other in paths {
                            if other? != path {
                                return Err(invalid(format!(
                                    "early initrd {uri} resolves to different files across targets"
                                ))
                                .into());
                            }
                        }
                        if uri.digest().is_none() {
                            uri = uri.with_digest(Some(hash_file(&path)?))?;
                        }
                        (path, ProducedInitrd::Reference(uri))
                    }
                    AssetSource::Host(origin) => {
                        let origin = std::path::absolute(origin)?;
                        match self
                            .location
                            .host_file(&origin, ConfiguredAssetRole::Initrd)?
                        {
                            HostFile::Missing => {
                                return Err(invalid(format!(
                                    "required early initrd {} is unavailable",
                                    origin.display()
                                ))
                                .into());
                            }
                            HostFile::Deployed(uri, path) => {
                                self.warnings.push(format!(
                                    "{} is missing; using the deployed copy",
                                    origin.display()
                                ));
                                (path, ProducedInitrd::Reference(uri))
                            }
                            HostFile::Source(path) => {
                                (path.clone(), ProducedInitrd::Configured { path, origin })
                            }
                        }
                    }
                    AssetSource::Named(_) => unreachable!("a resolved asset is a path or URI"),
                };
            if !path.is_file() || path.metadata()?.len() == 0 {
                return Err(invalid(format!(
                    "early initrd {} must be a nonempty regular file",
                    path.display()
                ))
                .into());
            }
            if !prepared.iter().any(|(previous, _)| previous == &path) {
                prepared.push((path, publication));
            }
        }
        Ok(prepared)
    }
}

pub(super) fn validate_efi(
    resolver: &DiskResolver,
    file: &Path,
    compression: Compression,
    targets: &[BootTarget],
) -> Outcome<()> {
    let bytes = decode_boot_file(fs::read(file)?, compression)?;
    let image = EfiImage::parse(&bytes)?;
    if targets
        .iter()
        .any(|target| target.loader() != image.architecture)
    {
        return Err(invalid(format!(
            "{} does not match the selected EFI loader architectures",
            file.display()
        ))
        .into());
    }
    if image.is_uki()
        && let Some(policy) = resolver.uki_policy()
    {
        policy.verify_configured_image(&bytes)?;
    }
    Ok(())
}

impl AssetLocation<'_> {
    pub fn host_file(&self, origin: &Path, role: ConfiguredAssetRole) -> Outcome<HostFile> {
        match origin.canonicalize() {
            Ok(path) => Ok(HostFile::Source(path)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(
                match deployed_configured_asset(
                    self.boot,
                    self.config,
                    self.enrolled_binary,
                    self.scope,
                    origin,
                    role,
                )? {
                    Some(uri) => {
                        let path = self.boot.join(uri.path().as_str().trim_start_matches('/'));
                        HostFile::Deployed(uri, path)
                    }
                    None => HostFile::Missing,
                },
            ),
            Err(error) => Err(io::Error::other(format!("{}: {error}", origin.display())).into()),
        }
    }

    pub fn stage(
        &self,
        path: &Path,
        origin: &Path,
        role: ConfiguredAssetRole,
        format: Option<&str>,
        batch: &[StagedArtifact],
    ) -> Outcome<StagedArtifact> {
        let artifact = StagedArtifact::configured(path, origin, role, format)?;
        Ok(match self.lock {
            Some(lock) => lock.resolve_in_batch(artifact, batch)?,
            None => artifact.preview_destination(self.day, self.boot, self.config, batch)?,
        })
    }
}

pub(super) fn validate_dtb(path: &Path, compression: Compression) -> Outcome<()> {
    let bytes = decode_boot_file(fs::read(path)?, compression)?;
    let length = bytes
        .get(4..8)
        .map(|size| u32::from_be_bytes(size.try_into().expect("DTB size")));
    if !bytes.starts_with(&[0xd0, 0x0d, 0xfe, 0xed])
        || !length.is_some_and(|length| length >= 40 && length as usize <= bytes.len())
    {
        return Err(invalid(format!("{} is not a complete DTB", path.display())).into());
    }
    Ok(())
}
