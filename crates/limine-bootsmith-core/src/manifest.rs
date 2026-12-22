//! Versioned entries produced independently of an installed boot config.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::semantic::{
    Blake2bDigest, BootSpec, BootTarget, CommandLine, Compression, EfiChainloadSpec, EntrySpec,
    FileUri, Firmware, LinuxSpec, UriError, ValidationScope, ValueError,
};
use crate::config::{Document, EntryTitle, Revision};
use crate::deployment::{
    ArtifactResolver, AssetKind, ConfiguredAssetRole, DeploymentContext, DurablePublication,
    EfiVerification, LockedConfig, ObservedConfig, PublicationMode, PublicationRequest,
    PublishError, PublishObserver, StagedArtifact, check_efi_replay, hash_bytes, hash_file,
    preview_publication_status,
};
use crate::managed::{
    BootVariant, KernelId, KernelKey, MachineId, ManagedChanges, ManagedEntry, ManagedError,
    ManagedGroup, MenuUpdatePolicy, MenuUpdateSummary, plan_menu_update,
};

const VERSION: u32 = 1;
const MANIFEST: &str = "entries.toml";

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ManifestError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Read(#[from] toml::de::Error),
    #[error(transparent)]
    Write(#[from] toml::ser::Error),
    #[error(transparent)]
    Value(#[from] ValueError),
    #[error(transparent)]
    Uri(#[from] UriError),
    #[error("{0}")]
    Managed(#[from] ManagedError),
    #[error("{0}")]
    Publication(#[from] PublishError),
    #[error("unsupported boot manifest version {0}")]
    Version(u32),
    #[error("invalid boot manifest: {0}")]
    Invalid(&'static str),
    #[error("manifest artifact {0} is outside its producer store or has changed")]
    Artifact(PathBuf),
    #[error("manifest {0} changed while the deployment was prepared")]
    Stale(PathBuf),
    #[error("manifest plan was compiled for a different deployment target set")]
    TargetScope,
}

#[derive(Clone, Debug)]
pub struct ProducedEntry {
    key: KernelKey,
    title: String,
    targets: Vec<BootTarget>,
    boot: ProducedBoot,
    description: Option<String>,
    generated_title: bool,
}

impl ProducedEntry {
    pub fn new(
        key: KernelKey,
        title: EntryTitle<'_>,
        targets: &[BootTarget],
        boot: ProducedBoot,
    ) -> Self {
        Self {
            key,
            title: title.as_str().into(),
            targets: targets.into(),
            boot,
            generated_title: false,
            description: None,
        }
    }

    pub fn with_description(mut self, text: String) -> Self {
        self.description = Some(text);
        self
    }

    pub fn with_generated_title(mut self) -> Self {
        self.generated_title = true;
        self
    }
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ProducedBoot {
    Linux {
        kernel: PathBuf,
        initrds: Vec<PathBuf>,
        command_line: Option<CommandLine>,
    },
    LinuxWithInitrds {
        kernel: PathBuf,
        initrds: Vec<ProducedInitrd>,
        command_line: Option<CommandLine>,
    },
    Efi {
        image: PathBuf,
    },
    Uki {
        image: PathBuf,
    },
    ExternalEfi {
        uri: crate::config::semantic::FileUri,
        command_line: Option<CommandLine>,
    },
    Recovery {
        image: crate::config::semantic::FileUri,
        addon: crate::config::semantic::FileUri,
    },
    Firmware {
        description: String,
        fingerprint: Blake2bDigest,
    },
}

#[derive(Clone, Debug)]
pub enum ProducedInitrd {
    Artifact(PathBuf),
    Early(PathBuf),
    Configured { path: PathBuf, origin: PathBuf },
    Reference(crate::config::semantic::FileUri),
}

impl From<PathBuf> for ProducedInitrd {
    fn from(path: PathBuf) -> Self {
        Self::Artifact(path)
    }
}

pub use crate::deployment::producer::{BuildDirectory, ProducerStore};

pub(crate) fn obsolete_build(
    source: &str,
    machine: crate::managed::MachineId,
    live: &std::collections::HashSet<Blake2bDigest>,
) -> Result<Option<BTreeMap<PathBuf, Blake2bDigest>>, ManifestError> {
    let manifest: Manifest = toml::from_str(source)?;
    manifest.validate()?;
    if manifest.group()?.machine() != machine
        || manifest
            .entries
            .iter()
            .any(|entry| entry.boot.files().all(|asset| live.contains(&asset.digest)))
    {
        return Ok(None);
    }
    let mut files = BTreeMap::new();
    for file in manifest.entries.iter().flat_map(|entry| entry.boot.files()) {
        if file.path != Path::new(&format!("{}.bin", file.digest)) {
            return Err(ManifestError::Artifact(file.path.clone()));
        }
        files.insert(file.path.clone(), file.digest);
    }
    Ok(Some(files))
}

impl ProducerStore {
    pub fn persist(
        &self,
        group: &ManagedGroup,
        entries: &[ProducedEntry],
        removals: &[KernelKey],
    ) -> Result<PathBuf, ManifestError> {
        let staging = self.stage()?;
        let mut sources = BTreeMap::<PathBuf, Artifact>::new();
        let mut ingest = |source: &Path| -> Result<Artifact, ManifestError> {
            if let Some(artifact) = sources.get(source) {
                return Ok(artifact.clone());
            }
            let artifact = Artifact::ingest(staging.path(), source)?;
            sources.insert(source.into(), artifact.clone());
            Ok(artifact)
        };
        let manifest = Manifest::from_produced(group, entries, removals, &mut ingest)?;
        let data = toml::to_string_pretty(&manifest)?;
        let generation = self
            .directory()
            .join(hash_bytes(data.as_bytes()).to_string());
        let next = generation.join(MANIFEST);
        if !generation.try_exists()? {
            let manifest_path = staging.path().join(MANIFEST);
            fs::write(&manifest_path, &data)?;
            File::open(&manifest_path)?.sync_all()?;
            File::open(staging.path())?.sync_all()?;
            self.commit(staging, &generation)?;
        }

        let stored = LoadedManifest::read(&next)?;
        if stored.canonical_text != data || stored.path.as_deref() != Some(next.as_path()) {
            return Err(ManifestError::Stale(next));
        }
        for artifact in stored
            .manifest
            .entries
            .iter()
            .flat_map(|entry| entry.boot.files())
        {
            let path = artifact.resolve(&generation)?;
            if hash_file(&path)? != artifact.digest {
                return Err(ManifestError::Artifact(path));
            }
        }
        File::open(&generation)?.sync_all()?;
        self.sync()?;
        Ok(next)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    owner: String,
    title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    priority: Option<u32>,
    #[serde(default)]
    entries: Vec<ManifestEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    remove: Vec<EntryKey>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryKey {
    id: String,
    variant: BootVariant,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generator: Option<String>,
}

fn is_false(value: &bool) -> bool {
    !value
}

impl From<&KernelKey> for EntryKey {
    fn from(key: &KernelKey) -> Self {
        Self {
            id: key.kernel().to_string(),
            variant: key.variant(),
            generator: key.generator().map(str::to_owned),
        }
    }
}

impl EntryKey {
    fn parse(&self) -> Result<KernelKey, ValueError> {
        let key = KernelKey::new(self.id.parse::<KernelId>()?, self.variant);
        match &self.generator {
            Some(generator) => key.with_generator(generator),
            None => Ok(key),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestEntry {
    key: EntryKey,
    title: String,
    targets: Vec<String>,
    boot: ManifestBoot,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    generated_title: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum ManifestBoot {
    Linux {
        kernel: Artifact,
        #[serde(default)]
        initrds: Vec<ManifestInitrd>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command_line: Option<String>,
    },
    Efi {
        image: Artifact,
    },
    Uki {
        image: Artifact,
    },
    ExternalEfi {
        uri: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command_line: Option<String>,
    },
    Recovery {
        image: String,
        addon: String,
    },
    Firmware {
        description: String,
        fingerprint: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
enum ManifestInitrd {
    Artifact(Artifact),
    Reference(String),
}

impl ManifestBoot {
    fn files(&self) -> impl Iterator<Item = &Artifact> {
        let (main, initrds) = match self {
            Self::Linux {
                kernel, initrds, ..
            } => (Some(kernel), initrds.as_slice()),
            Self::Efi { image } | Self::Uki { image } => (Some(image), &[][..]),
            _ => (None, &[][..]),
        };
        main.into_iter()
            .chain(initrds.iter().filter_map(|initrd| match initrd {
                ManifestInitrd::Artifact(file) => Some(file),
                ManifestInitrd::Reference(_) => None,
            }))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    path: PathBuf,
    #[serde(with = "crate::serde_digest")]
    digest: Blake2bDigest,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    gzip: bool,
    #[serde(
        default,
        with = "crate::serde_digest::optional",
        skip_serializing_if = "Option::is_none"
    )]
    configured_origin: Option<Blake2bDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    early: Option<String>,
}

#[derive(Clone, Copy)]
enum Destination<'a> {
    Offline(crate::deployment::layout::Day),
    Preview(&'a Path, &'a Path, crate::deployment::layout::Day),
    Locked(&'a LockedConfig),
}

impl Artifact {
    fn ingest(store: &Path, source: &Path) -> Result<Self, ManifestError> {
        let file = tempfile::NamedTempFile::new_in(store)?;
        if !source.symlink_metadata()?.is_file() || fs::copy(source, file.path())? == 0 {
            return Err(ManifestError::Artifact(source.into()));
        }
        let digest = hash_file(file.path())?;
        let relative = PathBuf::from(format!("{digest}.bin"));
        let path = store.join(&relative);
        if !path.try_exists()? {
            file.as_file().sync_all()?;
            file.persist(&path).map_err(|error| error.error)?;
        }
        Ok(Self {
            path: relative,
            digest,
            gzip: false,
            configured_origin: None,
            early: None,
        })
    }

    fn validate(&self) -> Result<(), ManifestError> {
        if self.path.as_os_str().is_empty()
            || self
                .path
                .components()
                .any(|component| !matches!(component, Component::Normal(_)))
        {
            return Err(ManifestError::Artifact(self.path.clone()));
        }
        Ok(())
    }

    fn resolve(&self, store: &Path) -> Result<PathBuf, ManifestError> {
        self.validate()?;
        let path = store.join(&self.path);
        if path.canonicalize().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "could not resolve manifest artifact {}: {error}",
                    path.display()
                ),
            )
        })? != path
            || !path.symlink_metadata()?.is_file()
            || path.metadata()?.len() == 0
        {
            return Err(ManifestError::Artifact(path));
        }
        Ok(path)
    }

    fn compression(&self) -> Compression {
        if self.gzip {
            Compression::Gzip
        } else {
            Compression::None
        }
    }

    fn stage(
        &self,
        source: &Path,
        machine: MachineId,
        key: &KernelKey,
        kind: AssetKind,
        destination: Destination<'_>,
        artifacts: &mut Vec<StagedArtifact>,
    ) -> Result<crate::config::semantic::FileUri, ManifestError> {
        let asset = match (self.configured_origin, self.early.as_deref(), kind) {
            (Some(origin), None, AssetKind::Initramfs) => StagedArtifact::configured_identity(
                source,
                origin,
                ConfiguredAssetRole::Initrd,
                None,
            )?,
            (None, Some(label), AssetKind::Initramfs) => {
                StagedArtifact::early(source, machine, label)?
            }
            (None, None, _) => StagedArtifact::from_file(source, machine, key, kind)?,
            _ => {
                return Err(ManifestError::Invalid(
                    "early role and configured origin are mutually exclusive initrd attributes",
                ));
            }
        }
        .with_compression(self.compression());
        if asset.digest() != self.digest {
            return Err(ManifestError::Artifact(source.into()));
        }
        let asset = match destination {
            Destination::Locked(lock) => lock.resolve_in_batch(asset, artifacts)?,
            Destination::Preview(boot, config, day) => {
                asset.preview_destination(day, boot, config, artifacts)?
            }
            Destination::Offline(day) => asset.in_batch(artifacts, day)?,
        };
        let uri = asset.uri()?;
        artifacts.push(asset);
        Ok(uri)
    }
}

impl Manifest {
    fn from_produced(
        group: &ManagedGroup,
        entries: &[ProducedEntry],
        removals: &[KernelKey],
        mut ingest: impl FnMut(&Path) -> Result<Artifact, ManifestError>,
    ) -> Result<Self, ManifestError> {
        let mut manifest = Self {
            version: VERSION,
            owner: group.machine().to_string(),
            title: group.title().as_str().into(),
            priority: Some(group.priority()),
            entries: Vec::new(),
            remove: removals.iter().map(EntryKey::from).collect(),
        };
        for entry in entries {
            let boot = match &entry.boot {
                ProducedBoot::Linux {
                    kernel,
                    initrds,
                    command_line,
                } => ManifestBoot::Linux {
                    kernel: ingest(kernel)?,
                    initrds: initrds
                        .iter()
                        .map(|file| ingest(file).map(ManifestInitrd::Artifact))
                        .collect::<Result<_, _>>()?,
                    command_line: command_line.as_ref().map(ToString::to_string),
                },
                ProducedBoot::LinuxWithInitrds {
                    kernel,
                    initrds,
                    command_line,
                } => ManifestBoot::Linux {
                    kernel: ingest(kernel)?,
                    initrds: initrds
                        .iter()
                        .map(|initrd| {
                            Ok::<_, ManifestError>(match initrd {
                                ProducedInitrd::Artifact(file) => {
                                    ManifestInitrd::Artifact(ingest(file)?)
                                }
                                ProducedInitrd::Early(path) => {
                                    let mut artifact = ingest(path)?;
                                    artifact.early = Some(
                                        match path.file_name().and_then(|n| n.to_str()) {
                                            Some("amd-ucode.img") => "amd-ucode",
                                            Some("intel-ucode.img") => "intel-ucode",
                                            _ => "early-initrd",
                                        }
                                        .to_owned(),
                                    );
                                    ManifestInitrd::Artifact(artifact)
                                }
                                ProducedInitrd::Configured { path, origin } => {
                                    let mut artifact = ingest(path)?;
                                    artifact.configured_origin =
                                        Some(hash_bytes(origin.as_os_str().as_encoded_bytes()));
                                    ManifestInitrd::Artifact(artifact)
                                }
                                ProducedInitrd::Reference(uri) => {
                                    ManifestInitrd::Reference(uri.to_string())
                                }
                            })
                        })
                        .collect::<Result<_, _>>()?,
                    command_line: command_line.as_ref().map(ToString::to_string),
                },
                ProducedBoot::Efi { image } => ManifestBoot::Efi {
                    image: ingest(image)?,
                },
                ProducedBoot::Uki { image } => ManifestBoot::Uki {
                    image: ingest(image)?,
                },
                ProducedBoot::ExternalEfi { uri, command_line } => ManifestBoot::ExternalEfi {
                    uri: uri.to_string(),
                    command_line: command_line.as_ref().map(ToString::to_string),
                },
                ProducedBoot::Recovery { image, addon } => ManifestBoot::Recovery {
                    image: image.to_string(),
                    addon: addon.to_string(),
                },
                ProducedBoot::Firmware {
                    description,
                    fingerprint,
                } => ManifestBoot::Firmware {
                    description: description.clone(),
                    fingerprint: fingerprint.to_string(),
                },
            };
            manifest.entries.push(ManifestEntry {
                key: EntryKey::from(&entry.key),
                title: entry.title.clone(),
                targets: entry.targets.iter().map(ToString::to_string).collect(),
                boot,
                generated_title: entry.generated_title,
                description: entry.description.clone(),
            });
        }
        manifest.validate()?;
        Ok(manifest)
    }

    fn group(&self) -> Result<ManagedGroup, ManifestError> {
        let group = ManagedGroup::new(self.owner.parse()?, title(&self.title)?)?;
        Ok(match self.priority {
            Some(priority) => group.with_priority(priority),
            None => group,
        })
    }

    fn validate(&self) -> Result<(), ManifestError> {
        if self.version != VERSION {
            return Err(ManifestError::Version(self.version));
        }
        self.group()?;
        let mut keys = BTreeSet::new();
        for entry in &self.entries {
            if !keys.insert(entry.key.parse()?) {
                return Err(ManifestError::Invalid("duplicate entry ID"));
            }
            title(&entry.title)?;
            let targets = targets(&entry.targets)?;
            if !matches!(entry.boot, ManifestBoot::Linux { .. })
                && targets
                    .iter()
                    .any(|target| target.firmware() == Firmware::Bios)
            {
                return Err(ManifestError::Invalid(
                    "an EFI entry cannot apply to a BIOS target",
                ));
            }
            for artifact in entry.boot.files() {
                artifact.validate()?;
            }
            if let ManifestBoot::Linux { initrds, .. } = &entry.boot {
                for initrd in initrds {
                    if let ManifestInitrd::Reference(uri) = initrd {
                        uri.parse::<crate::config::semantic::FileUri>()?;
                    }
                }
            }
            if let ManifestBoot::Linux {
                command_line: Some(command),
                ..
            } = &entry.boot
            {
                command.parse::<CommandLine>()?;
            }
        }
        for key in &self.remove {
            if !keys.insert(key.parse()?) {
                return Err(ManifestError::Invalid("duplicate entry ID"));
            }
        }
        Ok(())
    }
}

fn targets(values: &[String]) -> Result<BTreeSet<BootTarget>, ManifestError> {
    let targets = values
        .iter()
        .map(|value| value.parse())
        .collect::<Result<BTreeSet<_>, _>>()?;
    if targets.is_empty() || targets.len() != values.len() {
        return Err(ManifestError::Invalid(
            "give each entry a distinct, nonempty target set",
        ));
    }
    Ok(targets)
}

fn title(text: &str) -> Result<EntryTitle<'_>, ValueError> {
    let title = EntryTitle::new(text).map_err(|_| ValueError::InvalidLiteral)?;
    if text.is_empty() || text.contains("${") {
        return Err(ValueError::InvalidLiteral);
    }
    Ok(title)
}

struct LoadedManifest {
    directory: PathBuf,
    sources: Option<BTreeMap<PathBuf, PathBuf>>,
    path: Option<PathBuf>,
    fingerprint: Blake2bDigest,
    canonical_text: String,
    manifest: Manifest,
}

impl LoadedManifest {
    fn read(path: &Path) -> Result<Self, ManifestError> {
        let path = path.canonicalize()?;
        if !path.symlink_metadata()?.is_file() {
            return Err(ManifestError::Artifact(path));
        }
        let source = fs::read_to_string(&path)?;
        let directory = path.parent().expect("manifest directory").to_owned();
        Self::parse(source, directory, Some(path))
    }

    fn parse(
        source: String,
        directory: PathBuf,
        path: Option<PathBuf>,
    ) -> Result<Self, ManifestError> {
        let manifest: Manifest = toml::from_str(&source)?;
        manifest.validate()?;
        Ok(Self {
            directory,
            sources: None,
            path,
            fingerprint: hash_bytes(source.as_bytes()),
            manifest,
            canonical_text: source,
        })
    }
    fn produced(
        group: &ManagedGroup,
        entries: &[ProducedEntry],
        removals: &[KernelKey],
    ) -> Result<Self, ManifestError> {
        let mut sources = BTreeMap::new();
        let manifest = Manifest::from_produced(group, entries, removals, |source| {
            let metadata = source.symlink_metadata()?;
            if !metadata.is_file() || metadata.len() == 0 {
                return Err(ManifestError::Artifact(source.into()));
            }
            let digest = hash_file(source)?;
            let path = PathBuf::from(format!("{digest}.bin"));
            sources
                .entry(path.clone())
                .or_insert_with(|| source.to_owned());
            Ok(Artifact {
                path,
                digest,
                gzip: false,
                configured_origin: None,
                early: None,
            })
        })?;
        let canonical_text = toml::to_string_pretty(&manifest)?;
        Ok(Self {
            directory: PathBuf::new(),
            sources: Some(sources),
            path: None,
            fingerprint: hash_bytes(canonical_text.as_bytes()),
            canonical_text,
            manifest,
        })
    }

    fn resolve(&self, artifact: &Artifact) -> Result<PathBuf, ManifestError> {
        match &self.sources {
            Some(sources) => Ok(sources[&artifact.path].clone()),
            None => artifact.resolve(&self.directory),
        }
    }
}

/// A retained manifest generation compiled against one authored config snapshot.
pub struct ManifestPlan {
    dependencies: crate::deployment::DigestDependencies,
    revision: Revision,
    targets: Vec<BootTarget>,
    fingerprints: Vec<(PathBuf, Blake2bDigest)>,
    generation: Blake2bDigest,
    candidate: Document,
    artifacts: Vec<StagedArtifact>,
    initrd_references: Vec<(FileUri, BTreeSet<BootTarget>)>,
    efi_images: Vec<ManifestEfiImage>,
    summary: MenuUpdateSummary,
}

struct ManifestEfiImage {
    path: PathBuf,
    digest: Blake2bDigest,
    compression: Compression,
    uki: bool,
    targets: BTreeSet<BootTarget>,
}

pub fn plan_manifests(
    current: &Document,
    scope: &ValidationScope,
    paths: &[PathBuf],
    policy: &MenuUpdatePolicy,
) -> Result<ManifestPlan, ManifestError> {
    plan_manifests_with_installed(current, scope, paths, policy, &[])
}

pub enum ManifestInput<'a> {
    File(&'a Path),
    Text {
        contents: &'a str,
        artifact_directory: &'a Path,
    },
}

pub fn plan_manifest_inputs(
    current: &Document,
    scope: &ValidationScope,
    inputs: &[ManifestInput<'_>],
    policy: &MenuUpdatePolicy,
) -> Result<ManifestPlan, ManifestError> {
    plan_manifest_deployment(current, scope, inputs, policy, None)
}
pub fn plan_manifest_deployment(
    current: &Document,
    scope: &ValidationScope,
    inputs: &[ManifestInput<'_>],
    policy: &MenuUpdatePolicy,
    target: Option<(&Path, &Path, Option<&LockedConfig>)>,
) -> Result<ManifestPlan, ManifestError> {
    compile_manifests(
        current,
        scope,
        inputs.iter().map(|input| match input {
            ManifestInput::File(path) => LoadedManifest::read(path),
            ManifestInput::Text {
                contents,
                artifact_directory,
            } => {
                LoadedManifest::parse((*contents).into(), artifact_directory.canonicalize()?, None)
            }
        }),
        policy,
        &[],
        match target {
            Some((_, _, Some(lock))) => Destination::Locked(lock),
            Some((boot, config, None)) => {
                Destination::Preview(boot, config, crate::deployment::layout::Day::now())
            }
            None => Destination::Offline(crate::deployment::layout::Day::now()),
        },
        &[],
    )
}

pub fn plan_manifests_with_installed(
    current: &Document,
    scope: &ValidationScope,
    paths: &[PathBuf],
    policy: &MenuUpdatePolicy,
    installed: &[(MachineId, KernelKey)],
) -> Result<ManifestPlan, ManifestError> {
    compile_manifests(
        current,
        scope,
        paths.iter().map(|path| LoadedManifest::read(path)),
        policy,
        installed,
        Destination::Offline(crate::deployment::layout::Day::now()),
        &[],
    )
}

#[derive(Debug, Clone)]
pub struct AdditionalEntries {
    pub group: ManagedGroup,
    pub entries: Vec<ProducedEntry>,
    pub removals: Vec<KernelKey>,
}

/// Generated payloads have persisted manifests. Discovery batches already
/// reference their sources and need no permanent generation in the build store.
pub struct UpdateInputs<'a> {
    pub paths: &'a [PathBuf],
    pub discovered: &'a [AdditionalEntries],
}

pub fn plan_manifests_for_update(
    lock: &LockedConfig,
    current: &Document,
    scope: &ValidationScope,
    inputs: UpdateInputs<'_>,
    policy: &MenuUpdatePolicy,
    installed: &[(MachineId, KernelKey)],
    reserved: &[StagedArtifact],
) -> Result<ManifestPlan, ManifestError> {
    compile_manifests(
        current,
        scope,
        inputs
            .paths
            .iter()
            .map(|path| LoadedManifest::read(path))
            .chain(
                inputs
                    .discovered
                    .iter()
                    .filter(|batch| !batch.entries.is_empty() || !batch.removals.is_empty())
                    .map(|batch| {
                        LoadedManifest::produced(&batch.group, &batch.entries, &batch.removals)
                    }),
            ),
        policy,
        installed,
        Destination::Locked(lock),
        reserved,
    )
}

/// Compile discovered entries and removals directly from their existing source files.
pub fn plan_produced_entries<'a>(
    current: &Document,
    scope: &ValidationScope,
    batches: impl IntoIterator<Item = (&'a ManagedGroup, &'a [ProducedEntry], &'a [KernelKey])>,
    policy: &MenuUpdatePolicy,
    installed: &[(MachineId, KernelKey)],
) -> Result<ManifestPlan, ManifestError> {
    compile_manifests(
        current,
        scope,
        batches
            .into_iter()
            .map(|(group, entries, removals)| LoadedManifest::produced(group, entries, removals)),
        policy,
        installed,
        Destination::Offline(crate::deployment::layout::Day::now()),
        &[],
    )
}

fn compile_manifests(
    current: &Document,
    scope: &ValidationScope,
    manifests: impl IntoIterator<Item = Result<LoadedManifest, ManifestError>>,
    policy: &MenuUpdatePolicy,
    installed: &[(MachineId, KernelKey)],
    destination: Destination<'_>,
    reserved: &[StagedArtifact],
) -> Result<ManifestPlan, ManifestError> {
    let mut changes = ManagedChanges::new();
    for (owner, key) in installed {
        changes.add_installed(*owner, key.clone());
    }
    let mut artifacts = reserved.to_vec();
    let mut initrd_references = Vec::new();
    let mut efi_images = Vec::new();
    let mut fingerprints = Vec::new();
    let mut seen = BTreeSet::new();
    let mut generation = String::new();
    for loaded in manifests {
        let loaded = loaded?;
        if loaded.sources.is_none() && !seen.insert(loaded.path.clone()) {
            return Err(ManifestError::Invalid("duplicate manifest input"));
        }
        let group = loaded.manifest.group()?;
        for entry in &loaded.manifest.entries {
            let key = entry.key.parse()?;
            let wanted = targets(&entry.targets)?;
            if !wanted.iter().all(|target| scope.targets().contains(target)) {
                return Err(ManifestError::Invalid(
                    "entry target is outside the deployment scope",
                ));
            }
            let stage = |artifact: &Artifact, kind, artifacts: &mut Vec<_>| {
                artifact.stage(
                    &loaded.resolve(artifact)?,
                    group.machine(),
                    &key,
                    kind,
                    destination,
                    artifacts,
                )
            };
            let boot = match &entry.boot {
                ManifestBoot::Linux {
                    kernel,
                    initrds,
                    command_line,
                } => {
                    let kernel = stage(kernel, AssetKind::Kernel, &mut artifacts)?;
                    let initrds = initrds
                        .iter()
                        .map(|file| match file {
                            ManifestInitrd::Artifact(file) => {
                                stage(file, AssetKind::Initramfs, &mut artifacts)
                            }
                            ManifestInitrd::Reference(uri) => {
                                let uri: FileUri = uri.parse()?;
                                initrd_references.push((uri.clone(), wanted.clone()));
                                Ok(uri)
                            }
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    let mut spec = LinuxSpec::new(kernel).with_initrds(initrds);
                    if let Some(command) = command_line {
                        spec = spec.with_command_line(command.parse()?);
                    }
                    BootSpec::Linux(spec)
                }
                ManifestBoot::Efi { image } | ManifestBoot::Uki { image } => {
                    efi_images.push(ManifestEfiImage {
                        path: loaded.resolve(image)?,
                        digest: image.digest,
                        compression: image.compression(),
                        uki: matches!(entry.boot, ManifestBoot::Uki { .. }),
                        targets: wanted.clone(),
                    });
                    BootSpec::EfiChainload(EfiChainloadSpec::new(stage(
                        image,
                        AssetKind::Uki,
                        &mut artifacts,
                    )?))
                }
                ManifestBoot::ExternalEfi { uri, command_line } => {
                    let mut spec = EfiChainloadSpec::new(uri.parse()?);
                    if let Some(command_line) = command_line {
                        spec = spec.with_command_line(command_line.parse()?);
                    }
                    BootSpec::EfiChainload(spec)
                }
                ManifestBoot::Firmware {
                    description,
                    fingerprint,
                } => BootSpec::EfiBootEntry {
                    description: description.clone(),
                    fingerprint: fingerprint.parse()?,
                },
                ManifestBoot::Recovery { image, addon } => BootSpec::EfiChainload(
                    EfiChainloadSpec::new(image.parse()?).with_recovery_addon(addon.parse()?),
                ),
            };
            let spec = EntrySpec::new(title(&entry.title)?, boot)?;
            changes.push_upsert(
                ManagedEntry::new(group.clone(), key, spec)
                    .for_targets(wanted)
                    .with_generated_title(entry.generated_title)
                    .with_description(entry.description.clone()),
            );
        }
        for key in &loaded.manifest.remove {
            changes.push_remove(group.clone(), key.parse()?);
        }
        generation.push_str(&loaded.fingerprint.to_string());
        if let Some(path) = loaded.path {
            fingerprints.push((path, loaded.fingerprint));
        }
    }
    // The caller publishes the reserved files with its settings entries.
    artifacts.drain(..reserved.len());
    let plan = plan_menu_update(current, scope, &changes, policy)?;
    Ok(ManifestPlan {
        dependencies: Default::default(),
        revision: current.revision(),
        targets: scope.targets().to_vec(),
        fingerprints,
        generation: hash_bytes(generation.as_bytes()),
        candidate: plan.apply(current)?,
        artifacts,
        initrd_references,
        efi_images,
        summary: plan.summary().clone(),
    })
}

pub struct ManifestPublication<'a> {
    pub context: DeploymentContext<'a>,
    pub mode: PublicationMode<'a>,
    pub minimum_free_bytes: u64,
}

pub struct ManifestPreview {
    pub would_change: bool,
    pub warnings: Vec<String>,
    pub efi_images: Vec<EfiVerification>,
}

impl ManifestPlan {
    pub fn candidate(&self) -> &Document {
        &self.candidate
    }
    pub fn artifacts(&self) -> &[StagedArtifact] {
        &self.artifacts
    }
    pub fn generation(&self) -> Blake2bDigest {
        self.generation
    }
    pub fn summary(&self) -> &MenuUpdateSummary {
        &self.summary
    }

    fn publication<'a>(
        &'a self,
        current: &'a Document,
        options: &'a mut ManifestPublication<'_>,
    ) -> Result<(PublicationRequest<'a>, Vec<EfiVerification>), ManifestError> {
        if options.context.scope.targets() != self.targets {
            return Err(ManifestError::TargetScope);
        }
        if current.revision() != self.revision {
            return Err(PublishError::StaleConfig.into());
        }
        for (path, expected) in &self.fingerprints {
            if hash_file(path)? != *expected {
                return Err(ManifestError::Stale(path.clone()));
            }
        }
        for (uri, targets) in &self.initrd_references {
            for &target in targets {
                let binding = options
                    .context
                    .resolver
                    .bind(target, uri.as_ref().checksum_target())
                    .map_err(|error| {
                        io::Error::other(format!("early initrd {uri} for {target}: {error}"))
                    })?;
                let path = binding.host_path();
                if path.metadata()?.len() == 0
                    || uri
                        .digest()
                        .is_some_and(|digest| hash_file(path).ok() != Some(digest))
                {
                    return Err(ManifestError::Artifact(path.into()));
                }
            }
        }
        let mut efi_images = Vec::new();
        let default = crate::deployment::UkiPolicy::default();
        for image in &self.efi_images {
            let policy = options
                .context
                .resolver
                .uki_policy()
                .or(image.uki.then_some(&default));
            efi_images.push(check_efi_replay(
                &image.path,
                image.digest,
                image.compression,
                image.uki,
                image.targets.iter().map(|target| target.loader()),
                policy,
            )?);
        }
        Ok((
            PublicationRequest {
                before: current,
                candidate: &self.candidate,
                artifacts: &self.artifacts,
                mode: options.mode.reborrow(),
                context: Some(options.context),
                minimum_free_bytes: options.minimum_free_bytes,
                generation: Some(self.generation),
            },
            efi_images,
        ))
    }

    pub fn preview(
        &self,
        boot: &Path,
        config: &Path,
        current: &Document,
        options: ManifestPublication<'_>,
    ) -> Result<bool, ManifestError> {
        Ok(self
            .preview_status(boot, config, current, options)?
            .would_change)
    }

    pub fn preview_status(
        &self,
        boot: &Path,
        config: &Path,
        current: &Document,
        mut options: ManifestPublication<'_>,
    ) -> Result<ManifestPreview, ManifestError> {
        let (request, efi_images) = self.publication(current, &mut options)?;
        let (would_change, warnings) = preview_publication_status(boot, config, &request)?;
        Ok(ManifestPreview {
            would_change,
            warnings,
            efi_images,
        })
    }

    pub fn finish_candidate(
        &mut self,
        candidate: Document,
        decorations: Vec<StagedArtifact>,
        dependencies: crate::deployment::DigestDependencies,
    ) {
        self.dependencies = dependencies;
        self.candidate = candidate;
        self.artifacts.extend(decorations);
    }

    pub fn apply_observed<'lock>(
        &self,
        lock: &'lock LockedConfig,
        current: &Document,
        observed: ObservedConfig<'_>,
        mut options: ManifestPublication<'_>,
        observer: &mut impl PublishObserver,
    ) -> Result<DurablePublication<'lock>, ManifestError> {
        let (request, efi_images) = self.publication(current, &mut options)?;
        let mut publication = lock
            .prepare_observed(request, observed)?
            .with_dependencies(self.dependencies.clone())
            .apply(observer)?;
        publication.report.efi_images = efi_images;
        Ok(publication)
    }

    pub fn apply<'lock>(
        &self,
        lock: &'lock LockedConfig,
        current: &Document,
        mut options: ManifestPublication<'_>,
        observer: &mut impl PublishObserver,
    ) -> Result<DurablePublication<'lock>, ManifestError> {
        let (request, efi_images) = self.publication(current, &mut options)?;
        let mut publication = lock
            .prepare(request)?
            .with_dependencies(self.dependencies.clone())
            .apply(observer)?;
        publication.report.efi_images = efi_images;
        Ok(publication)
    }
}

#[cfg(test)]
mod retention_tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn more_live_references_never_authorize_more_deletions(
            initial in prop::collection::btree_set(0..5u8,0..6),
            extra in prop::collection::btree_set(0..5u8,0..6)
        ) {
            let machine="1234567890abcdef1234567890abcdef".parse().unwrap();
            let group=ManagedGroup::new(machine,EntryTitle::new("Test").unwrap()).unwrap();
            let target="UEFI/x86-64/x86-64".parse().unwrap();
            let entry=ProducedEntry::new(
                KernelKey::new("linux".parse().unwrap(),BootVariant::Normal),
                EntryTitle::new("Linux").unwrap(), &[target],
                ProducedBoot::Linux{kernel:"0".into(),initrds:vec!["1".into()],command_line:None}
            );
            let digest=|i:u8|hash_bytes(&[i]);
            let manifest=Manifest::from_produced(&group,&[entry],&[],|path|{
                let digest=digest(path.to_str().unwrap().parse().unwrap());
                Ok(Artifact{digest,path:format!("{digest}.bin").into(),gzip:false,configured_origin:None,early:None})
            }).unwrap();
            let source=toml::to_string(&manifest).unwrap();
            let mut live=initial.iter().copied().map(digest).collect();
            let before=obsolete_build(&source,machine,&live).unwrap().is_some();
            live.extend(extra.into_iter().map(digest));
            let after=obsolete_build(&source,machine,&live).unwrap().is_some();
            prop_assert!(!after || before);
            prop_assert_eq!(after,!(live.contains(&digest(0)) && live.contains(&digest(1))));
        }
    }
}
