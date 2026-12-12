//! Host binding and verification for checksum edit requests.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::Document;
use crate::config::semantic::{
    Blake2bDigest, BootTarget, ChecksumTarget, DetachedFile, DigestEdits, DigestSource,
    FileOccurrence, FileRole, Origin, SemanticEditError, SemanticError, ValidationScope,
};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ArtifactIdentity {
    volume: PathBuf,
    file: PathBuf,
    filesystem_id: Option<(u64, u64)>,
}

impl ArtifactIdentity {
    pub fn new(volume: PathBuf, file: PathBuf) -> Self {
        Self {
            volume,
            file,
            filesystem_id: None,
        }
    }

    pub fn with_filesystem_id(mut self, device: u64, inode: u64) -> Self {
        self.filesystem_id = Some((device, inode));
        self
    }

    pub fn volume(&self) -> &Path {
        &self.volume
    }

    pub(crate) fn same_file(&self, other: &Self) -> bool {
        (self.volume == other.volume && self.file == other.file)
            || self
                .filesystem_id
                .is_some_and(|id| Some(id) == other.filesystem_id)
    }
    pub fn file(&self) -> &Path {
        &self.file
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootVolumeContext {
    pub boot_volume: PathBuf,
    pub config_volume: PathBuf,
    pub partition: u16,
}

#[derive(Debug, Clone)]
pub struct ArtifactBinding {
    context: BootVolumeContext,
    identity: ArtifactIdentity,
    host_path: PathBuf,
}

impl ArtifactBinding {
    pub fn new(context: BootVolumeContext, identity: ArtifactIdentity, host_path: PathBuf) -> Self {
        Self {
            context,
            identity,
            host_path,
        }
    }
    pub fn context(&self) -> &BootVolumeContext {
        &self.context
    }
    pub fn identity(&self) -> &ArtifactIdentity {
        &self.identity
    }
    pub fn host_path(&self) -> &Path {
        &self.host_path
    }
}

/// Binds the intended artifact before any requests are dispatched.
pub trait ArtifactResolver {
    fn bind(
        &self,
        target: BootTarget,
        file: ChecksumTarget<'_>,
    ) -> Result<ArtifactBinding, ResolveError>;
}

#[derive(Debug, Clone, Error)]
#[error("{0}")]
pub struct ResolveError(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DigestToken {
    batch: u64,
    request: usize,
}

#[derive(Debug, Clone)]
pub struct DigestRequest {
    token: DigestToken,
    target: BootTarget,
    file: DetachedFile,
    binding: ArtifactBinding,
}

impl DigestRequest {
    pub fn token(&self) -> DigestToken {
        self.token
    }
    pub fn target(&self) -> BootTarget {
        self.target
    }
    pub fn role(&self) -> FileRole {
        self.file.role()
    }
    pub fn binding(&self) -> &ArtifactBinding {
        &self.binding
    }

    pub fn checksum_target(&self) -> ChecksumTarget<'_> {
        self.file.checksum_target()
    }
}

#[derive(Debug, Clone)]
pub struct DigestResult {
    pub token: DigestToken,
    pub observed: ArtifactIdentity,
    pub digest: Blake2bDigest,
}

impl DigestResult {
    pub fn new(token: DigestToken, observed: ArtifactIdentity, digest: Blake2bDigest) -> Self {
        Self {
            token,
            observed,
            digest,
        }
    }
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DigestError {
    #[error("{0}")]
    Edit(#[from] SemanticEditError),
    #[error("could not bind a file for {target} at {origin:?}: {error}")]
    Unresolved {
        target: BootTarget,
        origin: Origin,
        #[source]
        error: ResolveError,
    },
    #[error("the result token belongs to a different digest plan")]
    ForeignResult,
    #[error("duplicate result for digest request {0:?}")]
    DuplicateResult(DigestToken),
    #[error("missing result for digest request {0:?}")]
    MissingResult(DigestToken),
    #[error("the worker opened a different artifact for digest request {0:?}")]
    WrongArtifact(DigestToken),
}

impl From<SemanticError> for DigestError {
    fn from(error: SemanticError) -> Self {
        SemanticEditError::from(error).into()
    }
}

#[derive(Debug)]
pub struct DigestPlan {
    edits: DigestEdits,
    requests: Vec<DigestRequest>,
}

impl DigestPlan {
    pub fn requests(&self) -> impl ExactSizeIterator<Item = DigestRequest> + '_ {
        self.requests.iter().cloned()
    }

    pub fn apply(
        &self,
        current: &Document,
        results: impl IntoIterator<Item = DigestResult>,
    ) -> Result<Document, DigestError> {
        self.edits.check_revision(current)?;
        let mut verified = vec![None; self.requests.len()];
        for result in results {
            let Some(work) = self
                .requests
                .get(result.token.request)
                .filter(|work| work.token == result.token)
            else {
                return Err(DigestError::ForeignResult);
            };
            let entry = &mut verified[result.token.request];
            if entry.is_some() {
                return Err(DigestError::DuplicateResult(result.token));
            }
            if result.observed != *work.binding.identity() {
                return Err(DigestError::WrongArtifact(result.token));
            }
            *entry = Some(result.digest);
        }

        let digests = self
            .requests
            .iter()
            .zip(verified)
            .map(|(request, digest)| digest.ok_or(DigestError::MissingResult(request.token)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(self.edits.apply(current, &digests)?)
    }
}

pub fn plan_digests(
    current: &Document,
    scope: &ValidationScope,
    selection: &[FileOccurrence<'_>],
    resolver: &impl ArtifactResolver,
) -> Result<DigestPlan, DigestError> {
    plan_digest_sources(current, scope, selection, DigestSource::Literal, resolver)
}

pub fn plan_digest_sources(
    current: &Document,
    scope: &ValidationScope,
    selection: &[FileOccurrence<'_>],
    source: DigestSource,
    resolver: &impl ArtifactResolver,
) -> Result<DigestPlan, DigestError> {
    static NEXT_BATCH: AtomicU64 = AtomicU64::new(1);
    let batch = NEXT_BATCH.fetch_add(1, Ordering::Relaxed);
    let edits = DigestEdits::prepare(current, scope, selection, source)?;
    let requests = edits
        .files()
        .enumerate()
        .map(|(index, file)| {
            let target = file.target();
            let binding = resolver
                .bind(target, file.checksum_target()?)
                .map_err(|error| DigestError::Unresolved {
                    target,
                    origin: file.origin(),
                    error,
                })?;
            Ok(DigestRequest {
                token: DigestToken {
                    batch,
                    request: index,
                },
                target,
                binding,
                file: file.detach()?,
            })
        })
        .collect::<Result<_, DigestError>>()?;
    Ok(DigestPlan { edits, requests })
}
