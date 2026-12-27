//! Host-side artifact identity, hashing, and durable publication.

mod disk;
mod integrity;
pub use integrity::ManagedDigests;
mod efi;
pub(crate) use efi::check_efi_replay;
mod enrollment;
mod fallback;
mod install;
pub mod layout;
pub(crate) mod producer;
mod publish;
mod recovery_bundle;
mod retention;
mod volume;
pub use producer::{GeneratorActivity, resolve_prospective_path};

pub use crate::checksum::{
    ArtifactBinding, ArtifactIdentity, ArtifactResolver, BootVolumeContext, DigestError,
    DigestPlan, DigestRequest, DigestResult, DigestToken, ResolveError, plan_digest_sources,
    plan_digests,
};
pub use disk::{
    BootMedium, DigestDependencies, DiskCoordinate, DiskResolver, LocalVolume, ObservedArtifact,
    ReferenceCoverage, RetainedConfig, hash_observed, hash_request,
};
pub use efi::{
    EfiImage, EfiSigner, EfiVerification, UkiPolicy, UkiSigningSettings, decode_boot_file,
    verify_signature,
};
pub use enrollment::{
    DeploymentContext, EnrollmentRunner, LimineEnrollment, LimineReenrollment, PublicationMode,
    RecoveryAction, enrolled_digest, validate_enrollment,
};
pub use fallback::EfiFallback;
pub use install::{
    INSTALLED as INSTALLATION_MARKER, Installation, InstalledLoader, PendingInstallation,
    inspect_installation, installation_pending, pending_installation_kind,
};
pub use publish::{
    AssetKind, CleanupReport, ConfiguredAssetRole, DurablePublication, LockedConfig, NoObserver,
    ObservedConfig, PreparedPublication, PublicationRequest, PublishError, PublishObserver,
    PublishReport, PublishStep, StagedArtifact, deployed_configured_asset, fallback_filename,
    inspect_config, preview_edited_publication, preview_publication, preview_publication_status,
    preview_reset_publication, preview_state, require_no_pending_enrollment,
};
pub use retention::{
    BackupHistory, BackupRecord, PruneReport, RetentionPolicy, StorageFile, StorageReport,
    backup_history, preview_prune, storage,
};
pub use volume::{EspIdentity, verify_esp_volume};

#[doc(hidden)]
pub const MANAGED_GLOBALS_START: &str = "# Begin Bootsmith global options";
#[doc(hidden)]
pub const MANAGED_GLOBALS_END: &str = "# End Bootsmith global options";
#[doc(hidden)]
pub const DISPLACED_GLOBAL: &str = "# bootsmith-displaced ";

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use blake2::{Blake2b512, Digest};

use crate::config::semantic::Blake2bDigest;

pub fn hash_bytes(bytes: &[u8]) -> Blake2bDigest {
    Blake2bDigest::from_bytes(Blake2b512::digest(bytes).into())
}

pub fn hash_file(path: &Path) -> io::Result<Blake2bDigest> {
    hash_reader(File::open(path)?)
}

fn hash_reader(mut reader: impl Read) -> io::Result<Blake2bDigest> {
    let mut hasher = Blake2b512::new();
    io::copy(&mut reader, &mut hasher)?;
    Ok(Blake2bDigest::from_bytes(hasher.finalize().into()))
}
