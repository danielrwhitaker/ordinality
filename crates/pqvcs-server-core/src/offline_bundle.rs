//! Streaming local I/O and durable export for `pqvcs/capsule/v1` kind-2 offline
//! proof bundles.

use std::fmt;

use crate::config::Profile;
use crate::error::StorageFailure;
use crate::storage::{PublishReceipt, StorageFs, StoragePath};

pub use pqvcs_wire::offline_bundle::*;

/// Random-access view of one object already present in a [`StorageFs`]
/// adapter. The bounded storage contract deliberately does not expose object
/// lengths through metadata, so the caller supplies the length it learned from
/// the local publication or filesystem metadata. The view performs storage
/// reads only; it has no network or object-fetch fallback.
pub struct StorageObjectBytes<'a, S: StorageFs + ?Sized> {
    storage: &'a mut S,
    path: &'a StoragePath,
    byte_len: u64,
}

impl<S: StorageFs + ?Sized> fmt::Debug for StorageObjectBytes<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageObjectBytes")
            .field("byte_len", &self.byte_len)
            .finish_non_exhaustive()
    }
}

impl<'a, S: StorageFs + ?Sized> StorageObjectBytes<'a, S> {
    /// Creates a bounded view of `path` with exactly `byte_len` readable bytes.
    pub const fn new(storage: &'a mut S, path: &'a StoragePath, byte_len: u64) -> Self {
        Self {
            storage,
            path,
            byte_len,
        }
    }
}

impl<S: StorageFs + ?Sized> OfflineBundleBytes for StorageObjectBytes<'_, S> {
    fn byte_len(&mut self) -> Result<u64, StorageFailure> {
        Ok(self.byte_len)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        self.storage.read_at(self.path, offset, buf)
    }
}

/// A local staged export lifecycle.
///
/// The implementation owns the details of temporary naming, file creation,
/// flushing, rename/no-replace publication and parent-directory synchronization.
/// It must be local storage. It must not fetch bundle bytes or capsule inputs
/// from the network. Dropping a spool before successful publication should
/// discard its temporary resources where the host filesystem requires that.
pub trait OfflineBundleExportSpool: OfflineBundleChunkSink {
    /// Flushes all staged file data to the local medium.
    fn sync_data(&mut self) -> Result<(), StorageFailure>;
    /// Current staged byte length.
    fn staged_len(&mut self) -> Result<u64, StorageFailure>;
    /// Reads staged bytes after [`Self::sync_data`].
    fn read_staged_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure>;
    /// Atomically publishes the staged object only when the target is absent.
    fn publish_no_replace(&mut self) -> Result<PublishReceipt, StorageFailure>;
    /// Synchronizes the parent directory after publication.
    fn sync_parent(&mut self) -> Result<(), StorageFailure>;
    /// Reads bytes from the published target.
    fn read_published_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure>;
    /// Best-effort removal of an unpublished staged object.
    fn discard_staged(&mut self) -> Result<(), StorageFailure>;
}

/// A local artifact spool that declares its target and unique temporary path.
///
/// Host adapters create the temporary object exclusively, keep it beside the
/// target, and implement no-replace publication. The core checks both paths
/// against the deterministic proof identity before writing any bundle bytes.
pub trait LocalProofArtifactSpool: OfflineBundleExportSpool {
    /// Repository-relative final artifact path.
    fn target_path(&self) -> &StoragePath;
    /// Repository-relative same-directory staging path.
    fn temporary_path(&self) -> &StoragePath;
}

/// Receipt returned after an offline bundle has been written, synced,
/// independently reread, published with no replacement, and reread again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineBundleExportReceipt {
    /// Encoded byte length now visible at the target.
    pub byte_len: u64,
    /// Transport digest of the complete published capsule.
    pub bundle_digest: [u8; 48],
    /// Verified manifest digest.
    pub manifest_hash: [u8; 48],
    /// Atomic publication generation and fence.
    pub publication: PublishReceipt,
}

/// Integrity and publication facts for a complete M5 proof bundle. The outer
/// envelope digest and inner capsule digest are transport checksums only;
/// semantic trust remains with the PCC and M4 verifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeProofExportReceipt {
    /// Encoded outer proof-envelope length.
    pub byte_len: u64,
    /// SHA-384 over the exact canonical change-proof envelope bytes.
    pub envelope_digest: [u8; 48],
    /// SHA-384 over the inner kind-2 capsule bytes.
    pub capsule_digest: [u8; 48],
    /// SHA-384 over the exact inner capsule manifest bytes.
    pub manifest_hash: [u8; 48],
    /// Atomic no-replace publication generation and fence.
    pub publication: PublishReceipt,
}

/// Receipt for emitting one local OCP artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalProofArtifactExportReceipt {
    /// Deterministic identity, digest and paths used for publication.
    pub artifact: LocalProofArtifact,
    /// Durable export receipt, returned only after independent published reread.
    pub export: ChangeProofExportReceipt,
}

/// Deterministic paths and digests for one validated local proof artifact.
///
/// The artifact ID is the SHA-384 digest of the exact canonical PCC envelope
/// bytes. Callers use the target path for no-replace publication and the
/// temporary path for a same-directory temporary object. The temporary name
/// includes a caller-supplied attempt number so concurrent producers cannot
/// accidentally share a staging object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalProofArtifact {
    /// SHA-384 digest of the exact canonical PCC envelope bytes.
    pub proof_id: [u8; 48],
    /// SHA-384 digest emitted to users as the artifact digest.
    pub proof_digest: [u8; 48],
    /// SHA-384 digest of the embedded kind-2 capsule bytes.
    pub capsule_digest: [u8; 48],
    /// Default no-replace publication target.
    target_path: StoragePath,
    /// Same-directory atomic staging target.
    temporary_path: StoragePath,
}

impl LocalProofArtifact {
    /// Returns the default .sor/proofs/<proof-id>.ocp publication path.
    pub fn target_path(&self) -> &StoragePath {
        &self.target_path
    }

    /// Returns the same-directory temporary path for atomic publication.
    pub fn temporary_path(&self) -> &StoragePath {
        &self.temporary_path
    }

    /// Lowercase hexadecimal SHA-384 digest for stable CLI output.
    pub fn proof_digest_hex(&self) -> String {
        artifact_hex(&self.proof_digest)
    }
}

struct StagedSpoolBytes<'a, S: OfflineBundleExportSpool + ?Sized> {
    spool: &'a mut S,
}

impl<S: OfflineBundleExportSpool + ?Sized> fmt::Debug for StagedSpoolBytes<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedSpoolBytes").finish_non_exhaustive()
    }
}

impl<S: OfflineBundleExportSpool + ?Sized> OfflineBundleBytes for StagedSpoolBytes<'_, S> {
    fn byte_len(&mut self) -> Result<u64, StorageFailure> {
        self.spool.staged_len()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        self.spool.read_staged_at(offset, buf)
    }
}

struct PublishedSpoolBytes<'a, S: OfflineBundleExportSpool + ?Sized> {
    spool: &'a mut S,
    byte_len: u64,
}

impl<S: OfflineBundleExportSpool + ?Sized> fmt::Debug for PublishedSpoolBytes<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishedSpoolBytes")
            .finish_non_exhaustive()
    }
}

impl<S: OfflineBundleExportSpool + ?Sized> OfflineBundleBytes for PublishedSpoolBytes<'_, S> {
    fn byte_len(&mut self) -> Result<u64, StorageFailure> {
        Ok(self.byte_len)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        self.spool.read_published_at(offset, buf)
    }
}

fn discard_after_error<S: OfflineBundleExportSpool + ?Sized>(
    spool: &mut S,
    error: OfflineBundleError,
) -> OfflineBundleError {
    match spool.discard_staged() {
        Ok(()) => error,
        Err(_) => error,
    }
}

/// Exports one validated capsule through a local spool and atomically publishes
/// it only after the complete staged bytes survive an independent reread.
///
/// The free local path performs no authentication downgrade, payment, ticket
/// consumption, HTTP request, network fallback or server-cache trust decision.
/// It returns only after the no-replace publication and parent synchronization
/// have completed and the published bytes have also been independently scanned.
pub fn export_offline_bundle<S: OfflineBundleExportSpool + ?Sized>(
    spool: &mut S,
    input: &OfflineBundleInput<'_>,
    budget: &OfflineBundleBudget,
) -> Result<OfflineBundleExportReceipt, OfflineBundleError> {
    let encoding = match stream_encode_capsule(spool, input, budget) {
        Ok(encoding) => encoding,
        Err(error) => return Err(discard_after_error(spool, error)),
    };
    if let Err(error) = spool.sync_data().map_err(OfflineBundleError::Storage) {
        return Err(discard_after_error(spool, error));
    }

    let staged_index = {
        let mut staged = StagedSpoolBytes { spool: &mut *spool };
        read_offline_capsule(&mut staged, input.profile, budget)
    };
    let staged_index = match staged_index {
        Ok(index) => index,
        Err(error) => return Err(discard_after_error(spool, error)),
    };
    if staged_index.bundle_digest != encoding.bundle_digest
        || staged_index.byte_len != encoding.byte_len
    {
        return Err(discard_after_error(
            spool,
            OfflineBundleError::SpoolDigestMismatch {
                expected: encoding.bundle_digest,
                actual: staged_index.bundle_digest,
            },
        ));
    }

    let publication = spool
        .publish_no_replace()
        .map_err(OfflineBundleError::Storage)?;
    spool.sync_parent().map_err(OfflineBundleError::Storage)?;
    let published_index = {
        let mut published = PublishedSpoolBytes {
            spool: &mut *spool,
            byte_len: encoding.byte_len,
        };
        read_offline_capsule(&mut published, input.profile, budget)?
    };
    if published_index.bundle_digest != encoding.bundle_digest {
        return Err(OfflineBundleError::SpoolDigestMismatch {
            expected: encoding.bundle_digest,
            actual: published_index.bundle_digest,
        });
    }
    Ok(OfflineBundleExportReceipt {
        byte_len: encoding.byte_len,
        bundle_digest: encoding.bundle_digest,
        manifest_hash: encoding.manifest_hash,
        publication,
    })
}

/// Validates a complete PCC envelope and derives its deterministic local
/// artifact identity and default publication paths.
///
/// This function performs all validation before a caller creates a spool or
/// writes a byte. It therefore gives refusal paths a simple cleanup rule:
/// there is no staged artifact to clean up when this function fails.
pub fn prepare_local_proof_artifact(
    envelope_bytes: &[u8],
    attempt: u64,
) -> Result<LocalProofArtifact, OfflineBundleError> {
    let envelope = crate::change_proof::decode(envelope_bytes)
        .map_err(|_| OfflineBundleError::InvalidInput("invalid change-proof envelope"))?;
    let (proof_digest, _) = proof_bundle_integrity(envelope_bytes, Profile::Strict)?;
    let capsule_digest = envelope
        .record(crate::change_proof::RecordKind::Capsule)
        .and_then(|record| record.bytes(4).map(sha384))
        .ok_or(OfflineBundleError::InvalidInput("missing capsule bytes"))?;
    let hex = artifact_hex(&proof_digest);
    let target_bytes = format!(
        "{}/{}{}",
        String::from_utf8_lossy(LOCAL_PROOF_ARTIFACT_DIRECTORY),
        hex,
        String::from_utf8_lossy(LOCAL_PROOF_ARTIFACT_SUFFIX)
    );
    let temporary_bytes = format!(
        "{}/.{}.{}.tmp",
        String::from_utf8_lossy(LOCAL_PROOF_ARTIFACT_DIRECTORY),
        artifact_hex(&proof_digest),
        attempt
    );
    let target_path = StoragePath::parse(target_bytes.as_bytes())
        .map_err(|_| OfflineBundleError::InvalidInput("invalid proof artifact target"))?;
    let temporary_path = StoragePath::parse(temporary_bytes.as_bytes())
        .map_err(|_| OfflineBundleError::InvalidInput("invalid proof artifact temporary"))?;
    Ok(LocalProofArtifact {
        proof_id: proof_digest,
        proof_digest,
        capsule_digest,
        target_path,
        temporary_path,
    })
}

/// Alias emphasizing that the returned digest is the user-visible artifact ID.
pub fn local_proof_artifact_id(envelope_bytes: &[u8]) -> Result<[u8; 48], OfflineBundleError> {
    Ok(prepare_local_proof_artifact(envelope_bytes, 0)?.proof_id)
}

/// Emits one accepted local proof to the default digest-addressed OCP path.
///
/// The declared final and temporary paths are checked before any writes. A
/// refused proof or bundle error triggers staged-object cleanup; publication
/// uses the existing no-replace, sync, and independent-reread lifecycle.
pub fn emit_local_proof_artifact<S: LocalProofArtifactSpool + ?Sized>(
    spool: &mut S,
    envelope_bytes: &[u8],
    attempt: u64,
    durable_acceptance: &crate::durable_acceptance::CapturedDurableAcceptance,
) -> Result<LocalProofArtifactExportReceipt, OfflineBundleError> {
    let artifact = match prepare_local_proof_artifact(envelope_bytes, attempt) {
        Ok(artifact) => artifact,
        Err(error) => {
            let _ = spool.discard_staged();
            return Err(error);
        }
    };
    if spool.target_path() != artifact.target_path()
        || spool.temporary_path() != artifact.temporary_path()
    {
        let _ = spool.discard_staged();
        return Err(OfflineBundleError::InvalidInput(
            "proof artifact spool path mismatch",
        ));
    }
    let export = match export_change_proof_bundle(
        spool,
        envelope_bytes,
        Profile::Strict,
        durable_acceptance,
    ) {
        Ok(export) => export,
        Err(error) => {
            let _ = spool.discard_staged();
            return Err(error);
        }
    };
    if export.envelope_digest != artifact.proof_digest
        || export.capsule_digest != artifact.capsule_digest
    {
        let _ = spool.discard_staged();
        return Err(OfflineBundleError::PublicationIndeterminate {
            stage: "artifact digest binding",
            failure: StorageFailure::Corrupted,
        });
    }
    Ok(LocalProofArtifactExportReceipt { artifact, export })
}

fn read_spool_exact<S: OfflineBundleExportSpool + ?Sized>(
    spool: &mut S,
    byte_len: u64,
    published: bool,
) -> Result<Vec<u8>, OfflineBundleError> {
    let length = usize::try_from(byte_len).map_err(|_| StorageFailure::BoundsExceeded)?;
    if length > crate::change_proof::PCC_MAX_BYTES {
        return Err(OfflineBundleError::ResourceLimit {
            resource: "change-proof bytes",
            limit: crate::change_proof::PCC_MAX_BYTES as u64,
            actual: byte_len,
        });
    }
    let mut bytes = vec![0; length];
    let mut offset = 0usize;
    while offset < length {
        let end = offset
            .saturating_add(DEFAULT_OFFLINE_BUNDLE_CHUNK_BYTES)
            .min(length);
        let slot = bytes
            .get_mut(offset..end)
            .ok_or(StorageFailure::Corrupted)?;
        let offset_u64 = u64::try_from(offset).map_err(|_| StorageFailure::BoundsExceeded)?;
        let count = if published {
            spool.read_published_at(offset_u64, slot)?
        } else {
            spool.read_staged_at(offset_u64, slot)?
        };
        if count == 0 || count > slot.len() {
            return Err(OfflineBundleError::Storage(StorageFailure::Corrupted));
        }
        offset = offset
            .checked_add(count)
            .ok_or(StorageFailure::BoundsExceeded)?;
    }
    if published {
        let mut trailing = [0u8; 1];
        match spool.read_published_at(byte_len, &mut trailing) {
            Ok(0) | Err(StorageFailure::OutOfRange) => {}
            Ok(_) => return Err(OfflineBundleError::Storage(StorageFailure::Corrupted)),
            Err(failure) => return Err(OfflineBundleError::Storage(failure)),
        }
    }
    Ok(bytes)
}

/// Publishes a canonical PCC envelope that embeds and binds a complete M4
/// kind-2 capsule. The wrapper applies the same durability sequence as the M4
/// exporter, but validates the PCC framing and capsule bindings on every
/// staged and published reread.
pub fn export_change_proof_bundle<S: OfflineBundleExportSpool + ?Sized>(
    spool: &mut S,
    envelope_bytes: &[u8],
    profile: Profile,
    durable_acceptance: &crate::durable_acceptance::CapturedDurableAcceptance,
) -> Result<ChangeProofExportReceipt, OfflineBundleError> {
    if envelope_bytes.len() > crate::change_proof::PCC_MAX_BYTES {
        return Err(OfflineBundleError::ResourceLimit {
            resource: "change-proof bytes",
            limit: crate::change_proof::PCC_MAX_BYTES as u64,
            actual: u64::try_from(envelope_bytes.len()).unwrap_or(u64::MAX),
        });
    }
    let envelope = crate::change_proof::decode(envelope_bytes)
        .map_err(|_| OfflineBundleError::InvalidInput("invalid change-proof envelope"))?;
    let embedded_durability = envelope
        .record(crate::change_proof::RecordKind::Durability)
        .ok_or(OfflineBundleError::InvalidInput(
            "missing durability record",
        ))?;
    if embedded_durability != &durable_acceptance.record
        || durable_acceptance.record.kind != crate::change_proof::RecordKind::Durability
    {
        return Err(OfflineBundleError::InvalidInput(
            "durable acceptance receipt mismatch",
        ));
    }
    let mut facts_record = crate::change_proof::DurabilityRecordFields::from_facts(
        &durable_acceptance.facts,
        vec![0; 48],
    );
    let unsigned = crate::change_proof::durability_record(facts_record.clone())
        .map_err(OfflineBundleError::Proof)?;
    facts_record.durability_digest = crate::change_proof::durability_digest(&unsigned)
        .map_err(OfflineBundleError::Proof)?
        .to_vec();
    let reconstructed =
        crate::change_proof::durability_record(facts_record).map_err(OfflineBundleError::Proof)?;
    if reconstructed != durable_acceptance.record {
        return Err(OfflineBundleError::InvalidInput(
            "durable receipt facts mismatch",
        ));
    }
    let (envelope_digest, manifest_hash) = proof_bundle_integrity(envelope_bytes, profile)?;
    let staged_result = (|| {
        for chunk in envelope_bytes.chunks(DEFAULT_OFFLINE_BUNDLE_CHUNK_BYTES) {
            spool.write_chunk(chunk)?;
        }
        spool.sync_data()?;
        let staged_len = spool.staged_len()?;
        if staged_len
            != u64::try_from(envelope_bytes.len()).map_err(|_| StorageFailure::BoundsExceeded)?
        {
            return Err(OfflineBundleError::SpoolDigestMismatch {
                expected: envelope_digest,
                actual: [0; 48],
            });
        }
        let staged = read_spool_exact(spool, staged_len, false)?;
        let (staged_digest, staged_manifest) = proof_bundle_integrity(&staged, profile)?;
        if staged_digest != envelope_digest
            || staged_manifest != manifest_hash
            || staged.as_slice() != envelope_bytes
        {
            return Err(OfflineBundleError::SpoolDigestMismatch {
                expected: envelope_digest,
                actual: staged_digest,
            });
        }
        Ok(staged_len)
    })();
    let staged_len = match staged_result {
        Ok(length) => length,
        Err(error) => return Err(discard_after_error(spool, error)),
    };
    let publication = match spool.publish_no_replace() {
        Ok(receipt) => receipt,
        Err(StorageFailure::AlreadyExists) => {
            return Err(discard_after_error(
                spool,
                OfflineBundleError::Storage(StorageFailure::AlreadyExists),
            ))
        }
        Err(failure) => {
            return Err(OfflineBundleError::PublicationIndeterminate {
                stage: "no-replace publish",
                failure,
            });
        }
    };
    if let Err(failure) = spool.sync_parent() {
        return Err(OfflineBundleError::PublicationIndeterminate {
            stage: "parent sync",
            failure,
        });
    }
    let published = read_spool_exact(spool, staged_len, true).map_err(|error| {
        OfflineBundleError::PublicationIndeterminate {
            stage: "published reread",
            failure: match error {
                OfflineBundleError::Storage(failure) => failure,
                _ => StorageFailure::Corrupted,
            },
        }
    })?;
    let (published_digest, published_manifest) = proof_bundle_integrity(&published, profile)
        .map_err(|_| OfflineBundleError::PublicationIndeterminate {
            stage: "published integrity",
            failure: StorageFailure::Corrupted,
        })?;
    if published_digest != envelope_digest
        || published_manifest != manifest_hash
        || published.as_slice() != envelope_bytes
    {
        return Err(OfflineBundleError::PublicationIndeterminate {
            stage: "published reread",
            failure: StorageFailure::Corrupted,
        });
    }
    let capsule_digest = crate::change_proof::decode(envelope_bytes)
        .ok()
        .and_then(|envelope| {
            envelope
                .record(crate::change_proof::RecordKind::Capsule)
                .cloned()
        })
        .and_then(|record| record.bytes(4).map(sha384))
        .ok_or(OfflineBundleError::InvalidInput("missing capsule bytes"))?;
    Ok(ChangeProofExportReceipt {
        byte_len: staged_len,
        envelope_digest,
        capsule_digest,
        manifest_hash,
        publication,
    })
}

#[cfg(test)]
mod tests;
