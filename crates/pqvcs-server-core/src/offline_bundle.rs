//! Streaming local I/O for `pqvcs/capsule/v1` kind-2 offline proof bundles.
//!
//! This module is deliberately limited to local bundle transport. It frames,
//! spools, rereads and publishes the already-specified kind-2 capsule without
//! replacing the independent semantic verifiers that consume its sections. The
//! reader never performs a network fetch and has no network seam at all: every
//! byte is supplied through the caller-owned local byte or spool implementation.
//!
//! Export uses the durable order required for a verified local artifact: write
//! the complete staged bundle, flush its data, independently reread and check
//! the staged bytes, publish with no replacement, synchronize the parent, then
//! independently reread the published object. A failure before publication
//! leaves the target untouched; a publication conflict is reported rather than
//! replacing an older or concurrent export. No ticket, payment or HTTP service
//! is needed for this local export path.

use std::fmt;

use aws_lc_rs::digest;

use crate::capsule::{
    decode_manifest, Manifest, SubjectKind, KIND_PROVENANCE_RECEIPT, MAX_CAPSULE_BYTES,
    SECTION_COUNT, TAG,
};
use crate::config::Profile;
use crate::error::StorageFailure;
use crate::storage::{PublishReceipt, StorageFs, StoragePath};
use crate::strict_heads::STRICT_HEAD_SECTION;
use crate::wire::{WireError, WireErrorKind};

/// Maximum bytes accepted for the capsule manifest. The manifest's fixed
/// fields and its tightly bounded identifier lists are far smaller than this;
/// the ceiling exists so a hostile length cannot force a large allocation.
pub const MAX_CAPSULE_MANIFEST_BYTES: usize = 16_777_216;

/// Maximum total framed section items scanned in one capsule. This is the
/// capsule-level work ceiling corresponding to the proof bundle event ceiling
/// in rule W7; smaller configured budgets win.
pub const MAX_CAPSULE_ITEMS: usize = 65_536;

/// Default chunk size used when streaming spool reads and writes.
pub const DEFAULT_OFFLINE_BUNDLE_CHUNK_BYTES: usize = 65_536;

/// Byte and work limits for streaming capsule I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineBundleBudget {
    /// Maximum encoded capsule length, at most 256 MiB.
    pub max_bytes: usize,
    /// Maximum bytes retained for decoding the manifest.
    pub max_manifest_bytes: usize,
    /// Maximum total number of framed items across all twelve sections.
    pub max_items: usize,
    /// Maximum read or write chunk used by this module.
    pub chunk_bytes: usize,
}

impl Default for OfflineBundleBudget {
    fn default() -> Self {
        Self {
            max_bytes: MAX_CAPSULE_BYTES,
            max_manifest_bytes: MAX_CAPSULE_MANIFEST_BYTES,
            max_items: MAX_CAPSULE_ITEMS,
            chunk_bytes: DEFAULT_OFFLINE_BUNDLE_CHUNK_BYTES,
        }
    }
}

/// Caller-owned random-access bytes for an independent local read.
///
/// Implementations are normally file, block-device, archive-member or memory
/// views. Returning fewer bytes than requested is permitted; the reader loops.
/// Returning success with zero bytes before the declared length is treated as
/// truncation.
pub trait OfflineBundleBytes: fmt::Debug {
    /// Exact readable length in bytes.
    fn byte_len(&mut self) -> Result<u64, StorageFailure>;
    /// Reads up to `buf.len()` bytes at `offset` into `buf`.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure>;
}

/// In-memory implementation of [`OfflineBundleBytes`] useful for tests and for
/// callers that already possess a bounded local buffer.
#[derive(Debug, Clone, Copy)]
pub struct SliceBundleBytes<'a> {
    bytes: &'a [u8],
}

impl<'a> SliceBundleBytes<'a> {
    /// Wraps `bytes` as an independent readable object.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }
}

impl OfflineBundleBytes for SliceBundleBytes<'_> {
    fn byte_len(&mut self) -> Result<u64, StorageFailure> {
        u64::try_from(self.bytes.len()).map_err(|_| StorageFailure::BoundsExceeded)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        let offset = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if offset >= self.bytes.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let available = self.bytes.len().saturating_sub(offset);
        let count = available.min(buf.len());
        let end = offset
            .checked_add(count)
            .ok_or(StorageFailure::BoundsExceeded)?;
        let Some(src) = self.bytes.get(offset..end) else {
            return Err(StorageFailure::OutOfRange);
        };
        let Some(dst) = buf.get_mut(..count) else {
            return Err(StorageFailure::Corrupted);
        };
        dst.copy_from_slice(src);
        Ok(count)
    }
}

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

/// A fallible chunk consumer used by the streaming capsule encoder.
///
/// Implementations must consume the complete supplied chunk or return an
/// error. Partial successful writes are not representable and therefore cannot
/// be mistaken for durable spool progress.
pub trait OfflineBundleChunkSink: fmt::Debug {
    /// Consumes one bounded chunk of encoded bytes.
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure>;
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

/// One input section supplied to the streaming encoder. Items are opaque
/// canonical section payloads produced by the independent proof tasks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineBundleSectionInput<'a> {
    /// Capsule section type, 1 through 12.
    pub kind: u64,
    /// Item payloads in wire order.
    pub items: Vec<&'a [u8]>,
}

/// Complete input for a kind-2 capsule export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineBundleInput<'a> {
    /// Canonical encoded manifest bytes. They are decoded before any output is
    /// written, so malformed inputs never produce a partial export.
    pub manifest_bytes: &'a [u8],
    /// Exactly twelve sections in ascending type order.
    pub sections: Vec<OfflineBundleSectionInput<'a>>,
    /// Verification profile for which the bundle is exported.
    pub profile: Profile,
}

/// Hash and size facts for a successfully encoded capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineBundleEncoding {
    /// Total encoded byte length.
    pub byte_len: u64,
    /// SHA-384 over the complete encoded capsule. This is a transport
    /// integrity digest only, not a trust anchor.
    pub bundle_digest: [u8; 48],
    /// SHA-384 of the exact manifest bytes, also stored in `K(manifestHash)`.
    pub manifest_hash: [u8; 48],
}

/// One framed item location. `offset` is the absolute offset of the first item
/// content byte in the encoded capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineBundleItemLocation {
    /// Capsule section type containing the item.
    pub section: u64,
    /// Zero-based item index inside that section.
    pub index: usize,
    /// Absolute content offset in the encoded capsule.
    pub offset: u64,
    /// Item content length.
    pub len: u64,
}

/// Streaming index of one framed section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineBundleSectionIndex {
    /// Capsule section type.
    pub kind: u64,
    /// Absolute content offset of `B(sectionBody)`.
    pub body_offset: u64,
    /// Exact byte length of the section body.
    pub body_len: u64,
    /// Absolute offset of the item-count content bytes.
    pub item_count_at: u64,
    /// Item locations in wire order.
    pub items: Vec<OfflineBundleItemLocation>,
}

/// A streaming index of an independently read capsule.
///
/// The index retains only the bounded manifest and item locations, not item
/// payloads. Consumers use the locations to read and independently verify the
/// section payloads they need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineCapsuleIndex {
    /// Exact encoded capsule length.
    pub byte_len: u64,
    /// Exact manifest bytes from `B(manifest)`.
    pub manifest_bytes: Vec<u8>,
    /// Decoded manifest.
    pub manifest: Manifest,
    /// Stored and verified `K(SHA-384(manifest))`.
    pub manifest_hash: [u8; 48],
    /// SHA-384 over all encoded bytes. This is local transport integrity only,
    /// not a trust anchor.
    pub bundle_digest: [u8; 48],
    /// Exactly twelve sections in ascending type order.
    pub sections: Vec<OfflineBundleSectionIndex>,
}

impl OfflineCapsuleIndex {
    /// The index of one section type.
    pub fn section(&self, kind: u64) -> Option<&OfflineBundleSectionIndex> {
        self.sections.iter().find(|section| section.kind == kind)
    }

    /// Number of framed items in section 11, the strict-head section.
    pub fn strict_item_count(&self) -> usize {
        self.section(STRICT_HEAD_SECTION)
            .map_or(0, |section| section.items.len())
    }
}

/// Export receipt returned only after the published object has been reread.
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

/// Independently checked view of a canonical outer PCC envelope and its M4
/// kind-2 capsule. Both are retained as caller-supplied local bytes; no store
/// or network lookup is performed. Transport decoding establishes framing and
/// digest integrity only; semantic acceptance belongs to the PCC verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeProofBundleIndex {
    /// Exact encoded outer-envelope length.
    pub byte_len: u64,
    /// SHA-384 of the complete envelope bytes.
    pub envelope_digest: [u8; 48],
    /// Canonically decoded PCC records and verified transport checksum.
    pub envelope: crate::change_proof::ProofEnvelope,
    /// Independently scanned inner capsule and manifest facts.
    pub capsule: OfflineCapsuleIndex,
}

/// Default repository-relative directory for local proof artifacts.
pub const LOCAL_PROOF_ARTIFACT_DIRECTORY: &[u8] = b".sor/proofs";
/// File suffix for a self-contained local change-proof artifact.
pub const LOCAL_PROOF_ARTIFACT_SUFFIX: &[u8] = b".ocp";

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

/// Offline bundle I/O failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfflineBundleError {
    /// Canonical wire framing failed. The nested error retains its exact field
    /// and absolute byte offset.
    Wire(WireError),
    /// The caller-owned local byte or spool implementation failed.
    Storage(StorageFailure),
    /// A byte, allocation or work ceiling was exceeded.
    ResourceLimit {
        /// Bounded resource name.
        resource: &'static str,
        /// Configured or protocol ceiling.
        limit: u64,
        /// Observed or requested amount.
        actual: u64,
    },
    /// The caller supplied structurally inconsistent input before output began.
    InvalidInput(&'static str),
    /// Evidence required for the requested profile is absent. This is never an
    /// affirmative result and is distinct from malformed bytes.
    IncompleteEvidence {
        /// Stable field or predicate name.
        field: &'static str,
        /// Absolute byte offset when the evidence position is known.
        offset: usize,
    },
    /// The staged or published reread did not match the bytes just encoded.
    SpoolDigestMismatch {
        /// Digest produced while encoding.
        expected: [u8; 48],
        /// Digest independently read back.
        actual: [u8; 48],
    },
    /// PCC semantic verification refused the supplied proof.
    Proof(crate::change_proof::PccRefusal),
    /// Publication may have completed, but parent synchronization or the
    /// published reread could not establish a durable, exact artifact.
    PublicationIndeterminate {
        /// Stage that could not be proven.
        stage: &'static str,
        /// Owning storage or integrity failure.
        failure: StorageFailure,
    },
}

impl OfflineBundleError {
    /// Stable machine-readable reason code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Wire(error) => error.kind.code(),
            Self::Storage(failure) => failure.code(),
            Self::ResourceLimit { .. } => "ERR_RESOURCE_LIMIT",
            Self::InvalidInput(_) => "ERR_WIRE_INVALID_VALUE",
            Self::IncompleteEvidence { .. } => "ERR_INCOMPLETE_EVIDENCE",
            Self::SpoolDigestMismatch { .. } => "ERR_STORAGE_CORRUPTED",
            Self::Proof(refusal) => refusal.code.as_str(),
            Self::PublicationIndeterminate { .. } => "ERR_PUBLICATION_INDETERMINATE",
        }
    }

    fn wire(kind: WireErrorKind, field: &'static str, offset: u64) -> Self {
        Self::Wire(WireError {
            kind,
            offset: usize::try_from(offset).unwrap_or(usize::MAX),
            field,
        })
    }

    fn truncated(field: &'static str, offset: u64) -> Self {
        Self::wire(WireErrorKind::Truncated, field, offset)
    }
}

impl fmt::Display for OfflineBundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(error) => error.fmt(f),
            Self::Storage(failure) => failure.fmt(f),
            Self::ResourceLimit {
                resource,
                limit,
                actual,
            } => write!(
                f,
                "ERR_RESOURCE_LIMIT in {resource}: limit {limit}, actual {actual}"
            ),
            Self::InvalidInput(message) => write!(f, "ERR_WIRE_INVALID_VALUE: {message}"),
            Self::IncompleteEvidence { field, offset } => {
                write!(f, "ERR_INCOMPLETE_EVIDENCE in {field} at byte {offset}")
            }
            Self::SpoolDigestMismatch { .. } => {
                f.write_str("ERR_STORAGE_CORRUPTED: spool reread digest mismatch")
            }
            Self::Proof(refusal) => refusal.fmt(f),
            Self::PublicationIndeterminate { stage, failure } => {
                write!(f, "ERR_PUBLICATION_INDETERMINATE at {stage}: {failure}")
            }
        }
    }
}

impl std::error::Error for OfflineBundleError {}

impl From<StorageFailure> for OfflineBundleError {
    fn from(value: StorageFailure) -> Self {
        Self::Storage(value)
    }
}

fn validate_budget(budget: &OfflineBundleBudget) -> Result<(), OfflineBundleError> {
    if budget.max_bytes == 0 || budget.max_bytes > MAX_CAPSULE_BYTES {
        return Err(OfflineBundleError::InvalidInput(
            "invalid capsule byte budget",
        ));
    }
    if budget.max_manifest_bytes == 0 || budget.max_manifest_bytes > MAX_CAPSULE_MANIFEST_BYTES {
        return Err(OfflineBundleError::InvalidInput(
            "invalid capsule manifest budget",
        ));
    }
    if budget.max_items == 0 || budget.max_items > MAX_CAPSULE_ITEMS {
        return Err(OfflineBundleError::InvalidInput(
            "invalid capsule item budget",
        ));
    }
    if budget.chunk_bytes == 0 {
        return Err(OfflineBundleError::InvalidInput("zero capsule chunk size"));
    }
    Ok(())
}

struct SequentialReader<'a, R: OfflineBundleBytes + ?Sized> {
    bytes: &'a mut R,
    object_len: u64,
    pos: u64,
    chunk_bytes: usize,
    digest: digest::Context,
}

impl<'a, R: OfflineBundleBytes + ?Sized> SequentialReader<'a, R> {
    fn new(bytes: &'a mut R, object_len: u64, chunk_bytes: usize) -> Self {
        Self {
            bytes,
            object_len,
            pos: 0,
            chunk_bytes,
            digest: digest::Context::new(&digest::SHA384),
        }
    }

    fn position(&self) -> u64 {
        self.pos
    }

    fn read_exact(
        &mut self,
        out: &mut [u8],
        field: &'static str,
    ) -> Result<(), OfflineBundleError> {
        let mut filled = 0usize;
        while filled < out.len() {
            let start = self.pos;
            if start >= self.object_len {
                return Err(OfflineBundleError::truncated(field, start));
            }
            let remaining =
                usize::try_from(self.object_len.saturating_sub(start)).unwrap_or(usize::MAX);
            let end = filled
                .saturating_add(self.chunk_bytes.min(remaining))
                .min(out.len());
            let Some(slot) = out.get_mut(filled..end) else {
                return Err(OfflineBundleError::Storage(StorageFailure::Corrupted));
            };
            let count = match self.bytes.read_at(start, slot) {
                Ok(count) => count,
                Err(StorageFailure::OutOfRange) => 0,
                Err(failure) => return Err(OfflineBundleError::Storage(failure)),
            };
            if count == 0 || count > slot.len() {
                return Err(if count > slot.len() {
                    OfflineBundleError::Storage(StorageFailure::Corrupted)
                } else {
                    OfflineBundleError::truncated(field, start)
                });
            }
            if let Some(written) = slot.get(..count) {
                self.digest.update(written);
            } else {
                return Err(OfflineBundleError::Storage(StorageFailure::Corrupted));
            }
            self.pos = self
                .pos
                .checked_add(u64::try_from(count).map_err(|_| StorageFailure::BoundsExceeded)?)
                .ok_or(StorageFailure::BoundsExceeded)?;
            filled = filled
                .checked_add(count)
                .ok_or(StorageFailure::BoundsExceeded)?;
        }
        Ok(())
    }

    fn skip_exact(&mut self, len: u64, field: &'static str) -> Result<(), OfflineBundleError> {
        if len == 0 {
            return Ok(());
        }
        let mut remaining = len;
        let mut scratch = vec![0u8; self.chunk_bytes.min(65_536)];
        while remaining > 0 {
            let wanted_u64 = remaining
                .min(u64::try_from(scratch.len()).map_err(|_| StorageFailure::BoundsExceeded)?);
            let wanted = usize::try_from(wanted_u64).map_err(|_| StorageFailure::BoundsExceeded)?;
            let Some(slot) = scratch.get_mut(..wanted) else {
                return Err(OfflineBundleError::Storage(StorageFailure::Corrupted));
            };
            self.read_exact(slot, field)?;
            remaining = remaining
                .checked_sub(wanted_u64)
                .ok_or(StorageFailure::Corrupted)?;
        }
        Ok(())
    }

    fn read_array<const N: usize>(
        &mut self,
        field: &'static str,
    ) -> Result<[u8; N], OfflineBundleError> {
        let mut out = [0u8; N];
        self.read_exact(&mut out, field)?;
        Ok(out)
    }

    fn read_u32(&mut self, field: &'static str) -> Result<u32, OfflineBundleError> {
        Ok(u32::from_be_bytes(self.read_array::<4>(field)?))
    }

    fn read_u64(&mut self, field: &'static str) -> Result<u64, OfflineBundleError> {
        Ok(u64::from_be_bytes(self.read_array::<8>(field)?))
    }

    fn read_fixed_bytes<const N: usize>(
        &mut self,
        field: &'static str,
    ) -> Result<[u8; N], OfflineBundleError> {
        let len_at = self.position();
        let len = self.read_u32(field)?;
        if usize::try_from(len).map_err(|_| StorageFailure::BoundsExceeded)? != N {
            return Err(OfflineBundleError::wire(
                WireErrorKind::Malformed,
                field,
                len_at,
            ));
        }
        self.read_array::<N>(field)
    }

    fn finish(self) -> Result<[u8; 48], OfflineBundleError> {
        if self.pos != self.object_len {
            return Err(OfflineBundleError::wire(
                WireErrorKind::TrailingBytes,
                "trailing",
                self.pos,
            ));
        }
        let digest = self.digest.finish();
        let mut out = [0u8; 48];
        out.copy_from_slice(digest.as_ref());
        Ok(out)
    }
}

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn strict_section_error(
    profile: Profile,
    item_count: usize,
    offset: u64,
) -> Option<OfflineBundleError> {
    match profile {
        Profile::Default if item_count != 0 => Some(OfflineBundleError::wire(
            WireErrorKind::NotEnabled,
            "strictSection",
            offset,
        )),
        Profile::Strict if item_count == 0 => Some(OfflineBundleError::IncompleteEvidence {
            field: "strictSection",
            offset: usize::try_from(offset).unwrap_or(usize::MAX),
        }),
        _ => None,
    }
}

/// Streams one indexed section item from local bytes into `sink` without
/// concatenating the item in memory.
///
/// The caller first obtains `index` with [`read_offline_capsule`]. This helper
/// deliberately rereads only the selected item range; it does not fetch any
/// referenced object and does not treat the capsule index as semantic proof.
pub fn stream_capsule_item<R: OfflineBundleBytes + ?Sized, S: OfflineBundleChunkSink + ?Sized>(
    bytes: &mut R,
    index: &OfflineCapsuleIndex,
    section_kind: u64,
    item_index: usize,
    sink: &mut S,
    chunk_bytes: usize,
) -> Result<OfflineBundleItemLocation, OfflineBundleError> {
    if chunk_bytes == 0 {
        return Err(OfflineBundleError::InvalidInput(
            "zero item read chunk size",
        ));
    }
    let location = index
        .section(section_kind)
        .and_then(|section| section.items.get(item_index))
        .copied()
        .ok_or(OfflineBundleError::InvalidInput("capsule item is absent"))?;
    let end = location
        .offset
        .checked_add(location.len)
        .ok_or(StorageFailure::BoundsExceeded)?;
    if end > index.byte_len {
        return Err(OfflineBundleError::Storage(StorageFailure::Corrupted));
    }
    if location.len == 0 {
        return Ok(location);
    }
    let mut scratch = vec![0u8; chunk_bytes.min(65_536)];
    let mut position = location.offset;
    while position < end {
        let remaining = end.saturating_sub(position);
        let width_u64 = remaining
            .min(u64::try_from(scratch.len()).map_err(|_| StorageFailure::BoundsExceeded)?);
        let width = usize::try_from(width_u64).map_err(|_| StorageFailure::BoundsExceeded)?;
        let Some(buf) = scratch.get_mut(..width) else {
            return Err(OfflineBundleError::Storage(StorageFailure::Corrupted));
        };
        let count = match bytes.read_at(position, buf) {
            Ok(count) => count,
            Err(StorageFailure::OutOfRange) => 0,
            Err(failure) => return Err(OfflineBundleError::Storage(failure)),
        };
        if count == 0 || count > buf.len() {
            return Err(if count > buf.len() {
                OfflineBundleError::Storage(StorageFailure::Corrupted)
            } else {
                OfflineBundleError::truncated("item", position)
            });
        }
        let Some(chunk) = buf.get(..count) else {
            return Err(OfflineBundleError::Storage(StorageFailure::Corrupted));
        };
        sink.write_chunk(chunk)?;
        position = position
            .checked_add(u64::try_from(count).map_err(|_| StorageFailure::BoundsExceeded)?)
            .ok_or(StorageFailure::BoundsExceeded)?;
    }
    Ok(location)
}

/// Independently reads and indexes one local kind-2 capsule without retaining
/// section payload bytes.
///
/// The scan enforces the canonical capsule framing, verifies the stored
/// manifest hash, scans to the final byte, bounds total item work, applies the
/// profile-dependent strict-section rule, and computes a transport digest over
/// every byte read. It performs no network or implicit object fetch.
pub fn read_offline_capsule<R: OfflineBundleBytes + ?Sized>(
    bytes: &mut R,
    profile: Profile,
    budget: &OfflineBundleBudget,
) -> Result<OfflineCapsuleIndex, OfflineBundleError> {
    validate_budget(budget)?;
    let object_len = bytes.byte_len()?;
    if object_len == 0 {
        return Err(OfflineBundleError::truncated("tag", 0));
    }
    let max_len = u64::try_from(budget.max_bytes).map_err(|_| StorageFailure::BoundsExceeded)?;
    if object_len > max_len {
        return Err(OfflineBundleError::ResourceLimit {
            resource: "capsule bytes",
            limit: max_len,
            actual: object_len,
        });
    }
    let mut probe = [0u8; 1];
    match bytes.read_at(object_len, &mut probe) {
        Ok(0) | Err(StorageFailure::OutOfRange) => {}
        Ok(_) => {
            return Err(OfflineBundleError::wire(
                WireErrorKind::TrailingBytes,
                "trailing",
                object_len,
            ));
        }
        Err(failure) => return Err(OfflineBundleError::Storage(failure)),
    }

    let mut r = SequentialReader::new(bytes, object_len, budget.chunk_bytes);
    let tag = r.read_array::<17>("tag")?;
    if tag.as_slice() != TAG {
        return Err(OfflineBundleError::wire(
            WireErrorKind::UnknownRecord,
            "tag",
            0,
        ));
    }
    let kind = r.read_u64("kind")?;
    if kind != KIND_PROVENANCE_RECEIPT {
        return Err(OfflineBundleError::wire(
            WireErrorKind::InvalidValue,
            "kind",
            r.position().saturating_sub(1),
        ));
    }

    let manifest_len_at = r.position();
    let manifest_len_u32 = r.read_u32("manifest")?;
    let manifest_len =
        usize::try_from(manifest_len_u32).map_err(|_| StorageFailure::BoundsExceeded)?;
    let max_manifest =
        u64::try_from(budget.max_manifest_bytes).map_err(|_| StorageFailure::BoundsExceeded)?;
    if u64::from(manifest_len_u32) > max_manifest {
        return Err(OfflineBundleError::ResourceLimit {
            resource: "manifest bytes",
            limit: max_manifest,
            actual: u64::from(manifest_len_u32),
        });
    }
    let remaining = object_len.saturating_sub(r.position());
    if u64::from(manifest_len_u32) > remaining {
        return Err(OfflineBundleError::wire(
            WireErrorKind::Malformed,
            "manifest",
            manifest_len_at,
        ));
    }
    let manifest_content_at = r.position();
    let mut manifest_bytes = vec![0u8; manifest_len];
    r.read_exact(&mut manifest_bytes, "manifest")?;
    let manifest_base = usize::try_from(manifest_content_at).unwrap_or(usize::MAX);
    let manifest =
        decode_manifest(&manifest_bytes, manifest_base).map_err(OfflineBundleError::Wire)?;
    let computed_manifest_hash = sha384(&manifest_bytes);

    let manifest_hash = r.read_fixed_bytes::<48>("manifestHash")?;
    if manifest_hash != computed_manifest_hash {
        return Err(OfflineBundleError::wire(
            WireErrorKind::ScopeMismatch,
            "manifestHash",
            r.position().saturating_sub(48),
        ));
    }

    let section_count_at = r.position();
    let section_count = r.read_u32("sections")?;
    let expected_count =
        u32::try_from(SECTION_COUNT).map_err(|_| StorageFailure::BoundsExceeded)?;
    if section_count != expected_count {
        return Err(OfflineBundleError::wire(
            WireErrorKind::InvalidValue,
            "sections",
            section_count_at,
        ));
    }

    let mut sections = Vec::with_capacity(SECTION_COUNT);
    let mut total_items = 0usize;
    for expected in 1..=SECTION_COUNT {
        let expected_u64 = u64::try_from(expected).map_err(|_| StorageFailure::BoundsExceeded)?;
        let kind = r.read_u64("sectionType")?;
        if kind != expected_u64 {
            return Err(OfflineBundleError::wire(
                WireErrorKind::InvalidValue,
                "sectionType",
                r.position().saturating_sub(1),
            ));
        }

        let body_len_at = r.position();
        let body_len_u32 = r.read_u32("sectionBody")?;
        let body_len = u64::from(body_len_u32);
        if body_len < 4 || body_len > object_len.saturating_sub(r.position()) {
            return Err(OfflineBundleError::wire(
                WireErrorKind::Malformed,
                "sectionBody",
                body_len_at,
            ));
        }
        let body_offset = r.position();
        let item_count_at = r.position();
        let item_count_u32 = r.read_u32("items")?;
        let item_count =
            usize::try_from(item_count_u32).map_err(|_| StorageFailure::BoundsExceeded)?;
        let minimum_item_bytes = u64::from(item_count_u32) * 4;
        if item_count > crate::wire::MAX_LIST_ITEMS
            || minimum_item_bytes > body_len.saturating_sub(4)
        {
            return Err(OfflineBundleError::wire(
                WireErrorKind::Malformed,
                "items",
                item_count_at,
            ));
        }
        total_items = total_items
            .checked_add(item_count)
            .ok_or(StorageFailure::BoundsExceeded)?;
        if total_items > budget.max_items {
            return Err(OfflineBundleError::ResourceLimit {
                resource: "capsule items",
                limit: u64::try_from(budget.max_items)
                    .map_err(|_| StorageFailure::BoundsExceeded)?,
                actual: u64::try_from(total_items).map_err(|_| StorageFailure::BoundsExceeded)?,
            });
        }

        let body_end = body_offset
            .checked_add(body_len)
            .ok_or(StorageFailure::BoundsExceeded)?;
        let mut items = Vec::with_capacity(item_count);
        for index in 0..item_count {
            if r.position()
                .checked_add(4)
                .ok_or(StorageFailure::BoundsExceeded)?
                > body_end
            {
                return Err(OfflineBundleError::wire(
                    WireErrorKind::Malformed,
                    "item",
                    r.position(),
                ));
            }
            let item_len_at = r.position();
            let item_len_u32 = r.read_u32("item")?;
            let item_len = u64::from(item_len_u32);
            let item_content_at = r.position();
            let item_end = item_content_at
                .checked_add(item_len)
                .ok_or(StorageFailure::BoundsExceeded)?;
            if item_end > body_end {
                return Err(OfflineBundleError::wire(
                    WireErrorKind::Malformed,
                    "item",
                    item_len_at,
                ));
            }
            r.skip_exact(item_len, "item")?;
            items.push(OfflineBundleItemLocation {
                section: expected_u64,
                index,
                offset: item_content_at,
                len: item_len,
            });
        }
        if r.position() != body_end {
            return Err(OfflineBundleError::wire(
                WireErrorKind::TrailingBytes,
                "sectionBody",
                r.position(),
            ));
        }
        if expected_u64 == 1 {
            let wanted = match manifest.subject_kind {
                SubjectKind::Land => 1,
                SubjectKind::Artifact => 0,
            };
            if item_count != wanted {
                return Err(OfflineBundleError::wire(
                    WireErrorKind::InvalidValue,
                    "items",
                    item_count_at,
                ));
            }
        }
        sections.push(OfflineBundleSectionIndex {
            kind: expected_u64,
            body_offset,
            body_len,
            item_count_at,
            items,
        });
    }

    let strict_count_at = sections
        .iter()
        .find(|section| section.kind == STRICT_HEAD_SECTION)
        .map(|section| section.item_count_at)
        .unwrap_or(0);
    let strict_items = sections
        .iter()
        .find(|section| section.kind == STRICT_HEAD_SECTION)
        .map_or(0, |section| section.items.len());
    if let Some(error) = strict_section_error(profile, strict_items, strict_count_at) {
        return Err(error);
    }

    let bundle_digest = r.finish()?;
    Ok(OfflineCapsuleIndex {
        byte_len: object_len,
        manifest_bytes,
        manifest,
        manifest_hash,
        bundle_digest,
        sections,
    })
}

fn checked_add(total: u64, add: u64) -> Result<u64, OfflineBundleError> {
    total
        .checked_add(add)
        .ok_or(OfflineBundleError::ResourceLimit {
            resource: "capsule bytes",
            limit: u64::try_from(MAX_CAPSULE_BYTES).unwrap_or(u64::MAX),
            actual: u64::MAX,
        })
}

pub(crate) fn validate_export_input(
    input: &OfflineBundleInput<'_>,
    budget: &OfflineBundleBudget,
) -> Result<(Manifest, u64), OfflineBundleError> {
    validate_budget(budget)?;
    if input.manifest_bytes.is_empty() {
        return Err(OfflineBundleError::wire(
            WireErrorKind::Truncated,
            "manifest",
            0,
        ));
    }
    if input.manifest_bytes.len() > budget.max_manifest_bytes {
        return Err(OfflineBundleError::ResourceLimit {
            resource: "manifest bytes",
            limit: u64::try_from(budget.max_manifest_bytes)
                .map_err(|_| StorageFailure::BoundsExceeded)?,
            actual: u64::try_from(input.manifest_bytes.len())
                .map_err(|_| StorageFailure::BoundsExceeded)?,
        });
    }
    let manifest = decode_manifest(input.manifest_bytes, 0).map_err(OfflineBundleError::Wire)?;
    if input.sections.len() != SECTION_COUNT {
        return Err(OfflineBundleError::InvalidInput(
            "exactly twelve sections are required",
        ));
    }

    let mut total = u64::try_from(TAG.len()).map_err(|_| StorageFailure::BoundsExceeded)?;
    total = checked_add(total, 8)?;
    total = checked_add(total, 4)?;
    total = checked_add(
        total,
        u64::try_from(input.manifest_bytes.len()).map_err(|_| StorageFailure::BoundsExceeded)?,
    )?;
    total = checked_add(total, 4)?;
    total = checked_add(total, 48)?;
    total = checked_add(total, 4)?;

    let mut total_items = 0usize;
    for (position, section) in input.sections.iter().enumerate() {
        let expected = u64::try_from(
            position
                .checked_add(1)
                .ok_or(StorageFailure::BoundsExceeded)?,
        )
        .map_err(|_| StorageFailure::BoundsExceeded)?;
        if section.kind != expected {
            return Err(OfflineBundleError::InvalidInput(
                "sections must be ascending types 1 through 12",
            ));
        }
        if section.items.len() > crate::wire::MAX_LIST_ITEMS {
            return Err(OfflineBundleError::ResourceLimit {
                resource: "section items",
                limit: u64::try_from(crate::wire::MAX_LIST_ITEMS)
                    .map_err(|_| StorageFailure::BoundsExceeded)?,
                actual: u64::try_from(section.items.len())
                    .map_err(|_| StorageFailure::BoundsExceeded)?,
            });
        }
        total_items = total_items
            .checked_add(section.items.len())
            .ok_or(StorageFailure::BoundsExceeded)?;
        if total_items > budget.max_items {
            return Err(OfflineBundleError::ResourceLimit {
                resource: "capsule items",
                limit: u64::try_from(budget.max_items)
                    .map_err(|_| StorageFailure::BoundsExceeded)?,
                actual: u64::try_from(total_items).map_err(|_| StorageFailure::BoundsExceeded)?,
            });
        }

        let mut body_len = 4u64;
        for item in &section.items {
            body_len = checked_add(body_len, 4)?;
            body_len = checked_add(
                body_len,
                u64::try_from(item.len()).map_err(|_| StorageFailure::BoundsExceeded)?,
            )?;
        }
        if body_len > u64::from(u32::MAX) {
            return Err(OfflineBundleError::ResourceLimit {
                resource: "section body bytes",
                limit: u64::from(u32::MAX),
                actual: body_len,
            });
        }
        total = checked_add(total, 8)?;
        total = checked_add(total, 4)?;
        total = checked_add(total, body_len)?;
    }
    if total > u64::try_from(budget.max_bytes).map_err(|_| StorageFailure::BoundsExceeded)? {
        return Err(OfflineBundleError::ResourceLimit {
            resource: "capsule bytes",
            limit: u64::try_from(budget.max_bytes).map_err(|_| StorageFailure::BoundsExceeded)?,
            actual: total,
        });
    }
    let strict_items = input
        .sections
        .iter()
        .find(|section| section.kind == STRICT_HEAD_SECTION)
        .map_or(0, |section| section.items.len());
    if let Some(error) = strict_section_error(input.profile, strict_items, 0) {
        return Err(error);
    }
    let receipt_items = input
        .sections
        .first()
        .map_or(0, |section| section.items.len());
    let wanted_receipt_items = match manifest.subject_kind {
        SubjectKind::Land => 1,
        SubjectKind::Artifact => 0,
    };
    if receipt_items != wanted_receipt_items {
        return Err(OfflineBundleError::InvalidInput(
            "section 1 must carry exactly one land receipt and no artifact receipt",
        ));
    }
    for section in &input.sections {
        for item in &section.items {
            if item.len() > u32::MAX as usize {
                return Err(OfflineBundleError::ResourceLimit {
                    resource: "item bytes",
                    limit: u64::from(u32::MAX),
                    actual: u64::try_from(item.len())
                        .map_err(|_| StorageFailure::BoundsExceeded)?,
                });
            }
        }
    }
    Ok((manifest, total))
}

fn write_encoded<S: OfflineBundleChunkSink + ?Sized>(
    sink: &mut S,
    bytes: &[u8],
    digest: &mut digest::Context,
    written: &mut u64,
) -> Result<(), OfflineBundleError> {
    sink.write_chunk(bytes)?;
    digest.update(bytes);
    *written = checked_add(
        *written,
        u64::try_from(bytes.len()).map_err(|_| StorageFailure::BoundsExceeded)?,
    )?;
    Ok(())
}

fn write_u32<S: OfflineBundleChunkSink + ?Sized>(
    sink: &mut S,
    value: u32,
    digest: &mut digest::Context,
    written: &mut u64,
) -> Result<(), OfflineBundleError> {
    write_encoded(sink, &value.to_be_bytes(), digest, written)
}

fn write_u64<S: OfflineBundleChunkSink + ?Sized>(
    sink: &mut S,
    value: u64,
    digest: &mut digest::Context,
    written: &mut u64,
) -> Result<(), OfflineBundleError> {
    write_encoded(sink, &value.to_be_bytes(), digest, written)
}

/// Streams the canonical kind-2 framing for validated input into `sink`.
///
/// Payload items are copied in bounded chunks and are never concatenated by
/// this module. Validation that can fail is completed before the first output
/// byte, except for errors reported by the sink itself.
pub fn stream_encode_capsule<S: OfflineBundleChunkSink + ?Sized>(
    sink: &mut S,
    input: &OfflineBundleInput<'_>,
    budget: &OfflineBundleBudget,
) -> Result<OfflineBundleEncoding, OfflineBundleError> {
    let (_manifest, total) = validate_export_input(input, budget)?;
    let manifest_hash = sha384(input.manifest_bytes);
    let mut digest = digest::Context::new(&digest::SHA384);
    let mut written = 0u64;

    write_encoded(sink, TAG, &mut digest, &mut written)?;
    write_u64(sink, KIND_PROVENANCE_RECEIPT, &mut digest, &mut written)?;
    write_u32(
        sink,
        u32::try_from(input.manifest_bytes.len()).map_err(|_| StorageFailure::BoundsExceeded)?,
        &mut digest,
        &mut written,
    )?;
    write_encoded(sink, input.manifest_bytes, &mut digest, &mut written)?;
    write_u32(sink, 48, &mut digest, &mut written)?;
    write_encoded(sink, &manifest_hash, &mut digest, &mut written)?;
    write_u32(
        sink,
        u32::try_from(SECTION_COUNT).map_err(|_| StorageFailure::BoundsExceeded)?,
        &mut digest,
        &mut written,
    )?;

    for section in &input.sections {
        write_u64(sink, section.kind, &mut digest, &mut written)?;
        let mut body_len = 4u64;
        for item in &section.items {
            body_len = checked_add(body_len, 4)?;
            body_len = checked_add(
                body_len,
                u64::try_from(item.len()).map_err(|_| StorageFailure::BoundsExceeded)?,
            )?;
        }
        write_u32(
            sink,
            u32::try_from(body_len).map_err(|_| StorageFailure::BoundsExceeded)?,
            &mut digest,
            &mut written,
        )?;
        write_u32(
            sink,
            u32::try_from(section.items.len()).map_err(|_| StorageFailure::BoundsExceeded)?,
            &mut digest,
            &mut written,
        )?;
        for item in &section.items {
            write_u32(
                sink,
                u32::try_from(item.len()).map_err(|_| StorageFailure::BoundsExceeded)?,
                &mut digest,
                &mut written,
            )?;
            let mut offset = 0usize;
            while offset < item.len() {
                let remaining = item.len().saturating_sub(offset);
                let width = remaining.min(budget.chunk_bytes);
                let end = offset
                    .checked_add(width)
                    .ok_or(StorageFailure::BoundsExceeded)?;
                let Some(chunk) = item.get(offset..end) else {
                    return Err(OfflineBundleError::Storage(StorageFailure::Corrupted));
                };
                write_encoded(sink, chunk, &mut digest, &mut written)?;
                offset = end;
            }
        }
    }
    if written != total {
        return Err(OfflineBundleError::Storage(StorageFailure::Corrupted));
    }
    let digest = digest.finish();
    let mut bundle_digest = [0u8; 48];
    bundle_digest.copy_from_slice(digest.as_ref());
    Ok(OfflineBundleEncoding {
        byte_len: written,
        bundle_digest,
        manifest_hash,
    })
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

struct ValidatedProofBundle {
    envelope: crate::change_proof::ProofEnvelope,
    envelope_digest: [u8; 48],
    capsule_digest: [u8; 48],
    manifest_hash: [u8; 48],
}

fn validate_decoded_proof_bundle(
    envelope_bytes: &[u8],
    envelope: crate::change_proof::ProofEnvelope,
    profile: Profile,
) -> Result<ValidatedProofBundle, OfflineBundleError> {
    if profile != Profile::Strict {
        return Err(OfflineBundleError::InvalidInput(
            "M5 proof bundles require the strict profile",
        ));
    }
    let accepted = match crate::change_proof::evaluate_decoded(&envelope, None, None) {
        crate::change_proof::ProofVerdict::Accepted(accepted) => accepted,
        crate::change_proof::ProofVerdict::Refused(refusal) => {
            return Err(OfflineBundleError::Proof(refusal));
        }
        crate::change_proof::ProofVerdict::Incomplete(_) => {
            return Err(OfflineBundleError::IncompleteEvidence {
                field: "proof.result",
                offset: 0,
            });
        }
    };
    let capsule_record = envelope
        .record(crate::change_proof::RecordKind::Capsule)
        .ok_or(OfflineBundleError::InvalidInput("missing capsule record"))?;
    let capsule_bytes = capsule_record
        .bytes(4)
        .ok_or(OfflineBundleError::InvalidInput("missing capsule bytes"))?;
    let mut capsule_source = SliceBundleBytes::new(capsule_bytes);
    let capsule = read_offline_capsule(
        &mut capsule_source,
        profile,
        &OfflineBundleBudget::default(),
    )?;
    let result = envelope
        .record(crate::change_proof::RecordKind::Result)
        .ok_or(OfflineBundleError::InvalidInput("missing result record"))?;
    if capsule_record.bytes(3) != Some(capsule.manifest_hash.as_slice())
        || capsule_record.bytes(5) != Some(capsule.bundle_digest.as_slice())
        || capsule_record.uint(1) != Some(KIND_PROVENANCE_RECEIPT)
        || capsule_record.bytes(2) != Some(capsule.manifest_bytes.as_slice())
        || capsule_record.bytes(6) != Some(crate::change_proof::STRICT_PROFILE)
        || result.bytes(6) != Some(envelope.transport_digest.as_slice())
        || result.bytes(14) != Some(capsule.bundle_digest.as_slice())
    {
        return Err(OfflineBundleError::InvalidInput(
            "capsule integrity binding mismatch",
        ));
    }
    Ok(ValidatedProofBundle {
        envelope,
        envelope_digest: sha384(envelope_bytes),
        capsule_digest: accepted.digests.capsule,
        manifest_hash: capsule.manifest_hash,
    })
}

fn validate_proof_bundle(
    envelope_bytes: &[u8],
    profile: Profile,
) -> Result<ValidatedProofBundle, OfflineBundleError> {
    if profile != Profile::Strict {
        return Err(OfflineBundleError::InvalidInput(
            "M5 proof bundles require the strict profile",
        ));
    }
    let envelope = crate::change_proof::decode(envelope_bytes)
        .map_err(|_| OfflineBundleError::InvalidInput("invalid change-proof envelope"))?;
    validate_decoded_proof_bundle(envelope_bytes, envelope, profile)
}

fn verify_durable_acceptance(
    envelope: &crate::change_proof::ProofEnvelope,
    durable_acceptance: &crate::durable_acceptance::CapturedDurableAcceptance,
) -> Result<(), OfflineBundleError> {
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
    Ok(())
}

fn artifact_hex(bytes: &[u8]) -> String {
    fn digit(nibble: u8) -> char {
        let byte = if nibble < 10 {
            b'0'.saturating_add(nibble)
        } else {
            b'a'.saturating_add(nibble.saturating_sub(10))
        };
        char::from(byte)
    }
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(digit(byte >> 4));
        out.push(digit(byte & 0x0f));
    }
    out
}

fn prepare_local_proof_artifact_with_bundle(
    envelope_bytes: &[u8],
    attempt: u64,
) -> Result<(LocalProofArtifact, ValidatedProofBundle), OfflineBundleError> {
    let validated = validate_proof_bundle(envelope_bytes, Profile::Strict)?;
    let proof_digest = validated.envelope_digest;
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
        hex,
        attempt
    );
    let target_path = StoragePath::parse(target_bytes.as_bytes())
        .map_err(|_| OfflineBundleError::InvalidInput("invalid proof artifact target"))?;
    let temporary_path = StoragePath::parse(temporary_bytes.as_bytes())
        .map_err(|_| OfflineBundleError::InvalidInput("invalid proof artifact temporary"))?;
    let artifact = LocalProofArtifact {
        proof_id: proof_digest,
        proof_digest,
        capsule_digest: validated.capsule_digest,
        target_path,
        temporary_path,
    };
    Ok((artifact, validated))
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
    Ok(prepare_local_proof_artifact_with_bundle(envelope_bytes, attempt)?.0)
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
    let (artifact, validated) =
        match prepare_local_proof_artifact_with_bundle(envelope_bytes, attempt) {
            Ok(prepared) => prepared,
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
    if let Err(error) = verify_durable_acceptance(&validated.envelope, durable_acceptance) {
        let _ = spool.discard_staged();
        return Err(error);
    }
    let export = match export_validated_change_proof_bundle(spool, envelope_bytes, &validated) {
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

/// Reads and checks a complete M5 proof bundle from explicit caller-owned
/// bytes. The PCC envelope is checked first, then its exact inner capsule is
/// independently scanned. No store or network lookup is performed. Successful
/// decoding is not an acceptance verdict: callers must run the independent PCC
/// verifier with explicit read-only evidence. The item budget also bounds outer
/// decoding work (fields and list items), independently of inner section items.
pub fn read_change_proof_bundle<R: OfflineBundleBytes + ?Sized>(
    bytes: &mut R,
    budget: &OfflineBundleBudget,
) -> Result<ChangeProofBundleIndex, OfflineBundleError> {
    validate_budget(budget)?;
    let byte_len = bytes.byte_len()?;
    if byte_len > crate::change_proof::PCC_MAX_BYTES as u64
        || byte_len > u64::try_from(budget.max_bytes).map_err(|_| StorageFailure::BoundsExceeded)?
    {
        return Err(OfflineBundleError::ResourceLimit {
            resource: "change-proof bytes",
            limit: u64::try_from(budget.max_bytes).map_err(|_| StorageFailure::BoundsExceeded)?,
            actual: byte_len,
        });
    }
    let length = usize::try_from(byte_len).map_err(|_| StorageFailure::BoundsExceeded)?;
    let mut envelope_bytes = vec![0; length];
    let mut offset = 0usize;
    while offset < length {
        let end = offset.saturating_add(budget.chunk_bytes).min(length);
        let slot = envelope_bytes
            .get_mut(offset..end)
            .ok_or(StorageFailure::Corrupted)?;
        let read = bytes.read_at(
            u64::try_from(offset).map_err(|_| StorageFailure::BoundsExceeded)?,
            slot,
        );
        let count = match read {
            Ok(0) | Err(StorageFailure::OutOfRange) => {
                return Err(OfflineBundleError::Proof(
                    crate::change_proof::PccRefusal::at_offset(
                        crate::change_proof::RefusalCode::PccTruncated,
                        "envelope.bytes",
                        offset,
                    ),
                ));
            }
            Ok(count) => count,
            Err(failure) => return Err(OfflineBundleError::Storage(failure)),
        };
        if count > slot.len() {
            return Err(OfflineBundleError::Storage(StorageFailure::Corrupted));
        }
        offset = offset
            .checked_add(count)
            .ok_or(StorageFailure::BoundsExceeded)?;
    }
    let envelope = crate::change_proof::decode_with_work_limit(&envelope_bytes, budget.max_items)
        .map_err(OfflineBundleError::Proof)?;
    let capsule_record = envelope
        .record(crate::change_proof::RecordKind::Capsule)
        .ok_or(OfflineBundleError::InvalidInput("missing capsule record"))?;
    let capsule_bytes = capsule_record
        .bytes(4)
        .ok_or(OfflineBundleError::InvalidInput("missing capsule bytes"))?;
    let mut capsule_source = SliceBundleBytes::new(capsule_bytes);
    let capsule = read_offline_capsule(&mut capsule_source, Profile::Strict, budget)?;
    let result = envelope.record(crate::change_proof::RecordKind::Result);
    for (matches, field) in [
        (
            capsule_record.uint(1) == Some(KIND_PROVENANCE_RECEIPT),
            "capsule.kind",
        ),
        (
            capsule_record.bytes(2) == Some(capsule.manifest_bytes.as_slice()),
            "capsule.manifestBytes",
        ),
        (
            capsule_record.bytes(3) == Some(capsule.manifest_hash.as_slice()),
            "capsule.manifestHash",
        ),
        (
            capsule_record.bytes(5) == Some(capsule.bundle_digest.as_slice()),
            "capsule.capsuleDigest",
        ),
        (
            capsule_record.bytes(6) == Some(crate::change_proof::STRICT_PROFILE),
            "capsule.requestedProfile",
        ),
        (
            result.and_then(|record| record.bytes(6))
                == crate::change_proof::projected_envelope_digest(&envelope)
                    .ok()
                    .as_ref()
                    .map(|digest| digest.as_slice()),
            "result.digests.changeProofEnvelopeDigest",
        ),
        (
            result.and_then(|record| record.bytes(14)) == Some(capsule.bundle_digest.as_slice()),
            "result.digests.capsuleDigest",
        ),
    ] {
        if !matches {
            return Err(OfflineBundleError::Proof(
                crate::change_proof::PccRefusal::new(
                    crate::change_proof::RefusalCode::PccCapsuleMismatch,
                    field,
                ),
            ));
        }
    }
    // byte_len comes from the caller's local-byte adapter. Probe one byte
    // past it so a stale or dishonest length cannot hide trailing bytes.
    let mut probe = [0u8; 1];
    match bytes.read_at(byte_len, &mut probe) {
        Ok(0) | Err(StorageFailure::OutOfRange) => {}
        Ok(_) => {
            return Err(OfflineBundleError::Proof(
                crate::change_proof::PccRefusal::new(
                    crate::change_proof::RefusalCode::PccTrailingBytes,
                    "envelope.trailingBytes",
                ),
            ));
        }
        Err(failure) => return Err(OfflineBundleError::Storage(failure)),
    }
    Ok(ChangeProofBundleIndex {
        byte_len,
        envelope_digest: sha384(&envelope_bytes),
        envelope,
        capsule,
    })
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

fn export_validated_change_proof_bundle<S: OfflineBundleExportSpool + ?Sized>(
    spool: &mut S,
    envelope_bytes: &[u8],
    validated: &ValidatedProofBundle,
) -> Result<ChangeProofExportReceipt, OfflineBundleError> {
    let envelope_digest = validated.envelope_digest;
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
        if staged.as_slice() != envelope_bytes {
            return Err(OfflineBundleError::SpoolDigestMismatch {
                expected: envelope_digest,
                actual: sha384(&staged),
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
    if published.as_slice() != envelope_bytes {
        return Err(OfflineBundleError::PublicationIndeterminate {
            stage: "published reread",
            failure: StorageFailure::Corrupted,
        });
    }
    Ok(ChangeProofExportReceipt {
        byte_len: staged_len,
        envelope_digest,
        capsule_digest: validated.capsule_digest,
        manifest_hash: validated.manifest_hash,
        publication,
    })
}

/// Publishes a canonical PCC envelope that embeds and binds a complete M4
/// kind-2 capsule. The wrapper applies the same durability sequence as the M4
/// exporter, validating the PCC framing and capsule bindings once before
/// staging and verifying exact byte equality on every staged and published
/// reread.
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
    verify_durable_acceptance(&envelope, durable_acceptance)?;
    let validated = validate_decoded_proof_bundle(envelope_bytes, envelope, profile)?;
    export_validated_change_proof_bundle(spool, envelope_bytes, &validated)
}

#[cfg(test)]
mod tests;
