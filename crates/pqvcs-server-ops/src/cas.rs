//! Durable content-addressed immutable objects.
//!
//! The store stages bytes under a nonce-named temporary object in the same
//! `cas/` directory, publishes the final digest-named object with a no-replace
//! comparison, re-reads and verifies the winning object, and synchronizes the
//! parent directory before returning a [`CasReference`]. A returned reference
//! is therefore the only value a caller may record as a durable reference.
//!
//! [`StorageFs`] deliberately has no delete operation. Temporary objects whose
//! publication loses a race or whose operation crashes remain unreferenced
//! `cas/tmp-*` artifacts. They are never authority and must never be served as
//! digest objects; an exclusive recovery process outside this sans-I/O core may
//! reclaim them according to the host's durability policy.

use std::error::Error;
use std::fmt;

use pqvcs_server_error::error::{
    BackendError, BackendErrorKind, DomainError, ErrorClass, RefusalReason, StorageFailure,
};
use pqvcs_server_foundation::id::{hex_lower, Digest48};
use pqvcs_server_foundation::storage::{
    PublishMode, StorageFs, StoragePath, DEFAULT_MAX_OBJECT_BYTES,
};

/// Length of a caller-supplied CAS staging nonce in bytes.
pub const CAS_NONCE_LEN: usize = 16;
/// Default maximum bytes read or written for one CAS object.
pub const DEFAULT_CAS_MAX_OBJECT_BYTES: usize = DEFAULT_MAX_OBJECT_BYTES;
/// Default maximum bytes requested in one read while re-verifying an object.
pub const DEFAULT_CAS_READ_CHUNK_BYTES: usize = DEFAULT_CAS_MAX_OBJECT_BYTES;
/// Initial probe chunk size for `CasStore::get` before escalating to `read_chunk_bytes`.
const CAS_GET_INITIAL_PROBE_BYTES: usize = 64 * 1024;

/// Hashing boundary injected by the caller.
///
/// The core deliberately contains no cryptographic hash implementation. A
/// production implementation must use the approved domain-separated hash for
/// the objects being stored; deterministic simulations may use explicitly
/// non-cryptographic test implementations.
pub trait ObjectHasher {
    /// Returns the 48-byte digest of `bytes`.
    fn digest(&self, bytes: &[u8]) -> Digest48;
}

impl<F> ObjectHasher for F
where
    F: Fn(&[u8]) -> Digest48,
{
    fn digest(&self, bytes: &[u8]) -> Digest48 {
        self(bytes)
    }
}

/// A caller-supplied unique nonce naming one staging attempt.
///
/// The nonce is fixed-width and hexadecimal-encoded, so it cannot introduce
/// path separators, traversal or host-specific encoding behavior. Callers must
/// not reuse one nonce for different object bytes. Reusing it for an exact
/// retry of the same bytes is safe: the existing staged bytes are re-read and
/// verified before publication resumes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CasNonce([u8; CAS_NONCE_LEN]);

impl CasNonce {
    /// Length in bytes.
    pub const LEN: usize = CAS_NONCE_LEN;

    /// Wraps exactly the fixed-width nonce bytes.
    pub const fn from_array(bytes: [u8; CAS_NONCE_LEN]) -> Self {
        Self(bytes)
    }

    /// Wraps a slice only when it has exactly the fixed width.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DomainError> {
        if bytes.len() != Self::LEN {
            return Err(DomainError::refused(RefusalReason::MalformedInput));
        }
        let mut out = [0u8; CAS_NONCE_LEN];
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Deterministically constructs a nonce from a small integer. This is
    /// useful for tests and simulations; production callers choose unique
    /// nonces from their approved randomness or allocation scheme.
    pub const fn from_u64(value: u64) -> Self {
        Self((value as u128).to_be_bytes())
    }

    /// Borrows the nonce bytes.
    pub const fn as_bytes(&self) -> &[u8; CAS_NONCE_LEN] {
        &self.0
    }

    /// Lowercase hexadecimal form used in the staging object name.
    pub fn hex(self) -> String {
        hex_lower(&self.0)
    }
}

impl fmt::Debug for CasNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CasNonce({})", self.hex())
    }
}

/// Bounded object and read sizes enforced by the CAS layer itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CasLimits {
    max_object_bytes: usize,
    read_chunk_bytes: usize,
}

impl CasLimits {
    /// Constructs nonzero limits. The read chunk must not exceed the object
    /// limit, keeping every verification read both bounded and useful.
    pub fn new(max_object_bytes: usize, read_chunk_bytes: usize) -> Result<Self, DomainError> {
        if max_object_bytes == 0 || read_chunk_bytes == 0 || read_chunk_bytes > max_object_bytes {
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        } else {
            Ok(Self {
                max_object_bytes,
                read_chunk_bytes,
            })
        }
    }

    /// Conservative interface defaults. Production deployments still need an
    /// operation-specific sizing decision outside this type.
    pub fn interface_default() -> Self {
        Self {
            max_object_bytes: DEFAULT_CAS_MAX_OBJECT_BYTES,
            read_chunk_bytes: DEFAULT_CAS_READ_CHUNK_BYTES,
        }
    }

    /// Maximum bytes accepted for one object.
    pub const fn max_object_bytes(self) -> usize {
        self.max_object_bytes
    }

    /// Maximum bytes requested in one verification read.
    pub const fn read_chunk_bytes(self) -> usize {
        self.read_chunk_bytes
    }
}

impl Default for CasLimits {
    fn default() -> Self {
        Self::interface_default()
    }
}

/// Deterministic errors returned by the durable CAS layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CasError {
    /// The underlying storage operation failed.
    Storage(StorageFailure),
    /// A configured CAS byte bound would be exceeded.
    BoundsExceeded,
    /// The caller's staging nonce already names different bytes.
    StagingConflict,
    /// The object at the digest path does not have the required digest or, for
    /// a publication race, is not byte-identical to the bytes being published.
    /// The winner is left untouched and is never replaced or deleted by CAS.
    /// Callers must treat this as integrity evidence for their FailStop and
    /// exclusive-recovery boundary, not as a transient retry error.
    CorruptWinner,
    /// An internal construction invariant failed. This is not a host error
    /// string and carries no operating-system detail.
    Internal,
}

impl CasError {
    /// Stable machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Storage(failure) => failure.code(),
            Self::BoundsExceeded => "ERR_CAS_BOUNDS_EXCEEDED",
            Self::StagingConflict => "ERR_CAS_STAGING_CONFLICT",
            Self::CorruptWinner => "ERR_CAS_CORRUPT_WINNER",
            Self::Internal => "ERR_INTERNAL",
        }
    }

    /// The broad canonical error class.
    pub fn class(self) -> ErrorClass {
        match self {
            Self::Storage(failure) => failure.class(),
            Self::BoundsExceeded => ErrorClass::ResourceExhausted,
            Self::StagingConflict => ErrorClass::Conflict,
            Self::CorruptWinner => ErrorClass::Storage,
            Self::Internal => ErrorClass::Internal,
        }
    }
}

impl fmt::Display for CasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl Error for CasError {}

impl From<StorageFailure> for CasError {
    fn from(value: StorageFailure) -> Self {
        Self::Storage(value)
    }
}

/// Proof-shaped handle for an object whose bytes passed verification and whose
/// parent directory completed synchronization.
///
/// The fields are private and only this module constructs the type. Higher
/// layers must not manufacture their own durable reference from a pathname or
/// a successful publish alone: publication before parent synchronization is
/// `PublishedUnconfirmed`, not `Committed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasReference {
    digest: Digest48,
    path: StoragePath,
    len: u64,
}

impl CasReference {
    fn new(digest: Digest48, path: StoragePath, len: u64) -> Self {
        Self { digest, path, len }
    }

    /// Digest naming the immutable object.
    pub const fn digest(&self) -> Digest48 {
        self.digest
    }

    /// Storage path of the authoritative object.
    pub const fn path(&self) -> &StoragePath {
        &self.path
    }

    /// Exact byte length verified before commitment.
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// Whether the verified object is empty.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

fn protocol_violation() -> CasError {
    CasError::Storage(StorageFailure::Backend(BackendError::new(
        BackendErrorKind::ProtocolViolation,
    )))
}

fn parse_cas_path(encoded: &str) -> Result<StoragePath, CasError> {
    StoragePath::parse(encoded.as_bytes()).map_err(|_| CasError::Internal)
}

fn object_path(digest: Digest48) -> Result<StoragePath, CasError> {
    let mut encoded = String::from("cas/");
    encoded.push_str(&digest.hex());
    parse_cas_path(&encoded)
}

fn staging_path(nonce: CasNonce) -> Result<StoragePath, CasError> {
    let mut encoded = String::from("cas/tmp-");
    encoded.push_str(&nonce.hex());
    parse_cas_path(&encoded)
}

/// A durable immutable object store over a [`StorageFs`] adapter.
///
/// `CasStore` owns neither a clock nor randomness. The caller injects both the
/// hasher and each staging nonce, keeping tests deterministic and making nonce
/// provenance explicit.
#[derive(Debug, Clone)]
pub struct CasStore<S, H> {
    storage: S,
    hasher: H,
    limits: CasLimits,
}

impl<S, H> CasStore<S, H> {
    /// Creates a store with conservative interface-default limits.
    pub fn new(storage: S, hasher: H) -> Self {
        Self::with_limits(storage, hasher, CasLimits::interface_default())
    }

    /// Creates a store with explicit validated limits.
    pub const fn with_limits(storage: S, hasher: H, limits: CasLimits) -> Self {
        Self {
            storage,
            hasher,
            limits,
        }
    }

    /// The configured limits.
    pub const fn limits(&self) -> CasLimits {
        self.limits
    }

    /// Borrows the storage adapter.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Mutably borrows the storage adapter.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Borrows the object hasher.
    pub const fn hasher(&self) -> &H {
        &self.hasher
    }
}

impl<S, H> CasStore<S, H>
where
    S: StorageFs,
    H: ObjectHasher,
{
    fn read_object_with_chunks(
        &mut self,
        path: &StoragePath,
        chunk_bytes: usize,
        initial_chunk_bytes: Option<usize>,
    ) -> Result<Vec<u8>, CasError> {
        use pqvcs_server_foundation::storage::{
            read_bounded_object, BoundedReadError, BoundedReadOptions,
        };
        let mut options =
            BoundedReadOptions::new(chunk_bytes, Some(self.limits.max_object_bytes()));
        options.initial_chunk_bytes = initial_chunk_bytes;
        options.clamp_to_adapter_max = true;
        options.stop_on_short_read = true;
        match read_bounded_object(&mut self.storage, path, options) {
            Ok(output) => Ok(output.bytes),
            Err(BoundedReadError::NotFoundAtStart | BoundedReadError::NotFoundMidRead) => {
                Err(CasError::Storage(StorageFailure::NotFound))
            }
            Err(
                BoundedReadError::ZeroReadBound
                | BoundedReadError::SizeLimitExceeded { .. }
                | BoundedReadError::OffsetOverflow { .. },
            ) => Err(CasError::BoundsExceeded),
            Err(BoundedReadError::ProtocolCountViolation { .. }) => Err(protocol_violation()),
            Err(BoundedReadError::Storage(error)) => Err(CasError::Storage(error)),
        }
    }

    fn verify_chunk_bytes(&self, expected_len: usize) -> usize {
        expected_len
            .saturating_add(1)
            .min(self.limits.read_chunk_bytes())
    }

    fn ensure_staged(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), CasError> {
        match self.storage.create_exclusive(path, bytes) {
            Ok(()) => Ok(()),
            Err(StorageFailure::AlreadyExists) => {
                let verify_chunk = self.verify_chunk_bytes(bytes.len());
                let staged = self.read_object_with_chunks(path, verify_chunk, None)?;
                if staged == bytes {
                    Ok(())
                } else {
                    Err(CasError::StagingConflict)
                }
            }
            Err(failure) => Err(CasError::Storage(failure)),
        }
    }

    /// Stores immutable `bytes` and returns their durable reference.
    ///
    /// The order is strict: digest, bounded exclusive staging, no-replace
    /// publication, complete bounded re-read, byte and digest verification of
    /// the winner, then parent-directory synchronization. `AlreadyExists` from
    /// publication is the dedup or lost-race path and still performs the same
    /// winner verification and parent synchronization. If the winner is not
    /// byte-identical or does not hash to the expected digest, the operation
    /// fails closed with [`CasError::CorruptWinner`] and does not replace or
    /// delete that rival object.
    ///
    /// A failure before or during synchronization returns no reference. A later
    /// exact retry may use the same nonce; the pre-existing staged bytes are
    /// verified and publication resumes. A fresh nonce also converges, while
    /// the older `cas/tmp-*` object remains unreferenced because [`StorageFs`]
    /// intentionally offers no deletion primitive.
    pub fn put(&mut self, bytes: &[u8], nonce: CasNonce) -> Result<CasReference, CasError> {
        if bytes.len() > self.limits.max_object_bytes() {
            return Err(CasError::BoundsExceeded);
        }
        let digest = self.hasher.digest(bytes);
        let object_path = object_path(digest)?;
        let staging_path = staging_path(nonce)?;
        let parent = object_path.parent();

        self.ensure_staged(&staging_path, bytes)?;
        match self
            .storage
            .publish(&object_path, bytes, PublishMode::NoReplace)
        {
            Ok(_) | Err(StorageFailure::AlreadyExists) => {}
            Err(failure) => return Err(CasError::Storage(failure)),
        }

        let verify_chunk = self.verify_chunk_bytes(bytes.len());
        let winner = self.read_object_with_chunks(&object_path, verify_chunk, None)?;
        if winner != bytes {
            return Err(CasError::CorruptWinner);
        }
        self.storage.sync_dir(&parent).map_err(CasError::Storage)?;
        let len = u64::try_from(bytes.len()).map_err(|_| CasError::BoundsExceeded)?;
        Ok(CasReference::new(digest, object_path, len))
    }

    /// Reads the object named by `digest` and re-verifies it before returning
    /// the bytes. A missing object remains a storage [`StorageFailure::NotFound`];
    /// present bytes with the wrong digest fail closed as [`CasError::CorruptWinner`].
    pub fn get(&mut self, digest: Digest48) -> Result<Vec<u8>, CasError> {
        let path = object_path(digest)?;
        let max_chunk = self.limits.read_chunk_bytes();
        let initial_chunk = CAS_GET_INITIAL_PROBE_BYTES.min(max_chunk);
        let bytes = self.read_object_with_chunks(&path, max_chunk, Some(initial_chunk))?;
        if self.hasher.digest(&bytes) == digest {
            Ok(bytes)
        } else {
            Err(CasError::CorruptWinner)
        }
    }
}
