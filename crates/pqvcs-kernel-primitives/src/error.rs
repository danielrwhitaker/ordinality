//! Typed errors for primitive kernel operations (Requirement 14.1).
//!
//! Error values never carry private key material (Requirement 14.3). Byte
//! strings taken from untrusted input are shown escaped and truncated, so a
//! hostile input can't flood a log line or inject control characters.

use crate::crypto::{KeyId, Profile, SigAlgorithm};
use crate::delegation::KeyState;

/// Maximum number of untrusted bytes shown in an error message.
const SHOW_LIMIT: usize = 64;

/// Renders untrusted bytes for an error message: ASCII-escaped and truncated.
#[doc(hidden)]
pub fn show(bytes: &[u8]) -> String {
    let shown = bytes.get(..SHOW_LIMIT).unwrap_or(bytes);
    let mut s = shown.escape_ascii().to_string();
    if bytes.len() > SHOW_LIMIT {
        s.push_str("...");
    }
    s
}

/// Errors from decoding canonical bytes (Requirement 1).
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Bytes remain after a complete record (Requirement 1.7).
    #[error("trailing bytes after a complete record")]
    TrailingBytes,
    /// The input ended before a complete record (Requirement 1.8).
    #[error("input truncated before a complete record")]
    Truncated,
    /// The domain tag names a record type or version the kernel does not define (Requirement 1.9).
    #[error("unknown record type or version: \"{}\"", show(.tag))]
    UnknownRecord {
        /// The tag bytes read from the input, without the terminating zero byte.
        tag: Vec<u8>,
    },
    /// A byte-string length prefix exceeds the remaining input (Requirement 1.10).
    #[error("length prefix exceeds remaining input")]
    LengthExceedsInput,
    /// A list count prefix exceeds what the remaining input could hold (Requirement 1.10).
    #[error("count prefix exceeds remaining input")]
    CountExceedsInput,
    /// A field decoded structurally but holds a value the format does not allow.
    #[error("invalid value in field {field}")]
    InvalidValue {
        /// Name of the offending field.
        field: &'static str,
    },
}

/// Signature verification failures (Requirements 6, 7).
///
/// The variant names the failing half for debugging. Callers must treat every
/// variant as a single failure: one passing half is never partial success.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum SigError {
    /// The signature or public key bytes are not well formed.
    #[error("malformed signature or key")]
    Malformed,
    /// The signature's algorithm differs from the one the payload declares.
    #[error("signature algorithm does not match the declared algorithm")]
    AlgorithmMismatch,
    /// The Key_IDs the payload declares do not match the supplied public key.
    #[error("declared key IDs do not match the public key")]
    KeyIdMismatch,
    /// The ML-DSA-87 half of a composite signature failed.
    #[error("ML-DSA-87 component signature failed")]
    MlDsaFailed,
    /// The ECDSA P-384 half of a composite signature failed.
    #[error("ECDSA P-384 component signature failed")]
    EcdsaFailed,
    /// A Strict_Profile (ML-DSA-87 only) signature failed.
    #[error("strict ML-DSA-87 signature failed")]
    StrictFailed,
}

/// Merkle proof verification and generation failures (Requirement 10).
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ProofError {
    /// The leaf index is not inside the tree.
    #[error("leaf index {index} is outside a tree of size {size}")]
    IndexOutOfRange {
        /// Requested leaf index.
        index: u64,
        /// Tree size.
        size: u64,
    },
    /// The tree sizes are not valid for the requested proof.
    #[error("invalid tree sizes: {old} to {new}")]
    InvalidSizes {
        /// Smaller (or claimed smaller) size.
        old: u64,
        /// Larger (or claimed larger) size.
        new: u64,
    },
    /// The proof has the wrong number of hashes for the sizes given.
    #[error("proof has the wrong length")]
    WrongLength,
    /// A hash in the proof or a supplied root has the wrong length for the algorithm.
    #[error("hash has the wrong length for the algorithm")]
    HashLength,
    /// The recomputed root does not equal the expected root.
    #[error("recomputed root does not match")]
    RootMismatch,
}

/// Delegation check failures (Requirement 11).
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum DelegationError {
    /// No scope in the delegation covers the action.
    #[error("delegation does not cover the action: {reason}")]
    NotCovered {
        /// Which part of the coverage check failed.
        reason: &'static str,
    },
    /// The server time is outside the not-before and expiry times.
    #[error("server time is outside the delegation window")]
    OutsideWindow,
    /// The delegation lasts more than 7 days (Requirement 11.8).
    #[error("delegation lasts longer than 7 days")]
    TooLong,
    /// The delegation was not signed by the delegator's device key.
    #[error("delegation signature is not from the delegator's device key")]
    BadSignature,
    /// The action names a delegation that was not supplied.
    #[error("delegation record is missing")]
    Missing,
}

/// Why an artifact did not verify (signing on-ramp Requirements 7.4, 9.8,
/// 9.10 to 9.12, 11.4). Each failure has one typed reason.
#[derive(thiserror::Error, Debug)]
pub enum ArtifactError {
    /// No Key_ID was pinned (Requirement 9.10).
    #[error("no Key_ID is pinned")]
    NoPins,
    /// The Signature_File is larger than 64 KiB (Requirement 7.4).
    #[error("signature file is larger than 64 KiB")]
    TooLarge,
    /// The Signature_File doesn't decode, including its statement and the
    /// statement's header checks.
    #[error("malformed signature file: {0}")]
    Malformed(DecodeError),
    /// The signer's Key_ID is not pinned (Requirement 9.5).
    #[error("key not pinned: the file claims signer key {}", hex::encode(.signer.as_bytes()))]
    KeyNotPinned {
        /// The Key_ID the file claims; not trusted.
        signer: KeyId,
    },
    /// The statement declares another profile than the configured one (Requirement 9.6).
    #[error("profile mismatch: expected {expected:?}, found {found:?}")]
    ProfileMismatch {
        /// The configured profile, or the signer key's.
        expected: Profile,
        /// The profile the statement declares.
        found: Profile,
    },
    /// An Interim_Build can't verify RFC 10073 signatures (Requirement 11.4).
    #[error(
        "unsupported in this build: {} signatures need a Default_Build",
        show(.alg.id())
    )]
    UnsupportedInThisBuild {
        /// The signature's algorithm.
        alg: SigAlgorithm,
    },
    /// The signature doesn't verify, or the header doesn't match the signer.
    /// Shown without saying which half failed.
    #[error("bad signature")]
    BadSignature(SigError),
    /// The artifact's length differs from the statement's.
    #[error("length mismatch: the statement says {statement} bytes, the file has {artifact}")]
    LengthMismatch {
        /// The length the statement gives.
        statement: u64,
        /// The length read.
        artifact: u64,
    },
    /// The artifact's digest differs from the statement's.
    #[error("digest mismatch")]
    DigestMismatch,
    /// The signed artifact name is absent or differs from the expected one (Requirement 9.11).
    #[error("name mismatch")]
    NameMismatch,
    /// The signed source repository is absent or differs from the expected one.
    #[error("repository mismatch")]
    RepoMismatch,
    /// The signed source revision is absent or differs from the expected one.
    #[error("revision mismatch")]
    RevisionMismatch,
    /// The signed release tag is absent or differs from the expected one (Requirement 9.12).
    #[error("tag mismatch")]
    TagMismatch,
    /// The signed CI run is absent or differs from the expected one.
    #[error("run mismatch")]
    RunMismatch,
    /// The artifact's digest differs from the pinned digest (Requirement 9.4).
    #[error("digest not pinned")]
    DigestNotPinned,
    /// Reading the artifact or the Signature_File failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Top-level error type for primitive kernel operations.
#[derive(thiserror::Error, Debug)]
pub enum PrimitiveError {
    /// Canonical decoding failed.
    #[error("decode error: {0}")]
    Decode(#[from] DecodeError),
    /// An Object_ID or record names a hash algorithm other than SHA-384 or SHA-512 (Requirement 2.7).
    #[error("unsupported algorithm: \"{}\"", show(.0.as_bytes()))]
    UnsupportedAlgorithm(String),
    /// Parameters supplied by the caller are invalid.
    #[error("invalid parameters: {0}")]
    InvalidParams(&'static str),
    /// Signature verification failed.
    #[error("signature error: {0}")]
    Signature(#[from] SigError),
    /// A payload declares a Profile other than the one expected (Requirements 7.5, 7.6, 9.5).
    #[error("profile mismatch: expected {expected:?}, found \"{}\"", show(.found))]
    ProfileMismatch {
        /// The configured Profile.
        expected: Profile,
        /// The profile ID bytes the payload declared.
        found: Vec<u8>,
    },
    /// The signing key is not valid at the entry's Identity_Position.
    #[error("key {key:?} is {state:?} at this identity position")]
    KeyState {
        /// The key's Key_ID.
        key: KeyId,
        /// The key's state.
        state: KeyState,
    },
    /// A delegation check failed.
    #[error("delegation error: {0}")]
    Delegation(#[from] DelegationError),
    /// A Merkle proof failed.
    #[error("proof error: {0}")]
    Proof(#[from] ProofError),
    /// A Secret_Key or Secret_Key_Text can't be loaded (on-ramp Requirement 2):
    /// malformed text, wrong prefix, bad length, a non-canonical ECDSA part or
    /// a Key_ID mismatch. The message is fixed and never echoes the input.
    #[error("secret key error: {0}")]
    SecretKey(&'static str),
    /// An on-ramp artifact failed to verify.
    #[error("artifact error: {0}")]
    Artifact(#[from] ArtifactError),
    /// The ML-DSA context-string capability is not available in this build.
    #[error("ML-DSA context strings are not available in this build")]
    ContextUnavailable,
    /// An I/O error from a filesystem-backed component.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
