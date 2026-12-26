//! Typed errors for every failure the kernel defines (Requirement 14.1).
//!
//! Error values never carry private key material (Requirement 14.3). Byte
//! strings taken from untrusted input are shown escaped and truncated, so a
//! hostile input can't flood a log line or inject control characters.

use pqvcs_kernel_primitives::error::show;

pub use pqvcs_kernel_primitives::error::{
    ArtifactError, DecodeError, DelegationError, PrimitiveError, ProofError, SigError,
};

use crate::crypto::{KeyId, Profile};
use crate::hash::ObjectId;
use crate::identity::KeyState;
use crate::log::ServerEnvelope;

/// The kernel's top-level error type.
#[derive(thiserror::Error, Debug)]
pub enum KernelError {
    /// Canonical decoding failed.
    #[error("decode error: {0}")]
    Decode(#[from] DecodeError),
    /// An Object_ID or record names a hash algorithm other than SHA-384 or SHA-512 (Requirement 2.7).
    #[error("unsupported algorithm: \"{}\"", show(.0.as_bytes()))]
    UnsupportedAlgorithm(String),
    /// The object is not in the store (Requirement 3.5).
    #[error("object not found: {0}")]
    NotFound(ObjectId),
    /// The stored bytes do not hash to the requested Object_ID (Requirement 3.4).
    #[error("integrity check failed for object {0}")]
    Integrity(ObjectId),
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
    /// The Entry_ID is already in the log (Requirement 9.3). A client treats a
    /// duplicate of its own Entry_ID as accepted, at the existing envelope.
    #[error("duplicate entry {entry_id}")]
    DuplicateEntry {
        /// The Entry_ID, rendered as lowercase hex.
        entry_id: String,
        /// The envelope of the entry already in the log.
        existing: Box<ServerEnvelope>,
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
    /// A Log_Key_Certificate check failed.
    #[error("certificate error: {0}")]
    Certificate(&'static str),
    /// A recovery policy or identity authorization check failed (Requirements 11.2, 11.11).
    #[error("policy error: {0}")]
    Policy(&'static str),
    /// A Local_Operation_Record's previous-operation hash does not match (Requirement 12.4).
    #[error("broken operation chain at position {position}")]
    BrokenChain {
        /// Position of the first record whose previous-operation hash is wrong.
        position: u64,
    },
    /// A stored log frame before the final one is damaged.
    #[error("log storage corrupt at entry {index}")]
    Corrupt {
        /// Index of the damaged entry.
        index: u64,
    },
    /// A log append failed and the rollback needed to restore the last
    /// acknowledged prefix could not be made durable. The append may or may
    /// not be present after reopening; the object refuses further appends
    /// until then.
    #[error(
        "log append failed: {source}; rollback is uncertain: {rollback}; reopen the log before appending again"
    )]
    AppendRollbackUncertain {
        /// Why the append itself failed.
        source: std::io::Error,
        /// Why rollback to the last acknowledged prefix failed.
        rollback: std::io::Error,
    },
    /// A prior append rollback could not establish a known on-disk prefix.
    #[error(
        "log append state is uncertain after a failed rollback; reopen the log before appending"
    )]
    AppendStateUncertain,
    /// A test-only component was constructed with the production flag set (Requirement 13.5).
    #[error("test-only component refused: production profile is set")]
    ProductionProfile,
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

impl From<PrimitiveError> for KernelError {
    fn from(err: PrimitiveError) -> Self {
        match err {
            PrimitiveError::Decode(e) => Self::Decode(e),
            PrimitiveError::UnsupportedAlgorithm(s) => Self::UnsupportedAlgorithm(s),
            PrimitiveError::InvalidParams(s) => Self::InvalidParams(s),
            PrimitiveError::Signature(e) => Self::Signature(e),
            PrimitiveError::ProfileMismatch { expected, found } => {
                Self::ProfileMismatch { expected, found }
            }
            PrimitiveError::KeyState { key, state } => Self::KeyState { key, state },
            PrimitiveError::Delegation(e) => Self::Delegation(e),
            PrimitiveError::Proof(e) => Self::Proof(e),
            PrimitiveError::SecretKey(s) => Self::SecretKey(s),
            PrimitiveError::Artifact(e) => Self::Artifact(e),
            PrimitiveError::ContextUnavailable => Self::ContextUnavailable,
            PrimitiveError::Io(e) => Self::Io(e),
        }
    }
}
