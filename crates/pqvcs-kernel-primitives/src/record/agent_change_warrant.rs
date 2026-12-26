//! Agent Change Warrant records (`pqvcs/agent-change-warrant/v1`, M5 R17/R18).
//!
//! Fields after the signed header, in their canonical order:
//!
//! | # | Field | Encoding |
//! | --- | --- | --- |
//! | 1 | warrant ID | bytes, a raw SHA-384 or SHA-512 digest |
//! | 2 | nonce | bytes, 16 to 64 bytes |
//! | 3 | repository ID | bytes, exactly 16 bytes |
//! | 4 | branch or target | bytes, non-empty and at most 4,096 bytes |
//! | 5 | agent run ID | bytes, non-empty and at most 64 bytes |
//! | 6 | delegation Entry_ID | bytes, a raw SHA-384 or SHA-512 digest |
//! | 7 | agent Key_ID | bytes (48) |
//! | 8 | delegator device Key_ID | bytes (48) |
//! | 9 | action type | u64; every known action decodes, M5 enforcement requires Land |
//! | 10 | paths | list<bytes>, strictly ascending byte-wise W3 repository-relative paths |
//! | 11 | previous revision | Object_ID |
//! | 12 | previous tree | Object_ID |
//! | 13 | proposal/result digest | Object_ID |
//! | 14 | policy digest | Object_ID |
//! | 15 | policy epoch | u64 |
//! | 16 | not-before | u64, inclusive |
//! | 17 | expiry | u64, inclusive |
//! | 18 | maximum one-use window | u64 |
//! | 19 | one-use key | Object_ID |
//!
//! Decoding is structural and fail-closed: malformed canonical bytes, unknown
//! action codes, out-of-bound fields, invalid paths, duplicate paths and
//! non-canonical path order are typed [`DecodeError`]s. Whether the action is
//! Land, the window is usable, the one-use key matches, and the warrant is
//! inside its delegation is enforcement semantics for the pure warrant checker,
//! not payload decoding.

use crate::crypto::sign::{ParsedVerifyKey, VerifyScratch};
use crate::crypto::{KeyId, KeyPair, Profile, PublicKey};
use crate::encoding::{Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, PrimitiveError, SigError};
use crate::hash::{HashAlgorithm, ObjectId};
use crate::record::action::{decode_key_id, ActionType};
use crate::record::{Signable, SignedRecord};

/// Exact length of an Ordinality repository ID in bytes.
pub const REPOSITORY_ID_LEN: usize = 16;
/// Shortest permitted warrant nonce in bytes.
pub const MIN_NONCE_LEN: usize = 16;
/// Longest permitted warrant nonce in bytes.
pub const MAX_NONCE_LEN: usize = 64;
/// Largest branch/target byte string the warrant carries.
pub const MAX_BRANCH_OR_TARGET_BYTES: usize = 4_096;
/// Largest agent-run byte string the warrant carries.
pub const MAX_RUN_BYTES: usize = 64;
/// Largest number of paths in one warrant, matching the inherited framed-item ceiling.
pub const MAX_WARRANT_PATHS: usize = 65_536;
/// Largest raw repository-relative path in bytes (W3).
pub const MAX_WARRANT_PATH_BYTES: usize = 4_096;
/// Largest path segment in bytes (W3).
pub const MAX_WARRANT_PATH_SEGMENT_BYTES: usize = 255;

/// A device-authorized, one-use authorization for one exact proposed agent change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentChangeWarrant {
    /// The warrant identifier: the raw digest portion of a content-addressed object ID.
    pub warrant_id: Vec<u8>,
    /// Unique nonce within the repository, 16 to 64 bytes.
    pub nonce: Vec<u8>,
    /// The exact 16-byte repository ID.
    pub repository: Vec<u8>,
    /// The canonical branch or target-log name bytes.
    pub branch_or_target: Vec<u8>,
    /// The exact agent run ID bytes used by the acting delegation.
    pub run: Vec<u8>,
    /// The exact delegation Entry_ID bytes (a SHA-384 or SHA-512 digest).
    pub delegation: Vec<u8>,
    /// The exact agent Key_ID.
    pub agent_key: KeyId,
    /// The exact delegator device Key_ID.
    pub delegator_key: KeyId,
    /// The authorized action. M5 enforcement requires [`ActionType::Land`].
    pub action: ActionType,
    /// Exact repository-relative paths, strictly ascending byte-wise and duplicate-free.
    pub paths: Vec<Vec<u8>>,
    /// Previous authoritative revision Object_ID.
    pub previous_revision: ObjectId,
    /// Previous authoritative tree Object_ID.
    pub previous_tree: ObjectId,
    /// Proposed result/change digest Object_ID.
    pub proposal: ObjectId,
    /// Canonical policy digest Object_ID.
    pub policy_digest: ObjectId,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Inclusive start of the warrant validity window, in milliseconds since the Unix epoch.
    pub not_before: u64,
    /// Inclusive end of the warrant validity window, in milliseconds since the Unix epoch.
    pub expiry: u64,
    /// Maximum permitted one-use window, in milliseconds.
    pub maximum_one_use_window: u64,
    /// One-use key bound to repository, warrant ID and proposal digest.
    pub use_key: ObjectId,
}

fn is_digest_id(bytes: &[u8]) -> bool {
    HashAlgorithm::ALL
        .iter()
        .any(|alg| bytes.len() == alg.len())
}

fn valid_path_segment(segment: &[u8]) -> bool {
    !segment.is_empty()
        && segment.len() <= MAX_WARRANT_PATH_SEGMENT_BYTES
        && segment != b"."
        && segment != b".."
        && segment
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Whether `path` is one canonical W3 repository-relative path.
fn valid_warrant_path(path: &[u8]) -> bool {
    !path.is_empty()
        && path.len() <= MAX_WARRANT_PATH_BYTES
        && path.split(|byte| *byte == b'/').all(valid_path_segment)
}

fn paths_error(paths: &[Vec<u8>]) -> Option<&'static str> {
    if paths.len() > MAX_WARRANT_PATHS {
        return Some("paths");
    }
    if paths.iter().any(|path| !valid_warrant_path(path)) {
        return Some("path");
    }
    if paths
        .iter()
        .zip(paths.iter().skip(1))
        .all(|(left, right)| left < right)
    {
        None
    } else {
        Some("paths")
    }
}

fn structural_error(record: &AgentChangeWarrant) -> Option<&'static str> {
    if !is_digest_id(&record.warrant_id) {
        return Some("warrant id");
    }
    if !(MIN_NONCE_LEN..=MAX_NONCE_LEN).contains(&record.nonce.len()) {
        return Some("nonce");
    }
    if record.repository.len() != REPOSITORY_ID_LEN {
        return Some("repository");
    }
    if record.branch_or_target.is_empty()
        || record.branch_or_target.len() > MAX_BRANCH_OR_TARGET_BYTES
    {
        return Some("branch or target");
    }
    if record.run.is_empty() || record.run.len() > MAX_RUN_BYTES {
        return Some("run");
    }
    if !is_digest_id(&record.delegation) {
        return Some("delegation");
    }
    paths_error(&record.paths)
}

fn invalid(field: &'static str) -> DecodeError {
    DecodeError::InvalidValue { field }
}

impl Signable for AgentChangeWarrant {
    const TAG: DomainTag = DomainTag::AGENT_CHANGE_WARRANT;

    fn encode_fields(&self, e: &mut Encoder) {
        if let Some(reason) = structural_error(self) {
            e.refuse(reason);
        }
        e.bytes(&self.warrant_id);
        e.bytes(&self.nonce);
        e.bytes(&self.repository);
        e.bytes(&self.branch_or_target);
        e.bytes(&self.run);
        e.bytes(&self.delegation);
        e.bytes(self.agent_key.as_bytes());
        e.bytes(self.delegator_key.as_bytes());
        e.u64(self.action.code());
        e.list(&self.paths, |e, path| e.bytes(path));
        self.previous_revision.encode_into(e);
        self.previous_tree.encode_into(e);
        self.proposal.encode_into(e);
        self.policy_digest.encode_into(e);
        e.u64(self.policy_epoch);
        e.u64(self.not_before);
        e.u64(self.expiry);
        e.u64(self.maximum_one_use_window);
        self.use_key.encode_into(e);
    }

    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let warrant_id = d.bytes()?.to_vec();
        if !is_digest_id(&warrant_id) {
            return Err(invalid("warrant id"));
        }
        let nonce = d.bytes()?.to_vec();
        if !(MIN_NONCE_LEN..=MAX_NONCE_LEN).contains(&nonce.len()) {
            return Err(invalid("nonce"));
        }
        let repository = d.bytes()?.to_vec();
        if repository.len() != REPOSITORY_ID_LEN {
            return Err(invalid("repository"));
        }
        let branch_or_target = d.bytes()?.to_vec();
        if branch_or_target.is_empty() || branch_or_target.len() > MAX_BRANCH_OR_TARGET_BYTES {
            return Err(invalid("branch or target"));
        }
        let run = d.bytes()?.to_vec();
        if run.is_empty() || run.len() > MAX_RUN_BYTES {
            return Err(invalid("run"));
        }
        let delegation = d.bytes()?.to_vec();
        if !is_digest_id(&delegation) {
            return Err(invalid("delegation"));
        }
        let agent_key = decode_key_id(d, "agent key id")?;
        let delegator_key = decode_key_id(d, "delegator key id")?;
        let action = ActionType::from_code(d.u64()?).ok_or(DecodeError::InvalidValue {
            field: "action type",
        })?;
        let paths = d.list_bounded(MAX_WARRANT_PATHS, "paths", Decoder::MIN_BYTES_LEN, |d| {
            d.bytes().map(<[u8]>::to_vec)
        })?;
        if let Some(field) = paths_error(&paths) {
            return Err(invalid(field));
        }
        let record = Self {
            warrant_id,
            nonce,
            repository,
            branch_or_target,
            run,
            delegation,
            agent_key,
            delegator_key,
            action,
            paths,
            previous_revision: ObjectId::decode_from(d)?,
            previous_tree: ObjectId::decode_from(d)?,
            proposal: ObjectId::decode_from(d)?,
            policy_digest: ObjectId::decode_from(d)?,
            policy_epoch: d.u64()?,
            not_before: d.u64()?,
            expiry: d.u64()?,
            maximum_one_use_window: d.u64()?,
            use_key: ObjectId::decode_from(d)?,
        };
        debug_assert_eq!(structural_error(&record), None);
        Ok(record)
    }
}

/// Computes the one-use key: `alg(repository || warrantId || proposalDigest)`.
///
/// The concatenation is unambiguous for well-formed warrants because the
/// repository ID is fixed-width and the warrant ID is a fixed-width digest.
/// [`PrimitiveError::InvalidParams`] if either byte input is outside the warrant's
/// structural bounds.
pub fn compute_use_key(
    alg: HashAlgorithm,
    repository: &[u8],
    warrant_id: &[u8],
    proposal: &ObjectId,
) -> Result<ObjectId, PrimitiveError> {
    if repository.len() != REPOSITORY_ID_LEN {
        return Err(PrimitiveError::InvalidParams(
            "repository ID must be exactly 16 bytes",
        ));
    }
    if !is_digest_id(warrant_id) {
        return Err(PrimitiveError::InvalidParams(
            "warrant ID must be a supported hash digest",
        ));
    }
    let mut input = Vec::with_capacity(
        repository
            .len()
            .saturating_add(warrant_id.len())
            .saturating_add(proposal.digest().len()),
    );
    input.extend_from_slice(repository);
    input.extend_from_slice(warrant_id);
    input.extend_from_slice(proposal.digest());
    Ok(ObjectId {
        alg,
        digest: alg.digest(&input),
    })
}

/// Signs `record` with the delegator's device key through the existing
/// [`SignedRecord`] machinery. No separate cryptographic provider or framing is
/// introduced. [`PrimitiveError::InvalidParams`] if the signing key is not the
/// device key named by the warrant.
pub fn sign_warrant(
    record: &AgentChangeWarrant,
    key: &KeyPair,
    profile: Profile,
) -> Result<SignedRecord<AgentChangeWarrant>, PrimitiveError> {
    if key.key_id() != record.delegator_key {
        return Err(PrimitiveError::InvalidParams(
            "signing key does not match the warrant delegator key",
        ));
    }
    SignedRecord::sign(record, key, profile)
}

/// Decodes and verifies a warrant under the delegator's device public key and
/// the verifier's configured profile.
///
/// The device key must be the exact key named in the warrant body, after which
/// the existing profile-aware [`SignedRecord::verify`] checks the declared
/// profile, algorithm, component Key_IDs and signature.
pub fn verify_warrant_device_signature(
    signed: &SignedRecord<AgentChangeWarrant>,
    profile: Profile,
    device_key: &PublicKey,
) -> Result<(), PrimitiveError> {
    let payload = signed.decode_payload()?;
    let parsed_key = ParsedVerifyKey::from_public_key(device_key);
    if parsed_key.key_id() != payload.record.delegator_key {
        return Err(SigError::KeyIdMismatch.into());
    }
    if payload.header.profile != profile {
        return Err(PrimitiveError::ProfileMismatch {
            expected: profile,
            found: payload.header.profile.id().to_vec(),
        });
    }
    if payload.header.alg != signed.signature.alg() || signed.signature.alg().profile() != profile {
        return Err(SigError::AlgorithmMismatch.into());
    }
    if !parsed_key.matches_component_key_ids(&payload.header.component_key_ids) {
        return Err(SigError::KeyIdMismatch.into());
    }
    let mut scratch = VerifyScratch::new()?;
    parsed_key.verify_signature(&mut scratch, &signed.payload, &signed.signature)?;
    Ok(())
}

/// The warrant's object identifier: `alg` applied to the signed payload only.
///
/// This is the typed Object_ID form of [`SignedRecord::entry_id`]. Like other
/// signed-record identifiers in the kernel, signature bytes are excluded so a
/// fresh or malleated signature cannot change the warrant's identity.
pub fn warrant_object_id(
    warrant: &SignedRecord<AgentChangeWarrant>,
    alg: HashAlgorithm,
) -> ObjectId {
    ObjectId::of_encoded(alg, &warrant.payload)
}
