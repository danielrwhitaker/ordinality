//! Native role-indexed heads and proof paths for proof capsules (task 2.21).
//!
//! Section 3 of a kind-2 capsule carries role-indexed signed native heads:
//!
//! ```text
//! U(role) || D(log) || U(pubPos) || B(signedNativeHead)
//! signedNativeHead = B(checkpoint/v2 payload) || B(sigAlg) || B(sig)
//! ```
//!
//! Section 4 carries role- and endpoint-bound native paths:
//!
//! ```text
//! U(role) || U(kind) || ID(toHeadPayload) || B(fromCommitment) || B(proof)
//! proof = Path or Cons
//! Path = D(log) || U(index) || U(size) || L(B(sibling_digest))
//! Cons = D(log) || U(oldSize) || U(newSize) || L(B(sibling_digest))
//! ```
//!
//! This module gives those opaque section items their grammar and binds them
//! to the manifest, externally pinned logs, caller-trusted prior heads and the
//! exact heads in section 3. A path is never accepted merely because its
//! Merkle arithmetic is valid: role, log, index or size, source commitment and
//! destination head payload ID must all match the role-specific expectation.
//! Consequently a valid path substituted into another role is refused. The two
//! head pairs are also joined semantically: an adjacent identity anchor must be
//! the exact native identity head named by its dependent checkpoint, and the
//! covering journal head must be the exact journal cut named by the target
//! cover.
//!
//! The core remains sans-I/O and hash/signature implementations are injected.
//! Certificate usage is checked through [`CheckpointUsageVerifier`], which is
//! implemented by [`CertificateLifecycle`] (task 2.3). Signature verification
//! is deliberately a pure caller-supplied decision keyed by the decoded
//! checkpoint; no key lookup, network access or state mutation happens here.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

mod math;

use crate::proof_preimage::NativeHasher;
use math::{leaf_digest, verify_consistency_math, verify_inclusion_math};
use pqvcs_server_error::impl_positioned_error;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    put_b, put_id, put_n, put_u64, HashAlg, RecordError, TypedId,
};
use pqvcs_server_foundation::wire::{Reader, WireError, WireErrorKind};
use pqvcs_server_identity::certificate_lifecycle::{CertificateLifecycle, LifecycleError};
use pqvcs_server_identity::checkpoint_v2::{self, CheckpointKind, CheckpointPin, CheckpointV2};
use pqvcs_server_identity::endorsement::MAX_SIG_ALG_BYTES;
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;
use pqvcs_wire::capsule::{Capsule, SubjectKind};

/// Capsule section carrying role-indexed signed native heads.
pub const HEAD_SECTION: u64 = 3;
/// Capsule section carrying role-indexed native inclusion/consistency proofs.
pub const PROOF_SECTION: u64 = 4;
/// RFC 9162 paths are capped at 64 nodes by rule W7.
pub const MAX_PROOF_NODES: usize = 64;

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// Why native role-path verification was refused or remains incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RolePathErrorKind {
    /// Bytes do not belong to the expected nested grammar.
    UnknownRecord,
    /// A required hash, signature or profile capability is not enabled.
    NotEnabled,
    /// Input ended inside a field.
    Truncated,
    /// Bytes remained after a complete value.
    TrailingBytes,
    /// A count, length or width was malformed or over a bound.
    Malformed,
    /// A discriminant, arity, canonical order or structural shape was invalid.
    InvalidValue,
    /// A hash, scope, role, endpoint, pin or exact byte binding mismatched.
    ScopeMismatch,
    /// A prior head or proof moves backward in size.
    MonotonicityViolation,
    /// A required role, head, pin or proof is absent.
    Incomplete,
}

impl RolePathErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_NATIVE_ROLE_UNKNOWN_RECORD",
            Self::NotEnabled => "ERR_NATIVE_ROLE_NOT_ENABLED",
            Self::Truncated => "ERR_NATIVE_ROLE_TRUNCATED",
            Self::TrailingBytes => "ERR_NATIVE_ROLE_TRAILING_BYTES",
            Self::Malformed => "ERR_NATIVE_ROLE_MALFORMED",
            Self::InvalidValue => "ERR_NATIVE_ROLE_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_NATIVE_ROLE_SCOPE_MISMATCH",
            Self::MonotonicityViolation => "ERR_NATIVE_ROLE_MONOTONICITY",
            Self::Incomplete => "ERR_NATIVE_ROLE_INCOMPLETE",
        }
    }
}

/// A role-path refusal. Offsets are relative to the nested item being decoded
/// when one exists, and zero for cross-record bindings. Errors never carry
/// proof or checkpoint payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolePathError {
    /// Refusal label.
    pub kind: RolePathErrorKind,
    /// Byte offset for byte-backed failures, zero for state errors.
    pub offset: usize,
    /// Stable field or predicate name.
    pub field: &'static str,
}

impl_positioned_error!(RolePathError, offset, "{} in {} at byte {}");

impl RolePathError {
    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    fn new(kind: RolePathErrorKind, field: &'static str) -> Self {
        Self {
            kind,
            offset: 0,
            field,
        }
    }

    fn at(kind: RolePathErrorKind, field: &'static str, offset: usize) -> Self {
        Self {
            kind,
            offset,
            field,
        }
    }
}

fn err(kind: RolePathErrorKind, field: &'static str) -> RolePathError {
    RolePathError::new(kind, field)
}

fn lift_wire(error: WireError) -> RolePathError {
    let kind = match error.kind {
        WireErrorKind::UnknownRecord => RolePathErrorKind::UnknownRecord,
        WireErrorKind::NotEnabled => RolePathErrorKind::NotEnabled,
        WireErrorKind::Truncated => RolePathErrorKind::Truncated,
        WireErrorKind::TrailingBytes => RolePathErrorKind::TrailingBytes,
        WireErrorKind::Malformed => RolePathErrorKind::Malformed,
        WireErrorKind::InvalidValue => RolePathErrorKind::InvalidValue,
        WireErrorKind::ScopeMismatch => RolePathErrorKind::ScopeMismatch,
        WireErrorKind::MonotonicityViolation => RolePathErrorKind::MonotonicityViolation,
        WireErrorKind::NonAdjacentSeal => RolePathErrorKind::InvalidValue,
    };
    RolePathError::at(kind, error.field, error.offset)
}

fn lift_record(error: RecordError) -> RolePathError {
    use pqvcs_server_foundation::rec_codec::RecordErrorKind as K;
    let kind = match error.kind {
        K::UnknownRecord => RolePathErrorKind::UnknownRecord,
        K::NotEnabled => RolePathErrorKind::NotEnabled,
        K::Truncated => RolePathErrorKind::Truncated,
        K::TrailingBytes => RolePathErrorKind::TrailingBytes,
        K::Malformed => RolePathErrorKind::Malformed,
        K::InvalidValue => RolePathErrorKind::InvalidValue,
        K::ScopeMismatch => RolePathErrorKind::ScopeMismatch,
        K::MonotonicityViolation => RolePathErrorKind::MonotonicityViolation,
        K::Incomplete => RolePathErrorKind::Incomplete,
    };
    RolePathError::at(kind, "encoding", error.offset)
}

/// Section-3 role of a signed native head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NativeHeadRole {
    /// 1: trusted prior target head.
    PriorTarget = 1,
    /// 2: covering target head for the projected record.
    TargetCover = 2,
    /// 3: identity anchor immediately preceding the target cover.
    TargetAnchor = 3,
    /// 4: covering authority-journal head.
    JournalCover = 4,
    /// 5: identity anchor immediately preceding the journal cover.
    JournalAnchor = 5,
    /// 6: additional historical native head required by replay evidence.
    Historical = 6,
    /// 7: trusted prior authority-journal head.
    PriorJournal = 7,
}

impl NativeHeadRole {
    fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::PriorTarget),
            2 => Some(Self::TargetCover),
            3 => Some(Self::TargetAnchor),
            4 => Some(Self::JournalCover),
            5 => Some(Self::JournalAnchor),
            6 => Some(Self::Historical),
            7 => Some(Self::PriorJournal),
            _ => None,
        }
    }

    /// Wire role number.
    pub const fn code(self) -> u64 {
        match self {
            Self::PriorTarget => 1,
            Self::TargetCover => 2,
            Self::TargetAnchor => 3,
            Self::JournalCover => 4,
            Self::JournalAnchor => 5,
            Self::Historical => 6,
            Self::PriorJournal => 7,
        }
    }
}

/// Section-4 role of a native path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NativeProofRole {
    /// 1: subject authority-event inclusion in the journal.
    SubjectJournal = 1,
    /// 2: projected-envelope inclusion in the target log.
    ProjectedTarget = 2,
    /// 3: extension from the trusted prior target head.
    PriorTargetExtension = 3,
    /// 4: extension from the trusted prior journal head.
    PriorJournalExtension = 4,
    /// 5: land-only extension from the exact receipt prefix.
    ReceiptPrefixExtension = 5,
    /// 6: land-only adjacent issuance-seal inclusion in the journal.
    AdjacentSeal = 6,
    /// 7: additional historical event, marker or transition evidence.
    Historical = 7,
}

impl NativeProofRole {
    fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::SubjectJournal),
            2 => Some(Self::ProjectedTarget),
            3 => Some(Self::PriorTargetExtension),
            4 => Some(Self::PriorJournalExtension),
            5 => Some(Self::ReceiptPrefixExtension),
            6 => Some(Self::AdjacentSeal),
            7 => Some(Self::Historical),
            _ => None,
        }
    }

    /// Wire role number.
    pub const fn code(self) -> u64 {
        match self {
            Self::SubjectJournal => 1,
            Self::ProjectedTarget => 2,
            Self::PriorTargetExtension => 3,
            Self::PriorJournalExtension => 4,
            Self::ReceiptPrefixExtension => 5,
            Self::AdjacentSeal => 6,
            Self::Historical => 7,
        }
    }
}

/// Native proof kind in section 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NativeProofKind {
    /// 1: RFC 9162 inclusion path.
    Inclusion = 1,
    /// 2: RFC 9162 consistency path.
    Consistency = 2,
}

impl NativeProofKind {
    fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::Inclusion),
            2 => Some(Self::Consistency),
            _ => None,
        }
    }

    /// Wire kind number.
    pub const fn code(self) -> u64 {
        match self {
            Self::Inclusion => 1,
            Self::Consistency => 2,
        }
    }
}

/// A decoded section-3 item. The signed-head bytes are retained because equal
/// checkpoint payloads in different mandatory roles must use identical bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeHeadItem {
    /// Role index.
    pub role: NativeHeadRole,
    /// Log named by the outer item.
    pub log: [u8; 16],
    /// Publication position named by the outer item.
    pub publication_position: u64,
    /// Exact `signedNativeHead` bytes.
    pub signed_head: Vec<u8>,
    /// Exact checkpoint payload bytes inside the signed head.
    pub payload: Vec<u8>,
    /// Detached signature algorithm bytes.
    pub signature_algorithm: Vec<u8>,
    /// Detached signature bytes.
    pub signature: Vec<u8>,
}

impl NativeHeadItem {
    /// Decodes exactly one section-3 item.
    pub fn decode(bytes: &[u8]) -> Result<Self, RolePathError> {
        let mut r = Reader::new(bytes);
        let role = r.u("role").map_err(lift_wire)?;
        let role = NativeHeadRole::from_u64(role)
            .ok_or_else(|| err(RolePathErrorKind::InvalidValue, "role"))?;
        let log = r.d("log").map_err(lift_wire)?;
        let publication_position = r.u("pubPos").map_err(lift_wire)?;
        let signed_head = r.b("signedNativeHead").map_err(lift_wire)?;
        let signed_base = r.last_content();
        r.finish().map_err(lift_wire)?;
        if signed_head.is_empty() {
            return Err(err(RolePathErrorKind::InvalidValue, "signedNativeHead"));
        }
        let mut h = Reader::nested(signed_head, signed_base);
        let payload = h.b("payload").map_err(lift_wire)?;
        if payload.is_empty() {
            return Err(err(RolePathErrorKind::InvalidValue, "payload"));
        }
        if payload.len() > checkpoint_v2::MAX_BYTES {
            return Err(err(RolePathErrorKind::Malformed, "payload"));
        }
        let signature_algorithm = h.b("sigAlg").map_err(lift_wire)?;
        if signature_algorithm.is_empty() {
            return Err(err(RolePathErrorKind::InvalidValue, "sigAlg"));
        }
        if signature_algorithm.len() > MAX_SIG_ALG_BYTES {
            return Err(err(RolePathErrorKind::Malformed, "sigAlg"));
        }
        let signature = h.b("sig").map_err(lift_wire)?;
        if signature.is_empty() {
            return Err(err(RolePathErrorKind::InvalidValue, "sig"));
        }
        if signature.len() > MAX_SIGNATURE_BYTES {
            return Err(err(RolePathErrorKind::Malformed, "sig"));
        }
        h.finish().map_err(lift_wire)?;
        Ok(Self {
            role,
            log,
            publication_position,
            signed_head: signed_head.to_vec(),
            payload: payload.to_vec(),
            signature_algorithm: signature_algorithm.to_vec(),
            signature: signature.to_vec(),
        })
    }

    /// Canonical section-3 item bytes.
    pub fn encode(&self) -> Result<Vec<u8>, RolePathError> {
        let mut out = Vec::new();
        put_u64(&mut out, self.role.code());
        put_b(&mut out, &self.log).map_err(lift_record)?;
        put_u64(&mut out, self.publication_position);
        put_b(&mut out, &self.signed_head).map_err(lift_record)?;
        Ok(out)
    }
}

/// Encodes `S(payload) = B(payload)||B(sigAlg)||B(sig)` for a native head.
pub fn encode_signed_native_head(
    payload: &[u8],
    signature_algorithm: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>, RolePathError> {
    let mut out = Vec::new();
    put_b(&mut out, payload).map_err(lift_record)?;
    put_b(&mut out, signature_algorithm).map_err(lift_record)?;
    put_b(&mut out, signature).map_err(lift_record)?;
    Ok(out)
}

/// A decoded RFC 9162 inclusion path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeInclusionPath {
    /// Log in which the leaf sits.
    pub log: [u8; 16],
    /// Leaf index.
    pub index: u64,
    /// Tree size.
    pub size: u64,
    /// Audit-path sibling digests in RFC 9162 leaf-to-root order.
    pub siblings: Vec<Vec<u8>>,
}

/// A decoded RFC 9162 consistency path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeConsistencyPath {
    /// Log whose append-only prefix is extended.
    pub log: [u8; 16],
    /// Old tree size.
    pub old_size: u64,
    /// New tree size.
    pub new_size: u64,
    /// Consistency proof digests in RFC 9162 order.
    pub siblings: Vec<Vec<u8>>,
}

/// The proof body selected by the item kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeProofBody {
    /// Inclusion path.
    Inclusion(NativeInclusionPath),
    /// Consistency path.
    Consistency(NativeConsistencyPath),
}

/// A decoded section-4 item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeProofItem {
    /// Role index.
    pub role: NativeProofRole,
    /// Inclusion or consistency discriminant.
    pub kind: NativeProofKind,
    /// Payload ID of the section-3 head under which the proof must verify.
    pub to_head_payload: TypedId,
    /// Raw leaf hash for inclusion, or raw old root for consistency.
    pub from_commitment: Vec<u8>,
    /// Decoded proof body.
    pub proof: NativeProofBody,
}

fn decode_siblings(r: &mut Reader<'_>, field: &'static str) -> Result<Vec<Vec<u8>>, RolePathError> {
    let count = r.count(4, field).map_err(lift_wire)?;
    if count > MAX_PROOF_NODES {
        return Err(err(RolePathErrorKind::Malformed, field));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(r.digest("sibling").map_err(lift_wire)?.to_vec());
    }
    Ok(out)
}

type DecodedPathTail = ([u8; 16], u64, u64, Vec<Vec<u8>>);

fn decode_path_tail(
    mut p: Reader<'_>,
    second_field: &'static str,
    third_field: &'static str,
) -> Result<DecodedPathTail, RolePathError> {
    let log = p.d("log").map_err(lift_wire)?;
    let second = p.u(second_field).map_err(lift_wire)?;
    let third = p.u(third_field).map_err(lift_wire)?;
    let siblings = decode_siblings(&mut p, "path")?;
    p.finish().map_err(lift_wire)?;
    Ok((log, second, third, siblings))
}

fn encode_path_tail(
    out: &mut Vec<u8>,
    log: &[u8; 16],
    second: u64,
    third: u64,
    siblings: &[Vec<u8>],
) -> Result<(), RolePathError> {
    put_b(out, log).map_err(lift_record)?;
    put_u64(out, second);
    put_u64(out, third);
    put_n(out, siblings.len()).map_err(lift_record)?;
    for sibling in siblings {
        put_b(out, sibling).map_err(lift_record)?;
    }
    Ok(())
}

impl NativeProofItem {
    /// Decodes exactly one section-4 item and its nested Path/Cons grammar.
    pub fn decode(bytes: &[u8]) -> Result<Self, RolePathError> {
        let mut r = Reader::new(bytes);
        let role = r.u("role").map_err(lift_wire)?;
        let role = NativeProofRole::from_u64(role)
            .ok_or_else(|| err(RolePathErrorKind::InvalidValue, "role"))?;
        let kind = r.u("kind").map_err(lift_wire)?;
        let kind = NativeProofKind::from_u64(kind)
            .ok_or_else(|| err(RolePathErrorKind::InvalidValue, "kind"))?;
        let role_kind_ok = match role {
            NativeProofRole::SubjectJournal
            | NativeProofRole::ProjectedTarget
            | NativeProofRole::AdjacentSeal => kind == NativeProofKind::Inclusion,
            NativeProofRole::PriorTargetExtension
            | NativeProofRole::PriorJournalExtension
            | NativeProofRole::ReceiptPrefixExtension => kind == NativeProofKind::Consistency,
            NativeProofRole::Historical => true,
        };
        if !role_kind_ok {
            return Err(err(RolePathErrorKind::InvalidValue, "kind"));
        }
        let (alg, digest) = r.id("toHeadPayload").map_err(lift_wire)?;
        let alg = match alg.as_slice() {
            b"sha384" => HashAlg::Sha384,
            b"sha512" => HashAlg::Sha512,
            _ => return Err(err(RolePathErrorKind::InvalidValue, "toHeadPayload")),
        };
        let to_head_payload = TypedId { alg, digest };
        let from_commitment = r.digest("fromCommitment").map_err(lift_wire)?.to_vec();
        let proof_bytes = r.b("proof").map_err(lift_wire)?;
        let proof_base = r.last_content();
        r.finish().map_err(lift_wire)?;
        let p = Reader::nested(proof_bytes, proof_base);
        let proof = match kind {
            NativeProofKind::Inclusion => {
                let (log, index, size, siblings) = decode_path_tail(p, "index", "size")?;
                NativeProofBody::Inclusion(NativeInclusionPath {
                    log,
                    index,
                    size,
                    siblings,
                })
            }
            NativeProofKind::Consistency => {
                let (log, old_size, new_size, siblings) =
                    decode_path_tail(p, "oldSize", "newSize")?;
                NativeProofBody::Consistency(NativeConsistencyPath {
                    log,
                    old_size,
                    new_size,
                    siblings,
                })
            }
        };
        Ok(Self {
            role,
            kind,
            to_head_payload,
            from_commitment,
            proof,
        })
    }

    /// Canonical section-4 item bytes.
    pub fn encode(&self) -> Result<Vec<u8>, RolePathError> {
        let mut out = Vec::new();
        put_u64(&mut out, self.role.code());
        put_u64(&mut out, self.kind.code());
        put_id(&mut out, &self.to_head_payload).map_err(lift_record)?;
        put_b(&mut out, &self.from_commitment).map_err(lift_record)?;
        let mut proof = Vec::new();
        match &self.proof {
            NativeProofBody::Inclusion(path) => {
                encode_path_tail(&mut proof, &path.log, path.index, path.size, &path.siblings)?
            }
            NativeProofBody::Consistency(path) => encode_path_tail(
                &mut proof,
                &path.log,
                path.old_size,
                path.new_size,
                &path.siblings,
            )?,
        }
        put_b(&mut out, &proof).map_err(lift_record)?;
        Ok(out)
    }
}

/// External pins for the native logs named by a proof capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeRolePins {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Target repo/artifact log carrying the projected envelope.
    pub target_log: [u8; 16],
    /// Kind of the target log.
    pub target_kind: CheckpointKind,
    /// Identity log used for adjacent publication anchors.
    pub identity_log: [u8; 16],
    /// Authority journal log.
    pub journal_log: [u8; 16],
    /// Native hash algorithm shared by these logs.
    pub native_hash: HashAlg,
    /// Repository pin used when certificate validation needs a domain-repo binding.
    pub target_repo: Option<[u8; 16]>,
}

impl NativeRolePins {
    fn target(self) -> CheckpointPin {
        CheckpointPin {
            domain: self.domain,
            log: self.target_log,
            kind: self.target_kind,
        }
    }

    fn identity(self) -> CheckpointPin {
        CheckpointPin {
            domain: self.domain,
            log: self.identity_log,
            kind: CheckpointKind::Identity,
        }
    }

    fn journal(self) -> CheckpointPin {
        CheckpointPin {
            domain: self.domain,
            log: self.journal_log,
            kind: CheckpointKind::AuthorityJournal,
        }
    }
}

/// An externally trusted prior native head. The payload ID is the cold-start
/// trust pin; size and root are retained as independent monotone anchors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedNativeHead {
    /// `ID(checkpoint payload)` of the trusted head.
    pub payload: TypedId,
    /// Trusted tree size.
    pub size: u64,
    /// Trusted native root.
    pub root: TypedId,
}

/// A required additional section-3 historical head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalHeadNeed {
    /// Log carrying the head.
    pub log: [u8; 16],
    /// Checkpoint kind of that log.
    pub kind: CheckpointKind,
    /// Repository binding for a Repo head, when certificate validation needs one.
    pub repo: Option<[u8; 16]>,
    /// Required publication position.
    pub publication_position: u64,
    /// Required checkpoint payload ID.
    pub payload: TypedId,
}

/// Land-only facts for roles 5 and 6.
#[derive(Debug, Clone, Copy)]
pub struct LandPathFacts<'a> {
    /// Journal prefix size through the land (`seq + 1`).
    pub receipt_prefix_size: u64,
    /// Caller-computed journal prefix root through the land.
    pub receipt_prefix_root: &'a [u8],
    /// Exact authority-event payload bytes of the adjacent type-10 seal.
    pub seal_event: &'a [u8],
}

/// Leaf bytes whose hashes are commitments for mandatory inclusion roles.
#[derive(Debug, Clone, Copy)]
pub struct SubjectPathFacts<'a> {
    /// Exact authority-event payload bytes at manifest `seq`.
    pub journal_event: &'a [u8],
    /// Exact projected envelope bytes at manifest `index`.
    pub projected_envelope: &'a [u8],
    /// Land-only seal and receipt-prefix facts; absent for an artifact.
    pub land: Option<LandPathFacts<'a>>,
}

/// One required historical inclusion proof in role 7.
#[derive(Debug, Clone)]
pub struct HistoricalInclusionNeed<'a> {
    /// Log carrying the leaf.
    pub log: [u8; 16],
    /// Exact destination checkpoint payload ID.
    pub head_payload: TypedId,
    /// Required leaf index.
    pub index: u64,
    /// Required tree size.
    pub size: u64,
    /// Exact leaf bytes whose native leaf hash is the source commitment.
    pub leaf: &'a [u8],
}

/// One required historical consistency proof in role 7.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalExtensionNeed {
    /// Log extended.
    pub log: [u8; 16],
    /// Exact destination checkpoint payload ID.
    pub head_payload: TypedId,
    /// Required old tree size.
    pub old_size: u64,
    /// Required new tree size.
    pub new_size: u64,
    /// Known old root digest.
    pub old_root: Vec<u8>,
}

/// Caller-supplied exact expectation for one role-7 path.
#[derive(Debug, Clone)]
pub enum HistoricalPathNeed<'a> {
    /// Inclusion of historical event or marker evidence.
    Inclusion(HistoricalInclusionNeed<'a>),
    /// Extension evidence for a historical transition.
    Extension(HistoricalExtensionNeed),
}

/// Pure certificate-use validation boundary.
///
/// This trait is implemented by [`CertificateLifecycle`]. Tests and adapters
/// may provide another pure implementation, but a verifier that silently
/// accepts every use defeats the task-2.3 binding and is not suitable for
/// production verification.
pub trait CheckpointUsageVerifier: fmt::Debug {
    /// Verifies the lifecycle dimensions of one decoded checkpoint.
    fn verify_usage_at(
        &self,
        checkpoint: &CheckpointV2,
        repo: Option<[u8; 16]>,
        position: u64,
    ) -> Result<(), LifecycleError>;
}

impl CheckpointUsageVerifier for CertificateLifecycle {
    fn verify_usage_at(
        &self,
        checkpoint: &CheckpointV2,
        repo: Option<[u8; 16]>,
        position: u64,
    ) -> Result<(), LifecycleError> {
        CertificateLifecycle::verify_checkpoint_usage(self, checkpoint, repo, position).map(|_| ())
    }
}

/// Pure detached native-head signature verification boundary.
///
/// Return `Some(true)` for a valid signature, `Some(false)` for a malformed or
/// invalid signature, and `None` when the algorithm is not enabled. The decoded
/// checkpoint is supplied so implementations can resolve the exact certificate
/// and signer-component keys outside the sans-I/O core.
pub trait NativeHeadSignatureVerifier: fmt::Debug {
    /// Verifies `signature` over `payload` for the decoded checkpoint.
    fn verify_checkpoint_signature(
        &self,
        checkpoint: &CheckpointV2,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool>;
}

impl<F> NativeHeadSignatureVerifier for F
where
    F: Fn(&CheckpointV2, &[u8], &[u8], &[u8]) -> Option<bool> + fmt::Debug,
{
    fn verify_checkpoint_signature(
        &self,
        checkpoint: &CheckpointV2,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        self(checkpoint, payload, algorithm, signature)
    }
}

/// Inputs to native role-path verification.
pub struct RolePathInput<'a> {
    /// Decoded capsule whose sections 3 and 4 are read.
    pub capsule: &'a Capsule<'a>,
    /// Profiles active in the authority domain.
    pub profiles: &'a ProfileSet,
    /// External native-log pins.
    pub pins: NativeRolePins,
    /// Injected native hash implementation.
    pub hasher: &'a dyn NativeHasher,
    /// Injected certificate-use verifier.
    pub usage: &'a dyn CheckpointUsageVerifier,
    /// Injected checkpoint signature verifier.
    pub signatures: &'a dyn NativeHeadSignatureVerifier,
    /// Trusted prior target head, if this is a warm proof extending one.
    pub prior_target: Option<&'a TrustedNativeHead>,
    /// Trusted prior journal head, if this is a warm proof extending one.
    pub prior_journal: Option<&'a TrustedNativeHead>,
    /// Exact leaf bytes for mandatory inclusion roles.
    pub subject: SubjectPathFacts<'a>,
    /// Required additional historical heads in section 3.
    pub historical_heads: &'a [HistoricalHeadNeed],
    /// Required additional historical paths in section 4.
    pub historical_paths: &'a [HistoricalPathNeed<'a>],
}

impl fmt::Debug for RolePathInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RolePathInput")
            .field("pins", &self.pins)
            .field("prior_target", &self.prior_target)
            .field("prior_journal", &self.prior_journal)
            .field("historical_heads", &self.historical_heads)
            .finish_non_exhaustive()
    }
}

/// A section-3 head after pin, certificate and signature validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNativeHead {
    /// Role in which the head appeared.
    pub role: NativeHeadRole,
    /// Native `ID` of the exact checkpoint payload.
    pub payload_id: TypedId,
    /// Decoded checkpoint.
    pub checkpoint: CheckpointV2,
    /// Exact signed native-head bytes.
    pub signed_head: Vec<u8>,
}

/// Verified section-3 census returned after all section-4 paths pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNativeRolePaths {
    /// Native-hash digest binding the manifest and exact sections 3, 4 and 8
    /// of the capsule whose heads verified.
    pub capsule_binding: TypedId,
    /// Covering target head (role 2).
    pub target_cover: VerifiedNativeHead,
    /// Identity anchor adjacent to the target cover (role 3).
    pub target_anchor: VerifiedNativeHead,
    /// Covering authority-journal head (role 4).
    pub journal_cover: VerifiedNativeHead,
    /// Identity anchor adjacent to the journal cover (role 5).
    pub journal_anchor: VerifiedNativeHead,
    /// Prior target head when a trusted pin is extended (role 1).
    pub prior_target: Option<VerifiedNativeHead>,
    /// Prior journal head when a trusted pin is extended (role 7).
    pub prior_journal: Option<VerifiedNativeHead>,
    /// Additional historical heads (role 6), in section order.
    pub historical_heads: Vec<VerifiedNativeHead>,
}

fn native_digest(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    bytes: &[u8],
    field: &'static str,
) -> Result<Vec<u8>, RolePathError> {
    let Some(digest) = hasher.hash(alg, bytes) else {
        return Err(err(RolePathErrorKind::NotEnabled, field));
    };
    if digest.len() != alg.width() {
        return Err(err(RolePathErrorKind::NotEnabled, field));
    }
    Ok(digest)
}

fn capsule_stage_binding(
    capsule: &Capsule<'_>,
    alg: HashAlg,
    hasher: &dyn NativeHasher,
) -> Result<TypedId, RolePathError> {
    let preimage = pqvcs_wire::capsule::stage_binding_preimage(capsule).map_err(lift_record)?;
    let digest = native_digest(hasher, alg, &preimage, "capsuleBinding")?;
    Ok(TypedId { alg, digest })
}

fn typed_root(root: &(Vec<u8>, Vec<u8>), field: &'static str) -> Result<TypedId, RolePathError> {
    let alg = match root.0.as_slice() {
        b"sha384" => HashAlg::Sha384,
        b"sha512" => HashAlg::Sha512,
        _ => return Err(err(RolePathErrorKind::InvalidValue, field)),
    };
    if root.1.len() != alg.width() {
        return Err(err(RolePathErrorKind::Malformed, field));
    }
    Ok(TypedId {
        alg,
        digest: root.1.clone(),
    })
}

fn check_alg(id: &TypedId, expected: HashAlg, field: &'static str) -> Result<(), RolePathError> {
    if id.alg == expected && id.digest.len() == expected.width() {
        Ok(())
    } else {
        Err(err(RolePathErrorKind::ScopeMismatch, field))
    }
}

fn validate_head(
    item: &NativeHeadItem,
    pin: &CheckpointPin,
    repo_binding: Option<[u8; 16]>,
    input: &RolePathInput<'_>,
) -> Result<VerifiedNativeHead, RolePathError> {
    if item.log != pin.log {
        return Err(err(RolePathErrorKind::ScopeMismatch, "log"));
    }
    let checkpoint =
        checkpoint_v2::decode(&item.payload, input.profiles, pin).map_err(lift_wire)?;
    if checkpoint.publication_position != item.publication_position {
        return Err(err(RolePathErrorKind::ScopeMismatch, "publicationPosition"));
    }
    if checkpoint.native_hash != input.pins.native_hash.name() {
        return Err(err(RolePathErrorKind::ScopeMismatch, "nativeHash"));
    }
    for (root, field) in [
        (&checkpoint.native_root, "nativeRoot"),
        (&checkpoint.cut_root, "cutRoot"),
        (&checkpoint.identity_root, "identityRoot"),
    ] {
        let root = typed_root(root, field)?;
        check_alg(&root, input.pins.native_hash, field)?;
    }
    if checkpoint.header.algorithm != item.signature_algorithm {
        return Err(err(RolePathErrorKind::ScopeMismatch, "sigAlg"));
    }
    let Some(signature_valid) = input.signatures.verify_checkpoint_signature(
        &checkpoint,
        &item.payload,
        &item.signature_algorithm,
        &item.signature,
    ) else {
        return Err(err(RolePathErrorKind::NotEnabled, "sigAlg"));
    };
    if !signature_valid {
        return Err(err(RolePathErrorKind::ScopeMismatch, "sig"));
    }
    let repo = if checkpoint.kind == CheckpointKind::Repo {
        repo_binding
    } else {
        None
    };
    let Some(usage_position) = checkpoint.cut_size.checked_sub(1) else {
        return Err(err(RolePathErrorKind::InvalidValue, "cutSize"));
    };
    input
        .usage
        .verify_usage_at(&checkpoint, repo, usage_position)
        .map_err(|_| err(RolePathErrorKind::ScopeMismatch, "certificate"))?;
    let digest = native_digest(
        input.hasher,
        input.pins.native_hash,
        &item.payload,
        "checkpointPayload",
    )?;
    Ok(VerifiedNativeHead {
        role: item.role,
        payload_id: TypedId {
            alg: input.pins.native_hash,
            digest,
        },
        checkpoint,
        signed_head: item.signed_head.clone(),
    })
}

fn check_adjacent_anchor(
    cover: &VerifiedNativeHead,
    anchor: &VerifiedNativeHead,
) -> Result<(), RolePathError> {
    if anchor.checkpoint.origin != cover.checkpoint.origin {
        return Err(err(RolePathErrorKind::ScopeMismatch, "origin"));
    }
    if anchor.checkpoint.publication_position != cover.checkpoint.anchor_index {
        return Err(err(RolePathErrorKind::ScopeMismatch, "anchorIndex"));
    }
    if cover.checkpoint.anchor_payload_hash != anchor.payload_id.digest {
        return Err(err(RolePathErrorKind::ScopeMismatch, "anchorPayloadHash"));
    }
    if cover.checkpoint.cut_size != anchor.checkpoint.cut_size
        || cover.checkpoint.cut_root != anchor.checkpoint.cut_root
    {
        return Err(err(RolePathErrorKind::ScopeMismatch, "cut"));
    }
    if cover.checkpoint.identity_size != anchor.checkpoint.identity_size
        || cover.checkpoint.identity_root != anchor.checkpoint.identity_root
    {
        return Err(err(RolePathErrorKind::ScopeMismatch, "identity"));
    }
    if cover.checkpoint.identity_size != anchor.checkpoint.size
        || cover.checkpoint.identity_root != anchor.checkpoint.native_root
    {
        return Err(err(RolePathErrorKind::ScopeMismatch, "identityAnchor"));
    }
    Ok(())
}

fn check_covering_journal_cut(
    target_cover: &VerifiedNativeHead,
    journal_cover: &VerifiedNativeHead,
) -> Result<(), RolePathError> {
    if target_cover.checkpoint.cut_size != journal_cover.checkpoint.size
        || target_cover.checkpoint.cut_root != journal_cover.checkpoint.native_root
    {
        return Err(err(RolePathErrorKind::ScopeMismatch, "journalCut"));
    }
    Ok(())
}

fn check_prior_pin(
    pin: &TrustedNativeHead,
    prior: &VerifiedNativeHead,
    cover: &VerifiedNativeHead,
) -> Result<(), RolePathError> {
    if pin.payload != prior.payload_id {
        return Err(err(RolePathErrorKind::ScopeMismatch, "priorPayload"));
    }
    let prior_root = typed_root(&prior.checkpoint.native_root, "nativeRoot")?;
    if pin.size != prior.checkpoint.size || pin.root != prior_root {
        return Err(err(RolePathErrorKind::ScopeMismatch, "priorPin"));
    }
    if prior.checkpoint.size > cover.checkpoint.size {
        return Err(err(RolePathErrorKind::MonotonicityViolation, "size"));
    }
    if prior.checkpoint.size == cover.checkpoint.size
        && prior.checkpoint.native_root != cover.checkpoint.native_root
    {
        return Err(err(RolePathErrorKind::ScopeMismatch, "sameSizeRoot"));
    }
    checkpoint_v2::check_successor(&prior.checkpoint, &cover.checkpoint).map_err(lift_wire)
}

fn pin_for_historical(pins: NativeRolePins, need: &HistoricalHeadNeed) -> CheckpointPin {
    CheckpointPin {
        domain: pins.domain,
        log: need.log,
        kind: need.kind,
    }
}

struct HeadSet {
    target_cover: VerifiedNativeHead,
    target_anchor: VerifiedNativeHead,
    journal_cover: VerifiedNativeHead,
    journal_anchor: VerifiedNativeHead,
    prior_target: Option<VerifiedNativeHead>,
    prior_journal: Option<VerifiedNativeHead>,
    historical: Vec<VerifiedNativeHead>,
}

fn encoded_item_cmp(left: &[u8], right: &[u8]) -> std::cmp::Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn check_canonical_items(items: &[&[u8]], field: &'static str) -> Result<(), RolePathError> {
    let mut previous: Option<&[u8]> = None;
    for item in items {
        if previous.is_some_and(|p| encoded_item_cmp(p, item) != std::cmp::Ordering::Less) {
            return Err(err(RolePathErrorKind::InvalidValue, field));
        }
        previous = Some(item);
    }
    Ok(())
}

fn check_signed_head_bytes(
    exact_bytes: &mut BTreeMap<TypedId, Vec<u8>>,
    head: &VerifiedNativeHead,
) -> Result<(), RolePathError> {
    if let Some(previous) = exact_bytes.get(&head.payload_id) {
        if previous != &head.signed_head {
            return Err(err(RolePathErrorKind::ScopeMismatch, "signedNativeHead"));
        }
    } else {
        exact_bytes.insert(head.payload_id.clone(), head.signed_head.clone());
    }
    Ok(())
}

fn decode_heads(input: &RolePathInput<'_>) -> Result<HeadSet, RolePathError> {
    let section = input
        .capsule
        .section(HEAD_SECTION)
        .ok_or_else(|| err(RolePathErrorKind::Incomplete, "section3"))?;
    check_canonical_items(&section.items, "section3.order")?;
    if input.capsule.manifest.domain != input.pins.domain {
        return Err(err(RolePathErrorKind::ScopeMismatch, "manifest.domain"));
    }
    if input
        .pins
        .target_repo
        .is_some_and(|repo| repo != input.capsule.manifest.repo)
    {
        return Err(err(RolePathErrorKind::ScopeMismatch, "manifest.repo"));
    }

    let mut singletons: BTreeMap<NativeHeadRole, VerifiedNativeHead> = BTreeMap::new();
    let mut historical_items = Vec::new();
    let mut exact_bytes: BTreeMap<TypedId, Vec<u8>> = BTreeMap::new();
    for raw in &section.items {
        let item = NativeHeadItem::decode(raw)?;
        let pin = match item.role {
            NativeHeadRole::PriorTarget | NativeHeadRole::TargetCover => input.pins.target(),
            NativeHeadRole::TargetAnchor | NativeHeadRole::JournalAnchor => input.pins.identity(),
            NativeHeadRole::JournalCover | NativeHeadRole::PriorJournal => input.pins.journal(),
            NativeHeadRole::Historical => {
                historical_items.push(item);
                continue;
            }
        };
        let repo_binding = if pin.kind == CheckpointKind::Repo {
            input.pins.target_repo
        } else {
            None
        };
        let head = validate_head(&item, &pin, repo_binding, input)?;
        check_signed_head_bytes(&mut exact_bytes, &head)?;
        if singletons.insert(item.role, head).is_some() {
            return Err(err(RolePathErrorKind::InvalidValue, "duplicateHeadRole"));
        }
    }

    let mut head_needs = BTreeMap::new();
    for (index, need) in input.historical_heads.iter().enumerate() {
        if head_needs
            .insert((need.log, need.publication_position), index)
            .is_some()
        {
            return Err(err(RolePathErrorKind::InvalidValue, "historicalHeadNeed"));
        }
    }
    let mut used_needs = BTreeSet::new();
    let mut historical = Vec::new();
    for item in &historical_items {
        let Some(need_index) = head_needs
            .get(&(item.log, item.publication_position))
            .copied()
        else {
            return Err(err(
                RolePathErrorKind::InvalidValue,
                "unexpectedHistoricalHead",
            ));
        };
        if !used_needs.insert(need_index) {
            return Err(err(
                RolePathErrorKind::InvalidValue,
                "duplicateHistoricalHead",
            ));
        }
        let need = input
            .historical_heads
            .get(need_index)
            .ok_or_else(|| err(RolePathErrorKind::InvalidValue, "historicalHeadNeed"))?;
        let pin = pin_for_historical(input.pins, need);
        let head = validate_head(item, &pin, need.repo, input)?;
        if head.payload_id != need.payload {
            return Err(err(RolePathErrorKind::ScopeMismatch, "historicalPayload"));
        }
        check_signed_head_bytes(&mut exact_bytes, &head)?;
        historical.push(head);
    }
    if used_needs.len() != input.historical_heads.len() {
        return Err(err(RolePathErrorKind::Incomplete, "historicalHead"));
    }

    let take = |role: NativeHeadRole,
                map: &mut BTreeMap<NativeHeadRole, VerifiedNativeHead>|
     -> Result<VerifiedNativeHead, RolePathError> {
        map.remove(&role)
            .ok_or_else(|| err(RolePathErrorKind::Incomplete, "headRole"))
    };
    let target_cover = take(NativeHeadRole::TargetCover, &mut singletons)?;
    let target_anchor = take(NativeHeadRole::TargetAnchor, &mut singletons)?;
    let journal_cover = take(NativeHeadRole::JournalCover, &mut singletons)?;
    let journal_anchor = take(NativeHeadRole::JournalAnchor, &mut singletons)?;
    let prior_target = singletons.remove(&NativeHeadRole::PriorTarget);
    let prior_journal = singletons.remove(&NativeHeadRole::PriorJournal);

    let already_present = [
        &target_cover,
        &target_anchor,
        &journal_cover,
        &journal_anchor,
    ]
    .into_iter()
    .chain(prior_target.iter())
    .chain(prior_journal.iter())
    .any(|head| {
        historical
            .iter()
            .any(|extra| extra.payload_id == head.payload_id)
    });
    if already_present {
        return Err(err(
            RolePathErrorKind::InvalidValue,
            "duplicateHistoricalHead",
        ));
    }

    match (input.prior_target, prior_target.as_ref()) {
        (Some(pin), Some(head)) => check_prior_pin(pin, head, &target_cover)?,
        (Some(_), None) => return Err(err(RolePathErrorKind::Incomplete, "priorTargetHead")),
        (None, Some(_)) => return Err(err(RolePathErrorKind::InvalidValue, "unusedPriorTarget")),
        (None, None) => {}
    }
    match (input.prior_journal, prior_journal.as_ref()) {
        (Some(pin), Some(head)) => check_prior_pin(pin, head, &journal_cover)?,
        (Some(_), None) => return Err(err(RolePathErrorKind::Incomplete, "priorJournalHead")),
        (None, Some(_)) => return Err(err(RolePathErrorKind::InvalidValue, "unusedPriorJournal")),
        (None, None) => {}
    }

    check_adjacent_anchor(&target_cover, &target_anchor)?;
    check_adjacent_anchor(&journal_cover, &journal_anchor)?;
    check_covering_journal_cut(&target_cover, &journal_cover)?;
    Ok(HeadSet {
        target_cover,
        target_anchor,
        journal_cover,
        journal_anchor,
        prior_target,
        prior_journal,
        historical,
    })
}

fn check_head_endpoint(
    item: &NativeProofItem,
    head: &VerifiedNativeHead,
) -> Result<(), RolePathError> {
    if item.to_head_payload == head.payload_id {
        Ok(())
    } else {
        Err(err(RolePathErrorKind::ScopeMismatch, "toHeadPayload"))
    }
}

fn verify_inclusion_role(
    item: &NativeProofItem,
    head: &VerifiedNativeHead,
    expected_log: [u8; 16],
    expected_index: u64,
    leaf: &[u8],
    input: &RolePathInput<'_>,
) -> Result<(), RolePathError> {
    check_head_endpoint(item, head)?;
    let NativeProofBody::Inclusion(path) = &item.proof else {
        return Err(err(RolePathErrorKind::InvalidValue, "proof.kind"));
    };
    if path.log != expected_log {
        return Err(err(RolePathErrorKind::ScopeMismatch, "proof.log"));
    }
    if path.index != expected_index {
        return Err(err(RolePathErrorKind::ScopeMismatch, "proof.index"));
    }
    if path.size != head.checkpoint.size {
        return Err(err(RolePathErrorKind::ScopeMismatch, "proof.size"));
    }
    let leaf_hash = leaf_digest(input.hasher, input.pins.native_hash, leaf)?;
    if item.from_commitment != leaf_hash {
        return Err(err(RolePathErrorKind::ScopeMismatch, "fromCommitment"));
    }
    let root = typed_root(&head.checkpoint.native_root, "nativeRoot")?;
    check_alg(&root, input.pins.native_hash, "nativeRoot")?;
    verify_inclusion_math(
        input.hasher,
        input.pins.native_hash,
        &leaf_hash,
        path.index,
        path.size,
        &path.siblings,
        &root.digest,
    )
}

fn verify_consistency_role(
    item: &NativeProofItem,
    head: &VerifiedNativeHead,
    expected_log: [u8; 16],
    expected_old_size: u64,
    expected_old_root: &[u8],
    input: &RolePathInput<'_>,
) -> Result<(), RolePathError> {
    check_head_endpoint(item, head)?;
    let NativeProofBody::Consistency(path) = &item.proof else {
        return Err(err(RolePathErrorKind::InvalidValue, "proof.kind"));
    };
    if path.log != expected_log {
        return Err(err(RolePathErrorKind::ScopeMismatch, "proof.log"));
    }
    if path.old_size != expected_old_size {
        return Err(err(RolePathErrorKind::ScopeMismatch, "proof.oldSize"));
    }
    if path.new_size != head.checkpoint.size {
        return Err(err(RolePathErrorKind::ScopeMismatch, "proof.newSize"));
    }
    if item.from_commitment != expected_old_root {
        return Err(err(RolePathErrorKind::ScopeMismatch, "fromCommitment"));
    }
    let new_root = typed_root(&head.checkpoint.native_root, "nativeRoot")?;
    check_alg(&new_root, input.pins.native_hash, "nativeRoot")?;
    verify_consistency_math(
        input.hasher,
        input.pins.native_hash,
        path.old_size,
        path.new_size,
        expected_old_root,
        &new_root.digest,
        &path.siblings,
    )
}

fn verify_one_proof(
    item: &NativeProofItem,
    heads: &HeadSet,
    input: &RolePathInput<'_>,
) -> Result<(), RolePathError> {
    let manifest = &input.capsule.manifest;
    match item.role {
        NativeProofRole::SubjectJournal => verify_inclusion_role(
            item,
            &heads.journal_cover,
            input.pins.journal_log,
            manifest.seq,
            input.subject.journal_event,
            input,
        ),
        NativeProofRole::ProjectedTarget => verify_inclusion_role(
            item,
            &heads.target_cover,
            input.pins.target_log,
            manifest.index,
            input.subject.projected_envelope,
            input,
        ),
        NativeProofRole::PriorTargetExtension => {
            let prior = heads
                .prior_target
                .as_ref()
                .ok_or_else(|| err(RolePathErrorKind::Incomplete, "priorTargetHead"))?;
            let old_root = typed_root(&prior.checkpoint.native_root, "nativeRoot")?.digest;
            verify_consistency_role(
                item,
                &heads.target_cover,
                input.pins.target_log,
                prior.checkpoint.size,
                &old_root,
                input,
            )
        }
        NativeProofRole::PriorJournalExtension => {
            let prior = heads
                .prior_journal
                .as_ref()
                .ok_or_else(|| err(RolePathErrorKind::Incomplete, "priorJournalHead"))?;
            let old_root = typed_root(&prior.checkpoint.native_root, "nativeRoot")?.digest;
            verify_consistency_role(
                item,
                &heads.journal_cover,
                input.pins.journal_log,
                prior.checkpoint.size,
                &old_root,
                input,
            )
        }
        NativeProofRole::ReceiptPrefixExtension => {
            let land = input
                .subject
                .land
                .ok_or_else(|| err(RolePathErrorKind::InvalidValue, "receiptPrefix"))?;
            verify_consistency_role(
                item,
                &heads.journal_cover,
                input.pins.journal_log,
                land.receipt_prefix_size,
                land.receipt_prefix_root,
                input,
            )
        }
        NativeProofRole::AdjacentSeal => {
            let land = input
                .subject
                .land
                .ok_or_else(|| err(RolePathErrorKind::InvalidValue, "seal"))?;
            let seal_index = manifest
                .seq
                .checked_add(1)
                .ok_or_else(|| err(RolePathErrorKind::InvalidValue, "seal.index"))?;
            verify_inclusion_role(
                item,
                &heads.journal_cover,
                input.pins.journal_log,
                seal_index,
                land.seal_event,
                input,
            )
        }
        NativeProofRole::Historical => unreachable!("historical paths are verified separately"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum HistoricalPathKey {
    Inclusion {
        log: [u8; 16],
        head_payload: TypedId,
        index: u64,
        size: u64,
    },
    Extension {
        log: [u8; 16],
        head_payload: TypedId,
        old_size: u64,
        new_size: u64,
    },
}

fn historical_item_key(item: &NativeProofItem) -> Option<HistoricalPathKey> {
    match &item.proof {
        NativeProofBody::Inclusion(path) if item.kind == NativeProofKind::Inclusion => {
            Some(HistoricalPathKey::Inclusion {
                log: path.log,
                head_payload: item.to_head_payload.clone(),
                index: path.index,
                size: path.size,
            })
        }
        NativeProofBody::Consistency(path) if item.kind == NativeProofKind::Consistency => {
            Some(HistoricalPathKey::Extension {
                log: path.log,
                head_payload: item.to_head_payload.clone(),
                old_size: path.old_size,
                new_size: path.new_size,
            })
        }
        _ => None,
    }
}

fn historical_need_key(need: &HistoricalPathNeed<'_>) -> HistoricalPathKey {
    match need {
        HistoricalPathNeed::Inclusion(expected) => HistoricalPathKey::Inclusion {
            log: expected.log,
            head_payload: expected.head_payload.clone(),
            index: expected.index,
            size: expected.size,
        },
        HistoricalPathNeed::Extension(expected) => HistoricalPathKey::Extension {
            log: expected.log,
            head_payload: expected.head_payload.clone(),
            old_size: expected.old_size,
            new_size: expected.new_size,
        },
    }
}

fn verify_historical_path(
    item: &NativeProofItem,
    need: &HistoricalPathNeed<'_>,
    heads: &HeadSet,
    input: &RolePathInput<'_>,
) -> Result<(), RolePathError> {
    let head_payload = match need {
        HistoricalPathNeed::Inclusion(expected) => &expected.head_payload,
        HistoricalPathNeed::Extension(expected) => &expected.head_payload,
    };
    let mandatory = [
        &heads.target_cover,
        &heads.target_anchor,
        &heads.journal_cover,
        &heads.journal_anchor,
    ];
    let head = mandatory
        .into_iter()
        .chain(heads.prior_target.iter())
        .chain(heads.prior_journal.iter())
        .chain(heads.historical.iter())
        .find(|head| head.payload_id == *head_payload)
        .ok_or_else(|| err(RolePathErrorKind::Incomplete, "historicalHead"))?;
    match need {
        HistoricalPathNeed::Inclusion(expected) => verify_inclusion_role(
            item,
            head,
            head.checkpoint.log,
            expected.index,
            expected.leaf,
            input,
        ),
        HistoricalPathNeed::Extension(expected) => verify_consistency_role(
            item,
            head,
            head.checkpoint.log,
            expected.old_size,
            &expected.old_root,
            input,
        ),
    }
}

fn verify_proofs(heads: &HeadSet, input: &RolePathInput<'_>) -> Result<(), RolePathError> {
    let section = input
        .capsule
        .section(PROOF_SECTION)
        .ok_or_else(|| err(RolePathErrorKind::Incomplete, "section4"))?;
    check_canonical_items(&section.items, "section4.order")?;
    let mut seen = BTreeSet::new();
    let mut historical_items = Vec::new();
    for raw in &section.items {
        let item = NativeProofItem::decode(raw)?;
        if item.role == NativeProofRole::Historical {
            historical_items.push(item);
            continue;
        }
        if !seen.insert(item.role) {
            return Err(err(RolePathErrorKind::InvalidValue, "duplicateProofRole"));
        }
        verify_one_proof(&item, heads, input)?;
    }

    for required in [
        NativeProofRole::SubjectJournal,
        NativeProofRole::ProjectedTarget,
    ] {
        if !seen.contains(&required) {
            return Err(err(RolePathErrorKind::Incomplete, "proofRole"));
        }
    }
    let target_prior_required = input.prior_target.is_some();
    let journal_prior_required = input.prior_journal.is_some();
    if target_prior_required != seen.contains(&NativeProofRole::PriorTargetExtension)
        || journal_prior_required != seen.contains(&NativeProofRole::PriorJournalExtension)
    {
        return Err(err(RolePathErrorKind::Incomplete, "priorProof"));
    }

    let is_land = input.capsule.manifest.subject_kind == SubjectKind::Land;
    let has_receipt_path = seen.contains(&NativeProofRole::ReceiptPrefixExtension);
    let has_seal_path = seen.contains(&NativeProofRole::AdjacentSeal);
    if is_land {
        let land = input
            .subject
            .land
            .ok_or_else(|| err(RolePathErrorKind::Incomplete, "landFacts"))?;
        let expected_prefix = input
            .capsule
            .manifest
            .seq
            .checked_add(1)
            .ok_or_else(|| err(RolePathErrorKind::InvalidValue, "receiptPrefix.size"))?;
        if land.receipt_prefix_size != expected_prefix {
            return Err(err(RolePathErrorKind::ScopeMismatch, "receiptPrefix.size"));
        }
        if !has_receipt_path || !has_seal_path {
            return Err(err(RolePathErrorKind::Incomplete, "landProof"));
        }
    } else if input.subject.land.is_some() || has_receipt_path || has_seal_path {
        return Err(err(RolePathErrorKind::InvalidValue, "landProof"));
    }

    let mut path_needs = BTreeMap::new();
    for (index, need) in input.historical_paths.iter().enumerate() {
        if path_needs
            .insert(historical_need_key(need), index)
            .is_some()
        {
            return Err(err(RolePathErrorKind::InvalidValue, "historicalPathNeed"));
        }
    }
    let mut used = BTreeSet::new();
    for item in &historical_items {
        let Some(key) = historical_item_key(item) else {
            return Err(err(RolePathErrorKind::InvalidValue, "historicalPath"));
        };
        let Some(need_index) = path_needs.get(&key).copied() else {
            return Err(err(RolePathErrorKind::InvalidValue, "unusedPath"));
        };
        if !used.insert(need_index) {
            return Err(err(
                RolePathErrorKind::InvalidValue,
                "duplicateHistoricalPath",
            ));
        }
        let need = input
            .historical_paths
            .get(need_index)
            .ok_or_else(|| err(RolePathErrorKind::InvalidValue, "historicalPathNeed"))?;
        verify_historical_path(item, need, heads, input)?;
    }
    if used.len() != input.historical_paths.len() {
        return Err(err(RolePathErrorKind::Incomplete, "historicalPath"));
    }
    Ok(())
}

/// Verifies capsule sections 3 and 4 as one role-indexed native proof census.
///
/// The returned heads are the only heads under which section-4 paths verified.
/// Publication-chain proofs for the heads themselves are sections 9/10 and are
/// deliberately outside this reader; so are subject replay and policy verdicts.
pub fn verify_native_role_paths(
    input: &RolePathInput<'_>,
) -> Result<VerifiedNativeRolePaths, RolePathError> {
    let capsule_binding =
        capsule_stage_binding(input.capsule, input.pins.native_hash, input.hasher)?;
    let heads = decode_heads(input)?;
    verify_proofs(&heads, input)?;
    Ok(VerifiedNativeRolePaths {
        capsule_binding,
        target_cover: heads.target_cover,
        target_anchor: heads.target_anchor,
        journal_cover: heads.journal_cover,
        journal_anchor: heads.journal_anchor,
        prior_target: heads.prior_target,
        prior_journal: heads.prior_journal,
        historical_heads: heads.historical,
    })
}
