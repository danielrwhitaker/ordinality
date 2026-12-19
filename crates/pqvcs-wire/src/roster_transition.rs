//! Authorized witness-roster transitions (M7 task 1.4).
//!
//! This module implements the candidate `rostertransition/v1` payload and the
//! sans-I/O verification reducer that turns a signed transition package into a
//! [`VerifiedRosterEpoch`]. The reducer replays authorization facts; it does
//! not treat a recovered non-zero epoch integer as authority. Cryptographic
//! signature verification and validation of the prior-authority and
//! policy-commit evidence are injected through [`RosterTransitionVerifier`],
//! while this module owns the canonical bytes, digest binding, epoch chain,
//! scope comparison, roster continuity, key-retirement and path-bound rules.
//!
//! The transition payload layout is the M7 candidate layout from the design:
//!
//! ```text
//! T = tag(rostertransition/v1) || SH || CTX || D(team) || B(target)
//!   || D(publicationLog) || B(origin) || K(priorPolicyDigest)
//!   || U(fromEpoch) || K(fromRoster) || K(previousTransition)
//!   || U(toEpoch) || K(toRoster) || B(nextRosterBytes)
//!   || U(lastOldSize) || ID(lastOldRoot) || K(lastOldReceipt)
//! transition package = S(T) || B(authorityEvidence) || B(policyCommitEvidence)
//! ```
//!
//! `S(T)` is the M4 signature wrapper `B(T) || B(signature algorithm) ||
//! B(signature)`. Offsets reported by [`RosterTransitionError`] during package
//! verification are absolute offsets in the complete package bytes. Offsets
//! reported while constructing a genesis epoch are offsets in the bare roster
//! bytes. Typed-pin checks have no byte input and report offset zero.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use aws_lc_rs::digest;

use crate::config::ProfileSet;
use crate::hosted_witness::WitnessRosterPin;
use crate::rec_codec::{
    put_b, put_id, put_u64, Ctx, Reader, RecordError, RecordErrorKind, SignedHeader, Span, TypedId,
    MAX_RECORD_BYTES,
};
use crate::signer_roster::{Roster, MAX_NOTE_KEY_BYTES, MAX_ORIGIN_BYTES};

const MAX_SIG_ALG_BYTES: usize = 64;
const MAX_SIGNATURE_BYTES: usize = 65_536;

/// Exact candidate transition tag, including its terminal NUL.
pub const TAG: &[u8] = b"pqvcs/rostertransition/v1\0";
/// Maximum bytes in one transition payload `T`.
pub const MAX_TRANSITION_BYTES: usize = MAX_RECORD_BYTES;
/// Maximum bytes in one canonical roster nested in a transition.
pub const MAX_TRANSITION_ROSTER_BYTES: usize = MAX_RECORD_BYTES;
/// Maximum bytes in one complete transition package.
///
/// The design bounds the payload and each roster explicitly. The package also
/// carries two evidence byte strings, so the reducer uses this separate outer
/// budget to keep decoding bounded before allocation.
pub const MAX_TRANSITION_PACKAGE_BYTES: usize = 1_048_576;
/// Maximum bytes in the target name.
pub const MAX_TRANSITION_TARGET_BYTES: usize = 4_096;
/// Maximum operators in a canonical witness roster selected by a transition.
pub const MAX_TRANSITION_ROSTER_OPERATORS: usize = 64;
/// Maximum transitions replayed from one independently trusted anchor.
pub const MAX_TRANSITIONS_PER_PATH: usize = 64;
/// Maximum bytes in either opaque evidence input.
pub const MAX_TRANSITION_EVIDENCE_BYTES: usize = MAX_RECORD_BYTES;
/// Transition ID used at genesis: forty-eight zero bytes.
pub const GENESIS_TRANSITION_ID: [u8; 48] = [0u8; 48];

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn add(base: usize, offset: usize) -> usize {
    base.saturating_add(offset)
}

fn err(kind: RecordErrorKind, field: &'static str, offset: usize) -> RosterTransitionError {
    RosterTransitionError {
        kind,
        field,
        offset,
    }
}

fn nested(error: RosterTransitionError, base: usize) -> RosterTransitionError {
    RosterTransitionError {
        offset: add(base, error.offset),
        ..error
    }
}

fn malformed(field: &'static str, offset: usize) -> RosterTransitionError {
    err(RecordErrorKind::Malformed, field, offset)
}

fn invalid(field: &'static str, offset: usize) -> RosterTransitionError {
    err(RecordErrorKind::InvalidValue, field, offset)
}

fn scope(field: &'static str, offset: usize) -> RosterTransitionError {
    err(RecordErrorKind::ScopeMismatch, field, offset)
}

fn monotone(field: &'static str, offset: usize) -> RosterTransitionError {
    err(RecordErrorKind::MonotonicityViolation, field, offset)
}

fn not_enabled(field: &'static str, offset: usize) -> RosterTransitionError {
    err(RecordErrorKind::NotEnabled, field, offset)
}

/// A roster-transition decoding or validation refusal.
///
/// The error kind intentionally reuses the canonical M4 record-error labels;
/// `field` identifies the stable logical binding and `offset` identifies the
/// decisive byte location for byte inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RosterTransitionError {
    /// Canonical structural or semantic failure kind.
    pub kind: RecordErrorKind,
    /// Stable field or binding name.
    pub field: &'static str,
    /// Zero-based offset of the decisive byte, or zero for typed inputs.
    pub offset: usize,
}

impl RosterTransitionError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        self.kind.code()
    }

    fn at_base(self, base: usize) -> Self {
        Self {
            offset: add(base, self.offset),
            ..self
        }
    }
}

impl fmt::Display for RosterTransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {} byte {}", self.code(), self.field, self.offset)
    }
}

impl Error for RosterTransitionError {}

/// Exact policy pin under which a roster epoch is authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RosterPolicyPin {
    /// Stable policy identity.
    pub policy_id: [u8; 48],
    /// Canonical domain-separated digest of the exact policy bytes.
    pub digest: [u8; 48],
    /// Monotonic policy epoch.
    pub epoch: u64,
}

/// Stable scope shared by the authority journal, repository, target and witness log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterEpochScope {
    /// Authority domain.
    pub authority_domain: [u8; 16],
    /// Authority journal.
    pub journal: [u8; 16],
    /// Nonempty repository identifier.
    pub repository: [u8; 16],
    /// Hosted team identifier.
    pub team: [u8; 16],
    /// Canonical target bytes.
    pub target: Vec<u8>,
    /// Publication log identifier.
    pub publication_log: [u8; 16],
    /// Exact publication origin bytes.
    pub origin: Vec<u8>,
}

/// Independent caller pins used when constructing or advancing a roster epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterScopePins<'a> {
    /// Signature profiles admitted by the independently pinned log configuration.
    pub profiles: ProfileSet,
    /// Authority domain.
    pub authority_domain: [u8; 16],
    /// Authority journal.
    pub journal: [u8; 16],
    /// Nonempty repository identifier.
    pub repository: [u8; 16],
    /// Hosted team identifier.
    pub team: [u8; 16],
    /// Canonical target bytes.
    pub target: &'a [u8],
    /// Publication log identifier.
    pub publication_log: [u8; 16],
    /// Exact publication origin bytes.
    pub origin: &'a [u8],
    /// Current exact predecessor policy pin.
    pub policy: RosterPolicyPin,
    /// Component Key_IDs of the authorized policy-change signer, in header order.
    pub policy_signer_key_ids: &'a [[u8; 48]],
    /// Publisher note key pinned separately from every operator key.
    pub witness_publisher_note_key: &'a [u8],
}

impl RosterScopePins<'_> {
    /// Validates local shape limits before untrusted bytes are decoded.
    pub fn validate(&self) -> Result<(), RosterTransitionError> {
        if self.target.is_empty() || self.target.len() > MAX_TRANSITION_TARGET_BYTES {
            return Err(invalid("pins.target", 0));
        }
        if self.origin.is_empty() || self.origin.len() > MAX_ORIGIN_BYTES {
            return Err(invalid("pins.origin", 0));
        }
        if self.policy_signer_key_ids.is_empty() {
            return Err(invalid("pins.policySignerKeyIds", 0));
        }
        let mut seen = BTreeSet::new();
        for key_id in self.policy_signer_key_ids {
            if !seen.insert(*key_id) {
                return Err(invalid("pins.policySignerKeyIds", 0));
            }
        }
        if self.witness_publisher_note_key.is_empty()
            || self.witness_publisher_note_key.len() > MAX_NOTE_KEY_BYTES
        {
            return Err(invalid("pins.witnessPublisherNoteKey", 0));
        }
        Ok(())
    }

    fn scope(&self) -> RosterEpochScope {
        RosterEpochScope {
            authority_domain: self.authority_domain,
            journal: self.journal,
            repository: self.repository,
            team: self.team,
            target: self.target.to_vec(),
            publication_log: self.publication_log,
            origin: self.origin.to_vec(),
        }
    }
}

/// Inclusive publication cut closing the preceding roster epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterTransitionCut {
    /// Inclusive old publication-log tree size.
    pub last_old_size: u64,
    /// Typed root at that size.
    pub last_old_root: TypedId,
    /// SHA-384 of the exact final old receipt.
    pub last_old_receipt: [u8; 48],
}

/// Quorum shape of one canonical roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterQuorumShape {
    /// Maximum faulty operators tolerated.
    pub f: u64,
    /// Required distinct operators.
    pub q: u64,
    /// Sorted distinct operator IDs.
    pub operators: Vec<[u8; 16]>,
}

impl RosterQuorumShape {
    fn of(roster: &Roster) -> Self {
        Self {
            f: roster.f,
            q: roster.q,
            operators: roster
                .operators
                .iter()
                .map(|operator| operator.id)
                .collect(),
        }
    }
}

/// A decoded candidate transition payload `T`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterTransition {
    /// Signed header of the authorized policy-change signer.
    pub header: SignedHeader,
    /// Authority scope; the policy epoch is the successor policy epoch.
    pub ctx: Ctx,
    /// Hosted team identifier.
    pub team: [u8; 16],
    /// Canonical target bytes.
    pub target: Vec<u8>,
    /// Publication log identifier.
    pub publication_log: [u8; 16],
    /// Publication origin bytes.
    pub origin: Vec<u8>,
    /// Canonical digest of the exact predecessor policy.
    pub prior_policy_digest: [u8; 48],
    /// Predecessor roster epoch.
    pub from_epoch: u64,
    /// SHA-384 of the exact predecessor roster encoding.
    pub from_roster: [u8; 48],
    /// Exact predecessor transition ID, zero only at genesis.
    pub previous_transition: [u8; 48],
    /// Successor roster epoch, exactly `from_epoch + 1`.
    pub to_epoch: u64,
    /// SHA-384 of the exact successor roster encoding.
    pub to_roster: [u8; 48],
    /// Exact canonical successor roster bytes.
    pub next_roster_bytes: Vec<u8>,
    /// Inclusive old publication-log tree size at the cut.
    pub last_old_size: u64,
    /// Typed root at the inclusive cut.
    pub last_old_root: TypedId,
    /// SHA-384 of the exact final old receipt.
    pub last_old_receipt: [u8; 48],
}

fn read_exact_tag(
    reader: &mut Reader<'_>,
    tag: &[u8],
    field: &'static str,
) -> Result<(), RosterTransitionError> {
    reader
        .tag(tag)
        .map_err(|error| err(error.kind, field, error.offset))
}

fn read_header(
    reader: &mut Reader<'_>,
    field: &'static str,
) -> Result<SignedHeader, RosterTransitionError> {
    reader
        .signed_header()
        .map_err(|error| err(error.kind, field, error.offset))
}

fn read_ctx(reader: &mut Reader<'_>, field: &'static str) -> Result<Ctx, RosterTransitionError> {
    reader
        .ctx()
        .map_err(|error| err(error.kind, field, error.offset))
}

fn read_d(reader: &mut Reader<'_>, field: &'static str) -> Result<[u8; 16], RosterTransitionError> {
    reader
        .d()
        .map_err(|error| err(error.kind, field, error.offset))
}

fn read_k(reader: &mut Reader<'_>, field: &'static str) -> Result<[u8; 48], RosterTransitionError> {
    reader
        .k()
        .map_err(|error| err(error.kind, field, error.offset))
}

fn read_u(reader: &mut Reader<'_>, field: &'static str) -> Result<u64, RosterTransitionError> {
    reader
        .u64()
        .map_err(|error| err(error.kind, field, error.offset))
}

fn read_id(reader: &mut Reader<'_>, field: &'static str) -> Result<TypedId, RosterTransitionError> {
    reader
        .id()
        .map_err(|error| err(error.kind, field, error.offset))
}

fn read_b<'a>(
    reader: &mut Reader<'a>,
    field: &'static str,
    max: usize,
) -> Result<Span<'a>, RosterTransitionError> {
    reader
        .b_max(max)
        .map_err(|error| err(error.kind, field, error.offset))
}

impl RosterTransition {
    /// Decodes exactly one candidate transition payload.
    pub fn decode(input: &[u8]) -> Result<Self, RosterTransitionError> {
        if input.len() > MAX_TRANSITION_BYTES {
            return Err(malformed("transition", 0));
        }
        let mut reader = Reader::new(input);
        read_exact_tag(&mut reader, TAG, "tag")?;
        let header = read_header(&mut reader, "SH")?;
        let ctx = read_ctx(&mut reader, "CTX")?;
        let team = read_d(&mut reader, "team")?;
        let target_span = read_b(&mut reader, "target", MAX_TRANSITION_TARGET_BYTES)?;
        if target_span.bytes.is_empty() {
            return Err(invalid("target", target_span.start));
        }
        let publication_log = read_d(&mut reader, "publicationLog")?;
        let origin_span = read_b(&mut reader, "origin", MAX_ORIGIN_BYTES)?;
        if origin_span.bytes.is_empty() {
            return Err(invalid("origin", origin_span.start));
        }
        let prior_policy_digest = read_k(&mut reader, "priorPolicyDigest")?;
        let from_epoch = read_u(&mut reader, "fromEpoch")?;
        let from_roster = read_k(&mut reader, "fromRoster")?;
        let previous_transition = read_k(&mut reader, "previousTransition")?;
        let to_epoch = read_u(&mut reader, "toEpoch")?;
        let to_roster = read_k(&mut reader, "toRoster")?;
        let next_roster_span = read_b(&mut reader, "nextRosterBytes", MAX_TRANSITION_ROSTER_BYTES)?;
        if next_roster_span.bytes.is_empty() {
            return Err(invalid("nextRosterBytes", next_roster_span.start));
        }
        let last_old_size = read_u(&mut reader, "lastOldSize")?;
        let last_old_root = read_id(&mut reader, "lastOldRoot")?;
        let last_old_receipt = read_k(&mut reader, "lastOldReceipt")?;
        reader
            .finish()
            .map_err(|error| err(error.kind, "transition", error.offset))?;
        Ok(Self {
            header,
            ctx,
            team,
            target: target_span.bytes.to_vec(),
            publication_log,
            origin: origin_span.bytes.to_vec(),
            prior_policy_digest,
            from_epoch,
            from_roster,
            previous_transition,
            to_epoch,
            to_roster,
            next_roster_bytes: next_roster_span.bytes.to_vec(),
            last_old_size,
            last_old_root,
            last_old_receipt,
        })
    }

    /// Canonical transition bytes; `encode(decode(b)) == b` for accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        put_b(&mut out, &self.team)?;
        put_b(&mut out, &self.target)?;
        put_b(&mut out, &self.publication_log)?;
        put_b(&mut out, &self.origin)?;
        put_b(&mut out, &self.prior_policy_digest)?;
        put_u64(&mut out, self.from_epoch);
        put_b(&mut out, &self.from_roster)?;
        put_b(&mut out, &self.previous_transition)?;
        put_u64(&mut out, self.to_epoch);
        put_b(&mut out, &self.to_roster)?;
        put_b(&mut out, &self.next_roster_bytes)?;
        put_u64(&mut out, self.last_old_size);
        put_id(&mut out, &self.last_old_root)?;
        put_b(&mut out, &self.last_old_receipt)?;
        Ok(out)
    }

    /// SHA-384 transition ID of the exact canonical payload bytes.
    pub fn transition_id(payload: &[u8]) -> [u8; 48] {
        sha384(payload)
    }
}

#[derive(Debug, Clone, Copy)]
struct TransitionPositions {
    header_profile: usize,
    header_key_ids: usize,
    ctx_domain: usize,
    ctx_journal: usize,
    ctx_repo: usize,
    ctx_target_log: usize,
    ctx_policy_epoch: usize,
    team: usize,
    target: usize,
    publication_log: usize,
    origin: usize,
    prior_policy_digest: usize,
    from_epoch: usize,
    from_roster: usize,
    previous_transition: usize,
    to_epoch: usize,
    to_roster: usize,
    next_roster: usize,
    last_old_size: usize,
    last_old_root: usize,
    last_old_receipt: usize,
}

fn transition_positions(transition: &RosterTransition) -> Result<TransitionPositions, RecordError> {
    let mut out = Vec::from(TAG);
    transition.header.encode(&mut out)?;
    let ctx_start = out.len();
    transition.ctx.encode(&mut out)?;
    let repo_len = if transition.ctx.repo.is_some() { 16 } else { 0 };
    let ctx_domain = ctx_start.saturating_add(4);
    let ctx_journal = ctx_start.saturating_add(24);
    let ctx_repo = ctx_start.saturating_add(44);
    let ctx_target_log = ctx_start
        .saturating_add(44)
        .saturating_add(repo_len)
        .saturating_add(4);
    let ctx_policy_epoch = ctx_start
        .saturating_add(20)
        .saturating_add(20)
        .saturating_add(4usize.saturating_add(repo_len))
        .saturating_add(20)
        .saturating_add(7);
    let profile_len = match transition.header.profile {
        crate::config::Profile::Default => crate::rec_codec::PROFILE_DEFAULT.len(),
        crate::config::Profile::Strict => crate::rec_codec::PROFILE_STRICT.len(),
    };
    let header_key_ids = TAG
        .len()
        .saturating_add(4)
        .saturating_add(profile_len)
        .saturating_add(4)
        .saturating_add(transition.header.algorithm.len())
        .saturating_add(4)
        .saturating_add(4);

    let team = out.len().saturating_add(4);
    put_b(&mut out, &transition.team)?;
    let target = out.len().saturating_add(4);
    put_b(&mut out, &transition.target)?;
    let publication_log = out.len().saturating_add(4);
    put_b(&mut out, &transition.publication_log)?;
    let origin = out.len().saturating_add(4);
    put_b(&mut out, &transition.origin)?;
    let prior_policy_digest = out.len().saturating_add(4);
    put_b(&mut out, &transition.prior_policy_digest)?;
    let from_epoch = out.len().saturating_add(7);
    put_u64(&mut out, transition.from_epoch);
    let from_roster = out.len().saturating_add(4);
    put_b(&mut out, &transition.from_roster)?;
    let previous_transition = out.len().saturating_add(4);
    put_b(&mut out, &transition.previous_transition)?;
    let to_epoch = out.len().saturating_add(7);
    put_u64(&mut out, transition.to_epoch);
    let to_roster = out.len().saturating_add(4);
    put_b(&mut out, &transition.to_roster)?;
    let next_roster = out.len().saturating_add(4);
    put_b(&mut out, &transition.next_roster_bytes)?;
    let last_old_size = out.len().saturating_add(7);
    put_u64(&mut out, transition.last_old_size);
    let last_old_root = out
        .len()
        .saturating_add(4)
        .saturating_add(transition.last_old_root.alg.name().len())
        .saturating_add(4);
    put_id(&mut out, &transition.last_old_root)?;
    let last_old_receipt = out.len().saturating_add(4);
    put_b(&mut out, &transition.last_old_receipt)?;

    Ok(TransitionPositions {
        header_profile: transition.header.profile_offset,
        header_key_ids,
        ctx_domain,
        ctx_journal,
        ctx_repo,
        ctx_target_log,
        ctx_policy_epoch,
        team,
        target,
        publication_log,
        origin,
        prior_policy_digest,
        from_epoch,
        from_roster,
        previous_transition,
        to_epoch,
        to_roster,
        next_roster,
        last_old_size,
        last_old_root,
        last_old_receipt,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PackagePositions {
    payload: usize,
    signature_algorithm: usize,
    signature: usize,
    authority_evidence: usize,
    policy_commit_evidence: usize,
}

/// A decoded signed transition package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTransitionPackage {
    /// Decoded transition payload.
    pub transition: RosterTransition,
    /// Exact canonical payload bytes wrapped by `S(T)`.
    pub payload_bytes: Vec<u8>,
    /// Signature algorithm identifier in the outer signature wrapper.
    pub signature_algorithm: Vec<u8>,
    /// Outer signature bytes.
    pub signature: Vec<u8>,
    /// Canonical prior-authority evidence bytes.
    pub authority_evidence: Vec<u8>,
    /// Canonical successor-policy commit evidence bytes.
    pub policy_commit_evidence: Vec<u8>,
    positions: PackagePositions,
}

impl SignedTransitionPackage {
    /// Decodes exactly one bounded transition package.
    pub fn decode(input: &[u8]) -> Result<Self, RosterTransitionError> {
        if input.len() > MAX_TRANSITION_PACKAGE_BYTES {
            return Err(malformed("transitionPackage", 0));
        }
        let mut reader = Reader::new(input);
        let payload_span = read_b(&mut reader, "S.payload", MAX_TRANSITION_BYTES)?;
        let transition = RosterTransition::decode(payload_span.bytes)
            .map_err(|error| error.at_base(payload_span.start))?;
        let signature_algorithm = read_b(&mut reader, "S.signatureAlgorithm", MAX_SIG_ALG_BYTES)?;
        if signature_algorithm.bytes.is_empty() {
            return Err(invalid("S.signatureAlgorithm", signature_algorithm.start));
        }
        let signature = read_b(&mut reader, "S.signature", MAX_SIGNATURE_BYTES)?;
        if signature.bytes.is_empty() {
            return Err(invalid("S.signature", signature.start));
        }
        let authority_evidence = read_b(
            &mut reader,
            "authorityEvidence",
            MAX_TRANSITION_EVIDENCE_BYTES,
        )?;
        if authority_evidence.bytes.is_empty() {
            return Err(invalid("authorityEvidence", authority_evidence.start));
        }
        let policy_commit_evidence = read_b(
            &mut reader,
            "policyCommitEvidence",
            MAX_TRANSITION_EVIDENCE_BYTES,
        )?;
        if policy_commit_evidence.bytes.is_empty() {
            return Err(invalid(
                "policyCommitEvidence",
                policy_commit_evidence.start,
            ));
        }
        reader
            .finish()
            .map_err(|error| err(error.kind, "transitionPackage", error.offset))?;
        Ok(Self {
            transition,
            payload_bytes: payload_span.bytes.to_vec(),
            signature_algorithm: signature_algorithm.bytes.to_vec(),
            signature: signature.bytes.to_vec(),
            authority_evidence: authority_evidence.bytes.to_vec(),
            policy_commit_evidence: policy_commit_evidence.bytes.to_vec(),
            positions: PackagePositions {
                payload: payload_span.start,
                signature_algorithm: signature_algorithm.start,
                signature: signature.start,
                authority_evidence: authority_evidence.start,
                policy_commit_evidence: policy_commit_evidence.start,
            },
        })
    }

    /// Canonical package bytes, preserving the exact signed payload bytes.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        put_b(&mut out, &self.payload_bytes)?;
        put_b(&mut out, &self.signature_algorithm)?;
        put_b(&mut out, &self.signature)?;
        put_b(&mut out, &self.authority_evidence)?;
        put_b(&mut out, &self.policy_commit_evidence)?;
        Ok(out)
    }
}

/// Verified facts produced from the canonical prior-authority evidence.
///
/// Implementations return these facts only after validating the exact evidence
/// bytes, required endorsements, delegation, revocation and journal inclusion
/// under the predecessor policy. The reducer compares every binding again;
/// a fact is evidence input, never authority by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorAuthorityFacts {
    /// Scope authenticated by the prior-authority evidence.
    pub scope: RosterEpochScope,
    /// Exact predecessor policy authenticated by the evidence.
    pub policy: RosterPolicyPin,
    /// Predecessor roster epoch.
    pub from_epoch: u64,
    /// Digest of the predecessor roster.
    pub from_roster: [u8; 48],
    /// Predecessor transition ID.
    pub previous_transition: [u8; 48],
    /// Verified inclusive old publication cut.
    pub cut: RosterTransitionCut,
    /// Component Key_IDs of the authorized policy-change signer, in header order.
    pub signer_key_ids: Vec<[u8; 48]>,
}

/// Verified facts produced from the successor-policy commit evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyCommitFacts {
    /// Scope committed by the successor policy.
    pub scope: RosterEpochScope,
    /// Exact predecessor policy.
    pub prior_policy: RosterPolicyPin,
    /// Successor policy that commits the transition.
    pub successor_policy: RosterPolicyPin,
    /// SHA-384 transition ID committed by the successor policy.
    pub transition_id: [u8; 48],
    /// Successor roster digest committed by the successor policy.
    pub to_roster: [u8; 48],
    /// Effective publication cut committed by the successor policy.
    pub cut: RosterTransitionCut,
}

/// Injected cryptographic and evidence-validation boundary.
///
/// Implementations must be pure with respect to one invocation: they may
/// validate signatures and canonical evidence, but must not use a host clock,
/// network state or service location as proof authority. Returning `None` for
/// facts means the evidence is malformed, unauthorized or incomplete.
pub trait RosterTransitionVerifier {
    /// Returns true exactly when the outer signature verifies over exact `T`.
    fn verify_transition_signature(
        &self,
        header: &SignedHeader,
        payload: &[u8],
        signature_algorithm: &[u8],
        signature: &[u8],
    ) -> bool;

    /// Verifies prior-authority evidence and returns its exact typed facts.
    fn authority_facts(
        &self,
        transition: &RosterTransition,
        evidence: &[u8],
    ) -> Option<PriorAuthorityFacts>;

    /// Verifies successor-policy evidence and returns its exact typed facts.
    fn policy_commit_facts(
        &self,
        transition: &RosterTransition,
        transition_id: &[u8; 48],
        evidence: &[u8],
    ) -> Option<PolicyCommitFacts>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RosterKeyKind {
    Note,
    Strict,
    Monitor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RosterKeyUse {
    operator: [u8; 16],
    kind: RosterKeyKind,
    offset: usize,
}

#[derive(Debug, Clone)]
struct RosterScan {
    epoch_decisive: usize,
    f_decisive: usize,
    q_decisive: usize,
    operator_count_prefix: usize,
    operators: Vec<([u8; 16], usize)>,
    keys: BTreeMap<Vec<u8>, RosterKeyUse>,
}

fn scan_roster(bytes: &[u8]) -> Result<RosterScan, RosterTransitionError> {
    let mut reader = Reader::new(bytes);
    reader
        .d()
        .map_err(|error| err(error.kind, "roster.publicationLog", error.offset))?;
    reader
        .b_max(MAX_ORIGIN_BYTES)
        .map_err(|error| err(error.kind, "roster.origin", error.offset))?;
    let epoch_start = reader.pos();
    reader
        .u64()
        .map_err(|error| err(error.kind, "roster.epoch", error.offset))?;
    let f_start = reader.pos();
    reader
        .u64()
        .map_err(|error| err(error.kind, "roster.f", error.offset))?;
    let q_start = reader.pos();
    reader
        .u64()
        .map_err(|error| err(error.kind, "roster.q", error.offset))?;
    let operator_count_prefix = reader.pos();
    let count = reader
        .count(32)
        .map_err(|error| err(error.kind, "roster.operators", error.offset))?;
    let mut operators = Vec::new();
    let mut keys = BTreeMap::new();
    for _ in 0..count {
        let id_prefix = reader.pos();
        let id = reader
            .d()
            .map_err(|error| err(error.kind, "roster.operator.id", error.offset))?;
        operators.push((id, id_prefix.saturating_add(4)));
        let note_count = reader
            .count(5)
            .map_err(|error| err(error.kind, "roster.operator.noteKeys", error.offset))?;
        for _ in 0..note_count {
            let span = reader
                .b()
                .map_err(|error| err(error.kind, "roster.operator.noteKey", error.offset))?;
            let use_ = RosterKeyUse {
                operator: id,
                kind: RosterKeyKind::Note,
                offset: span.start,
            };
            if keys.insert(span.bytes.to_vec(), use_).is_some() {
                return Err(invalid("roster.operator.noteKey", span.start));
            }
        }
        let strict_span = reader
            .b()
            .map_err(|error| err(error.kind, "roster.operator.strictKey", error.offset))?;
        if !strict_span.bytes.is_empty() {
            let use_ = RosterKeyUse {
                operator: id,
                kind: RosterKeyKind::Strict,
                offset: strict_span.start,
            };
            if keys.insert(strict_span.bytes.to_vec(), use_).is_some() {
                return Err(invalid("roster.operator.strictKey", strict_span.start));
            }
        }
        let monitor_span = reader
            .b()
            .map_err(|error| err(error.kind, "roster.operator.monitorKey", error.offset))?;
        let use_ = RosterKeyUse {
            operator: id,
            kind: RosterKeyKind::Monitor,
            offset: monitor_span.start,
        };
        if keys.insert(monitor_span.bytes.to_vec(), use_).is_some() {
            return Err(invalid("roster.operator.monitorKey", monitor_span.start));
        }
    }
    reader
        .finish()
        .map_err(|error| err(error.kind, "roster", error.offset))?;
    Ok(RosterScan {
        epoch_decisive: epoch_start.saturating_add(7),
        f_decisive: f_start.saturating_add(7),
        q_decisive: q_start.saturating_add(7),
        operator_count_prefix,
        operators,
        keys,
    })
}

fn decode_roster(bytes: &[u8], base: usize) -> Result<(Roster, RosterScan), RosterTransitionError> {
    let roster = Roster::decode(bytes).map_err(|error| {
        err(
            error.kind,
            "nextRosterBytes.roster",
            add(base, error.offset),
        )
    })?;
    let canonical = roster.encode().map_err(|error| {
        err(
            error.kind,
            "nextRosterBytes.roster",
            add(base, error.offset),
        )
    })?;
    if canonical != bytes {
        return Err(malformed("nextRosterBytes.roster", base));
    }
    let scan = scan_roster(bytes).map_err(|error| nested(error, base))?;
    Ok((roster, scan))
}

fn validate_roster_scope(
    roster: &Roster,
    scan: &RosterScan,
    base: usize,
    expected_scope: &RosterEpochScope,
) -> Result<(), RosterTransitionError> {
    if roster.log != expected_scope.publication_log {
        return Err(scope("nextRosterBytes.roster.publicationLog", add(base, 4)));
    }
    if roster.origin != expected_scope.origin {
        return Err(scope("nextRosterBytes.roster.origin", add(base, 24)));
    }
    if roster.operators.len() > MAX_TRANSITION_ROSTER_OPERATORS {
        return Err(malformed(
            "nextRosterBytes.roster.operators",
            add(base, scan.operator_count_prefix),
        ));
    }
    Ok(())
}

fn validate_roster_admission(
    roster: &Roster,
    pins: &RosterScopePins<'_>,
    base: usize,
) -> Result<(), RosterTransitionError> {
    roster.admit(&pins.profiles).map_err(|error| {
        err(
            error.kind,
            "nextRosterBytes.roster.admission",
            add(base, error.offset),
        )
    })?;
    roster
        .check_publisher(pins.witness_publisher_note_key)
        .map_err(|error| {
            err(
                error.kind,
                "nextRosterBytes.roster.publisher",
                add(base, error.offset),
            )
        })
}

fn validate_header_signer(
    transition: &RosterTransition,
    pins: &RosterScopePins<'_>,
    positions: TransitionPositions,
    base: usize,
) -> Result<(), RosterTransitionError> {
    if transition.header.key_ids != pins.policy_signer_key_ids {
        return Err(scope("SH.keyIds", add(base, positions.header_key_ids)));
    }
    Ok(())
}

fn validate_scope(
    transition: &RosterTransition,
    pins: &RosterScopePins<'_>,
    positions: TransitionPositions,
    base: usize,
) -> Result<(), RosterTransitionError> {
    if transition.ctx.domain != pins.authority_domain {
        return Err(scope("CTX.domain", add(base, positions.ctx_domain)));
    }
    if transition.ctx.journal != pins.journal {
        return Err(scope("CTX.journal", add(base, positions.ctx_journal)));
    }
    if transition.ctx.repo != Some(pins.repository) {
        return Err(scope("CTX.repo", add(base, positions.ctx_repo)));
    }
    if transition.ctx.target_log != pins.publication_log
        || transition.ctx.target_log != transition.publication_log
    {
        return Err(scope("CTX.targetLog", add(base, positions.ctx_target_log)));
    }
    if transition.team != pins.team {
        return Err(scope("team", add(base, positions.team)));
    }
    if transition.target != pins.target {
        return Err(scope("target", add(base, positions.target)));
    }
    if transition.publication_log != pins.publication_log {
        return Err(scope(
            "publicationLog",
            add(base, positions.publication_log),
        ));
    }
    if transition.origin != pins.origin {
        return Err(scope("origin", add(base, positions.origin)));
    }
    if transition.prior_policy_digest != pins.policy.digest {
        return Err(scope(
            "priorPolicyDigest",
            add(base, positions.prior_policy_digest),
        ));
    }
    Ok(())
}

fn validate_epoch_and_chain(
    transition: &RosterTransition,
    prior: &VerifiedRosterEpoch,
    positions: TransitionPositions,
    base: usize,
) -> Result<(), RosterTransitionError> {
    let expected = transition
        .from_epoch
        .checked_add(1)
        .ok_or_else(|| monotone("toEpoch", add(base, positions.to_epoch)))?;
    if transition.to_epoch != expected {
        return Err(monotone("toEpoch", add(base, positions.to_epoch)));
    }
    if transition.from_epoch != prior.roster.epoch {
        return Err(monotone("fromEpoch", add(base, positions.from_epoch)));
    }
    if transition.from_roster != prior.roster_digest {
        return Err(scope("fromRoster", add(base, positions.from_roster)));
    }
    if transition.previous_transition != prior.transition_id {
        return Err(scope(
            "previousTransition",
            add(base, positions.previous_transition),
        ));
    }
    if transition.last_old_size == 0 {
        return Err(invalid("lastOldSize", add(base, positions.last_old_size)));
    }
    if transition.last_old_size < prior.continuity_floor {
        return Err(monotone("lastOldSize", add(base, positions.last_old_size)));
    }
    Ok(())
}

fn validate_key_rotation(
    prior_scan: &RosterScan,
    next_scan: &RosterScan,
    retired_keys: &BTreeSet<Vec<u8>>,
    base: usize,
) -> Result<(), RosterTransitionError> {
    if prior_scan.operators.len() != next_scan.operators.len() {
        return Err(scope(
            "nextRosterBytes.roster.operators",
            add(base, next_scan.operator_count_prefix),
        ));
    }
    for ((prior_id, _), (next_id, next_offset)) in
        prior_scan.operators.iter().zip(next_scan.operators.iter())
    {
        if prior_id != next_id {
            return Err(scope(
                "nextRosterBytes.roster.operator.id",
                add(base, *next_offset),
            ));
        }
    }
    for (bytes, next_use) in &next_scan.keys {
        if retired_keys.contains(bytes) {
            return Err(invalid(
                "nextRosterBytes.roster.retiredKey",
                add(base, next_use.offset),
            ));
        }
        if let Some(prior_use) = prior_scan.keys.get(bytes) {
            if prior_use.operator != next_use.operator || prior_use.kind != next_use.kind {
                return Err(scope(
                    "nextRosterBytes.roster.keyBinding",
                    add(base, next_use.offset),
                ));
            }
        }
    }
    Ok(())
}

fn validate_authority(
    transition: &RosterTransition,
    facts: &PriorAuthorityFacts,
    pins: &RosterScopePins<'_>,
    positions: TransitionPositions,
    base: usize,
    evidence_offset: usize,
) -> Result<(), RosterTransitionError> {
    if facts.scope != pins.scope()
        || facts.policy != pins.policy
        || facts.signer_key_ids != pins.policy_signer_key_ids
    {
        return Err(scope("authorityEvidence.scope", evidence_offset));
    }
    if facts.from_epoch != transition.from_epoch {
        return Err(scope("fromEpoch", add(base, positions.from_epoch)));
    }
    if facts.from_roster != transition.from_roster {
        return Err(scope("fromRoster", add(base, positions.from_roster)));
    }
    if facts.previous_transition != transition.previous_transition {
        return Err(scope(
            "previousTransition",
            add(base, positions.previous_transition),
        ));
    }
    if facts.cut.last_old_size != transition.last_old_size {
        return Err(scope("lastOldSize", add(base, positions.last_old_size)));
    }
    if facts.cut.last_old_root != transition.last_old_root {
        return Err(scope("lastOldRoot", add(base, positions.last_old_root)));
    }
    if facts.cut.last_old_receipt != transition.last_old_receipt {
        return Err(scope(
            "lastOldReceipt",
            add(base, positions.last_old_receipt),
        ));
    }
    Ok(())
}

fn validate_policy_commit(
    transition: &RosterTransition,
    facts: &PolicyCommitFacts,
    pins: &RosterScopePins<'_>,
    transition_id: &[u8; 48],
    positions: TransitionPositions,
    base: usize,
    evidence_offset: usize,
) -> Result<RosterPolicyPin, RosterTransitionError> {
    if facts.scope != pins.scope() || facts.prior_policy != pins.policy {
        return Err(scope("policyCommitEvidence.scope", evidence_offset));
    }
    if facts.successor_policy.policy_id != pins.policy.policy_id {
        return Err(scope("policyCommitEvidence.policyId", evidence_offset));
    }
    let expected_epoch = pins
        .policy
        .epoch
        .checked_add(1)
        .ok_or_else(|| monotone("CTX.policyEpoch", add(base, positions.ctx_policy_epoch)))?;
    if facts.successor_policy.epoch != expected_epoch
        || transition.ctx.policy_epoch != expected_epoch
    {
        return Err(monotone(
            "CTX.policyEpoch",
            add(base, positions.ctx_policy_epoch),
        ));
    }
    if &facts.transition_id != transition_id {
        return Err(scope("policyCommitEvidence.transitionId", evidence_offset));
    }
    if facts.to_roster != transition.to_roster {
        return Err(scope("toRoster", add(base, positions.to_roster)));
    }
    if facts.cut.last_old_size != transition.last_old_size {
        return Err(scope("lastOldSize", add(base, positions.last_old_size)));
    }
    if facts.cut.last_old_root != transition.last_old_root {
        return Err(scope("lastOldRoot", add(base, positions.last_old_root)));
    }
    if facts.cut.last_old_receipt != transition.last_old_receipt {
        return Err(scope(
            "lastOldReceipt",
            add(base, positions.last_old_receipt),
        ));
    }
    Ok(facts.successor_policy)
}

/// A verified roster epoch and the continuity facts needed by a v2 publisher.
///
/// Values of this type are constructed only as a verified epoch-zero roster or
/// by replaying an authorized transition from such an anchor. The type is
/// deliberately not constructible from a bare non-zero roster pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRosterEpoch {
    /// Stable scope of the roster lineage.
    scope: RosterEpochScope,
    /// Signature profiles pinned for this roster lineage.
    profiles: ProfileSet,
    /// Policy in force at this verified roster cut.
    policy: RosterPolicyPin,
    /// Canonical decoded roster.
    roster: Roster,
    /// Exact canonical roster bytes.
    roster_bytes: Vec<u8>,
    /// SHA-384 of `roster_bytes`.
    roster_digest: [u8; 48],
    /// Transition that created this epoch, zero at genesis.
    transition_id: [u8; 48],
    /// Inclusive predecessor cut that created this epoch, absent at genesis.
    cut: Option<RosterTransitionCut>,
    /// Quorum shape of the predecessor roster, absent at genesis.
    prior_quorum: Option<RosterQuorumShape>,
    /// Continuity floor: zero at genesis, otherwise the inclusive predecessor cut size.
    continuity_floor: u64,
    /// Number of transitions replayed since the independently trusted anchor.
    transitions_since_anchor: usize,
    retired_keys: BTreeSet<Vec<u8>>,
}

impl VerifiedRosterEpoch {
    /// Stable scope of the roster lineage.
    pub const fn scope(&self) -> &RosterEpochScope {
        &self.scope
    }

    /// Signature profiles pinned for this roster lineage.
    pub const fn profiles(&self) -> &ProfileSet {
        &self.profiles
    }

    /// Policy in force at this verified roster cut.
    pub const fn policy(&self) -> RosterPolicyPin {
        self.policy
    }

    /// Canonical decoded roster.
    pub const fn roster(&self) -> &Roster {
        &self.roster
    }

    /// Exact canonical roster bytes.
    pub fn roster_bytes(&self) -> &[u8] {
        &self.roster_bytes
    }

    /// SHA-384 of the exact roster bytes.
    pub const fn roster_digest(&self) -> [u8; 48] {
        self.roster_digest
    }

    /// Transition that created this epoch, zero at genesis.
    pub const fn transition_id(&self) -> [u8; 48] {
        self.transition_id
    }

    /// Inclusive predecessor cut that created this epoch, absent at genesis.
    pub const fn cut(&self) -> Option<&RosterTransitionCut> {
        self.cut.as_ref()
    }

    /// Quorum shape of the predecessor roster, absent at genesis.
    pub const fn prior_quorum(&self) -> Option<&RosterQuorumShape> {
        self.prior_quorum.as_ref()
    }

    /// Continuity floor: zero at genesis, otherwise the inclusive predecessor cut size.
    pub const fn continuity_floor(&self) -> u64 {
        self.continuity_floor
    }

    /// Number of transitions replayed since the independently trusted anchor.
    pub const fn transitions_since_anchor(&self) -> usize {
        self.transitions_since_anchor
    }

    /// Constructs the independently pinned epoch-zero roster.
    ///
    /// A non-zero embedded roster epoch is not a valid genesis and is refused;
    /// non-zero authority must come from [`Self::verify_transition`].
    pub fn genesis(
        roster_bytes: &[u8],
        pins: &RosterScopePins<'_>,
    ) -> Result<Self, RosterTransitionError> {
        pins.validate()?;
        let (roster, scan) = decode_roster(roster_bytes, 0)?;
        validate_roster_scope(&roster, &scan, 0, &pins.scope())?;
        validate_roster_admission(&roster, pins, 0)?;
        if roster.epoch != 0 {
            return Err(invalid("roster.epoch", scan.epoch_decisive));
        }
        Ok(Self {
            scope: pins.scope(),
            profiles: pins.profiles.clone(),
            policy: pins.policy,
            roster_digest: sha384(roster_bytes),
            roster,
            roster_bytes: roster_bytes.to_vec(),
            transition_id: GENESIS_TRANSITION_ID,
            cut: None,
            prior_quorum: None,
            continuity_floor: 0,
            transitions_since_anchor: 0,
            retired_keys: BTreeSet::new(),
        })
    }

    /// Whether a public key byte string was retired earlier in this verified lineage.
    pub fn is_retired_key(&self, key: &[u8]) -> bool {
        self.retired_keys.contains(key)
    }

    /// Verifies one signed transition package and returns the successor epoch.
    ///
    /// The exact transition payload and roster are decoded before allocation-
    /// heavy evidence handling. The outer signature must verify before any
    /// evidence facts are consumed. Epoch arithmetic, digest links, stable
    /// scope, roster shape, operator identity continuity, publisher separation,
    /// key retirement and the 64-transition path bound are checked locally.
    pub fn verify_transition(
        &self,
        package_bytes: &[u8],
        pins: &RosterScopePins<'_>,
        verifier: &dyn RosterTransitionVerifier,
    ) -> Result<Self, RosterTransitionError> {
        pins.validate()?;
        if self.transitions_since_anchor >= MAX_TRANSITIONS_PER_PATH {
            return Err(malformed("chain", 0));
        }
        let package = SignedTransitionPackage::decode(package_bytes)?;
        let transition = &package.transition;
        let positions = transition_positions(transition)
            .map_err(|error| err(error.kind, "transition", error.offset))?;
        let base = package.positions.payload;
        if pins.policy.policy_id != self.policy.policy_id {
            return Err(scope(
                "priorPolicyDigest",
                add(base, positions.prior_policy_digest),
            ));
        }
        if pins.policy.epoch < self.policy.epoch {
            return Err(monotone(
                "priorPolicyDigest",
                add(base, positions.prior_policy_digest),
            ));
        }
        if pins.policy.epoch == self.policy.epoch && pins.policy.digest != self.policy.digest {
            return Err(scope(
                "priorPolicyDigest",
                add(base, positions.prior_policy_digest),
            ));
        }
        if pins.profiles != self.profiles {
            return Err(scope("profile", add(base, positions.header_profile)));
        }
        transition.header.admit(&pins.profiles).map_err(|error| {
            err(
                error.kind,
                "SH.profile",
                add(package.positions.payload, error.offset),
            )
        })?;
        if transition.header.key_ids != pins.policy_signer_key_ids {
            return Err(scope(
                "SH.keyIds",
                add(package.positions.payload, positions.header_key_ids),
            ));
        }
        if transition.header.algorithm != package.signature_algorithm {
            return Err(scope(
                "S.signatureAlgorithm",
                package.positions.signature_algorithm,
            ));
        }
        if !verifier.verify_transition_signature(
            &transition.header,
            &package.payload_bytes,
            &package.signature_algorithm,
            &package.signature,
        ) {
            return Err(not_enabled("S.signature", package.positions.signature));
        }

        validate_header_signer(transition, pins, positions, base)?;
        validate_epoch_and_chain(transition, self, positions, base)?;
        validate_scope(transition, pins, positions, base)?;

        let computed_to_roster = sha384(&transition.next_roster_bytes);
        if computed_to_roster != transition.to_roster {
            return Err(scope("toRoster", add(base, positions.to_roster)));
        }
        let roster_base = add(base, positions.next_roster);
        let (next_roster, next_scan) = decode_roster(&transition.next_roster_bytes, roster_base)?;
        validate_roster_scope(&next_roster, &next_scan, roster_base, &pins.scope())?;
        validate_roster_admission(&next_roster, pins, roster_base)?;
        if next_roster.epoch != transition.to_epoch {
            return Err(monotone(
                "nextRosterBytes.roster.epoch",
                add(roster_base, next_scan.epoch_decisive),
            ));
        }
        if next_roster.f != self.roster.f {
            return Err(scope(
                "nextRosterBytes.roster.f",
                add(roster_base, next_scan.f_decisive),
            ));
        }
        if next_roster.q != self.roster.q {
            return Err(scope(
                "nextRosterBytes.roster.q",
                add(roster_base, next_scan.q_decisive),
            ));
        }
        let prior_scan =
            scan_roster(&self.roster_bytes).map_err(|_| malformed("priorRoster", 0))?;
        validate_key_rotation(&prior_scan, &next_scan, &self.retired_keys, roster_base)?;

        let transition_id = RosterTransition::transition_id(&package.payload_bytes);
        let authority = verifier
            .authority_facts(transition, &package.authority_evidence)
            .ok_or_else(|| {
                not_enabled("authorityEvidence", package.positions.authority_evidence)
            })?;
        validate_authority(
            transition,
            &authority,
            pins,
            positions,
            base,
            package.positions.authority_evidence,
        )?;
        let policy_commit = verifier
            .policy_commit_facts(transition, &transition_id, &package.policy_commit_evidence)
            .ok_or_else(|| {
                not_enabled(
                    "policyCommitEvidence",
                    package.positions.policy_commit_evidence,
                )
            })?;
        let successor_policy = validate_policy_commit(
            transition,
            &policy_commit,
            pins,
            &transition_id,
            positions,
            base,
            package.positions.policy_commit_evidence,
        )?;

        let mut retired_keys = self.retired_keys.clone();
        for key in prior_scan.keys.keys() {
            if !next_scan.keys.contains_key(key) {
                retired_keys.insert(key.clone());
            }
        }
        let transitions_since_anchor = self
            .transitions_since_anchor
            .checked_add(1)
            .ok_or_else(|| malformed("chain", 0))?;
        Ok(Self {
            scope: pins.scope(),
            profiles: pins.profiles.clone(),
            policy: successor_policy,
            roster_digest: transition.to_roster,
            roster: next_roster,
            roster_bytes: transition.next_roster_bytes.clone(),
            transition_id,
            cut: Some(RosterTransitionCut {
                last_old_size: transition.last_old_size,
                last_old_root: transition.last_old_root.clone(),
                last_old_receipt: transition.last_old_receipt,
            }),
            prior_quorum: Some(RosterQuorumShape::of(&self.roster)),
            continuity_floor: transition.last_old_size,
            transitions_since_anchor,
            retired_keys,
        })
    }
}

/// Validates that a hosted witness roster pin names exactly this verified epoch.
///
/// This is the narrow handoff used by a v2 publisher: a non-zero pin is valid
/// only when it is byte-for-byte the roster and epoch of a previously verified
/// transition. A bare non-zero integer, including one presented against the
/// genesis capability, is not authorization.
pub fn verify_witness_roster_pin(
    pin: &WitnessRosterPin,
    verified: &VerifiedRosterEpoch,
) -> Result<(), RosterTransitionError> {
    if pin.epoch != verified.roster.epoch {
        let kind = if pin.epoch != 0 && verified.roster.epoch == 0 {
            RecordErrorKind::InvalidValue
        } else {
            RecordErrorKind::MonotonicityViolation
        };
        return Err(err(kind, "rosterEpoch", 0));
    }
    if pin.epoch != 0 && verified.transition_id == GENESIS_TRANSITION_ID {
        return Err(invalid("rosterEpoch", 0));
    }
    if pin.digest != verified.roster_digest {
        return Err(scope("rosterDigest", 0));
    }
    if pin.q != verified.roster.q || pin.f != verified.roster.f {
        return Err(scope("rosterQuorum", 0));
    }
    let operators: BTreeSet<[u8; 16]> = verified
        .roster
        .operators
        .iter()
        .map(|operator| operator.id)
        .collect();
    if pin.operators != operators {
        return Err(scope("rosterOperators", 0));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
