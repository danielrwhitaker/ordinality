//! Hosted-policy portable signed records (M5 R8, M5-5.2).
//!
//! Team-bound `pqvcs/hosted-policy-release/v2` carries exact policy bytes for one pinned
//! repository policy version. `pqvcs/hosted-policy-decision/v1` carries exact
//! machine-readable decision frames for one proposal under that same policy.
//! Both are signed payloads; their signature bytes are transported separately
//! in a [`StoredRecord`](crate::record::StoredRecord), never inside the signed
//! preimage. Neither record contains a URL, object reference, clock reading,
//! retention handle or other host-dependent input, so a local evaluator can
//! use them completely offline once the signed bytes have been received.
//!
//! Decoding is structural only. It bounds every variable-length field and
//! enforces strictly ordered deterministic decision frames. Cryptographic verification,
//! signer authorization, policy-digest recomputation and binding to the exact
//! repository/proposal being evaluated are adapter and sans-I/O evaluation
//! responsibilities.

use crate::encoding::{Decoder, DomainTag, Encoder};
use crate::error::DecodeError;
use crate::record::Signable;

/// Exact length of a repository ID carried by the hosted-policy records.
pub const HOSTED_POLICY_REPOSITORY_LEN: usize = 16;
/// Exact length of the team ID carried by a hosted-policy release.
pub const HOSTED_POLICY_TEAM_LEN: usize = 16;
/// Exact length of the SHA-384 policy identity and binding digests used by M5.
pub const HOSTED_POLICY_DIGEST_LEN: usize = 48;
/// Maximum branch or target-log name bytes.
pub const MAX_HOSTED_POLICY_TARGET_BYTES: usize = 4_096;
/// Maximum canonical policy bytes in one portable release.
pub const MAX_HOSTED_POLICY_BYTES: usize = 262_144;
/// Maximum decision frames in one portable decision record.
pub const MAX_HOSTED_POLICY_DECISION_FRAMES: usize = 256;
/// Maximum bytes in one canonical `(rule, decision, reason)` decision frame.
pub const MAX_HOSTED_POLICY_DECISION_FRAME_BYTES: usize = 4_096;

fn invalid(field: &'static str) -> DecodeError {
    DecodeError::InvalidValue { field }
}

fn valid_digest48(digest: &[u8]) -> bool {
    digest.len() == HOSTED_POLICY_DIGEST_LEN
}

fn valid_target(target: &[u8]) -> bool {
    !target.is_empty() && target.len() <= MAX_HOSTED_POLICY_TARGET_BYTES
}

fn scope_error(
    repository: &[u8],
    branch_or_target: &[u8],
    policy_id: &[u8],
    policy_digest: &[u8],
) -> Option<&'static str> {
    if repository.len() != HOSTED_POLICY_REPOSITORY_LEN {
        return Some("repository");
    }
    if !valid_target(branch_or_target) {
        return Some("branch or target");
    }
    if !valid_digest48(policy_id) {
        return Some("policy id");
    }
    if !valid_digest48(policy_digest) {
        return Some("policy digest");
    }
    None
}

fn encode_scope(
    e: &mut Encoder,
    repository: &[u8],
    branch_or_target: &[u8],
    policy_id: &[u8],
    epoch: u64,
    version: u64,
    policy_digest: &[u8],
) {
    e.bytes(repository);
    e.bytes(branch_or_target);
    e.bytes(policy_id);
    e.u64(epoch);
    e.u64(version);
    e.bytes(policy_digest);
}

struct ScopeFields {
    repository: Vec<u8>,
    branch_or_target: Vec<u8>,
    policy_id: Vec<u8>,
    epoch: u64,
    version: u64,
    policy_digest: Vec<u8>,
}

fn decode_scope(d: &mut Decoder<'_>) -> Result<ScopeFields, DecodeError> {
    let repository = d.bytes()?.to_vec();
    let branch_or_target = d.bytes()?.to_vec();
    let policy_id = d.bytes()?.to_vec();
    let epoch = d.u64()?;
    let version = d.u64()?;
    let policy_digest = d.bytes()?.to_vec();
    if let Some(field) = scope_error(&repository, &branch_or_target, &policy_id, &policy_digest) {
        return Err(invalid(field));
    }
    Ok(ScopeFields {
        repository,
        branch_or_target,
        policy_id,
        epoch,
        version,
        policy_digest,
    })
}

/// A signed, portable release of exact policy bytes.
///
/// Fields after the signed header, in canonical order:
///
/// | # | Field | Encoding |
/// | --- | --- | --- |
/// | 1 | team ID | bytes, exactly 16 bytes |
/// | 2 | repository ID | bytes, exactly 16 bytes |
/// | 3 | branch or target | bytes, non-empty and at most 4,096 bytes |
/// | 4 | policy ID | bytes, exactly 48 bytes |
/// | 5 | policy epoch | u64 |
/// | 6 | policy version | u64 |
/// | 7 | declared policy digest | bytes, exactly 48 bytes |
/// | 8 | predecessor policy digest | bytes, empty for epoch zero or exactly 48 bytes |
/// | 9 | canonical policy bytes | bytes, non-empty and at most 262,144 bytes |
///
/// The predecessor field is a binding input for the epoch-chain validator;
/// this record does not itself prove epoch continuity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPolicyRelease {
    /// Exact hosted team ID from the enrollment scope.
    pub team_id: Vec<u8>,
    /// Exact repository ID.
    pub repository: Vec<u8>,
    /// Canonical branch or target-log name bytes.
    pub branch_or_target: Vec<u8>,
    /// Stable policy identity digest.
    pub policy_id: Vec<u8>,
    /// Policy epoch.
    pub epoch: u64,
    /// Monotonic policy version within the epoch.
    pub version: u64,
    /// M5 canonical policy digest claimed for `policy_bytes`.
    pub policy_digest: Vec<u8>,
    /// Empty for epoch zero, otherwise the exact predecessor policy digest.
    pub predecessor_policy_digest: Vec<u8>,
    /// Complete canonical policy bytes. These bytes are the policy evidence;
    /// no object lookup or retention service is needed to use them.
    pub policy_bytes: Vec<u8>,
}

impl HostedPolicyRelease {
    fn structural_error(&self) -> Option<&'static str> {
        if self.team_id.len() != HOSTED_POLICY_TEAM_LEN {
            return Some("team");
        }
        if let Some(field) = scope_error(
            &self.repository,
            &self.branch_or_target,
            &self.policy_id,
            &self.policy_digest,
        ) {
            return Some(field);
        }
        if !self.predecessor_policy_digest.is_empty()
            && !valid_digest48(&self.predecessor_policy_digest)
        {
            return Some("predecessor policy digest");
        }
        if self.epoch == 0 && !self.predecessor_policy_digest.is_empty() {
            return Some("predecessor policy digest");
        }
        if self.policy_bytes.is_empty() || self.policy_bytes.len() > MAX_HOSTED_POLICY_BYTES {
            return Some("policy bytes");
        }
        None
    }
}

impl Signable for HostedPolicyRelease {
    const TAG: DomainTag = DomainTag::HOSTED_POLICY_RELEASE;

    fn encode_fields(&self, e: &mut Encoder) {
        if let Some(field) = self.structural_error() {
            e.refuse(field);
        }
        e.bytes(&self.team_id);
        encode_scope(
            e,
            &self.repository,
            &self.branch_or_target,
            &self.policy_id,
            self.epoch,
            self.version,
            &self.policy_digest,
        );
        e.bytes(&self.predecessor_policy_digest);
        e.bytes(&self.policy_bytes);
    }

    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let team_id = d.bytes()?.to_vec();
        let scope = decode_scope(d)?;
        let predecessor_policy_digest = d.bytes()?.to_vec();
        let policy_bytes = d.bytes()?.to_vec();
        let record = Self {
            team_id,
            repository: scope.repository,
            branch_or_target: scope.branch_or_target,
            policy_id: scope.policy_id,
            epoch: scope.epoch,
            version: scope.version,
            policy_digest: scope.policy_digest,
            predecessor_policy_digest,
            policy_bytes,
        };
        if let Some(field) = record.structural_error() {
            return Err(invalid(field));
        }
        Ok(record)
    }
}

/// Signed exact rule-decision frames for one proposal under one policy.
///
/// Fields after the signed header, in canonical order:
///
/// | # | Field | Encoding |
/// | --- | --- | --- |
/// | 1 | repository ID | bytes, exactly 16 bytes |
/// | 2 | branch or target | bytes, non-empty and at most 4,096 bytes |
/// | 3 | policy ID | bytes, exactly 48 bytes |
/// | 4 | policy epoch | u64 |
/// | 5 | policy version | u64 |
/// | 6 | policy digest | bytes, exactly 48 bytes |
/// | 7 | proposal digest | bytes, exactly 48 bytes |
/// | 8 | decision frames | list<bytes>, non-empty, strictly byte-ordered, at most 256 items |
///
/// Each frame is the canonical framed `(rule, decision, reason)` byte string
/// used by the local M5 evaluator. The frames are evidence inputs to local
/// replay, not a hosted verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPolicyDecision {
    /// Exact repository ID.
    pub repository: Vec<u8>,
    /// Canonical branch or target-log name bytes.
    pub branch_or_target: Vec<u8>,
    /// Stable policy identity digest.
    pub policy_id: Vec<u8>,
    /// Policy epoch.
    pub epoch: u64,
    /// Monotonic policy version within the epoch.
    pub version: u64,
    /// M5 canonical digest of the exact policy bytes.
    pub policy_digest: Vec<u8>,
    /// Canonical digest of the exact proposal being evaluated.
    pub proposal_digest: Vec<u8>,
    /// Canonical exact rule-decision frames in the local evaluator's deterministic order.
    pub decision_frames: Vec<Vec<u8>>,
}

impl HostedPolicyDecision {
    fn frames_error(frames: &[Vec<u8>]) -> Option<&'static str> {
        if frames.is_empty() || frames.len() > MAX_HOSTED_POLICY_DECISION_FRAMES {
            return Some("decision frames");
        }
        if frames
            .iter()
            .any(|frame| frame.is_empty() || frame.len() > MAX_HOSTED_POLICY_DECISION_FRAME_BYTES)
        {
            return Some("decision frame");
        }
        if frames
            .iter()
            .zip(frames.iter().skip(1))
            .any(|(prior, next)| prior >= next)
        {
            return Some("decision frames");
        }
        None
    }

    fn structural_error(&self) -> Option<&'static str> {
        if let Some(field) = scope_error(
            &self.repository,
            &self.branch_or_target,
            &self.policy_id,
            &self.policy_digest,
        ) {
            return Some(field);
        }
        if !valid_digest48(&self.proposal_digest) {
            return Some("proposal digest");
        }
        Self::frames_error(&self.decision_frames)
    }
}

impl Signable for HostedPolicyDecision {
    const TAG: DomainTag = DomainTag::HOSTED_POLICY_DECISION;

    fn encode_fields(&self, e: &mut Encoder) {
        if let Some(field) = self.structural_error() {
            e.refuse(field);
        }
        encode_scope(
            e,
            &self.repository,
            &self.branch_or_target,
            &self.policy_id,
            self.epoch,
            self.version,
            &self.policy_digest,
        );
        e.bytes(&self.proposal_digest);
        e.list(&self.decision_frames, |e, frame| e.bytes(frame));
    }

    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let scope = decode_scope(d)?;
        let proposal_digest = d.bytes()?.to_vec();
        let decision_frames = d.list_bounded(
            MAX_HOSTED_POLICY_DECISION_FRAMES,
            "decision frames",
            Decoder::MIN_BYTES_LEN,
            |d| d.bytes().map(<[u8]>::to_vec),
        )?;
        let record = Self {
            repository: scope.repository,
            branch_or_target: scope.branch_or_target,
            policy_id: scope.policy_id,
            epoch: scope.epoch,
            version: scope.version,
            policy_digest: scope.policy_digest,
            proposal_digest,
            decision_frames,
        };
        if let Some(field) = record.structural_error() {
            return Err(invalid(field));
        }
        Ok(record)
    }
}
