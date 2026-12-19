//! Sans-I/O hosted-policy adapter boundary (M5-5.2).
//!
//! The hosted service is outside the trust boundary. This module evaluates
//! only typed facts already decoded and cryptographically authenticated by an
//! adapter: exact portable policy bytes, the exact decision frames for one
//! proposal, and the repository/policy/proposal pins they claim. It performs
//! no filesystem, network, clock or process-global access and it never treats
//! a service location as evidence.
//!
//! A valid boundary response is locally complete: the canonical policy bytes
//! and decision frames are inline in the signed portable records. Neither a
//! network call nor a hosted retention service is needed for local acceptance.
//! JSON projections and transport mechanics belong to the adapter crate.

use std::fmt;
use std::fmt::Write as _;

use crate::change_proof::{canonical_policy_digest, Digest384};
use crate::hosted_enrollment::HostedPolicyPin;
use crate::id::hex_lower;
use crate::policy::{Policy, Rule};

/// Exact repository-ID length at this boundary.
pub const HOSTED_POLICY_REPOSITORY_LEN: usize = 16;
/// Exact SHA-384 binding-digest length at this boundary.
pub const HOSTED_POLICY_DIGEST_LEN: usize = 48;
/// Maximum branch or target-log name bytes.
pub const MAX_HOSTED_POLICY_TARGET_BYTES: usize = 4_096;
/// Maximum canonical policy bytes accepted through this adapter boundary (the M4 policy-record limit).
pub const MAX_HOSTED_POLICY_BYTES: usize = 262_144;
/// Maximum decision frames in one signed decision record.
pub const MAX_HOSTED_POLICY_DECISION_FRAMES: usize = 256;
/// Maximum bytes in one framed `(rule, decision, reason)` item.
pub const MAX_HOSTED_POLICY_DECISION_FRAME_BYTES: usize = 4_096;
/// Maximum bytes in one decision-frame field.
pub const MAX_HOSTED_POLICY_DECISION_FIELD_BYTES: usize = 4_096;

/// Semantic failure at the hosted-policy boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostedPolicyErrorKind {
    /// Caller-supplied pins or typed facts are outside the boundary shape.
    MalformedInput,
    /// The release does not bind the expected repository, target, policy, epoch or version.
    ReleaseBindingMismatch,
    /// The release policy digest does not match its exact inline policy bytes.
    PolicyDigestMismatch,
    /// The release does not carry the predecessor binding needed for epoch continuity.
    PredecessorBindingMismatch,
    /// The decision does not bind the release and proposal exactly.
    DecisionBindingMismatch,
    /// No machine-readable decision frames were supplied.
    MissingDecisionFrames,
    /// A bounded hosted-policy input exceeds the adapter resource budget.
    ResourceLimit,
    /// A decision frame is not exactly three bounded framed byte strings.
    DecisionFrameMalformed,
    /// The response claims network access is required for local acceptance.
    NetworkRequired,
    /// The response claims hosted retention is required for local acceptance.
    RetentionRequired,
}

impl HostedPolicyErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedInput => "ERR_HOSTED_POLICY_MALFORMED",
            Self::ReleaseBindingMismatch => "ERR_HOSTED_POLICY_RELEASE_BINDING",
            Self::PolicyDigestMismatch => "ERR_HOSTED_POLICY_DIGEST",
            Self::PredecessorBindingMismatch => "ERR_HOSTED_POLICY_PREDECESSOR",
            Self::DecisionBindingMismatch => "ERR_HOSTED_POLICY_DECISION_BINDING",
            Self::MissingDecisionFrames => "ERR_HOSTED_POLICY_DECISIONS_MISSING",
            Self::ResourceLimit => "ERR_HOSTED_POLICY_RESOURCE_LIMIT",
            Self::DecisionFrameMalformed => "ERR_HOSTED_POLICY_DECISION_FRAME",
            Self::NetworkRequired => "ERR_HOSTED_POLICY_NETWORK_REQUIRED",
            Self::RetentionRequired => "ERR_HOSTED_POLICY_RETENTION_REQUIRED",
        }
    }
}

/// One typed hosted-policy boundary refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPolicyError {
    /// Failure kind.
    pub kind: HostedPolicyErrorKind,
    /// Stable field or frame position useful for diagnostics.
    pub position: &'static str,
}

impl HostedPolicyError {
    fn new(kind: HostedPolicyErrorKind, position: &'static str) -> Self {
        Self { kind, position }
    }

    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for HostedPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}", self.kind.code(), self.position)
    }
}

impl std::error::Error for HostedPolicyError {}

/// Exact caller-side evaluation pins.
///
/// These pins come from the local proposal/policy evaluation context, never
/// from the hosted response itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostedPolicyExpected<'a> {
    /// Exact hosted team ID pinned by local enrollment.
    pub team_id: [u8; HOSTED_POLICY_REPOSITORY_LEN],
    /// Exact repository ID.
    pub repository: [u8; HOSTED_POLICY_REPOSITORY_LEN],
    /// Canonical branch or target-log name bytes.
    pub branch_or_target: &'a [u8],
    /// Exact policy identity.
    pub policy_id: [u8; HOSTED_POLICY_DIGEST_LEN],
    /// Expected policy epoch.
    pub epoch: u64,
    /// Expected policy version.
    pub version: u64,
    /// Canonical domain-separated digest of the exact policy bytes.
    pub policy_digest: [u8; HOSTED_POLICY_DIGEST_LEN],
    /// Canonical digest of the exact proposal under evaluation.
    pub proposal_digest: [u8; HOSTED_POLICY_DIGEST_LEN],
}

/// Typed facts extracted from one authenticated portable policy release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPolicyReleaseFacts {
    /// Team ID claimed by the signed release.
    pub team_id: Vec<u8>,
    /// Repository ID claimed by the signed release.
    pub repository: Vec<u8>,
    /// Branch or target claimed by the signed release.
    pub branch_or_target: Vec<u8>,
    /// Policy identity claimed by the signed release.
    pub policy_id: Vec<u8>,
    /// Policy epoch claimed by the signed release.
    pub epoch: u64,
    /// Policy version claimed by the signed release.
    pub version: u64,
    /// Policy digest claimed by the signed release.
    pub policy_digest: Vec<u8>,
    /// Empty for epoch zero, otherwise the exact predecessor policy digest.
    pub predecessor_policy_digest: Vec<u8>,
    /// Complete inline canonical policy bytes.
    pub policy_bytes: Vec<u8>,
}

/// Typed facts extracted from one authenticated portable policy decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPolicyDecisionFacts {
    /// Repository ID claimed by the signed decision.
    pub repository: Vec<u8>,
    /// Branch or target claimed by the signed decision.
    pub branch_or_target: Vec<u8>,
    /// Policy identity claimed by the signed decision.
    pub policy_id: Vec<u8>,
    /// Policy epoch claimed by the signed decision.
    pub epoch: u64,
    /// Policy version claimed by the signed decision.
    pub version: u64,
    /// Policy digest claimed by the signed decision.
    pub policy_digest: Vec<u8>,
    /// Proposal digest claimed by the signed decision.
    pub proposal_digest: Vec<u8>,
    /// Canonical exact `(rule, decision, reason)` frames.
    pub decision_frames: Vec<Vec<u8>>,
}

/// Accepted locally complete policy evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPolicyBoundaryAcceptance {
    /// Recomputed canonical digest of the inline policy bytes.
    pub policy_digest: Digest384,
    /// Exact proposal digest bound by the signed decision.
    pub proposal_digest: Digest384,
    /// Number of exact machine-readable decision frames.
    pub decision_frame_count: usize,
    /// Length of the inline portable policy bytes.
    pub policy_byte_len: usize,
}

impl HostedPolicyBoundaryAcceptance {
    /// Whether the accepted evidence is sufficient without a network call.
    /// This is constant by construction for this boundary.
    pub const fn network_required(&self) -> bool {
        false
    }

    /// Whether the accepted evidence requires a hosted retention service.
    /// This is constant by construction for this boundary.
    pub const fn retention_service_required(&self) -> bool {
        false
    }
}

fn malformed(position: &'static str) -> HostedPolicyError {
    HostedPolicyError::new(HostedPolicyErrorKind::MalformedInput, position)
}

fn valid_expected(expected: &HostedPolicyExpected<'_>) -> bool {
    !expected.branch_or_target.is_empty()
        && expected.branch_or_target.len() <= MAX_HOSTED_POLICY_TARGET_BYTES
}

fn release_binds_expected(
    expected: &HostedPolicyExpected<'_>,
    release: &HostedPolicyReleaseFacts,
) -> bool {
    release.team_id == expected.team_id.as_slice()
        && release.repository == expected.repository.as_slice()
        && release.branch_or_target == expected.branch_or_target
        && release.policy_id == expected.policy_id.as_slice()
        && release.epoch == expected.epoch
        && release.version == expected.version
}

fn decision_binds_release(
    decision: &HostedPolicyDecisionFacts,
    release: &HostedPolicyReleaseFacts,
) -> bool {
    decision.repository == release.repository
        && decision.branch_or_target == release.branch_or_target
        && decision.policy_id == release.policy_id
        && decision.epoch == release.epoch
        && decision.version == release.version
        && decision.policy_digest == release.policy_digest
}

fn read_u32(frame: &[u8], position: usize) -> Result<(u32, usize), HostedPolicyError> {
    let end = position
        .checked_add(4)
        .ok_or_else(|| malformed("decision frame length"))?;
    let bytes = frame
        .get(position..end)
        .ok_or_else(|| malformed("decision frame length"))?;
    let mut array = [0u8; 4];
    array.copy_from_slice(bytes);
    Ok((u32::from_be_bytes(array), end))
}

/// Validates one canonical frame of exactly three non-empty bounded byte
/// strings: rule, decision and reason. Rule and decision are non-empty;
/// reason may be empty. This is structural validation only;
/// policy semantics remain with the local evaluator.
pub fn validate_decision_frame(frame: &[u8]) -> Result<(), HostedPolicyError> {
    if frame.is_empty() || frame.len() > MAX_HOSTED_POLICY_DECISION_FRAME_BYTES {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::DecisionFrameMalformed,
            "decision frame length",
        ));
    }
    let (count, mut position) = read_u32(frame, 0)?;
    if count != 3 {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::DecisionFrameMalformed,
            "decision frame item count",
        ));
    }
    for item_index in 0..3 {
        let (len, after_len) = read_u32(frame, position)?;
        let len = usize::try_from(len).map_err(|_| malformed("decision frame item length"))?;
        if (len == 0 && item_index != 2) || len > MAX_HOSTED_POLICY_DECISION_FIELD_BYTES {
            return Err(HostedPolicyError::new(
                HostedPolicyErrorKind::DecisionFrameMalformed,
                match item_index {
                    0 => "rule",
                    1 => "decision",
                    _ => "reason",
                },
            ));
        }
        let end = after_len
            .checked_add(len)
            .ok_or_else(|| malformed("decision frame item length"))?;
        if frame.get(after_len..end).is_none() {
            return Err(HostedPolicyError::new(
                HostedPolicyErrorKind::DecisionFrameMalformed,
                "decision frame item bytes",
            ));
        }
        position = end;
    }
    if position != frame.len() {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::DecisionFrameMalformed,
            "decision frame trailing bytes",
        ));
    }
    Ok(())
}

/// Evaluates authenticated hosted-policy facts against exact local pins.
///
/// The caller must already have verified the portable record signatures and
/// authorized their signer. This function deliberately has no key type, clock,
/// time source, filesystem path, network client or retention handle. The
/// `network_required` and `retention_required` booleans are explicit transport
/// assertions projected by the adapter; either being true is a refusal even
/// though the inline bytes would otherwise be complete.
pub fn evaluate_hosted_policy_boundary(
    expected: &HostedPolicyExpected<'_>,
    release: &HostedPolicyReleaseFacts,
    decision: &HostedPolicyDecisionFacts,
    network_required: bool,
    retention_required: bool,
) -> Result<HostedPolicyBoundaryAcceptance, HostedPolicyError> {
    if !valid_expected(expected) {
        return Err(malformed("expected policy pins"));
    }
    if release.policy_bytes.is_empty() {
        return Err(malformed("policy bytes"));
    }
    if release.policy_bytes.len() > MAX_HOSTED_POLICY_BYTES {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::ResourceLimit,
            "policy bytes",
        ));
    }
    if release.policy_digest.len() != HOSTED_POLICY_DIGEST_LEN {
        return Err(malformed("policy digest"));
    }
    let predecessor_valid = if release.epoch == 0 {
        release.predecessor_policy_digest.is_empty()
    } else {
        release.predecessor_policy_digest.len() == HOSTED_POLICY_DIGEST_LEN
    };
    if !predecessor_valid {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::PredecessorBindingMismatch,
            "predecessor policy digest",
        ));
    }
    if !release_binds_expected(expected, release) {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::ReleaseBindingMismatch,
            "signed policy release",
        ));
    }
    let computed_policy_digest = canonical_policy_digest(&release.policy_bytes);
    if release.policy_digest != computed_policy_digest {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::PolicyDigestMismatch,
            "policy digest",
        ));
    }
    if computed_policy_digest != expected.policy_digest {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::ReleaseBindingMismatch,
            "policy digest",
        ));
    }
    if !decision_binds_release(decision, release)
        || decision.proposal_digest != expected.proposal_digest.as_slice()
    {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::DecisionBindingMismatch,
            "signed policy decision",
        ));
    }
    if decision.decision_frames.is_empty() {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::MissingDecisionFrames,
            "decision frames",
        ));
    }
    if decision.decision_frames.len() > MAX_HOSTED_POLICY_DECISION_FRAMES {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::ResourceLimit,
            "decision frames",
        ));
    }
    if decision
        .decision_frames
        .iter()
        .zip(decision.decision_frames.iter().skip(1))
        .any(|(prior, next)| prior >= next)
    {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::DecisionFrameMalformed,
            "decision frame order",
        ));
    }
    for frame in &decision.decision_frames {
        validate_decision_frame(frame)?;
    }
    if network_required {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::NetworkRequired,
            "local acceptance",
        ));
    }
    if retention_required {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::RetentionRequired,
            "local acceptance",
        ));
    }

    let mut proposal_digest = [0u8; HOSTED_POLICY_DIGEST_LEN];
    proposal_digest.copy_from_slice(&decision.proposal_digest);
    Ok(HostedPolicyBoundaryAcceptance {
        policy_digest: computed_policy_digest,
        proposal_digest,
        decision_frame_count: decision.decision_frames.len(),
        policy_byte_len: release.policy_bytes.len(),
    })
}

fn escaped_preview(bytes: &[u8]) -> String {
    const LIMIT: usize = 96;
    let mut out = String::new();
    for byte in bytes.iter().take(LIMIT) {
        match *byte {
            0x5c => out.push_str("\\\\"),
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x09 => out.push_str("\\t"),
            0x20..=0x7e => out.push(char::from(*byte)),
            _ => {
                let _ = write!(out, "\\x{byte:02x}");
            }
        }
    }
    if bytes.len() > LIMIT {
        out.push_str("...");
    }
    out
}
fn rule_summary(rule: &Rule) -> String {
    match rule {
        Rule::Grant {
            purpose,
            account,
            pattern,
            effect,
        } => format!(
            "grant purpose=0x{purpose:x} account={} pattern=\"{}\" effect={effect}",
            hex_lower(account),
            escaped_preview(pattern)
        ),
        Rule::Merge { pattern, mode } => format!(
            "merge pattern=\"{}\" mode={mode}",
            escaped_preview(pattern)
        ),
        Rule::Hold {
            trigger,
            pattern,
            parameter,
            threshold,
            eligible,
            assurance,
            ttl_ms,
            review_required,
        } => format!(
            "hold trigger={trigger} pattern=\"{}\" parameter={parameter} threshold={threshold} eligible=[{}] assurance={assurance} ttl_ms={ttl_ms} review_required={review_required}",
            escaped_preview(pattern),
            eligible.iter().map(|account| hex_lower(account)).collect::<Vec<_>>().join(",")
        ),
        Rule::Service {
            usage,
            service_account,
            enrolled_key,
            region,
            copy_id,
        } => format!(
            "service usage={usage} account={} key={} region=\"{}\" copy={}",
            hex_lower(service_account),
            hex_lower(enrolled_key),
            escaped_preview(region),
            hex_lower(copy_id)
        ),
        Rule::Detector { engine, rule_set } => format!(
            "detector engine={} rule_set={}",
            hex_lower(engine),
            hex_lower(rule_set)
        ),
        Rule::Custody {
            operator,
            floor_key,
        } => format!(
            "custody operator={} floor_key=<{} bytes>",
            hex_lower(operator),
            floor_key.len()
        ),
    }
}

/// Builds a bounded human preview of the exact rule set change between two
/// canonical `policy/v1` payloads.
///
/// The preview is derived only after the complete signed release has been
/// verified. It is diagnostic output, not evidence: activation continues to
/// use the canonical bytes and digest. `None` means either payload is not a
/// decodable canonical policy, in which case callers must not guess a diff.
pub fn policy_rule_delta_preview(previous: Option<&[u8]>, candidate: &[u8]) -> Option<String> {
    let candidate_policy = Policy::decode(candidate).ok()?;
    let previous_rules = match previous {
        None => Vec::new(),
        Some(bytes) => Policy::decode(bytes).ok()?.rules,
    };
    let added = candidate_policy
        .rules
        .iter()
        .filter(|rule| !previous_rules.contains(rule))
        .map(rule_summary)
        .collect::<Vec<_>>();
    let removed = previous_rules
        .iter()
        .filter(|rule| !candidate_policy.rules.contains(rule))
        .map(rule_summary)
        .collect::<Vec<_>>();
    if added.is_empty() && removed.is_empty() {
        return Some("rules unchanged".to_owned());
    }
    Some(format!(
        "rules added=[{}]; removed=[{}]",
        added.join(" | "),
        removed.join(" | ")
    ))
}

/// Exact failure of client-side policy-chain activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyActivationErrorKind {
    /// Caller-supplied pins or typed facts are outside the required shape.
    MalformedInput,
    /// The authenticated signer is not the enrollment-pinned policy publisher.
    WrongSigner,
    /// The release does not bind the enrolled repository or target exactly.
    ReleaseBindingMismatch,
    /// The declared policy digest does not match the inline canonical policy bytes.
    PolicyDigestMismatch,
    /// The release is older than the active epoch.
    PolicyRollback,
    /// The release repeats the active epoch with different canonical policy bytes.
    SameEpochDivergence,
    /// The release does not name the active policy digest as its predecessor.
    PredecessorMismatch,
    /// One or more predecessor releases needed for continuity are absent.
    ChainGap,
}

impl PolicyActivationErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedInput => "ERR_HOSTED_POLICY_MALFORMED",
            Self::WrongSigner => "ERR_HOSTED_POLICY_WRONG_SIGNER",
            Self::ReleaseBindingMismatch => "ERR_HOSTED_POLICY_RELEASE_BINDING",
            Self::PolicyDigestMismatch => "ERR_HOSTED_POLICY_DIGEST",
            Self::PolicyRollback => "ERR_HOSTED_POLICY_ROLLBACK",
            Self::SameEpochDivergence => "ERR_HOSTED_POLICY_FORK",
            Self::PredecessorMismatch => "ERR_HOSTED_POLICY_PREDECESSOR",
            Self::ChainGap => "ERR_HOSTED_POLICY_CHAIN_GAP",
        }
    }
}

/// One typed policy-activation refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyActivationError {
    /// Failure kind.
    pub kind: PolicyActivationErrorKind,
    /// Stable field or comparison useful for diagnostics.
    pub position: &'static str,
}

impl PolicyActivationError {
    fn new(kind: PolicyActivationErrorKind, position: &'static str) -> Self {
        Self { kind, position }
    }

    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for PolicyActivationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}", self.kind.code(), self.position)
    }
}

impl std::error::Error for PolicyActivationError {}

/// Caller-pinned inputs for one policy activation decision.
///
/// The trusted publisher key identifier and active pin come from the local
/// enrollment pin, never from hosted metadata. `branch_or_target` is the exact
/// target binding expected by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyActivationPins<'a> {
    /// Exact hosted team ID from the approved enrollment.
    pub team_id: [u8; HOSTED_POLICY_REPOSITORY_LEN],
    /// Exact repository ID.
    pub repository: [u8; HOSTED_POLICY_REPOSITORY_LEN],
    /// Canonical branch or target-log name bytes.
    pub branch_or_target: &'a [u8],
    /// Key_ID of the policy publisher approved at enrollment.
    pub trusted_policy_publisher: [u8; HOSTED_POLICY_DIGEST_LEN],
    /// Currently active verified policy pin, if any.
    pub active_policy: Option<HostedPolicyPin>,
}

/// Typed facts from a release whose signature has already been verified by an adapter.
#[derive(Debug, Clone, Copy)]
pub struct AuthenticatedPolicyRelease<'a> {
    /// Key_ID of the public key that verified the exact signed release bytes.
    pub signer_key_id: [u8; HOSTED_POLICY_DIGEST_LEN],
    /// Typed release facts decoded from those exact signed bytes.
    pub facts: &'a HostedPolicyReleaseFacts,
}

/// Result of comparing one authenticated release with the local active pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyActivationDecision {
    /// The release is the next chain element and may be activated atomically.
    Activate(HostedPolicyPin),
    /// The exact active pin is already installed; activation performs no write.
    AlreadyActive(HostedPolicyPin),
}

fn fixed_digest(bytes: &[u8]) -> Option<[u8; HOSTED_POLICY_DIGEST_LEN]> {
    bytes.try_into().ok()
}

/// Evaluates one authenticated release against the local chain pin.
///
/// This function is deliberately signature-agnostic: signature verification and
/// signer-key selection are adapter responsibilities. It binds the authenticated
/// signer, repository, target, canonical policy digest, predecessor digest and
/// epoch ordering before returning an activation decision. The exact policy
/// bytes are transported byte-agnostically; semantic validation of those bytes
/// remains the local policy evaluator's responsibility. Callers activating a
/// canonical `policy/v1` release must prefer
/// [`evaluate_canonical_policy_activation`], which also refuses undecodable
/// policy payloads before activation. Equal epochs with
/// different policy digests are divergence, lower epochs are rollback, and a
/// missing predecessor is a chain gap. No service health or freshness claim is
/// consumed as evidence.
pub fn evaluate_policy_activation(
    pins: &PolicyActivationPins<'_>,
    release: AuthenticatedPolicyRelease<'_>,
) -> Result<PolicyActivationDecision, PolicyActivationError> {
    let facts = release.facts;
    if pins.branch_or_target.is_empty()
        || pins.branch_or_target.len() > MAX_HOSTED_POLICY_TARGET_BYTES
        || facts.repository.len() != HOSTED_POLICY_REPOSITORY_LEN
        || facts.team_id.len() != HOSTED_POLICY_REPOSITORY_LEN
        || facts.branch_or_target.is_empty()
        || facts.branch_or_target.len() > MAX_HOSTED_POLICY_TARGET_BYTES
        || facts.policy_id.len() != HOSTED_POLICY_DIGEST_LEN
        || facts.policy_digest.len() != HOSTED_POLICY_DIGEST_LEN
        || facts.policy_bytes.is_empty()
        || facts.policy_bytes.len() > MAX_HOSTED_POLICY_BYTES
    {
        return Err(PolicyActivationError::new(
            PolicyActivationErrorKind::MalformedInput,
            "release shape",
        ));
    }
    if release.signer_key_id != pins.trusted_policy_publisher {
        return Err(PolicyActivationError::new(
            PolicyActivationErrorKind::WrongSigner,
            "trusted policy publisher",
        ));
    }
    if facts.team_id != pins.team_id.as_slice()
        || facts.repository != pins.repository.as_slice()
        || facts.branch_or_target != pins.branch_or_target
    {
        return Err(PolicyActivationError::new(
            PolicyActivationErrorKind::ReleaseBindingMismatch,
            "team, repository or target",
        ));
    }
    let computed = canonical_policy_digest(&facts.policy_bytes);
    if fixed_digest(&facts.policy_digest) != Some(computed) {
        return Err(PolicyActivationError::new(
            PolicyActivationErrorKind::PolicyDigestMismatch,
            "policy digest",
        ));
    }
    let predecessor_valid = if facts.epoch == 0 {
        facts.predecessor_policy_digest.is_empty()
    } else {
        facts.predecessor_policy_digest.len() == HOSTED_POLICY_DIGEST_LEN
    };
    if !predecessor_valid {
        return Err(PolicyActivationError::new(
            PolicyActivationErrorKind::PredecessorMismatch,
            "predecessor policy digest",
        ));
    }
    let digest_array = fixed_digest(&facts.policy_digest).ok_or_else(|| {
        PolicyActivationError::new(PolicyActivationErrorKind::MalformedInput, "policy digest")
    })?;
    let policy_id = fixed_digest(&facts.policy_id).ok_or_else(|| {
        PolicyActivationError::new(PolicyActivationErrorKind::MalformedInput, "policy id")
    })?;
    let candidate = HostedPolicyPin {
        policy_id,
        epoch: facts.epoch,
        digest: digest_array,
    };
    let Some(active) = pins.active_policy else {
        return if facts.epoch == 0 {
            Ok(PolicyActivationDecision::Activate(candidate))
        } else {
            Err(PolicyActivationError::new(
                PolicyActivationErrorKind::ChainGap,
                "initial epoch",
            ))
        };
    };
    if policy_id != active.policy_id {
        return Err(PolicyActivationError::new(
            PolicyActivationErrorKind::ReleaseBindingMismatch,
            "policy id",
        ));
    }
    if facts.epoch < active.epoch {
        return Err(PolicyActivationError::new(
            PolicyActivationErrorKind::PolicyRollback,
            "epoch",
        ));
    }
    if facts.epoch == active.epoch {
        return if candidate.digest == active.digest {
            Ok(PolicyActivationDecision::AlreadyActive(active))
        } else {
            Err(PolicyActivationError::new(
                PolicyActivationErrorKind::SameEpochDivergence,
                "epoch",
            ))
        };
    }
    if active.epoch.checked_add(1) != Some(facts.epoch) {
        return Err(PolicyActivationError::new(
            PolicyActivationErrorKind::ChainGap,
            "epoch continuity",
        ));
    }
    if fixed_digest(&facts.predecessor_policy_digest) != Some(active.digest) {
        return Err(PolicyActivationError::new(
            PolicyActivationErrorKind::PredecessorMismatch,
            "predecessor policy digest",
        ));
    }
    Ok(PolicyActivationDecision::Activate(candidate))
}

/// Evaluates one authenticated release against the local chain pin and
/// requires `release.facts.policy_bytes` to decode as a canonical `policy/v1`
/// payload before returning an activation decision.
pub fn evaluate_canonical_policy_activation(
    pins: &PolicyActivationPins<'_>,
    release: AuthenticatedPolicyRelease<'_>,
) -> Result<PolicyActivationDecision, PolicyActivationError> {
    let decision = evaluate_policy_activation(pins, release)?;
    Policy::decode(&release.facts.policy_bytes).map_err(|_| {
        PolicyActivationError::new(
            PolicyActivationErrorKind::MalformedInput,
            "canonical policy bytes",
        )
    })?;
    Ok(decision)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(rule: &[u8], decision: &[u8], reason: &[u8]) -> Vec<u8> {
        let mut out = 3u32.to_be_bytes().to_vec();
        for item in [rule, decision, reason] {
            out.extend_from_slice(&u32::try_from(item.len()).unwrap().to_be_bytes());
            out.extend_from_slice(item);
        }
        out
    }

    fn fixture() -> (
        HostedPolicyExpected<'static>,
        HostedPolicyReleaseFacts,
        HostedPolicyDecisionFacts,
    ) {
        let policy_bytes = b"portable policy bytes".to_vec();
        let digest = canonical_policy_digest(&policy_bytes);
        let expected = HostedPolicyExpected {
            team_id: [1; 16],
            repository: [7; 16],
            branch_or_target: b"refs/heads/main",
            policy_id: [8; 48],
            epoch: 1,
            version: 3,
            policy_digest: digest,
            proposal_digest: [5; 48],
        };
        let release = HostedPolicyReleaseFacts {
            team_id: vec![1; 16],
            repository: vec![7; 16],
            branch_or_target: b"refs/heads/main".to_vec(),
            policy_id: vec![8; 48],
            epoch: 1,
            version: 3,
            policy_digest: digest.to_vec(),
            predecessor_policy_digest: vec![6; 48],
            policy_bytes,
        };
        let decision = HostedPolicyDecisionFacts {
            repository: vec![7; 16],
            branch_or_target: b"refs/heads/main".to_vec(),
            policy_id: vec![8; 48],
            epoch: 1,
            version: 3,
            policy_digest: digest.to_vec(),
            proposal_digest: vec![5; 48],
            decision_frames: vec![frame(b"path-scope", b"allow", b"within scope")],
        };
        (expected, release, decision)
    }

    #[test]
    fn positive_boundary_is_locally_complete() {
        let (expected, release, decision) = fixture();
        let accepted =
            evaluate_hosted_policy_boundary(&expected, &release, &decision, false, false).unwrap();
        assert_eq!(accepted.decision_frame_count, 1);
        assert!(!accepted.network_required());
        assert!(!accepted.retention_service_required());
    }

    #[test]
    fn epoch_zero_version_zero_boundary_is_accepted() {
        let (mut expected, mut release, mut decision) = fixture();
        expected.epoch = 0;
        expected.version = 0;
        release.epoch = 0;
        release.version = 0;
        release.predecessor_policy_digest.clear();
        decision.epoch = 0;
        decision.version = 0;
        assert!(
            evaluate_hosted_policy_boundary(&expected, &release, &decision, false, false).is_ok()
        );
    }

    #[test]
    fn digest_and_binding_mutants_are_refused() {
        let (expected, release, decision) = fixture();
        let mut bad_release = release.clone();
        bad_release.policy_digest[0] ^= 1;
        assert_eq!(
            evaluate_hosted_policy_boundary(&expected, &bad_release, &decision, false, false)
                .unwrap_err()
                .kind,
            HostedPolicyErrorKind::PolicyDigestMismatch
        );

        let mut bad_decision = decision.clone();
        bad_decision.epoch = 2;
        assert_eq!(
            evaluate_hosted_policy_boundary(&expected, &release, &bad_decision, false, false)
                .unwrap_err()
                .kind,
            HostedPolicyErrorKind::DecisionBindingMismatch
        );
    }

    #[test]
    fn network_or_retention_requirement_is_refused() {
        let (expected, release, decision) = fixture();
        assert_eq!(
            evaluate_hosted_policy_boundary(&expected, &release, &decision, true, false)
                .unwrap_err()
                .kind,
            HostedPolicyErrorKind::NetworkRequired
        );
        assert_eq!(
            evaluate_hosted_policy_boundary(&expected, &release, &decision, false, true)
                .unwrap_err()
                .kind,
            HostedPolicyErrorKind::RetentionRequired
        );
    }

    #[test]
    fn malformed_frame_shape_is_refused() {
        assert!(validate_decision_frame(&[]).is_err());
        assert!(validate_decision_frame(&2u32.to_be_bytes()).is_err());
        let mut trailing = frame(b"rule", b"allow", b"reason");
        trailing.push(0);
        assert!(validate_decision_frame(&trailing).is_err());

        let (expected, release, mut decision) = fixture();
        let repeated = decision.decision_frames[0].clone();
        decision.decision_frames.push(repeated);
        assert_eq!(
            evaluate_hosted_policy_boundary(&expected, &release, &decision, false, false)
                .unwrap_err()
                .kind,
            HostedPolicyErrorKind::DecisionFrameMalformed
        );

        decision.decision_frames = vec![
            frame(b"automated-actor-warrant", b"allow", b"warrant present"),
            frame(b"path-scope", b"allow", b"within scope"),
        ];
        assert_eq!(
            evaluate_hosted_policy_boundary(&expected, &release, &decision, false, false)
                .unwrap_err()
                .kind,
            HostedPolicyErrorKind::DecisionFrameMalformed
        );
    }
    fn strict_typed_pk() -> Vec<u8> {
        let mut out = Vec::new();
        crate::rec_codec::put_b(&mut out, b"ML-DSA-87").unwrap();
        crate::rec_codec::put_b(&mut out, &vec![1; 2_592]).unwrap();
        out
    }

    fn canonical_policy(with_grant: bool) -> Vec<u8> {
        let mut rules = vec![Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        }];
        if with_grant {
            rules.insert(
                0,
                Rule::Grant {
                    purpose: 1,
                    account: [30; 16],
                    pattern: b"src/**".to_vec(),
                    effect: 1,
                },
            );
        }
        Policy {
            domain: [1; 16],
            repo: None,
            epoch: 0,
            previous: Vec::new(),
            proposer_account: [10; 16],
            proposer_key: [17; 48],
            update_threshold: 1,
            voters: vec![crate::policy::Voter {
                account: [20; 16],
                typed_pk: strict_typed_pk(),
                role: 1,
            }],
            e5_human: 1,
            e5_agent: 2,
            wait_enabled: false,
            max_requests: 8,
            request_lifetime_ms: 3_600_000,
            rules,
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn policy_rule_delta_preview_reports_added_removed_and_unchanged_rules() {
        let before = canonical_policy(false);
        let after = canonical_policy(true);
        let preview = policy_rule_delta_preview(Some(&before), &after).unwrap();
        assert!(preview.starts_with("rules added=[grant"));
        assert!(preview.contains("pattern=\"src/**\""));
        assert!(preview.ends_with("removed=[]"));
        assert_eq!(
            policy_rule_delta_preview(Some(&after), &after),
            Some("rules unchanged".to_owned())
        );
        assert!(policy_rule_delta_preview(Some(b"not a policy"), &after).is_none());
    }

    fn activation_fixture(epoch: u64, fill: u8, predecessor: &[u8]) -> HostedPolicyReleaseFacts {
        let policy_bytes = vec![fill; 32];
        HostedPolicyReleaseFacts {
            team_id: vec![1; 16],
            repository: vec![2; 16],
            branch_or_target: b"refs/heads/main".to_vec(),
            policy_id: vec![8; 48],
            epoch,
            version: epoch,
            policy_digest: canonical_policy_digest(&policy_bytes).to_vec(),
            predecessor_policy_digest: predecessor.to_vec(),
            policy_bytes,
        }
    }

    fn activation_pins(active: Option<HostedPolicyPin>) -> PolicyActivationPins<'static> {
        PolicyActivationPins {
            team_id: [1; 16],
            repository: [2; 16],
            branch_or_target: b"refs/heads/main",
            trusted_policy_publisher: [4; 48],
            active_policy: active,
        }
    }

    fn authenticated(facts: &HostedPolicyReleaseFacts) -> AuthenticatedPolicyRelease<'_> {
        AuthenticatedPolicyRelease {
            signer_key_id: [4; 48],
            facts,
        }
    }

    #[test]
    fn policy_activation_accepts_genesis_and_next_predecessor() {
        let genesis = activation_fixture(0, 10, &[]);
        let decision = evaluate_policy_activation(&activation_pins(None), authenticated(&genesis))
            .expect("genesis activation");
        let PolicyActivationDecision::Activate(active) = decision else {
            panic!("genesis must activate");
        };
        assert_eq!(active.epoch, 0);

        let next = activation_fixture(1, 11, &active.digest);
        let decision =
            evaluate_policy_activation(&activation_pins(Some(active)), authenticated(&next))
                .expect("next activation");
        assert!(matches!(decision, PolicyActivationDecision::Activate(_)));
    }

    #[test]
    fn policy_activation_rejects_rollback_fork_gap_and_wrong_signer() {
        let genesis = activation_fixture(0, 10, &[]);
        let PolicyActivationDecision::Activate(active) =
            evaluate_policy_activation(&activation_pins(None), authenticated(&genesis)).unwrap()
        else {
            panic!("genesis must activate");
        };
        let next = activation_fixture(1, 11, &active.digest);
        let PolicyActivationDecision::Activate(current) =
            evaluate_policy_activation(&activation_pins(Some(active)), authenticated(&next))
                .unwrap()
        else {
            panic!("next must activate");
        };

        assert_eq!(
            evaluate_policy_activation(&activation_pins(Some(current)), authenticated(&genesis))
                .unwrap_err()
                .kind,
            PolicyActivationErrorKind::PolicyRollback
        );

        let fork = activation_fixture(1, 12, &active.digest);
        assert_eq!(
            evaluate_policy_activation(&activation_pins(Some(current)), authenticated(&fork))
                .unwrap_err()
                .kind,
            PolicyActivationErrorKind::SameEpochDivergence
        );

        let gap = activation_fixture(3, 13, &current.digest);
        assert_eq!(
            evaluate_policy_activation(&activation_pins(Some(current)), authenticated(&gap))
                .unwrap_err()
                .kind,
            PolicyActivationErrorKind::ChainGap
        );

        let mut wrong = authenticated(&next);
        wrong.signer_key_id = [9; 48];
        assert_eq!(
            evaluate_policy_activation(&activation_pins(Some(active)), wrong)
                .unwrap_err()
                .kind,
            PolicyActivationErrorKind::WrongSigner
        );
    }

    #[test]
    fn policy_activation_identical_pin_is_inert_and_bad_predecessor_is_refused() {
        let genesis = activation_fixture(0, 10, &[]);
        let PolicyActivationDecision::Activate(active) =
            evaluate_policy_activation(&activation_pins(None), authenticated(&genesis)).unwrap()
        else {
            panic!("genesis must activate");
        };
        assert_eq!(
            evaluate_policy_activation(&activation_pins(Some(active)), authenticated(&genesis))
                .unwrap(),
            PolicyActivationDecision::AlreadyActive(active)
        );

        let bad = activation_fixture(1, 11, &[7; 48]);
        assert_eq!(
            evaluate_policy_activation(&activation_pins(Some(active)), authenticated(&bad))
                .unwrap_err()
                .kind,
            PolicyActivationErrorKind::PredecessorMismatch
        );
    }

    #[test]
    fn policy_activation_handles_u64_max_active_epoch_without_saturation() {
        let max_release = activation_fixture(u64::MAX, 20, &[1; 48]);
        let active = HostedPolicyPin {
            policy_id: [8; 48],
            epoch: u64::MAX,
            digest: canonical_policy_digest(&max_release.policy_bytes),
        };
        assert_eq!(
            evaluate_policy_activation(
                &activation_pins(Some(active)),
                authenticated(&max_release),
            )
            .unwrap(),
            PolicyActivationDecision::AlreadyActive(active)
        );
        let fork = activation_fixture(u64::MAX, 21, &active.digest);
        assert_eq!(
            evaluate_policy_activation(&activation_pins(Some(active)), authenticated(&fork))
                .unwrap_err()
                .kind,
            PolicyActivationErrorKind::SameEpochDivergence
        );
    }

    #[test]
    fn canonical_policy_activation_accepts_valid_and_refuses_undecodable_bytes() {
        let mut valid = activation_fixture(0, 0, &[]);
        valid.policy_bytes = canonical_policy(true);
        valid.policy_digest = canonical_policy_digest(&valid.policy_bytes).to_vec();
        assert!(matches!(
            evaluate_canonical_policy_activation(&activation_pins(None), authenticated(&valid)),
            Ok(PolicyActivationDecision::Activate(_))
        ));

        let invalid = activation_fixture(0, 10, &[]);
        let error =
            evaluate_canonical_policy_activation(&activation_pins(None), authenticated(&invalid))
                .unwrap_err();
        assert_eq!(error.kind, PolicyActivationErrorKind::MalformedInput);
        assert_eq!(error.position, "canonical policy bytes");
    }
}
