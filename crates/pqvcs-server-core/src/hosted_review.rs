//! Shared hosted exception-review queue projection (M6 task 3.2).
//!
//! The queue is a sans-I/O reducer over exact proof and refusal-report inputs.
//! It never treats a caller's report as a verified proof: proof-shaped bytes are
//! decoded and evaluated locally before an accepted item exists, while refusal
//! reports remain report-only even when an independently reproduced verdict is
//! attached. Review state is derived metadata only; it never mutates verifier
//! status, consumes a warrant, merges a pull request, or moves a Git ref.
//!
//!
//! As with the other hosted sans-I/O reducers, transport authentication and
//! reviewer-grant authorization are adapter responsibilities. Actor bytes are
//! authenticated identities supplied to this reducer for attribution; the queue
//! itself enforces exact scope, revision, state-transition and capacity rules.

//! The reducer is deterministic. Exact proof/report redeliveries group by
//! content digest and scoped report identity, inventory filters sort by first receipt
//! and subject ID, and
//! every review mutation uses an expected revision. A stale mutation fails
//! closed with `host-conflict` and is audited without overwriting the newer
//! state. A replacement proof for the same scoped target supersedes prior
//! proof-shaped subjects; the replacement starts unassigned and unreviewed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::change_proof::{
    self, Digest384, IncompleteProof, MissingDependency, PccRefusal, ProofEnvelope, ProofRecord,
    ProofVerdict, RecordKind,
};
use crate::hosted_enrollment::HostedScope;
use crate::rec_codec::{put_b, RecordError};

/// Maximum review/audit events retained for one subject.
pub const MAX_REVIEW_EVENTS_PER_SUBJECT: usize = 256;
/// Maximum inventory rows returned by one page.
pub const MAX_REVIEW_INVENTORY_PAGE: usize = 50;
/// Maximum bytes in an opaque attempt, actor, or reviewer identifier.
pub const MAX_REVIEW_IDENTITY_BYTES: usize = 128;
/// Maximum bytes in one free-form review note. Notes are audited by digest only.
pub const MAX_REVIEW_NOTE_BYTES: usize = 4096;
/// Maximum bytes in a refusal report or one report field.
pub const MAX_REVIEW_REPORT_BYTES: usize = 16384;

const ACTOR_SERVICE: &[u8] = b"hosted-review-service";
const SUBJECT_DOMAIN: &[u8] = b"pqvcs/hosted-review-subject/v1\0";

fn malformed(what: &'static str) -> HostedReviewError {
    HostedReviewError::MalformedInput(what)
}

fn copy_digest48(bytes: &[u8], what: &'static str) -> Result<[u8; 48], HostedReviewError> {
    let mut out = [0u8; 48];
    if bytes.len() != 48 {
        return Err(malformed(what));
    }
    out.copy_from_slice(bytes);
    Ok(out)
}

fn bounded(
    bytes: &[u8],
    maximum: usize,
    nonempty: bool,
    what: &'static str,
) -> Result<(), HostedReviewError> {
    if bytes.len() > maximum || (nonempty && bytes.is_empty()) {
        return Err(malformed(what));
    }
    Ok(())
}

fn bounded_list(
    items: &[Vec<u8>],
    maximum_items: usize,
    maximum_bytes: usize,
    what: &'static str,
) -> Result<(), HostedReviewError> {
    if items.len() > maximum_items {
        return Err(malformed(what));
    }
    for item in items {
        bounded(item, maximum_bytes, false, what)?;
    }
    Ok(())
}

fn append_length_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), RecordError> {
    put_b(out, bytes)
}

fn subject_id(parts: &[&[u8]]) -> Result<[u8; 16], HostedReviewError> {
    let mut preimage = SUBJECT_DOMAIN.to_vec();
    for part in parts {
        append_length_prefixed(&mut preimage, part)?;
    }
    let digest = change_proof::sha384(&preimage);
    let prefix = digest
        .get(..16)
        .ok_or(HostedReviewError::MalformedInput("subject digest"))?;
    let mut out = [0u8; 16];
    out.copy_from_slice(prefix);
    Ok(out)
}

fn record(envelope: &ProofEnvelope, kind: RecordKind) -> Result<&ProofRecord, HostedReviewError> {
    envelope
        .record(kind)
        .ok_or(HostedReviewError::MalformedInput("canonical proof record"))
}

fn req_bytes(record: &ProofRecord, id: u64) -> Result<Vec<u8>, HostedReviewError> {
    record
        .bytes(id)
        .map(<[u8]>::to_vec)
        .ok_or(HostedReviewError::MalformedInput(
            "canonical proof byte field",
        ))
}

fn req_digest(record: &ProofRecord, id: u64) -> Result<Digest384, HostedReviewError> {
    copy_digest48(
        record.bytes(id).ok_or(HostedReviewError::MalformedInput(
            "canonical proof digest field",
        ))?,
        "canonical proof digest field",
    )
}

fn req_list(record: &ProofRecord, id: u64) -> Result<Vec<Vec<u8>>, HostedReviewError> {
    record
        .bytes_list(id)
        .map(<[Vec<u8>]>::to_vec)
        .ok_or(HostedReviewError::MalformedInput(
            "canonical proof list field",
        ))
}

fn req_uint(record: &ProofRecord, id: u64) -> Result<u64, HostedReviewError> {
    record.uint(id).ok_or(HostedReviewError::MalformedInput(
        "canonical proof integer field",
    ))
}

fn req_bool(record: &ProofRecord, id: u64) -> Result<bool, HostedReviewError> {
    record.bool(id).ok_or(HostedReviewError::MalformedInput(
        "canonical proof boolean field",
    ))
}

fn optional_digest(bytes: &[u8], present: bool) -> Result<Option<Digest384>, HostedReviewError> {
    if present {
        Ok(Some(copy_digest48(bytes, "optional proof digest")?))
    } else {
        Ok(None)
    }
}

/// Exact policy pin used by queue filtering and review display.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReviewPolicyPin {
    /// Canonical policy identifier.
    pub policy_id: Digest384,
    /// Monotonic policy epoch.
    pub epoch: u64,
    /// Policy version within the epoch.
    pub version: u64,
    /// Canonical policy-evidence digest.
    pub digest: Digest384,
}

impl ReviewPolicyPin {
    /// Validates and constructs a policy pin.
    pub fn new(
        policy_id: Digest384,
        epoch: u64,
        version: u64,
        digest: Digest384,
    ) -> Result<Self, HostedReviewError> {
        if digest == [0u8; 48] {
            return Err(malformed("policy pin"));
        }
        Ok(Self {
            policy_id,
            epoch,
            version,
            digest,
        })
    }
}

/// Bounded service-side status shown beside proof and review state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceProjection {
    /// Archive/persistence status token.
    pub archive_status: Vec<u8>,
    /// Witness-service status token.
    pub witness_status: Vec<u8>,
    /// Policy-distribution status token.
    pub policy_status: Vec<u8>,
}

impl ServiceProjection {
    /// Validates and constructs a service projection.
    pub fn new(
        archive_status: Vec<u8>,
        witness_status: Vec<u8>,
        policy_status: Vec<u8>,
    ) -> Result<Self, HostedReviewError> {
        bounded(&archive_status, 256, true, "archive status")?;
        bounded(&witness_status, 256, true, "witness status")?;
        bounded(&policy_status, 256, true, "policy status")?;
        Ok(Self {
            archive_status,
            witness_status,
            policy_status,
        })
    }
}

/// Exact failure facts carried by a refusal report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureProjection {
    /// Stable refusal or exception code.
    pub code: Vec<u8>,
    /// Exact field or path associated with the first failure.
    pub field: Vec<u8>,
    /// Expected allowed scope, when applicable.
    pub expected_scope: Vec<u8>,
    /// First uncovered or offending path, when applicable.
    pub first_uncovered_path: Vec<u8>,
    /// Operator-readable next action.
    pub next_action: Vec<u8>,
    /// Bounded provenance description supplied with the report.
    pub provenance: Vec<u8>,
}

impl FailureProjection {
    /// Validates and constructs failure facts.
    pub fn new(
        code: Vec<u8>,
        field: Vec<u8>,
        expected_scope: Vec<u8>,
        first_uncovered_path: Vec<u8>,
        next_action: Vec<u8>,
        provenance: Vec<u8>,
    ) -> Result<Self, HostedReviewError> {
        bounded(&code, 512, true, "failure code")?;
        bounded(&field, 2048, false, "failure field")?;
        bounded(&expected_scope, 2048, false, "failure expected scope")?;
        bounded(
            &first_uncovered_path,
            2048,
            false,
            "failure first uncovered path",
        )?;
        bounded(&next_action, 4096, true, "failure next action")?;
        bounded(&provenance, 4096, false, "failure provenance")?;
        Ok(Self {
            code,
            field,
            expected_scope,
            first_uncovered_path,
            next_action,
            provenance,
        })
    }
}

/// An independently reproduced local refusal verdict for a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReproducedFailure {
    /// Stable locally observed code.
    pub code: Vec<u8>,
    /// Exact locally observed field.
    pub field: Vec<u8>,
    /// Operator-readable local next action.
    pub next_action: Vec<u8>,
    /// Digest of the local reproduction transcript or evidence projection.
    pub evidence_digest: Digest384,
}

impl ReproducedFailure {
    /// Validates and constructs a reproduced failure verdict.
    pub fn new(
        code: Vec<u8>,
        field: Vec<u8>,
        next_action: Vec<u8>,
        evidence_digest: Digest384,
    ) -> Result<Self, HostedReviewError> {
        bounded(&code, 512, true, "reproduced failure code")?;
        bounded(&field, 2048, false, "reproduced failure field")?;
        bounded(&next_action, 4096, true, "reproduced failure next action")?;
        if evidence_digest == [0u8; 48] {
            return Err(malformed("reproduced failure evidence digest"));
        }
        Ok(Self {
            code,
            field,
            next_action,
            evidence_digest,
        })
    }
}

/// Proof input ingested by the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofIngest {
    /// Unique delivery attempt identifier supplied by the adapter.
    pub attempt_id: Vec<u8>,
    /// Exact canonical `.ocp` bytes.
    pub proof_bytes: Vec<u8>,
    /// Bounded service status at intake.
    pub service: ServiceProjection,
    /// Logical service receipt time.
    pub logical_time_ms: u64,
}

impl ProofIngest {
    /// Validates and constructs proof input.
    pub fn new(
        attempt_id: Vec<u8>,
        proof_bytes: Vec<u8>,
        service: ServiceProjection,
        logical_time_ms: u64,
    ) -> Result<Self, HostedReviewError> {
        bounded(&attempt_id, MAX_REVIEW_IDENTITY_BYTES, true, "attempt id")?;
        if proof_bytes.is_empty() {
            return Err(malformed("proof bytes"));
        }
        Ok(Self {
            attempt_id,
            proof_bytes,
            service,
            logical_time_ms,
        })
    }
}

/// Report-only refusal input ingested by the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalReportSubmission {
    /// Unique sharing attempt identifier supplied by the adapter.
    pub attempt_id: Vec<u8>,
    /// Exact report bytes as shared; the queue stores them outside proof storage.
    pub report_bytes: Vec<u8>,
    /// Agent run identifier associated with the report.
    pub run_id: Vec<u8>,
    /// Delegation identifier associated with the report, if any.
    pub delegation_id: Vec<u8>,
    /// Scoped target ref associated with the report.
    pub target_ref: Vec<u8>,
    /// Policy pin active for the attempt.
    pub policy: ReviewPolicyPin,
    /// Typed failure facts.
    pub failure: FailureProjection,
    /// Changed paths reported by the client.
    pub changed_paths: Vec<Vec<u8>>,
    /// Bounded service status at intake.
    pub service: ServiceProjection,
    /// Logical service receipt time.
    pub logical_time_ms: u64,
}

impl RefusalReportSubmission {
    /// Validates and constructs report input.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        attempt_id: Vec<u8>,
        report_bytes: Vec<u8>,
        run_id: Vec<u8>,
        delegation_id: Vec<u8>,
        target_ref: Vec<u8>,
        policy: ReviewPolicyPin,
        failure: FailureProjection,
        changed_paths: Vec<Vec<u8>>,
        service: ServiceProjection,
        logical_time_ms: u64,
    ) -> Result<Self, HostedReviewError> {
        bounded(&attempt_id, MAX_REVIEW_IDENTITY_BYTES, true, "attempt id")?;
        bounded(&report_bytes, MAX_REVIEW_REPORT_BYTES, true, "report bytes")?;
        bounded(&run_id, 1024, true, "run id")?;
        bounded(&delegation_id, 1024, false, "delegation id")?;
        bounded(&target_ref, 2048, true, "target ref")?;
        bounded_list(&changed_paths, 256, 2048, "report changed paths")?;
        Ok(Self {
            attempt_id,
            report_bytes,
            run_id,
            delegation_id,
            target_ref,
            policy,
            failure,
            changed_paths,
            service,
            logical_time_ms,
        })
    }
}

/// Queue row kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QueueItemKind {
    /// Locally evaluated and affirmatively accepted proof.
    AcceptedProof,
    /// Client-supplied refusal report; never an accepted artifact.
    RefusalReport,
    /// Proof-shaped evidence whose local evaluation is incomplete.
    IncompleteEvidence,
}

impl QueueItemKind {
    /// Stable machine-readable kind.
    pub const fn token(self) -> &'static str {
        match self {
            Self::AcceptedProof => "accepted-proof",
            Self::RefusalReport => "refusal-report",
            Self::IncompleteEvidence => "incomplete-evidence",
        }
    }
}

/// Verification outcome represented by a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QueueOutcome {
    /// Proof evidence was independently accepted.
    Accepted,
    /// Failure was reported; no accepted artifact exists.
    Refused,
    /// Proof-shaped evidence is incomplete.
    Incomplete,
}

impl QueueOutcome {
    /// Stable machine-readable outcome.
    pub const fn token(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Refused => "refused",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Distinction between verified proof evidence and report-only failure data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VerificationBasis {
    /// The queue decoded and evaluated the proof affirmatively.
    VerifiedProof,
    /// The queue decoded proof-shaped evidence but required dependencies are absent.
    IncompleteProof,
    /// A caller reported failure; the service has not reproduced it.
    ReportedFailure,
    /// A caller report is accompanied by a separately labeled local reproduction.
    ReportedFailureReproduced,
}

impl VerificationBasis {
    /// Stable machine-readable basis label.
    pub const fn token(self) -> &'static str {
        match self {
            Self::VerifiedProof => "verified-proof",
            Self::IncompleteProof => "incomplete-proof",
            Self::ReportedFailure => "reported-failure",
            Self::ReportedFailureReproduced => "reported-failure-reproduced",
        }
    }
}

/// Derived review lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReviewState {
    /// No reviewer has claimed the subject.
    New,
    /// A reviewer currently owns the subject.
    Claimed,
    /// The owner requested follow-up.
    FollowUpRequested,
    /// The owner marked review complete.
    Reviewed,
    /// A replacement proof made this subject historical.
    Superseded,
}

impl ReviewState {
    /// Stable machine-readable state.
    pub const fn token(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Claimed => "claimed",
            Self::FollowUpRequested => "follow-up-requested",
            Self::Reviewed => "reviewed",
            Self::Superseded => "superseded",
        }
    }
}

/// Audited review operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReviewOperation {
    /// Claim an unassigned subject.
    Claim,
    /// Request follow-up from the current owner.
    RequestFollowUp,
    /// Hand the subject to another reviewer.
    HandOff,
    /// Mark the subject reviewed.
    MarkReviewed,
    /// Attach a separately labeled reproduced failure verdict.
    RecordReproduction,
    /// Mark a subject superseded by replacement proof.
    Supersede,
}

impl ReviewOperation {
    /// Stable machine-readable operation.
    pub const fn token(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::RequestFollowUp => "request-follow-up",
            Self::HandOff => "hand-off",
            Self::MarkReviewed => "mark-reviewed",
            Self::RecordReproduction => "record-reproduction",
            Self::Supersede => "supersede",
        }
    }
}

/// Result recorded in a review audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReviewAuditResult {
    /// Mutation was applied.
    Applied,
    /// Mutation was rejected because the expected revision was stale.
    HostConflict,
}

impl ReviewAuditResult {
    /// Stable outcome token.
    pub const fn token(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::HostConflict => "host-conflict",
        }
    }
}

/// Exact Git/Ordinality mapping facts extracted from proof evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitMappingTrace {
    /// Git object-format name.
    pub object_format: Vec<u8>,
    /// Full Git ref/branch observed by the proof.
    pub reference: Vec<u8>,
    /// Git head before publication.
    pub before_git_head: Vec<u8>,
    /// Git commit after publication.
    pub after_git_commit: Vec<u8>,
    /// Published Git tree.
    pub git_tree: Vec<u8>,
    /// Canonical mapping-record digest.
    pub mapping_record: Digest384,
    /// Ordinality revision mapped to the observed Git head.
    pub ordinal_revision: Vec<u8>,
    /// Accepted Ordinality head/result.
    pub ordinal_head: Digest384,
    /// Conversion settings identifier.
    pub conversion: Vec<u8>,
}

/// Exact warrant-use facts extracted from proof evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarrantUseTrace {
    /// Whether a warrant was present.
    pub present: bool,
    /// Canonical warrant digest when present.
    pub warrant_digest: Option<Digest384>,
    /// Warrant identifier when present.
    pub warrant_id: Option<Digest384>,
    /// One-use key identifier when present.
    pub use_key_id: Option<Digest384>,
    /// Agent run identifier.
    pub run_id: Vec<u8>,
    /// Delegation identifier.
    pub delegation_id: Vec<u8>,
    /// Delegator key identifier when present.
    pub delegator_key_id: Option<Digest384>,
    /// Agent key identifier when present.
    pub agent_key_id: Option<Digest384>,
    /// Authorized action.
    pub action: Vec<u8>,
    /// Exact paths allowed by the warrant.
    pub allowed_paths: Vec<Vec<u8>>,
    /// Not-before logical time.
    pub not_before: u64,
    /// Expiry logical time.
    pub expiry: u64,
    /// Maximum one-use window.
    pub maximum_window: u64,
}

/// Exact policy decision facts extracted from proof evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDecisionTrace {
    /// Policy pin used for filtering.
    pub pin: ReviewPolicyPin,
    /// Policy evidence object identifier, when present.
    pub evidence_object_id: Vec<u8>,
    /// Exact framed rule decisions in canonical order.
    pub rule_decisions: Vec<Vec<u8>>,
}

/// Exact deterministic integration result facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationTrace {
    /// Merge engine identifier.
    pub engine_id: Vec<u8>,
    /// Merge engine version.
    pub engine_version: u64,
    /// Base tree.
    pub base_tree: Digest384,
    /// Mainline tree.
    pub main_tree: Digest384,
    /// Source tree.
    pub source_tree: Digest384,
    /// Exact conflict frames; empty means integrated.
    pub conflict_set: Vec<Vec<u8>>,
    /// Integrated result tree.
    pub integrated_tree: Digest384,
    /// Integrated result/change identifier.
    pub integrated_result_id: Digest384,
    /// Canonical integration evidence digest.
    pub integration_digest: Digest384,
}

/// Exact durable receipt facts extracted from proof evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurabilityTrace {
    /// Accepted operation identifier.
    pub operation_id: Digest384,
    /// Operation position.
    pub operation_position: u64,
    /// Durable object identifiers in canonical order.
    pub object_ids: Vec<Vec<u8>>,
    /// Append receipt operation identifier.
    pub append_operation_id: Digest384,
    /// Append receipt journal sequence.
    pub append_journal_sequence: u64,
    /// Digest of independently reread append bytes.
    pub append_reread: Digest384,
    /// Storage append status bytes.
    pub append_status: Vec<u8>,
    /// Generation/fence writer identity.
    pub generation_writer: Digest384,
    /// Compare-and-publish generation.
    pub generation: u64,
    /// Compare-and-publish fence.
    pub fence: u64,
    /// Whether generation/fence comparison occurred.
    pub compared: bool,
    /// Whether data synchronization completed.
    pub data_sync: bool,
    /// Whether directory synchronization completed.
    pub directory_sync: bool,
    /// Staged acceptance reread digest.
    pub staged_reread: Digest384,
    /// Published acceptance reread digest.
    pub published_reread: Digest384,
    /// Canonical durability evidence digest.
    pub durability_digest: Digest384,
}

/// Exact publication receipt and witness-input facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationTrace {
    /// Publication kind.
    pub kind: Vec<u8>,
    /// Target reference.
    pub target_ref: Vec<u8>,
    /// Exact publication receipt evidence.
    pub publication_receipt: Vec<u8>,
    /// Whether the publication was independently reread.
    pub publication_reread: bool,
    /// Stable publication status.
    pub publication_status: Vec<u8>,
    /// Canonical publication evidence digest.
    pub publication_digest: Digest384,
    /// Exact witness-intake reconciliation evidence, when present.
    pub witness_intake_reconciliation: Vec<u8>,
}

/// Witness coverage projection extracted from proof evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessCoverage {
    /// Whether witness evidence is required.
    pub required: bool,
    /// Whether strict witness evidence is required.
    pub strict_required: bool,
    /// Number of witness result frames.
    pub result_count: usize,
    /// SHA-384 digests of exact witness result frames in canonical order.
    pub result_digests: Vec<Digest384>,
}

/// Full review trace for proof-shaped evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofTrace {
    /// Canonical proof/envelope transport digest.
    pub proof_digest: Digest384,
    /// Plain SHA-384 content identifier of the exact original proof bytes.
    pub proof_id: Digest384,
    /// Canonical proposal/change identifier.
    pub change_id: Digest384,
    /// Canonical proposal evidence digest.
    pub proposal_digest: Digest384,
    /// Canonical authorization evidence digest.
    pub authorization_digest: Digest384,
    /// Capsule transport-byte digest.
    pub capsule_digest: Digest384,
    /// Agent run identifier.
    pub run_id: Vec<u8>,
    /// Delegation identifier.
    pub delegation_id: Vec<u8>,
    /// Changed repository-relative paths.
    pub changed_paths: Vec<Vec<u8>>,
    /// Warrant-use trace.
    pub warrant: WarrantUseTrace,
    /// Policy decision trace.
    pub policy: PolicyDecisionTrace,
    /// Integration result trace.
    pub integration: IntegrationTrace,
    /// Durable receipt trace.
    pub durability: DurabilityTrace,
    /// Publication receipt trace.
    pub publication: PublicationTrace,
    /// Git mapping trace.
    pub git: GitMappingTrace,
    /// Witness coverage projection.
    pub witness: WitnessCoverage,
}

fn validate_proof_scope(
    envelope: &ProofEnvelope,
    scope: &HostedScope,
) -> Result<(), HostedReviewError> {
    crate::hosted_scope::validate_proof_scope(envelope, scope).map_err(|error| match error {
        crate::hosted_scope::ProofScopeValidationError::Mismatch => {
            HostedReviewError::ScopeMismatch
        }
        crate::hosted_scope::ProofScopeValidationError::MalformedInput(what) => {
            HostedReviewError::MalformedInput(what)
        }
    })
}

fn proof_trace(
    envelope: &ProofEnvelope,
    proof_id: Digest384,
) -> Result<ProofTrace, HostedReviewError> {
    let repository = record(envelope, RecordKind::Repository)?;
    let proposal = record(envelope, RecordKind::Proposal)?;
    let policy = record(envelope, RecordKind::Policy)?;
    let warrant = record(envelope, RecordKind::Warrant)?;
    let authorization = record(envelope, RecordKind::Authorization)?;
    let integration = record(envelope, RecordKind::Integration)?;
    let durability = record(envelope, RecordKind::Durability)?;
    let publication = record(envelope, RecordKind::Publication)?;
    let capsule = record(envelope, RecordKind::Capsule)?;

    let warrant_present = req_bool(warrant, 1)?;
    let warrant_id_bytes = req_bytes(warrant, 3)?;
    let use_key_bytes = req_bytes(warrant, 22)?;
    let delegator_key_bytes = req_bytes(warrant, 10)?;
    let agent_key_bytes = req_bytes(warrant, 9)?;
    let witness_results = req_list(publication, 13)?;
    let policy_pin = ReviewPolicyPin::new(
        req_digest(policy, 1)?,
        req_uint(policy, 2)?,
        req_uint(policy, 3)?,
        req_digest(policy, 7)?,
    )?;

    Ok(ProofTrace {
        proof_digest: envelope.transport_digest,
        proof_id,
        change_id: req_digest(proposal, 1)?,
        proposal_digest: req_digest(proposal, 9)?,
        authorization_digest: req_digest(authorization, 16)?,
        capsule_digest: req_digest(capsule, 5)?,
        run_id: req_bytes(proposal, 7)?,
        delegation_id: req_bytes(proposal, 8)?,
        changed_paths: req_list(proposal, 3)?,
        warrant: WarrantUseTrace {
            present: warrant_present,
            warrant_digest: optional_digest(&req_bytes(warrant, 25)?, warrant_present)?,
            warrant_id: optional_digest(&warrant_id_bytes, warrant_present)?,
            use_key_id: optional_digest(&use_key_bytes, warrant_present)?,
            run_id: req_bytes(warrant, 7)?,
            delegation_id: req_bytes(warrant, 8)?,
            delegator_key_id: optional_digest(&delegator_key_bytes, warrant_present)?,
            agent_key_id: optional_digest(&agent_key_bytes, warrant_present)?,
            action: req_bytes(warrant, 11)?,
            allowed_paths: req_list(warrant, 13)?,
            not_before: req_uint(warrant, 19)?,
            expiry: req_uint(warrant, 20)?,
            maximum_window: req_uint(warrant, 21)?,
        },
        policy: PolicyDecisionTrace {
            pin: policy_pin,
            evidence_object_id: req_bytes(policy, 5)?,
            rule_decisions: req_list(policy, 6)?,
        },
        integration: IntegrationTrace {
            engine_id: req_bytes(integration, 1)?,
            engine_version: req_uint(integration, 2)?,
            base_tree: req_digest(integration, 4)?,
            main_tree: req_digest(integration, 5)?,
            source_tree: req_digest(integration, 6)?,
            conflict_set: req_list(integration, 7)?,
            integrated_tree: req_digest(integration, 8)?,
            integrated_result_id: req_digest(integration, 9)?,
            integration_digest: req_digest(integration, 10)?,
        },
        durability: DurabilityTrace {
            operation_id: req_digest(durability, 1)?,
            operation_position: req_uint(durability, 2)?,
            object_ids: req_list(durability, 3)?,
            append_operation_id: req_digest(durability, 4)?,
            append_journal_sequence: req_uint(durability, 5)?,
            append_reread: req_digest(durability, 6)?,
            append_status: req_bytes(durability, 7)?,
            generation_writer: req_digest(durability, 8)?,
            generation: req_uint(durability, 9)?,
            fence: req_uint(durability, 10)?,
            compared: req_bool(durability, 11)?,
            data_sync: req_bool(durability, 12)?,
            directory_sync: req_bool(durability, 13)?,
            staged_reread: req_digest(durability, 14)?,
            published_reread: req_digest(durability, 15)?,
            durability_digest: req_digest(durability, 16)?,
        },
        publication: PublicationTrace {
            kind: req_bytes(publication, 1)?,
            target_ref: req_bytes(publication, 2)?,
            publication_receipt: req_bytes(publication, 8)?,
            publication_reread: req_bool(publication, 9)?,
            publication_status: req_bytes(publication, 10)?,
            publication_digest: req_digest(publication, 14)?,
            witness_intake_reconciliation: req_bytes(publication, 15)?,
        },
        git: GitMappingTrace {
            object_format: req_bytes(repository, 10)?,
            reference: req_bytes(publication, 2)?,
            before_git_head: req_bytes(publication, 3)?,
            after_git_commit: req_bytes(publication, 4)?,
            git_tree: req_bytes(publication, 5)?,
            mapping_record: req_digest(publication, 7)?,
            ordinal_revision: req_bytes(repository, 14)?,
            ordinal_head: req_digest(publication, 6)?,
            conversion: req_bytes(repository, 15)?,
        },
        witness: WitnessCoverage {
            required: req_bool(publication, 11)?,
            strict_required: req_bool(publication, 12)?,
            result_count: witness_results.len(),
            result_digests: witness_results
                .iter()
                .map(|item| change_proof::sha384(item))
                .collect(),
        },
    })
}

/// One immutable audit event for a review subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewAuditEvent {
    /// Subject revision at which the event applies. Conflict events use the
    /// unchanged current revision.
    pub revision: u64,
    /// Exact subject identifier.
    pub subject_id: [u8; 16],
    /// Actor identity bytes supplied by the authenticated adapter.
    pub actor: Vec<u8>,
    /// Assignee affected by a claim or handoff, when applicable.
    pub assignee: Option<Vec<u8>>,
    /// Attempted operation.
    pub operation: ReviewOperation,
    /// Applied/conflict result token.
    pub result: ReviewAuditResult,
    /// Logical service time.
    pub logical_time_ms: u64,
    /// Digest of optional reviewer note bytes; raw notes are not retained.
    pub note_digest: Option<Digest384>,
}

/// First exception and remediation shown before full evidence is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceptionProjection {
    /// Stable exception, refusal, or incomplete-evidence code.
    pub code: Vec<u8>,
    /// Exact failed binding, field, path, or missing-evidence categories.
    pub field: Vec<u8>,
    /// One clear next action.
    pub next_action: Vec<u8>,
}

/// A deterministic inventory row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueItemSummary {
    /// Exact review subject identifier.
    pub subject_id: [u8; 16],
    /// Complete team/repository/target scope for the row.
    pub scope: HostedScope,
    /// Row kind.
    pub kind: QueueItemKind,
    /// Verification outcome.
    pub outcome: QueueOutcome,
    /// Verified/report-only evidence basis.
    pub verification_basis: VerificationBasis,
    /// Derived review state.
    pub review_state: ReviewState,
    /// Run identifier filter/display field.
    pub run_id: Vec<u8>,
    /// Target ref filter/display field.
    pub target_ref: Vec<u8>,
    /// Policy pin filter/display field.
    pub policy: ReviewPolicyPin,
    /// Exact proof digest for proof-shaped rows; never present for reports.
    pub proof_digest: Option<Digest384>,
    /// Exact report digest for report rows.
    pub report_digest: Option<Digest384>,
    /// Current assignee, if any.
    pub assignee: Option<Vec<u8>>,
    /// Current optimistic-concurrency revision.
    pub revision: u64,
    /// Number of grouped duplicate deliveries after the first.
    pub duplicate_count: u64,
    /// First logical receipt time.
    pub first_received_ms: u64,
    /// First structured exception label when present.
    pub first_exception: Option<ExceptionProjection>,
    /// Clear next action.
    pub next_action: Vec<u8>,
    /// Replacement subject, when superseded.
    pub superseded_by: Option<[u8; 16]>,
}

/// Detailed queue item projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueItem {
    /// Inventory summary fields.
    pub summary: QueueItemSummary,
    /// First delivery/sharing attempt identifier. Exact redeliveries never replace it.
    pub intake_attempt_id: Vec<u8>,
    /// Delegation identifier associated with the evidence or report.
    pub delegation_id: Vec<u8>,
    /// Changed/claimed paths available to the reviewer.
    pub changed_paths: Vec<Vec<u8>>,
    /// Service projection beside proof/review state.
    pub service: ServiceProjection,
    /// Reported failure facts for report rows.
    pub failure: Option<FailureProjection>,
    /// Independently reproduced verdict for report rows.
    pub reproduced_failure: Option<ReproducedFailure>,
    /// Missing dependencies for incomplete proof-shaped rows.
    pub missing_dependencies: Vec<MissingDependency>,
    /// Exact proof trace for proof-shaped rows.
    pub proof_trace: Option<ProofTrace>,
    /// Prior subjects superseded by this replacement.
    pub supersedes: Vec<[u8; 16]>,
    /// Immutable audit events in insertion order.
    pub audit: Vec<ReviewAuditEvent>,
}

/// Inventory filtering and paging input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueFilter {
    /// Exact run identifier.
    pub run_id: Option<Vec<u8>>,
    /// Exact target ref.
    pub target_ref: Option<Vec<u8>>,
    /// Exact policy digest.
    pub policy_digest: Option<Digest384>,
    /// Exact policy epoch.
    pub policy_epoch: Option<u64>,
    /// Exact policy version.
    pub policy_version: Option<u64>,
    /// Exact outcome.
    pub outcome: Option<QueueOutcome>,
    /// Exact row kind.
    pub kind: Option<QueueItemKind>,
    /// Whether superseded rows are included. The default is false.
    pub include_superseded: bool,
    /// Zero-based deterministic row offset.
    pub offset: usize,
    /// Requested page limit, clamped to [`MAX_REVIEW_INVENTORY_PAGE`].
    pub limit: usize,
}

impl Default for QueueFilter {
    fn default() -> Self {
        Self {
            run_id: None,
            target_ref: None,
            policy_digest: None,
            policy_epoch: None,
            policy_version: None,
            outcome: None,
            kind: None,
            include_superseded: false,
            offset: 0,
            limit: MAX_REVIEW_INVENTORY_PAGE,
        }
    }
}

/// Result of ingesting proof or report input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestOutcome {
    /// A new review subject was created.
    NewSubject {
        /// New subject identifier.
        subject_id: [u8; 16],
        /// Existing subjects marked superseded by this replacement.
        superseded: Vec<[u8; 16]>,
    },
    /// Exact bytes were already grouped in an existing subject.
    Duplicate {
        /// Existing subject identifier.
        subject_id: [u8; 16],
        /// Number of duplicate deliveries after the first, including this one.
        duplicate_count: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ProofGroupKey {
    scope: HostedScope,
    proof_digest: Digest384,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ReportGroupKey {
    scope: HostedScope,
    report_digest: Digest384,
    run_id: Vec<u8>,
    target_ref: Vec<u8>,
    policy_digest: Digest384,
}

#[derive(Debug, Clone)]
struct Subject {
    item: QueueItem,
    evidence_bytes: Vec<u8>,
    last_received_ms: u64,
}

impl Subject {
    #[allow(clippy::too_many_arguments)]
    fn push_event(
        &mut self,
        actor: &[u8],
        operation: ReviewOperation,
        result: ReviewAuditResult,
        revision: u64,
        logical_time_ms: u64,
        note_digest: Option<Digest384>,
        assignee: Option<Vec<u8>>,
    ) -> Result<(), HostedReviewError> {
        if self.item.audit.len() >= MAX_REVIEW_EVENTS_PER_SUBJECT {
            return Err(HostedReviewError::EventCapacity);
        }
        self.item.audit.push(ReviewAuditEvent {
            revision,
            subject_id: self.item.summary.subject_id,
            actor: actor.to_vec(),
            assignee,
            operation,
            result,
            logical_time_ms,
            note_digest,
        });
        Ok(())
    }
}

/// Sans-I/O shared exception queue reducer.
#[derive(Debug, Clone, Default)]
pub struct SharedExceptionQueue {
    subjects: BTreeMap<[u8; 16], Subject>,
    proof_groups: BTreeMap<ProofGroupKey, [u8; 16]>,
    proof_bytes_groups: BTreeMap<ProofGroupKey, [u8; 16]>,
    report_groups: BTreeMap<ReportGroupKey, [u8; 16]>,
    active_proof_lanes: BTreeMap<(HostedScope, Vec<u8>), BTreeSet<[u8; 16]>>,
    scope_subjects: BTreeMap<HostedScope, BTreeSet<(u64, [u8; 16])>>,
    active_scope_subjects: BTreeMap<HostedScope, BTreeSet<(u64, [u8; 16])>>,
}

impl SharedExceptionQueue {
    /// Creates an empty queue.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of distinct grouped subjects.
    pub fn subject_count(&self) -> usize {
        self.subjects.len()
    }

    fn record_duplicate(
        &mut self,
        existing_id: [u8; 16],
        logical_time_ms: u64,
    ) -> Result<IngestOutcome, HostedReviewError> {
        let subject = self
            .subjects
            .get_mut(&existing_id)
            .ok_or(HostedReviewError::SubjectNotFound)?;
        subject.item.summary.duplicate_count =
            subject.item.summary.duplicate_count.saturating_add(1);
        subject.last_received_ms = logical_time_ms;
        Ok(IngestOutcome::Duplicate {
            subject_id: existing_id,
            duplicate_count: subject.item.summary.duplicate_count,
        })
    }

    /// Ingests exact proof-shaped bytes after independent local decoding and evaluation.
    pub fn ingest_proof(
        &mut self,
        scope: &HostedScope,
        input: &ProofIngest,
    ) -> Result<IngestOutcome, HostedReviewError> {
        bounded(
            &input.attempt_id,
            MAX_REVIEW_IDENTITY_BYTES,
            true,
            "attempt id",
        )?;
        let proof_bytes_digest = change_proof::sha384(&input.proof_bytes);
        let proof_bytes_key = ProofGroupKey {
            scope: scope.clone(),
            proof_digest: proof_bytes_digest,
        };
        if let Some(existing_id) = self.proof_bytes_groups.get(&proof_bytes_key).copied() {
            return self.record_duplicate(existing_id, input.logical_time_ms);
        }

        let envelope =
            change_proof::decode(&input.proof_bytes).map_err(HostedReviewError::ProofEvidence)?;
        validate_proof_scope(&envelope, scope)?;
        let (kind, outcome, basis, missing) =
            match change_proof::evaluate_decoded(&envelope, None, None) {
                ProofVerdict::Accepted(_) => (
                    QueueItemKind::AcceptedProof,
                    QueueOutcome::Accepted,
                    VerificationBasis::VerifiedProof,
                    Vec::new(),
                ),
                ProofVerdict::Incomplete(IncompleteProof { missing }) => (
                    QueueItemKind::IncompleteEvidence,
                    QueueOutcome::Incomplete,
                    VerificationBasis::IncompleteProof,
                    missing.into_iter().collect(),
                ),
                ProofVerdict::Refused(refusal) => {
                    return Err(HostedReviewError::ProofRefused(refusal));
                }
            };
        let trace = proof_trace(&envelope, proof_bytes_digest)?;
        let key = ProofGroupKey {
            scope: scope.clone(),
            proof_digest: trace.proof_digest,
        };
        if let Some(existing_id) = self.proof_groups.get(&key).copied() {
            let outcome = self.record_duplicate(existing_id, input.logical_time_ms)?;
            self.proof_bytes_groups.insert(proof_bytes_key, existing_id);
            return Ok(outcome);
        }

        let scope_bytes = scope.encode_vec()?;
        let id = subject_id(&[&scope_bytes, b"proof", &trace.proof_digest])?;
        let lane_members = if kind == QueueItemKind::AcceptedProof {
            self.active_proof_lane(scope, &trace.publication.target_ref)
        } else {
            Vec::new()
        };
        for lane_id in &lane_members {
            let lane_subject = self
                .subjects
                .get(lane_id)
                .ok_or(HostedReviewError::SubjectNotFound)?;
            if lane_subject.item.audit.len() >= MAX_REVIEW_EVENTS_PER_SUBJECT {
                return Err(HostedReviewError::EventCapacity);
            }
        }

        let missing_text = missing_exception(&missing);
        let target_ref = trace.publication.target_ref.clone();
        let item = QueueItem {
            summary: QueueItemSummary {
                subject_id: id,
                scope: scope.clone(),
                kind,
                outcome,
                verification_basis: basis,
                review_state: ReviewState::New,
                run_id: trace.run_id.clone(),
                target_ref: target_ref.clone(),
                policy: trace.policy.pin.clone(),
                proof_digest: Some(trace.proof_digest),
                report_digest: None,
                assignee: None,
                revision: 0,
                duplicate_count: 0,
                first_received_ms: input.logical_time_ms,
                first_exception: missing_text,
                next_action: Vec::new(),
                superseded_by: None,
            },
            intake_attempt_id: input.attempt_id.clone(),
            delegation_id: trace.delegation_id.clone(),
            changed_paths: trace.changed_paths.clone(),
            service: input.service.clone(),
            failure: None,
            reproduced_failure: None,
            missing_dependencies: missing,
            proof_trace: Some(trace),
            supersedes: lane_members.clone(),
            audit: Vec::new(),
        };
        if self.subjects.contains_key(&id) {
            return Err(HostedReviewError::SubjectIdCollision);
        }
        self.subjects.insert(
            id,
            Subject {
                item,
                evidence_bytes: input.proof_bytes.clone(),
                last_received_ms: input.logical_time_ms,
            },
        );
        self.proof_groups.insert(key, id);
        self.proof_bytes_groups.insert(proof_bytes_key, id);
        for lane_id in &lane_members {
            self.mark_superseded(*lane_id, id, input.logical_time_ms)?;
        }
        self.active_proof_lanes
            .entry((scope.clone(), target_ref))
            .or_default()
            .insert(id);
        let order_key = (input.logical_time_ms, id);
        self.scope_subjects
            .entry(scope.clone())
            .or_default()
            .insert(order_key);
        self.active_scope_subjects
            .entry(scope.clone())
            .or_default()
            .insert(order_key);
        Ok(IngestOutcome::NewSubject {
            subject_id: id,
            superseded: lane_members,
        })
    }

    /// Ingests a report-only refusal. Report bytes are never decoded as or
    /// promoted to proof bytes, and no accepted artifact is created.
    pub fn ingest_refusal_report(
        &mut self,
        scope: &HostedScope,
        input: &RefusalReportSubmission,
    ) -> Result<IngestOutcome, HostedReviewError> {
        bounded(
            &input.attempt_id,
            MAX_REVIEW_IDENTITY_BYTES,
            true,
            "attempt id",
        )?;
        bounded(
            &input.report_bytes,
            MAX_REVIEW_REPORT_BYTES,
            true,
            "report bytes",
        )?;
        let report_digest = change_proof::sha384(&input.report_bytes);
        let key = ReportGroupKey {
            scope: scope.clone(),
            report_digest,
            run_id: input.run_id.clone(),
            target_ref: input.target_ref.clone(),
            policy_digest: input.policy.digest,
        };
        if let Some(existing_id) = self.report_groups.get(&key).copied() {
            return self.record_duplicate(existing_id, input.logical_time_ms);
        }

        let scope_bytes = scope.encode_vec()?;
        let id = subject_id(&[
            &scope_bytes,
            b"refusal-report",
            &report_digest,
            &input.run_id,
            &input.target_ref,
            &input.policy.digest,
        ])?;
        let item = QueueItem {
            summary: QueueItemSummary {
                subject_id: id,
                scope: scope.clone(),
                kind: QueueItemKind::RefusalReport,
                outcome: QueueOutcome::Refused,
                verification_basis: VerificationBasis::ReportedFailure,
                review_state: ReviewState::New,
                run_id: input.run_id.clone(),
                target_ref: input.target_ref.clone(),
                policy: input.policy.clone(),
                proof_digest: None,
                report_digest: Some(report_digest),
                assignee: None,
                revision: 0,
                duplicate_count: 0,
                first_received_ms: input.logical_time_ms,
                first_exception: Some(ExceptionProjection {
                    code: input.failure.code.clone(),
                    field: input.failure.field.clone(),
                    next_action: input.failure.next_action.clone(),
                }),
                next_action: input.failure.next_action.clone(),
                superseded_by: None,
            },
            intake_attempt_id: input.attempt_id.clone(),
            delegation_id: input.delegation_id.clone(),
            changed_paths: input.changed_paths.clone(),
            service: input.service.clone(),
            failure: Some(input.failure.clone()),
            reproduced_failure: None,
            missing_dependencies: Vec::new(),
            proof_trace: None,
            supersedes: Vec::new(),
            audit: Vec::new(),
        };
        if self.subjects.contains_key(&id) {
            return Err(HostedReviewError::SubjectIdCollision);
        }
        self.subjects.insert(
            id,
            Subject {
                item,
                evidence_bytes: input.report_bytes.clone(),
                last_received_ms: input.logical_time_ms,
            },
        );
        self.report_groups.insert(key, id);
        let order_key = (input.logical_time_ms, id);
        self.scope_subjects
            .entry(scope.clone())
            .or_default()
            .insert(order_key);
        self.active_scope_subjects
            .entry(scope.clone())
            .or_default()
            .insert(order_key);
        Ok(IngestOutcome::NewSubject {
            subject_id: id,
            superseded: Vec::new(),
        })
    }

    /// Lists deterministic scoped inventory rows, filtered and bounded.
    pub fn list(&self, scope: &HostedScope, filter: &QueueFilter) -> Vec<QueueItemSummary> {
        let limit = filter.limit.min(MAX_REVIEW_INVENTORY_PAGE);
        if limit == 0 {
            return Vec::new();
        }
        let index = if filter.include_superseded {
            &self.scope_subjects
        } else {
            &self.active_scope_subjects
        };
        let Some(entries) = index.get(scope) else {
            return Vec::new();
        };
        entries
            .iter()
            .filter_map(|(_, id)| {
                let subject = self.subjects.get(id)?;
                let summary = &subject.item.summary;
                if !filter.include_superseded && summary.review_state == ReviewState::Superseded {
                    return None;
                }
                if filter
                    .run_id
                    .as_ref()
                    .is_some_and(|run| run != &summary.run_id)
                    || filter
                        .target_ref
                        .as_ref()
                        .is_some_and(|target| target != &summary.target_ref)
                    || filter
                        .policy_digest
                        .as_ref()
                        .is_some_and(|digest| digest != &summary.policy.digest)
                    || filter
                        .policy_epoch
                        .is_some_and(|epoch| epoch != summary.policy.epoch)
                    || filter
                        .policy_version
                        .is_some_and(|version| version != summary.policy.version)
                    || filter
                        .outcome
                        .is_some_and(|outcome| outcome != summary.outcome)
                    || filter.kind.is_some_and(|kind| kind != summary.kind)
                {
                    return None;
                }
                Some(subject)
            })
            .skip(filter.offset)
            .take(limit)
            .map(|subject| {
                let mut row = subject.item.summary.clone();
                row.next_action = next_action(&subject.item);
                row
            })
            .collect()
    }

    /// Returns a detailed exact-scope item projection.
    pub fn get(
        &self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
    ) -> Result<QueueItem, HostedReviewError> {
        let subject = self.subject(scope, subject_id_value)?;
        let mut item = subject.item.clone();
        item.summary.next_action = next_action(&item);
        Ok(item)
    }

    /// Claims an unassigned subject at the exact expected revision.
    pub fn claim(
        &mut self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
        actor: &[u8],
        expected_revision: u64,
        logical_time_ms: u64,
    ) -> Result<u64, HostedReviewError> {
        self.mutate_review(
            scope,
            subject_id_value,
            actor,
            expected_revision,
            logical_time_ms,
            ReviewOperation::Claim,
            None,
            None,
            None,
        )
    }

    /// Requests follow-up from the current assignee.
    pub fn request_follow_up(
        &mut self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
        actor: &[u8],
        expected_revision: u64,
        logical_time_ms: u64,
        note: &[u8],
    ) -> Result<u64, HostedReviewError> {
        self.mutate_review(
            scope,
            subject_id_value,
            actor,
            expected_revision,
            logical_time_ms,
            ReviewOperation::RequestFollowUp,
            None,
            Some(note),
            None,
        )
    }

    /// Hands a claimed subject from the current assignee to another reviewer.
    #[allow(clippy::too_many_arguments)]
    pub fn hand_off(
        &mut self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
        actor: &[u8],
        expected_revision: u64,
        logical_time_ms: u64,
        next_reviewer: &[u8],
        note: &[u8],
    ) -> Result<u64, HostedReviewError> {
        self.mutate_review(
            scope,
            subject_id_value,
            actor,
            expected_revision,
            logical_time_ms,
            ReviewOperation::HandOff,
            Some(next_reviewer),
            Some(note),
            None,
        )
    }

    /// Marks a claimed or follow-up subject reviewed by its current assignee.
    pub fn mark_reviewed(
        &mut self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
        actor: &[u8],
        expected_revision: u64,
        logical_time_ms: u64,
        note: &[u8],
    ) -> Result<u64, HostedReviewError> {
        self.mutate_review(
            scope,
            subject_id_value,
            actor,
            expected_revision,
            logical_time_ms,
            ReviewOperation::MarkReviewed,
            None,
            Some(note),
            None,
        )
    }

    /// Attaches an independently reproduced local verdict to a report while
    /// preserving its report-only basis and absence of an accepted artifact.
    pub fn record_reproduced_verdict(
        &mut self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
        actor: &[u8],
        expected_revision: u64,
        logical_time_ms: u64,
        reproduced: ReproducedFailure,
    ) -> Result<u64, HostedReviewError> {
        self.mutate_review(
            scope,
            subject_id_value,
            actor,
            expected_revision,
            logical_time_ms,
            ReviewOperation::RecordReproduction,
            None,
            None,
            Some(reproduced),
        )
    }

    /// Returns exact accepted proof bytes for an accepted-proof subject.
    /// Refusal reports and incomplete evidence fail closed because neither is
    /// an accepted artifact.
    pub fn accepted_artifact(
        &self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
    ) -> Result<Vec<u8>, HostedReviewError> {
        let subject = self.subject(scope, subject_id_value)?;
        if subject.item.summary.kind != QueueItemKind::AcceptedProof {
            return Err(HostedReviewError::NoAcceptedArtifact);
        }
        Ok(subject.evidence_bytes.clone())
    }

    /// Returns exact report bytes for a refusal-report subject through the
    /// report export path. This method never returns proof bytes.
    pub fn refusal_report_bytes(
        &self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
    ) -> Result<Vec<u8>, HostedReviewError> {
        let subject = self.subject(scope, subject_id_value)?;
        if subject.item.summary.kind != QueueItemKind::RefusalReport {
            return Err(HostedReviewError::MalformedInput("not a refusal report"));
        }
        Ok(subject.evidence_bytes.clone())
    }

    fn subject(
        &self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
    ) -> Result<&Subject, HostedReviewError> {
        let subject = self
            .subjects
            .get(&subject_id_value)
            .ok_or(HostedReviewError::SubjectNotFound)?;
        if !subject.scope_matches(scope) {
            return Err(HostedReviewError::ScopeMismatch);
        }
        Ok(subject)
    }

    fn active_proof_lane(&self, scope: &HostedScope, target_ref: &[u8]) -> Vec<[u8; 16]> {
        self.active_proof_lanes
            .get(&(scope.clone(), target_ref.to_vec()))
            .map(|ids| ids.iter().copied().collect())
            .unwrap_or_default()
    }

    fn mark_superseded(
        &mut self,
        old_id: [u8; 16],
        new_id: [u8; 16],
        logical_time_ms: u64,
    ) -> Result<(), HostedReviewError> {
        let (scope, target_ref, first_received_ms, kind) = {
            let subject = self
                .subjects
                .get_mut(&old_id)
                .ok_or(HostedReviewError::SubjectNotFound)?;
            if subject.item.audit.len() >= MAX_REVIEW_EVENTS_PER_SUBJECT {
                return Err(HostedReviewError::EventCapacity);
            }
            subject.item.summary.review_state = ReviewState::Superseded;
            subject.item.summary.superseded_by = Some(new_id);
            subject.item.summary.assignee = None;
            subject.item.summary.revision = subject.item.summary.revision.saturating_add(1);
            let revision = subject.item.summary.revision;
            subject.push_event(
                ACTOR_SERVICE,
                ReviewOperation::Supersede,
                ReviewAuditResult::Applied,
                revision,
                logical_time_ms,
                None,
                None,
            )?;
            (
                subject.item.summary.scope.clone(),
                subject.item.summary.target_ref.clone(),
                subject.item.summary.first_received_ms,
                subject.item.summary.kind,
            )
        };
        if matches!(
            kind,
            QueueItemKind::AcceptedProof | QueueItemKind::IncompleteEvidence
        ) {
            let lane_key = (scope.clone(), target_ref);
            if let Some(lane) = self.active_proof_lanes.get_mut(&lane_key) {
                lane.remove(&old_id);
                if lane.is_empty() {
                    self.active_proof_lanes.remove(&lane_key);
                }
            }
        }
        if let Some(active) = self.active_scope_subjects.get_mut(&scope) {
            active.remove(&(first_received_ms, old_id));
            if active.is_empty() {
                self.active_scope_subjects.remove(&scope);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn mutate_review(
        &mut self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
        actor: &[u8],
        expected_revision: u64,
        logical_time_ms: u64,
        operation: ReviewOperation,
        next_reviewer: Option<&[u8]>,
        note: Option<&[u8]>,
        reproduced: Option<ReproducedFailure>,
    ) -> Result<u64, HostedReviewError> {
        bounded(actor, MAX_REVIEW_IDENTITY_BYTES, true, "review actor")?;
        if let Some(note_bytes) = note {
            bounded(note_bytes, MAX_REVIEW_NOTE_BYTES, false, "review note")?;
        }
        let subject = self
            .subjects
            .get_mut(&subject_id_value)
            .ok_or(HostedReviewError::SubjectNotFound)?;
        if !subject.scope_matches(scope) {
            return Err(HostedReviewError::ScopeMismatch);
        }
        let current_revision = subject.item.summary.revision;
        if current_revision != expected_revision {
            subject.push_event(
                actor,
                operation,
                ReviewAuditResult::HostConflict,
                current_revision,
                logical_time_ms,
                note.map(change_proof::sha384),
                None,
            )?;
            return Err(HostedReviewError::RevisionConflict {
                expected_revision,
                current_revision,
            });
        }

        if subject.item.audit.len() >= MAX_REVIEW_EVENTS_PER_SUBJECT {
            return Err(HostedReviewError::EventCapacity);
        }
        let summary = &subject.item.summary;
        if summary.review_state == ReviewState::Superseded {
            return Err(HostedReviewError::InvalidTransition("subject superseded"));
        }
        if summary.review_state == ReviewState::Reviewed
            && operation != ReviewOperation::RecordReproduction
        {
            return Err(HostedReviewError::InvalidTransition("subject reviewed"));
        }
        let assignee = summary.assignee.clone();
        match operation {
            ReviewOperation::Claim => {
                if summary.review_state != ReviewState::New || assignee.is_some() {
                    return Err(HostedReviewError::InvalidTransition(
                        "claim requires new subject",
                    ));
                }
            }
            ReviewOperation::HandOff => {
                let next =
                    next_reviewer.ok_or(HostedReviewError::MalformedInput("handoff target"))?;
                bounded(next, MAX_REVIEW_IDENTITY_BYTES, true, "handoff target")?;
                if next == actor {
                    return Err(HostedReviewError::InvalidTransition(
                        "handoff target is actor",
                    ));
                }
                if assignee.as_deref() != Some(actor)
                    || !matches!(
                        summary.review_state,
                        ReviewState::Claimed | ReviewState::FollowUpRequested
                    )
                {
                    return Err(HostedReviewError::InvalidTransition(
                        "handoff requires owner",
                    ));
                }
            }
            ReviewOperation::RequestFollowUp | ReviewOperation::MarkReviewed => {
                if assignee.as_deref() != Some(actor)
                    || !matches!(
                        summary.review_state,
                        ReviewState::Claimed | ReviewState::FollowUpRequested
                    )
                {
                    return Err(HostedReviewError::InvalidTransition(
                        "operation requires current assignee",
                    ));
                }
            }
            ReviewOperation::RecordReproduction => {
                if summary.kind != QueueItemKind::RefusalReport
                    || reproduced.is_none()
                    || subject.item.reproduced_failure.is_some()
                {
                    return Err(HostedReviewError::InvalidTransition(
                        "reproduction requires refusal report",
                    ));
                }
            }
            ReviewOperation::Supersede => {
                return Err(HostedReviewError::InvalidTransition(
                    "supersede is service-generated",
                ));
            }
        }

        let new_revision = current_revision.saturating_add(1);
        let note_digest = note.map(change_proof::sha384);
        let mut audit_assignee = None;
        match operation {
            ReviewOperation::Claim => {
                subject.item.summary.review_state = ReviewState::Claimed;
                subject.item.summary.assignee = Some(actor.to_vec());
                audit_assignee = Some(actor.to_vec());
            }
            ReviewOperation::HandOff => {
                let next =
                    next_reviewer.ok_or(HostedReviewError::MalformedInput("handoff target"))?;
                subject.item.summary.review_state = ReviewState::Claimed;
                subject.item.summary.assignee = Some(next.to_vec());
                audit_assignee = Some(next.to_vec());
            }
            ReviewOperation::RequestFollowUp => {
                subject.item.summary.review_state = ReviewState::FollowUpRequested;
            }
            ReviewOperation::MarkReviewed => {
                subject.item.summary.review_state = ReviewState::Reviewed;
            }
            ReviewOperation::RecordReproduction => {
                subject.item.reproduced_failure = reproduced;
                subject.item.summary.verification_basis =
                    VerificationBasis::ReportedFailureReproduced;
            }
            ReviewOperation::Supersede => {}
        }
        subject.item.summary.revision = new_revision;
        subject.push_event(
            actor,
            operation,
            ReviewAuditResult::Applied,
            new_revision,
            logical_time_ms,
            note_digest,
            audit_assignee,
        )?;
        Ok(new_revision)
    }
}

impl Subject {
    fn scope_matches(&self, scope: &HostedScope) -> bool {
        &self.item.summary.scope == scope
    }
}

fn missing_exception(missing: &[MissingDependency]) -> Option<ExceptionProjection> {
    if missing.is_empty() {
        return None;
    }
    let mut field = Vec::new();
    let mut first = true;
    for dependency in missing {
        if first {
            first = false;
        } else {
            field.push(b',');
        }
        field.extend_from_slice(dependency.category().as_bytes());
    }
    Some(ExceptionProjection {
        code: b"incomplete-evidence".to_vec(),
        field,
        next_action: b"supply missing evidence and resubmit proof; do not mark verified".to_vec(),
    })
}

fn next_action(item: &QueueItem) -> Vec<u8> {
    match item.summary.review_state {
        ReviewState::Superseded => b"no action; inspect replacement subject".to_vec(),
        ReviewState::Reviewed => b"no action; review complete".to_vec(),
        ReviewState::FollowUpRequested => b"resolve requested follow-up".to_vec(),
        ReviewState::Claimed => {
            b"assigned reviewer inspects evidence and completes review".to_vec()
        }
        ReviewState::New => match item.summary.kind {
            QueueItemKind::AcceptedProof => b"claim and review verified proof evidence".to_vec(),
            QueueItemKind::IncompleteEvidence => {
                b"supply missing evidence and resubmit proof; do not mark verified".to_vec()
            }
            QueueItemKind::RefusalReport => item.failure.as_ref().map_or_else(
                || b"inspect report and correct scope".to_vec(),
                |failure| failure.next_action.clone(),
            ),
        },
    }
}

/// Exact hosted review queue failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedReviewError {
    /// Canonical record encoding failed while deriving deterministic identifiers.
    Record(RecordError),
    /// Structurally valid input violates a semantic bound.
    MalformedInput(&'static str),
    /// Canonical proof bytes could not be decoded or validated structurally.
    ProofEvidence(PccRefusal),
    /// Proof-shaped bytes evaluated to a refusal and therefore cannot create
    /// either an accepted item or a report-only item. Use the explicit report path.
    ProofRefused(PccRefusal),
    /// A truncated deterministic subject identifier collision was detected.
    SubjectIdCollision,
    /// Subject identifier is unknown.
    SubjectNotFound,
    /// Subject exists outside the exact requested scope.
    ScopeMismatch,
    /// Optimistic-concurrency revision mismatch; the caller must reload.
    RevisionConflict {
        /// Revision supplied by the stale caller.
        expected_revision: u64,
        /// Current subject revision.
        current_revision: u64,
    },
    /// Current review state does not permit the operation.
    InvalidTransition(&'static str),
    /// Per-subject event capacity was reached.
    EventCapacity,
    /// No accepted proof artifact exists for the subject.
    NoAcceptedArtifact,
}

impl HostedReviewError {
    /// Stable machine-readable error or outcome token.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Record(error) => error.kind.code(),
            Self::MalformedInput(_) => "ERR_HOSTED_REVIEW_MALFORMED",
            Self::ProofEvidence(error) | Self::ProofRefused(error) => error.code.as_str(),
            Self::SubjectIdCollision => "ERR_HOSTED_REVIEW_SUBJECT_COLLISION",
            Self::SubjectNotFound => "ERR_HOSTED_REVIEW_SUBJECT_NOT_FOUND",
            Self::ScopeMismatch => "host-deny-scope",
            Self::RevisionConflict { .. } => "host-conflict",
            Self::InvalidTransition(_) => "ERR_HOSTED_REVIEW_INVALID_TRANSITION",
            Self::EventCapacity => "ERR_HOSTED_REVIEW_EVENT_CAPACITY",
            Self::NoAcceptedArtifact => "ERR_HOSTED_REVIEW_NO_ACCEPTED_ARTIFACT",
        }
    }
}

impl fmt::Display for HostedReviewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Record(error) => write!(f, "{error}"),
            Self::MalformedInput(what) => write!(f, "{} in {what}", self.code()),
            Self::ProofEvidence(error) => write!(f, "proof evidence error: {error}"),
            Self::ProofRefused(error) => write!(f, "proof refused before report intake: {error}"),
            Self::SubjectIdCollision
            | Self::SubjectNotFound
            | Self::ScopeMismatch
            | Self::RevisionConflict { .. }
            | Self::InvalidTransition(_)
            | Self::EventCapacity
            | Self::NoAcceptedArtifact => write!(f, "{}", self.code()),
        }
    }
}

impl std::error::Error for HostedReviewError {}

impl From<RecordError> for HostedReviewError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::change_proof::{encode, publication_digest, PccValue};
    use crate::hosted_enrollment::{HostedRepositoryIdentity, HostedScope};

    const POSITIVE_PROOF: &[u8] =
        include_bytes!("../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");

    fn scope() -> HostedScope {
        HostedScope::new(
            [1; 16],
            HostedRepositoryIdentity::new(
                [2; 16],
                1,
                b"sha384".to_vec(),
                b"pqvcs-profile-strict-v1".to_vec(),
            )
            .expect("identity"),
            [3; 16],
            [4; 16],
            b"refs/heads/main".to_vec(),
        )
        .expect("scope")
    }

    fn proof_scope() -> HostedScope {
        let envelope = change_proof::decode(POSITIVE_PROOF).expect("positive proof decodes");
        let header = envelope.record(RecordKind::Header).expect("header");
        let repository = envelope.record(RecordKind::Repository).expect("repository");
        HostedScope::new(
            [0x01; 16],
            HostedRepositoryIdentity::new(
                repository
                    .bytes(2)
                    .expect("repository id")
                    .try_into()
                    .expect("repository id width"),
                header.uint(4).expect("format"),
                header.bytes(5).expect("hash algorithm").to_vec(),
                header.bytes(6).expect("signature profile").to_vec(),
            )
            .expect("identity"),
            repository
                .bytes(3)
                .expect("journal")
                .try_into()
                .expect("journal width"),
            repository
                .bytes(4)
                .expect("target")
                .try_into()
                .expect("target width"),
            b"refs/heads/main".to_vec(),
        )
        .expect("proof scope")
    }

    fn proof_input(proof: &[u8], attempt: &str, time: u64) -> ProofIngest {
        ProofIngest::new(attempt.as_bytes().to_vec(), proof.to_vec(), service(), time)
            .expect("proof input")
    }

    fn proof_with_commit_seed(seed: u8) -> Vec<u8> {
        let mut envelope = change_proof::decode(POSITIVE_PROOF).expect("positive proof decodes");
        let publication = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Publication)
            .expect("publication record");
        for field in &mut publication.fields {
            if field.id == 4 {
                field.value = PccValue::Bytes([seed; 32].to_vec());
            }
        }
        let digest = publication_digest(publication).expect("publication digest");
        for field in &mut publication.fields {
            if field.id == 14 {
                field.value = PccValue::Bytes(digest.to_vec());
            }
        }
        encode(&envelope).expect("encode proof")
    }

    fn incomplete_proof_with_commit_seed(seed: u8) -> Vec<u8> {
        let mut envelope = change_proof::decode(POSITIVE_PROOF).expect("positive proof decodes");
        let publication = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Publication)
            .expect("publication record");
        for field in &mut publication.fields {
            if field.id == 4 {
                field.value = PccValue::Bytes([seed; 32].to_vec());
            }
            if field.id == 11 {
                field.value = PccValue::Bool(true);
            }
            if field.id == 13 {
                field.value = PccValue::BytesList(Vec::new());
            }
        }
        let digest = publication_digest(publication).expect("publication digest");
        for field in &mut publication.fields {
            if field.id == 14 {
                field.value = PccValue::Bytes(digest.to_vec());
            }
        }
        encode(&envelope).expect("encode incomplete proof")
    }

    fn proof_with_alternate_result_record() -> Vec<u8> {
        let mut envelope = change_proof::decode(POSITIVE_PROOF).expect("positive proof decodes");
        let result = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Result)
            .expect("result record");
        for field in &mut result.fields {
            if field.id == 1 {
                field.value = PccValue::Bool(false);
            }
        }
        encode(&envelope).expect("encode alternate result proof")
    }

    fn policy() -> ReviewPolicyPin {
        ReviewPolicyPin::new([5; 48], 1, 1, [6; 48]).expect("policy")
    }

    fn service() -> ServiceProjection {
        ServiceProjection::new(
            b"archived".to_vec(),
            b"witnessed".to_vec(),
            b"policy-current".to_vec(),
        )
        .expect("service")
    }

    fn report() -> RefusalReportSubmission {
        report_at(b"report bytes", b"run-1", 10)
    }

    fn report_at(bytes: &[u8], run_id: &[u8], time: u64) -> RefusalReportSubmission {
        RefusalReportSubmission::new(
            format!("attempt-{time}-{}", bytes.len()).into_bytes(),
            bytes.to_vec(),
            run_id.to_vec(),
            [7; 48].to_vec(),
            b"refs/heads/main".to_vec(),
            policy(),
            FailureProjection::new(
                b"ERR_ACW_SCOPE".to_vec(),
                b"demo/out-of-scope.txt".to_vec(),
                b"demo/allowed.txt".to_vec(),
                b"demo/out-of-scope.txt".to_vec(),
                b"narrow the delegation or remove the path".to_vec(),
                b"local verifier".to_vec(),
            )
            .expect("failure"),
            vec![b"demo/out-of-scope.txt".to_vec()],
            service(),
            time,
        )
        .expect("report")
    }

    #[test]
    fn hosted_review_refusal_report_has_no_accepted_artifact() {
        let mut queue = SharedExceptionQueue::new();
        let outcome = queue
            .ingest_refusal_report(&scope(), &report())
            .expect("ingest");
        let IngestOutcome::NewSubject { subject_id, .. } = outcome else {
            panic!("new subject")
        };
        assert_eq!(
            queue.accepted_artifact(&scope(), subject_id),
            Err(HostedReviewError::NoAcceptedArtifact)
        );
        assert_eq!(
            queue
                .refusal_report_bytes(&scope(), subject_id)
                .expect("report"),
            b"report bytes"
        );
    }

    #[test]
    fn hosted_review_revision_conflict_is_audited() {
        let mut queue = SharedExceptionQueue::new();
        let outcome = queue
            .ingest_refusal_report(&scope(), &report())
            .expect("ingest");
        let IngestOutcome::NewSubject { subject_id, .. } = outcome else {
            panic!("new subject")
        };
        let revision = queue
            .claim(&scope(), subject_id, b"reviewer-a1", 0, 11)
            .expect("claim");
        assert_eq!(revision, 1);
        let conflict = queue
            .mark_reviewed(&scope(), subject_id, b"reviewer-a1", 0, 12, b"done")
            .expect_err("stale revision");
        assert_eq!(conflict.code(), "host-conflict");
        let item = queue.get(&scope(), subject_id).expect("item");
        assert_eq!(item.summary.revision, 1);
        assert!(item
            .audit
            .iter()
            .any(|event| event.result == ReviewAuditResult::HostConflict));
    }

    #[test]
    fn hosted_review_list_pagination_ordering_and_empty_scope() {
        let mut queue = SharedExceptionQueue::new();
        let scope_a = scope();
        let scope_b = proof_scope();

        assert!(queue.list(&scope_a, &QueueFilter::default()).is_empty());

        let mut expected = Vec::new();
        for (idx, time) in [(0u8, 30u64), (1, 10), (2, 20), (3, 20), (4, 10)] {
            let bytes = format!("report-{idx}");
            let run = format!("run-{}", idx % 2);
            let IngestOutcome::NewSubject { subject_id, .. } = queue
                .ingest_refusal_report(&scope_a, &report_at(bytes.as_bytes(), run.as_bytes(), time))
                .expect("ingest report")
            else {
                panic!("new subject");
            };
            expected.push((time, subject_id));
        }
        queue
            .ingest_refusal_report(&scope_b, &report_at(b"other-scope", b"run-0", 1))
            .expect("ingest other scope");

        expected.sort();
        let expected_ids: Vec<[u8; 16]> = expected.iter().map(|(_, id)| *id).collect();

        let all = queue.list(&scope_a, &QueueFilter::default());
        let all_ids: Vec<[u8; 16]> = all.iter().map(|row| row.subject_id).collect();
        assert_eq!(all_ids, expected_ids);

        let page = queue.list(
            &scope_a,
            &QueueFilter {
                offset: 1,
                limit: 2,
                ..QueueFilter::default()
            },
        );
        let page_ids: Vec<[u8; 16]> = page.iter().map(|row| row.subject_id).collect();
        assert_eq!(page_ids, expected_ids[1..3]);

        let zero_limit = queue.list(
            &scope_a,
            &QueueFilter {
                limit: 0,
                ..QueueFilter::default()
            },
        );
        assert!(zero_limit.is_empty());

        let empty_scope = HostedScope::new(
            [9; 16],
            scope_a.repository.clone(),
            [8; 16],
            [7; 16],
            b"refs/heads/empty".to_vec(),
        )
        .expect("empty scope");
        assert!(queue.list(&empty_scope, &QueueFilter::default()).is_empty());
    }

    #[test]
    fn hosted_review_proof_dedup_exact_bytes_and_transport_digest() {
        let mut queue = SharedExceptionQueue::new();
        let scope = proof_scope();
        let other_scope = self::scope();

        let IngestOutcome::NewSubject { subject_id, .. } = queue
            .ingest_proof(&scope, &proof_input(POSITIVE_PROOF, "attempt-1", 100))
            .expect("first ingest")
        else {
            panic!("expected new subject");
        };
        assert_eq!(queue.subject_count(), 1);

        // Exact-byte duplicate hits proof_bytes_groups without decoding.
        assert_eq!(
            queue
                .ingest_proof(&scope, &proof_input(POSITIVE_PROOF, "attempt-2", 101))
                .expect("exact-byte duplicate"),
            IngestOutcome::Duplicate {
                subject_id,
                duplicate_count: 1,
            }
        );

        // Alternate non-authoritative Result record has different raw SHA-384
        // (misses proof_bytes_groups) but shares transport_digest (hits proof_groups).
        let alt_bytes = proof_with_alternate_result_record();
        assert_ne!(
            change_proof::sha384(POSITIVE_PROOF),
            change_proof::sha384(&alt_bytes)
        );
        assert_eq!(
            change_proof::decode(POSITIVE_PROOF)
                .expect("decode original")
                .transport_digest,
            change_proof::decode(&alt_bytes)
                .expect("decode alternate")
                .transport_digest
        );
        assert_eq!(
            queue
                .ingest_proof(&scope, &proof_input(&alt_bytes, "attempt-3", 102))
                .expect("transport-digest duplicate"),
            IngestOutcome::Duplicate {
                subject_id,
                duplicate_count: 2,
            }
        );
        assert_eq!(
            queue
                .ingest_proof(&scope, &proof_input(&alt_bytes, "attempt-4", 103))
                .expect("cached alternate-byte duplicate"),
            IngestOutcome::Duplicate {
                subject_id,
                duplicate_count: 3,
            }
        );
        assert_eq!(queue.subject_count(), 1);

        // Corrupted bytes and mismatched scope still fail closed.
        assert!(matches!(
            queue.ingest_proof(&scope, &proof_input(b"corrupted", "attempt-5", 104)),
            Err(HostedReviewError::ProofEvidence(_))
        ));
        assert_eq!(
            queue.ingest_proof(&other_scope, &proof_input(POSITIVE_PROOF, "attempt-6", 105)),
            Err(HostedReviewError::ScopeMismatch)
        );
    }

    #[test]
    fn hosted_review_lane_superseding_include_superseded_and_pruning() {
        let mut queue = SharedExceptionQueue::new();
        let scope = proof_scope();

        let IngestOutcome::NewSubject {
            subject_id: accepted_id,
            superseded: first_superseded,
        } = queue
            .ingest_proof(&scope, &proof_input(POSITIVE_PROOF, "attempt-1", 100))
            .expect("accepted proof")
        else {
            panic!("expected new subject");
        };
        assert!(first_superseded.is_empty());

        let incomplete_bytes = incomplete_proof_with_commit_seed(0x42);
        let IngestOutcome::NewSubject {
            subject_id: incomplete_id,
            superseded: incomplete_superseded,
        } = queue
            .ingest_proof(&scope, &proof_input(&incomplete_bytes, "attempt-2", 110))
            .expect("incomplete proof")
        else {
            panic!("expected new subject");
        };
        assert!(incomplete_superseded.is_empty());

        let IngestOutcome::NewSubject {
            subject_id: report_id,
            ..
        } = queue
            .ingest_refusal_report(&scope, &report_at(b"report-in-lane", b"run-r", 115))
            .expect("refusal report")
        else {
            panic!("expected new report");
        };

        let replacement_bytes = proof_with_commit_seed(0x99);
        let IngestOutcome::NewSubject {
            subject_id: replacement_id,
            superseded,
        } = queue
            .ingest_proof(&scope, &proof_input(&replacement_bytes, "attempt-3", 120))
            .expect("replacement proof")
        else {
            panic!("expected replacement subject");
        };

        let mut expected_superseded = vec![accepted_id, incomplete_id];
        expected_superseded.sort();
        assert_eq!(superseded, expected_superseded);

        let active_ids: Vec<[u8; 16]> = queue
            .list(&scope, &QueueFilter::default())
            .into_iter()
            .map(|row| row.subject_id)
            .collect();
        assert_eq!(active_ids, vec![report_id, replacement_id]);

        let all_ids: Vec<[u8; 16]> = queue
            .list(
                &scope,
                &QueueFilter {
                    include_superseded: true,
                    ..QueueFilter::default()
                },
            )
            .into_iter()
            .map(|row| row.subject_id)
            .collect();
        assert_eq!(
            all_ids,
            vec![accepted_id, incomplete_id, report_id, replacement_id]
        );

        // Verify mark_superseded prunes empty inner sets when the last active
        // entry in a lane/scope is superseded.
        let mut single_queue = SharedExceptionQueue::new();
        let IngestOutcome::NewSubject {
            subject_id: lone_id,
            ..
        } = single_queue
            .ingest_proof(&scope, &proof_input(POSITIVE_PROOF, "lone-1", 10))
            .expect("lone proof")
        else {
            panic!("expected lone subject");
        };
        single_queue
            .mark_superseded(lone_id, [0xAA; 16], 20)
            .expect("mark superseded");
        assert!(single_queue.active_proof_lanes.is_empty());
        assert!(single_queue.active_scope_subjects.is_empty());
        assert!(single_queue
            .list(&scope, &QueueFilter::default())
            .is_empty());
        assert_eq!(
            single_queue
                .list(
                    &scope,
                    &QueueFilter {
                        include_superseded: true,
                        ..QueueFilter::default()
                    },
                )
                .len(),
            1
        );
    }

    #[test]
    fn hosted_review_event_capacity_failure_rolls_back_all_indexes() {
        let mut queue = SharedExceptionQueue::new();
        let scope = proof_scope();

        let IngestOutcome::NewSubject {
            subject_id: first_id,
            ..
        } = queue
            .ingest_proof(&scope, &proof_input(POSITIVE_PROOF, "attempt-1", 100))
            .expect("first proof")
        else {
            panic!("expected new subject");
        };
        queue
            .claim(&scope, first_id, b"reviewer-1", 0, 101)
            .expect("claim");
        for step in 1..MAX_REVIEW_EVENTS_PER_SUBJECT {
            let err = queue
                .mark_reviewed(&scope, first_id, b"reviewer-1", 0, 101 + step as u64, b"x")
                .expect_err("stale revision fills audit log");
            assert_eq!(err.code(), "host-conflict");
        }
        assert_eq!(
            queue.get(&scope, first_id).expect("subject").audit.len(),
            MAX_REVIEW_EVENTS_PER_SUBJECT
        );

        let replacement_bytes = proof_with_commit_seed(0x77);
        assert_eq!(
            queue.ingest_proof(&scope, &proof_input(&replacement_bytes, "attempt-2", 500)),
            Err(HostedReviewError::EventCapacity)
        );

        // No subject or secondary index should have been mutated.
        assert_eq!(queue.subject_count(), 1);
        assert_eq!(queue.proof_groups.len(), 1);
        assert_eq!(queue.proof_bytes_groups.len(), 1);
        assert_eq!(queue.active_proof_lanes.len(), 1);
        assert_eq!(queue.scope_subjects.get(&scope).map(BTreeSet::len), Some(1));
        assert_eq!(
            queue.active_scope_subjects.get(&scope).map(BTreeSet::len),
            Some(1)
        );
        assert_eq!(
            queue
                .get(&scope, first_id)
                .expect("first subject")
                .summary
                .review_state,
            ReviewState::Claimed
        );
    }
}
