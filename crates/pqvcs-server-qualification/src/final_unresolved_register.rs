//! Final hash-pinned unresolved-items register (M4 task 8.5).
//!
//! This sans-I/O checker validates the final G-23/NH-11 evidence packet. It
//! re-checks exact-hash founder approval, the separate coding-authorization
//! act, prerequisite-task evidence, explicit refusal evidence, and every row of
//! the final unresolved-items register. It does not manufacture authority,
//! infer provenance from content equality, close items by narrative consensus,
//! or represent unresolved dependent claims as qualified.

use std::collections::BTreeSet;
use std::fmt;

use crate::evidence_gate::FreezeTree;
use crate::validation;

/// Schema/version identifier for the complete final packet.
pub const FINAL_UNRESOLVED_PACKET_SCHEMA: &str = "m4-final-unresolved-items-packet/v1";
/// Schema/version identifier for exact-hash founder approval evidence.
pub const EXACT_HASH_APPROVAL_SCHEMA: &str = "m4-exact-hash-approval/v1";
/// Schema/version identifier for the separate coding-authorization act.
pub const CODING_AUTHORIZATION_SCHEMA: &str = "m4-coding-authorization/v1";
/// Schema/version identifier for one prerequisite-task evidence row.
pub const PREREQUISITE_EVIDENCE_SCHEMA: &str = "m4-final-register-prerequisite/v1";
/// Schema/version identifier for the final unresolved-items register itself.
pub const FINAL_UNRESOLVED_ITEMS_REGISTER_SCHEMA: &str = "m4-final-unresolved-items-register/v1";
/// Schema/version identifier for explicit refusal evidence attached to an item.
pub const EXPLICIT_REFUSAL_EVIDENCE_SCHEMA: &str = "m4-explicit-refusal-evidence/v1";
/// Stable machine-readable error code for incomplete final-register evidence.
pub const ERR_FINAL_UNRESOLVED_REGISTER_INCOMPLETE: &str =
    "ERR_FINAL_UNRESOLVED_REGISTER_INCOMPLETE";
/// Exact prerequisite tasks named by the task DAG for task 8.5.
pub const REQUIRED_PREREQUISITE_TASKS: [&str; 8] =
    ["0.5", "0.6", "6.11", "7.5", "8.1", "8.2", "8.3", "8.4"];
/// Maximum bounded text length accepted in ordinary machine fields.
pub const MAX_FINAL_TEXT_LEN: usize = 256;
/// Maximum bounded repository-path length accepted in evidence coordinates.
pub const MAX_COORDINATE_PATH_LEN: usize = 512;
/// Maximum number of unresolved rows accepted in one final register.
pub const MAX_FINAL_UNRESOLVED_ITEMS: usize = 4096;

fn bounded_text(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_FINAL_TEXT_LEN && !text.contains('\0')
}
fn valid_repo_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_COORDINATE_PATH_LEN
        && !path.contains('\0')
        && !path.contains('\\')
        && !path.starts_with('/')
        && path.split('/').all(|part| !part.is_empty() && part != "..")
}
fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}
fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// One scope explicitly classified by exact-hash founder approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApprovalScope {
    /// Research text or analysis material.
    ResearchText,
    /// Candidate specification freeze at exact document hashes.
    CandidateSpecFreeze,
    /// Authorization to implement code; the founder approval itself must not double as this act.
    ImplementationAuthorization,
    /// Deployment or production qualification.
    DeploymentQualification,
}
impl ApprovalScope {
    /// Stable machine-readable scope identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::ResearchText => "research-text",
            Self::CandidateSpecFreeze => "candidate-spec-freeze",
            Self::ImplementationAuthorization => "implementation-authorization",
            Self::DeploymentQualification => "deployment-qualification",
        }
    }
    /// Closed set of scopes that must be explicitly classified.
    pub const fn all() -> [Self; 4] {
        [
            Self::ResearchText,
            Self::CandidateSpecFreeze,
            Self::ImplementationAuthorization,
            Self::DeploymentQualification,
        ]
    }
}

/// Explicit approval disposition for one scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApprovalDisposition {
    /// The scope is approved by the exact-hash approval artifact.
    Approved,
    /// The scope is explicitly not approved by that artifact.
    NotApproved,
}
impl ApprovalDisposition {
    /// Stable machine-readable disposition identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::NotApproved => "not-approved",
        }
    }
}

/// One exact approval-scope disposition row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeDisposition {
    /// Scope being classified.
    pub scope: ApprovalScope,
    /// Explicit approved/not-approved state.
    pub disposition: ApprovalDisposition,
}

/// Exact-hash approval evidence required by requirement 17.3/G-23.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactHashApproval<'a> {
    /// Approval evidence schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by the approval.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the immutable independent-review artifact.
    pub independent_review_artifact_sha256: &'a str,
    /// Stable identity of the independent reviewer.
    pub reviewer_identity: &'a str,
    /// SHA-256 of the reviewer key/credential record.
    pub reviewer_key_sha256: &'a str,
    /// Externally verified independence of the reviewer.
    pub reviewer_independence_verified: bool,
    /// Externally verified exact-scope coverage of the independent review.
    pub review_exact_scope_verified: bool,
    /// Externally verified ordering fact that review preceded approval.
    pub review_precedes_approval_verified: bool,
    /// SHA-256 of the immutable founder approval artifact.
    pub approval_artifact_sha256: &'a str,
    /// Stable founder identity.
    pub founder_identity: &'a str,
    /// SHA-256 of the founder key/credential record.
    pub founder_key_sha256: &'a str,
    /// Externally verified human-founder authorship fact.
    pub founder_human_verified: bool,
    /// Externally verified exact-scope coverage of founder approval.
    pub approval_exact_scope_verified: bool,
    /// SHA-256 of final requirements approved by exact hash.
    pub requirements_sha256: &'a str,
    /// SHA-256 of final design approved by exact hash.
    pub design_sha256: &'a str,
    /// SHA-256 of final tasks approved by exact hash.
    pub tasks_sha256: &'a str,
    /// SHA-256 of the decision log approved by exact hash.
    pub decision_log_sha256: &'a str,
    /// SHA-256 of the evidence manifest approved by exact hash.
    pub evidence_manifest_sha256: &'a str,
    /// SHA-256 of the capability DAG approved by exact hash.
    pub capability_dag_sha256: &'a str,
    /// SHA-256 of the unresolved-decision register approved by exact hash.
    pub unresolved_decision_register_sha256: &'a str,
    /// Explicit approved/not-approved rows for the closed scope set.
    pub scope_dispositions: &'a [ScopeDisposition],
    /// Approval artifact must state that silent edits invalidate approval.
    pub silent_edits_invalidate_approval: bool,
    /// Approval artifact must state that input digest changes reopen dependents.
    pub input_digest_changes_reopen_dependents: bool,
}

/// Separate explicit coding-authorization evidence required by requirement 17.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodingAuthorization<'a> {
    /// Authorization evidence schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by this evidence.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the immutable authorization transcript artifact.
    pub artifact_sha256: &'a str,
    /// SHA-256 of the exact authorization decision bytes.
    pub authorization_sha256: &'a str,
    /// Stable authorizing human identity.
    pub authorizer_identity: &'a str,
    /// SHA-256 of the authorizer key/credential record.
    pub authorizer_key_sha256: &'a str,
    /// Externally verified human authorship fact.
    pub human_authorizer_verified: bool,
    /// Externally verified exact-scope coverage fact.
    pub exact_scope_verified: bool,
    /// Externally verified fact that this is separate from founder approval.
    pub separate_from_founder_approval_verified: bool,
    /// Externally verified fact that every precondition preceded the act.
    pub after_preconditions_verified: bool,
    /// Implementation authorization is explicitly granted.
    pub implementation_authorization_granted: bool,
    /// Deployment qualification must not be granted by this coding act.
    pub deployment_qualification_granted: bool,
    /// Public release must not be granted by this coding act.
    pub public_release_granted: bool,
}

/// Positive and intended-mutant evidence for one task-8.5 prerequisite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrerequisiteEvidence<'a> {
    /// Row schema version.
    pub schema_version: &'a str,
    /// Exact prerequisite task identifier.
    pub task: &'a str,
    /// Exact freeze covered by this evidence.
    pub freeze: FreezeTree<'a>,
    /// Machine-readable row status; must be exactly `closed`.
    pub status: &'a str,
    /// SHA-256 of the immutable prerequisite evidence artifact.
    pub artifact_sha256: &'a str,
    /// SHA-256 of the immutable task report, permit, or closure artifact.
    pub report_sha256: &'a str,
    /// Positive cases in the prerequisite evidence.
    pub positive_cases: usize,
    /// Failing intended-predicate/input mutant cases.
    pub intended_mutant_cases: usize,
    /// Mutant cases with exact error text and position.
    pub exact_error_positions: usize,
    /// Externally verified unchanged-durable-state fact for refusals.
    pub unchanged_state_verified: bool,
}

/// Immutable evidence-coordinate provenance required by NH-11.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceCoordinate<'a> {
    /// Immutable content-addressed object hash.
    ImmutableObject {
        /// SHA-256 of the immutable object bytes.
        object_sha256: &'a str,
    },
    /// Repository commit and path pinned to an immutable revision.
    RepositoryCommitPath {
        /// Full lowercase hexadecimal commit object ID.
        commit: &'a str,
        /// Repository-relative forward-slash path.
        path: &'a str,
        /// SHA-256 of the exact bytes at that commit/path coordinate.
        object_sha256: &'a str,
    },
    /// Reproducible generated replacement text.
    GeneratedReplacement {
        /// SHA-256 of the replacement text bytes.
        replacement_text_sha256: &'a str,
        /// SHA-256 of the exact generator or generator manifest.
        generator_sha256: &'a str,
        /// SHA-256 of the exact generator input manifest.
        input_manifest_sha256: &'a str,
        /// SHA-256 of the independent reproduction evidence.
        reproduction_evidence_sha256: &'a str,
    },
    /// Extracted immutable line range.
    ExtractedLineRange {
        /// SHA-256 of the immutable source object.
        source_object_sha256: &'a str,
        /// One-based first line in the extracted range.
        start_line: u64,
        /// One-based last line in the extracted range.
        end_line: u64,
        /// SHA-256 of the exact extracted text bytes.
        extracted_text_sha256: &'a str,
    },
    /// Original evidence is unavailable and remains explicitly unavailable.
    UnavailableOriginal {
        /// SHA-256 of the immutable declaration that the original is unavailable.
        unavailability_declaration_sha256: &'a str,
        /// Reproducible replacement coordinate used for downstream claims.
        replacement: Box<EvidenceCoordinate<'a>>,
    },
    /// Live mutable reference, distinguished so it can be refused; never final evidence.
    LiveMutableReference {
        /// Bounded machine-readable mutable reference label or URI.
        reference: &'a str,
    },
}
impl EvidenceCoordinate<'_> {
    fn kind_id(&self) -> &'static str {
        match self {
            Self::ImmutableObject { .. } => "immutable-object",
            Self::RepositoryCommitPath { .. } => "repository-commit-path",
            Self::GeneratedReplacement { .. } => "generated-replacement",
            Self::ExtractedLineRange { .. } => "extracted-line-range",
            Self::UnavailableOriginal { .. } => "unavailable-original",
            Self::LiveMutableReference { .. } => "live-mutable-reference",
        }
    }
}

/// Explicit machine-checkable refusal evidence for the dependent claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExplicitRefusalEvidence<'a> {
    /// Refusal evidence schema version.
    pub schema_version: &'a str,
    /// Dependent profile, claim, or capability that refuses while this item remains unresolved.
    pub dependent_claim: &'a str,
    /// SHA-256 of the immutable refusal-test evidence artifact.
    pub artifact_sha256: &'a str,
    /// Negative startup refusal cases.
    pub startup_refusal_cases: usize,
    /// Negative install/admission/replay/profile refusal cases.
    pub profile_refusal_cases: usize,
    /// Refusal cases carrying exact error text and position.
    pub exact_error_positions: usize,
    /// Externally verified unchanged-durable-state fact on refusal.
    pub unchanged_state_verified: bool,
    /// The refusal is explicit rather than an absent or implicit success path.
    pub explicit_refusal_verified: bool,
    /// The dependent claim is not represented as qualified.
    pub not_represented_as_qualified: bool,
}

/// Explicit state of one final unresolved item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FinalItemStatus {
    /// The item remains open and its dependent claim explicitly refuses qualification.
    Open,
    /// The item is explicitly refused; only named later evidence/decision can alter that state.
    Refused,
}
impl FinalItemStatus {
    /// Stable machine-readable status identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Refused => "refused",
        }
    }
}

/// One row in the final unresolved-items register.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalUnresolvedItem<'a> {
    /// Stable unresolved-item identifier.
    pub id: &'a str,
    /// Named accountable owner.
    pub owner: &'a str,
    /// Named evidence or decision gate that may close the item.
    pub gate: &'a str,
    /// SHA-256 of the evidence or decision bytes currently supporting the row.
    pub evidence_sha256: &'a str,
    /// Explicit founder dependency, or the machine-readable value `none`.
    pub founder_dependency: &'a str,
    /// Named evidence or decision required for closure; narrative consensus is invalid.
    pub closing_evidence: &'a str,
    /// Explicit invalidation rule for the row and downstream claims.
    pub invalidation_rule: &'a str,
    /// NH-11 evidence-coordinate provenance for `evidence_sha256`.
    pub coordinate: EvidenceCoordinate<'a>,
    /// Externally verified provenance/environment/ancestry rather than inferring them from bytes.
    pub coordinate_provenance_independently_verified: bool,
    /// Explicit open/refused state. `closed` is not a valid unresolved-row state.
    pub status: FinalItemStatus,
    /// Explicit refusal evidence for the dependent profile or claim.
    pub refusal: ExplicitRefusalEvidence<'a>,
}

/// Hash-pinned and independently reviewed final unresolved-items register.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalUnresolvedItemsRegister<'a> {
    /// Register schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by the register.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the canonical row closure.
    pub register_sha256: &'a str,
    /// SHA-256 of the immutable independent register-review artifact.
    pub review_artifact_sha256: &'a str,
    /// Stable independent reviewer identity.
    pub reviewer_identity: &'a str,
    /// SHA-256 of the reviewer key/credential record.
    pub reviewer_key_sha256: &'a str,
    /// Externally verified independence fact for the reviewer.
    pub reviewer_independence_verified: bool,
    /// Externally verified fact that review covered the exact pinned register hash.
    pub exact_register_hash_reviewed: bool,
    /// Rows for every remaining unresolved item.
    pub items: &'a [FinalUnresolvedItem<'a>],
}

/// Complete final unresolved-items packet under evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalUnresolvedPacket<'a> {
    /// Packet schema version.
    pub schema_version: &'a str,
    /// Exact freeze named inside the packet.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the final evidence manifest.
    pub evidence_manifest_sha256: &'a str,
    /// Exact-hash founder approval evidence.
    pub exact_hash_approval: ExactHashApproval<'a>,
    /// Separate explicit coding-authorization evidence.
    pub coding_authorization: CodingAuthorization<'a>,
    /// Closed evidence rows for the exact task-8.5 prerequisites.
    pub prerequisites: &'a [PrerequisiteEvidence<'a>],
    /// Hash-pinned final unresolved-items register.
    pub register: FinalUnresolvedItemsRegister<'a>,
}

/// Machine-inspectable incomplete-closure report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FinalUnresolvedIncomplete {
    /// Any packet or nested schema/version did not match its exact pinned value.
    pub wrong_schema_version: bool,
    /// Freeze object IDs were malformed.
    pub invalid_freeze_ids: Vec<String>,
    /// A nested artifact named a different exact freeze.
    pub freeze_mismatches: Vec<String>,
    /// Artifact/key/content digests were malformed or empty.
    pub invalid_digests: Vec<String>,
    /// Human or machine identities were malformed or empty.
    pub invalid_identities: Vec<String>,
    /// Required bounded text fields were empty, overlong, or contained NUL.
    pub invalid_text_fields: Vec<String>,
    /// Exact-hash approval evidence was missing, hollow, unordered, or incorrectly scoped.
    pub approval_failures: Vec<String>,
    /// Separate coding authorization evidence was missing, merged, or overbroad.
    pub authorization_failures: Vec<String>,
    /// Required prerequisite rows absent from the packet.
    pub missing_prerequisites: Vec<String>,
    /// Prerequisite rows supplied more than once.
    pub duplicate_prerequisites: Vec<String>,
    /// Rows outside the closed prerequisite set.
    pub orphan_prerequisites: Vec<String>,
    /// Prerequisite evidence was wrong-tree, hollow, or internally inconsistent.
    pub prerequisite_failures: Vec<String>,
    /// Evidence-coordinate provenance was mutable, unbound, malformed, or unreproducible.
    pub coordinate_failures: Vec<String>,
    /// Explicit refusal evidence was missing, hollow, or represented as qualification.
    pub refusal_failures: Vec<String>,
    /// Unresolved rows were malformed, duplicated, hollow, or closed by narrative consensus.
    pub invalid_items: Vec<String>,
    /// The register was unreviewed, hash-mismatched, empty, over-bounded, or wrong-tree.
    pub register_failures: Vec<String>,
}
impl FinalUnresolvedIncomplete {
    fn any(&self) -> bool {
        self.wrong_schema_version
            || !self.invalid_freeze_ids.is_empty()
            || !self.freeze_mismatches.is_empty()
            || !self.invalid_digests.is_empty()
            || !self.invalid_identities.is_empty()
            || !self.invalid_text_fields.is_empty()
            || !self.approval_failures.is_empty()
            || !self.authorization_failures.is_empty()
            || !self.missing_prerequisites.is_empty()
            || !self.duplicate_prerequisites.is_empty()
            || !self.orphan_prerequisites.is_empty()
            || !self.prerequisite_failures.is_empty()
            || !self.coordinate_failures.is_empty()
            || !self.refusal_failures.is_empty()
            || !self.invalid_items.is_empty()
            || !self.register_failures.is_empty()
    }
}

/// Error returned when final-register closure is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinalUnresolvedRegisterError {
    /// Evidence is incomplete, mutable, mismatched, hollow, unreviewed, or overbroad.
    Incomplete(Box<FinalUnresolvedIncomplete>),
}
impl fmt::Display for FinalUnresolvedRegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(report) => write!(
                f,
                "{ERR_FINAL_UNRESOLVED_REGISTER_INCOMPLETE} approval_failures={} authorization_failures={} missing_prerequisites={} duplicate_prerequisites={} orphan_prerequisites={} prerequisite_failures={} coordinate_failures={} refusal_failures={} invalid_items={} register_failures={} wrong_schema={}",
                report.approval_failures.len(),
                report.authorization_failures.len(),
                report.missing_prerequisites.len(),
                report.duplicate_prerequisites.len(),
                report.orphan_prerequisites.len(),
                report.prerequisite_failures.len(),
                report.coordinate_failures.len(),
                report.refusal_failures.len(),
                report.invalid_items.len(),
                report.register_failures.len(),
                report.wrong_schema_version
            ),
        }
    }
}
impl std::error::Error for FinalUnresolvedRegisterError {}

/// Counts proven by successful final-register evidence validation. This token
/// does not close the underlying items or qualify their dependent claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalUnresolvedRegisterVerification {
    /// Number of exact prerequisite evidence rows accepted.
    pub prerequisites: usize,
    /// Number of final unresolved rows accepted.
    pub unresolved_items: usize,
    /// Rows explicitly marked open.
    pub open_items: usize,
    /// Rows explicitly marked refused.
    pub refused_items: usize,
    /// Total explicit startup/profile refusal cases proven across rows.
    pub explicit_refusal_cases: usize,
}
impl FinalUnresolvedRegisterVerification {
    /// Successful validation never closes the items named by the register.
    pub const fn closes_unresolved_items(self) -> bool {
        false
    }
    /// Successful validation never qualifies a dependent claim whose input remains unresolved.
    pub const fn qualifies_dependent_claims(self) -> bool {
        false
    }
}

impl validation::IncompleteReport for FinalUnresolvedIncomplete {
    const MAX_IDENTITY_LEN: usize = MAX_FINAL_TEXT_LEN;

    fn invalid_freeze_ids(&mut self) -> &mut Vec<String> {
        &mut self.invalid_freeze_ids
    }

    fn freeze_mismatches(&mut self) -> &mut Vec<String> {
        &mut self.freeze_mismatches
    }

    fn invalid_digests(&mut self) -> &mut Vec<String> {
        &mut self.invalid_digests
    }

    fn invalid_identities(&mut self) -> &mut Vec<String> {
        &mut self.invalid_identities
    }
}
fn check_text(out: &mut FinalUnresolvedIncomplete, label: &str, text: &str) {
    if !bounded_text(text) {
        out.invalid_text_fields.push(label.to_owned());
    }
}
fn require_flag(errors: &mut Vec<String>, label: &str, value: bool, requirement: &str) {
    if !value {
        errors.push(format!("{label}: {requirement}"));
    }
}

fn validate_approval(
    approval: &ExactHashApproval<'_>,
    packet_manifest: &str,
    expected: FreezeTree<'_>,
    out: &mut FinalUnresolvedIncomplete,
) {
    if approval.schema_version != EXACT_HASH_APPROVAL_SCHEMA {
        out.wrong_schema_version = true;
    }
    validation::check_freeze(out, "exact_hash_approval.freeze", approval.freeze, expected);
    for (label, digest_text) in [
        (
            "exact_hash_approval.independent_review_artifact_sha256",
            approval.independent_review_artifact_sha256,
        ),
        (
            "exact_hash_approval.reviewer_key_sha256",
            approval.reviewer_key_sha256,
        ),
        (
            "exact_hash_approval.approval_artifact_sha256",
            approval.approval_artifact_sha256,
        ),
        (
            "exact_hash_approval.founder_key_sha256",
            approval.founder_key_sha256,
        ),
        (
            "exact_hash_approval.requirements_sha256",
            approval.requirements_sha256,
        ),
        ("exact_hash_approval.design_sha256", approval.design_sha256),
        ("exact_hash_approval.tasks_sha256", approval.tasks_sha256),
        (
            "exact_hash_approval.decision_log_sha256",
            approval.decision_log_sha256,
        ),
        (
            "exact_hash_approval.evidence_manifest_sha256",
            approval.evidence_manifest_sha256,
        ),
        (
            "exact_hash_approval.capability_dag_sha256",
            approval.capability_dag_sha256,
        ),
        (
            "exact_hash_approval.unresolved_decision_register_sha256",
            approval.unresolved_decision_register_sha256,
        ),
    ] {
        validation::check_digest(out, label, digest_text);
    }
    validation::check_identity(
        out,
        "exact_hash_approval.reviewer_identity",
        approval.reviewer_identity,
    );
    validation::check_identity(
        out,
        "exact_hash_approval.founder_identity",
        approval.founder_identity,
    );
    let errors = &mut out.approval_failures;
    require_flag(
        errors,
        "exact_hash_approval.reviewer_independence_verified",
        approval.reviewer_independence_verified,
        "independent review must be independently verified",
    );
    require_flag(
        errors,
        "exact_hash_approval.review_exact_scope_verified",
        approval.review_exact_scope_verified,
        "independent review must cover the exact hashes",
    );
    require_flag(
        errors,
        "exact_hash_approval.review_precedes_approval_verified",
        approval.review_precedes_approval_verified,
        "independent review must precede founder approval",
    );
    require_flag(
        errors,
        "exact_hash_approval.founder_human_verified",
        approval.founder_human_verified,
        "founder approval must be a verified human act",
    );
    require_flag(
        errors,
        "exact_hash_approval.approval_exact_scope_verified",
        approval.approval_exact_scope_verified,
        "founder approval must cover the exact hashes",
    );
    require_flag(
        errors,
        "exact_hash_approval.silent_edits_invalidate_approval",
        approval.silent_edits_invalidate_approval,
        "silent edits must invalidate approval",
    );
    require_flag(
        errors,
        "exact_hash_approval.input_digest_changes_reopen_dependents",
        approval.input_digest_changes_reopen_dependents,
        "input digest changes must reopen dependent approvals",
    );
    if approval.reviewer_identity == approval.founder_identity
        || approval.reviewer_key_sha256 == approval.founder_key_sha256
    {
        errors.push("independent reviewer and founder must be distinct".to_owned());
    }
    if approval.independent_review_artifact_sha256 == approval.approval_artifact_sha256 {
        errors
            .push("independent review and founder approval artifacts must be distinct".to_owned());
    }
    if approval.evidence_manifest_sha256 != packet_manifest {
        errors.push("approval evidence manifest does not match the packet binding".to_owned());
    }
    let mut seen = BTreeSet::new();
    let mut candidate_approved = false;
    let mut implementation_not_approved = false;
    let mut deployment_not_approved = false;
    for row in approval.scope_dispositions {
        if !seen.insert(row.scope) {
            errors.push(format!("approval scope {} is duplicated", row.scope.id()));
        }
        match (row.scope, row.disposition) {
            (ApprovalScope::CandidateSpecFreeze, ApprovalDisposition::Approved) => {
                candidate_approved = true
            }
            (ApprovalScope::ImplementationAuthorization, ApprovalDisposition::NotApproved) => {
                implementation_not_approved = true
            }
            (ApprovalScope::DeploymentQualification, ApprovalDisposition::NotApproved) => {
                deployment_not_approved = true
            }
            _ => {}
        }
    }
    for required in ApprovalScope::all() {
        if !seen.contains(&required) {
            errors.push(format!("approval scope {} is missing", required.id()));
        }
    }
    if !candidate_approved {
        errors.push("candidate spec freeze is not approved at exact hashes".to_owned());
    }
    if !implementation_not_approved {
        errors.push(
            "implementation authorization must be explicitly outside founder approval".to_owned(),
        );
    }
    if !deployment_not_approved {
        errors.push("deployment qualification must be explicitly not approved".to_owned());
    }
}

fn validate_coding_authorization(
    authorization: &CodingAuthorization<'_>,
    approval: &ExactHashApproval<'_>,
    expected: FreezeTree<'_>,
    out: &mut FinalUnresolvedIncomplete,
) {
    if authorization.schema_version != CODING_AUTHORIZATION_SCHEMA {
        out.wrong_schema_version = true;
    }
    validation::check_freeze(
        out,
        "coding_authorization.freeze",
        authorization.freeze,
        expected,
    );
    validation::check_digest(
        out,
        "coding_authorization.artifact_sha256",
        authorization.artifact_sha256,
    );
    validation::check_digest(
        out,
        "coding_authorization.authorization_sha256",
        authorization.authorization_sha256,
    );
    validation::check_digest(
        out,
        "coding_authorization.authorizer_key_sha256",
        authorization.authorizer_key_sha256,
    );
    validation::check_identity(
        out,
        "coding_authorization.authorizer_identity",
        authorization.authorizer_identity,
    );
    let errors = &mut out.authorization_failures;
    require_flag(
        errors,
        "coding_authorization.human_authorizer_verified",
        authorization.human_authorizer_verified,
        "coding authorization must be a verified human act",
    );
    require_flag(
        errors,
        "coding_authorization.exact_scope_verified",
        authorization.exact_scope_verified,
        "coding authorization must cover the exact freeze and preconditions",
    );
    require_flag(
        errors,
        "coding_authorization.separate_from_founder_approval_verified",
        authorization.separate_from_founder_approval_verified,
        "coding authorization must be a separate explicit act",
    );
    require_flag(
        errors,
        "coding_authorization.after_preconditions_verified",
        authorization.after_preconditions_verified,
        "coding authorization must follow all preconditions",
    );
    require_flag(
        errors,
        "coding_authorization.implementation_authorization_granted",
        authorization.implementation_authorization_granted,
        "implementation authorization must be explicit",
    );
    if authorization.deployment_qualification_granted {
        errors.push("coding authorization must not grant deployment qualification".to_owned());
    }
    if authorization.public_release_granted {
        errors.push("coding authorization must not grant public release".to_owned());
    }
    if authorization.artifact_sha256 == approval.approval_artifact_sha256
        || authorization.authorization_sha256 == approval.approval_artifact_sha256
    {
        errors.push(
            "coding authorization artifacts must be distinct from founder approval".to_owned(),
        );
    }
}

fn validate_prerequisites(
    rows: &[PrerequisiteEvidence<'_>],
    expected: FreezeTree<'_>,
    out: &mut FinalUnresolvedIncomplete,
) -> usize {
    let mut seen = BTreeSet::new();
    for row in rows {
        if row.schema_version != PREREQUISITE_EVIDENCE_SCHEMA {
            out.wrong_schema_version = true;
        }
        if !REQUIRED_PREREQUISITE_TASKS.contains(&row.task) {
            out.orphan_prerequisites.push(row.task.to_owned());
        }
        if !seen.insert(row.task) {
            out.duplicate_prerequisites.push(row.task.to_owned());
        }
        validation::check_freeze(
            out,
            &format!("prerequisites[{}].freeze", row.task),
            row.freeze,
            expected,
        );
        validation::check_digest(
            out,
            &format!("prerequisites[{}].artifact_sha256", row.task),
            row.artifact_sha256,
        );
        validation::check_digest(
            out,
            &format!("prerequisites[{}].report_sha256", row.task),
            row.report_sha256,
        );
        if row.status != "closed" {
            out.prerequisite_failures
                .push(format!("prerequisites[{}].status must be closed", row.task));
        }
        if row.positive_cases == 0 || row.intended_mutant_cases == 0 {
            out.prerequisite_failures.push(format!(
                "prerequisites[{}] has hollow positive or mutant evidence",
                row.task
            ));
        }
        if row.exact_error_positions != row.intended_mutant_cases {
            out.prerequisite_failures.push(format!(
                "prerequisites[{}] exact error/position count does not cover every mutant",
                row.task
            ));
        }
        if !row.unchanged_state_verified {
            out.prerequisite_failures.push(format!(
                "prerequisites[{}] did not verify unchanged durable state on refusal",
                row.task
            ));
        }
    }
    for required in REQUIRED_PREREQUISITE_TASKS {
        if !seen.contains(required) {
            out.missing_prerequisites.push(required.to_owned());
        }
    }
    rows.len()
}

fn coordinate_digest<'a>(coordinate: &EvidenceCoordinate<'a>) -> Option<&'a str> {
    match coordinate {
        EvidenceCoordinate::ImmutableObject { object_sha256 } => Some(object_sha256),
        EvidenceCoordinate::RepositoryCommitPath { object_sha256, .. } => Some(object_sha256),
        EvidenceCoordinate::GeneratedReplacement {
            replacement_text_sha256,
            ..
        } => Some(replacement_text_sha256),
        EvidenceCoordinate::ExtractedLineRange {
            extracted_text_sha256,
            ..
        } => Some(extracted_text_sha256),
        EvidenceCoordinate::UnavailableOriginal { replacement, .. } => {
            coordinate_digest(replacement)
        }
        EvidenceCoordinate::LiveMutableReference { .. } => None,
    }
}

fn validate_coordinate(
    coordinate: &EvidenceCoordinate<'_>,
    label: &str,
    out: &mut FinalUnresolvedIncomplete,
) {
    match coordinate {
        EvidenceCoordinate::ImmutableObject { object_sha256 } => {
            validation::check_digest(out, &format!("{label}.object_sha256"), object_sha256);
        }
        EvidenceCoordinate::RepositoryCommitPath {
            commit,
            path,
            object_sha256,
        } => {
            if !validation::valid_object_id(commit) {
                out.coordinate_failures.push(format!(
                    "{label}.commit is not an exact lowercase object id"
                ));
            }
            if !valid_repo_path(path) {
                out.coordinate_failures.push(format!(
                    "{label}.path is not a bounded immutable repository path"
                ));
            }
            validation::check_digest(out, &format!("{label}.object_sha256"), object_sha256);
        }
        EvidenceCoordinate::GeneratedReplacement {
            replacement_text_sha256,
            generator_sha256,
            input_manifest_sha256,
            reproduction_evidence_sha256,
        } => {
            validation::check_digest(
                out,
                &format!("{label}.replacement_text_sha256"),
                replacement_text_sha256,
            );
            validation::check_digest(out, &format!("{label}.generator_sha256"), generator_sha256);
            validation::check_digest(
                out,
                &format!("{label}.input_manifest_sha256"),
                input_manifest_sha256,
            );
            validation::check_digest(
                out,
                &format!("{label}.reproduction_evidence_sha256"),
                reproduction_evidence_sha256,
            );
        }
        EvidenceCoordinate::ExtractedLineRange {
            source_object_sha256,
            start_line,
            end_line,
            extracted_text_sha256,
        } => {
            validation::check_digest(
                out,
                &format!("{label}.source_object_sha256"),
                source_object_sha256,
            );
            validation::check_digest(
                out,
                &format!("{label}.extracted_text_sha256"),
                extracted_text_sha256,
            );
            if *start_line == 0 || end_line < start_line {
                out.coordinate_failures.push(format!(
                    "{label} has an empty or inverted extracted line range"
                ));
            }
        }
        EvidenceCoordinate::UnavailableOriginal {
            unavailability_declaration_sha256,
            replacement,
        } => {
            validation::check_digest(
                out,
                &format!("{label}.unavailability_declaration_sha256"),
                unavailability_declaration_sha256,
            );
            if matches!(
                replacement.as_ref(),
                EvidenceCoordinate::UnavailableOriginal { .. }
                    | EvidenceCoordinate::LiveMutableReference { .. }
            ) {
                out.coordinate_failures.push(format!("{label}.replacement must be immutable or reproducible, not unavailable or live mutable"));
            }
            validate_coordinate(replacement, &format!("{label}.replacement"), out);
        }
        EvidenceCoordinate::LiveMutableReference { reference } => {
            if !bounded_text(reference) {
                out.invalid_text_fields.push(format!("{label}.reference"));
            }
            out.coordinate_failures.push(format!(
                "{label} is a live mutable reference and cannot carry final evidence"
            ));
        }
    }
}

fn validate_refusal(
    refusal: &ExplicitRefusalEvidence<'_>,
    label: &str,
    out: &mut FinalUnresolvedIncomplete,
) -> usize {
    if refusal.schema_version != EXPLICIT_REFUSAL_EVIDENCE_SCHEMA {
        out.wrong_schema_version = true;
    }
    check_text(
        out,
        &format!("{label}.dependent_claim"),
        refusal.dependent_claim,
    );
    validation::check_digest(
        out,
        &format!("{label}.artifact_sha256"),
        refusal.artifact_sha256,
    );
    let errors = &mut out.refusal_failures;
    if refusal.startup_refusal_cases == 0 || refusal.profile_refusal_cases == 0 {
        errors.push(format!(
            "{label} must include nonzero startup and profile refusal cases"
        ));
    }
    let total = refusal
        .startup_refusal_cases
        .checked_add(refusal.profile_refusal_cases);
    match total {
        Some(total) if refusal.exact_error_positions == total => {}
        _ => errors.push(format!(
            "{label} exact error/position count does not cover every explicit refusal case"
        )),
    }
    require_flag(
        errors,
        &format!("{label}.unchanged_state_verified"),
        refusal.unchanged_state_verified,
        "refusal must leave durable state unchanged",
    );
    require_flag(
        errors,
        &format!("{label}.explicit_refusal_verified"),
        refusal.explicit_refusal_verified,
        "dependent claim must refuse explicitly",
    );
    require_flag(
        errors,
        &format!("{label}.not_represented_as_qualified"),
        refusal.not_represented_as_qualified,
        "dependent claim must not be represented as qualified",
    );
    total.unwrap_or(0)
}

fn narrative_consensus(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("narrative consensus") || lower.contains("narrative-consensus")
}

fn canonical_coordinate(out: &mut Vec<u8>, coordinate: &EvidenceCoordinate<'_>) {
    push_len_prefixed(out, coordinate.kind_id().as_bytes());
    match coordinate {
        EvidenceCoordinate::ImmutableObject { object_sha256 } => {
            push_len_prefixed(out, object_sha256.as_bytes())
        }
        EvidenceCoordinate::RepositoryCommitPath {
            commit,
            path,
            object_sha256,
        } => {
            push_len_prefixed(out, commit.as_bytes());
            push_len_prefixed(out, path.as_bytes());
            push_len_prefixed(out, object_sha256.as_bytes());
        }
        EvidenceCoordinate::GeneratedReplacement {
            replacement_text_sha256,
            generator_sha256,
            input_manifest_sha256,
            reproduction_evidence_sha256,
        } => {
            push_len_prefixed(out, replacement_text_sha256.as_bytes());
            push_len_prefixed(out, generator_sha256.as_bytes());
            push_len_prefixed(out, input_manifest_sha256.as_bytes());
            push_len_prefixed(out, reproduction_evidence_sha256.as_bytes());
        }
        EvidenceCoordinate::ExtractedLineRange {
            source_object_sha256,
            start_line,
            end_line,
            extracted_text_sha256,
        } => {
            push_len_prefixed(out, source_object_sha256.as_bytes());
            push_u64(out, *start_line);
            push_u64(out, *end_line);
            push_len_prefixed(out, extracted_text_sha256.as_bytes());
        }
        EvidenceCoordinate::UnavailableOriginal {
            unavailability_declaration_sha256,
            replacement,
        } => {
            push_len_prefixed(out, unavailability_declaration_sha256.as_bytes());
            canonical_coordinate(out, replacement);
        }
        EvidenceCoordinate::LiveMutableReference { reference } => {
            push_len_prefixed(out, reference.as_bytes())
        }
    }
}

/// Canonical SHA-256 hex digest of final unresolved-items rows.
///
/// Every owner, gate, evidence hash, founder dependency, coordinate-provenance
/// field, explicit status, refusal count/fact, and invalidation rule is part of
/// the pinned row closure. Editing any of those fields invalidates the register
/// hash and the review that pinned it.
pub fn canonical_final_unresolved_items_sha256(items: &[FinalUnresolvedItem<'_>]) -> String {
    let mut out = Vec::new();
    push_len_prefixed(&mut out, b"m4-final-unresolved-items-rows/v1");
    push_len_prefixed(
        &mut out,
        &u32::try_from(items.len()).unwrap_or(u32::MAX).to_be_bytes(),
    );
    for item in items {
        for value in [
            item.id,
            item.owner,
            item.gate,
            item.evidence_sha256,
            item.founder_dependency,
            item.closing_evidence,
            item.invalidation_rule,
            item.status.id(),
        ] {
            push_len_prefixed(&mut out, value.as_bytes());
        }
        canonical_coordinate(&mut out, &item.coordinate);
        out.push(u8::from(item.coordinate_provenance_independently_verified));
        for value in [
            item.refusal.schema_version,
            item.refusal.dependent_claim,
            item.refusal.artifact_sha256,
        ] {
            push_len_prefixed(&mut out, value.as_bytes());
        }
        for value in [
            item.refusal.startup_refusal_cases,
            item.refusal.profile_refusal_cases,
            item.refusal.exact_error_positions,
        ] {
            push_u64(&mut out, u64::try_from(value).unwrap_or(u64::MAX));
        }
        out.push(u8::from(item.refusal.unchanged_state_verified));
        out.push(u8::from(item.refusal.explicit_refusal_verified));
        out.push(u8::from(item.refusal.not_represented_as_qualified));
    }
    let digest = sha256_bytes(&out);
    let mut hex = String::with_capacity(digest.len().saturating_mul(2));
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let bit_len = u64::try_from(input.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len().saturating_add(72));
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len().rem_euclid(64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut state = SHA256_INIT;
    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (dst, &bytes) in w.iter_mut().take(16).zip(block.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(bytes);
        }
        for i in 16usize..64 {
            let w_m15 = w.get(i.saturating_sub(15)).copied().unwrap_or(0);
            let w_m2 = w.get(i.saturating_sub(2)).copied().unwrap_or(0);
            let w_m16 = w.get(i.saturating_sub(16)).copied().unwrap_or(0);
            let w_m7 = w.get(i.saturating_sub(7)).copied().unwrap_or(0);
            let s0 = w_m15.rotate_right(7) ^ w_m15.rotate_right(18) ^ (w_m15 >> 3);
            let s1 = w_m2.rotate_right(17) ^ w_m2.rotate_right(19) ^ (w_m2 >> 10);
            if let Some(slot) = w.get_mut(i) {
                *slot = w_m16.wrapping_add(s0).wrapping_add(w_m7).wrapping_add(s1);
            }
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for (k, word) in SHA256_K.iter().copied().zip(w.iter().copied()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        let delta = [a, b, c, d, e, f, g, h];
        for (slot, add) in state.iter_mut().zip(delta) {
            *slot = slot.wrapping_add(add);
        }
    }

    let mut out = [0u8; 32];
    for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *dst = word.to_be_bytes();
    }
    out
}

fn validate_register(
    register: &FinalUnresolvedItemsRegister<'_>,
    expected: FreezeTree<'_>,
    out: &mut FinalUnresolvedIncomplete,
) -> (usize, usize, usize, usize) {
    if register.schema_version != FINAL_UNRESOLVED_ITEMS_REGISTER_SCHEMA {
        out.wrong_schema_version = true;
    }
    validation::check_freeze(out, "register.freeze", register.freeze, expected);
    validation::check_digest(out, "register.register_sha256", register.register_sha256);
    validation::check_digest(
        out,
        "register.review_artifact_sha256",
        register.review_artifact_sha256,
    );
    validation::check_digest(
        out,
        "register.reviewer_key_sha256",
        register.reviewer_key_sha256,
    );
    validation::check_identity(
        out,
        "register.reviewer_identity",
        register.reviewer_identity,
    );
    if validation::valid_sha256(register.register_sha256)
        && register.register_sha256 != canonical_final_unresolved_items_sha256(register.items)
    {
        out.register_failures
            .push("register hash does not match canonical final row closure".to_owned());
    }
    require_flag(
        &mut out.register_failures,
        "register.reviewer_independence_verified",
        register.reviewer_independence_verified,
        "register review must be independent",
    );
    require_flag(
        &mut out.register_failures,
        "register.exact_register_hash_reviewed",
        register.exact_register_hash_reviewed,
        "review must cover the exact pinned register hash",
    );
    if register.items.is_empty() {
        out.register_failures.push(
            "final register is empty even though unresolved evidence/authority must be explicit"
                .to_owned(),
        );
    }
    if register.items.len() > MAX_FINAL_UNRESOLVED_ITEMS {
        out.register_failures.push(format!(
            "item-count={} exceeds bound {MAX_FINAL_UNRESOLVED_ITEMS}",
            register.items.len()
        ));
    }
    let mut seen = BTreeSet::new();
    let mut open = 0usize;
    let mut refused = 0usize;
    let mut refusal_cases = 0usize;
    for (position, item) in register.items.iter().enumerate() {
        let label = format!("items[{position}]");
        if !seen.insert(item.id) {
            out.invalid_items
                .push(format!("{label}.id={} is duplicated", item.id));
        }
        check_text(out, &format!("{label}.id"), item.id);
        check_text(out, &format!("{label}.owner"), item.owner);
        check_text(out, &format!("{label}.gate"), item.gate);
        validation::check_digest(
            out,
            &format!("{label}.evidence_sha256"),
            item.evidence_sha256,
        );
        check_text(
            out,
            &format!("{label}.founder_dependency"),
            item.founder_dependency,
        );
        check_text(
            out,
            &format!("{label}.closing_evidence"),
            item.closing_evidence,
        );
        check_text(
            out,
            &format!("{label}.invalidation_rule"),
            item.invalidation_rule,
        );
        if narrative_consensus(item.closing_evidence) {
            out.invalid_items.push(format!("{label}.closing_evidence uses narrative consensus rather than named evidence or decision"));
        }
        validate_coordinate(&item.coordinate, &format!("{label}.coordinate"), out);
        if !item.coordinate_provenance_independently_verified {
            out.coordinate_failures.push(format!(
                "{label}.coordinate provenance/environment/ancestry was not independently verified"
            ));
        }
        match coordinate_digest(&item.coordinate) {
            Some(digest_text) if digest_text == item.evidence_sha256 => {}
            Some(_) => out.coordinate_failures.push(format!("{label}.evidence_sha256 is not bound to the evidence bytes named by its coordinate")),
            None => out.coordinate_failures.push(format!("{label}.evidence_sha256 cannot be bound to a live mutable reference")),
        }
        match item.status {
            FinalItemStatus::Open => open = open.saturating_add(1),
            FinalItemStatus::Refused => refused = refused.saturating_add(1),
        }
        refusal_cases = refusal_cases.saturating_add(validate_refusal(
            &item.refusal,
            &format!("{label}.refusal"),
            out,
        ));
    }
    (register.items.len(), open, refused, refusal_cases)
}

/// Evaluate the complete final unresolved-items packet against exact externally
/// supplied freeze object IDs.
///
/// Success means only that the final register and its authority/evidence inputs
/// are complete, exact-hash bound, independently reviewed, and fail closed. It
/// does not close any unresolved item, waive any gate, authorize deployment, or
/// qualify a dependent claim.
pub fn evaluate_final_unresolved_register(
    expected_freeze: FreezeTree<'_>,
    packet: &FinalUnresolvedPacket<'_>,
) -> Result<FinalUnresolvedRegisterVerification, FinalUnresolvedRegisterError> {
    let mut incomplete = FinalUnresolvedIncomplete {
        wrong_schema_version: packet.schema_version != FINAL_UNRESOLVED_PACKET_SCHEMA,
        ..FinalUnresolvedIncomplete::default()
    };
    validation::check_freeze(
        &mut incomplete,
        "packet.freeze",
        packet.freeze,
        expected_freeze,
    );
    validation::check_digest(
        &mut incomplete,
        "packet.evidence_manifest_sha256",
        packet.evidence_manifest_sha256,
    );
    validate_approval(
        &packet.exact_hash_approval,
        packet.evidence_manifest_sha256,
        expected_freeze,
        &mut incomplete,
    );
    validate_coding_authorization(
        &packet.coding_authorization,
        &packet.exact_hash_approval,
        expected_freeze,
        &mut incomplete,
    );
    let prerequisites =
        validate_prerequisites(packet.prerequisites, expected_freeze, &mut incomplete);
    let (items, open, refused, refusal_cases) =
        validate_register(&packet.register, expected_freeze, &mut incomplete);
    if incomplete.any() {
        return Err(FinalUnresolvedRegisterError::Incomplete(Box::new(
            incomplete,
        )));
    }
    Ok(FinalUnresolvedRegisterVerification {
        prerequisites,
        unresolved_items: items,
        open_items: open,
        refused_items: refused,
        explicit_refusal_cases: refusal_cases,
    })
}

#[cfg(test)]
mod tests;
