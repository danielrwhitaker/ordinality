//! Closure checkpoint composition (M4 task 8.100).
//!
//! This module is a closed, sans-I/O comparator over immutable closure evidence.
//! It does not execute test matrices, benchmarks, the independent verifier,
//! release tooling, or review workflows. Host evidence must already have been
//! produced by the owning task lanes; this checkpoint checks that the Linux and
//! Windows evidence gate, measurement archive, M5/pre-1.0 handoff evidence,
//! independent-verifier status, public-release gate, and final unresolved-items
//! register are complete, exact-freeze bound, independently reviewed at exact
//! hashes, and cross-bound to the exact prerequisite-task evidence.
//!
//! A successful result is evidence closure only. It does not grant a production
//! profile, open-format freeze, publication right, or public-release action.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use crate::checkpoint_validation::{push_sha, valid_bounded_text, valid_object_id, valid_selector};
use crate::evidence_gate::{FreezeTree, HostPlatform};
use crate::evidence_operations_checkpoint::EvidenceCoordinateKind;
use crate::measurement_checkpoint::MeasurementOutcome;

/// Schema/version identifier for a complete closure checkpoint packet.
pub const CLOSURE_CHECKPOINT_SCHEMA: &str = "m4-closure-checkpoint/v1";
/// The only accepted exact comparator result for positive rows.
pub const EXACT_PASS: &str = "exact-pass";
/// Stable machine-readable checkpoint refusal code.
pub const ERR_CLOSURE_CHECKPOINT_INCOMPLETE: &str = "ERR_CLOSURE_CHECKPOINT_INCOMPLETE";
/// Exact prerequisite tasks composed by this checkpoint.
pub const REQUIRED_PREREQUISITE_TASKS: [&str; 6] = ["7.100", "8.1", "8.2", "8.3", "8.4", "8.5"];
/// Exact requirement rows represented by the canonical closure inventory.
pub const REQUIRED_REQUIREMENTS: [&str; 18] = [
    "14.5", "15.1", "15.2", "15.3", "15.4", "15.5", "15.6", "15.7", "16.1", "16.2", "16.3", "16.4",
    "16.5", "17.3", "17.4", "17.6", "17.7", "17.8",
];
/// Exact selector lanes required in each task-8.1 host artifact.
pub const REQUIRED_EVIDENCE_GATE_LANES: u64 = 6;
/// Exact Linux DF-07 workload rows required by task 8.2.
pub const REQUIRED_DF07_ROWS: u64 = 2;
/// Exact Experiment 1 matrix rows required by task 8.2.
pub const REQUIRED_EXPERIMENT1_ROWS: u64 = 48;
/// Exact review topics required by the M5 handoff.
pub const REQUIRED_M5_REVIEW_TOPICS: u64 = 3;
/// Exact independent platform-provenance rows required by the public-release gate.
pub const REQUIRED_RELEASE_PLATFORMS: u64 = 2;
/// Exact external approval rows required by the public-release gate.
pub const REQUIRED_RELEASE_SIGNOFFS: u64 = 2;
/// Maximum number of closure cases or prerequisite rows accepted in a packet.
pub const MAX_CLOSURE_ROWS: usize = 64;
/// Maximum bounded text length accepted in closure evidence.
pub const MAX_TEXT_LEN: usize = 256;

fn valid_identity(value: &str) -> bool {
    valid_bounded_text(value, MAX_TEXT_LEN)
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':' | b'@' | b'/')
        })
}

/// Immutable archive coordinate and exact hash binding for one closure row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosureArchiveBinding<'a> {
    /// SHA-256 of the complete immutable evidence artifact.
    pub artifact_sha256: &'a str,
    /// SHA-256 of the exact validated upstream report or checker output.
    pub report_sha256: &'a str,
    /// Evidence-coordinate provenance kind. Closure accepts only immutable-object
    /// or immutable repository commit/path coordinates.
    pub coordinate_kind: EvidenceCoordinateKind,
    /// Externally verified immutable-archive fact.
    pub immutable_coordinate_verified: bool,
    /// Whether provenance was inferred from content equality. This must be false.
    pub provenance_inferred_from_content: bool,
}

impl ClosureArchiveBinding<'_> {
    fn validate(&self, prefix: &str, errors: &mut Vec<String>) {
        push_sha(errors, format!("{prefix}.artifact"), self.artifact_sha256);
        push_sha(errors, format!("{prefix}.report"), self.report_sha256);
        if !matches!(
            self.coordinate_kind,
            EvidenceCoordinateKind::ImmutableObject | EvidenceCoordinateKind::RepositoryCommitPath
        ) {
            errors.push(format!(
                "{prefix}.coordinate-kind: expected immutable-object or repository-commit-path"
            ));
        }
        if !self.immutable_coordinate_verified {
            errors.push(format!(
                "{prefix}.immutable-coordinate: archive coordinate was not externally verified"
            ));
        }
        if self.provenance_inferred_from_content {
            errors.push(format!(
                "{prefix}.provenance: content equality must not establish closure provenance"
            ));
        }
    }
}

/// Exact-hash independent review evidence for one closure row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExactHashReview<'a> {
    /// SHA-256 of the immutable review artifact.
    pub review_artifact_sha256: &'a str,
    /// Stable reviewer identity.
    pub reviewer_identity: &'a str,
    /// SHA-256 pin of the reviewer key or credential record.
    pub reviewer_key_sha256: &'a str,
    /// Externally verified reviewer-independence fact.
    pub independent_review_verified: bool,
    /// Externally verified fact that the exact artifact/report hashes were reviewed.
    pub exact_hashes_reviewed: bool,
    /// Whether the review substituted a live mutable reference. This must be false.
    pub live_mutable_reference_used: bool,
}

impl ExactHashReview<'_> {
    fn validate(
        &self,
        prefix: &str,
        digest_errors: &mut Vec<String>,
        review_errors: &mut Vec<String>,
    ) {
        push_sha(
            digest_errors,
            format!("{prefix}.review-artifact"),
            self.review_artifact_sha256,
        );
        push_sha(
            digest_errors,
            format!("{prefix}.reviewer-key"),
            self.reviewer_key_sha256,
        );
        if !valid_identity(self.reviewer_identity) {
            review_errors.push(format!(
                "{prefix}.reviewer-identity: invalid bounded identity"
            ));
        }
        if !self.independent_review_verified {
            review_errors.push(format!(
                "{prefix}.independence: exact-hash review was not independently verified"
            ));
        }
        if !self.exact_hashes_reviewed {
            review_errors.push(format!(
                "{prefix}.exact-hashes: review did not cover the exact artifact/report hashes"
            ));
        }
        if self.live_mutable_reference_used {
            review_errors.push(format!(
                "{prefix}.mutable-reference: live mutable references are not closure evidence"
            ));
        }
    }
}

/// Common fail-closed facts every positive closure row must carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosureEvidenceFacts {
    /// The upstream inventory/matrix/coverage rows are complete.
    pub inventory_facts_complete: bool,
    /// The evidence was independently executed or produced.
    pub independent_execution: bool,
    /// No host, artifact, rerun, or environment substitution was detected.
    pub no_substitution_verified: bool,
    /// Every negative/mutant outcome carried exact error text and position.
    pub exact_error_positions_complete: bool,
    /// Durable refusal state was verified unchanged by the upstream evidence.
    pub unchanged_refusal_state_verified: bool,
    /// Whether the row grants a production profile. This must be false.
    pub production_profile_granted: bool,
    /// Whether the row grants publication rights. This must be false.
    pub publication_rights_granted: bool,
    /// Whether a public-release action was taken. This must be false.
    pub public_release_action_taken: bool,
    /// Whether narrative consensus substituted for named evidence. This must be false.
    pub narrative_consensus_used: bool,
}

/// Explicit DF-09 independent full-verifier status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IndependentVerifierStatus {
    /// Every pinned positive and negative vector passed.
    Verified,
    /// A vector was invalid or a negative vector was accepted.
    Invalid,
    /// A required input or primitive agreement was unavailable.
    Unverified,
    /// Required full-verifier coverage was missing.
    Incomplete,
}

impl IndependentVerifierStatus {
    /// Stable machine-readable status identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Invalid => "invalid",
            Self::Unverified => "unverified",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Case-specific closure facts validated by the checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosureOutcomeDetails {
    /// Task-8.1 evidence-only gate facts for one host.
    EvidenceGate {
        /// Exact selector lanes closed on this host.
        lanes: u64,
        /// Decoder fuzz compile/smoke rows closed.
        fuzz_targets: u64,
        /// Intended-mutant outcomes archived.
        mutation_cases: u64,
        /// Production negative-capability refusal rows closed.
        production_refusals: u64,
    },
    /// Archived task-7.100 measurement checkpoint facts.
    Measurement {
        /// Rows archived by the measurement checkpoint.
        archived_rows: u64,
        /// Explicit Experiment 1 pass/fail outcome.
        outcome: MeasurementOutcome,
    },
    /// Task-8.2 M5 handoff facts.
    M5Handoff {
        /// Matched DF-07 rows closed.
        df07_rows: u64,
        /// Experiment 1 matrix rows closed.
        experiment1_rows: u64,
        /// Branches/workspaces/storage-packing review topics closed.
        review_topics: u64,
        /// Explicit requirement-15.5 pass/fail outcome.
        pass_fail_outcome: MeasurementOutcome,
        /// Time to first saved change was measured explicitly.
        time_to_first_saved_change_measured: bool,
        /// Matched-run original artifacts were preserved.
        matched_original_artifacts_preserved: bool,
        /// Storage packing was reviewed as packing rather than garbage collection.
        storage_packing_not_gc: bool,
        /// Forbidden shorthand performance claims are absent.
        forbidden_shorthand_absent: bool,
    },
    /// Task-8.3 DF-09 independent full-verifier facts.
    IndependentVerifier {
        /// Explicit full-verifier status.
        status: IndependentVerifierStatus,
        /// Positive vector cases checked.
        positive_vectors: u64,
        /// Negative vector cases checked.
        negative_vectors: u64,
        /// Mutation-manifest rows checked.
        mutation_manifest_rows: u64,
        /// Required deterministic vector families covered.
        vector_families: u64,
        /// Exact verifier process exit status.
        exit_code: i32,
        /// The evidence is an executable full verifier, not documentation or a prototype.
        executable_full_verifier: bool,
        /// Whether a syntax-only prototype was substituted. This must be false.
        syntax_only_prototype: bool,
        /// Whether production Rust codec code was reused. This must be false.
        production_codec_reuse: bool,
        /// Independent producer facts were externally verified.
        independent_producer_verified: bool,
        /// Only the approved primitive boundary was used for cryptographic operations.
        approved_primitive_boundary_only: bool,
    },
    /// Task-8.4 public-release gate facts.
    PublicRelease {
        /// Independent platform-provenance rows closed.
        platforms: u64,
        /// External counsel/clearance approvals closed.
        approved_signoffs: u64,
        /// Bytes covered by the complete source sanitization scan.
        sanitized_bytes: u64,
        /// Platform provenance was independently produced.
        platform_provenance_independent: bool,
        /// Whole-source sanitization completed cleanly.
        source_sanitization_clean: bool,
        /// Counsel and clearance authorities are separate from producers and each other.
        counsel_clearance_separate: bool,
        /// Naming-hold disposition is explicitly closed.
        naming_hold_closed: bool,
        /// Whether publication rights were granted. This must be false.
        publication_rights_granted: bool,
        /// Whether a public-release action was taken. This must be false.
        publication_action_taken: bool,
    },
    /// Task-8.5 final unresolved-items register facts.
    FinalRegister {
        /// Total register rows.
        items: u64,
        /// Rows explicitly open.
        open_items: u64,
        /// Rows explicitly refused.
        refused_items: u64,
        /// Explicit startup/profile refusal cases proven across rows.
        explicit_refusal_cases: u64,
        /// Evidence-coordinate provenance is complete for every row.
        coordinate_provenance_complete: bool,
        /// The exact pinned register hash was independently reviewed.
        exact_register_hash_reviewed: bool,
        /// Whether narrative consensus closed an item. This must be false.
        narrative_consensus_used: bool,
    },
}

/// Kind of case-specific details required by a canonical closure case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClosureDetailsKind {
    /// Linux/Windows evidence-only gate details.
    EvidenceGate,
    /// Archived measurement-checkpoint details.
    Measurement,
    /// M5 handoff details.
    M5Handoff,
    /// Independent full-verifier details.
    IndependentVerifier,
    /// Public-release gate details.
    PublicRelease,
    /// Final unresolved-items register details.
    FinalRegister,
}

/// One canonical positive/mutant closure case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosureCaseSpec {
    /// Stable case identifier, unique across the closure inventory.
    pub case_id: &'static str,
    /// Exact owning prerequisite task.
    pub owning_task: &'static str,
    /// Requirement rows closed or composed by this case.
    pub requirements: &'static [&'static str],
    /// Required host platform, when the case is host-specific.
    pub platform: Option<HostPlatform>,
    /// Required case-specific detail kind.
    pub details_kind: ClosureDetailsKind,
    /// Accepted explicit measurement outcomes for measurement cases.
    pub measurement_outcomes: &'static [MeasurementOutcome],
    /// Canonical intended-mutant cases.
    pub mutant_cases: &'static [&'static str],
    /// Host case whose artifact must be independently produced from this one.
    pub paired_case: Option<&'static str>,
}

const REQ_14_5: &[&str] = &["14.5"];
const REQ_15: &[&str] = &["15.1", "15.2", "15.3", "15.4", "15.5", "15.6", "15.7"];
const REQ_16: &[&str] = &["16.1", "16.2", "16.3", "16.4", "16.5"];
const REQ_RELEASE: &[&str] = &["17.7"];
const REQ_FINAL_REGISTER: &[&str] = &["17.3", "17.4", "17.6", "17.7", "17.8"];
const MEASUREMENT_EXPLICIT_OUTCOMES: &[MeasurementOutcome] = &[
    MeasurementOutcome::TargetsPassed,
    MeasurementOutcome::TargetsNotAllPassed,
];

/// Canonical closure inventory. Every row is mandatory; extra rows are unknown.
pub const CLOSURE_CASES: &[ClosureCaseSpec] = &[
    ClosureCaseSpec {
        case_id: "evidence-gate-linux-matrix",
        owning_task: "8.1",
        requirements: REQ_14_5,
        platform: Some(HostPlatform::Linux),
        details_kind: ClosureDetailsKind::EvidenceGate,
        measurement_outcomes: &[],
        mutant_cases: &[
            "wrong-freeze-host",
            "empty-selector-set",
            "copied-platform-artifact",
        ],
        paired_case: Some("evidence-gate-windows-matrix"),
    },
    ClosureCaseSpec {
        case_id: "evidence-gate-windows-matrix",
        owning_task: "8.1",
        requirements: REQ_14_5,
        platform: Some(HostPlatform::Windows),
        details_kind: ClosureDetailsKind::EvidenceGate,
        measurement_outcomes: &[],
        mutant_cases: &[
            "wrong-freeze-host",
            "empty-selector-set",
            "copied-platform-artifact",
        ],
        paired_case: Some("evidence-gate-linux-matrix"),
    },
    ClosureCaseSpec {
        case_id: "measurement-checkpoint-archive",
        owning_task: "7.100",
        requirements: REQ_15,
        platform: None,
        details_kind: ClosureDetailsKind::Measurement,
        measurement_outcomes: MEASUREMENT_EXPLICIT_OUTCOMES,
        mutant_cases: &["missing-pass-fail-row", "mutable-measurement-coordinate"],
        paired_case: None,
    },
    ClosureCaseSpec {
        case_id: "m5-pre1-handoff-review",
        owning_task: "8.2",
        requirements: REQ_15,
        platform: None,
        details_kind: ClosureDetailsKind::M5Handoff,
        measurement_outcomes: &[],
        mutant_cases: &[
            "unmatched-rerun",
            "missing-target-row",
            "garbage-collection-substitution",
        ],
        paired_case: None,
    },
    ClosureCaseSpec {
        case_id: "pre1-df09-independent-verifier",
        owning_task: "8.3",
        requirements: REQ_16,
        platform: None,
        details_kind: ClosureDetailsKind::IndependentVerifier,
        measurement_outcomes: &[],
        mutant_cases: &[
            "syntax-only-prototype",
            "production-codec-reuse",
            "negative-vector-accepted",
        ],
        paired_case: None,
    },
    ClosureCaseSpec {
        case_id: "public-release-gate-review",
        owning_task: "8.4",
        requirements: REQ_RELEASE,
        platform: None,
        details_kind: ClosureDetailsKind::PublicRelease,
        measurement_outcomes: &[],
        mutant_cases: &[
            "pending-signoff-as-approval",
            "publication-rights-claimed",
            "non-independent-provenance",
        ],
        paired_case: None,
    },
    ClosureCaseSpec {
        case_id: "final-unresolved-items-register-review",
        owning_task: "8.5",
        requirements: REQ_FINAL_REGISTER,
        platform: None,
        details_kind: ClosureDetailsKind::FinalRegister,
        measurement_outcomes: &[],
        mutant_cases: &[
            "unreviewed-register",
            "narrative-consensus-closure",
            "mutable-coordinate",
            "missing-explicit-refusal",
        ],
        paired_case: None,
    },
];

/// Return the canonical closure inventory.
pub fn closure_case_inventory() -> &'static [ClosureCaseSpec] {
    CLOSURE_CASES
}

/// Positive and intended-mutant evidence composed from one prerequisite task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosurePrerequisiteEvidence<'a> {
    /// Exact prerequisite task identifier.
    pub task: &'a str,
    /// Exact freeze covered by this prerequisite evidence.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the immutable prerequisite evidence artifact.
    pub artifact_sha256: &'a str,
    /// SHA-256 of the exact prerequisite checker/report artifact.
    pub report_sha256: &'a str,
    /// Exact prerequisite status; must be `closed`.
    pub status: &'a str,
    /// Positive cases in the prerequisite evidence.
    pub positive_cases: usize,
    /// Intended-mutant cases in the prerequisite evidence.
    pub intended_mutant_cases: usize,
    /// Mutant cases with exact error/position evidence.
    pub exact_error_positions: usize,
    /// Durable refusal state was unchanged.
    pub unchanged_state_verified: bool,
}

/// Positive evidence for one canonical closure case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosurePositiveEvidence<'a> {
    /// Canonical case identifier.
    pub case_id: &'a str,
    /// Exact owning task identifier.
    pub owning_task: &'a str,
    /// SHA-256 of the owning task evidence bundle.
    pub owning_task_bundle_sha256: &'a str,
    /// SHA-256 of the owning task report artifact.
    pub owning_task_report_sha256: &'a str,
    /// Nonempty exact execution or validation selector.
    pub selector: &'a str,
    /// Host platform represented by this row.
    pub platform: HostPlatform,
    /// Exact upstream comparison result; must be `exact-pass`.
    pub comparison: &'a str,
    /// Number of executed assertions or closure checks.
    pub assertions: usize,
    /// Number of evidence rows represented.
    pub rows: u64,
    /// Missing upstream rows; must be zero.
    pub missing_rows: u64,
    /// Duplicate upstream rows; must be zero.
    pub duplicate_rows: u64,
    /// Immutable archive binding.
    pub archive: ClosureArchiveBinding<'a>,
    /// Exact-hash independent review binding.
    pub review: ExactHashReview<'a>,
    /// Common fail-closed evidence facts.
    pub facts: ClosureEvidenceFacts,
    /// Case-specific outcome details.
    pub details: ClosureOutcomeDetails,
}

/// Archived intended-mutant outcome for a closure case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosureMutantEvidence<'a> {
    /// Canonical mutant case identifier.
    pub mutant_id: &'a str,
    /// Nonempty exact mutant selector.
    pub selector: &'a str,
    /// Whether the mutant was detected.
    pub detected: bool,
    /// Expected exact error text.
    pub expected_error: &'a str,
    /// Actual exact error text.
    pub actual_error: &'a str,
    /// Expected logical error position.
    pub expected_position: u64,
    /// Actual logical error position.
    pub actual_position: u64,
    /// Durable state digest before refusal.
    pub durable_state_before_sha256: &'a str,
    /// Durable state digest after refusal.
    pub durable_state_after_sha256: &'a str,
    /// SHA-256 of the immutable mutant transcript.
    pub artifact_sha256: &'a str,
}

/// Positive and mutant evidence for one canonical closure case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosureCaseEvidence<'a> {
    /// Positive row.
    pub positive: ClosurePositiveEvidence<'a>,
    /// Intended-mutant rows.
    pub mutants: Vec<ClosureMutantEvidence<'a>>,
}

/// Complete immutable closure checkpoint packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosureCheckpointPacket<'a> {
    /// Packet schema version.
    pub schema_version: &'a str,
    /// Exact freeze named inside the packet.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the packet-level immutable evidence manifest.
    pub evidence_manifest_sha256: &'a str,
    /// Closed prerequisite-task evidence rows.
    pub prerequisites: Vec<ClosurePrerequisiteEvidence<'a>>,
    /// Canonical closure case rows.
    pub cases: Vec<ClosureCaseEvidence<'a>>,
}

/// Machine-inspectable incomplete-closure report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClosureCheckpointIncomplete {
    /// Unsupported packet schema.
    pub wrong_schema_version: bool,
    /// Malformed freeze object IDs.
    pub invalid_freeze_ids: Vec<String>,
    /// Packet freeze differs from the externally supplied exact freeze.
    pub wrong_freeze_binding: bool,
    /// Malformed immutable digests.
    pub invalid_archive_digests: Vec<String>,
    /// Invalid bounded text or identity fields.
    pub invalid_text_fields: Vec<String>,
    /// Missing, duplicate, hollow, wrong-tree, or otherwise invalid prerequisites.
    pub invalid_prerequisites: Vec<String>,
    /// Rows outside the canonical closure inventory.
    pub unknown_cases: Vec<String>,
    /// Canonical closure rows absent from the packet.
    pub missing_cases: Vec<String>,
    /// Canonical closure rows supplied more than once.
    pub duplicate_cases: Vec<String>,
    /// Positive evidence is malformed, hollow, wrong-task, or inexact.
    pub invalid_positive_evidence: Vec<String>,
    /// Case platform differs from its canonical host.
    pub wrong_platform: Vec<String>,
    /// Case-specific detail failures.
    pub invalid_outcome_details: Vec<String>,
    /// Exact-hash review failures.
    pub invalid_reviews: Vec<String>,
    /// Common evidence-fact failures.
    pub invalid_facts: Vec<String>,
    /// Rows that attempt to grant production, publication, or release rights.
    pub rights_or_release_grants: Vec<String>,
    /// Required intended-mutant rows absent.
    pub missing_mutant_cases: Vec<String>,
    /// Mutant rows outside the canonical inventory.
    pub unknown_mutant_cases: Vec<String>,
    /// Mutant rows supplied more than once.
    pub duplicate_mutant_cases: Vec<String>,
    /// Intended mutants not detected.
    pub undetected_mutants: Vec<String>,
    /// Mutants detected with inexact error text.
    pub inexact_error_mutants: Vec<String>,
    /// Mutants detected at inexact positions.
    pub inexact_position_mutants: Vec<String>,
    /// Mutants that changed durable refusal state.
    pub changed_refusal_state_mutants: Vec<String>,
    /// Paired host artifacts that are not independently produced.
    pub non_independent_platform_pairs: Vec<String>,
    /// Case/prerequisite exact cross-binding failures.
    pub cross_binding_failures: Vec<String>,
    /// Static canonical-inventory integrity failures.
    pub invalid_inventory_rows: Vec<String>,
}

impl ClosureCheckpointIncomplete {
    fn any(&self) -> bool {
        self != &Self::default()
    }

    fn total_issues(&self) -> usize {
        usize::from(self.wrong_schema_version)
            .saturating_add(usize::from(self.wrong_freeze_binding))
            .saturating_add(self.invalid_freeze_ids.len())
            .saturating_add(self.invalid_archive_digests.len())
            .saturating_add(self.invalid_text_fields.len())
            .saturating_add(self.invalid_prerequisites.len())
            .saturating_add(self.unknown_cases.len())
            .saturating_add(self.missing_cases.len())
            .saturating_add(self.duplicate_cases.len())
            .saturating_add(self.invalid_positive_evidence.len())
            .saturating_add(self.wrong_platform.len())
            .saturating_add(self.invalid_outcome_details.len())
            .saturating_add(self.invalid_reviews.len())
            .saturating_add(self.invalid_facts.len())
            .saturating_add(self.rights_or_release_grants.len())
            .saturating_add(self.missing_mutant_cases.len())
            .saturating_add(self.unknown_mutant_cases.len())
            .saturating_add(self.duplicate_mutant_cases.len())
            .saturating_add(self.undetected_mutants.len())
            .saturating_add(self.inexact_error_mutants.len())
            .saturating_add(self.inexact_position_mutants.len())
            .saturating_add(self.changed_refusal_state_mutants.len())
            .saturating_add(self.non_independent_platform_pairs.len())
            .saturating_add(self.cross_binding_failures.len())
            .saturating_add(self.invalid_inventory_rows.len())
    }

    fn normalize(&mut self) {
        for values in [
            &mut self.invalid_freeze_ids,
            &mut self.invalid_archive_digests,
            &mut self.invalid_text_fields,
            &mut self.invalid_prerequisites,
            &mut self.unknown_cases,
            &mut self.missing_cases,
            &mut self.duplicate_cases,
            &mut self.invalid_positive_evidence,
            &mut self.wrong_platform,
            &mut self.invalid_outcome_details,
            &mut self.invalid_reviews,
            &mut self.invalid_facts,
            &mut self.rights_or_release_grants,
            &mut self.missing_mutant_cases,
            &mut self.unknown_mutant_cases,
            &mut self.duplicate_mutant_cases,
            &mut self.undetected_mutants,
            &mut self.inexact_error_mutants,
            &mut self.inexact_position_mutants,
            &mut self.changed_refusal_state_mutants,
            &mut self.non_independent_platform_pairs,
            &mut self.cross_binding_failures,
            &mut self.invalid_inventory_rows,
        ] {
            values.sort();
            values.dedup();
        }
    }
}

/// Error returned when closure checkpoint evidence is incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosureCheckpointError {
    /// One or more exact closure, provenance, review, platform, or mutant checks failed.
    Incomplete(Box<ClosureCheckpointIncomplete>),
}

impl ClosureCheckpointError {
    /// Stable machine-readable error code.
    pub const fn code(&self) -> &'static str {
        ERR_CLOSURE_CHECKPOINT_INCOMPLETE
    }
}

impl fmt::Display for ClosureCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(report) => write!(
                f,
                "{ERR_CLOSURE_CHECKPOINT_INCOMPLETE}: {} issue(s)",
                report.total_issues()
            ),
        }
    }
}

impl Error for ClosureCheckpointError {}

/// Successful closure checkpoint report. This is an evidence-composition result
/// only and is not production, open-format, or publication authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosureCheckpointReport {
    /// Stable schema identifier.
    pub schema: &'static str,
    /// Number of exact prerequisite tasks closed.
    pub prerequisite_tasks: usize,
    /// Number of canonical closure cases closed.
    pub closure_cases: usize,
    /// Number of intended-mutant cases archived.
    pub mutant_cases: usize,
    /// Number of exact requirement rows represented.
    pub requirements: usize,
    /// Number of host-specific evidence-gate cases closed.
    pub evidence_gate_hosts: usize,
    /// Explicit archived measurement-checkpoint outcome.
    pub measurement_outcome: MeasurementOutcome,
    /// Explicit M5 requirement-15.5 pass/fail outcome.
    pub m5_pass_fail_outcome: MeasurementOutcome,
    /// Explicit independent full-verifier status.
    pub independent_verifier_status: IndependentVerifierStatus,
    /// Approved external public-release sign-off rows closed.
    pub public_release_signoffs: u64,
    /// Open items represented in the final unresolved-items register.
    pub open_unresolved_items: u64,
    /// Refused items represented in the final unresolved-items register.
    pub refused_unresolved_items: u64,
}

impl ClosureCheckpointReport {
    /// Closure evidence never grants production qualification.
    pub const fn grants_production_qualification(self) -> bool {
        false
    }

    /// Closure evidence never implies publication rights or a release action.
    pub const fn implies_publication_rights(self) -> bool {
        false
    }
}

fn inventory_errors() -> Vec<String> {
    let mut errors = Vec::new();
    let mut seen = BTreeSet::new();
    for spec in CLOSURE_CASES {
        if !seen.insert(spec.case_id) {
            errors.push(format!("inventory[{}]: duplicate case id", spec.case_id));
        }
        if !REQUIRED_PREREQUISITE_TASKS.contains(&spec.owning_task) {
            errors.push(format!(
                "inventory[{}]: unknown owning task {}",
                spec.case_id, spec.owning_task
            ));
        }
        if spec.requirements.is_empty() {
            errors.push(format!("inventory[{}]: no requirement rows", spec.case_id));
        }
        if spec.mutant_cases.is_empty() {
            errors.push(format!("inventory[{}]: no intended mutants", spec.case_id));
        }
        if spec.paired_case == Some(spec.case_id) {
            errors.push(format!(
                "inventory[{}]: self-paired platform case",
                spec.case_id
            ));
        }
        if spec.details_kind != ClosureDetailsKind::Measurement
            && !spec.measurement_outcomes.is_empty()
        {
            errors.push(format!(
                "inventory[{}]: measurement outcomes on non-measurement case",
                spec.case_id
            ));
        }
        if spec.details_kind == ClosureDetailsKind::Measurement
            && spec.measurement_outcomes.is_empty()
        {
            errors.push(format!(
                "inventory[{}]: measurement case has no explicit outcomes",
                spec.case_id
            ));
        }
    }
    let mut requirements = BTreeSet::new();
    for spec in CLOSURE_CASES {
        requirements.extend(spec.requirements.iter().copied());
    }
    for required in REQUIRED_REQUIREMENTS {
        if !requirements.contains(required) {
            errors.push(format!("inventory.requirements[{required}]: missing"));
        }
    }
    errors
}

fn case_spec(case_id: &str) -> Option<&'static ClosureCaseSpec> {
    CLOSURE_CASES.iter().find(|spec| spec.case_id == case_id)
}

fn validate_prerequisites(
    packet: &ClosureCheckpointPacket<'_>,
    incomplete: &mut ClosureCheckpointIncomplete,
) {
    if packet.prerequisites.len() > MAX_CLOSURE_ROWS {
        incomplete
            .invalid_prerequisites
            .push("prerequisites: row bound exceeded".to_owned());
    }
    let mut seen = BTreeSet::new();
    for (index, row) in packet.prerequisites.iter().enumerate() {
        let prefix = format!("prerequisites[{index}]");
        if !REQUIRED_PREREQUISITE_TASKS.contains(&row.task) {
            incomplete
                .invalid_prerequisites
                .push(format!("{prefix}.task: unknown prerequisite {}", row.task));
        }
        if !seen.insert(row.task) {
            incomplete.invalid_prerequisites.push(format!(
                "{prefix}.task: duplicate prerequisite {}",
                row.task
            ));
        }
        if !valid_object_id(row.freeze.commit) || !valid_object_id(row.freeze.tree) {
            incomplete
                .invalid_freeze_ids
                .push(format!("{prefix}.freeze"));
        }
        if row.freeze != packet.freeze {
            incomplete
                .invalid_prerequisites
                .push(format!("{prefix}.freeze: differs from packet freeze"));
        }
        push_sha(
            &mut incomplete.invalid_archive_digests,
            format!("{prefix}.artifact"),
            row.artifact_sha256,
        );
        push_sha(
            &mut incomplete.invalid_archive_digests,
            format!("{prefix}.report"),
            row.report_sha256,
        );
        if row.status != "closed" {
            incomplete.invalid_prerequisites.push(format!(
                "{prefix}.status: expected closed, got {}",
                row.status
            ));
        }
        if row.positive_cases == 0 || row.intended_mutant_cases == 0 {
            incomplete.invalid_prerequisites.push(format!(
                "{prefix}: hollow positive or intended-mutant evidence"
            ));
        }
        if row.exact_error_positions != row.intended_mutant_cases {
            incomplete.invalid_prerequisites.push(format!(
                "{prefix}: exact error/position count does not cover every mutant"
            ));
        }
        if !row.unchanged_state_verified {
            incomplete.invalid_prerequisites.push(format!(
                "{prefix}: unchanged durable refusal state was not verified"
            ));
        }
    }
    for required in REQUIRED_PREREQUISITE_TASKS {
        if !seen.contains(required) {
            incomplete
                .invalid_prerequisites
                .push(format!("prerequisites[{required}]: missing"));
        }
    }
}

fn prerequisite<'a>(
    packet: &'a ClosureCheckpointPacket<'_>,
    task: &str,
) -> Option<&'a ClosurePrerequisiteEvidence<'a>> {
    packet.prerequisites.iter().find(|row| row.task == task)
}

fn validate_facts(
    prefix: &str,
    facts: &ClosureEvidenceFacts,
    incomplete: &mut ClosureCheckpointIncomplete,
) {
    for (name, value) in [
        ("inventory-facts", facts.inventory_facts_complete),
        ("independent-execution", facts.independent_execution),
        ("no-substitution", facts.no_substitution_verified),
        (
            "exact-error-positions",
            facts.exact_error_positions_complete,
        ),
        (
            "unchanged-refusal-state",
            facts.unchanged_refusal_state_verified,
        ),
    ] {
        if !value {
            incomplete
                .invalid_facts
                .push(format!("{prefix}.{name}: required fact absent"));
        }
    }
    if facts.narrative_consensus_used {
        incomplete.invalid_facts.push(format!(
            "{prefix}.narrative-consensus: items close only by named evidence or decision"
        ));
    }
    for (name, value) in [
        ("production-profile", facts.production_profile_granted),
        ("publication-rights", facts.publication_rights_granted),
        ("public-release-action", facts.public_release_action_taken),
    ] {
        if value {
            incomplete.rights_or_release_grants.push(format!(
                "{prefix}.{name}: closure evidence must not grant rights"
            ));
        }
    }
}

fn validate_details(
    spec: &ClosureCaseSpec,
    details: &ClosureOutcomeDetails,
    prefix: &str,
    incomplete: &mut ClosureCheckpointIncomplete,
) {
    match (spec.details_kind, details) {
        (
            ClosureDetailsKind::EvidenceGate,
            ClosureOutcomeDetails::EvidenceGate {
                lanes,
                fuzz_targets,
                mutation_cases,
                production_refusals,
            },
        ) => {
            if *lanes != REQUIRED_EVIDENCE_GATE_LANES {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.evidence-gate.lanes: expected {REQUIRED_EVIDENCE_GATE_LANES}, got {lanes}"
                ));
            }
            for (name, value) in [
                ("fuzz-targets", *fuzz_targets),
                ("mutation-cases", *mutation_cases),
                ("production-refusals", *production_refusals),
            ] {
                if value == 0 {
                    incomplete
                        .invalid_outcome_details
                        .push(format!("{prefix}.evidence-gate.{name}: empty evidence set"));
                }
            }
        }
        (
            ClosureDetailsKind::Measurement,
            ClosureOutcomeDetails::Measurement {
                archived_rows,
                outcome,
            },
        ) => {
            if *archived_rows == 0 {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.measurement.archived-rows: empty measurement archive"
                ));
            }
            if !spec.measurement_outcomes.contains(outcome) {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.measurement.outcome: expected explicit pass/fail outcome, got {}",
                    outcome.id()
                ));
            }
        }
        (
            ClosureDetailsKind::M5Handoff,
            ClosureOutcomeDetails::M5Handoff {
                df07_rows,
                experiment1_rows,
                review_topics,
                pass_fail_outcome,
                time_to_first_saved_change_measured,
                matched_original_artifacts_preserved,
                storage_packing_not_gc,
                forbidden_shorthand_absent,
            },
        ) => {
            for (name, actual, expected) in [
                ("df07-rows", *df07_rows, REQUIRED_DF07_ROWS),
                (
                    "experiment1-rows",
                    *experiment1_rows,
                    REQUIRED_EXPERIMENT1_ROWS,
                ),
                ("review-topics", *review_topics, REQUIRED_M5_REVIEW_TOPICS),
            ] {
                if actual != expected {
                    incomplete.invalid_outcome_details.push(format!(
                        "{prefix}.m5.{name}: expected {expected}, got {actual}"
                    ));
                }
            }
            if !MEASUREMENT_EXPLICIT_OUTCOMES.contains(pass_fail_outcome) {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.m5.pass-fail-outcome: missing explicit requirement-15.5 outcome"
                ));
            }
            for (name, value) in [
                (
                    "time-to-first-saved-change",
                    *time_to_first_saved_change_measured,
                ),
                (
                    "matched-original-artifacts",
                    *matched_original_artifacts_preserved,
                ),
                ("storage-packing-not-gc", *storage_packing_not_gc),
                ("forbidden-shorthand-absent", *forbidden_shorthand_absent),
            ] {
                if !value {
                    incomplete
                        .invalid_outcome_details
                        .push(format!("{prefix}.m5.{name}: required handoff fact absent"));
                }
            }
        }
        (
            ClosureDetailsKind::IndependentVerifier,
            ClosureOutcomeDetails::IndependentVerifier {
                status,
                positive_vectors,
                negative_vectors,
                mutation_manifest_rows,
                vector_families,
                exit_code,
                executable_full_verifier,
                syntax_only_prototype,
                production_codec_reuse,
                independent_producer_verified,
                approved_primitive_boundary_only,
            },
        ) => {
            if *status != IndependentVerifierStatus::Verified || *exit_code != 0 {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.verifier.status: expected verified exit 0, got {} exit {exit_code}",
                    status.id()
                ));
            }
            for (name, value) in [
                ("positive-vectors", *positive_vectors),
                ("negative-vectors", *negative_vectors),
                ("mutation-manifest-rows", *mutation_manifest_rows),
                ("vector-families", *vector_families),
            ] {
                if value == 0 {
                    incomplete
                        .invalid_outcome_details
                        .push(format!("{prefix}.verifier.{name}: empty vector evidence"));
                }
            }
            for (name, value) in [
                ("executable-full-verifier", *executable_full_verifier),
                ("independent-producer", *independent_producer_verified),
                (
                    "approved-primitive-boundary-only",
                    *approved_primitive_boundary_only,
                ),
            ] {
                if !value {
                    incomplete.invalid_outcome_details.push(format!(
                        "{prefix}.verifier.{name}: required independent-verifier fact absent"
                    ));
                }
            }
            if *syntax_only_prototype {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.verifier.syntax-only-prototype: documentation or syntax-only evidence is not DF-09 satisfaction"
                ));
            }
            if *production_codec_reuse {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.verifier.production-codec-reuse: generator/verifier must be independent of production Rust codecs"
                ));
            }
        }
        (
            ClosureDetailsKind::PublicRelease,
            ClosureOutcomeDetails::PublicRelease {
                platforms,
                approved_signoffs,
                sanitized_bytes,
                platform_provenance_independent,
                source_sanitization_clean,
                counsel_clearance_separate,
                naming_hold_closed,
                publication_rights_granted,
                publication_action_taken,
            },
        ) => {
            if *platforms != REQUIRED_RELEASE_PLATFORMS {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.release.platforms: expected {REQUIRED_RELEASE_PLATFORMS}, got {platforms}"
                ));
            }
            if *approved_signoffs != REQUIRED_RELEASE_SIGNOFFS {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.release.approved-signoffs: expected {REQUIRED_RELEASE_SIGNOFFS}, got {approved_signoffs}"
                ));
            }
            if *sanitized_bytes == 0 {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.release.sanitized-bytes: empty sanitization evidence"
                ));
            }
            for (name, value) in [
                (
                    "platform-provenance-independent",
                    *platform_provenance_independent,
                ),
                ("source-sanitization-clean", *source_sanitization_clean),
                ("counsel-clearance-separate", *counsel_clearance_separate),
                ("naming-hold-closed", *naming_hold_closed),
            ] {
                if !value {
                    incomplete.invalid_outcome_details.push(format!(
                        "{prefix}.release.{name}: required release-gate fact absent"
                    ));
                }
            }
            if *publication_rights_granted || *publication_action_taken {
                incomplete.rights_or_release_grants.push(format!(
                    "{prefix}.release.rights-or-action: closure evidence must not grant or exercise publication rights"
                ));
            }
        }
        (
            ClosureDetailsKind::FinalRegister,
            ClosureOutcomeDetails::FinalRegister {
                items,
                open_items,
                refused_items,
                explicit_refusal_cases,
                coordinate_provenance_complete,
                exact_register_hash_reviewed,
                narrative_consensus_used,
            },
        ) => {
            if *items == 0 {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.final-register.items: empty final register"
                ));
            }
            if open_items.saturating_add(*refused_items) != *items {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.final-register.statuses: open plus refused rows must equal total rows"
                ));
            }
            if explicit_refusal_cases < items {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.final-register.explicit-refusals: not every row carries explicit refusal evidence"
                ));
            }
            if !coordinate_provenance_complete {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.final-register.coordinate-provenance: missing immutable evidence-coordinate provenance"
                ));
            }
            if !exact_register_hash_reviewed {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.final-register.exact-hash-review: pinned register was not reviewed at exact hashes"
                ));
            }
            if *narrative_consensus_used {
                incomplete.invalid_outcome_details.push(format!(
                    "{prefix}.final-register.narrative-consensus: items close only by named evidence or decision"
                ));
            }
        }
        (expected, actual) => {
            incomplete.invalid_outcome_details.push(format!(
                "{prefix}.details-kind: expected {expected:?}, got {} ",
                match actual {
                    ClosureOutcomeDetails::EvidenceGate { .. } => "EvidenceGate",
                    ClosureOutcomeDetails::Measurement { .. } => "Measurement",
                    ClosureOutcomeDetails::M5Handoff { .. } => "M5Handoff",
                    ClosureOutcomeDetails::IndependentVerifier { .. } => "IndependentVerifier",
                    ClosureOutcomeDetails::PublicRelease { .. } => "PublicRelease",
                    ClosureOutcomeDetails::FinalRegister { .. } => "FinalRegister",
                }
            ));
        }
    }
}

fn validate_positive(
    packet: &ClosureCheckpointPacket<'_>,
    incomplete: &mut ClosureCheckpointIncomplete,
    index: usize,
    spec: &ClosureCaseSpec,
    positive: &ClosurePositiveEvidence<'_>,
) {
    let prefix = format!("cases[{index}]");
    if positive.owning_task != spec.owning_task {
        incomplete.invalid_positive_evidence.push(format!(
            "{prefix}.owning-task: expected {}, got {}",
            spec.owning_task, positive.owning_task
        ));
    }
    if !valid_selector(positive.selector, MAX_TEXT_LEN) {
        incomplete
            .invalid_text_fields
            .push(format!("{prefix}.selector: invalid exact selector"));
    }
    if let Some(platform) = spec.platform {
        if positive.platform != platform {
            incomplete.wrong_platform.push(format!(
                "{prefix}.platform: expected {}, got {}",
                platform.id(),
                positive.platform.id()
            ));
        }
    }
    if positive.comparison != EXACT_PASS {
        incomplete.invalid_positive_evidence.push(format!(
            "{prefix}.comparison: expected {EXACT_PASS}, got {}",
            positive.comparison
        ));
    }
    if positive.assertions == 0 || positive.rows == 0 {
        incomplete.invalid_positive_evidence.push(format!(
            "{prefix}: hollow positive evidence has no assertions or rows"
        ));
    }
    if positive.missing_rows != 0 || positive.duplicate_rows != 0 {
        incomplete.invalid_positive_evidence.push(format!(
            "{prefix}.rows: missing={} duplicate={} rows are not closure evidence",
            positive.missing_rows, positive.duplicate_rows
        ));
    }
    positive.archive.validate(
        &format!("{prefix}.archive"),
        &mut incomplete.invalid_archive_digests,
    );
    positive.review.validate(
        &format!("{prefix}.review"),
        &mut incomplete.invalid_archive_digests,
        &mut incomplete.invalid_reviews,
    );
    for (name, value) in [
        ("owning-task-bundle", positive.owning_task_bundle_sha256),
        ("owning-task-report", positive.owning_task_report_sha256),
    ] {
        push_sha(
            &mut incomplete.invalid_archive_digests,
            format!("{prefix}.{name}"),
            value,
        );
    }
    validate_facts(&prefix, &positive.facts, incomplete);
    validate_details(spec, &positive.details, &prefix, incomplete);
    if let Some(task) = prerequisite(packet, spec.owning_task) {
        if task.artifact_sha256 != positive.owning_task_bundle_sha256
            || task.report_sha256 != positive.owning_task_report_sha256
        {
            incomplete.cross_binding_failures.push(format!(
                "{prefix}.owning-task-binding: artifact/report does not match task {}",
                spec.owning_task
            ));
        }
    }
}

fn validate_mutants(
    incomplete: &mut ClosureCheckpointIncomplete,
    index: usize,
    spec: &ClosureCaseSpec,
    mutants: &[ClosureMutantEvidence<'_>],
) {
    let prefix = format!("cases[{index}]");
    let mut seen = BTreeSet::new();
    for (mutant_index, mutant) in mutants.iter().enumerate() {
        let field = format!("{prefix}.mutants[{mutant_index}]");
        if !spec.mutant_cases.contains(&mutant.mutant_id) {
            incomplete.unknown_mutant_cases.push(format!(
                "{field}.mutant-id: unknown mutant {}",
                mutant.mutant_id
            ));
        }
        if !seen.insert(mutant.mutant_id) {
            incomplete.duplicate_mutant_cases.push(format!(
                "{field}.mutant-id: duplicate mutant {}",
                mutant.mutant_id
            ));
        }
        if !valid_selector(mutant.selector, MAX_TEXT_LEN)
            || !valid_bounded_text(mutant.expected_error, MAX_TEXT_LEN)
            || !valid_bounded_text(mutant.actual_error, MAX_TEXT_LEN)
        {
            incomplete
                .invalid_text_fields
                .push(format!("{field}: invalid selector or bounded error text"));
        }
        if !mutant.detected {
            incomplete.undetected_mutants.push(field.clone());
        }
        if mutant.actual_error != mutant.expected_error {
            incomplete.inexact_error_mutants.push(format!(
                "{field}: expected exact error {}, got {}",
                mutant.expected_error, mutant.actual_error
            ));
        }
        if mutant.actual_position != mutant.expected_position {
            incomplete.inexact_position_mutants.push(format!(
                "{field}: expected position {}, got {}",
                mutant.expected_position, mutant.actual_position
            ));
        }
        if mutant.durable_state_before_sha256 != mutant.durable_state_after_sha256 {
            incomplete.changed_refusal_state_mutants.push(field.clone());
        }
        for (name, value) in [
            ("state-before", mutant.durable_state_before_sha256),
            ("state-after", mutant.durable_state_after_sha256),
            ("artifact", mutant.artifact_sha256),
        ] {
            push_sha(
                &mut incomplete.invalid_archive_digests,
                format!("{field}.{name}"),
                value,
            );
        }
    }
    for required in spec.mutant_cases {
        if !seen.contains(required) {
            incomplete
                .missing_mutant_cases
                .push(format!("{prefix}.mutants[{required}]: missing"));
        }
    }
}

fn validate_platform_pair(
    incomplete: &mut ClosureCheckpointIncomplete,
    packet: &ClosureCheckpointPacket<'_>,
    left_id: &'static str,
    right_id: &'static str,
) {
    let Some(left) = packet
        .cases
        .iter()
        .find(|case| case.positive.case_id == left_id)
    else {
        return;
    };
    let Some(right) = packet
        .cases
        .iter()
        .find(|case| case.positive.case_id == right_id)
    else {
        return;
    };
    if left.positive.archive.artifact_sha256 == right.positive.archive.artifact_sha256
        || left.positive.archive.report_sha256 == right.positive.archive.report_sha256
    {
        incomplete.non_independent_platform_pairs.push(format!(
            "{left_id}/{right_id}: paired platform artifacts must be independently produced"
        ));
    }
}

/// Validates one closure checkpoint packet against exact externally supplied
/// freeze object IDs. The checker never infers evidence from artifact presence,
/// process success, content equality, or a later mutable reference.
pub fn evaluate_closure_checkpoint(
    expected_freeze: FreezeTree<'_>,
    packet: &ClosureCheckpointPacket<'_>,
) -> Result<ClosureCheckpointReport, ClosureCheckpointError> {
    let mut incomplete = ClosureCheckpointIncomplete::default();
    if packet.schema_version != CLOSURE_CHECKPOINT_SCHEMA {
        incomplete.wrong_schema_version = true;
    }
    if !valid_object_id(packet.freeze.commit) {
        incomplete
            .invalid_freeze_ids
            .push("freeze.commit".to_owned());
    }
    if !valid_object_id(packet.freeze.tree) {
        incomplete.invalid_freeze_ids.push("freeze.tree".to_owned());
    }
    if packet.freeze != expected_freeze {
        incomplete.wrong_freeze_binding = true;
    }
    push_sha(
        &mut incomplete.invalid_archive_digests,
        "packet.evidence-manifest".to_owned(),
        packet.evidence_manifest_sha256,
    );
    incomplete.invalid_inventory_rows.extend(inventory_errors());
    validate_prerequisites(packet, &mut incomplete);

    if packet.cases.len() > MAX_CLOSURE_ROWS {
        incomplete
            .invalid_positive_evidence
            .push("cases: row bound exceeded".to_owned());
    }
    let mut seen_cases = BTreeSet::new();
    for (index, case) in packet.cases.iter().enumerate() {
        let case_id = case.positive.case_id;
        let Some(spec) = case_spec(case_id) else {
            incomplete
                .unknown_cases
                .push(format!("cases[{index}]: {case_id}"));
            continue;
        };
        if !seen_cases.insert(case_id) {
            incomplete
                .duplicate_cases
                .push(format!("cases[{index}]: {case_id}"));
        }
        validate_positive(packet, &mut incomplete, index, spec, &case.positive);
        validate_mutants(&mut incomplete, index, spec, &case.mutants);
    }
    for spec in CLOSURE_CASES {
        if !seen_cases.contains(spec.case_id) {
            incomplete
                .missing_cases
                .push(format!("cases[{}]: missing", spec.case_id));
        }
        if let Some(pair) = spec.paired_case {
            if spec.case_id < pair {
                validate_platform_pair(&mut incomplete, packet, spec.case_id, pair);
            }
        }
    }

    incomplete.normalize();
    if incomplete.any() {
        return Err(ClosureCheckpointError::Incomplete(Box::new(incomplete)));
    }

    let mut mutant_cases = 0usize;
    let mut measurement_outcome = MeasurementOutcome::NotApplicable;
    let mut m5_pass_fail_outcome = MeasurementOutcome::NotApplicable;
    let mut independent_verifier_status = IndependentVerifierStatus::Incomplete;
    let mut public_release_signoffs = 0u64;
    let mut open_unresolved_items = 0u64;
    let mut refused_unresolved_items = 0u64;
    for case in &packet.cases {
        mutant_cases = mutant_cases.saturating_add(case.mutants.len());
        match case.positive.details {
            ClosureOutcomeDetails::Measurement { outcome, .. }
                if case.positive.case_id == "measurement-checkpoint-archive" =>
            {
                measurement_outcome = outcome;
            }
            ClosureOutcomeDetails::M5Handoff {
                pass_fail_outcome, ..
            } => {
                m5_pass_fail_outcome = pass_fail_outcome;
            }
            ClosureOutcomeDetails::IndependentVerifier { status, .. } => {
                independent_verifier_status = status;
            }
            ClosureOutcomeDetails::PublicRelease {
                approved_signoffs, ..
            } => {
                public_release_signoffs = approved_signoffs;
            }
            ClosureOutcomeDetails::FinalRegister {
                open_items,
                refused_items,
                ..
            } => {
                open_unresolved_items = open_items;
                refused_unresolved_items = refused_items;
            }
            _ => {}
        }
    }
    let requirements = CLOSURE_CASES
        .iter()
        .flat_map(|spec| spec.requirements.iter().copied())
        .collect::<BTreeSet<_>>()
        .len();
    Ok(ClosureCheckpointReport {
        schema: CLOSURE_CHECKPOINT_SCHEMA,
        prerequisite_tasks: REQUIRED_PREREQUISITE_TASKS.len(),
        closure_cases: CLOSURE_CASES.len(),
        mutant_cases,
        requirements,
        evidence_gate_hosts: CLOSURE_CASES
            .iter()
            .filter(|spec| spec.details_kind == ClosureDetailsKind::EvidenceGate)
            .count(),
        measurement_outcome,
        m5_pass_fail_outcome,
        independent_verifier_status,
        public_release_signoffs,
        open_unresolved_items,
        refused_unresolved_items,
    })
}
