//! Verifier and admission checkpoint evidence gate (task 2.100).
//!
//! The wave-2 verifier and admission predicates are implemented by their own
//! sans-I/O modules.  This checkpoint does not reimplement those decoders or
//! predicates.  It is the evidence-only composition gate for the exact freeze
//! tree: immutable positive evidence and intended-mutant outcomes must close a
//! canonical inventory for exact pre-state replay, certificate lifecycle,
//! deterministic merge, policy/hold/recovery predicates, and proof-role
//! composition.
//!
//! The gate is deliberately conservative about what a row means.  A positive
//! row must name a nonempty exact execution selector, be bound to Linux runner
//! evidence, have at least one executed assertion, and carry the digest of an
//! immutable transcript.  Every canonical intended mutant must be detected at
//! the same error and logical position expected by its test oracle, and the
//! before/after durable-refusal state digests recorded in the immutable
//! evidence must be equal.  Missing evidence is never success; unknown,
//! duplicate, hollow, wrong-tree, changed-state or inexact mutant evidence is a
//! refusal.
//!
//! Merge replay, exact merge, DAG-base and conflict-resolution cases also carry
//! a paired Linux/Windows output comparison.  The comparison requires distinct
//! host transcript artifacts and identical output digests, so copying one
//! host's artifact cannot satisfy the cross-platform requirement.

use std::collections::BTreeSet;
use std::fmt;

use crate::evidence_gate::FreezeTree;
use crate::validation;

/// Schema/version identifier for a complete verifier/admission checkpoint packet.
pub const PACKET_SCHEMA_VERSION: &str = "m4-verifier-admission-packet/v1";
/// Schema/version identifier for the compiled canonical case inventory.
pub const INVENTORY_SCHEMA_VERSION: &str = "m4-verifier-admission-inventory/v1";
/// The only accepted exact comparator result for positive and mutant rows.
pub const EXACT_PASS: &str = "exact-pass";

/// Requirement identifiers explicitly owned by checkpoint 2.100.
pub const CHECKPOINT_REQUIREMENTS: &[&str] = &[
    "3.1", "3.2", "3.3", "3.4", "4.1", "4.2", "4.3", "4.4", "4.5", "4.6", "5.1", "5.2", "5.3",
    "5.4", "5.5", "6.1", "6.2", "6.3", "6.4", "6.5", "8.1", "8.2", "8.3", "8.4", "8.5", "10.1",
    "10.2", "10.3", "10.4", "10.5",
];

/// Capability families named by the checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CheckpointCapability {
    /// Exact identity, suffix, merge and root-transition pre-state replay.
    ExactPrestateReplay,
    /// Certificate admission, activation, revocation and strict-key lifecycle.
    CertificateLifecycle,
    /// Deterministic DAG, tree merge, conflict and replay behavior.
    DeterministicMerge,
    /// Policy, hold, quarantine, stop, approval and recovery predicates.
    PolicyHoldRecovery,
    /// Proof-section role validation and composition/checkpoint binding.
    ProofRoleComposition,
}

impl CheckpointCapability {
    /// Stable machine-readable capability identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::ExactPrestateReplay => "exact-prestate-replay",
            Self::CertificateLifecycle => "certificate-lifecycle",
            Self::DeterministicMerge => "deterministic-merge",
            Self::PolicyHoldRecovery => "policy-hold-recovery",
            Self::ProofRoleComposition => "proof-role-composition",
        }
    }

    /// All required capability families in deterministic order.
    pub const fn all() -> [Self; 5] {
        [
            Self::ExactPrestateReplay,
            Self::CertificateLifecycle,
            Self::DeterministicMerge,
            Self::PolicyHoldRecovery,
            Self::ProofRoleComposition,
        ]
    }
}

/// Host that produced one immutable execution artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidencePlatform {
    /// Linux runner evidence.  Checkpoint rows are required to carry Linux
    /// execution because the checkpoint itself is not Windows-only.
    Linux,
    /// Windows runner evidence.  Windows output is represented in the paired
    /// cross-platform comparison rather than substituting for Linux evidence.
    Windows,
}

impl EvidencePlatform {
    /// Stable machine-readable platform identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

/// One canonical positive/mutant evidence case in the checkpoint inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointCaseSpec {
    /// Stable case identifier, unique across the checkpoint inventory.
    pub case_id: &'static str,
    /// Capability family to which this case belongs.
    pub capability: CheckpointCapability,
    /// Checkpoint requirement identifiers this case is allowed to close.
    pub requirements: &'static [&'static str],
    /// AT evidence identifiers this case is allowed to claim.
    pub evidence: &'static [&'static str],
    /// Required intended-mutant case identifiers scoped to this case.
    pub mutant_cases: &'static [&'static str],
    /// Whether the case requires paired Linux/Windows deterministic output evidence.
    pub requires_cross_platform_comparison: bool,
}

/// Canonical checkpoint case inventory.
///
/// The cases intentionally describe semantic evidence obligations, not simply
/// Rust module names.  One or several executable tests may be archived under a
/// case transcript, but unknown cases cannot widen the checkpoint and a missing
/// canonical case cannot be replaced by unrelated passing tests.
pub const CHECKPOINT_CASES: &[CheckpointCaseSpec] = &[
    CheckpointCaseSpec {
        case_id: "identity-prestate-replay",
        capability: CheckpointCapability::ExactPrestateReplay,
        requirements: &["4.2", "4.3", "4.4"],
        evidence: &["AT-01", "AT-02", "AT-21"],
        mutant_cases: &[
            "withheld-delta-yields-incomplete",
            "adjacent-anchor-mismatch-exact-position",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "journal-suffix-preimage-replay",
        capability: CheckpointCapability::ExactPrestateReplay,
        requirements: &["4.2", "4.3"],
        evidence: &["AT-02", "AT-14"],
        mutant_cases: &[
            "withheld-middle-row-yields-incomplete",
            "wrong-position-policy-or-key-refused",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "merge-tier2-exact-replay",
        capability: CheckpointCapability::ExactPrestateReplay,
        requirements: &["8.4"],
        evidence: &["AT-08", "AT-C16"],
        mutant_cases: &[
            "supplied-tree-equality-insufficient",
            "first-failing-position-mismatch",
        ],
        requires_cross_platform_comparison: true,
    },
    CheckpointCaseSpec {
        case_id: "root-activation-prestate-replay",
        capability: CheckpointCapability::ExactPrestateReplay,
        requirements: &["6.1", "6.3"],
        evidence: &["AT-06", "AT-07"],
        mutant_cases: &["missing-predecessor-halts", "partial-cohort-switch-refused"],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "certificate-scope-profile-usage",
        capability: CheckpointCapability::CertificateLifecycle,
        requirements: &["3.1", "6.1", "6.4"],
        evidence: &["AT-04", "AT-06", "AT-08"],
        mutant_cases: &[
            "foreign-domain-same-key-refused",
            "wrong-usage-or-profile-refused",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "single-active-epoch-and-q-ledger",
        capability: CheckpointCapability::CertificateLifecycle,
        requirements: &["6.1", "6.2", "6.4"],
        evidence: &["AT-06", "AT-07", "AT-13"],
        mutant_cases: &["second-active-epoch-refused", "q-conflict-refused"],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "revoked-signer-refusal",
        capability: CheckpointCapability::CertificateLifecycle,
        requirements: &["6.1", "6.4", "6.5"],
        evidence: &["AT-06", "AT-07"],
        mutant_cases: &["revoked-signer-refused", "strict-backend-fallback-refused"],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "bootstrap-cold-chain",
        capability: CheckpointCapability::CertificateLifecycle,
        requirements: &["4.1", "6.1", "6.3"],
        evidence: &["AT-A-GEN", "AT-06"],
        mutant_cases: &[
            "substitute-domain-rejected",
            "missing-certificate-chain-incomplete",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "strict-certificate-independent-fixture",
        capability: CheckpointCapability::CertificateLifecycle,
        requirements: &["6.2", "6.4", "6.5"],
        evidence: &["AT-06", "AT-07", "AT-13"],
        mutant_cases: &[
            "fake-provider-output-rejected",
            "algorithm-fallback-rejected",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "dag-bases-exact",
        capability: CheckpointCapability::DeterministicMerge,
        requirements: &["8.2", "8.4"],
        evidence: &["AT-C16"],
        mutant_cases: &[
            "missing-dag-incomplete-not-empty",
            "nonmaximal-base-rejected",
        ],
        requires_cross_platform_comparison: true,
    },
    CheckpointCaseSpec {
        case_id: "exact-tree-merge-cross-platform",
        capability: CheckpointCapability::DeterministicMerge,
        requirements: &["8.1", "8.2", "8.3", "8.4"],
        evidence: &["AT-08", "AT-C16"],
        mutant_cases: &[
            "cross-platform-output-mismatch-detected",
            "normalization-or-mode-substitution-refused",
        ],
        requires_cross_platform_comparison: true,
    },
    CheckpointCaseSpec {
        case_id: "conflict-retention-and-resolution",
        capability: CheckpointCapability::DeterministicMerge,
        requirements: &["8.3", "8.5"],
        evidence: &["AT-08", "AT-C16"],
        mutant_cases: &["stale-resolution-refused", "cross-path-resolution-refused"],
        requires_cross_platform_comparison: true,
    },
    CheckpointCaseSpec {
        case_id: "hard-authorization-prior-policy",
        capability: CheckpointCapability::PolicyHoldRecovery,
        requirements: &["10.1", "10.2"],
        evidence: &["AT-14", "AT-15", "AT-16"],
        mutant_cases: &["proposer-authority-excluded", "unsupported-feature-denied"],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "hold-lifecycle-terminal-generation",
        capability: CheckpointCapability::PolicyHoldRecovery,
        requirements: &["10.3"],
        evidence: &["AT-C03", "AT-14", "AT-15"],
        mutant_cases: &[
            "second-terminal-transition-refused",
            "expired-release-never-accepts",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "quarantine-trigger-closure",
        capability: CheckpointCapability::PolicyHoldRecovery,
        requirements: &["10.2", "10.3", "10.4"],
        evidence: &["AT-C03", "AT-C09"],
        mutant_cases: &[
            "missing-required-evidence-holds",
            "candidate-inline-bypass-refused",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "legacy-fence-cutover",
        capability: CheckpointCapability::PolicyHoldRecovery,
        requirements: &["5.1"],
        evidence: &["AT-04", "AT-15"],
        mutant_cases: &[
            "legacy-write-after-cutover-refused",
            "missing-new-pop-or-grant-refused",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "lineage-stop-and-recovery",
        capability: CheckpointCapability::PolicyHoldRecovery,
        requirements: &["5.2", "5.3", "5.4"],
        evidence: &["AT-14", "AT-15", "AT-21"],
        mutant_cases: &[
            "duplicate-recovery-redemption-refused",
            "pending-signer-or-stale-generation-refused",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "approval-basis-human-attribution",
        capability: CheckpointCapability::PolicyHoldRecovery,
        requirements: &["5.5", "10.3"],
        evidence: &["AT-A-HUM"],
        mutant_cases: &[
            "signer-count-not-human-approval",
            "missing-protected-hold-evidence-refused",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "detector-policy-enforcement-binding",
        capability: CheckpointCapability::PolicyHoldRecovery,
        requirements: &["10.4", "10.5"],
        evidence: &["AT-C03", "AT-C09", "AT-14", "AT-15", "AT-A-HUM"],
        mutant_cases: &[
            "unqualified-detector-enforcement-refused",
            "missing-off-profile-refusal-evidence",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "manifest-subject-and-native-roles",
        capability: CheckpointCapability::ProofRoleComposition,
        requirements: &["4.3"],
        evidence: &["AT-01", "AT-08", "AT-18", "AT-C18"],
        mutant_cases: &[
            "artifact-as-land-refused",
            "cross-role-path-substitution-refused",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "cold-note-publication-strict-object-roles",
        capability: CheckpointCapability::ProofRoleComposition,
        requirements: &["4.1", "4.3", "6.1"],
        evidence: &["AT-02", "AT-06", "AT-18", "AT-C03", "AT-C18"],
        mutant_cases: &[
            "wrong-position-publication-leaf-refused",
            "raw-redacted-marker-substitution-refused",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "proof-composition-incomplete-never-green",
        capability: CheckpointCapability::ProofRoleComposition,
        requirements: &["4.3", "4.6"],
        evidence: &["AT-01", "AT-06", "AT-18", "AT-21"],
        mutant_cases: &[
            "missing-section-incomplete",
            "mixed-subject-evidence-refused",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "checkpoint-cold-warm-exact-binding",
        capability: CheckpointCapability::ProofRoleComposition,
        requirements: &["4.6"],
        evidence: &["AT-C18", "AT-18"],
        mutant_cases: &["server-cache-not-trust-root", "budget-overflow-incomplete"],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "locator-object-scope-binding",
        capability: CheckpointCapability::ProofRoleComposition,
        requirements: &["3.1", "3.2", "3.3", "3.4"],
        evidence: &[
            "AT-04", "AT-C04", "AT-C11", "AT-C14", "AT-C18", "AT-13", "AT-C10",
        ],
        mutant_cases: &[
            "foreign-locator-or-path-escape-refused",
            "object-registry-substitution-refused",
        ],
        requires_cross_platform_comparison: false,
    },
    CheckpointCaseSpec {
        case_id: "delivery-checkpoint-monotonicity",
        capability: CheckpointCapability::ProofRoleComposition,
        requirements: &["4.5", "4.6"],
        evidence: &["AT-08", "AT-C08"],
        mutant_cases: &[
            "rollback-or-reused-position-refused",
            "unbound-status-success-refused",
        ],
        requires_cross_platform_comparison: false,
    },
];

/// Returns the canonical checkpoint case inventory.
pub fn verifier_admission_case_inventory() -> &'static [CheckpointCaseSpec] {
    CHECKPOINT_CASES
}

/// Positive execution evidence for one canonical case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PositiveEvidence<'a> {
    /// Exact test or execution selector archived by the runner.
    pub selector: &'a str,
    /// Host on which the execution evidence was produced.
    pub platform: EvidencePlatform,
    /// Runner comparator result; must be exactly `exact-pass`.
    pub comparison: &'a str,
    /// Number of executed positive assertions; zero is hollow evidence.
    pub assertions: usize,
    /// SHA-256 hex digest of the immutable raw transcript.
    pub artifact_sha256: &'a str,
}

/// Intended-mutant outcome evidence for one canonical mutant case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutantEvidence<'a> {
    /// Inventory-scoped mutant case identifier.
    pub mutant_id: &'a str,
    /// Exact test or execution selector archived by the runner.
    pub selector: &'a str,
    /// Host on which the execution evidence was produced.
    pub platform: EvidencePlatform,
    /// Whether the intended mutant was detected by the expected refusal/failure.
    pub detected: bool,
    /// Expected exact error token or stable error encoding.
    pub expected_error: &'a str,
    /// Actual exact error token or stable error encoding.
    pub actual_error: &'a str,
    /// Expected logical/wire position recorded by the test oracle.
    pub expected_position: u64,
    /// Actual logical/wire position recorded by the test oracle.
    pub actual_position: u64,
    /// SHA-256 hex digest of durable refusal state before the mutation attempt.
    pub durable_state_before_sha256: &'a str,
    /// SHA-256 hex digest of durable refusal state after the mutation attempt.
    pub durable_state_after_sha256: &'a str,
    /// SHA-256 hex digest of the immutable raw mutant transcript.
    pub artifact_sha256: &'a str,
}

/// Paired Linux/Windows deterministic output evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrossPlatformComparison<'a> {
    /// SHA-256 hex digest of the immutable Linux execution transcript.
    pub linux_artifact_sha256: &'a str,
    /// SHA-256 hex digest of the immutable Windows execution transcript.
    pub windows_artifact_sha256: &'a str,
    /// SHA-256 hex digest of the canonical Linux output tree/model bytes.
    pub linux_output_sha256: &'a str,
    /// SHA-256 hex digest of the canonical Windows output tree/model bytes.
    pub windows_output_sha256: &'a str,
    /// Runner comparator result; must be exactly `exact-pass`.
    pub comparison: &'a str,
}

/// Evidence rows submitted for one canonical case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointCaseEvidence<'a> {
    /// Canonical case identifier.
    pub case_id: &'a str,
    /// Positive execution evidence.
    pub positive: PositiveEvidence<'a>,
    /// Intended-mutant outcomes.  Every canonical mutant for the case must be
    /// present exactly once and unknown mutants are refused.
    pub mutants: &'a [MutantEvidence<'a>],
    /// Paired Linux/Windows deterministic output evidence when required by the
    /// canonical case.  Supplying it for any other case is also a refusal.
    pub cross_platform_comparison: Option<CrossPlatformComparison<'a>>,
}

/// Complete machine-readable input to the checkpoint gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifierAdmissionPacket<'a> {
    /// Packet schema version.
    pub schema_version: &'a str,
    /// Compiled inventory schema version.
    pub inventory_schema_version: &'a str,
    /// Exact freeze the packet claims to cover.
    pub freeze: FreezeTree<'a>,
    /// One row for every canonical evidence case.
    pub cases: &'a [CheckpointCaseEvidence<'a>],
}

/// Classified ways checkpoint evidence fails closed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifierAdmissionIncomplete {
    /// Unsupported packet or inventory schema version.
    pub wrong_schema_version: bool,
    /// The compiled inventory itself is malformed or does not cover the checkpoint requirements.
    pub invalid_inventory_rows: Vec<String>,
    /// Malformed freeze object IDs.
    pub invalid_freeze_ids: Vec<String>,
    /// Packet freeze differs from the externally supplied exact freeze.
    pub wrong_freeze_binding: bool,
    /// Case rows not present in the canonical inventory.
    pub unknown_cases: Vec<String>,
    /// Canonical case rows absent from the packet.
    pub missing_cases: Vec<String>,
    /// Case rows supplied more than once.
    pub duplicate_cases: Vec<String>,
    /// Positive rows with wrong comparator, zero assertions or otherwise hollow evidence.
    pub invalid_positive_evidence: Vec<String>,
    /// Evidence rows not produced by the required Linux execution lane.
    pub wrong_platform: Vec<String>,
    /// Missing or malformed selectors, error tokens or other bounded text fields.
    pub invalid_text_fields: Vec<String>,
    /// Missing or malformed immutable artifact/output/state digests.
    pub invalid_artifact_digests: Vec<String>,
    /// Required intended-mutant cases absent from a case row.
    pub missing_mutant_cases: Vec<String>,
    /// Mutant rows not present in the canonical inventory.
    pub unknown_mutant_cases: Vec<String>,
    /// Mutant rows supplied more than once within a case.
    pub duplicate_mutant_cases: Vec<String>,
    /// Intended mutants not detected.
    pub undetected_mutants: Vec<String>,
    /// Actual error differs from the expected exact error.
    pub inexact_error_mutants: Vec<String>,
    /// Actual position differs from the expected exact position.
    pub inexact_position_mutants: Vec<String>,
    /// Durable refusal state changed during a refused mutation.
    pub changed_refusal_state_mutants: Vec<String>,
    /// Required Linux/Windows comparison absent.
    pub missing_cross_platform_comparisons: Vec<String>,
    /// Linux/Windows comparison supplied for a case that does not require it.
    pub unexpected_cross_platform_comparisons: Vec<String>,
    /// Comparison rows with wrong comparator, malformed digests or non-independent artifacts.
    pub invalid_cross_platform_comparisons: Vec<String>,
    /// Linux and Windows output digests differ.
    pub cross_platform_output_mismatches: Vec<String>,
}

impl VerifierAdmissionIncomplete {
    fn any(&self) -> bool {
        self.wrong_schema_version
            || self.wrong_freeze_binding
            || !self.invalid_inventory_rows.is_empty()
            || !self.invalid_freeze_ids.is_empty()
            || !self.unknown_cases.is_empty()
            || !self.missing_cases.is_empty()
            || !self.duplicate_cases.is_empty()
            || !self.invalid_positive_evidence.is_empty()
            || !self.wrong_platform.is_empty()
            || !self.invalid_text_fields.is_empty()
            || !self.invalid_artifact_digests.is_empty()
            || !self.missing_mutant_cases.is_empty()
            || !self.unknown_mutant_cases.is_empty()
            || !self.duplicate_mutant_cases.is_empty()
            || !self.undetected_mutants.is_empty()
            || !self.inexact_error_mutants.is_empty()
            || !self.inexact_position_mutants.is_empty()
            || !self.changed_refusal_state_mutants.is_empty()
            || !self.missing_cross_platform_comparisons.is_empty()
            || !self.unexpected_cross_platform_comparisons.is_empty()
            || !self.invalid_cross_platform_comparisons.is_empty()
            || !self.cross_platform_output_mismatches.is_empty()
    }
}

/// Error returned when the checkpoint gate refuses evidence closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifierAdmissionCheckpointError {
    /// Evidence is incomplete, mutable, wrong-tree, hollow, inexact or inconsistent.
    Incomplete(Box<VerifierAdmissionIncomplete>),
}

impl fmt::Display for VerifierAdmissionCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(report) => write!(
                f,
                "ERR_VERIFIER_ADMISSION_CHECKPOINT_INCOMPLETE missing_cases={} unknown_cases={} duplicate_cases={} missing_mutants={} undetected_mutants={} inexact_errors={} inexact_positions={} changed_refusal_states={} wrong_freeze={} missing_cross_platform={} output_mismatches={} wrong_schema={}",
                report.missing_cases.len(),
                report.unknown_cases.len(),
                report.duplicate_cases.len(),
                report.missing_mutant_cases.len(),
                report.undetected_mutants.len(),
                report.inexact_error_mutants.len(),
                report.inexact_position_mutants.len(),
                report.changed_refusal_state_mutants.len(),
                report.wrong_freeze_binding,
                report.missing_cross_platform_comparisons.len(),
                report.cross_platform_output_mismatches.len(),
                report.wrong_schema_version
            ),
        }
    }
}
impl std::error::Error for VerifierAdmissionCheckpointError {}

/// Counts for an accepted verifier/admission checkpoint packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifierAdmissionVerification {
    /// Number of capability families closed.
    pub capabilities: usize,
    /// Number of canonical positive cases closed.
    pub positive_cases: usize,
    /// Number of detected canonical intended mutants.
    pub mutant_cases: usize,
    /// Number of distinct checkpoint requirements covered by the inventory.
    pub requirements: usize,
    /// Number of distinct AT evidence identifiers covered by the inventory.
    pub evidence_ids: usize,
    /// Number of exact Linux/Windows deterministic output comparisons.
    pub cross_platform_comparisons: usize,
}

fn valid_case_id(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 128
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn valid_selector(text: &str) -> bool {
    !text.is_empty() && text.len() <= 512 && text.bytes().all(|b| (33..=126).contains(&b))
}
fn valid_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 512
        && text.is_ascii()
        && text.bytes().all(|b| (32..=126).contains(&b))
}
fn requirement_id(text: &str) -> bool {
    let Some((major, minor)) = text.split_once('.') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().all(|b| b.is_ascii_digit())
}
fn evidence_id(text: &str) -> bool {
    text.starts_with("AT-")
        && text.len() > 3
        && text.len() <= 16
        && text[3..]
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
}
fn prefixed(case: &str, kind: &str, id: &str) -> String {
    format!("{case}:{kind}:{id}")
}
fn case_spec(case_id: &str) -> Option<&'static CheckpointCaseSpec> {
    CHECKPOINT_CASES.iter().find(|spec| spec.case_id == case_id)
}

fn validate_inventory(report: &mut VerifierAdmissionIncomplete) {
    if CHECKPOINT_CASES.is_empty() {
        report
            .invalid_inventory_rows
            .push("inventory:empty".to_owned());
    }
    let mut cases = BTreeSet::new();
    let mut capabilities = BTreeSet::new();
    let mut requirements = BTreeSet::new();
    for spec in CHECKPOINT_CASES {
        if !valid_case_id(spec.case_id) || !cases.insert(spec.case_id) {
            report
                .invalid_inventory_rows
                .push(prefixed("inventory", "case", spec.case_id));
        }
        capabilities.insert(spec.capability);
        if spec.requirements.is_empty() || spec.evidence.is_empty() || spec.mutant_cases.is_empty()
        {
            report.invalid_inventory_rows.push(prefixed(
                spec.case_id,
                "inventory",
                "empty-binding",
            ));
        }
        let mut mutants = BTreeSet::new();
        for mutant in spec.mutant_cases {
            if !valid_case_id(mutant) || !mutants.insert(mutant) {
                report.invalid_inventory_rows.push(prefixed(
                    spec.case_id,
                    "mutant-inventory",
                    mutant,
                ));
            }
        }
        for requirement in spec.requirements {
            if !requirement_id(requirement) {
                report.invalid_inventory_rows.push(prefixed(
                    spec.case_id,
                    "requirement-inventory",
                    requirement,
                ));
            }
            requirements.insert(*requirement);
        }
        for evidence in spec.evidence {
            if !evidence_id(evidence) {
                report.invalid_inventory_rows.push(prefixed(
                    spec.case_id,
                    "evidence-inventory",
                    evidence,
                ));
            }
        }
    }
    for capability in CheckpointCapability::all() {
        if !capabilities.contains(&capability) {
            report.invalid_inventory_rows.push(prefixed(
                "inventory",
                "missing-capability",
                capability.id(),
            ));
        }
    }
    for requirement in CHECKPOINT_REQUIREMENTS {
        if !requirements.contains(requirement) {
            report.invalid_inventory_rows.push(prefixed(
                "inventory",
                "missing-requirement",
                requirement,
            ));
        }
    }
}

fn validate_freeze(
    report: &mut VerifierAdmissionIncomplete,
    expected: FreezeTree<'_>,
    actual: FreezeTree<'_>,
) {
    for (label, value) in [("commit", actual.commit), ("tree", actual.tree)] {
        if !validation::valid_object_id(value) {
            report
                .invalid_freeze_ids
                .push(format!("packet.{label}:{value}"));
        }
    }
    if actual != expected {
        report.wrong_freeze_binding = true;
    }
}

fn validate_positive(
    report: &mut VerifierAdmissionIncomplete,
    case_id: &str,
    positive: PositiveEvidence<'_>,
) {
    if positive.platform != EvidencePlatform::Linux {
        report.wrong_platform.push(prefixed(
            case_id,
            "positive-platform",
            positive.platform.id(),
        ));
    }
    if positive.comparison != EXACT_PASS || positive.assertions == 0 {
        report
            .invalid_positive_evidence
            .push(prefixed(case_id, "positive", positive.selector));
    }
    if !valid_selector(positive.selector) {
        report
            .invalid_text_fields
            .push(prefixed(case_id, "positive-selector", positive.selector));
    }
    if !validation::valid_sha256(positive.artifact_sha256) {
        report.invalid_artifact_digests.push(prefixed(
            case_id,
            "positive-artifact",
            positive.artifact_sha256,
        ));
    }
}

fn validate_mutant(
    report: &mut VerifierAdmissionIncomplete,
    case_id: &str,
    mutant: &MutantEvidence<'_>,
) {
    let id = prefixed(case_id, "mutant", mutant.mutant_id);
    if mutant.platform != EvidencePlatform::Linux {
        report
            .wrong_platform
            .push(prefixed(case_id, "mutant-platform", mutant.platform.id()));
    }
    if !mutant.detected {
        report.undetected_mutants.push(id.clone());
    }
    if mutant.expected_error != mutant.actual_error {
        report.inexact_error_mutants.push(id.clone());
    }
    if mutant.expected_position != mutant.actual_position {
        report.inexact_position_mutants.push(id.clone());
    }
    if mutant.durable_state_before_sha256 != mutant.durable_state_after_sha256 {
        report.changed_refusal_state_mutants.push(id.clone());
    }
    if !valid_selector(mutant.selector) {
        report
            .invalid_text_fields
            .push(prefixed(case_id, "mutant-selector", mutant.selector));
    }
    if !valid_text(mutant.expected_error) {
        report
            .invalid_text_fields
            .push(prefixed(case_id, "expected-error", mutant.expected_error));
    }
    if !valid_text(mutant.actual_error) {
        report
            .invalid_text_fields
            .push(prefixed(case_id, "actual-error", mutant.actual_error));
    }
    for (label, digest) in [
        ("state-before", mutant.durable_state_before_sha256),
        ("state-after", mutant.durable_state_after_sha256),
        ("mutant-artifact", mutant.artifact_sha256),
    ] {
        if !validation::valid_sha256(digest) {
            report
                .invalid_artifact_digests
                .push(prefixed(case_id, label, digest));
        }
    }
}

fn validate_cross_platform(
    report: &mut VerifierAdmissionIncomplete,
    case_id: &str,
    comparison: CrossPlatformComparison<'_>,
) {
    for (label, digest) in [
        ("linux-artifact", comparison.linux_artifact_sha256),
        ("windows-artifact", comparison.windows_artifact_sha256),
        ("linux-output", comparison.linux_output_sha256),
        ("windows-output", comparison.windows_output_sha256),
    ] {
        if !validation::valid_sha256(digest) {
            report
                .invalid_artifact_digests
                .push(prefixed(case_id, label, digest));
        }
    }
    if comparison.comparison != EXACT_PASS
        || comparison.linux_artifact_sha256 == comparison.windows_artifact_sha256
    {
        report.invalid_cross_platform_comparisons.push(prefixed(
            case_id,
            "comparison",
            comparison.comparison,
        ));
    }
    if comparison.linux_output_sha256 != comparison.windows_output_sha256 {
        report
            .cross_platform_output_mismatches
            .push(prefixed(case_id, "output", "linux-windows"));
    }
}

/// Evaluate a verifier/admission checkpoint packet against the exact freeze identity.
pub fn evaluate_verifier_admission_checkpoint(
    freeze: FreezeTree<'_>,
    packet: &VerifierAdmissionPacket<'_>,
) -> Result<VerifierAdmissionVerification, VerifierAdmissionCheckpointError> {
    let mut report = VerifierAdmissionIncomplete::default();
    if packet.schema_version != PACKET_SCHEMA_VERSION
        || packet.inventory_schema_version != INVENTORY_SCHEMA_VERSION
    {
        report.wrong_schema_version = true;
    }
    validate_inventory(&mut report);
    validate_freeze(&mut report, freeze, packet.freeze);

    let mut seen_cases = BTreeSet::new();
    for row in packet.cases {
        let Some(spec) = case_spec(row.case_id) else {
            report.unknown_cases.push(row.case_id.to_owned());
            continue;
        };
        if !seen_cases.insert(spec.case_id) {
            report.duplicate_cases.push(spec.case_id.to_owned());
        }
        validate_positive(&mut report, spec.case_id, row.positive);

        let mut seen_mutants = BTreeSet::new();
        for mutant in row.mutants {
            if !spec.mutant_cases.contains(&mutant.mutant_id) {
                report.unknown_mutant_cases.push(prefixed(
                    spec.case_id,
                    "mutant",
                    mutant.mutant_id,
                ));
            }
            if !seen_mutants.insert(mutant.mutant_id) {
                report.duplicate_mutant_cases.push(prefixed(
                    spec.case_id,
                    "mutant",
                    mutant.mutant_id,
                ));
            }
            validate_mutant(&mut report, spec.case_id, mutant);
        }
        for required in spec.mutant_cases {
            if !seen_mutants.contains(required) {
                report
                    .missing_mutant_cases
                    .push(prefixed(spec.case_id, "mutant", required));
            }
        }

        match (
            spec.requires_cross_platform_comparison,
            row.cross_platform_comparison,
        ) {
            (true, Some(comparison)) => {
                validate_cross_platform(&mut report, spec.case_id, comparison);
            }
            (true, None) => report
                .missing_cross_platform_comparisons
                .push(spec.case_id.to_owned()),
            (false, Some(_)) => report
                .unexpected_cross_platform_comparisons
                .push(spec.case_id.to_owned()),
            (false, None) => {}
        }
    }
    for spec in CHECKPOINT_CASES {
        if !seen_cases.contains(spec.case_id) {
            report.missing_cases.push(spec.case_id.to_owned());
        }
    }

    if report.any() {
        return Err(VerifierAdmissionCheckpointError::Incomplete(Box::new(
            report,
        )));
    }

    let mut requirements = BTreeSet::new();
    let mut evidence = BTreeSet::new();
    let mut capabilities = BTreeSet::new();
    let mut mutants = 0usize;
    let mut comparisons = 0usize;
    for spec in CHECKPOINT_CASES {
        capabilities.insert(spec.capability);
        requirements.extend(spec.requirements.iter().copied());
        evidence.extend(spec.evidence.iter().copied());
        mutants = mutants.saturating_add(spec.mutant_cases.len());
        if spec.requires_cross_platform_comparison {
            comparisons = comparisons.saturating_add(1);
        }
    }
    Ok(VerifierAdmissionVerification {
        capabilities: capabilities.len(),
        positive_cases: CHECKPOINT_CASES.len(),
        mutant_cases: mutants,
        requirements: requirements.len(),
        evidence_ids: evidence.len(),
        cross_platform_comparisons: comparisons,
    })
}
