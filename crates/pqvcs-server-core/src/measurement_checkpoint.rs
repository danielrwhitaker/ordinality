//! Measurement checkpoint composition (M4 task 7.100).
//!
//! This module is a closed, sans-I/O comparator over immutable measurement
//! evidence archives. It does not execute benchmarks, spawn detector or crash
//! helpers, read artifacts, infer provenance from content equality, or grant a
//! production performance/durability/detector profile. Host evidence must
//! already have been produced by the owning task lanes; this checkpoint checks
//! that DF-02/DF-06/DF-07 evidence, the Experiment 1 pass/fail table, the
//! Linux/Windows Experiment 2 matrix, Requirement 14.6 real-process history
//! evidence, and real-crash results are complete, exact-freeze bound, and
//! archived at immutable coordinates with exact hashes.
//!
//! Measurement failure can itself be valid evidence. The Experiment 1 target
//! table may explicitly report targets-not-all-passed; a failed target is not
//! silently redefined as a pass, and a missing row is never a pass.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use crate::checkpoint_validation::{push_sha, valid_bounded_text, valid_object_id, valid_selector};
use crate::evidence_gate::{FreezeTree, HostPlatform};
use crate::evidence_operations_checkpoint::EvidenceCoordinateKind;
use crate::m4_experiment2::{PassBarTarget, PassBarTargetResult, NH13_SPAN_NAMES};
use crate::real_crash_matrix::REAL_CRASH_TOTAL_ROWS;

/// Schema/version identifier for a complete measurement checkpoint packet.
pub const MEASUREMENT_CHECKPOINT_SCHEMA: &str = "m4-measurement-checkpoint/v1";
/// The only accepted exact comparator result for positive rows.
pub const EXACT_PASS: &str = "exact-pass";
/// Stable machine-readable checkpoint refusal code.
pub const ERR_MEASUREMENT_CHECKPOINT_INCOMPLETE: &str = "ERR_MEASUREMENT_CHECKPOINT_INCOMPLETE";
/// Exact prerequisite tasks composed by this checkpoint.
pub const REQUIRED_PREREQUISITE_TASKS: [&str; 6] = ["6.14", "7.1", "7.2", "7.3", "7.4", "7.5"];
/// Exact requirement rows represented by the canonical inventory.
pub const REQUIRED_REQUIREMENTS: [&str; 8] = [
    "14.6", "15.1", "15.2", "15.3", "15.4", "15.5", "15.6", "15.7",
];
/// Exact requirement-15.5 targets whose individual pass/fail rows must be explicit.
pub const REQUIRED_PASS_BAR_TARGETS: [PassBarTarget; 6] = [
    PassBarTarget::MedianLandUnderOneSecond,
    PassBarTarget::BytesPerSignedActionUncapped,
    PassBarTarget::SigningTimePublished,
    PassBarTarget::VerificationTimePublished,
    PassBarTarget::Tier1UnderTenPercent,
    PassBarTarget::Tier2OneDayUnderSixtySeconds,
];
/// Maximum number of case, prerequisite, or mutant rows accepted in a packet.
pub const MAX_CHECKPOINT_ROWS: usize = 256;
/// Maximum bounded text length accepted in checkpoint evidence.
pub const MAX_TEXT_LEN: usize = 256;

/// Immutable archive coordinate and exact hash binding for one evidence row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveBinding<'a> {
    /// SHA-256 of the complete immutable evidence artifact.
    pub artifact_sha256: &'a str,
    /// SHA-256 of the exact validated report or checker output.
    pub report_sha256: &'a str,
    /// Evidence-coordinate provenance kind. Measurement closure accepts only
    /// immutable-object or immutable repository commit/path coordinates.
    pub coordinate_kind: EvidenceCoordinateKind,
    /// Externally verified immutable-archive fact.
    pub immutable_coordinate_verified: bool,
    /// Whether provenance was inferred from content equality. This must be false.
    pub provenance_inferred_from_content: bool,
}

impl ArchiveBinding<'_> {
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
                "{prefix}.provenance: content equality must not establish measurement provenance"
            ));
        }
    }
}

/// One exact row classification within a canonical measurement case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RowPartition<'a> {
    /// Stable partition label.
    pub label: &'a str,
    /// Exact rows in this partition.
    pub rows: u64,
}

/// Archived outcome classification for evidence that may legitimately record
/// either success or failure. All outcomes are explicit; none implies a broader
/// production qualification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MeasurementOutcome {
    /// The outcome concept does not apply to this evidence row.
    NotApplicable,
    /// Every exact Experiment 1 target passed.
    TargetsPassed,
    /// At least one exact Experiment 1 target explicitly failed.
    TargetsNotAllPassed,
    /// Detector evidence permitted promotion for the exact subject.
    DetectorPromotionAllowed,
    /// Detector evidence left the exact subject shadow/advisory only.
    DetectorShadowAdvisoryOnly,
}

impl MeasurementOutcome {
    /// Stable machine-readable outcome label.
    pub const fn id(self) -> &'static str {
        match self {
            Self::NotApplicable => "not-applicable",
            Self::TargetsPassed => "targets-passed",
            Self::TargetsNotAllPassed => "targets-not-all-passed",
            Self::DetectorPromotionAllowed => "detector-promotion-allowed",
            Self::DetectorShadowAdvisoryOnly => "detector-shadow-advisory-only",
        }
    }
}

const OUTCOME_NOT_APPLICABLE: &[MeasurementOutcome] = &[MeasurementOutcome::NotApplicable];
const OUTCOME_EXPERIMENT1: &[MeasurementOutcome] = &[
    MeasurementOutcome::TargetsPassed,
    MeasurementOutcome::TargetsNotAllPassed,
];
const OUTCOME_DETECTOR: &[MeasurementOutcome] = &[
    MeasurementOutcome::DetectorPromotionAllowed,
    MeasurementOutcome::DetectorShadowAdvisoryOnly,
];

/// Canonical measurement checkpoint case metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasurementCaseSpec {
    /// Stable unique case identifier.
    pub case_id: &'static str,
    /// Requirement identifiers this case helps close.
    pub requirements: &'static [&'static str],
    /// Required host platform, if the case is platform-specific.
    pub platform: Option<HostPlatform>,
    /// Exact number of archived measurement/checker rows.
    pub rows_exact: u64,
    /// Required exact row partitions, or an empty slice when row classification
    /// is not fixed independently of the measurement outcome.
    pub required_partitions: &'static [(&'static str, u64)],
    /// Required canonical intended-mutant identifiers.
    pub mutant_cases: &'static [&'static str],
    /// Allowed explicit evidence outcomes.
    pub allowed_outcomes: &'static [MeasurementOutcome],
    /// Real storage/process/crash evidence is required rather than simulation.
    pub requires_real_environment: bool,
    /// Matched host/input/executable/dependency pins are required.
    pub requires_matched_inputs: bool,
    /// Original immutable artifacts must be preserved.
    pub requires_original_artifacts: bool,
    /// Exact span, overlap and censoring accounting is required.
    pub requires_span_accounting: bool,
    /// Optional canonical case whose artifact must be independently produced.
    pub paired_case: Option<&'static str>,
}

/// Canonical measurement checkpoint case inventory.
pub const MEASUREMENT_CASES: &[MeasurementCaseSpec] = &[
    MeasurementCaseSpec {
        case_id: "df02-linux-storage-matrix",
        requirements: &["15.1", "15.2", "15.3", "15.4"],
        platform: Some(HostPlatform::Linux),
        rows_exact: 14,
        required_partitions: &[
            ("hot-main/group-frames-1", 1),
            ("hot-main/group-frames-2", 1),
            ("hot-main/group-frames-4", 1),
            ("hot-main/group-frames-8", 1),
            ("hot-main/group-frames-16", 1),
            ("hot-main/group-frames-32", 1),
            ("hot-main/group-frames-64", 1),
            ("disjoint-writers/group-frames-1", 1),
            ("disjoint-writers/group-frames-2", 1),
            ("disjoint-writers/group-frames-4", 1),
            ("disjoint-writers/group-frames-8", 1),
            ("disjoint-writers/group-frames-16", 1),
            ("disjoint-writers/group-frames-32", 1),
            ("disjoint-writers/group-frames-64", 1),
        ],
        mutant_cases: &["simulated-storage-substituted", "missing-nh13-span-row"],
        allowed_outcomes: OUTCOME_NOT_APPLICABLE,
        requires_real_environment: true,
        requires_matched_inputs: false,
        requires_original_artifacts: false,
        requires_span_accounting: true,
        paired_case: None,
    },
    MeasurementCaseSpec {
        case_id: "experiment1-rerun-matrix",
        requirements: &["15.1", "15.2", "15.3", "15.4", "15.6"],
        platform: Some(HostPlatform::Linux),
        rows_exact: 48,
        required_partitions: &[
            ("composite/writers-1/bytes-500", 1),
            ("composite/writers-1/bytes-2048", 1),
            ("composite/writers-1/bytes-10240", 1),
            ("composite/writers-1/bytes-51200", 1),
            ("composite/writers-16/bytes-500", 1),
            ("composite/writers-16/bytes-2048", 1),
            ("composite/writers-16/bytes-10240", 1),
            ("composite/writers-16/bytes-51200", 1),
            ("composite/writers-128/bytes-500", 1),
            ("composite/writers-128/bytes-2048", 1),
            ("composite/writers-128/bytes-10240", 1),
            ("composite/writers-128/bytes-51200", 1),
            ("composite/writers-1024/bytes-500", 1),
            ("composite/writers-1024/bytes-2048", 1),
            ("composite/writers-1024/bytes-10240", 1),
            ("composite/writers-1024/bytes-51200", 1),
            ("ml-dsa-87/writers-1/bytes-500", 1),
            ("ml-dsa-87/writers-1/bytes-2048", 1),
            ("ml-dsa-87/writers-1/bytes-10240", 1),
            ("ml-dsa-87/writers-1/bytes-51200", 1),
            ("ml-dsa-87/writers-16/bytes-500", 1),
            ("ml-dsa-87/writers-16/bytes-2048", 1),
            ("ml-dsa-87/writers-16/bytes-10240", 1),
            ("ml-dsa-87/writers-16/bytes-51200", 1),
            ("ml-dsa-87/writers-128/bytes-500", 1),
            ("ml-dsa-87/writers-128/bytes-2048", 1),
            ("ml-dsa-87/writers-128/bytes-10240", 1),
            ("ml-dsa-87/writers-128/bytes-51200", 1),
            ("ml-dsa-87/writers-1024/bytes-500", 1),
            ("ml-dsa-87/writers-1024/bytes-2048", 1),
            ("ml-dsa-87/writers-1024/bytes-10240", 1),
            ("ml-dsa-87/writers-1024/bytes-51200", 1),
            ("ecdsa-p384-reference/writers-1/bytes-500", 1),
            ("ecdsa-p384-reference/writers-1/bytes-2048", 1),
            ("ecdsa-p384-reference/writers-1/bytes-10240", 1),
            ("ecdsa-p384-reference/writers-1/bytes-51200", 1),
            ("ecdsa-p384-reference/writers-16/bytes-500", 1),
            ("ecdsa-p384-reference/writers-16/bytes-2048", 1),
            ("ecdsa-p384-reference/writers-16/bytes-10240", 1),
            ("ecdsa-p384-reference/writers-16/bytes-51200", 1),
            ("ecdsa-p384-reference/writers-128/bytes-500", 1),
            ("ecdsa-p384-reference/writers-128/bytes-2048", 1),
            ("ecdsa-p384-reference/writers-128/bytes-10240", 1),
            ("ecdsa-p384-reference/writers-128/bytes-51200", 1),
            ("ecdsa-p384-reference/writers-1024/bytes-500", 1),
            ("ecdsa-p384-reference/writers-1024/bytes-2048", 1),
            ("ecdsa-p384-reference/writers-1024/bytes-10240", 1),
            ("ecdsa-p384-reference/writers-1024/bytes-51200", 1),
        ],
        mutant_cases: &["missing-matrix-row-not-pass", "unmatched-rerun-substituted"],
        allowed_outcomes: OUTCOME_NOT_APPLICABLE,
        requires_real_environment: true,
        requires_matched_inputs: true,
        requires_original_artifacts: true,
        requires_span_accounting: true,
        paired_case: None,
    },
    MeasurementCaseSpec {
        case_id: "experiment1-pass-fail-table",
        requirements: &["15.5", "15.7"],
        platform: Some(HostPlatform::Linux),
        rows_exact: 6,
        required_partitions: &[
            ("median-land-under-one-second", 1),
            ("bytes-per-signed-action-uncapped", 1),
            ("signing-time-published", 1),
            ("verification-time-published", 1),
            ("tier1-under-ten-percent", 1),
            ("tier2-one-day-under-sixty-seconds", 1),
        ],
        mutant_cases: &[
            "missing-target-row-not-pass",
            "failed-target-redefined-as-pass",
        ],
        allowed_outcomes: OUTCOME_EXPERIMENT1,
        requires_real_environment: true,
        requires_matched_inputs: true,
        requires_original_artifacts: true,
        requires_span_accounting: true,
        paired_case: None,
    },
    MeasurementCaseSpec {
        case_id: "experiment2-linux-matrix",
        requirements: &["15.1", "15.2", "15.3", "15.4", "15.6"],
        platform: Some(HostPlatform::Linux),
        rows_exact: 6,
        required_partitions: &[
            ("vscode/single-main-disjoint-paths", 1),
            ("vscode/single-main-conflicting-paths", 1),
            ("vscode/distinct-repositories", 1),
            ("jetbrains/single-main-disjoint-paths", 1),
            ("jetbrains/single-main-conflicting-paths", 1),
            ("jetbrains/distinct-repositories", 1),
        ],
        mutant_cases: &[
            "m3-local-evidence-substituted",
            "premature-success-accepted",
        ],
        allowed_outcomes: OUTCOME_NOT_APPLICABLE,
        requires_real_environment: true,
        requires_matched_inputs: false,
        requires_original_artifacts: false,
        requires_span_accounting: true,
        paired_case: Some("experiment2-windows-matrix"),
    },
    MeasurementCaseSpec {
        case_id: "experiment2-windows-matrix",
        requirements: &["15.1", "15.2", "15.3", "15.4", "15.6"],
        platform: Some(HostPlatform::Windows),
        rows_exact: 6,
        required_partitions: &[
            ("vscode/single-main-disjoint-paths", 1),
            ("vscode/single-main-conflicting-paths", 1),
            ("vscode/distinct-repositories", 1),
            ("jetbrains/single-main-disjoint-paths", 1),
            ("jetbrains/single-main-conflicting-paths", 1),
            ("jetbrains/distinct-repositories", 1),
        ],
        mutant_cases: &["linux-row-copied-to-windows", "windows-path-semantics-lost"],
        allowed_outcomes: OUTCOME_NOT_APPLICABLE,
        requires_real_environment: true,
        requires_matched_inputs: false,
        requires_original_artifacts: false,
        requires_span_accounting: true,
        paired_case: Some("experiment2-linux-matrix"),
    },
    MeasurementCaseSpec {
        case_id: "req14-6-linux-history-matrix",
        requirements: &["14.6"],
        platform: Some(HostPlatform::Linux),
        rows_exact: 9,
        required_partitions: &[
            ("legal-serialization", 7),
            ("minimal-contradiction", 1),
            ("inconclusive", 1),
        ],
        mutant_cases: &[
            "dm-flakey-substituted-for-history",
            "post-recovery-reads-omitted",
        ],
        allowed_outcomes: OUTCOME_NOT_APPLICABLE,
        requires_real_environment: true,
        requires_matched_inputs: false,
        requires_original_artifacts: false,
        requires_span_accounting: false,
        paired_case: Some("req14-6-windows-history-matrix"),
    },
    MeasurementCaseSpec {
        case_id: "req14-6-windows-history-matrix",
        requirements: &["14.6"],
        platform: Some(HostPlatform::Windows),
        rows_exact: 9,
        required_partitions: &[
            ("legal-serialization", 7),
            ("minimal-contradiction", 1),
            ("inconclusive", 1),
        ],
        mutant_cases: &[
            "linux-row-copied-to-windows-history",
            "idempotency-conflict-omitted",
        ],
        allowed_outcomes: OUTCOME_NOT_APPLICABLE,
        requires_real_environment: true,
        requires_matched_inputs: false,
        requires_original_artifacts: false,
        requires_span_accounting: false,
        paired_case: Some("req14-6-linux-history-matrix"),
    },
    MeasurementCaseSpec {
        case_id: "real-crash-matrix",
        requirements: &["14.6"],
        platform: Some(HostPlatform::Linux),
        rows_exact: REAL_CRASH_TOTAL_ROWS as u64,
        required_partitions: &[
            ("simulation", 21),
            ("linux-dm-flakey", 63),
            ("real-power-cut", 63),
        ],
        mutant_cases: &[
            "simulation-substituted-for-power-cut",
            "crash-results-not-hash-archived",
        ],
        allowed_outcomes: OUTCOME_NOT_APPLICABLE,
        requires_real_environment: true,
        requires_matched_inputs: false,
        requires_original_artifacts: false,
        requires_span_accounting: false,
        paired_case: None,
    },
    MeasurementCaseSpec {
        case_id: "df06-detector-differential-calibration",
        requirements: &[],
        platform: None,
        rows_exact: 4,
        required_partitions: &[
            ("blind-differential", 1),
            ("calibration", 1),
            ("comparator-adapter", 1),
            ("promotion-report", 1),
        ],
        mutant_cases: &[
            "unknown-detections-treated-clean",
            "gitleaks-comparator-unbound",
        ],
        allowed_outcomes: OUTCOME_DETECTOR,
        requires_real_environment: false,
        requires_matched_inputs: true,
        requires_original_artifacts: true,
        requires_span_accounting: false,
        paired_case: None,
    },
    MeasurementCaseSpec {
        case_id: "df07-matched-timing-runs",
        requirements: &["15.1", "15.2", "15.3", "15.6", "15.7"],
        platform: Some(HostPlatform::Linux),
        rows_exact: 4,
        required_partitions: &[
            ("time-to-first-saved-change", 2),
            ("hot-main-1000-writers", 2),
        ],
        mutant_cases: &["original-artifact-discarded", "unmatched-rerun-compared"],
        allowed_outcomes: OUTCOME_NOT_APPLICABLE,
        requires_real_environment: true,
        requires_matched_inputs: true,
        requires_original_artifacts: true,
        requires_span_accounting: true,
        paired_case: None,
    },
    MeasurementCaseSpec {
        case_id: "g19-performance-ledger-review",
        requirements: &["15.6", "15.7"],
        platform: None,
        rows_exact: 1,
        required_partitions: &[],
        mutant_cases: &[
            "forbidden-shorthand-accepted",
            "unmatched-cross-platform-claim",
        ],
        allowed_outcomes: OUTCOME_NOT_APPLICABLE,
        requires_real_environment: false,
        requires_matched_inputs: false,
        requires_original_artifacts: true,
        requires_span_accounting: false,
        paired_case: None,
    },
    MeasurementCaseSpec {
        case_id: "independent-acceptance-review",
        requirements: &["15.1", "15.2", "15.3", "15.4", "15.5", "15.6", "15.7"],
        platform: None,
        rows_exact: 1,
        required_partitions: &[],
        mutant_cases: &[
            "public-release-action-in-acceptance",
            "changed-refusal-state-unnoticed",
        ],
        allowed_outcomes: OUTCOME_NOT_APPLICABLE,
        requires_real_environment: false,
        requires_matched_inputs: false,
        requires_original_artifacts: true,
        requires_span_accounting: false,
        paired_case: None,
    },
];

/// Returns the canonical measurement checkpoint case inventory.
pub fn measurement_case_inventory() -> &'static [MeasurementCaseSpec] {
    MEASUREMENT_CASES
}

/// Positive and intended-mutant evidence for one prerequisite task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrerequisiteEvidence<'a> {
    /// Exact prerequisite task identifier.
    pub task: &'a str,
    /// Exact freeze covered by the prerequisite evidence.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the immutable task evidence artifact.
    pub artifact_sha256: &'a str,
    /// SHA-256 of the exact task checker report or permit.
    pub report_sha256: &'a str,
    /// Positive evidence cases.
    pub positive_cases: usize,
    /// Intended-predicate mutant cases.
    pub intended_mutant_cases: usize,
    /// Mutant cases with exact error and position archived.
    pub exact_error_positions: usize,
    /// Externally verified unchanged durable state on every refusal.
    pub unchanged_state_verified: bool,
}

/// Positive execution/archive evidence for one canonical measurement case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasurementPositiveEvidence<'a> {
    /// Canonical case identifier.
    pub case_id: &'a str,
    /// Owning implementation/evidence task identifier.
    pub owning_task: &'a str,
    /// SHA-256 of the owning task's immutable evidence bundle.
    pub owning_task_bundle_sha256: &'a str,
    /// SHA-256 of the owning task's exact checker report.
    pub owning_task_report_sha256: &'a str,
    /// Exact test or execution selector archived by the runner.
    pub selector: &'a str,
    /// Host on which the evidence was produced.
    pub platform: HostPlatform,
    /// Runner comparator result; must be exactly `exact-pass`.
    pub comparison: &'a str,
    /// Number of executed positive assertions; zero is hollow evidence.
    pub assertions: usize,
    /// Number of archived matrix/checker rows.
    pub rows: u64,
    /// Exact row classifications represented in the archive.
    pub row_partitions: Vec<RowPartition<'a>>,
    /// Number of missing rows.
    pub missing_rows: u64,
    /// Number of duplicate rows.
    pub duplicate_rows: u64,
    /// Immutable archive binding.
    pub archive: ArchiveBinding<'a>,
    /// SHA-256 of the canonical input/manifest.
    pub input_sha256: &'a str,
    /// SHA-256 of the exact host/filesystem/cache environment manifest.
    pub environment_sha256: &'a str,
    /// SHA-256 of the exact executable or executable set.
    pub executable_sha256: &'a str,
    /// SHA-256 of the exact locked dependency set.
    pub dependency_sha256: &'a str,
    /// SHA-256 of the exact command/trace archive.
    pub command_trace_sha256: &'a str,
    /// SHA-256 of the complete output artifact.
    pub output_sha256: &'a str,
    /// Explicit evidence outcome.
    pub outcome: MeasurementOutcome,
    /// Individual requirement-15.5 target results. This vector is required for
    /// the Experiment 1 pass/fail table and rejected for every other case.
    pub target_results: Vec<PassBarTargetResult>,
    /// All case-specific inventory dimensions are present exactly.
    pub inventory_facts_complete: bool,
    /// Evidence was independently executed rather than copied or self-attested.
    pub independent_execution: bool,
    /// Evidence used the required real storage/process/crash environment.
    pub real_environment_verified: bool,
    /// No simulator/proxy/wrong-platform/milestone evidence was substituted.
    pub no_substitution_verified: bool,
    /// Original/rerun host, input, executable and dependency pins match where required.
    pub matched_inputs_verified: bool,
    /// Original measurement artifacts are preserved where required.
    pub original_artifacts_preserved: bool,
    /// Exact measurement span names present in the archived report. Cases
    /// requiring span accounting must include every mandatory NH-13 span;
    /// additional spans are permitted, duplicates and renames are not.
    pub measurement_spans: Vec<&'a str>,
    /// Exact span, overlap, queueing and censored-tail accounting is present where required.
    pub span_accounting_verified: bool,
    /// The forbidden performance shorthand is absent and exact numerators/denominators are used.
    pub forbidden_shorthand_absent: bool,
    /// Whether the evidence claims production performance/durability/detector enablement.
    pub production_profile_granted: bool,
}

/// Intended-mutant outcome evidence for one canonical mutant case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasurementMutantEvidence<'a> {
    /// Inventory-scoped mutant identifier.
    pub mutant_id: &'a str,
    /// Exact test or execution selector archived by the runner.
    pub selector: &'a str,
    /// Whether the intended mutant was detected.
    pub detected: bool,
    /// Expected exact error token or stable error encoding.
    pub expected_error: &'a str,
    /// Actual exact error token or stable error encoding.
    pub actual_error: &'a str,
    /// Expected logical/wire position recorded by the test oracle.
    pub expected_position: u64,
    /// Actual logical/wire position recorded by the test oracle.
    pub actual_position: u64,
    /// SHA-256 of durable refusal state before the mutation attempt.
    pub durable_state_before_sha256: &'a str,
    /// SHA-256 of durable refusal state after the mutation attempt.
    pub durable_state_after_sha256: &'a str,
    /// SHA-256 of the immutable raw mutant transcript.
    pub artifact_sha256: &'a str,
}

/// Evidence rows submitted for one canonical measurement case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasurementCaseEvidence<'a> {
    /// Positive execution/archive evidence.
    pub positive: MeasurementPositiveEvidence<'a>,
    /// Intended-mutant outcomes. Every canonical mutant must be present exactly once.
    pub mutants: Vec<MeasurementMutantEvidence<'a>>,
}

/// Complete machine-readable input to the measurement checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasurementCheckpointPacket<'a> {
    /// Exact packet schema version.
    pub schema_version: &'a str,
    /// Exact freeze tree covered by the evidence.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the immutable evidence-manifest artifact.
    pub evidence_manifest_sha256: &'a str,
    /// Prerequisite task evidence rows.
    pub prerequisites: Vec<PrerequisiteEvidence<'a>>,
    /// One row for every canonical measurement evidence case.
    pub cases: Vec<MeasurementCaseEvidence<'a>>,
}

/// Complete deterministic checkpoint incompleteness report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MeasurementCheckpointIncomplete {
    /// Unsupported packet schema version.
    pub wrong_schema_version: bool,
    /// Malformed freeze object identifiers.
    pub invalid_freeze_ids: Vec<String>,
    /// Packet freeze differs from the externally supplied exact freeze.
    pub wrong_freeze_binding: bool,
    /// Malformed immutable digests or archive coordinates.
    pub invalid_archive_digests: Vec<String>,
    /// Malformed selectors, task identifiers or other bounded text fields.
    pub invalid_text_fields: Vec<String>,
    /// Prerequisite evidence failures.
    pub invalid_prerequisites: Vec<String>,
    /// Case rows not present in the canonical inventory.
    pub unknown_cases: Vec<String>,
    /// Canonical case rows absent from the packet.
    pub missing_cases: Vec<String>,
    /// Case rows supplied more than once.
    pub duplicate_cases: Vec<String>,
    /// Positive rows with wrong comparator, zero assertions or otherwise hollow evidence.
    pub invalid_positive_evidence: Vec<String>,
    /// Evidence rows produced on the wrong host platform.
    pub wrong_platform: Vec<String>,
    /// Row-count mismatch, including missing or duplicate matrix rows.
    pub row_count_mismatches: Vec<String>,
    /// Explicit outcome is not allowed for the case.
    pub invalid_outcomes: Vec<String>,
    /// Required real, independent, matched, original or non-substituted facts absent.
    pub invalid_measurement_facts: Vec<String>,
    /// Evidence improperly grants a production profile.
    pub production_profile_grants: Vec<String>,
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
    /// Paired Linux/Windows evidence was copied rather than independently produced.
    pub non_independent_platform_pairs: Vec<String>,
    /// Owning-task bundle and prerequisite evidence bindings failed.
    pub cross_binding_failures: Vec<String>,
    /// The canonical inventory does not cover all required requirements.
    pub invalid_inventory_rows: Vec<String>,
}

impl MeasurementCheckpointIncomplete {
    fn any(&self) -> bool {
        self != &Self::default()
    }

    fn total_issues(&self) -> usize {
        self.invalid_freeze_ids
            .len()
            .saturating_add(self.invalid_archive_digests.len())
            .saturating_add(self.invalid_text_fields.len())
            .saturating_add(self.invalid_prerequisites.len())
            .saturating_add(self.unknown_cases.len())
            .saturating_add(self.missing_cases.len())
            .saturating_add(self.duplicate_cases.len())
            .saturating_add(self.invalid_positive_evidence.len())
            .saturating_add(self.wrong_platform.len())
            .saturating_add(self.row_count_mismatches.len())
            .saturating_add(self.invalid_outcomes.len())
            .saturating_add(self.invalid_measurement_facts.len())
            .saturating_add(self.production_profile_grants.len())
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
            .saturating_add(usize::from(self.wrong_schema_version))
            .saturating_add(usize::from(self.wrong_freeze_binding))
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
            &mut self.row_count_mismatches,
            &mut self.invalid_outcomes,
            &mut self.invalid_measurement_facts,
            &mut self.production_profile_grants,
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

/// Error returned when measurement checkpoint evidence is incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeasurementCheckpointError {
    /// Evidence is missing, mutable, mismatched, substituted, hollow or inconsistent.
    Incomplete(Box<MeasurementCheckpointIncomplete>),
}

impl MeasurementCheckpointError {
    /// Stable machine-readable error code.
    pub const fn code(&self) -> &'static str {
        ERR_MEASUREMENT_CHECKPOINT_INCOMPLETE
    }
}

impl fmt::Display for MeasurementCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(report) => write!(
                f,
                "{ERR_MEASUREMENT_CHECKPOINT_INCOMPLETE}: {} issue(s)",
                report.total_issues()
            ),
        }
    }
}
impl Error for MeasurementCheckpointError {}

/// Successful measurement checkpoint report. This is evidence composition only;
/// it does not authorize production performance, durability or detector enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasurementCheckpointReport {
    /// Stable schema identifier.
    pub schema: &'static str,
    /// Number of prerequisite tasks composed.
    pub prerequisite_tasks: usize,
    /// Number of canonical positive cases closed.
    pub positive_cases: usize,
    /// Number of detected canonical intended mutants.
    pub mutant_cases: usize,
    /// Number of distinct requirements covered by the inventory.
    pub requirements: usize,
    /// Number of archived measurement/checker rows.
    pub archived_rows: u64,
    /// Experiment 1 explicit outcome.
    pub experiment1_outcome: MeasurementOutcome,
    /// Detector evidence explicit outcome.
    pub detector_outcome: MeasurementOutcome,
    /// Number of independently paired Linux/Windows case comparisons.
    pub independent_platform_pairs: usize,
}

fn inventory_errors() -> Vec<String> {
    let mut errors = Vec::new();
    let mut case_ids = BTreeSet::new();
    let mut mutant_ids = BTreeSet::new();
    let mut covered = BTreeSet::new();
    for spec in MEASUREMENT_CASES {
        if !case_ids.insert(spec.case_id) {
            errors.push(format!("inventory.case[{}]: duplicate", spec.case_id));
        }
        if spec.rows_exact == 0 || spec.mutant_cases.is_empty() {
            errors.push(format!("inventory.case[{}]: hollow", spec.case_id));
        }
        for requirement in spec.requirements {
            if !REQUIRED_REQUIREMENTS.contains(requirement) {
                errors.push(format!(
                    "inventory.case[{}]: unknown requirement {requirement}",
                    spec.case_id
                ));
            }
            covered.insert(*requirement);
        }
        for mutant in spec.mutant_cases {
            if !mutant_ids.insert((spec.case_id, mutant)) {
                errors.push(format!(
                    "inventory.case[{}]: duplicate mutant {mutant}",
                    spec.case_id
                ));
            }
        }
        if spec.allowed_outcomes.is_empty() {
            errors.push(format!(
                "inventory.case[{}]: no allowed outcome",
                spec.case_id
            ));
        }
        let partition_rows = spec
            .required_partitions
            .iter()
            .fold(0u64, |total, (_, rows)| total.saturating_add(*rows));
        if !spec.required_partitions.is_empty() && partition_rows != spec.rows_exact {
            errors.push(format!(
                "inventory.case[{}]: row partitions do not sum to exact row count",
                spec.case_id
            ));
        }
    }
    for requirement in REQUIRED_REQUIREMENTS {
        if !covered.contains(requirement) {
            errors.push(format!("inventory.requirement[{requirement}]: missing"));
        }
    }
    errors
}

fn case_spec(case_id: &str) -> Option<&'static MeasurementCaseSpec> {
    MEASUREMENT_CASES
        .iter()
        .find(|spec| spec.case_id == case_id)
}

fn validate_prerequisites(
    packet: &MeasurementCheckpointPacket<'_>,
    incomplete: &mut MeasurementCheckpointIncomplete,
) {
    let errors = &mut incomplete.invalid_prerequisites;
    if packet.prerequisites.len() > MAX_CHECKPOINT_ROWS {
        errors.push("prerequisites: row bound exceeded".to_owned());
    }
    let mut seen = BTreeSet::new();
    for (index, row) in packet.prerequisites.iter().enumerate() {
        let prefix = format!("prerequisites[{index}]");
        if !REQUIRED_PREREQUISITE_TASKS.contains(&row.task) {
            errors.push(format!("{prefix}.task: unknown task {}", row.task));
        }
        if !seen.insert(row.task) {
            errors.push(format!("{prefix}.task: duplicate task {}", row.task));
        }
        if row.freeze != packet.freeze {
            errors.push(format!("{prefix}.freeze: differs from packet freeze"));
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
        if row.positive_cases == 0 || row.intended_mutant_cases == 0 {
            errors.push(format!(
                "{prefix}: positive and intended-mutant case counts must be nonzero"
            ));
        }
        if row.exact_error_positions != row.intended_mutant_cases {
            errors.push(format!(
                "{prefix}.exact-error-positions: must cover every intended mutant exactly"
            ));
        }
        if !row.unchanged_state_verified {
            errors.push(format!(
                "{prefix}.unchanged-state: refusal state equality was not externally verified"
            ));
        }
    }
    for task in REQUIRED_PREREQUISITE_TASKS {
        if !seen.contains(task) {
            errors.push(format!("prerequisites.task[{task}]: missing"));
        }
    }
}

fn prerequisite<'a>(
    packet: &'a MeasurementCheckpointPacket<'_>,
    task: &str,
) -> Option<&'a PrerequisiteEvidence<'a>> {
    packet.prerequisites.iter().find(|row| row.task == task)
}

fn validate_positive(
    packet: &MeasurementCheckpointPacket<'_>,
    incomplete: &mut MeasurementCheckpointIncomplete,
    index: usize,
    spec: &MeasurementCaseSpec,
    positive: &MeasurementPositiveEvidence<'_>,
) {
    let prefix = format!("cases[{index}].positive");
    if positive.case_id != spec.case_id {
        incomplete
            .invalid_positive_evidence
            .push(format!("{prefix}.case-id: does not match inventory row"));
    }
    if positive.case_id.len() > MAX_TEXT_LEN || !valid_selector(positive.selector, MAX_TEXT_LEN) {
        incomplete.invalid_text_fields.push(format!(
            "{prefix}: invalid case identifier or execution selector"
        ));
    }
    if !valid_bounded_text(positive.owning_task, MAX_TEXT_LEN) {
        incomplete
            .invalid_text_fields
            .push(format!("{prefix}.owning-task: invalid bounded text"));
    }
    if let Some(required_platform) = spec.platform {
        if positive.platform != required_platform {
            incomplete.wrong_platform.push(format!(
                "{prefix}.platform: expected {}, got {}",
                required_platform.id(),
                positive.platform.id()
            ));
        }
    }
    if positive.comparison != EXACT_PASS || positive.assertions == 0 {
        incomplete.invalid_positive_evidence.push(format!(
            "{prefix}: exact-pass comparator and nonzero assertions are required"
        ));
    }
    if positive.rows != spec.rows_exact
        || positive.missing_rows != 0
        || positive.duplicate_rows != 0
    {
        incomplete.row_count_mismatches.push(format!(
            "{prefix}.rows: expected exactly {}, missing 0, duplicate 0",
            spec.rows_exact
        ));
    }
    if positive.row_partitions.len() != spec.required_partitions.len() {
        incomplete.row_count_mismatches.push(format!(
            "{prefix}.row-partitions: expected exactly {} classifications",
            spec.required_partitions.len()
        ));
    } else {
        let mut seen_partitions = BTreeSet::new();
        for (partition_index, partition) in positive.row_partitions.iter().enumerate() {
            if !seen_partitions.insert(partition.label) {
                incomplete.row_count_mismatches.push(format!(
                    "{prefix}.row-partitions[{partition_index}]: duplicate label {}",
                    partition.label
                ));
            }
            match spec
                .required_partitions
                .iter()
                .find(|(label, _)| *label == partition.label)
            {
                Some((_, rows)) if *rows == partition.rows => {}
                Some((_, rows)) => incomplete.row_count_mismatches.push(format!(
                    "{prefix}.row-partitions[{}]: expected {rows} rows, got {}",
                    partition.label, partition.rows
                )),
                None => incomplete.row_count_mismatches.push(format!(
                    "{prefix}.row-partitions[{}]: unknown classification",
                    partition.label
                )),
            }
        }
        for (label, _) in spec.required_partitions {
            if !seen_partitions.contains(label) {
                incomplete
                    .row_count_mismatches
                    .push(format!("{prefix}.row-partitions[{label}]: missing"));
            }
        }
    }
    if !spec.allowed_outcomes.contains(&positive.outcome) {
        incomplete.invalid_outcomes.push(format!(
            "{prefix}.outcome: {} is not allowed for {}",
            positive.outcome.id(),
            spec.case_id
        ));
    }
    positive
        .archive
        .validate(&prefix, &mut incomplete.invalid_archive_digests);
    for (name, value) in [
        ("owning-task-bundle", positive.owning_task_bundle_sha256),
        ("owning-task-report", positive.owning_task_report_sha256),
        ("input", positive.input_sha256),
        ("environment", positive.environment_sha256),
        ("executable", positive.executable_sha256),
        ("dependencies", positive.dependency_sha256),
        ("command-trace", positive.command_trace_sha256),
        ("output", positive.output_sha256),
    ] {
        push_sha(
            &mut incomplete.invalid_archive_digests,
            format!("{prefix}.{name}"),
            value,
        );
    }
    for (field, value) in [
        ("inventory-facts", positive.inventory_facts_complete),
        ("independent-execution", positive.independent_execution),
        ("no-substitution", positive.no_substitution_verified),
        ("forbidden-shorthand", positive.forbidden_shorthand_absent),
    ] {
        if !value {
            incomplete.invalid_measurement_facts.push(format!(
                "{prefix}.{field}: required exact evidence fact is absent"
            ));
        }
    }
    for (required, value, field) in [
        (
            spec.requires_real_environment,
            positive.real_environment_verified,
            "real-environment",
        ),
        (
            spec.requires_matched_inputs,
            positive.matched_inputs_verified,
            "matched-inputs",
        ),
        (
            spec.requires_original_artifacts,
            positive.original_artifacts_preserved,
            "original-artifacts",
        ),
        (
            spec.requires_span_accounting,
            positive.span_accounting_verified,
            "span-accounting",
        ),
    ] {
        if required && !value {
            incomplete
                .invalid_measurement_facts
                .push(format!("{prefix}.{field}: required for {}", spec.case_id));
        }
    }
    if spec.case_id == "experiment1-pass-fail-table" {
        if positive.target_results.len() != REQUIRED_PASS_BAR_TARGETS.len() {
            incomplete.invalid_positive_evidence.push(format!(
                "{prefix}.target-results: expected exactly {} rows",
                REQUIRED_PASS_BAR_TARGETS.len()
            ));
        }
        let mut seen_targets = BTreeSet::new();
        let mut passed_targets = 0usize;
        for (target_index, result) in positive.target_results.iter().enumerate() {
            if !REQUIRED_PASS_BAR_TARGETS.contains(&result.target) {
                incomplete.invalid_positive_evidence.push(format!(
                    "{prefix}.target-results[{target_index}]: unknown target {}",
                    result.target.as_str()
                ));
            }
            if !seen_targets.insert(result.target) {
                incomplete.invalid_positive_evidence.push(format!(
                    "{prefix}.target-results[{target_index}]: duplicate target {}",
                    result.target.as_str()
                ));
            }
            passed_targets = passed_targets.saturating_add(usize::from(result.passed));
        }
        for target in REQUIRED_PASS_BAR_TARGETS {
            if !seen_targets.contains(&target) {
                incomplete.invalid_positive_evidence.push(format!(
                    "{prefix}.target-results[{}]: missing explicit pass/fail row",
                    target.as_str()
                ));
            }
        }
        let consistent = match positive.outcome {
            MeasurementOutcome::TargetsPassed => {
                passed_targets == REQUIRED_PASS_BAR_TARGETS.len()
                    && positive.target_results.iter().all(|result| result.passed)
            }
            MeasurementOutcome::TargetsNotAllPassed => {
                positive.target_results.iter().any(|result| !result.passed)
            }
            _ => false,
        };
        if !consistent {
            incomplete.invalid_outcomes.push(format!(
                "{prefix}.outcome: aggregate outcome contradicts individual target rows"
            ));
        }
    } else if !positive.target_results.is_empty() {
        incomplete.invalid_positive_evidence.push(format!(
            "{prefix}.target-results: unexpected outside experiment1-pass-fail-table"
        ));
    }
    if spec.requires_span_accounting {
        let mut seen_spans = BTreeSet::new();
        for (span_index, span) in positive.measurement_spans.iter().enumerate() {
            if !valid_bounded_text(span, MAX_TEXT_LEN) {
                incomplete.invalid_text_fields.push(format!(
                    "{prefix}.measurement-spans[{span_index}]: invalid bounded text"
                ));
            }
            if !seen_spans.insert(*span) {
                incomplete.invalid_measurement_facts.push(format!(
                    "{prefix}.measurement-spans[{span_index}]: duplicate span {span}"
                ));
            }
        }
        for required in NH13_SPAN_NAMES {
            if !seen_spans.contains(required) {
                incomplete.invalid_measurement_facts.push(format!(
                    "{prefix}.measurement-spans[{required}]: missing mandatory NH-13 span"
                ));
            }
        }
    } else if !positive.measurement_spans.is_empty() {
        incomplete.invalid_measurement_facts.push(format!(
            "{prefix}.measurement-spans: unexpected outside span-accounting evidence"
        ));
    }
    if positive.production_profile_granted {
        incomplete.production_profile_grants.push(format!(
            "{prefix}.production-profile: measurement checkpoint evidence must not grant production enablement"
        ));
    }
    if REQUIRED_PREREQUISITE_TASKS.contains(&positive.owning_task) {
        if let Some(task) = prerequisite(packet, positive.owning_task) {
            if task.artifact_sha256 != positive.owning_task_bundle_sha256
                || task.report_sha256 != positive.owning_task_report_sha256
            {
                incomplete.cross_binding_failures.push(format!(
                    "{prefix}.owning-task-binding: artifact/report does not match task {}",
                    positive.owning_task
                ));
            }
        }
    }
}

fn validate_mutants(
    incomplete: &mut MeasurementCheckpointIncomplete,
    index: usize,
    spec: &MeasurementCaseSpec,
    mutants: &[MeasurementMutantEvidence<'_>],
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
    incomplete: &mut MeasurementCheckpointIncomplete,
    packet: &MeasurementCheckpointPacket<'_>,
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
        || left.positive.output_sha256 == right.positive.output_sha256
    {
        incomplete.non_independent_platform_pairs.push(format!(
            "{left_id}/{right_id}: paired platform artifacts must be independently produced"
        ));
    }
}

/// Validates one measurement checkpoint packet against exact externally supplied
/// freeze object IDs. The checker never infers evidence from artifact presence,
/// process success, content equality, or a later mutable reference.
pub fn evaluate_measurement_checkpoint(
    expected_freeze: FreezeTree<'_>,
    packet: &MeasurementCheckpointPacket<'_>,
) -> Result<MeasurementCheckpointReport, MeasurementCheckpointError> {
    let mut incomplete = MeasurementCheckpointIncomplete::default();
    if packet.schema_version != MEASUREMENT_CHECKPOINT_SCHEMA {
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

    if packet.cases.len() > MAX_CHECKPOINT_ROWS {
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
    for spec in MEASUREMENT_CASES {
        if !seen_cases.contains(spec.case_id) {
            incomplete
                .missing_cases
                .push(format!("cases[{}]: missing", spec.case_id));
        }
        if let Some(pair) = spec.paired_case {
            validate_platform_pair(&mut incomplete, packet, spec.case_id, pair);
        }
    }

    incomplete.normalize();
    if incomplete.any() {
        return Err(MeasurementCheckpointError::Incomplete(Box::new(incomplete)));
    }

    let mut archived_rows = 0u64;
    let mut mutant_cases = 0usize;
    let mut experiment1_outcome = MeasurementOutcome::NotApplicable;
    let mut detector_outcome = MeasurementOutcome::NotApplicable;
    for case in &packet.cases {
        archived_rows = archived_rows.saturating_add(case.positive.rows);
        mutant_cases = mutant_cases.saturating_add(case.mutants.len());
        if case.positive.case_id == "experiment1-pass-fail-table" {
            experiment1_outcome = case.positive.outcome;
        }
        if case.positive.case_id == "df06-detector-differential-calibration" {
            detector_outcome = case.positive.outcome;
        }
    }
    let requirements = MEASUREMENT_CASES
        .iter()
        .flat_map(|spec| spec.requirements.iter().copied())
        .collect::<BTreeSet<_>>()
        .len();
    Ok(MeasurementCheckpointReport {
        schema: MEASUREMENT_CHECKPOINT_SCHEMA,
        prerequisite_tasks: REQUIRED_PREREQUISITE_TASKS.len(),
        positive_cases: MEASUREMENT_CASES.len(),
        mutant_cases,
        requirements,
        archived_rows,
        experiment1_outcome,
        detector_outcome,
        independent_platform_pairs: MEASUREMENT_CASES
            .iter()
            .filter(|spec| spec.paired_case.is_some_and(|paired| spec.case_id < paired))
            .count(),
    })
}
