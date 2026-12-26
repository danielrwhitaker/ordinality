//! Measurement checkpoint composition tests (M4 task 7.100).

use pqvcs_server_admission::measurement_checkpoint::{
    evaluate_measurement_checkpoint, measurement_case_inventory, ArchiveBinding,
    MeasurementCaseEvidence, MeasurementCaseSpec, MeasurementCheckpointError,
    MeasurementCheckpointIncomplete, MeasurementCheckpointPacket, MeasurementMutantEvidence,
    MeasurementOutcome, MeasurementPositiveEvidence, PrerequisiteEvidence,
    ERR_MEASUREMENT_CHECKPOINT_INCOMPLETE, EXACT_PASS, MEASUREMENT_CHECKPOINT_SCHEMA,
    REQUIRED_PREREQUISITE_TASKS,
};
use pqvcs_server_governance::evidence_operations_checkpoint::EvidenceCoordinateKind;
use pqvcs_server_qualification::evidence_gate::{FreezeTree, HostPlatform};
use pqvcs_server_qualification::m4_experiment2::{
    PassBarTarget, PassBarTargetResult, NH13_SPAN_NAMES,
};

fn sha256_hex(label: &str) -> &'static str {
    pqvcs_server_sim_test_support::encoding::sha256_hex(label.as_bytes())
}

fn object_id(label: &str) -> &'static str {
    let digest = sha256_hex(label);
    Box::leak(digest[..40].to_owned().into_boxed_str())
}

fn hash(label: &str) -> &'static str {
    sha256_hex(label)
}

fn freeze() -> FreezeTree<'static> {
    FreezeTree {
        commit: object_id("measurement-checkpoint-commit"),
        tree: object_id("measurement-checkpoint-tree"),
    }
}

fn archive(case_id: &str) -> ArchiveBinding<'static> {
    ArchiveBinding {
        artifact_sha256: hash(&format!("{case_id}/artifact")),
        report_sha256: hash(&format!("{case_id}/report")),
        coordinate_kind: EvidenceCoordinateKind::ImmutableObject,
        immutable_coordinate_verified: true,
        provenance_inferred_from_content: false,
    }
}

fn owning_task(case_id: &str) -> &'static str {
    match case_id {
        "df02-linux-storage-matrix" => "7.1",
        "experiment1-rerun-matrix" | "experiment1-pass-fail-table" => "7.1",
        "experiment2-linux-matrix" | "experiment2-windows-matrix" => "7.2",
        "req14-6-linux-history-matrix" | "req14-6-windows-history-matrix" => "6.14",
        "real-crash-matrix" => "7.3",
        "df06-detector-differential-calibration" => "7.4",
        "df07-matched-timing-runs" => "7.1",
        "g19-performance-ledger-review" | "independent-acceptance-review" => "7.5",
        _ => "unknown",
    }
}

fn task_bundle(task: &str) -> &'static str {
    hash(&format!("task-bundle/{task}"))
}

fn task_report(task: &str) -> &'static str {
    hash(&format!("task-report/{task}"))
}

fn outcome(case_id: &str) -> MeasurementOutcome {
    match case_id {
        "experiment1-pass-fail-table" => MeasurementOutcome::TargetsNotAllPassed,
        "df06-detector-differential-calibration" => MeasurementOutcome::DetectorShadowAdvisoryOnly,
        _ => MeasurementOutcome::NotApplicable,
    }
}

fn positive(spec: &MeasurementCaseSpec) -> MeasurementPositiveEvidence<'static> {
    let task = owning_task(spec.case_id);
    MeasurementPositiveEvidence {
        case_id: spec.case_id,
        owning_task: task,
        owning_task_bundle_sha256: task_bundle(task),
        owning_task_report_sha256: task_report(task),
        selector: Box::leak(format!("measurement-checkpoint/{}", spec.case_id).into_boxed_str()),
        platform: spec.platform.unwrap_or(HostPlatform::Linux),
        comparison: EXACT_PASS,
        assertions: 8,
        rows: spec.rows_exact,
        row_partitions: spec
            .required_partitions
            .iter()
            .map(
                |(label, rows)| pqvcs_server_admission::measurement_checkpoint::RowPartition {
                    label,
                    rows: *rows,
                },
            )
            .collect(),
        missing_rows: 0,
        duplicate_rows: 0,
        archive: archive(spec.case_id),
        input_sha256: hash(&format!("{}/input", spec.case_id)),
        environment_sha256: hash(&format!("{}/environment", spec.case_id)),
        executable_sha256: hash(&format!("{}/executable", spec.case_id)),
        dependency_sha256: hash(&format!("{}/dependencies", spec.case_id)),
        command_trace_sha256: hash(&format!("{}/command-trace", spec.case_id)),
        output_sha256: hash(&format!("{}/output", spec.case_id)),
        outcome: outcome(spec.case_id),
        target_results: if spec.case_id == "experiment1-pass-fail-table" {
            vec![
                PassBarTargetResult {
                    target: PassBarTarget::MedianLandUnderOneSecond,
                    passed: true,
                },
                PassBarTargetResult {
                    target: PassBarTarget::BytesPerSignedActionUncapped,
                    passed: true,
                },
                PassBarTargetResult {
                    target: PassBarTarget::SigningTimePublished,
                    passed: true,
                },
                PassBarTargetResult {
                    target: PassBarTarget::VerificationTimePublished,
                    passed: true,
                },
                PassBarTargetResult {
                    target: PassBarTarget::Tier1UnderTenPercent,
                    passed: true,
                },
                PassBarTargetResult {
                    target: PassBarTarget::Tier2OneDayUnderSixtySeconds,
                    passed: false,
                },
            ]
        } else {
            Vec::new()
        },
        inventory_facts_complete: true,
        independent_execution: true,
        real_environment_verified: true,
        no_substitution_verified: true,
        matched_inputs_verified: true,
        original_artifacts_preserved: true,
        measurement_spans: if spec.requires_span_accounting {
            NH13_SPAN_NAMES.to_vec()
        } else {
            Vec::new()
        },
        span_accounting_verified: true,
        forbidden_shorthand_absent: true,
        production_profile_granted: false,
    }
}

fn mutant(
    case_id: &str,
    mutant_id: &'static str,
    index: usize,
) -> MeasurementMutantEvidence<'static> {
    let expected_error = Box::leak(format!("ERR_MEASUREMENT_MUTANT_{index}").into_boxed_str());
    let state = hash(&format!("{case_id}/{mutant_id}/unchanged-state"));
    MeasurementMutantEvidence {
        mutant_id,
        selector: Box::leak(
            format!("measurement-checkpoint/{case_id}/{mutant_id}").into_boxed_str(),
        ),
        detected: true,
        expected_error,
        actual_error: expected_error,
        expected_position: index as u64,
        actual_position: index as u64,
        durable_state_before_sha256: state,
        durable_state_after_sha256: state,
        artifact_sha256: hash(&format!("{case_id}/{mutant_id}/artifact")),
    }
}

fn case(spec: &MeasurementCaseSpec) -> MeasurementCaseEvidence<'static> {
    MeasurementCaseEvidence {
        positive: positive(spec),
        mutants: spec
            .mutant_cases
            .iter()
            .enumerate()
            .map(|(index, mutant_id)| mutant(spec.case_id, mutant_id, index.saturating_add(1)))
            .collect(),
    }
}

fn prerequisites() -> Vec<PrerequisiteEvidence<'static>> {
    REQUIRED_PREREQUISITE_TASKS
        .iter()
        .map(|task| PrerequisiteEvidence {
            task,
            freeze: freeze(),
            artifact_sha256: task_bundle(task),
            report_sha256: task_report(task),
            positive_cases: 3,
            intended_mutant_cases: 2,
            exact_error_positions: 2,
            unchanged_state_verified: true,
        })
        .collect()
}

fn packet() -> MeasurementCheckpointPacket<'static> {
    MeasurementCheckpointPacket {
        schema_version: MEASUREMENT_CHECKPOINT_SCHEMA,
        freeze: freeze(),
        evidence_manifest_sha256: hash("measurement-checkpoint/evidence-manifest"),
        prerequisites: prerequisites(),
        cases: measurement_case_inventory().iter().map(case).collect(),
    }
}

fn incomplete(packet: &MeasurementCheckpointPacket<'_>) -> MeasurementCheckpointIncomplete {
    match evaluate_measurement_checkpoint(freeze(), packet) {
        Err(MeasurementCheckpointError::Incomplete(report)) => *report,
        Ok(report) => panic!("checkpoint unexpectedly passed: {report:?}"),
    }
}

#[test]
fn positive_checkpoint_composes_exact_measurement_inventory() {
    let report = evaluate_measurement_checkpoint(freeze(), &packet()).expect("checkpoint report");
    assert_eq!(report.schema, MEASUREMENT_CHECKPOINT_SCHEMA);
    assert_eq!(report.prerequisite_tasks, 6);
    assert_eq!(report.positive_cases, measurement_case_inventory().len());
    assert_eq!(report.requirements, 8);
    assert_eq!(report.archived_rows, 255);
    assert_eq!(report.mutant_cases, 24);
    assert_eq!(
        report.experiment1_outcome,
        MeasurementOutcome::TargetsNotAllPassed
    );
    assert_eq!(
        report.detector_outcome,
        MeasurementOutcome::DetectorShadowAdvisoryOnly
    );
    assert_eq!(report.independent_platform_pairs, 2);
}

#[test]
fn missing_case_is_fail_closed_and_input_is_not_mutated() {
    let mut packet = packet();
    packet.cases.remove(0);
    let before = packet.clone();
    let report = incomplete(&packet);
    assert!(
        report
            .missing_cases
            .iter()
            .any(|row| row.contains("df02-linux-storage-matrix")),
        "missing case report: {report:?}"
    );
    assert_eq!(packet, before);
}

#[test]
fn unknown_and_duplicate_cases_are_rejected() {
    let mut packet = packet();
    packet.cases.push(packet.cases[0].clone());
    packet.cases[1].positive.case_id = "unknown-measurement-case";
    let report = incomplete(&packet);
    assert!(report
        .duplicate_cases
        .iter()
        .any(|row| row.contains("df02-linux-storage-matrix")));
    assert!(report
        .unknown_cases
        .iter()
        .any(|row| row.contains("unknown-measurement-case")));
    assert!(report
        .missing_cases
        .iter()
        .any(|row| row.contains("experiment1-rerun-matrix")));
}

#[test]
fn exact_mutant_error_position_and_unchanged_state_are_enforced() {
    let mut packet = packet();
    packet.cases[0].mutants[0].actual_error = "ERR_WRONG";
    packet.cases[0].mutants[0].actual_position = 99;
    packet.cases[0].mutants[0].durable_state_after_sha256 = hash("changed-state");
    let report = incomplete(&packet);
    assert!(report
        .inexact_error_mutants
        .iter()
        .any(|row| row.contains("ERR_MEASUREMENT_MUTANT_1")));
    assert!(report
        .inexact_position_mutants
        .iter()
        .any(|row| row.contains("expected position 1, got 99")));
    assert!(!report.changed_refusal_state_mutants.is_empty());
}

#[test]
fn substitution_and_missing_real_measurement_facts_are_rejected() {
    let mut packet = packet();
    packet.cases[0].positive.no_substitution_verified = false;
    packet.cases[0].positive.real_environment_verified = false;
    packet.cases[0].positive.span_accounting_verified = false;
    let report = incomplete(&packet);
    assert!(report
        .invalid_measurement_facts
        .iter()
        .any(|row| row.contains("no-substitution")));
    assert!(report
        .invalid_measurement_facts
        .iter()
        .any(|row| row.contains("real-environment")));
    assert!(report
        .invalid_measurement_facts
        .iter()
        .any(|row| row.contains("span-accounting")));
}

#[test]
fn copied_linux_windows_artifacts_are_not_independent_evidence() {
    let mut packet = packet();
    let linux_index = packet
        .cases
        .iter()
        .position(|case| case.positive.case_id == "experiment2-linux-matrix")
        .expect("linux case");
    let windows_index = packet
        .cases
        .iter()
        .position(|case| case.positive.case_id == "experiment2-windows-matrix")
        .expect("windows case");
    packet.cases[windows_index].positive.archive = packet.cases[linux_index].positive.archive;
    let report = incomplete(&packet);
    assert!(report
        .non_independent_platform_pairs
        .iter()
        .any(|row| row.contains("experiment2-linux-matrix/experiment2-windows-matrix")));
}

#[test]
fn mutable_or_inferred_archive_provenance_is_rejected() {
    let mut packet = packet();
    packet.cases[0].positive.archive.coordinate_kind = EvidenceCoordinateKind::LiveMutableReference;
    packet.cases[0]
        .positive
        .archive
        .provenance_inferred_from_content = true;
    let report = incomplete(&packet);
    assert!(report
        .invalid_archive_digests
        .iter()
        .any(|row| row.contains("coordinate-kind")));
    assert!(report
        .invalid_archive_digests
        .iter()
        .any(|row| row.contains("content equality")));
}

#[test]
fn production_profile_grant_is_not_measurement_checkpoint_evidence() {
    let mut packet = packet();
    packet.cases[0].positive.production_profile_granted = true;
    let report = incomplete(&packet);
    assert_eq!(report.production_profile_grants.len(), 1);
}

#[test]
fn wrong_freeze_schema_and_digest_are_rejected_exactly() {
    let mut packet = packet();
    packet.schema_version = "wrong";
    packet.freeze.commit = object_id("other-commit");
    packet.evidence_manifest_sha256 = "not-a-sha";
    let report = incomplete(&packet);
    assert!(report.wrong_schema_version);
    assert!(report.wrong_freeze_binding);
    assert!(report
        .invalid_archive_digests
        .iter()
        .any(|row| row.contains("evidence-manifest")));
}

#[test]
fn prerequisite_and_owning_task_cross_bindings_are_fail_closed() {
    let mut packet = packet();
    packet.prerequisites.retain(|row| row.task != "7.3");
    packet.cases[0].positive.owning_task_bundle_sha256 = hash("wrong-task-bundle");
    let report = incomplete(&packet);
    assert!(report
        .invalid_prerequisites
        .iter()
        .any(|row| row.contains("7.3")));
    assert!(report
        .cross_binding_failures
        .iter()
        .any(|row| row.contains("task 7.1")));
}

#[test]
fn invalid_explicit_outcome_is_rejected() {
    let mut packet = packet();
    let index = packet
        .cases
        .iter()
        .position(|case| case.positive.case_id == "experiment1-pass-fail-table")
        .expect("experiment1 case");
    packet.cases[index].positive.outcome = MeasurementOutcome::NotApplicable;
    let report = incomplete(&packet);
    assert!(report
        .invalid_outcomes
        .iter()
        .any(|row| row.contains("not-applicable")));
}

#[test]
fn exact_history_outcome_partitions_are_enforced() {
    let mut packet = packet();
    let index = packet
        .cases
        .iter()
        .position(|case| case.positive.case_id == "req14-6-windows-history-matrix")
        .expect("windows history case");
    let partition = packet.cases[index]
        .positive
        .row_partitions
        .iter_mut()
        .find(|partition| partition.label == "minimal-contradiction")
        .expect("contradiction partition");
    partition.rows = 0;
    let report = incomplete(&packet);
    assert!(report
        .row_count_mismatches
        .iter()
        .any(|row| row.contains("row-partitions[minimal-contradiction]: expected 1 rows, got 0")));
}

#[test]
fn prerequisite_freeze_must_match_packet_freeze() {
    let mut packet = packet();
    packet.prerequisites[0].freeze.commit = object_id("wrong-prerequisite-commit");
    let report = incomplete(&packet);
    assert!(report
        .invalid_prerequisites
        .iter()
        .any(|row| row.contains("freeze: differs from packet freeze")));
}

#[test]
fn pass_fail_table_requires_exact_individual_target_rows() {
    let mut packet = packet();
    let index = packet
        .cases
        .iter()
        .position(|case| case.positive.case_id == "experiment1-pass-fail-table")
        .expect("pass/fail table case");
    packet.cases[index].positive.target_results.remove(0);
    let report = incomplete(&packet);
    assert!(report.invalid_positive_evidence.iter().any(|row| {
        row.contains("target-results[median-land-under-one-second]: missing explicit pass/fail row")
    }));
}

#[test]
fn aggregate_target_outcome_cannot_contradict_individual_rows() {
    let mut packet = packet();
    let index = packet
        .cases
        .iter()
        .position(|case| case.positive.case_id == "experiment1-pass-fail-table")
        .expect("pass/fail table case");
    packet.cases[index].positive.outcome = MeasurementOutcome::TargetsPassed;
    let report = incomplete(&packet);
    assert!(report
        .invalid_outcomes
        .iter()
        .any(|row| row.contains("aggregate outcome contradicts individual target rows")));
}

#[test]
fn mandatory_nh13_spans_cannot_be_renamed_merged_or_omitted() {
    let mut packet = packet();
    packet.cases[0]
        .positive
        .measurement_spans
        .retain(|span| *span != "hwm_file_dir_durable");
    let report = incomplete(&packet);
    assert!(report.invalid_measurement_facts.iter().any(|row| {
        row.contains("measurement-spans[hwm_file_dir_durable]: missing mandatory NH-13 span")
    }));
}

#[test]
fn error_code_is_stable() {
    let mut packet = packet();
    packet.cases.clear();
    let error = evaluate_measurement_checkpoint(freeze(), &packet).expect_err("must refuse");
    assert_eq!(error.code(), ERR_MEASUREMENT_CHECKPOINT_INCOMPLETE);
}
