//! Closure checkpoint composition tests (M4 task 8.100).

use pqvcs_server_admission::closure_checkpoint::{
    closure_case_inventory, evaluate_closure_checkpoint, ClosureArchiveBinding,
    ClosureCaseEvidence, ClosureCaseSpec, ClosureCheckpointError, ClosureCheckpointIncomplete,
    ClosureCheckpointPacket, ClosureDetailsKind, ClosureEvidenceFacts, ClosureMutantEvidence,
    ClosureOutcomeDetails, ClosurePositiveEvidence, ClosurePrerequisiteEvidence, ExactHashReview,
    IndependentVerifierStatus, CLOSURE_CHECKPOINT_SCHEMA, ERR_CLOSURE_CHECKPOINT_INCOMPLETE,
    EXACT_PASS, REQUIRED_EXPERIMENT1_ROWS, REQUIRED_PREREQUISITE_TASKS, REQUIRED_REQUIREMENTS,
};
use pqvcs_server_admission::measurement_checkpoint::MeasurementOutcome;
use pqvcs_server_governance::evidence_operations_checkpoint::EvidenceCoordinateKind;
use pqvcs_server_qualification::evidence_gate::{FreezeTree, HostPlatform};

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
        commit: object_id("closure-checkpoint-commit"),
        tree: object_id("closure-checkpoint-tree"),
    }
}

fn task_bundle(task: &str) -> &'static str {
    hash(&format!("closure-task-bundle/{task}"))
}

fn task_report(task: &str) -> &'static str {
    hash(&format!("closure-task-report/{task}"))
}

fn archive(case_id: &str) -> ClosureArchiveBinding<'static> {
    ClosureArchiveBinding {
        artifact_sha256: hash(&format!("closure/{case_id}/artifact")),
        report_sha256: hash(&format!("closure/{case_id}/report")),
        coordinate_kind: EvidenceCoordinateKind::ImmutableObject,
        immutable_coordinate_verified: true,
        provenance_inferred_from_content: false,
    }
}

fn review(case_id: &str) -> ExactHashReview<'static> {
    ExactHashReview {
        review_artifact_sha256: hash(&format!("closure/{case_id}/review")),
        reviewer_identity: "closure-reviewer.m4",
        reviewer_key_sha256: hash("closure/reviewer-key"),
        independent_review_verified: true,
        exact_hashes_reviewed: true,
        live_mutable_reference_used: false,
    }
}

fn facts() -> ClosureEvidenceFacts {
    ClosureEvidenceFacts {
        inventory_facts_complete: true,
        independent_execution: true,
        no_substitution_verified: true,
        exact_error_positions_complete: true,
        unchanged_refusal_state_verified: true,
        production_profile_granted: false,
        publication_rights_granted: false,
        public_release_action_taken: false,
        narrative_consensus_used: false,
    }
}

fn details(spec: &ClosureCaseSpec) -> ClosureOutcomeDetails {
    match spec.details_kind {
        ClosureDetailsKind::EvidenceGate => ClosureOutcomeDetails::EvidenceGate {
            lanes: 6,
            fuzz_targets: 2,
            mutation_cases: 6,
            production_refusals: 4,
        },
        ClosureDetailsKind::Measurement => ClosureOutcomeDetails::Measurement {
            archived_rows: 255,
            outcome: MeasurementOutcome::TargetsNotAllPassed,
        },
        ClosureDetailsKind::M5Handoff => ClosureOutcomeDetails::M5Handoff {
            df07_rows: 2,
            experiment1_rows: REQUIRED_EXPERIMENT1_ROWS,
            review_topics: 3,
            pass_fail_outcome: MeasurementOutcome::TargetsNotAllPassed,
            time_to_first_saved_change_measured: true,
            matched_original_artifacts_preserved: true,
            storage_packing_not_gc: true,
            forbidden_shorthand_absent: true,
        },
        ClosureDetailsKind::IndependentVerifier => ClosureOutcomeDetails::IndependentVerifier {
            status: IndependentVerifierStatus::Verified,
            positive_vectors: 42,
            negative_vectors: 102,
            mutation_manifest_rows: 12,
            vector_families: 11,
            exit_code: 0,
            executable_full_verifier: true,
            syntax_only_prototype: false,
            production_codec_reuse: false,
            independent_producer_verified: true,
            approved_primitive_boundary_only: true,
        },
        ClosureDetailsKind::PublicRelease => ClosureOutcomeDetails::PublicRelease {
            platforms: 2,
            approved_signoffs: 2,
            sanitized_bytes: 12_345,
            platform_provenance_independent: true,
            source_sanitization_clean: true,
            counsel_clearance_separate: true,
            naming_hold_closed: true,
            publication_rights_granted: false,
            publication_action_taken: false,
        },
        ClosureDetailsKind::FinalRegister => ClosureOutcomeDetails::FinalRegister {
            items: 3,
            open_items: 2,
            refused_items: 1,
            explicit_refusal_cases: 3,
            coordinate_provenance_complete: true,
            exact_register_hash_reviewed: true,
            narrative_consensus_used: false,
        },
    }
}

fn positive(spec: &ClosureCaseSpec) -> ClosurePositiveEvidence<'static> {
    ClosurePositiveEvidence {
        case_id: spec.case_id,
        owning_task: spec.owning_task,
        owning_task_bundle_sha256: task_bundle(spec.owning_task),
        owning_task_report_sha256: task_report(spec.owning_task),
        selector: Box::leak(format!("closure-checkpoint/{}", spec.case_id).into_boxed_str()),
        platform: spec.platform.unwrap_or(HostPlatform::Linux),
        comparison: EXACT_PASS,
        assertions: 12,
        rows: 8,
        missing_rows: 0,
        duplicate_rows: 0,
        archive: archive(spec.case_id),
        review: review(spec.case_id),
        facts: facts(),
        details: details(spec),
    }
}

fn mutant(case_id: &str, mutant_id: &'static str, index: usize) -> ClosureMutantEvidence<'static> {
    let expected_error = Box::leak(format!("ERR_CLOSURE_MUTANT_{index}").into_boxed_str());
    let state = hash(&format!("{case_id}/{mutant_id}/unchanged-state"));
    ClosureMutantEvidence {
        mutant_id,
        selector: Box::leak(format!("closure-checkpoint/{case_id}/{mutant_id}").into_boxed_str()),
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

fn case(spec: &ClosureCaseSpec) -> ClosureCaseEvidence<'static> {
    ClosureCaseEvidence {
        positive: positive(spec),
        mutants: spec
            .mutant_cases
            .iter()
            .enumerate()
            .map(|(index, mutant_id)| mutant(spec.case_id, mutant_id, index.saturating_add(1)))
            .collect(),
    }
}

fn prerequisites() -> Vec<ClosurePrerequisiteEvidence<'static>> {
    REQUIRED_PREREQUISITE_TASKS
        .iter()
        .map(|task| ClosurePrerequisiteEvidence {
            task,
            freeze: freeze(),
            artifact_sha256: task_bundle(task),
            report_sha256: task_report(task),
            status: "closed",
            positive_cases: 4,
            intended_mutant_cases: 2,
            exact_error_positions: 2,
            unchanged_state_verified: true,
        })
        .collect()
}

fn packet() -> ClosureCheckpointPacket<'static> {
    ClosureCheckpointPacket {
        schema_version: CLOSURE_CHECKPOINT_SCHEMA,
        freeze: freeze(),
        evidence_manifest_sha256: hash("closure/evidence-manifest"),
        prerequisites: prerequisites(),
        cases: closure_case_inventory().iter().map(case).collect(),
    }
}

fn incomplete(packet: &ClosureCheckpointPacket<'_>) -> ClosureCheckpointIncomplete {
    match evaluate_closure_checkpoint(freeze(), packet) {
        Err(ClosureCheckpointError::Incomplete(report)) => *report,
        Ok(report) => panic!("closure checkpoint unexpectedly passed: {report:?}"),
    }
}

#[test]
fn positive_checkpoint_composes_exact_closure_inventory() {
    let report = evaluate_closure_checkpoint(freeze(), &packet()).expect("closure checkpoint");
    assert_eq!(report.schema, CLOSURE_CHECKPOINT_SCHEMA);
    assert_eq!(report.prerequisite_tasks, REQUIRED_PREREQUISITE_TASKS.len());
    assert_eq!(report.closure_cases, closure_case_inventory().len());
    assert_eq!(report.requirements, REQUIRED_REQUIREMENTS.len());
    assert_eq!(report.evidence_gate_hosts, 2);
    assert_eq!(report.mutant_cases, 21);
    assert_eq!(
        report.measurement_outcome,
        MeasurementOutcome::TargetsNotAllPassed
    );
    assert_eq!(
        report.m5_pass_fail_outcome,
        MeasurementOutcome::TargetsNotAllPassed
    );
    assert_eq!(
        report.independent_verifier_status,
        IndependentVerifierStatus::Verified
    );
    assert_eq!(report.public_release_signoffs, 2);
    assert_eq!(report.open_unresolved_items, 2);
    assert_eq!(report.refused_unresolved_items, 1);
    assert!(!report.grants_production_qualification());
    assert!(!report.implies_publication_rights());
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
            .any(|row| row.contains("evidence-gate-linux-matrix")),
        "missing case report: {report:?}"
    );
    assert_eq!(packet, before);
}

#[test]
fn wrong_schema_freeze_and_digest_are_explicitly_reported() {
    let mut packet = packet();
    packet.schema_version = "m4-closure-checkpoint/v0";
    packet.freeze.tree = object_id("wrong-tree");
    packet.evidence_manifest_sha256 = "not-a-digest";
    let report = incomplete(&packet);
    assert!(report.wrong_schema_version);
    assert!(report.wrong_freeze_binding);
    assert!(report
        .invalid_archive_digests
        .iter()
        .any(|row| row.contains("packet.evidence-manifest")));
    assert!(report
        .invalid_prerequisites
        .iter()
        .any(|row| row.contains("differs from packet freeze")));
}

#[test]
fn linux_and_windows_cases_must_use_their_own_host_platforms() {
    let mut packet = packet();
    let linux = packet
        .cases
        .iter_mut()
        .find(|case| case.positive.case_id == "evidence-gate-linux-matrix")
        .expect("linux case");
    linux.positive.platform = HostPlatform::Windows;
    let report = incomplete(&packet);
    assert!(report
        .wrong_platform
        .iter()
        .any(|row| row.contains("evidence-gate-linux-matrix") || row.contains("cases[0]")));
}

#[test]
fn live_mutable_review_and_content_provenance_are_rejected() {
    let mut packet = packet();
    let positive = &mut packet.cases[0].positive;
    positive.review.live_mutable_reference_used = true;
    positive.review.exact_hashes_reviewed = false;
    positive.archive.coordinate_kind = EvidenceCoordinateKind::LiveMutableReference;
    positive.archive.provenance_inferred_from_content = true;
    let report = incomplete(&packet);
    assert!(report
        .invalid_reviews
        .iter()
        .any(|row| row.contains("mutable-reference")));
    assert!(report
        .invalid_reviews
        .iter()
        .any(|row| row.contains("exact-hashes")));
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
fn independent_verifier_must_be_executable_independent_and_verified() {
    let mut packet = packet();
    let case = packet
        .cases
        .iter_mut()
        .find(|case| case.positive.case_id == "pre1-df09-independent-verifier")
        .expect("verifier case");
    case.positive.details = ClosureOutcomeDetails::IndependentVerifier {
        status: IndependentVerifierStatus::Unverified,
        positive_vectors: 42,
        negative_vectors: 102,
        mutation_manifest_rows: 12,
        vector_families: 11,
        exit_code: 7,
        executable_full_verifier: false,
        syntax_only_prototype: true,
        production_codec_reuse: true,
        independent_producer_verified: false,
        approved_primitive_boundary_only: false,
    };
    let report = incomplete(&packet);
    assert!(report
        .invalid_outcome_details
        .iter()
        .any(|row| row.contains("expected verified exit 0")));
    assert!(report
        .invalid_outcome_details
        .iter()
        .any(|row| row.contains("syntax-only-prototype")));
    assert!(report
        .invalid_outcome_details
        .iter()
        .any(|row| row.contains("production-codec-reuse")));
    assert!(report
        .invalid_outcome_details
        .iter()
        .any(|row| row.contains("independent-producer")));
}

#[test]
fn m5_handoff_requires_exact_rows_and_explicit_pass_fail_outcome() {
    let mut packet = packet();
    let case = packet
        .cases
        .iter_mut()
        .find(|case| case.positive.case_id == "m5-pre1-handoff-review")
        .expect("m5 case");
    case.positive.details = ClosureOutcomeDetails::M5Handoff {
        df07_rows: 1,
        experiment1_rows: 47,
        review_topics: 2,
        pass_fail_outcome: MeasurementOutcome::NotApplicable,
        time_to_first_saved_change_measured: false,
        matched_original_artifacts_preserved: false,
        storage_packing_not_gc: false,
        forbidden_shorthand_absent: false,
    };
    let report = incomplete(&packet);
    for expected in [
        "df07-rows",
        "experiment1-rows",
        "review-topics",
        "pass-fail-outcome",
        "time-to-first-saved-change",
        "matched-original-artifacts",
        "storage-packing-not-gc",
        "forbidden-shorthand-absent",
    ] {
        assert!(
            report
                .invalid_outcome_details
                .iter()
                .any(|row| row.contains(expected)),
            "missing M5 failure {expected}: {report:?}"
        );
    }
}

#[test]
fn public_release_rights_or_action_are_never_closure_evidence() {
    let mut packet = packet();
    let case = packet
        .cases
        .iter_mut()
        .find(|case| case.positive.case_id == "public-release-gate-review")
        .expect("release case");
    case.positive.details = ClosureOutcomeDetails::PublicRelease {
        platforms: 2,
        approved_signoffs: 2,
        sanitized_bytes: 12_345,
        platform_provenance_independent: true,
        source_sanitization_clean: true,
        counsel_clearance_separate: true,
        naming_hold_closed: true,
        publication_rights_granted: true,
        publication_action_taken: true,
    };
    case.positive.facts.publication_rights_granted = true;
    case.positive.facts.public_release_action_taken = true;
    let report = incomplete(&packet);
    assert!(report
        .rights_or_release_grants
        .iter()
        .any(|row| row.contains("release.rights-or-action")));
    assert!(report
        .rights_or_release_grants
        .iter()
        .any(|row| row.contains("publication-rights")));
    assert!(report
        .rights_or_release_grants
        .iter()
        .any(|row| row.contains("public-release-action")));
}

#[test]
fn final_register_requires_explicit_refusals_provenance_and_no_narrative_consensus() {
    let mut packet = packet();
    let case = packet
        .cases
        .iter_mut()
        .find(|case| case.positive.case_id == "final-unresolved-items-register-review")
        .expect("final register case");
    case.positive.details = ClosureOutcomeDetails::FinalRegister {
        items: 3,
        open_items: 1,
        refused_items: 1,
        explicit_refusal_cases: 1,
        coordinate_provenance_complete: false,
        exact_register_hash_reviewed: false,
        narrative_consensus_used: true,
    };
    case.positive.facts.narrative_consensus_used = true;
    let report = incomplete(&packet);
    for expected in [
        "statuses",
        "explicit-refusals",
        "coordinate-provenance",
        "exact-hash-review",
        "narrative-consensus",
    ] {
        assert!(
            report
                .invalid_outcome_details
                .iter()
                .any(|row| row.contains(expected)),
            "missing final-register failure {expected}: {report:?}"
        );
    }
    assert!(report
        .invalid_facts
        .iter()
        .any(|row| row.contains("narrative-consensus")));
}

#[test]
fn mutants_require_exact_error_position_and_unchanged_state() {
    let mut packet = packet();
    let case = &mut packet.cases[0];
    case.mutants.remove(0);
    case.mutants[0].detected = false;
    case.mutants[0].actual_error = "ERR_DIFFERENT";
    case.mutants[0].actual_position = 99;
    case.mutants[0].durable_state_after_sha256 = hash("changed-state");
    let report = incomplete(&packet);
    assert!(report
        .missing_mutant_cases
        .iter()
        .any(|row| row.contains("wrong-freeze-host")));
    assert!(!report.undetected_mutants.is_empty());
    assert!(!report.inexact_error_mutants.is_empty());
    assert!(!report.inexact_position_mutants.is_empty());
    assert!(!report.changed_refusal_state_mutants.is_empty());
}

#[test]
fn paired_linux_windows_artifacts_must_be_independently_produced() {
    let mut packet = packet();
    let linux_index = packet
        .cases
        .iter()
        .position(|case| case.positive.case_id == "evidence-gate-linux-matrix")
        .expect("linux case");
    let windows_index = packet
        .cases
        .iter()
        .position(|case| case.positive.case_id == "evidence-gate-windows-matrix")
        .expect("windows case");
    packet.cases[windows_index].positive.archive.artifact_sha256 =
        packet.cases[linux_index].positive.archive.artifact_sha256;
    let report = incomplete(&packet);
    assert_eq!(report.non_independent_platform_pairs.len(), 1);
    assert!(report.non_independent_platform_pairs[0]
        .contains("evidence-gate-linux-matrix/evidence-gate-windows-matrix"));
}

#[test]
fn case_rows_are_cross_bound_to_exact_prerequisite_artifacts() {
    let mut packet = packet();
    packet.cases[0].positive.owning_task_report_sha256 = hash("substituted-report");
    let report = incomplete(&packet);
    assert!(report
        .cross_binding_failures
        .iter()
        .any(|row| row.contains("owning-task-binding")));
}

#[test]
fn unknown_duplicate_and_wrong_detail_kind_rows_are_rejected() {
    let mut packet = packet();
    packet.cases.push(packet.cases[0].clone());
    packet.cases[1].positive.case_id = "unknown-closure-case";
    packet.cases[0].positive.details = ClosureOutcomeDetails::FinalRegister {
        items: 1,
        open_items: 1,
        refused_items: 0,
        explicit_refusal_cases: 1,
        coordinate_provenance_complete: true,
        exact_register_hash_reviewed: true,
        narrative_consensus_used: false,
    };
    let report = incomplete(&packet);
    assert!(report
        .duplicate_cases
        .iter()
        .any(|row| row.contains("evidence-gate-linux-matrix")));
    assert!(report
        .unknown_cases
        .iter()
        .any(|row| row.contains("unknown-closure-case")));
    assert!(report
        .missing_cases
        .iter()
        .any(|row| row.contains("evidence-gate-windows-matrix")));
    assert!(report
        .invalid_outcome_details
        .iter()
        .any(|row| row.contains("details-kind")));
}

#[test]
fn prerequisites_must_be_closed_exactly_once_and_hollow_rows_fail() {
    let mut packet = packet();
    packet.prerequisites.remove(0);
    packet.prerequisites[0].positive_cases = 0;
    packet.prerequisites[0].intended_mutant_cases = 0;
    packet.prerequisites[0].exact_error_positions = 1;
    packet.prerequisites[0].status = "open";
    packet.prerequisites[0].unchanged_state_verified = false;
    let report = incomplete(&packet);
    assert!(report
        .invalid_prerequisites
        .iter()
        .any(|row| row.contains("missing")));
    assert!(report
        .invalid_prerequisites
        .iter()
        .any(|row| row.contains("expected closed")));
    assert!(report
        .invalid_prerequisites
        .iter()
        .any(|row| row.contains("hollow positive")));
    assert!(report
        .invalid_prerequisites
        .iter()
        .any(|row| row.contains("unchanged durable refusal state")));
}

#[test]
fn error_code_and_display_are_stable() {
    let mut packet = packet();
    packet.cases.clear();
    let error = evaluate_closure_checkpoint(freeze(), &packet).expect_err("incomplete");
    assert_eq!(error.code(), ERR_CLOSURE_CHECKPOINT_INCOMPLETE);
    assert!(error
        .to_string()
        .contains(ERR_CLOSURE_CHECKPOINT_INCOMPLETE));
}

#[test]
fn inventory_has_unique_cases_mutants_and_exact_requirement_coverage() {
    let mut case_ids = std::collections::BTreeSet::new();
    let mut mutant_ids = std::collections::BTreeSet::new();
    let mut requirements = std::collections::BTreeSet::new();
    for spec in closure_case_inventory() {
        assert!(case_ids.insert(spec.case_id), "duplicate {}", spec.case_id);
        assert!(REQUIRED_PREREQUISITE_TASKS.contains(&spec.owning_task));
        assert!(!spec.mutant_cases.is_empty());
        for mutant in spec.mutant_cases {
            assert!(
                mutant_ids.insert((spec.case_id, *mutant)),
                "duplicate mutant {mutant} in {}",
                spec.case_id
            );
        }
        requirements.extend(spec.requirements.iter().copied());
    }
    assert_eq!(requirements.len(), REQUIRED_REQUIREMENTS.len());
    for requirement in REQUIRED_REQUIREMENTS {
        assert!(requirements.contains(requirement), "missing {requirement}");
    }
}
