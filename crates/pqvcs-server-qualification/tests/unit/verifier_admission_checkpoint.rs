use pqvcs_server_qualification::evidence_gate::FreezeTree;
use std::collections::BTreeSet;
// Feature: m4-server-core, Property AT-01/AT-02/AT-06/AT-08/AT-14/AT-15/AT-C16:
// verifier/admission checkpoint evidence closure and intended-mutant refusal boundaries

use crate::test_fixtures::{freeze, TREE};
use pqvcs_server_qualification::verifier_admission_checkpoint::{
    evaluate_verifier_admission_checkpoint, CheckpointCapability, CheckpointCaseEvidence,
    CheckpointCaseSpec, CrossPlatformComparison, EvidencePlatform, MutantEvidence,
    PositiveEvidence, VerifierAdmissionCheckpointError, VerifierAdmissionIncomplete,
    VerifierAdmissionPacket, VerifierAdmissionVerification, CHECKPOINT_CASES,
    CHECKPOINT_REQUIREMENTS, EXACT_PASS, INVENTORY_SCHEMA_VERSION, PACKET_SCHEMA_VERSION,
};

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SHA_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const SHA_D: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const SHA_E: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

fn positive() -> PositiveEvidence<'static> {
    PositiveEvidence {
        selector: "checkpoint::positive",
        platform: EvidencePlatform::Linux,
        comparison: EXACT_PASS,
        assertions: 3,
        artifact_sha256: SHA_A,
    }
}

fn mutant(mutant_id: &'static str) -> MutantEvidence<'static> {
    MutantEvidence {
        mutant_id,
        selector: "checkpoint::intended_mutant",
        platform: EvidencePlatform::Linux,
        detected: true,
        expected_error: "ERR_INTENDED_MUTANT",
        actual_error: "ERR_INTENDED_MUTANT",
        expected_position: 17,
        actual_position: 17,
        durable_state_before_sha256: SHA_B,
        durable_state_after_sha256: SHA_B,
        artifact_sha256: SHA_C,
    }
}

fn comparison() -> CrossPlatformComparison<'static> {
    CrossPlatformComparison {
        linux_artifact_sha256: SHA_A,
        windows_artifact_sha256: SHA_D,
        linux_output_sha256: SHA_E,
        windows_output_sha256: SHA_E,
        comparison: EXACT_PASS,
    }
}

fn mutant_rows(spec: &CheckpointCaseSpec) -> Vec<MutantEvidence<'static>> {
    spec.mutant_cases.iter().map(|id| mutant(id)).collect()
}

fn complete_cases() -> Vec<CheckpointCaseEvidence<'static>> {
    CHECKPOINT_CASES
        .iter()
        .map(|spec| CheckpointCaseEvidence {
            case_id: spec.case_id,
            positive: positive(),
            mutants: Box::leak(mutant_rows(spec).into_boxed_slice()),
            cross_platform_comparison: spec.requires_cross_platform_comparison.then(comparison),
        })
        .collect()
}

fn packet_cases<'a>(cases: &'a [CheckpointCaseEvidence<'static>]) -> VerifierAdmissionPacket<'a> {
    VerifierAdmissionPacket {
        schema_version: PACKET_SCHEMA_VERSION,
        inventory_schema_version: INVENTORY_SCHEMA_VERSION,
        freeze: freeze(),
        cases,
    }
}

fn complete_packet() -> (Vec<CheckpointCaseEvidence<'static>>, usize) {
    let cases = complete_cases();
    let expected_mutants = CHECKPOINT_CASES
        .iter()
        .map(|spec| spec.mutant_cases.len())
        .sum();
    (cases, expected_mutants)
}

fn report(
    result: Result<VerifierAdmissionVerification, VerifierAdmissionCheckpointError>,
) -> VerifierAdmissionIncomplete {
    match result {
        Err(VerifierAdmissionCheckpointError::Incomplete(report)) => *report,
        Ok(_) => panic!("checkpoint evidence mutant unexpectedly passed"),
    }
}

fn evaluate(
    cases: &[CheckpointCaseEvidence<'static>],
) -> Result<VerifierAdmissionVerification, VerifierAdmissionCheckpointError> {
    evaluate_verifier_admission_checkpoint(freeze(), &packet_cases(cases))
}

#[test]
fn inventory_is_closed_unique_and_covers_every_checkpoint_requirement() {
    let mut case_ids = BTreeSet::new();
    let mut capabilities = BTreeSet::new();
    let mut requirements = BTreeSet::new();
    let mut evidence = BTreeSet::new();
    for spec in CHECKPOINT_CASES {
        assert!(case_ids.insert(spec.case_id), "duplicate case");
        assert!(!spec.requirements.is_empty());
        assert!(!spec.evidence.is_empty());
        assert!(!spec.mutant_cases.is_empty());
        assert_eq!(
            spec.mutant_cases
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .len(),
            spec.mutant_cases.len(),
            "duplicate mutant in {}",
            spec.case_id
        );
        capabilities.insert(spec.capability);
        requirements.extend(spec.requirements.iter().copied());
        evidence.extend(spec.evidence.iter().copied());
    }
    assert_eq!(
        capabilities,
        CheckpointCapability::all().into_iter().collect()
    );
    for requirement in CHECKPOINT_REQUIREMENTS {
        assert!(
            requirements.contains(requirement),
            "inventory does not cover requirement {requirement}"
        );
    }
    assert!(evidence.contains("AT-C16"));
    assert!(CHECKPOINT_CASES
        .iter()
        .any(|spec| spec.requires_cross_platform_comparison));
}

#[test]
fn complete_packet_passes_with_exact_counts() {
    let (cases, expected_mutants) = complete_packet();
    let verified = evaluate(&cases).unwrap();
    assert_eq!(verified.capabilities, 5);
    assert_eq!(verified.positive_cases, CHECKPOINT_CASES.len());
    assert_eq!(verified.mutant_cases, expected_mutants);
    assert_eq!(verified.requirements, CHECKPOINT_REQUIREMENTS.len());
    assert!(verified.evidence_ids >= 20);
    assert_eq!(verified.cross_platform_comparisons, 4);
}

#[test]
fn wrong_schema_freeze_and_malformed_freeze_are_refused() {
    let (cases, _) = complete_packet();
    let mut packet = packet_cases(&cases);
    packet.schema_version = "m4-verifier-admission-packet/v0";
    let first = report(evaluate_verifier_admission_checkpoint(freeze(), &packet));
    assert!(first.wrong_schema_version);

    let mut packet = packet_cases(&cases);
    packet.freeze = FreezeTree {
        commit: TREE,
        tree: "not-a-tree",
    };
    let wrong = report(evaluate_verifier_admission_checkpoint(freeze(), &packet));
    assert!(wrong.wrong_freeze_binding);
    assert_eq!(wrong.invalid_freeze_ids.len(), 1);
}

#[test]
fn missing_unknown_and_duplicate_cases_are_refused() {
    let (mut cases, _) = complete_packet();
    let removed = cases.remove(0).case_id;
    let missing = report(evaluate(&cases));
    assert_eq!(missing.missing_cases, vec![removed.to_owned()]);

    let (mut cases, _) = complete_packet();
    cases[0].case_id = "not-in-inventory";
    let unknown = report(evaluate(&cases));
    assert_eq!(unknown.unknown_cases, vec!["not-in-inventory".to_owned()]);
    assert_eq!(unknown.missing_cases.len(), 1);

    let (mut cases, _) = complete_packet();
    let duplicate = cases[0];
    cases.push(duplicate);
    let duplicate = report(evaluate(&cases));
    assert_eq!(duplicate.duplicate_cases.len(), 1);
}

#[test]
fn hollow_wrong_platform_and_malformed_positive_evidence_are_refused() {
    let (mut cases, _) = complete_packet();
    cases[0].positive.assertions = 0;
    cases[0].positive.comparison = "exit-zero";
    cases[0].positive.platform = EvidencePlatform::Windows;
    cases[0].positive.selector = "not exact";
    cases[0].positive.artifact_sha256 = "bad";
    let failure = report(evaluate(&cases));
    assert_eq!(failure.invalid_positive_evidence.len(), 1);
    assert_eq!(failure.wrong_platform.len(), 1);
    assert_eq!(failure.invalid_text_fields.len(), 1);
    assert!(!failure.invalid_artifact_digests.is_empty());
}

#[test]
fn missing_unknown_duplicate_and_undetected_mutants_are_refused() {
    let (mut cases, _) = complete_packet();
    let dropped = cases[0].mutants[0].mutant_id;
    cases[0].mutants = &cases[0].mutants[1..];
    let missing = report(evaluate(&cases));
    assert!(missing
        .missing_mutant_cases
        .iter()
        .any(|row| row.ends_with(dropped)));

    let (mut cases, _) = complete_packet();
    let mut rows = cases[0].mutants.to_vec();
    rows[0].mutant_id = "producer-invented-mutant";
    rows[1].detected = false;
    rows.push(rows[1]);
    cases[0].mutants = Box::leak(rows.into_boxed_slice());
    let failure = report(evaluate(&cases));
    assert!(failure
        .unknown_mutant_cases
        .iter()
        .any(|row| row.contains("producer-invented-mutant")));
    assert_eq!(failure.undetected_mutants.len(), 2);
    assert_eq!(failure.duplicate_mutant_cases.len(), 1);
}

#[test]
fn inexact_error_position_and_changed_refusal_state_are_refused() {
    let (mut cases, _) = complete_packet();
    let mut rows = cases[0].mutants.to_vec();
    rows[0].actual_error = "ERR_OTHER";
    rows[0].actual_position = 18;
    rows[0].durable_state_after_sha256 = SHA_D;
    cases[0].mutants = Box::leak(rows.into_boxed_slice());
    let failure = report(evaluate(&cases));
    assert_eq!(failure.inexact_error_mutants.len(), 1);
    assert_eq!(failure.inexact_position_mutants.len(), 1);
    assert_eq!(failure.changed_refusal_state_mutants.len(), 1);
}

#[test]
fn malformed_mutant_text_and_state_digests_are_refused() {
    let (mut cases, _) = complete_packet();
    let mut rows = cases[0].mutants.to_vec();
    rows[0].selector = "not exact";
    rows[0].expected_error = "";
    rows[0].actual_error = "";
    rows[0].durable_state_before_sha256 = "bad";
    rows[0].durable_state_after_sha256 = "bad";
    rows[0].artifact_sha256 = "bad";
    cases[0].mutants = Box::leak(rows.into_boxed_slice());
    let failure = report(evaluate(&cases));
    assert_eq!(failure.invalid_text_fields.len(), 3);
    assert_eq!(failure.invalid_artifact_digests.len(), 3);
}

#[test]
fn cross_platform_comparison_closure_and_mutants_are_enforced() {
    let index = CHECKPOINT_CASES
        .iter()
        .position(|spec| spec.case_id == "exact-tree-merge-cross-platform")
        .unwrap();

    let (mut cases, _) = complete_packet();
    cases[index].cross_platform_comparison = None;
    let missing = report(evaluate(&cases));
    assert_eq!(
        missing.missing_cross_platform_comparisons,
        vec!["exact-tree-merge-cross-platform".to_owned()]
    );

    let (mut cases, _) = complete_packet();
    cases[index].cross_platform_comparison = Some(CrossPlatformComparison {
        windows_output_sha256: SHA_B,
        ..comparison()
    });
    let mismatch = report(evaluate(&cases));
    assert_eq!(mismatch.cross_platform_output_mismatches.len(), 1);

    let (mut cases, _) = complete_packet();
    cases[index].cross_platform_comparison = Some(CrossPlatformComparison {
        windows_artifact_sha256: SHA_A,
        ..comparison()
    });
    let copied = report(evaluate(&cases));
    assert_eq!(copied.invalid_cross_platform_comparisons.len(), 1);
}

#[test]
fn unexpected_cross_platform_comparison_is_refused() {
    let index = CHECKPOINT_CASES
        .iter()
        .position(|spec| !spec.requires_cross_platform_comparison)
        .unwrap();
    let (mut cases, _) = complete_packet();
    cases[index].cross_platform_comparison = Some(comparison());
    let failure = report(evaluate(&cases));
    assert_eq!(failure.unexpected_cross_platform_comparisons.len(), 1);
}
