use crate::test_fixtures::{freeze, COMMIT};
use pqvcs_server_qualification::final_unresolved_register::sha256_bytes;
use pqvcs_server_qualification::final_unresolved_register::{
    canonical_final_unresolved_items_sha256, evaluate_final_unresolved_register,
    ApprovalDisposition, ApprovalScope, CodingAuthorization, EvidenceCoordinate, ExactHashApproval,
    ExplicitRefusalEvidence, FinalItemStatus, FinalUnresolvedItem, FinalUnresolvedItemsRegister,
    FinalUnresolvedPacket, FinalUnresolvedRegisterError, PrerequisiteEvidence, ScopeDisposition,
    CODING_AUTHORIZATION_SCHEMA, ERR_FINAL_UNRESOLVED_REGISTER_INCOMPLETE,
    EXACT_HASH_APPROVAL_SCHEMA, EXPLICIT_REFUSAL_EVIDENCE_SCHEMA,
    FINAL_UNRESOLVED_ITEMS_REGISTER_SCHEMA, FINAL_UNRESOLVED_PACKET_SCHEMA,
    PREREQUISITE_EVIDENCE_SCHEMA, REQUIRED_PREREQUISITE_TASKS,
};

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SHA_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const SHA_D: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const SHA_E: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const SHA_F: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const SHA_1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SHA_2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const SHA_3: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const SHA_4: &str = "4444444444444444444444444444444444444444444444444444444444444444";

fn scopes() -> [ScopeDisposition; 4] {
    [
        ScopeDisposition {
            scope: ApprovalScope::ResearchText,
            disposition: ApprovalDisposition::Approved,
        },
        ScopeDisposition {
            scope: ApprovalScope::CandidateSpecFreeze,
            disposition: ApprovalDisposition::Approved,
        },
        ScopeDisposition {
            scope: ApprovalScope::ImplementationAuthorization,
            disposition: ApprovalDisposition::NotApproved,
        },
        ScopeDisposition {
            scope: ApprovalScope::DeploymentQualification,
            disposition: ApprovalDisposition::NotApproved,
        },
    ]
}
fn approval<'a>(scopes: &'a [ScopeDisposition]) -> ExactHashApproval<'a> {
    ExactHashApproval {
        schema_version: EXACT_HASH_APPROVAL_SCHEMA,
        freeze: freeze(),
        independent_review_artifact_sha256: SHA_1,
        reviewer_identity: "independent-reviewer-01",
        reviewer_key_sha256: SHA_2,
        reviewer_independence_verified: true,
        review_exact_scope_verified: true,
        review_precedes_approval_verified: true,
        approval_artifact_sha256: SHA_3,
        founder_identity: "founder-01",
        founder_key_sha256: SHA_4,
        founder_human_verified: true,
        approval_exact_scope_verified: true,
        requirements_sha256: SHA_A,
        design_sha256: SHA_B,
        tasks_sha256: SHA_C,
        decision_log_sha256: SHA_D,
        evidence_manifest_sha256: SHA_E,
        capability_dag_sha256: SHA_F,
        unresolved_decision_register_sha256: SHA_1,
        scope_dispositions: scopes,
        silent_edits_invalidate_approval: true,
        input_digest_changes_reopen_dependents: true,
    }
}
fn coding() -> CodingAuthorization<'static> {
    CodingAuthorization {
        schema_version: CODING_AUTHORIZATION_SCHEMA,
        freeze: freeze(),
        artifact_sha256: SHA_A,
        authorization_sha256: SHA_B,
        authorizer_identity: "founder-01",
        authorizer_key_sha256: SHA_4,
        human_authorizer_verified: true,
        exact_scope_verified: true,
        separate_from_founder_approval_verified: true,
        after_preconditions_verified: true,
        implementation_authorization_granted: true,
        deployment_qualification_granted: false,
        public_release_granted: false,
    }
}
fn prerequisites() -> Vec<PrerequisiteEvidence<'static>> {
    REQUIRED_PREREQUISITE_TASKS
        .iter()
        .enumerate()
        .map(|(index, task)| PrerequisiteEvidence {
            schema_version: PREREQUISITE_EVIDENCE_SCHEMA,
            task,
            freeze: freeze(),
            status: "closed",
            artifact_sha256: if index % 2 == 0 { SHA_A } else { SHA_B },
            report_sha256: if index % 2 == 0 { SHA_C } else { SHA_D },
            positive_cases: 2,
            intended_mutant_cases: 1,
            exact_error_positions: 1,
            unchanged_state_verified: true,
        })
        .collect()
}
fn item() -> FinalUnresolvedItem<'static> {
    FinalUnresolvedItem {
        id: "EV-FORMAL-RERUN",
        owner: "formal-lead",
        gate: "8.100-closure-review",
        evidence_sha256: SHA_A,
        founder_dependency: "none",
        closing_evidence: "exact-hash-independent-rerun-evidence",
        invalidation_rule: "any input digest change invalidates dependent closure",
        coordinate: EvidenceCoordinate::ImmutableObject {
            object_sha256: SHA_A,
        },
        coordinate_provenance_independently_verified: true,
        status: FinalItemStatus::Open,
        refusal: ExplicitRefusalEvidence {
            schema_version: EXPLICIT_REFUSAL_EVIDENCE_SCHEMA,
            dependent_claim: "production-deployment",
            artifact_sha256: SHA_C,
            startup_refusal_cases: 1,
            profile_refusal_cases: 2,
            exact_error_positions: 3,
            unchanged_state_verified: true,
            explicit_refusal_verified: true,
            not_represented_as_qualified: true,
        },
    }
}
fn register<'a>(items: &'a [FinalUnresolvedItem<'a>]) -> FinalUnresolvedItemsRegister<'a> {
    let hash = canonical_final_unresolved_items_sha256(items);
    FinalUnresolvedItemsRegister {
        schema_version: FINAL_UNRESOLVED_ITEMS_REGISTER_SCHEMA,
        freeze: freeze(),
        register_sha256: Box::leak(hash.into_boxed_str()),
        review_artifact_sha256: SHA_D,
        reviewer_identity: "register-reviewer-01",
        reviewer_key_sha256: SHA_2,
        reviewer_independence_verified: true,
        exact_register_hash_reviewed: true,
        items,
    }
}
fn packet<'a>(
    scopes: &'a [ScopeDisposition],
    prerequisites: &'a [PrerequisiteEvidence<'a>],
    items: &'a [FinalUnresolvedItem<'a>],
) -> FinalUnresolvedPacket<'a> {
    FinalUnresolvedPacket {
        schema_version: FINAL_UNRESOLVED_PACKET_SCHEMA,
        freeze: freeze(),
        evidence_manifest_sha256: SHA_E,
        exact_hash_approval: approval(scopes),
        coding_authorization: coding(),
        prerequisites,
        register: register(items),
    }
}

#[test]
fn complete_packet_is_accepted_without_closing_or_qualifying_items() {
    let scopes = scopes();
    let prerequisites = prerequisites();
    let items = vec![item()];
    let packet = packet(&scopes, &prerequisites, &items);
    let verified = evaluate_final_unresolved_register(freeze(), &packet).unwrap();
    assert_eq!(verified.prerequisites, 8);
    assert_eq!(verified.unresolved_items, 1);
    assert_eq!(verified.open_items, 1);
    assert_eq!(verified.explicit_refusal_cases, 3);
    assert!(!verified.closes_unresolved_items());
    assert!(!verified.qualifies_dependent_claims());
}

#[test]
fn mutated_row_invalidates_canonical_register_hash_with_exact_error() {
    let scopes = scopes();
    let prerequisites = prerequisites();
    let mut changed = item();
    changed.owner = "other-owner";
    let items = vec![changed];
    let mut packet = packet(&scopes, &prerequisites, &items);
    packet.register.register_sha256 = SHA_B;
    let error = evaluate_final_unresolved_register(freeze(), &packet).unwrap_err();
    let FinalUnresolvedRegisterError::Incomplete(report) = error;
    assert_eq!(report.register_failures.len(), 1);
    assert!(report.register_failures[0].contains("canonical final row closure"));
}

#[test]
fn live_mutable_coordinate_fails_closed_instead_of_becoming_provenance() {
    let scopes = scopes();
    let prerequisites = prerequisites();
    let mut changed = item();
    changed.coordinate = EvidenceCoordinate::LiveMutableReference {
        reference: "branch:main",
    };
    let items = vec![changed];
    let packet = packet(&scopes, &prerequisites, &items);
    let error = evaluate_final_unresolved_register(freeze(), &packet).unwrap_err();
    let FinalUnresolvedRegisterError::Incomplete(report) = error;
    assert!(!report.coordinate_failures.is_empty());
}

#[test]
fn missing_prerequisite_is_reported_at_exact_machine_position() {
    let scopes = scopes();
    let mut prerequisites = prerequisites();
    prerequisites.retain(|row| row.task != "8.4");
    let items = vec![item()];
    let packet = packet(&scopes, &prerequisites, &items);
    let error = evaluate_final_unresolved_register(freeze(), &packet).unwrap_err();
    let message = error.to_string();
    assert!(message.contains(ERR_FINAL_UNRESOLVED_REGISTER_INCOMPLETE));
    assert!(message.contains("missing_prerequisites=1"));
    let FinalUnresolvedRegisterError::Incomplete(report) = error;
    assert_eq!(report.missing_prerequisites, vec!["8.4"]);
}

#[test]
fn hollow_refusal_matrix_is_not_qualification_evidence() {
    let scopes = scopes();
    let prerequisites = prerequisites();
    let mut changed = item();
    changed.refusal.startup_refusal_cases = 0;
    changed.refusal.exact_error_positions = 2;
    let items = vec![changed];
    let packet = packet(&scopes, &prerequisites, &items);
    let error = evaluate_final_unresolved_register(freeze(), &packet).unwrap_err();
    let FinalUnresolvedRegisterError::Incomplete(report) = error;
    assert!(!report.refusal_failures.is_empty());
}

#[test]
fn immutable_reproducible_coordinate_kinds_are_positive_evidence() {
    let scopes = scopes();
    let prerequisites = prerequisites();
    let mut repository = item();
    repository.id = "EV-REPOSITORY-COORDINATE";
    repository.coordinate = EvidenceCoordinate::RepositoryCommitPath {
        commit: COMMIT,
        path: "artifacts/evidence/object.bin",
        object_sha256: SHA_A,
    };
    let mut generated = item();
    generated.id = "EV-GENERATED-REPLACEMENT";
    generated.coordinate = EvidenceCoordinate::GeneratedReplacement {
        replacement_text_sha256: SHA_A,
        generator_sha256: SHA_B,
        input_manifest_sha256: SHA_C,
        reproduction_evidence_sha256: SHA_D,
    };
    let mut extracted = item();
    extracted.id = "EV-EXTRACTED-RANGE";
    extracted.coordinate = EvidenceCoordinate::ExtractedLineRange {
        source_object_sha256: SHA_B,
        start_line: 10,
        end_line: 12,
        extracted_text_sha256: SHA_A,
    };
    let mut unavailable = item();
    unavailable.id = "EV-UNAVAILABLE-ORIGINAL";
    unavailable.coordinate = EvidenceCoordinate::UnavailableOriginal {
        unavailability_declaration_sha256: SHA_D,
        replacement: Box::new(EvidenceCoordinate::GeneratedReplacement {
            replacement_text_sha256: SHA_A,
            generator_sha256: SHA_B,
            input_manifest_sha256: SHA_C,
            reproduction_evidence_sha256: SHA_D,
        }),
    };
    let items = vec![repository, generated, extracted, unavailable];
    let packet = packet(&scopes, &prerequisites, &items);
    let verified = evaluate_final_unresolved_register(freeze(), &packet).unwrap();
    assert_eq!(verified.unresolved_items, 4);
}

#[test]
fn approval_after_independent_review_is_an_exact_authority_mutant() {
    let scopes = scopes();
    let prerequisites = prerequisites();
    let items = vec![item()];
    let mut packet = packet(&scopes, &prerequisites, &items);
    packet.exact_hash_approval.review_precedes_approval_verified = false;
    let error = evaluate_final_unresolved_register(freeze(), &packet).unwrap_err();
    let FinalUnresolvedRegisterError::Incomplete(report) = error;
    assert!(report
        .approval_failures
        .iter()
        .any(|failure| failure.contains("must precede founder approval")));
}

#[test]
fn narrative_consensus_is_not_a_closure_decision() {
    let scopes = scopes();
    let prerequisites = prerequisites();
    let mut changed = item();
    changed.closing_evidence = "narrative consensus of reviewers";
    let items = vec![changed];
    let packet = packet(&scopes, &prerequisites, &items);
    let error = evaluate_final_unresolved_register(freeze(), &packet).unwrap_err();
    let FinalUnresolvedRegisterError::Incomplete(report) = error;
    assert!(report
        .invalid_items
        .iter()
        .any(|failure| failure.contains("narrative consensus")));
}

#[test]
fn sha256_matches_nist_fips_180_4_vectors() {
    let hex = |bytes: &[u8]| -> String {
        sha256_bytes(bytes)
            .into_iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    assert_eq!(
        hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    // 55, 56, and 64 byte padding boundary lengths.
    assert_eq!(
        hex(&[b'a'; 55]),
        "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
    );
    assert_eq!(
        hex(&[b'a'; 56]),
        "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
    );
    assert_eq!(
        hex(&[b'a'; 64]),
        "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
    );
}
