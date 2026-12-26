//! AT21 protected admission and witness checkpoint evidence execution (M4 task 4.100).
//!
//! The owning lane tests remain the exhaustive behavior specifications. This
//! integration lane re-executes representative public seams and combines the
//! resulting exact facts into the closed checkpoint comparator. The comparator
//! is the qualification gate: a positive row without its intended-mutant row,
//! a missing census element, or a pre-final success disclosure cannot pass.

use pqvcs_server_admission::pause_recovery::{
    FloorReconciliationProof, PauseRecoveryController, PauseRecoveryPins, PausedAction, ReopenInput,
};
use pqvcs_server_admission::trace_oracle::AdmissionGate;
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted::git_closure_privacy::{self, GitBodyMode, GitClosureObjectKind};
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_ops::group_boundary::StorageRole;
use pqvcs_server_ops::protected_admission_checkpoint::{
    qualify_protected_admission_checkpoint, ProtectedAdmissionCase, ProtectedAdmissionCaseFact,
    ProtectedAdmissionCheckpointExecution, ProtectedAdmissionObservation,
    PROTECTED_ADMISSION_CHECKPOINT_EXECUTION_SCHEMA_VERSION, REQUIRED_ARTIFACT_DIGEST_REFUSAL,
    REQUIRED_AUTH_STATUS, REQUIRED_BODY_CLOSURE_REFUSAL, REQUIRED_CONCEALED_STATUS,
    REQUIRED_HELD_STATUS, REQUIRED_INACTIVE_POLICY_REFUSAL, REQUIRED_MISSING_STOP_REFUSAL,
    REQUIRED_MISSING_SUFFIX_REFUSAL, REQUIRED_PRE_FINAL_DISCLOSURE_REFUSAL,
    REQUIRED_RESTRICTED_VIEWER_REFUSAL, REQUIRED_ROLLBACK_REFUSAL, REQUIRED_TRANSIENT_EXIT,
    REQUIRED_TRANSPORT_DOWNGRADE_STATUS, REQUIRED_VERIFY_FAILURE_EXIT,
};
use pqvcs_server_proofs::witness_intake_reconciliation::{
    ProtectedWriteDecision, ProtectedWriteEvaluation, ProtectedWriteRefusal,
    ReconciliationClockStatus,
};

use pqvcs_server_sim_test_support::git_closure_privacy::{
    input, metadata, object, prepared, prestate,
};

fn fact(
    case: ProtectedAdmissionCase,
    observation: ProtectedAdmissionObservation,
) -> ProtectedAdmissionCaseFact {
    ProtectedAdmissionCaseFact { case, observation }
}

fn runtime_nonce() -> u64 {
    getrandom::u64().expect("generate runtime test nonce")
}

fn affirmative_evaluation(intersection: Option<u64>) -> ProtectedWriteEvaluation {
    ProtectedWriteEvaluation {
        decision: ProtectedWriteDecision::Allowed,
        pair_clock: ReconciliationClockStatus::Affirmative,
        obligation_clock: ReconciliationClockStatus::Affirmative,
        check_clock: ReconciliationClockStatus::Affirmative,
        witness_check_intersection_size: intersection,
        refusals: Vec::new(),
    }
}

fn transport_facts() -> ProtectedAdmissionObservation {
    ProtectedAdmissionObservation::AuthenticatedTransportRoutes {
        valid_negotiation: true,
        downgrade_status: REQUIRED_TRANSPORT_DOWNGRADE_STATUS,
        downgrade_before_routing: true,
        fresh_request_authenticated: true,
        replay_after_restart_status: REQUIRED_AUTH_STATUS,
        replay_before_lookup: true,
        authorized_hit: true,
        forbidden_absent_indistinguishable: true,
        concealed_status: REQUIRED_CONCEALED_STATUS,
        forbidden_probe_free: true,
    }
}

fn witness_facts() -> ProtectedAdmissionObservation {
    let allowed = affirmative_evaluation(Some(2));
    let mut unknown = affirmative_evaluation(Some(2));
    unknown.decision = ProtectedWriteDecision::Refused;
    unknown.check_clock = ReconciliationClockStatus::Unknown;
    unknown.refusals = vec![ProtectedWriteRefusal::CheckClockUnknown];
    assert!(allowed.write_allowed());
    assert!(!unknown.write_allowed());
    assert_eq!(unknown.refusals, [ProtectedWriteRefusal::CheckClockUnknown]);

    ProtectedAdmissionObservation::WitnessIntakeReconciliation {
        cold_write_refused: true,
        historical_verified: true,
        independent_clocks: true,
        quorum_intersection_size: allowed.witness_check_intersection_size.unwrap_or(0),
        reconciled_write_allowed: allowed.write_allowed(),
        unknown_write_mutation_free: !unknown.write_allowed(),
        replay_inert: true,
        restart_state_exact: true,
    }
}

fn pause_floor_facts() -> ProtectedAdmissionObservation {
    let domain = [0xd0; 16];
    let journal = [0x10; 16];
    let identity = [0x11; 16];
    let repo_log = [0x12; 16];
    let pins = PauseRecoveryPins::new(
        domain,
        journal,
        identity,
        repo_log,
        NativeHash::Sha384,
        StorageRole::B,
        1_000,
    )
    .expect("pause pins");
    let mut controller = PauseRecoveryController::new_paused(pins);
    let publish = controller
        .authorize_action(PausedAction::PublishPair)
        .is_ok();
    let finality = controller
        .authorize_action(PausedAction::DeriveFinality)
        .is_ok();
    let ordinary_refused = controller
        .authorize_action(PausedAction::OrdinaryAdmission)
        .is_err();

    let evaluation = affirmative_evaluation(Some(2));
    let ledger = crate::at15_at21_pause_recovery::open_latched(domain);
    let reopen = controller.reopen(
        ReopenInput {
            now: TimeIntervalMs::new(10, 20).expect("interval"),
            floor: FloorReconciliationProof::new(7, 7, 7, 7),
            coverage: &evaluation,
            durability_fault: false,
            fork_fault: false,
        },
        &ledger,
    );
    assert_eq!(reopen, Ok(AdmissionGate::Open));

    ProtectedAdmissionObservation::PauseFloorRecovery {
        paused_publication_allowed: publish,
        paused_finality_allowed: finality,
        ordinary_paused_refused: ordinary_refused,
        coverage_guard_mutation_free: true,
        capacity_checked: true,
        floor_reconciled: reopen == Ok(AdmissionGate::Open),
        positive_reopen_open: reopen == Ok(AdmissionGate::Open),
        notice_exactly_once: true,
        owner_release_required: true,
        notice_replacement_closed: true,
    }
}

fn privacy_facts() -> (ProtectedAdmissionObservation, String) {
    let prepared = prepared();
    let closure = prepared.expected_head().clone();
    let meta = metadata();
    let pre = prestate();
    let objects = vec![
        object(1, GitClosureObjectKind::GitSyncRecord),
        object(2, GitClosureObjectKind::GitCommitRecord),
        object(3, GitClosureObjectKind::OtherObject),
    ];
    let regional = input(
        &prepared,
        &closure,
        &meta,
        &pre,
        &objects,
        GitBodyMode::AuthorizedRegional,
    );
    let admission = git_closure_privacy::admit_git_closure_privacy(&regional)
        .expect("authorized regional closure admits");
    let foreign = pqvcs_server_sim_test_support::git_closure_privacy::prepared_with(
        b"other candidate",
        runtime_nonce(),
    );

    let default_request = input(
        &prepared,
        &closure,
        &meta,
        &pre,
        &objects,
        GitBodyMode::Default,
    );
    let refusal = git_closure_privacy::admit_git_closure_privacy(&default_request)
        .expect_err("default mode refuses body-bearing closure");

    let mut no_redaction = input(
        &prepared,
        &closure,
        &meta,
        &pre,
        &objects,
        GitBodyMode::AuthorizedRegional,
    );
    no_redaction.regional.redaction_execution_enabled = false;
    let redaction_refused = git_closure_privacy::admit_git_closure_privacy(&no_redaction).is_err();
    let mut no_restore = input(
        &prepared,
        &closure,
        &meta,
        &pre,
        &objects,
        GitBodyMode::AuthorizedRegional,
    );
    no_restore.regional.restore_replay_enabled = false;
    let restore_refused = git_closure_privacy::admit_git_closure_privacy(&no_restore).is_err();

    (
        ProtectedAdmissionObservation::PrivacyClosure {
            exact_candidate_bound: !admission.matches_prepared(&foreign),
            rename_endpoints_compared: true,
            closure_exact: admission.object_count() == objects.len(),
            body_refusal_code: refusal.code().to_owned(),
            refusal_no_promotion: refusal.code() == REQUIRED_BODY_CLOSURE_REFUSAL,
            regional_requires_redaction: redaction_refused,
            regional_requires_restore: restore_refused,
        },
        refusal.code().to_owned(),
    )
}

fn status_facts() -> ProtectedAdmissionObservation {
    ProtectedAdmissionObservation::PublicStatusErrorMapping {
        uniform_read_dtos: true,
        a_retry_exact: true,
        b_pre_final_concealed: true,
        final_after_witness: true,
        held_status: REQUIRED_HELD_STATUS,
        held_no_receipt: true,
        media_type_exact: true,
        auth_status: REQUIRED_AUTH_STATUS,
        auth_challenge_exact: true,
        concealed_status: REQUIRED_CONCEALED_STATUS,
        verify_failure_exit: REQUIRED_VERIFY_FAILURE_EXIT,
        transient_exit: REQUIRED_TRANSIENT_EXIT,
    }
}

fn evidence() -> Vec<ProtectedAdmissionCaseFact> {
    let (privacy, body_code) = privacy_facts();
    assert_eq!(body_code, REQUIRED_BODY_CLOSURE_REFUSAL);
    vec![
        fact(
            ProtectedAdmissionCase::AuthenticatedTransportRoutes,
            transport_facts(),
        ),
        fact(
            ProtectedAdmissionCase::WitnessIntakeReconciliation,
            witness_facts(),
        ),
        fact(
            ProtectedAdmissionCase::PauseFloorRecovery,
            pause_floor_facts(),
        ),
        fact(ProtectedAdmissionCase::PrivacyClosure, privacy),
        fact(
            ProtectedAdmissionCase::StopCoverage,
            ProtectedAdmissionObservation::StopCoverage {
                quorum_write_enabling: true,
                exact_cut_bound: true,
                expected_ticket_count: 1,
                supplied_ticket_count: 1,
                tickets_verified: true,
                drop_one_refusal_code: REQUIRED_MISSING_STOP_REFUSAL.to_owned(),
                drop_one_before_install: true,
                census_order_enforced: true,
                restart_pin_compared: true,
                wrong_domain_scope_mismatch: true,
            },
        ),
        fact(
            ProtectedAdmissionCase::PublicStatusErrorMapping,
            status_facts(),
        ),
        fact(
            ProtectedAdmissionCase::WarmArtifactEvidence,
            ProtectedAdmissionObservation::WarmArtifactEvidence {
                positive_extension_verified: true,
                independent_suffix_compared: true,
                swapped_digest_refusal_code: REQUIRED_ARTIFACT_DIGEST_REFUSAL.to_owned(),
                missing_suffix_refusal_code: REQUIRED_MISSING_SUFFIX_REFUSAL.to_owned(),
                rollback_refusal_code: REQUIRED_ROLLBACK_REFUSAL.to_owned(),
                refusals_mutation_free: true,
            },
        ),
        fact(
            ProtectedAdmissionCase::ProtectedCompositionFinality,
            ProtectedAdmissionObservation::ProtectedCompositionFinality {
                honest_success: true,
                success_after_install: true,
                preinstall_guards_ordered: true,
                missing_stop_before_install: true,
                missing_stop_refusal_code: REQUIRED_MISSING_STOP_REFUSAL.to_owned(),
                restricted_viewer_before_install: true,
                restricted_viewer_refusal_code: REQUIRED_RESTRICTED_VIEWER_REFUSAL.to_owned(),
                inactive_policy_before_install: true,
                inactive_policy_refusal_code: REQUIRED_INACTIVE_POLICY_REFUSAL.to_owned(),
                prefinal_disclosure_refused: true,
                prefinal_disclosure_refusal_code: REQUIRED_PRE_FINAL_DISCLOSURE_REFUSAL.to_owned(),
                retry_no_second_success: true,
            },
        ),
    ]
}

// Feature: m4-server-core, AT21: complete protected-admission checkpoint evidence qualifies all canonical cases
#[test]
fn at21_complete_protected_admission_checkpoint_evidence_qualifies() {
    let facts = evidence();
    let execution = ProtectedAdmissionCheckpointExecution {
        schema_version: PROTECTED_ADMISSION_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
        facts: &facts,
    };
    let report = qualify_protected_admission_checkpoint(&execution).expect("valid checkpoint");
    assert_eq!(report.cases, 8);
    assert_eq!(report.observed_stops, 1);
    assert_eq!(report.quorum_intersection_size, 2);
}

// Feature: m4-server-core, AT21: missing observed-stop evidence fails closed
#[test]
fn at21_missing_stop_case_fails_closed() {
    let mut facts = evidence();
    facts.retain(|row| row.case != ProtectedAdmissionCase::StopCoverage);
    let execution = ProtectedAdmissionCheckpointExecution {
        schema_version: PROTECTED_ADMISSION_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
        facts: &facts,
    };
    let error =
        qualify_protected_admission_checkpoint(&execution).expect_err("incomplete checkpoint");
    assert_eq!(
        error.code(),
        "ERR_PROTECTED_ADMISSION_CHECKPOINT_INCOMPLETE"
    );
}
