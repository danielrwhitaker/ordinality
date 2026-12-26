use pqvcs_server_admission::delivery_predicate::VerifiedFinalityCursor;
use pqvcs_server_admission::pause_recovery::{affirmative_coverage, validate_recovery_obligation};
use pqvcs_server_admission::pause_recovery::{
    FloorReconciliationProof, PauseRecoveryController, PauseRecoveryError, PauseRecoveryPins,
    PausedAction,
};
use pqvcs_server_admission::trace_oracle::AdmissionGate;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_ops::group_boundary::StorageRole;
use pqvcs_server_ops::unpublished_work::WorkCharge;
use pqvcs_server_ops::unpublished_work::{
    HeadroomCharge, ObligationId, ObligationInput, ObligationKind,
};
use pqvcs_server_proofs::publication_roles::PUBLICATION_DIGEST_BYTES;
use pqvcs_server_proofs::witness_intake_reconciliation::{
    ProtectedWriteEvaluation, ProtectedWriteRefusal, ReconciliationClockStatus,
};

const DOMAIN: [u8; 16] = [1; 16];
const JOURNAL: [u8; 16] = [2; 16];
const IDENTITY: [u8; 16] = [3; 16];
const REPO: [u8; 16] = [4; 16];
const ACCOUNT: [u8; 16] = [5; 16];

fn pins() -> PauseRecoveryPins {
    PauseRecoveryPins::new(
        DOMAIN,
        JOURNAL,
        IDENTITY,
        REPO,
        NativeHash::Sha384,
        StorageRole::B,
        1_000,
    )
    .expect("valid pins")
}

fn evaluation() -> ProtectedWriteEvaluation {
    ProtectedWriteEvaluation {
        decision:
            pqvcs_server_proofs::witness_intake_reconciliation::ProtectedWriteDecision::Allowed,
        pair_clock: ReconciliationClockStatus::Affirmative,
        obligation_clock: ReconciliationClockStatus::Affirmative,
        check_clock: ReconciliationClockStatus::Affirmative,
        witness_check_intersection_size: Some(2),
        refusals: Vec::new(),
    }
}

fn cursor(cut: u64, fill: u8) -> VerifiedFinalityCursor {
    VerifiedFinalityCursor {
        domain: DOMAIN,
        repo_log: REPO,
        publication_size: cut.saturating_mul(2),
        publication_root: [fill; PUBLICATION_DIGEST_BYTES],
        note_digest: [fill.wrapping_add(1); PUBLICATION_DIGEST_BYTES],
        cut_size: cut,
        cut_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill; 48],
        },
    }
}

#[test]
fn paused_permits_publication_finality_and_export_but_not_power() {
    let controller = PauseRecoveryController::new_paused(pins());
    for action in [
        PausedAction::PublishPair,
        PausedAction::VerifyQuorum,
        PausedAction::DeriveFinality,
        PausedAction::ExportExistingEvidence,
        PausedAction::SettleAcceptedWork,
        PausedAction::ExpireUncommitted,
        PausedAction::StopIntake,
        PausedAction::StopDisposition,
        PausedAction::AuthenticateRecovery,
    ] {
        controller.authorize_action(action).expect("paused lane");
    }
    assert_eq!(
        controller.authorize_action(PausedAction::OrdinaryAdmission),
        Err(PauseRecoveryError::OrdinaryAdmissionRefused)
    );
    assert_eq!(
        controller.authorize_action(PausedAction::RestoredActorAdmission),
        Err(PauseRecoveryError::ActionRefused("restoredActorAdmission"))
    );
}

#[test]
fn floor_reconciliation_requires_one_exact_generation() {
    assert_eq!(
        FloorReconciliationProof::new(7, 7, 7, 7)
            .reconciled_generation()
            .expect("reconciled"),
        7
    );
    assert_eq!(
        FloorReconciliationProof::new(7, 7, 7, 8).reconciled_generation(),
        Err(PauseRecoveryError::FloorNotReconciled)
    );
}

#[test]
fn coverage_guard_requires_affirmative_independent_clocks() {
    affirmative_coverage(&evaluation()).expect("healthy evaluation");
    let mut uncovered = evaluation();
    uncovered.decision =
        pqvcs_server_proofs::witness_intake_reconciliation::ProtectedWriteDecision::Refused;
    uncovered.obligation_clock = ReconciliationClockStatus::Stale;
    uncovered.refusals = vec![ProtectedWriteRefusal::UncoveredObligations];
    assert_eq!(
        affirmative_coverage(&uncovered),
        Err(PauseRecoveryError::CoverageGuardRefused(vec![
            ProtectedWriteRefusal::UncoveredObligations
        ]))
    );
}

#[test]
fn finality_is_monotonic_and_same_cut_conflict_is_fork_halt() {
    let mut controller = PauseRecoveryController::new_paused(pins());
    controller
        .record_verified_finality(cursor(3, 0x11))
        .expect("first cursor");
    controller
        .record_verified_finality(cursor(4, 0x22))
        .expect("newer cursor");
    assert_eq!(
        controller.record_verified_finality(cursor(3, 0x11)),
        Err(PauseRecoveryError::FinalityRegression)
    );
    assert_eq!(
        controller.record_verified_finality(cursor(4, 0x23)),
        Err(PauseRecoveryError::FinalityConflict("cutRoot"))
    );
    assert_eq!(controller.gate(), AdmissionGate::ForkHalt);
}

#[test]
fn obligation_kind_must_be_ordinary_whole_group() {
    let mut obligation = ObligationInput {
        id: ObligationId::from_u64(9),
        domain: DOMAIN,
        account: ACCOUNT,
        generation: 1,
        kind: ObligationKind::OrdinaryGroup,
        direct: WorkCharge {
            journal_frames: 1,
            event_bytes: 64,
            referenced_bytes: 0,
            proof_replay_bytes: 0,
            history_bytes: 64,
        },
        headroom: HeadroomCharge::ZERO,
    };
    validate_recovery_obligation(&pins(), &obligation).expect("ordinary group");
    obligation.kind = ObligationKind::SafetyPowerReduction;
    assert_eq!(
        validate_recovery_obligation(&pins(), &obligation),
        Err(PauseRecoveryError::RecoveryLaneNotOrdinary)
    );
}
