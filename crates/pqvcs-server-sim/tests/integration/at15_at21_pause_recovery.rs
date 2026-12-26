//! Task 4.38 pause and guarded independent recovery controller.
//! Feature: m4-server-core, AT-15/AT-21, requirements 5.4/9.7.
//!
//! The integration evidence uses the real unpublished-work ledger over SimFs
//! and a real task-2.18 personal-recovery authorization. Coverage evaluations
//! are compact verified witnesses from the task-4.33 lane; their mutation is
//! the required negative control.

use std::collections::BTreeMap;

use pqvcs_server_admission::delivery_predicate::VerifiedFinalityCursor;
use pqvcs_server_admission::pause_recovery::{
    DenyObservation, DenyPreemption, FloorReconciliationProof, PauseRecoveryController,
    PauseRecoveryError, PauseRecoveryPins, PausedAction, RecoveryInstallInput, RecoveryReadyInput,
    ReopenInput, VerifiedInstalledRecovery,
};
use pqvcs_server_admission::trace_oracle::AdmissionGate;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_governance::personal_recovery::build_personal_recovery;
use pqvcs_server_hosted::stop_priority::OrdinaryInstallFence;
use pqvcs_server_identity::recovery_authorization::{
    authorize_recovery, RecoveryAuthorization, RecoveryCredential,
};
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_ops::group_boundary::{StorageRole, Tuple};
use pqvcs_server_ops::unpublished_work::{
    HeadroomCharge, ObligationId, ObligationInput, ObligationKind, UnpublishedWorkError,
    UnpublishedWorkLedger, UnpublishedWorkLimits, WorkCharge, WorkLane,
};
use pqvcs_server_proofs::publication_roles::PUBLICATION_DIGEST_BYTES;
use pqvcs_server_proofs::witness_intake_reconciliation::{
    ProtectedWriteDecision, ProtectedWriteEvaluation, ProtectedWriteRefusal,
    ReconciliationClockStatus,
};
use pqvcs_server_sim::SimFs;

use crate::at15_personal_recovery::{
    authorization_input, derive_key, fixture, sign_challenges, verified_signatures,
};

use pqvcs_server_sim_test_support::charge;
fn ivl(lo: u64, hi: u64) -> TimeIntervalMs {
    TimeIntervalMs::new(lo, hi).expect("valid test interval")
}

fn obligation_input(
    id: u64,
    domain: [u8; 16],
    account: [u8; 16],
    kind: ObligationKind,
    direct: WorkCharge,
) -> ObligationInput {
    ObligationInput {
        id: ObligationId::from_u64(id),
        domain,
        account,
        generation: id,
        kind,
        direct,
        headroom: HeadroomCharge::ZERO,
    }
}

fn latch_input(domain: [u8; 16]) -> ObligationInput {
    obligation_input(
        1,
        domain,
        [0xaa; 16],
        ObligationKind::ClosedLatch,
        charge(1, 64, 0, 0, 128),
    )
}

pub(crate) fn open_latched(domain: [u8; 16]) -> UnpublishedWorkLedger<SimFs> {
    open_latched_with_limits(domain, UnpublishedWorkLimits::finite_domain())
}

fn open_latched_with_limits(
    domain: [u8; 16],
    limits: UnpublishedWorkLimits,
) -> UnpublishedWorkLedger<SimFs> {
    let (mut ledger, report) =
        UnpublishedWorkLedger::recover(SimFs::new(), limits, BTreeMap::new())
            .expect("empty ledger opens");
    assert_eq!(report.events_replayed, 0);
    let latch = ledger.reserve(latch_input(domain)).expect("latch reserves");
    ledger
        .commit(latch.id, 3, HeadroomCharge::ZERO)
        .expect("latch becomes durable");
    ledger
}

fn healthy_evaluation() -> ProtectedWriteEvaluation {
    ProtectedWriteEvaluation {
        decision: ProtectedWriteDecision::Allowed,
        pair_clock: ReconciliationClockStatus::Affirmative,
        obligation_clock: ReconciliationClockStatus::Affirmative,
        check_clock: ReconciliationClockStatus::Affirmative,
        witness_check_intersection_size: Some(2),
        refusals: Vec::new(),
    }
}

fn uncovered_evaluation() -> ProtectedWriteEvaluation {
    ProtectedWriteEvaluation {
        decision: ProtectedWriteDecision::Refused,
        pair_clock: ReconciliationClockStatus::Affirmative,
        obligation_clock: ReconciliationClockStatus::Stale,
        check_clock: ReconciliationClockStatus::Affirmative,
        witness_check_intersection_size: Some(2),
        refusals: vec![ProtectedWriteRefusal::UncoveredObligations],
    }
}

fn floor(generation: u64) -> FloorReconciliationProof {
    FloorReconciliationProof::new(generation, generation, generation, generation)
}

fn recovery_obligation(domain: [u8; 16], account: [u8; 16], direct: WorkCharge) -> ObligationInput {
    obligation_input(2, domain, account, ObligationKind::OrdinaryGroup, direct)
}

fn cursor(domain: [u8; 16], repo_log: [u8; 16], cut: u64, root_fill: u8) -> VerifiedFinalityCursor {
    VerifiedFinalityCursor {
        domain,
        repo_log,
        publication_size: cut.saturating_mul(2),
        publication_root: [root_fill; PUBLICATION_DIGEST_BYTES],
        note_digest: [root_fill.wrapping_add(1); PUBLICATION_DIGEST_BYTES],
        cut_size: cut,
        cut_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![root_fill; 48],
        },
    }
}

fn empty_hwm() -> Tuple {
    Tuple {
        count: 0,
        end: StorageRole::B.header_len(),
        root: vec![0; 48],
    }
}

fn install_fence(old_hwm: Tuple, deny_generation: u64) -> OrdinaryInstallFence {
    OrdinaryInstallFence {
        old_hwm,
        deny_generation,
        dependent_lineages: Vec::new(),
    }
}

fn installed_hwm(root_fill: u8) -> Tuple {
    Tuple {
        count: 2,
        end: StorageRole::B.header_len() + 16,
        root: vec![root_fill; 48],
    }
}

fn real_authorization() -> (
    crate::at15_personal_recovery::Fixture,
    pqvcs_server_governance::personal_recovery::PersonalRecoveryChallenge,
    RecoveryAuthorization,
) {
    let fixture = fixture();
    let challenge = build_personal_recovery(fixture.input.clone()).expect("recovery challenge");
    let packages = sign_challenges(&fixture, &challenge);
    let submission = challenge.bind_packages(&packages).expect("bound packages");
    assert_eq!(submission.packages.len(), 5);
    let credential = RecoveryCredential {
        typed_pk: fixture
            .input
            .pins
            .state
            .personal_credential
            .clone()
            .expect("personal credential"),
    };
    let signatures = verified_signatures(&challenge);
    let input = authorization_input(
        &fixture.input.pins.state,
        &credential,
        &challenge,
        &signatures,
    );
    let authorization =
        authorize_recovery(input, &derive_key).expect("valid recovery authorization");
    (fixture, challenge, authorization)
}

#[test]
fn at15_at21_positive_paused_publication_recovery_coverage_and_reopen() {
    let (fixture, challenge, authorization) = real_authorization();
    let pins = fixture.input.pins;
    let controller_pins = PauseRecoveryPins::new(
        pins.domain,
        pins.journal,
        pins.identity_log,
        pins.journal,
        NativeHash::Sha384,
        StorageRole::B,
        200,
    )
    .expect("controller pins");
    let mut controller = PauseRecoveryController::new_paused(controller_pins);
    let mut ledger = open_latched(pins.domain);

    // Paused stops ordinary power gains, not publication/finality work.
    controller
        .authorize_action(PausedAction::PublishPair)
        .expect("pair publication continues while paused");
    controller
        .authorize_action(PausedAction::DeriveFinality)
        .expect("finality derivation continues while paused");
    assert_eq!(
        controller.authorize_action(PausedAction::OrdinaryAdmission),
        Err(PauseRecoveryError::OrdinaryAdmissionRefused)
    );

    let evaluation = healthy_evaluation();
    let obligation = recovery_obligation(pins.domain, pins.account, charge(1, 96, 16, 16, 256));
    let ready = RecoveryReadyInput {
        now: ivl(10, 100),
        floor: floor(7),
        coverage: &evaluation,
        obligation: obligation.clone(),
        durability_fault: false,
        fork_fault: false,
    };
    let permit = controller
        .enter_recovery_ready(ready, &mut ledger)
        .expect("healthy guarded recovery admission");
    assert_eq!(controller.gate(), AdmissionGate::RecoveryReady);
    assert_eq!(permit.reservation().lane, WorkLane::Ordinary);
    assert_eq!(permit.floor_generation(), 7);

    // A mutated payload is not the transaction bound by the independent authorization.
    let mismatched = RecoveryInstallInput {
        permit: permit.clone(),
        owner: pins.account,
        subject_payload: b"mutated recovery payload",
        prestate: &pins.state,
        authorization: &authorization,
        policy_epoch: pins.policy_epoch,
        parent: &challenge.scope.parent,
        prior_policy: &challenge.scope.prior_policy,
        at_ms: 50,
        current_floor_generation: 7,
        install_fence: install_fence(empty_hwm(), 7),
        current_hwm: empty_hwm(),
    };
    assert_eq!(
        controller.authorize_recovery_install(mismatched, &ledger),
        Err(PauseRecoveryError::RecoveryAuthorizationMismatch)
    );
    assert_eq!(controller.gate(), AdmissionGate::RecoveryReady);

    let stale_fence = RecoveryInstallInput {
        permit: permit.clone(),
        owner: pins.account,
        subject_payload: &challenge.subject_payload,
        prestate: &pins.state,
        authorization: &authorization,
        policy_epoch: pins.policy_epoch,
        parent: &challenge.scope.parent,
        prior_policy: &challenge.scope.prior_policy,
        at_ms: 50,
        current_floor_generation: 7,
        install_fence: install_fence(empty_hwm(), 6),
        current_hwm: empty_hwm(),
    };
    assert_eq!(
        controller.authorize_recovery_install(stale_fence, &ledger),
        Err(PauseRecoveryError::InstallFenceMismatch)
    );
    assert_eq!(controller.gate(), AdmissionGate::Paused);

    // A failed install-fence guard pauses the substate but does not consume or
    // replace the exact reserved transaction. A fresh healthy re-poll admits it again.
    let permit = controller
        .enter_recovery_ready(
            RecoveryReadyInput {
                now: ivl(20, 100),
                floor: floor(7),
                coverage: &evaluation,
                obligation: obligation.clone(),
                durability_fault: false,
                fork_fault: false,
            },
            &mut ledger,
        )
        .expect("same exact recovery may be re-polled after a guard failure");
    assert_eq!(controller.gate(), AdmissionGate::RecoveryReady);

    let install_input = RecoveryInstallInput {
        permit: permit.clone(),
        owner: pins.account,
        subject_payload: &challenge.subject_payload,
        prestate: &pins.state,
        authorization: &authorization,
        policy_epoch: pins.policy_epoch,
        parent: &challenge.scope.parent,
        prior_policy: &challenge.scope.prior_policy,
        at_ms: 50,
        current_floor_generation: 7,
        install_fence: install_fence(empty_hwm(), 7),
        current_hwm: empty_hwm(),
    };
    let install_permit = controller
        .authorize_recovery_install(install_input, &ledger)
        .expect("exact independently authorized kind-8 admitted");
    let hwm = installed_hwm(0x77);
    let operations_before = ledger.storage().operation_count();
    assert_eq!(
        controller.mark_recovery_installed(
            &install_permit,
            b"wrong subject",
            hwm.clone(),
            21,
            HeadroomCharge::ZERO,
            &mut ledger,
        ),
        Err(PauseRecoveryError::RecoveryPermitMismatch)
    );
    assert_eq!(
        ledger.storage().operation_count(),
        operations_before,
        "a mismatched subject cannot consume the install permit or capacity"
    );
    let resolution = controller
        .mark_recovery_installed(
            &install_permit,
            &challenge.subject_payload,
            hwm.clone(),
            21,
            HeadroomCharge::ZERO,
            &mut ledger,
        )
        .expect("ordinary capacity commits after durable install");
    assert_eq!(resolution.id, permit.obligation_id());
    assert_eq!(controller.gate(), AdmissionGate::Paused);
    assert!(controller.recovery_coverage_pending());

    // A later deny never undoes installed immutable history. It does keep the
    // gate paused until the new ticket is covered and all guards re-poll healthy.
    assert_eq!(
        controller.observe_deny_floor(
            DenyObservation {
                floor_generation: 8,
                resolution_generation: 22,
                consumed: HeadroomCharge::ZERO,
            },
            &mut ledger,
        ),
        Ok(DenyPreemption::AfterInstallNoUndo)
    );
    assert_eq!(controller.gate(), AdmissionGate::Paused);

    // Restart reconstruction is fail-closed: the durable install fact is enough
    // to retain the coverage inhibition, but never enough to clear it.
    let restart_evidence = VerifiedInstalledRecovery::new(
        obligation.clone(),
        permit.reservation().clone(),
        8,
        hwm,
        StorageRole::B,
        NativeHash::Sha384,
    )
    .expect("internally exact restart evidence");
    let mut controller =
        PauseRecoveryController::recovered_paused(controller_pins, Some(restart_evidence))
            .expect("controller reconstructs installed recovery");
    assert!(controller.recovery_coverage_pending());
    assert_eq!(
        controller.reopen(
            ReopenInput {
                now: ivl(110, 150),
                floor: floor(8),
                coverage: &evaluation,
                durability_fault: false,
                fork_fault: false,
            },
            &ledger,
        ),
        Err(PauseRecoveryError::RecoveryCoverageMissing)
    );

    let short_cursor = cursor(pins.domain, pins.journal, 1, 0x77);
    assert_eq!(
        controller.record_recovery_coverage(short_cursor),
        Err(PauseRecoveryError::RecoveryCoverageMissing)
    );
    assert!(
        controller.recovery_coverage_pending(),
        "a cursor behind the installed HWM never clears recovery coverage"
    );

    let covering = cursor(pins.domain, pins.journal, 2, 0x77);
    controller
        .record_recovery_coverage(covering)
        .expect("verified finality covers installed recovery");
    assert!(!controller.recovery_coverage_pending());

    let reopen = ReopenInput {
        now: ivl(110, 150),
        floor: floor(8),
        coverage: &evaluation,
        durability_fault: false,
        fork_fault: false,
    };
    assert_eq!(
        controller
            .reopen(reopen, &ledger)
            .expect("healthy positive reopens"),
        AdmissionGate::Open
    );
    controller
        .authorize_action(PausedAction::OrdinaryAdmission)
        .expect("ordinary admission restored");
    assert!(
        !controller.restored_actor_inhibited(),
        "successful reopen completes the exact recovery lifecycle"
    );
    controller
        .authorize_action(PausedAction::RestoredActorAdmission)
        .expect("covered restored actor may be admitted");
}

#[test]
fn at21_negative_uncovered_ticket_guard_fails_before_mutation() {
    let (fixture, _challenge, _authorization) = real_authorization();
    let pins = fixture.input.pins;
    let controller_pins = PauseRecoveryPins::new(
        pins.domain,
        pins.journal,
        pins.identity_log,
        pins.journal,
        NativeHash::Sha384,
        StorageRole::B,
        200,
    )
    .expect("controller pins");
    let mut controller = PauseRecoveryController::new_paused(controller_pins);
    let mut ledger = open_latched(pins.domain);
    let uncovered = uncovered_evaluation();
    let obligation = recovery_obligation(pins.domain, pins.account, charge(1, 96, 0, 0, 128));
    let healthy = healthy_evaluation();
    controller
        .enter_recovery_ready(
            RecoveryReadyInput {
                now: ivl(10, 100),
                floor: floor(7),
                coverage: &healthy,
                obligation: obligation.clone(),
                durability_fault: false,
                fork_fault: false,
            },
            &mut ledger,
        )
        .expect("healthy first admission enters recovery-ready");
    assert_eq!(controller.gate(), AdmissionGate::RecoveryReady);
    let operations_before = ledger.storage().operation_count();
    let refusal = controller.enter_recovery_ready(
        RecoveryReadyInput {
            now: ivl(10, 100),
            floor: floor(7),
            coverage: &uncovered,
            obligation,
            durability_fault: false,
            fork_fault: false,
        },
        &mut ledger,
    );
    assert_eq!(
        refusal,
        Err(PauseRecoveryError::CoverageGuardRefused(vec![
            ProtectedWriteRefusal::UncoveredObligations
        ]))
    );
    assert_eq!(controller.gate(), AdmissionGate::Paused);
    assert_eq!(
        ledger.storage().operation_count(),
        operations_before,
        "coverage refusal happens before any ledger mutation"
    );

    let reopen_refusal = controller.reopen(
        ReopenInput {
            now: ivl(10, 100),
            floor: floor(7),
            coverage: &uncovered,
            durability_fault: false,
            fork_fault: false,
        },
        &ledger,
    );
    assert_eq!(
        reopen_refusal,
        Err(PauseRecoveryError::CoverageGuardRefused(vec![
            ProtectedWriteRefusal::UncoveredObligations
        ]))
    );
    assert_eq!(controller.gate(), AdmissionGate::Paused);
}

#[test]
fn at15_negative_capacity_and_safety_reserve_are_not_recovery_power() {
    let (fixture, _challenge, _authorization) = real_authorization();
    let pins = fixture.input.pins;
    let controller_pins = PauseRecoveryPins::new(
        pins.domain,
        pins.journal,
        pins.identity_log,
        pins.journal,
        NativeHash::Sha384,
        StorageRole::B,
        200,
    )
    .expect("controller pins");
    let evaluation = healthy_evaluation();

    // A safety-lane obligation is rejected before the ledger is consulted.
    let mut controller = PauseRecoveryController::new_paused(controller_pins);
    let mut ledger = open_latched(pins.domain);
    let safety = obligation_input(
        2,
        pins.domain,
        pins.account,
        ObligationKind::SafetyPowerReduction,
        charge(1, 32, 0, 0, 32),
    );
    let operations_before = ledger.storage().operation_count();
    assert_eq!(
        controller.enter_recovery_ready(
            RecoveryReadyInput {
                now: ivl(10, 100),
                floor: floor(7),
                coverage: &evaluation,
                obligation: safety,
                durability_fault: false,
                fork_fault: false,
            },
            &mut ledger,
        ),
        Err(PauseRecoveryError::RecoveryLaneNotOrdinary)
    );
    assert_eq!(ledger.storage().operation_count(), operations_before);

    // The preallocated durable CLOSED latch is a prerequisite even when all
    // semantic guards are positive.
    let (mut unlatched, _) = UnpublishedWorkLedger::recover(
        SimFs::new(),
        UnpublishedWorkLimits::finite_domain(),
        BTreeMap::new(),
    )
    .expect("empty unlatched ledger opens");
    let mut controller_without_latch = PauseRecoveryController::new_paused(controller_pins);
    let latch_refusal = controller_without_latch.enter_recovery_ready(
        RecoveryReadyInput {
            now: ivl(10, 100),
            floor: floor(7),
            coverage: &evaluation,
            obligation: recovery_obligation(pins.domain, pins.account, charge(1, 96, 0, 0, 128)),
            durability_fault: false,
            fork_fault: false,
        },
        &mut unlatched,
    );
    assert!(matches!(
        latch_refusal,
        Err(PauseRecoveryError::Ledger(
            UnpublishedWorkError::ClosedLatchMissing
        ))
    ));

    // Whole-group ordinary capacity is enforced by the durable ledger. The
    // last exactly available frame is usable; the next frame is not.
    let mut limited = UnpublishedWorkLimits::finite_domain();
    limited.max_ordinary_frames = 2;
    let mut exact_controller = PauseRecoveryController::new_paused(controller_pins);
    let mut exact_ledger = open_latched_with_limits(pins.domain, limited);
    exact_controller
        .enter_recovery_ready(
            RecoveryReadyInput {
                now: ivl(10, 100),
                floor: floor(7),
                coverage: &evaluation,
                obligation: recovery_obligation(
                    pins.domain,
                    pins.account,
                    charge(2, 96, 0, 0, 128),
                ),
                durability_fault: false,
                fork_fault: false,
            },
            &mut exact_ledger,
        )
        .expect("exactly sufficient ordinary capacity admits the whole group");

    let mut controller = PauseRecoveryController::new_paused(controller_pins);
    let mut ledger = open_latched_with_limits(pins.domain, limited);
    let too_large = recovery_obligation(pins.domain, pins.account, charge(3, 96, 0, 0, 128));
    let refusal = controller
        .enter_recovery_ready(
            RecoveryReadyInput {
                now: ivl(10, 100),
                floor: floor(7),
                coverage: &evaluation,
                obligation: too_large,
                durability_fault: false,
                fork_fault: false,
            },
            &mut ledger,
        )
        .expect_err("whole-group ordinary capacity is mandatory");
    assert!(matches!(
        refusal,
        PauseRecoveryError::Ledger(UnpublishedWorkError::GroupLimitExceeded { .. })
            | PauseRecoveryError::Ledger(UnpublishedWorkError::LaneLimitExceeded {
                lane: WorkLane::Ordinary,
                ..
            })
    ));
    assert_eq!(controller.gate(), AdmissionGate::Paused);
}

#[test]
fn at15_negative_new_deny_preempts_uninstalled_recovery_and_aborts_capacity() {
    let (fixture, _challenge, _authorization) = real_authorization();
    let pins = fixture.input.pins;
    let controller_pins = PauseRecoveryPins::new(
        pins.domain,
        pins.journal,
        pins.identity_log,
        pins.journal,
        NativeHash::Sha384,
        StorageRole::B,
        200,
    )
    .expect("controller pins");
    let mut controller = PauseRecoveryController::new_paused(controller_pins);
    let mut ledger = open_latched(pins.domain);
    let evaluation = healthy_evaluation();
    let obligation = recovery_obligation(pins.domain, pins.account, charge(1, 96, 0, 0, 128));
    let permit = controller
        .enter_recovery_ready(
            RecoveryReadyInput {
                now: ivl(10, 100),
                floor: floor(7),
                coverage: &evaluation,
                obligation: obligation.clone(),
                durability_fault: false,
                fork_fault: false,
            },
            &mut ledger,
        )
        .expect("guarded recovery admission");
    assert_eq!(controller.gate(), AdmissionGate::RecoveryReady);

    // A crash after the durable reserve but before the controller response is
    // retried exactly: ledger replay selects the same ordinary reservation and
    // the fail-closed controller can admit only that same transaction again.
    let mut fs = ledger.into_storage();
    fs.crash();
    let (mut ledger, report) =
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new())
            .expect("ledger recovers reserved work");
    assert_eq!(report.active_obligations, vec![permit.obligation_id()]);
    let mut controller = PauseRecoveryController::new_paused(controller_pins);
    let retry_permit = controller
        .enter_recovery_ready(
            RecoveryReadyInput {
                now: ivl(10, 100),
                floor: floor(7),
                coverage: &evaluation,
                obligation,
                durability_fault: false,
                fork_fault: false,
            },
            &mut ledger,
        )
        .expect("exact retry converges after crash");
    assert_eq!(retry_permit, permit);

    assert_eq!(
        controller.observe_deny_floor(
            DenyObservation {
                floor_generation: 8,
                resolution_generation: 12,
                consumed: HeadroomCharge::ZERO,
            },
            &mut ledger,
        ),
        Ok(DenyPreemption::BeforeInstall)
    );
    assert_eq!(controller.gate(), AdmissionGate::Paused);
    assert!(controller.active_recovery_permit().is_none());
    assert!(
        ledger.reservation(ObligationId::from_u64(2)).is_some(),
        "terminal reservation remains auditable"
    );
}

#[test]
fn at15_negative_expired_recovery_proof_returns_paused_before_install_authority() {
    let (fixture, challenge, authorization) = real_authorization();
    let pins = fixture.input.pins;
    let controller_pins = PauseRecoveryPins::new(
        pins.domain,
        pins.journal,
        pins.identity_log,
        pins.journal,
        NativeHash::Sha384,
        StorageRole::B,
        200,
    )
    .expect("controller pins");
    let mut controller = PauseRecoveryController::new_paused(controller_pins);
    let mut ledger = open_latched(pins.domain);
    let evaluation = healthy_evaluation();
    let obligation = recovery_obligation(pins.domain, pins.account, charge(1, 96, 0, 0, 128));
    controller
        .enter_recovery_ready(
            RecoveryReadyInput {
                now: ivl(10, 100),
                floor: floor(7),
                coverage: &evaluation,
                obligation: obligation.clone(),
                durability_fault: false,
                fork_fault: false,
            },
            &mut ledger,
        )
        .expect("healthy guarded recovery admission");

    let expired = RecoveryInstallInput {
        permit: controller
            .active_recovery_permit()
            .expect("active recovery permit"),
        owner: pins.account,
        subject_payload: &challenge.subject_payload,
        prestate: &pins.state,
        authorization: &authorization,
        policy_epoch: pins.policy_epoch,
        parent: &challenge.scope.parent,
        prior_policy: &challenge.scope.prior_policy,
        at_ms: 101,
        current_floor_generation: 7,
        install_fence: install_fence(empty_hwm(), 7),
        current_hwm: empty_hwm(),
    };
    assert_eq!(
        controller.authorize_recovery_install(expired, &ledger),
        Err(PauseRecoveryError::RecoveryProofExpired)
    );
    assert_eq!(controller.gate(), AdmissionGate::Paused);
    assert_eq!(
        controller.authorize_action(PausedAction::OrdinaryAdmission),
        Err(PauseRecoveryError::OrdinaryAdmissionRefused)
    );

    // Expiry does not consume the exact reserved transaction. A fresh guarded
    // re-poll is required before the same payload can receive install authority.
    let permit = controller
        .enter_recovery_ready(
            RecoveryReadyInput {
                now: ivl(20, 100),
                floor: floor(7),
                coverage: &evaluation,
                obligation,
                durability_fault: false,
                fork_fault: false,
            },
            &mut ledger,
        )
        .expect("fresh re-poll after expiry");
    let fresh = RecoveryInstallInput {
        permit,
        owner: pins.account,
        subject_payload: &challenge.subject_payload,
        prestate: &pins.state,
        authorization: &authorization,
        policy_epoch: pins.policy_epoch,
        parent: &challenge.scope.parent,
        prior_policy: &challenge.scope.prior_policy,
        at_ms: 50,
        current_floor_generation: 7,
        install_fence: install_fence(empty_hwm(), 7),
        current_hwm: empty_hwm(),
    };
    controller
        .authorize_recovery_install(fresh, &ledger)
        .expect("same exact transaction can install after a fresh healthy guard");
}
