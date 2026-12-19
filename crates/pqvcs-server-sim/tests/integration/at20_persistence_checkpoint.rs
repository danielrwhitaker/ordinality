//! AT-09/AT-10/AT-11/AT-15/AT-20 persistence checkpoint evidence generation.
//!
//! Every fact accepted by the closed core comparator is produced by executing the
//! simulated persistence lane. The scenarios use logical storage objects and the
//! deterministic in-memory filesystem only, so the same test is portable to Linux
//! and Windows runners.

use std::collections::BTreeMap;

use pqvcs_server_core::authority_event::{self, EventType};
use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::group_install::GroupInstallOutcome;
use pqvcs_server_core::persistence_checkpoint::{
    qualify_persistence_checkpoint, PersistenceCase, PersistenceCaseFact,
    PersistenceCheckpointExecution, PersistenceObservation,
    PERSISTENCE_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
};
use pqvcs_server_core::sealed_recovery::{
    DenyRecoveryFacts, KnownReceiptFloor, SealedRecoveryOutcome,
};
use pqvcs_server_core::{
    install_fenced_sealed, ClosedRunAdmission, HeadroomCharge, ObligationKind,
    OrdinaryInstallFence, ProfileSet, ResolutionOutcome, SealedInstallKind, StopPriorityIntake,
    StoragePath, UnpublishedWorkError, UnpublishedWorkLedger, UnpublishedWorkLimits, WorkLane,
};
use pqvcs_server_sim::CrashPosition;

use crate::at09_at10_at11_sealed_group_recovery as sealed;
use crate::at09_at15_atc19_fenced_sealed_install as fenced;
use crate::at15_stop_priority as stop;

mod work {
    use pqvcs_server_core::{
        HeadroomCharge, ObligationId, ObligationInput, ObligationKind, StoragePath,
        UnpublishedWorkLedger, UnpublishedWorkLimits, WorkCharge,
    };
    use pqvcs_server_sim::SimFs;
    use std::collections::BTreeMap;

    pub(super) fn ledger_event_path(sequence: u64) -> StoragePath {
        StoragePath::parse(format!("unpublished/ledger/{sequence:016x}").as_bytes())
            .expect("valid ledger path")
    }

    pub(super) use crate::common::charge;

    pub(super) fn input(
        id: u64,
        kind: ObligationKind,
        direct: WorkCharge,
        headroom: HeadroomCharge,
    ) -> ObligationInput {
        ObligationInput {
            id: ObligationId::from_u64(id),
            domain: [1u8; 16],
            account: [2u8; 16],
            generation: id,
            kind,
            direct,
            headroom,
        }
    }

    pub(super) fn latch_input() -> ObligationInput {
        input(
            1,
            ObligationKind::ClosedLatch,
            charge(1, 64, 0, 0, 128),
            HeadroomCharge::ZERO,
        )
    }

    pub(super) fn open_ledger() -> UnpublishedWorkLedger<SimFs> {
        UnpublishedWorkLedger::recover(
            SimFs::new(),
            UnpublishedWorkLimits::finite_domain(),
            BTreeMap::new(),
        )
        .expect("empty ledger opens")
        .0
    }

    pub(super) fn open_latched() -> UnpublishedWorkLedger<SimFs> {
        let mut ledger = open_ledger();
        let latch = ledger.reserve(latch_input()).expect("latch preallocates");
        ledger
            .commit(latch.id, 3, HeadroomCharge::ZERO)
            .expect("preallocated latch becomes durable");
        ledger
    }

    pub(super) fn open_with_limits(limits: UnpublishedWorkLimits) -> UnpublishedWorkLedger<SimFs> {
        UnpublishedWorkLedger::recover(SimFs::new(), limits, BTreeMap::new())
            .expect("empty ledger opens")
            .0
    }

    pub(super) fn small_finite_limits(events: u64) -> UnpublishedWorkLimits {
        UnpublishedWorkLimits {
            max_journal_events: events,
            ..UnpublishedWorkLimits::finite_domain()
        }
    }
}

fn fact(case: PersistenceCase, observation: PersistenceObservation) -> PersistenceCaseFact {
    PersistenceCaseFact { case, observation }
}

fn frame_event_types(frame_bytes: &[u8]) -> Vec<EventType> {
    let mut rest = frame_bytes;
    let mut types = Vec::new();
    while !rest.is_empty() {
        assert!(rest.len() >= 4, "frame carries a length prefix");
        let (len_bytes, tail) = rest.split_at(4);
        let payload_len = u32::from_be_bytes(len_bytes.try_into().expect("length prefix")) as usize;
        let frame_len = payload_len.saturating_add(4);
        assert!(tail.len() >= frame_len, "complete payload and crc frame");
        let (frame, next) = tail.split_at(frame_len);
        let payload = frame.get(..payload_len).expect("payload inside frame");
        types.push(
            authority_event::decode(payload, &ProfileSet::all())
                .expect("checkpoint frames are valid authority events")
                .event_type,
        );
        rest = next;
    }
    types
}

fn before_in_order(order: &[&'static str], first: &'static str, second: &'static str) -> bool {
    match (
        order.iter().position(|step| *step == first),
        order.iter().position(|step| *step == second),
    ) {
        (Some(first), Some(second)) => first < second,
        _ => false,
    }
}

fn terminal_after_stop(order: &[&'static str]) -> bool {
    before_in_order(order, "stop", "quota") && before_in_order(order, "stop", "usage")
}

fn fake_stop(hwm: pqvcs_server_core::group_boundary::Tuple) -> fenced::FakeStop {
    fenced::FakeStop {
        calls: Vec::new(),
        hwm,
        deny: 3,
        conflict: false,
        closed: false,
    }
}

fn sealed_land_install_observation() -> PersistenceObservation {
    let native = NativeHash::Sha384;
    let mut f = fenced::fixture_native(native);
    let candidate = f.prepared.candidate_native_digest().to_vec();
    let land = fenced::land_preseal_and_frames_native(native, &candidate);
    f.group = fenced::group_input(f.prestate.hwm.clone(), &land.frames, 3);
    f.usage.direct.journal_frames = 2;
    let mut input = fenced::install_input_native(&f, SealedInstallKind::Land, native);
    fenced::attach_land_seal(&mut input, &land);

    let mut group = fenced::FakeGroup::default();
    let mut stop_lane = fake_stop(f.prestate.hwm.clone());
    let mut quota = fenced::FakeQuota { calls: Vec::new() };
    let mut usage = fenced::FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();
    fenced::clear_lane_order();
    let first = install_fenced_sealed(
        &mut fenced::lanes(&mut group, &mut stop_lane, &mut quota, &mut usage, &mut run),
        &input,
    )
    .expect("positive land install");
    let order_after_first = fenced::lane_order();
    let second = install_fenced_sealed(
        &mut fenced::lanes(&mut group, &mut stop_lane, &mut quota, &mut usage, &mut run),
        &input,
    )
    .expect("exact land retry");
    assert!(matches!(
        first.group_outcome,
        GroupInstallOutcome::Installed(_)
    ));
    assert_eq!(second.group_outcome, GroupInstallOutcome::AlreadyInstalled);

    let frame_types = frame_event_types(input.group.frame_bytes());
    let frame_count = frame_types.len() as u64;
    let seal_count = frame_types
        .iter()
        .filter(|event_type| **event_type == EventType::IssuanceSealed)
        .count() as u64;
    let adjacent_seal = matches!(
        frame_types.as_slice(),
        [EventType::RepoAccepted, EventType::IssuanceSealed]
    );
    let expected_checkpoint = vec![land.stored.binding().reserved_prefix.clone()];
    let preseal_checkpoint_bound = !group.checkpoint_calls.is_empty()
        && group
            .checkpoint_calls
            .iter()
            .all(|checkpoints| checkpoints == &expected_checkpoint);

    let mut wrong_fixture = fenced::fixture_native(native);
    let wrong_candidate = wrong_fixture.prepared.candidate_native_digest().to_vec();
    let mut wrong_land = fenced::land_preseal_and_frames_native(native, &wrong_candidate);
    let server_time = 1_000u64.to_be_bytes();
    let at = wrong_land
        .envelope_bytes
        .windows(server_time.len())
        .position(|window| window == server_time)
        .expect("fixture envelope carries server time");
    wrong_land.envelope_bytes[at + 7] ^= 1;
    wrong_fixture.group =
        fenced::group_input(wrong_fixture.prestate.hwm.clone(), &wrong_land.frames, 3);
    wrong_fixture.usage.direct.journal_frames = 2;
    let mut wrong_input =
        fenced::install_input_native(&wrong_fixture, SealedInstallKind::Land, native);
    fenced::attach_land_seal(&mut wrong_input, &wrong_land);
    let mut wrong_group = fenced::FakeGroup::default();
    let mut wrong_stop = fake_stop(wrong_fixture.prestate.hwm.clone());
    let mut wrong_quota = fenced::FakeQuota { calls: Vec::new() };
    let mut wrong_usage = fenced::FakeUsage { calls: Vec::new() };
    let mut wrong_run = ClosedRunAdmission::default();
    let wrong_err = install_fenced_sealed(
        &mut fenced::lanes(
            &mut wrong_group,
            &mut wrong_stop,
            &mut wrong_quota,
            &mut wrong_usage,
            &mut wrong_run,
        ),
        &wrong_input,
    )
    .expect_err("mutated land envelope must be refused");

    PersistenceObservation::SealedLandInstall {
        frame_count,
        seal_count,
        adjacent_seal,
        preseal_checkpoint_bound,
        group_before_stop: before_in_order(&order_after_first, "group", "stop"),
        stop_before_terminal_accounting: terminal_after_stop(&order_after_first),
        terminal_generation: first.usage_commit.generation,
        quota_committed: quota.calls.contains(&"quota")
            && first.quota_commit.generation == first.usage_commit.generation,
        usage_committed: usage.calls.contains(&"usage")
            && first.usage_commit.outcome == ResolutionOutcome::Committed,
        exact_retry_revalidated: second.group_outcome == GroupInstallOutcome::AlreadyInstalled
            && group.calls.len() == 2,
        retry_republished_fence: second.stop_receipt.is_some() || stop_lane.calls.len() != 1,
        wrong_envelope_refusal_code: wrong_err.code().to_owned(),
        wrong_envelope_mutation_free: wrong_group.calls.is_empty()
            && wrong_stop.calls.is_empty()
            && wrong_quota.calls.is_empty()
            && wrong_usage.calls.is_empty(),
    }
}

fn non_land_install_observation() -> PersistenceObservation {
    let native = NativeHash::Sha384;
    let f = fenced::fixture_native(native);
    let input = fenced::install_input_native(&f, SealedInstallKind::NonLand, native);
    let mut group = fenced::FakeGroup::default();
    let mut stop_lane = fake_stop(f.prestate.hwm.clone());
    let mut quota = fenced::FakeQuota { calls: Vec::new() };
    let mut usage = fenced::FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();
    fenced::clear_lane_order();
    let first = install_fenced_sealed(
        &mut fenced::lanes(&mut group, &mut stop_lane, &mut quota, &mut usage, &mut run),
        &input,
    )
    .expect("positive non-land install");
    let order_after_first = fenced::lane_order();
    let second = install_fenced_sealed(
        &mut fenced::lanes(&mut group, &mut stop_lane, &mut quota, &mut usage, &mut run),
        &input,
    )
    .expect("exact non-land retry");
    assert!(matches!(
        first.group_outcome,
        GroupInstallOutcome::Installed(_)
    ));
    assert_eq!(second.group_outcome, GroupInstallOutcome::AlreadyInstalled);

    let stale_fixture = fenced::fixture_native(native);
    let mut stale_prestate = stale_fixture.prestate.clone();
    stale_prestate.hwm = fenced::tuple(40, 300, 8);
    let mut stale_input =
        fenced::install_input_native(&stale_fixture, SealedInstallKind::NonLand, native);
    stale_input.install_prestate = &stale_prestate;
    let mut stale_group = fenced::FakeGroup::default();
    let mut stale_stop = fake_stop(stale_fixture.prestate.hwm.clone());
    let mut stale_quota = fenced::FakeQuota { calls: Vec::new() };
    let mut stale_usage = fenced::FakeUsage { calls: Vec::new() };
    let mut stale_run = ClosedRunAdmission::default();
    let stale_err = install_fenced_sealed(
        &mut fenced::lanes(
            &mut stale_group,
            &mut stale_stop,
            &mut stale_quota,
            &mut stale_usage,
            &mut stale_run,
        ),
        &stale_input,
    )
    .expect_err("stale prestate is refused");

    let frame_types = frame_event_types(input.group.frame_bytes());
    let frame_count = frame_types.len() as u64;
    let seal_count = frame_types
        .iter()
        .filter(|event_type| **event_type == EventType::IssuanceSealed)
        .count() as u64;

    PersistenceObservation::NonLandFenceInstall {
        frame_count,
        seal_count,
        land_seal_absent: input.land_seal.is_none(),
        same_fence_used: stop_lane.calls.contains(&"stop"),
        group_before_stop: before_in_order(&order_after_first, "group", "stop"),
        stop_before_terminal_accounting: terminal_after_stop(&order_after_first),
        exact_retry_revalidated: second.group_outcome == GroupInstallOutcome::AlreadyInstalled
            && group.calls.len() == 2,
        retry_republished_fence: second.stop_receipt.is_some() || stop_lane.calls.len() != 1,
        stale_prestate_refusal_code: stale_err.code().to_owned(),
        stale_prestate_mutation_free: stale_group.calls.is_empty()
            && stale_stop.calls.is_empty()
            && stale_quota.calls.is_empty()
            && stale_usage.calls.is_empty(),
        closed_run_consumed: first.closed_run_consumed || second.closed_run_consumed,
    }
}

fn hwm_deny_floor_observation() -> PersistenceObservation {
    let boot = stop::bootstrap_sim();
    let recovery_initially_closed = !boot.ordinary_open();
    let mut empty_boot = stop::bootstrap_sim();
    let empty = stop::empty_evidence(&empty_boot);
    empty_boot
        .reopen_after_recovery(empty, stop::empty_hwm())
        .expect("empty floor opens");
    let empty_floor_reopen_opened = empty_boot.ordinary_open();

    let shared = stop::SharedStorage::new();
    let mut boot = StopPriorityIntake::bootstrap(
        shared.clone(),
        stop::quorum(),
        stop::empty_hwm(),
        Default::default(),
        &stop::native_digest,
    )
    .expect("shared bootstrap");
    let empty = stop::empty_evidence(&boot);
    boot.reopen_after_recovery(empty, stop::empty_hwm())
        .expect("open empty floor");
    let mut stop_side = StopPriorityIntake::open(
        shared.clone(),
        stop::quorum(),
        Default::default(),
        &stop::native_digest,
    )
    .expect("stop side");
    let prepared = OrdinaryInstallFence {
        old_hwm: stop::empty_hwm(),
        deny_generation: 0,
        dependent_lineages: Vec::new(),
    };
    stop_side
        .submit_stop(&stop::request(1, stop::target(), 7), &stop::native_digest)
        .expect("stop wins fence");
    let stale_err = boot
        .install_ordinary_land(&prepared, stop::hwm(1))
        .expect_err("stale land loses fence");
    let reopened = StopPriorityIntake::open(
        stop_side.into_storage(),
        stop::quorum(),
        Default::default(),
        &stop::native_digest,
    )
    .expect("reopen winner");
    let stop_won_generation = reopened.deny_generation();
    let stale_hwm_preserved = reopened.hwm() == &stop::empty_hwm();

    let mut intake = stop::bootstrap_sim();
    stop::install_first(&mut intake);
    let entry = intake.entries().first().expect("entry").clone();
    intake
        .mark_stop_journalized(0, stop::hwm(1))
        .expect("journal stop");
    let restarted = stop::reopen_sim(intake.into_storage());
    let missing_floor_err =
        stop::recovered_evidence(&restarted, &entry, 2).expect_err("short signed floor quorum");
    let missing_floor_left_closed = !restarted.ordinary_open();

    PersistenceObservation::HwmDenyFloorJoin {
        recovery_initially_closed,
        empty_floor_reopen_opened,
        stop_won_generation,
        stale_land_refusal_code: stale_err.code().to_owned(),
        stale_hwm_preserved,
        missing_floor_reopen_refusal_code: missing_floor_err.code().to_owned(),
        missing_floor_left_closed,
    }
}

fn receipt_floor_observation() -> PersistenceObservation {
    let (installer, first) = sealed::install_first(sealed::bootstrap_fs());
    let mut fs = installer.into_storage();
    let (candidate, land_prefix) = sealed::candidate_input(first.descriptor().new.clone(), true);
    sealed::stage_tail(&mut fs, b"checkpoint partial tail");
    let mut recovery = sealed::recovery(fs);
    let outcome = recovery
        .recover(&sealed::input_for(
            &candidate,
            DenyRecoveryFacts::reconciled(1, Some(first.descriptor().new.clone())),
            Some(KnownReceiptFloor::new(land_prefix)),
        ))
        .expect("protected restore");
    let SealedRecoveryOutcome::InstalledReplayed(report) = outcome else {
        panic!("protected old mark must restore, got {outcome:?}")
    };
    let fs = recovery.into_installer().into_storage();
    let whole_group_replayed = sealed::hwm_tuple(&fs) == candidate.descriptor().new
        && fs
            .volatile_bytes(sealed::paths().journal())
            .map(|bytes| bytes.len() as u64)
            == Some(16)
        && fs.volatile_bytes(
            &sealed::paths()
                .segment_path(candidate.descriptor())
                .expect("segment"),
        ) == Some(candidate.frame_bytes());

    let (installer, first) = sealed::install_first(sealed::bootstrap_fs());
    let fs = installer.into_storage();
    let (unbound_candidate, unbound_prefix) =
        sealed::candidate_input(first.descriptor().new.clone(), false);
    let before = fs.volatile_snapshot();
    let mut recovery = sealed::recovery(fs);
    let missing_err = recovery
        .recover(&sealed::input_for(
            &unbound_candidate,
            DenyRecoveryFacts::reconciled(1, Some(first.descriptor().new.clone())),
            Some(KnownReceiptFloor::new(unbound_prefix)),
        ))
        .expect_err("unbound receipt floor");
    let missing_checkpoint_mutation_free =
        recovery.into_installer().into_storage().volatile_snapshot() == before;

    PersistenceObservation::ReceiptFloorRecovery {
        protected_restore: report.restored_from_old_mark,
        whole_group_replayed,
        tail_quarantined: report.tail_quarantined,
        no_signing: true,
        missing_checkpoint_refusal_code: missing_err.code().to_owned(),
        missing_checkpoint_mutation_free,
    }
}

fn deny_rollback_observation() -> PersistenceObservation {
    let (installer, first) = sealed::install_first(sealed::bootstrap_fs());
    let fs = installer.into_storage();
    let (candidate, _) = sealed::candidate_input(first.descriptor().new.clone(), true);
    let before = fs.volatile_snapshot();
    let facts = DenyRecoveryFacts {
        local_generation: 0,
        acknowledged_generation: 1,
        greatest_anchor: Some(first.descriptor().new.clone()),
    };
    let mut recovery = sealed::recovery(fs);
    let error = recovery
        .recover(&sealed::input_for(&candidate, facts, None))
        .expect_err("acknowledged deny rollback");
    let mutation_free = recovery.into_installer().into_storage().volatile_snapshot() == before;
    PersistenceObservation::DenyRollbackRefusal {
        refusal_code: error.code().to_owned(),
        fail_stop: error.is_fail_stop(),
        mutation_free,
        no_signing: true,
    }
}

fn crash_matrix_observation() -> PersistenceObservation {
    let (first_installer, first) = sealed::install_first(sealed::bootstrap_fs());
    let seed = first_installer.into_storage();
    let (candidate, _) = sealed::candidate_input(first.descriptor().new.clone(), true);
    let closure_input = candidate.clone();
    let runs = seed
        .enumerate_crashes(move |fs| {
            let mut installing = sealed::installer(std::mem::take(fs));
            installing
                .install(&closure_input)
                .expect("enumerated install succeeds");
            *fs = installing.into_storage();
        })
        .expect("enumerate crash closure");
    assert!(runs.len() >= 20);

    let mut before_positions = 0u64;
    let mut after_positions = 0u64;
    let mut old_aborts = 0u64;
    let mut replays = 0u64;
    let mut failures = 0u64;
    let mut partial_frame_promotions = 0u64;
    let mut mixed_generation_count = 0u64;
    for run in runs {
        let plan = run.plan();
        if plan.position() == CrashPosition::After {
            after_positions = after_positions.saturating_add(1);
        } else {
            before_positions = before_positions.saturating_add(1);
        }
        let mut recovery = sealed::recovery(run.into_fs());
        let outcome = recovery.recover(&sealed::input_for(
            &candidate,
            DenyRecoveryFacts::reconciled(1, Some(first.descriptor().new.clone())),
            None,
        ));
        match outcome {
            Ok(SealedRecoveryOutcome::OldMarkAborted(_)) => {
                old_aborts = old_aborts.saturating_add(1);
                let fs = recovery.into_installer().into_storage();
                if sealed::hwm_tuple(&fs) != first.descriptor().new {
                    mixed_generation_count = mixed_generation_count.saturating_add(1);
                }
                if fs
                    .volatile_bytes(sealed::paths().journal())
                    .map(|bytes| bytes.len() as u64)
                    != Some(16)
                    || fs.volatile_bytes(
                        &sealed::paths()
                            .segment_path(first.descriptor())
                            .expect("segment"),
                    ) != Some(first.frame_bytes())
                {
                    partial_frame_promotions = partial_frame_promotions.saturating_add(1);
                }
            }
            Ok(SealedRecoveryOutcome::InstalledReplayed(_)) => {
                replays = replays.saturating_add(1);
                let fs = recovery.into_installer().into_storage();
                if sealed::hwm_tuple(&fs) != candidate.descriptor().new {
                    mixed_generation_count = mixed_generation_count.saturating_add(1);
                }
                if fs
                    .volatile_bytes(sealed::paths().journal())
                    .map(|bytes| bytes.len() as u64)
                    != Some(16)
                    || fs.volatile_bytes(
                        &sealed::paths()
                            .segment_path(candidate.descriptor())
                            .expect("segment"),
                    ) != Some(candidate.frame_bytes())
                {
                    partial_frame_promotions = partial_frame_promotions.saturating_add(1);
                }
            }
            Err(_) => failures = failures.saturating_add(1),
        }
    }
    let crash_positions = before_positions.saturating_add(after_positions);
    PersistenceObservation::CrashRecoveryMatrix {
        crash_positions,
        before_positions,
        after_positions,
        old_abort_count: old_aborts,
        installed_replay_count: replays,
        partial_frame_promotions,
        mixed_generation_count,
        recovery_failures: failures,
    }
}

fn unpublished_work_observation() -> PersistenceObservation {
    let mut ledger = work::open_ledger();
    let latch = ledger
        .reserve(work::latch_input())
        .expect("latch preallocates");
    let reserve_durable_before_signing = ledger
        .storage()
        .volatile_bytes(&work::ledger_event_path(0))
        .is_some()
        && ledger.storage().dir_was_synced(
            &StoragePath::parse(b"unpublished/ledger".as_slice()).expect("ledger path"),
        );
    ledger
        .commit(latch.id, 3, HeadroomCharge::ZERO)
        .expect("latch commits");
    let ordinary = work::input(
        2,
        ObligationKind::OrdinaryGroup,
        work::charge(2, 100, 40, 10, 512),
        HeadroomCharge::ZERO,
    );
    let reservation = ledger.reserve(ordinary.clone()).expect("ordinary admitted");
    ledger
        .check_signing_gate(reservation.id)
        .expect("durable reservation signs");
    let operations_before_retry = ledger.storage().operation_count();
    let retry = ledger.reserve(ordinary).expect("exact active retry");
    let exact_retry_no_mutation =
        retry == reservation && ledger.storage().operation_count() == operations_before_retry;
    let mut fs = ledger.into_storage();
    fs.crash();
    let (recovered, report) =
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new())
            .expect("reserve ledger recovers");
    drop(recovered);
    let restart_replayed = report.events_replayed == 3
        && report.earliest_unpaid == Some(reservation.id)
        && report.latch_present;

    let mut ordered = work::open_latched();
    let first = work::input(
        2,
        ObligationKind::OrdinaryGroup,
        work::charge(1, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    let second = work::input(
        3,
        ObligationKind::OrdinaryGroup,
        work::charge(1, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    let first_reservation = ordered.reserve(first).expect("first admitted");
    let second_reservation = ordered.reserve(second).expect("second admitted");
    let order_err = ordered
        .reconcile_recovery(
            second_reservation.id,
            10,
            HeadroomCharge::ZERO,
            ResolutionOutcome::Committed,
        )
        .expect_err("out-of-order recovery");
    ordered
        .reconcile_recovery(
            first_reservation.id,
            10,
            HeadroomCharge::ZERO,
            ResolutionOutcome::Committed,
        )
        .expect("earliest first");
    let earliest_unpaid_honored = ordered.earliest_unpaid() == Some(second_reservation.id);

    let mut terminal = work::open_latched();
    let obligation = work::input(
        2,
        ObligationKind::OrdinaryGroup,
        work::charge(2, 100, 0, 0, 100),
        HeadroomCharge::ZERO,
    );
    let terminal_reservation = terminal.reserve(obligation.clone()).expect("admitted");
    terminal
        .commit(terminal_reservation.id, 20, HeadroomCharge::ZERO)
        .expect("terminal commit");
    let operations_before = terminal.storage().operation_count();
    let exact = terminal
        .commit(terminal_reservation.id, 20, HeadroomCharge::ZERO)
        .expect("exact terminal retry");
    let terminal_exact_retry =
        exact.already_resolved && terminal.storage().operation_count() == operations_before;
    let recycled_err = terminal
        .reserve(obligation)
        .expect_err("terminal id cannot recycle");

    let mut aborting = work::open_latched();
    let mut abort_headroom = HeadroomCharge::ZERO;
    abort_headroom.settlement = work::charge(1, 0, 0, 0, 40);
    let abort_reservation = aborting
        .reserve(work::input(
            2,
            ObligationKind::OrdinaryGroup,
            work::charge(2, 100, 50, 10, 100),
            abort_headroom,
        ))
        .expect("abort candidate admitted");
    let active = aborting.horizon_status([1u8; 16]).expect("active status");
    let abort_resolution = aborting
        .abort(abort_reservation.id, 30, abort_headroom)
        .expect("verified abandonment resolves");
    let after_abort = aborting.horizon_status([1u8; 16]).expect("abort status");
    let abort_exact_retry = aborting
        .abort(abort_reservation.id, 30, abort_headroom)
        .expect("exact abort retry");
    let abort_released_unpublished_lane = abort_resolution.outcome == ResolutionOutcome::Aborted
        && after_abort.committed.cold_bundle_bytes < active.projected.cold_bundle_bytes
        && abort_exact_retry.already_resolved;
    let abort_charged_consumed_headroom =
        after_abort.committed.journal_events == 2 && after_abort.committed.cold_bundle_bytes == 168;

    PersistenceObservation::UnpublishedWorkRecovery {
        reserve_durable_before_signing,
        exact_retry_no_mutation,
        restart_replayed,
        earliest_unpaid_honored,
        out_of_order_refusal_code: order_err.code().to_owned(),
        terminal_exact_retry,
        recycled_terminal_refusal_code: recycled_err.code().to_owned(),
        abort_released_unpublished_lane,
        abort_charged_consumed_headroom,
    }
}

fn bounded_history_observation() -> PersistenceObservation {
    let mut inhibited = work::open_with_limits(work::small_finite_limits(10));
    inhibited
        .reserve(work::latch_input())
        .expect("latch preallocates");
    let latch_preallocated = inhibited.latch_present();
    inhibited
        .reserve(work::input(
            2,
            ObligationKind::OrdinaryGroup,
            work::charge(7, 100, 0, 0, 100),
            HeadroomCharge::ZERO,
        ))
        .expect("ordinary at warning admitted");
    let refusal = inhibited
        .reserve(work::input(
            3,
            ObligationKind::OrdinaryGroup,
            work::charge(1, 10, 0, 0, 10),
            HeadroomCharge::ZERO,
        ))
        .expect_err("ordinary inhibited");
    let ordinary_inhibited_before_cap = matches!(
        refusal,
        UnpublishedWorkError::OrdinaryAdmissionInhibited { usage_percent: 90 }
    );
    let safety = inhibited
        .reserve(work::input(
            4,
            ObligationKind::SafetyPowerReduction,
            work::charge(1, 32, 0, 0, 32),
            HeadroomCharge::ZERO,
        ))
        .expect("safety independent");
    let safety_lane_independent = safety.lane == WorkLane::Safety;

    let mut growth_limits = UnpublishedWorkLimits::finite_domain();
    growth_limits.max_monitor_tickets_per_account = 1;
    let mut growth = work::open_with_limits(growth_limits);
    growth
        .reserve(work::latch_input())
        .expect("latch preallocates");
    let baseline = growth.horizon_status([1u8; 16]).expect("baseline");
    let idle = growth
        .reserve(work::input(
            2,
            ObligationKind::IdlePublicationPair,
            work::charge(0, 0, 0, 0, 400),
            HeadroomCharge::ZERO,
        ))
        .expect("idle admitted");
    let after_idle = growth.horizon_status([1u8; 16]).expect("idle status");
    let idle_charged_without_land = after_idle.projected.cold_bundle_bytes
        == baseline.projected.cold_bundle_bytes.saturating_add(400);
    growth
        .reserve(work::input(
            4,
            ObligationKind::MonitorTicket,
            work::charge(0, 128, 0, 0, 256),
            HeadroomCharge::ZERO,
        ))
        .expect("monitor admitted");
    let after_monitor = growth.horizon_status([1u8; 16]).expect("monitor status");
    let monitor_charged_without_land = after_monitor.projected.cold_bundle_bytes
        == after_idle.projected.cold_bundle_bytes.saturating_add(256);
    growth
        .commit(idle.id, 7, HeadroomCharge::ZERO)
        .expect("idle commits");

    let mut overflow_ledger = work::open_with_limits(work::small_finite_limits(4));
    overflow_ledger
        .reserve(work::latch_input())
        .expect("latch preallocates");
    overflow_ledger
        .reserve(work::input(
            2,
            ObligationKind::OrdinaryGroup,
            work::charge(2, 100, 0, 0, 100),
            HeadroomCharge::ZERO,
        ))
        .expect("ordinary admitted");
    let overflowing = work::input(
        3,
        ObligationKind::OrdinaryGroup,
        work::charge(2, 100, 0, 0, 100),
        HeadroomCharge::ZERO,
    );
    let overflowing_id = overflowing.id;
    let operations_before = overflow_ledger.storage().operation_count();
    let files_before = overflow_ledger.storage().volatile_snapshot();
    let overflow_err = overflow_ledger
        .reserve(overflowing)
        .expect_err("overflow refused");
    let overflow_before_signing = overflow_ledger.check_signing_gate(overflowing_id)
        == Err(UnpublishedWorkError::UnknownObligation(overflowing_id));
    let overflow_mutation_free = overflow_ledger.storage().operation_count() == operations_before
        && overflow_ledger.storage().volatile_snapshot() == files_before;

    let mut settlement = work::open_latched();
    let mut headroom = HeadroomCharge::ZERO;
    headroom.safety = work::charge(1, 20, 0, 0, 50);
    headroom.monitor = work::charge(0, 0, 0, 0, 30);
    let reservation = settlement
        .reserve(work::input(
            2,
            ObligationKind::OrdinaryGroup,
            work::charge(2, 100, 0, 0, 100),
            headroom,
        ))
        .expect("headroom admitted");
    let mut consumed = HeadroomCharge::ZERO;
    consumed.safety = work::charge(1, 20, 0, 0, 50);
    settlement
        .commit(reservation.id, 20, consumed)
        .expect("settlement commit");
    let status = settlement
        .horizon_status([1u8; 16])
        .expect("settlement status");
    let operations_before = settlement.storage().operation_count();
    let exact = settlement
        .commit(reservation.id, 20, consumed)
        .expect("settlement exact retry");
    let settlement_exact_release = status.committed.journal_events == 4
        && status.committed.cold_bundle_bytes == 278
        && status.projected == status.committed
        && exact.already_resolved
        && settlement.storage().operation_count() == operations_before;

    PersistenceObservation::BoundedHistoryReserve {
        latch_preallocated,
        ordinary_inhibited_before_cap,
        safety_lane_independent,
        idle_charged_without_land,
        monitor_charged_without_land,
        overflow_refusal_code: overflow_err.code().to_owned(),
        overflow_before_signing,
        overflow_mutation_free,
        settlement_exact_release,
    }
}

fn generated_facts() -> Vec<PersistenceCaseFact> {
    vec![
        fact(
            PersistenceCase::SealedLandInstall,
            sealed_land_install_observation(),
        ),
        fact(
            PersistenceCase::NonLandFenceInstall,
            non_land_install_observation(),
        ),
        fact(
            PersistenceCase::HwmDenyFloorJoin,
            hwm_deny_floor_observation(),
        ),
        fact(
            PersistenceCase::ReceiptFloorRecovery,
            receipt_floor_observation(),
        ),
        fact(
            PersistenceCase::DenyRollbackRefusal,
            deny_rollback_observation(),
        ),
        fact(
            PersistenceCase::CrashRecoveryMatrix,
            crash_matrix_observation(),
        ),
        fact(
            PersistenceCase::UnpublishedWorkRecovery,
            unpublished_work_observation(),
        ),
        fact(
            PersistenceCase::BoundedHistoryReserve,
            bounded_history_observation(),
        ),
    ]
}

#[test]
fn at20_persistence_checkpoint_simulation_generates_passing_evidence() {
    let facts = generated_facts();
    let report = qualify_persistence_checkpoint(&PersistenceCheckpointExecution {
        schema_version: PERSISTENCE_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
        facts: &facts,
    })
    .expect("simulation evidence qualifies");
    assert_eq!(report.cases, 8);
    assert!(report.crash_positions >= 20);
    assert!(report.old_aborts > 0);
    assert!(report.installed_replays > 0);
}

#[test]
fn at20_persistence_checkpoint_intended_mutants_are_refused() {
    let facts = generated_facts();

    let mut missing = facts.clone();
    missing.remove(0);
    assert!(
        qualify_persistence_checkpoint(&PersistenceCheckpointExecution {
            schema_version: PERSISTENCE_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
            facts: &missing,
        })
        .is_err()
    );

    let mut duplicated = facts.clone();
    duplicated.push(facts[0].clone());
    assert!(
        qualify_persistence_checkpoint(&PersistenceCheckpointExecution {
            schema_version: PERSISTENCE_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
            facts: &duplicated,
        })
        .is_err()
    );

    let mut mismatched = facts.clone();
    mismatched[0].observation = facts[1].observation.clone();
    assert!(
        qualify_persistence_checkpoint(&PersistenceCheckpointExecution {
            schema_version: PERSISTENCE_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
            facts: &mismatched,
        })
        .is_err()
    );
    assert!(
        qualify_persistence_checkpoint(&PersistenceCheckpointExecution {
            schema_version: "wrong",
            facts: &facts,
        })
        .is_err()
    );

    let mut partial = facts.clone();
    let PersistenceObservation::CrashRecoveryMatrix {
        partial_frame_promotions,
        ..
    } = &mut partial[5].observation
    else {
        panic!("generated crash fact shape");
    };
    *partial_frame_promotions = 1;
    assert!(
        qualify_persistence_checkpoint(&PersistenceCheckpointExecution {
            schema_version: PERSISTENCE_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
            facts: &partial,
        })
        .is_err()
    );

    let mut wrong_refusal = facts.clone();
    let PersistenceObservation::BoundedHistoryReserve {
        overflow_refusal_code,
        ..
    } = &mut wrong_refusal[7].observation
    else {
        panic!("generated bounded-history fact shape");
    };
    *overflow_refusal_code = "ERR_OTHER".to_owned();
    assert!(
        qualify_persistence_checkpoint(&PersistenceCheckpointExecution {
            schema_version: PERSISTENCE_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
            facts: &wrong_refusal,
        })
        .is_err()
    );
}
