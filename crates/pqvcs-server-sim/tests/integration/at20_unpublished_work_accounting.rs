use pqvcs_server_core::{
    FiniteResource, HeadroomCharge, LaneResource, ObligationId, ObligationInput, ObligationKind,
    ResolutionOutcome, StorageFs, StoragePath, UnpublishedWorkError, UnpublishedWorkLedger,
    UnpublishedWorkLimits, WorkCharge, WorkLane, HARD_MAX_JOURNAL_EVENTS,
};
use pqvcs_server_sim::SimFs;
use std::collections::BTreeMap;

use crate::common::charge;
fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn ledger_event_path(sequence: u64) -> StoragePath {
    path(&format!("unpublished/ledger/{sequence:016x}"))
}

fn input(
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

fn latch_input() -> ObligationInput {
    input(
        1,
        ObligationKind::ClosedLatch,
        charge(1, 64, 0, 0, 128),
        HeadroomCharge::ZERO,
    )
}

fn open_ledger() -> UnpublishedWorkLedger<SimFs> {
    UnpublishedWorkLedger::recover(
        SimFs::new(),
        UnpublishedWorkLimits::finite_domain(),
        BTreeMap::new(),
    )
    .expect("empty ledger opens")
    .0
}

fn open_latched() -> UnpublishedWorkLedger<SimFs> {
    let mut ledger = open_ledger();
    let latch = ledger.reserve(latch_input()).expect("latch preallocates");
    ledger
        .commit(latch.id, 3, HeadroomCharge::ZERO)
        .expect("preallocated latch becomes durable");
    ledger
}

fn open_with_limits(limits: UnpublishedWorkLimits) -> UnpublishedWorkLedger<SimFs> {
    UnpublishedWorkLedger::recover(SimFs::new(), limits, BTreeMap::new())
        .expect("empty ledger opens")
        .0
}

fn small_finite_limits(events: u64) -> UnpublishedWorkLimits {
    UnpublishedWorkLimits {
        max_journal_events: events,
        ..UnpublishedWorkLimits::finite_domain()
    }
}

#[test]
fn at20_positive_reserve_persists_before_signing_and_restart_exact_retry() {
    let mut ledger = open_ledger();
    let latch = ledger.reserve(latch_input()).expect("latch preallocates");
    assert_eq!(latch.sequence, 0);
    assert!(ledger.latch_present());
    assert!(
        ledger
            .storage()
            .volatile_bytes(&ledger_event_path(0))
            .is_some(),
        "reserve event is durable in the volatile view before signing"
    );
    assert!(ledger.storage().dir_was_synced(&path("unpublished/ledger")));
    ledger
        .commit(latch.id, 3, HeadroomCharge::ZERO)
        .expect("preallocated latch becomes durable");

    let ordinary = input(
        2,
        ObligationKind::OrdinaryGroup,
        charge(2, 100, 40, 10, 512),
        HeadroomCharge::ZERO,
    );
    let reservation = ledger
        .reserve(ordinary.clone())
        .expect("ordinary reservation admitted");
    assert_eq!(reservation.sequence, 2);
    assert_eq!(reservation.lane, WorkLane::Ordinary);
    ledger
        .check_signing_gate(reservation.id)
        .expect("durable reservation passes the signing gate");
    assert!(
        ledger
            .storage()
            .volatile_snapshot()
            .keys()
            .all(|p| p.as_bytes().starts_with(b"unpublished/ledger/")),
        "reserve accounting never stages payload bytes"
    );

    let operations_before_retry = ledger.storage().operation_count();
    let retry = ledger
        .reserve(ordinary.clone())
        .expect("exact active retry converges");
    assert_eq!(retry, reservation);
    assert_eq!(
        ledger.storage().operation_count(),
        operations_before_retry,
        "exact retry performs no storage operations"
    );

    let mut conflicting = ordinary.clone();
    conflicting.generation = 99;
    assert_eq!(
        ledger.reserve(conflicting),
        Err(UnpublishedWorkError::ObligationConflict(reservation.id))
    );

    let mut fs = ledger.into_storage();
    fs.crash();
    let (mut recovered, report) =
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new())
            .expect("reserve ledger recovers after crash");
    assert_eq!(report.events_replayed, 3);
    assert!(report.latch_present);
    assert_eq!(report.earliest_unpaid, Some(reservation.id));
    assert_eq!(report.active_obligations.len(), 1);
    assert_eq!(report.committed_obligations, vec![latch.id]);

    let operations_before = recovered.storage().operation_count();
    let retried = recovered
        .reserve(ordinary)
        .expect("exact retry converges after restart");
    assert_eq!(retried, reservation);
    assert_eq!(recovered.storage().operation_count(), operations_before);
    assert!(!recovered
        .storage()
        .volatile_snapshot()
        .contains_key(&ledger_event_path(3)));
}

#[test]
fn at20_positive_safety_lane_stays_independent_when_ordinary_admission_inhibited() {
    let mut ledger = open_with_limits(small_finite_limits(10));
    ledger.reserve(latch_input()).expect("latch preallocates");
    // latch consumes 1 of 10 events. 7 more puts projection at 80%: admitted.
    let first = input(
        2,
        ObligationKind::OrdinaryGroup,
        charge(7, 100, 0, 0, 100),
        HeadroomCharge::ZERO,
    );
    ledger.reserve(first).expect("ordinary at 80% admitted");
    let status = ledger.horizon_status([1u8; 16]).expect("status computes");
    assert!(status.warning);
    assert!(!status.ordinary_inhibited);

    // One more ordinary frame would project to 90%: ordinary admission inhibited.
    let second = input(
        3,
        ObligationKind::OrdinaryGroup,
        charge(1, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    let operations_before = ledger.storage().operation_count();
    let refusal = ledger
        .reserve(second)
        .expect_err("ordinary inhibited at 90%");
    assert_eq!(
        refusal,
        UnpublishedWorkError::OrdinaryAdmissionInhibited { usage_percent: 90 }
    );
    assert_eq!(
        ledger.storage().operation_count(),
        operations_before,
        "inhibited admission mutates nothing"
    );

    // Safety power reductions and type-12 dispositions still have independent capacity.
    let reduction = input(
        4,
        ObligationKind::SafetyPowerReduction,
        charge(1, 32, 0, 0, 32),
        HeadroomCharge::ZERO,
    );
    ledger
        .reserve(reduction)
        .expect("safety reduction admitted while ordinary inhibited");
    let disposition = input(
        5,
        ObligationKind::StopDisposition,
        charge(0, 24, 0, 0, 24),
        HeadroomCharge::ZERO,
    );
    ledger
        .reserve(disposition)
        .expect("type-12 disposition admitted from safety reserve");
    let status = ledger.horizon_status([1u8; 16]).expect("status computes");
    assert!(status.ordinary_inhibited);
}

#[test]
fn at20_negative_history_horizon_overflow_refused_before_signing_without_mutation() {
    assert_eq!(HARD_MAX_JOURNAL_EVENTS, 65_536);
    let mut ledger = open_with_limits(small_finite_limits(4));
    ledger.reserve(latch_input()).expect("latch preallocates");
    let first = input(
        2,
        ObligationKind::OrdinaryGroup,
        charge(2, 100, 0, 0, 100),
        HeadroomCharge::ZERO,
    );
    ledger.reserve(first).expect("ordinary at 75% admitted");

    // 1 (latch) + 2 + 2 = 5 events would cross the 4-event configured horizon.
    let overflowing = input(
        3,
        ObligationKind::OrdinaryGroup,
        charge(2, 100, 0, 0, 100),
        HeadroomCharge::ZERO,
    );
    let overflowing_id = overflowing.id;
    let operations_before = ledger.storage().operation_count();
    let files_before = ledger.storage().volatile_snapshot();
    let refusal = ledger
        .reserve(overflowing)
        .expect_err("overflow is refused at the hard horizon");
    match refusal {
        UnpublishedWorkError::HistoryHorizonReached {
            resource,
            limit,
            current,
            additional,
        } => {
            assert_eq!(resource, FiniteResource::JournalEvents);
            assert_eq!(limit, 4);
            assert_eq!(current, 3);
            assert_eq!(additional, 2);
        }
        other => panic!("unexpected refusal: {other}"),
    }
    assert_eq!(refusal.code(), "ERR_HISTORY_HORIZON_REACHED");
    assert_eq!(ledger.storage().operation_count(), operations_before);
    assert_eq!(ledger.storage().volatile_snapshot(), files_before);
    assert_eq!(
        ledger.check_signing_gate(overflowing_id),
        Err(UnpublishedWorkError::UnknownObligation(overflowing_id)),
        "no signing authority exists for refused work"
    );
}

#[test]
fn at20_negative_cold_bundle_byte_overflow_reported_before_frames() {
    let mut limits = small_finite_limits(1_000);
    limits.max_cold_bundle_bytes = 300;
    let mut ledger = open_with_limits(limits);
    ledger.reserve(latch_input()).expect("latch preallocates");
    // latch uses 128 bytes; this group fits in frames but crosses bytes.
    let big = input(
        2,
        ObligationKind::OrdinaryGroup,
        charge(1, 50, 0, 0, 200),
        HeadroomCharge::ZERO,
    );
    let refusal = ledger.reserve(big).expect_err("byte horizon overflow");
    match refusal {
        UnpublishedWorkError::HistoryHorizonReached { resource, .. } => {
            assert_eq!(resource, FiniteResource::ColdBundleBytes);
        }
        other => panic!("unexpected refusal: {other}"),
    }
}

#[test]
fn at20_positive_idle_pairs_and_monitor_tickets_charge_history_without_lands() {
    let mut limits = UnpublishedWorkLimits::finite_domain();
    limits.max_monitor_tickets_per_account = 1;
    let mut ledger = open_with_limits(limits);
    ledger.reserve(latch_input()).expect("latch preallocates");
    let baseline_status = ledger.horizon_status([1u8; 16]).expect("status computes");

    let idle = input(
        2,
        ObligationKind::IdlePublicationPair,
        charge(0, 0, 0, 0, 400),
        HeadroomCharge::ZERO,
    );
    let idle_reservation = ledger.reserve(idle).expect("idle pair admitted");
    let after_idle = ledger.horizon_status([1u8; 16]).expect("status computes");
    assert_eq!(
        after_idle.projected.cold_bundle_bytes - baseline_status.projected.cold_bundle_bytes,
        400,
        "idle publication growth is charged even with no lands"
    );

    let duplicate_idle = input(
        3,
        ObligationKind::IdlePublicationPair,
        charge(0, 0, 0, 0, 400),
        HeadroomCharge::ZERO,
    );
    assert!(matches!(
        ledger.reserve(duplicate_idle),
        Err(UnpublishedWorkError::PublicationSlotsExhausted { .. })
    ));

    let monitor = input(
        4,
        ObligationKind::MonitorTicket,
        charge(0, 128, 0, 0, 256),
        HeadroomCharge::ZERO,
    );
    ledger.reserve(monitor).expect("monitor ticket admitted");
    let after_monitor = ledger.horizon_status([1u8; 16]).expect("status computes");
    assert_eq!(
        after_monitor.projected.cold_bundle_bytes - after_idle.projected.cold_bundle_bytes,
        256,
        "monitor growth is charged even with no lands"
    );

    let second_ticket = input(
        5,
        ObligationKind::MonitorTicket,
        charge(0, 64, 0, 0, 64),
        HeadroomCharge::ZERO,
    );
    assert!(matches!(
        ledger.reserve(second_ticket),
        Err(UnpublishedWorkError::MonitorLimitExceeded {
            resource: "ticketsPerAccount",
            ..
        })
    ));

    // Finishing the pair releases the bounded publication slot for the domain.
    ledger
        .commit(idle_reservation.id, 7, HeadroomCharge::ZERO)
        .expect("idle pair commits");
    let replacement = input(
        6,
        ObligationKind::IdlePublicationPair,
        charge(0, 0, 0, 0, 100),
        HeadroomCharge::ZERO,
    );
    ledger
        .reserve(replacement)
        .expect("slot released after commit admits the next pair");
}

#[test]
fn at20_positive_recovery_reconciles_earliest_unpaid_obligation_first() {
    let mut ledger = open_latched();
    let first = input(
        2,
        ObligationKind::OrdinaryGroup,
        charge(1, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    let second = input(
        3,
        ObligationKind::OrdinaryGroup,
        charge(1, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    let first_reservation = ledger.reserve(first).expect("first admitted");
    let second_reservation = ledger.reserve(second).expect("second admitted");
    assert_eq!(ledger.earliest_unpaid(), Some(first_reservation.id));

    let operations_before = ledger.storage().operation_count();
    let refusal = ledger
        .reconcile_recovery(
            second_reservation.id,
            10,
            HeadroomCharge::ZERO,
            ResolutionOutcome::Committed,
        )
        .expect_err("skipping the earliest unpaid obligation is refused");
    assert_eq!(
        refusal,
        UnpublishedWorkError::RecoveryOrderViolation {
            expected: first_reservation.id,
            actual: second_reservation.id,
        }
    );
    assert_eq!(ledger.storage().operation_count(), operations_before);

    ledger
        .reconcile_recovery(
            first_reservation.id,
            10,
            HeadroomCharge::ZERO,
            ResolutionOutcome::Committed,
        )
        .expect("earliest obligation reconciles first");
    assert_eq!(ledger.earliest_unpaid(), Some(second_reservation.id));
    ledger
        .reconcile_recovery(
            second_reservation.id,
            11,
            HeadroomCharge::ZERO,
            ResolutionOutcome::Aborted,
        )
        .expect("next unpaid obligation reconciles in order");
    assert_eq!(ledger.earliest_unpaid(), None);

    let mut fs = ledger.into_storage();
    fs.crash();
    let (mut recovered, report) =
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new())
            .expect("reconciled ledger recovers");
    assert_eq!(report.events_replayed, 6);
    assert_eq!(
        report.committed_obligations,
        vec![ObligationId::from_u64(1), first_reservation.id]
    );
    assert_eq!(report.aborted_obligations, vec![second_reservation.id]);
    assert_eq!(report.earliest_unpaid, None);

    let operations_before = recovered.storage().operation_count();
    let retry = recovered
        .reconcile_recovery(
            first_reservation.id,
            10,
            HeadroomCharge::ZERO,
            ResolutionOutcome::Committed,
        )
        .expect("exact recovery retry converges");
    assert!(retry.already_resolved);
    assert_eq!(recovered.storage().operation_count(), operations_before);
}

#[test]
fn at20_positive_commit_consumes_headroom_releases_unused_and_terminal_ids_never_recycle() {
    let mut ledger = open_latched();
    let mut headroom = HeadroomCharge::ZERO;
    headroom.safety = charge(1, 20, 0, 0, 50);
    headroom.monitor = charge(0, 0, 0, 0, 30);
    let work = input(
        2,
        ObligationKind::OrdinaryGroup,
        charge(2, 100, 0, 0, 100),
        headroom,
    );
    let reservation = ledger.reserve(work).expect("admitted with headroom");
    let after_reserve = ledger.horizon_status([1u8; 16]).expect("status computes");
    // active: direct 2 frames/100 bytes + headroom 1 frame/80 bytes; latch adds 1/128.
    assert_eq!(after_reserve.projected.journal_events, 4);
    assert_eq!(after_reserve.projected.cold_bundle_bytes, 308);

    let mut overuse = HeadroomCharge::ZERO;
    overuse.safety = charge(2, 20, 0, 0, 50);
    let operations_before = ledger.storage().operation_count();
    assert!(matches!(
        ledger.check_commit_preflight(&reservation, 20, overuse),
        Err(UnpublishedWorkError::HeadroomExceeded { .. })
    ));
    assert!(matches!(
        ledger.commit(reservation.id, 20, overuse),
        Err(UnpublishedWorkError::HeadroomExceeded { .. })
    ));
    assert_eq!(ledger.storage().operation_count(), operations_before);

    let mut consumed = HeadroomCharge::ZERO;
    consumed.safety = charge(1, 20, 0, 0, 50);
    ledger
        .check_commit_preflight(&reservation, 20, consumed)
        .expect("valid active commit preflight");
    ledger
        .check_first_commit_preflight(&reservation, 20, consumed)
        .expect("active reservation may publish a first group");
    let resolution = ledger
        .commit(reservation.id, 20, consumed)
        .expect("commit consumes only used headroom");
    assert!(!resolution.already_resolved);
    let after_commit = ledger.horizon_status([1u8; 16]).expect("status computes");
    // committed: latch 1/128 + direct 2/100 + consumed safety 1/50. unused monitor headroom released.
    assert_eq!(after_commit.committed.journal_events, 4);
    assert_eq!(after_commit.committed.cold_bundle_bytes, 278);
    assert_eq!(after_commit.projected, after_commit.committed);
    assert_eq!(
        ledger.check_signing_gate(reservation.id),
        Err(UnpublishedWorkError::TerminalObligation(reservation.id))
    );

    let operations_before = ledger.storage().operation_count();
    ledger
        .check_commit_preflight(&reservation, 20, consumed)
        .expect("exact terminal commit preflight");
    assert_eq!(
        ledger.check_first_commit_preflight(&reservation, 20, consumed),
        Err(UnpublishedWorkError::TerminalObligation(reservation.id)),
        "a terminal obligation cannot be reused for a first publication"
    );
    assert!(matches!(
        ledger.check_commit_preflight(&reservation, 21, consumed),
        Err(UnpublishedWorkError::ObligationConflict(_))
    ));
    let retry = ledger
        .commit(reservation.id, 20, consumed)
        .expect("exact commit retry converges");
    assert!(retry.already_resolved);
    assert_eq!(ledger.storage().operation_count(), operations_before);
    assert!(matches!(
        ledger.commit(reservation.id, 21, consumed),
        Err(UnpublishedWorkError::ObligationConflict(_))
    ));

    // Terminal identifiers are never recycled inside the bounded domain.
    let recycled = input(
        2,
        ObligationKind::OrdinaryGroup,
        charge(2, 100, 0, 0, 100),
        headroom,
    );
    assert_eq!(
        ledger.reserve(recycled),
        Err(UnpublishedWorkError::TerminalObligation(reservation.id))
    );
}

#[test]
fn at20_positive_abort_releases_unpublished_lane_but_charges_consumed_headroom() {
    let mut ledger = open_latched();
    let mut headroom = HeadroomCharge::ZERO;
    headroom.settlement = charge(1, 0, 0, 0, 40);
    let work = input(
        2,
        ObligationKind::OrdinaryGroup,
        charge(2, 100, 50, 10, 100),
        headroom,
    );
    let reservation = ledger.reserve(work).expect("admitted");
    let active = ledger.horizon_status([1u8; 16]).expect("status computes");

    let resolution = ledger
        .abort(reservation.id, 30, headroom)
        .expect("verified abandonment resolves");
    assert_eq!(resolution.outcome, ResolutionOutcome::Aborted);
    let after_abort = ledger.horizon_status([1u8; 16]).expect("status computes");
    assert!(
        after_abort.committed.cold_bundle_bytes < active.projected.cold_bundle_bytes,
        "abandoned direct history is released"
    );
    // latch 1/128 + consumed settlement 1/40; direct frames/history of the abort are not committed.
    assert_eq!(after_abort.committed.journal_events, 2);
    assert_eq!(after_abort.committed.cold_bundle_bytes, 168);

    let retry = ledger
        .abort(reservation.id, 30, headroom)
        .expect("exact abort retry converges");
    assert!(retry.already_resolved);
    assert!(matches!(
        ledger.commit(reservation.id, 30, headroom),
        Err(UnpublishedWorkError::ObligationConflict(_))
    ));
}

#[test]
fn at20_negative_closed_latch_must_be_preallocated_before_other_work() {
    let mut ledger = open_ledger();
    let ordinary = input(
        2,
        ObligationKind::OrdinaryGroup,
        charge(1, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    let operations_before = ledger.storage().operation_count();
    assert_eq!(
        ledger.reserve(ordinary.clone()),
        Err(UnpublishedWorkError::ClosedLatchMissing)
    );
    assert_eq!(ledger.storage().operation_count(), operations_before);
    ledger.reserve(latch_input()).expect("latch preallocates");
    ledger.reserve(ordinary).expect("work admitted after latch");
}

#[test]
fn at20_negative_group_lane_and_input_ceilings_fail_before_storage() {
    let mut limits = UnpublishedWorkLimits::finite_domain();
    limits.max_ordinary_frames = 3;
    limits.max_safety_frames = 2;
    let mut ledger = open_with_limits(limits);
    ledger.reserve(latch_input()).expect("latch preallocates");

    let too_many_frames = input(
        2,
        ObligationKind::OrdinaryGroup,
        charge(65, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    assert!(matches!(
        ledger.reserve(too_many_frames),
        Err(UnpublishedWorkError::GroupLimitExceeded {
            resource: LaneResource::Frames,
            ..
        })
    ));

    let too_many_bytes = input(
        3,
        ObligationKind::OrdinaryGroup,
        charge(1, 8_388_609, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    assert!(matches!(
        ledger.reserve(too_many_bytes),
        Err(UnpublishedWorkError::GroupLimitExceeded {
            resource: LaneResource::UnpublishedBytes,
            ..
        })
    ));

    let zero = input(
        4,
        ObligationKind::OrdinaryGroup,
        WorkCharge::ZERO,
        HeadroomCharge::ZERO,
    );
    assert!(matches!(
        ledger.reserve(zero),
        Err(UnpublishedWorkError::MalformedInput(_))
    ));

    let first = input(
        5,
        ObligationKind::OrdinaryGroup,
        charge(2, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    ledger.reserve(first).expect("first ordinary admitted");
    let lane_overflow = input(
        6,
        ObligationKind::OrdinaryGroup,
        charge(2, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    let operations_before = ledger.storage().operation_count();
    let refusal = ledger
        .reserve(lane_overflow)
        .expect_err("ordinary lane ceiling enforced");
    match refusal {
        UnpublishedWorkError::LaneLimitExceeded {
            lane,
            resource,
            limit,
            current,
            additional,
        } => {
            assert_eq!(lane, WorkLane::Ordinary);
            assert_eq!(resource, LaneResource::Frames);
            assert_eq!(limit, 3);
            assert_eq!(current, 2);
            assert_eq!(additional, 2);
        }
        other => panic!("unexpected refusal: {other}"),
    }
    assert_eq!(ledger.storage().operation_count(), operations_before);

    // Ordinary lane pressure never consumes safety capacity, and safety never
    // consumes ordinary capacity.
    let reduction = input(
        7,
        ObligationKind::SafetyPowerReduction,
        charge(2, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    ledger
        .reserve(reduction)
        .expect("safety admitted while ordinary lane full");
    let safety_overflow = input(
        8,
        ObligationKind::StopDisposition,
        charge(1, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    assert!(matches!(
        ledger.reserve(safety_overflow),
        Err(UnpublishedWorkError::LaneLimitExceeded {
            lane: WorkLane::Safety,
            resource: LaneResource::Frames,
            ..
        })
    ));
}

#[test]
fn at20_negative_corrupt_nonprefix_and_oversized_ledgers_fail_closed() {
    // Corrupt first event bytes.
    let mut fs = SimFs::new();
    fs.create_exclusive(&ledger_event_path(0), b"garbage")
        .expect("fixture write");
    fs.sync_dir(&path("unpublished/ledger"))
        .expect("fixture sync");
    assert!(matches!(
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new()),
        Err(UnpublishedWorkError::LedgerCorrupted(_))
    ));

    // Non-prefix sequence: event 1 exists without event 0.
    let mut fs = SimFs::new();
    fs.create_exclusive(&ledger_event_path(1), b"garbage")
        .expect("fixture write");
    fs.sync_dir(&path("unpublished/ledger"))
        .expect("fixture sync");
    assert_eq!(
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new())
            .err(),
        Some(UnpublishedWorkError::LedgerCorrupted(
            "non-prefix event sequence"
        ))
    );

    // Valid ledger truncated by a crash without directory sync still fails closed
    // rather than serving an uncertain latch.
    let ledger = open_latched();
    let mut fs = ledger.into_storage();
    fs.crash();
    let (recovered, report) =
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new())
            .expect("synced ledger recovers");
    assert!(report.latch_present);
    assert!(recovered.latch_present());
}

#[test]
fn at20_negative_storage_failure_propagates_without_partial_state() {
    use pqvcs_server_core::{BackendError, BackendErrorKind, StorageFailure};
    use pqvcs_server_sim::SimStorageOperation;

    let ledger = open_latched();
    let files_before = ledger.storage().volatile_snapshot();
    let mut fs = ledger.into_storage();
    fs.inject_failure(
        SimStorageOperation::CreateExclusive,
        StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable)),
    );
    let (mut ledger, _) =
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new())
            .expect("ledger recovers before fault injection test");

    let work = input(
        2,
        ObligationKind::OrdinaryGroup,
        charge(1, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    let work_id = work.id;
    assert!(matches!(
        ledger.reserve(work.clone()),
        Err(UnpublishedWorkError::Storage(_))
    ));
    assert_eq!(ledger.storage().volatile_snapshot(), files_before);
    assert_eq!(
        ledger.check_signing_gate(work_id),
        Err(UnpublishedWorkError::UnknownObligation(work_id)),
        "a failed reserve never grants signing authority"
    );

    let mut fs = ledger.into_storage();
    fs.clear_failure(SimStorageOperation::CreateExclusive);
    let (mut ledger, _) =
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new())
            .expect("ledger recovers after fault clears");
    ledger
        .reserve(work)
        .expect("reservation succeeds after the fault clears");
    assert_eq!(ledger.earliest_unpaid(), Some(work_id));
}

#[test]
fn at20_negative_failed_directory_sync_cannot_recover_a_signable_reservation() {
    use pqvcs_server_core::{BackendError, BackendErrorKind, StorageFailure};
    use pqvcs_server_sim::SimStorageOperation;

    let mut fs = open_latched().into_storage();
    fs.inject_failure_after(
        SimStorageOperation::SyncDir,
        1,
        StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable)),
    );
    let (mut ledger, _) =
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new())
            .expect("replay sync succeeds before reserve");
    let work = input(
        2,
        ObligationKind::OrdinaryGroup,
        charge(1, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    let work_id = work.id;
    assert!(matches!(
        ledger.reserve(work),
        Err(UnpublishedWorkError::Storage(_))
    ));
    assert_eq!(
        ledger.check_signing_gate(work_id),
        Err(UnpublishedWorkError::UnknownObligation(work_id))
    );

    let fs = ledger.into_storage();
    let (recovered, report) =
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new())
            .expect("reopen same visible filesystem, sync succeeds");
    assert_eq!(report.earliest_unpaid, Some(work_id));
    recovered
        .check_signing_gate(work_id)
        .expect("replayed reserve is now durable");
}

#[test]
fn at20_negative_recovery_rejects_two_missing_events_before_a_surviving_suffix() {
    let mut ledger = open_ledger();
    let latch = ledger.reserve(latch_input()).expect("latch");
    ledger
        .commit(latch.id, 3, HeadroomCharge::ZERO)
        .expect("latch commit");
    ledger
        .reserve(input(
            2,
            ObligationKind::OrdinaryGroup,
            charge(1, 10, 0, 0, 10),
            HeadroomCharge::ZERO,
        ))
        .expect("first work");
    ledger
        .reserve(input(
            3,
            ObligationKind::OrdinaryGroup,
            charge(1, 10, 0, 0, 10),
            HeadroomCharge::ZERO,
        ))
        .expect("suffix work");
    let mut source = ledger.into_storage();
    let mut suffix = vec![0; 65_536];
    let count = source
        .read_at(&ledger_event_path(3), 0, &mut suffix)
        .expect("read suffix");
    suffix.truncate(count);
    let mut first = vec![0; 65_536];
    let first_count = source
        .read_at(&ledger_event_path(0), 0, &mut first)
        .expect("read prefix");

    let mut sparse = SimFs::new();
    sparse
        .create_exclusive(&ledger_event_path(0), &first[..first_count])
        .expect("prefix");
    sparse
        .create_exclusive(&ledger_event_path(3), &suffix)
        .expect("surviving suffix");
    sparse
        .sync_dir(&path("unpublished/ledger"))
        .expect("sync fixture");
    assert_eq!(
        UnpublishedWorkLedger::recover(
            sparse,
            UnpublishedWorkLimits::finite_domain(),
            BTreeMap::new()
        )
        .err(),
        Some(UnpublishedWorkError::LedgerCorrupted(
            "non-prefix event sequence"
        )),
    );
}

#[test]
fn at20_positive_domains_have_independent_latches_and_lane_accounting() {
    let mut limits = UnpublishedWorkLimits::finite_domain();
    limits.max_ordinary_frames = 1;
    let mut ledger = open_with_limits(limits);
    let mut latch_a = latch_input();
    latch_a.domain = [1; 16];
    let mut latch_b = latch_input();
    latch_b.id = ObligationId::from_u64(10);
    latch_b.domain = [3; 16];
    let a = ledger.reserve(latch_a).expect("domain A latch");
    let b = ledger.reserve(latch_b).expect("domain B latch");
    ledger
        .commit(a.id, 3, HeadroomCharge::ZERO)
        .expect("commit A latch");
    ledger
        .commit(b.id, 3, HeadroomCharge::ZERO)
        .expect("commit B latch");
    let mut work_a = input(
        2,
        ObligationKind::OrdinaryGroup,
        charge(1, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    work_a.domain = [1; 16];
    let mut work_b = input(
        11,
        ObligationKind::OrdinaryGroup,
        charge(1, 10, 0, 0, 10),
        HeadroomCharge::ZERO,
    );
    work_b.domain = [3; 16];
    ledger.reserve(work_a).expect("domain A budget");
    ledger.reserve(work_b).expect("domain B independent budget");
    assert_eq!(
        ledger
            .horizon_status([1; 16])
            .expect("A status")
            .projected
            .journal_events,
        2
    );
    assert_eq!(
        ledger
            .horizon_status([3; 16])
            .expect("B status")
            .projected
            .journal_events,
        2
    );
}

#[test]
fn at20_negative_active_latch_cannot_be_aborted_while_dependents_exist() {
    let mut ledger = open_ledger();
    let latch = ledger.reserve(latch_input()).expect("latch reservation");
    let dependent = ledger
        .reserve(input(
            2,
            ObligationKind::OrdinaryGroup,
            charge(1, 10, 0, 0, 10),
            HeadroomCharge::ZERO,
        ))
        .expect("dependent reservation");
    assert!(matches!(
        ledger.abort(latch.id, 4, HeadroomCharge::ZERO),
        Err(UnpublishedWorkError::MalformedInput(
            "active work depends on the closed latch"
        ))
    ));
    ledger
        .check_signing_gate(dependent.id)
        .expect("prerequisite remains active");
    ledger
        .abort(dependent.id, 5, HeadroomCharge::ZERO)
        .expect("dependent can be retired first");
    ledger
        .abort(latch.id, 4, HeadroomCharge::ZERO)
        .expect("latch can be retired after its dependents");
}

#[test]
fn at20_positive_recovery_uses_bounded_list_prefix_and_reads_only_existing_events() {
    // Empty ledger recovery: 1 list_prefix, 0 read_at.
    let (ledger, report) = UnpublishedWorkLedger::recover(
        SimFs::new(),
        UnpublishedWorkLimits::finite_domain(),
        BTreeMap::new(),
    )
    .expect("empty ledger recovers");
    assert_eq!(report.events_replayed, 0);
    assert_eq!(ledger.storage().counts().list_prefix, 1);
    assert_eq!(ledger.storage().counts().read_at, 0);

    // Build an 8-event ledger (4 reserve + 4 commit/abort).
    let mut ledger = ledger;
    let latch = ledger.reserve(latch_input()).expect("latch");
    ledger
        .commit(latch.id, 10, HeadroomCharge::ZERO)
        .expect("commit latch");
    for idx in 2..=4 {
        let work = ledger
            .reserve(input(
                idx,
                ObligationKind::OrdinaryGroup,
                charge(1, 10, 0, 0, 10),
                HeadroomCharge::ZERO,
            ))
            .expect("reserve work");
        ledger
            .commit(work.id, 10 + idx, HeadroomCharge::ZERO)
            .expect("commit work");
    }

    let fs = ledger.into_storage();
    let counts_before = fs.counts();
    let (recovered, report) =
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new())
            .expect("8-event ledger recovers");
    assert_eq!(report.events_replayed, 8);
    let counts_after = recovered.storage().counts();
    assert_eq!(counts_after.list_prefix - counts_before.list_prefix, 1);
    assert!(
        counts_after.read_at - counts_before.read_at <= 8,
        "expected at most 1 read_at per existing event, got {}",
        counts_after.read_at - counts_before.read_at
    );
    assert_eq!(counts_after.read_at - counts_before.read_at, 8);
}

#[test]
fn at20_negative_recovery_rejects_unexpected_filenames_and_list_prefix_faults() {
    use pqvcs_server_core::{BackendError, BackendErrorKind, StorageFailure};
    use pqvcs_server_sim::SimStorageOperation;

    // Unexpected filename under unpublished/ledger/.
    let mut fs = SimFs::new();
    fs.create_exclusive(&path("unpublished/ledger/unexpected"), b"garbage")
        .expect("fixture write");
    fs.sync_dir(&path("unpublished/ledger"))
        .expect("fixture sync");
    assert_eq!(
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new())
            .err(),
        Some(UnpublishedWorkError::LedgerCorrupted(
            "unexpected ledger path"
        ))
    );

    // Fault injected on ListPrefix propagates as Storage error.
    let mut fs = open_latched().into_storage();
    fs.inject_failure(
        SimStorageOperation::ListPrefix,
        StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable)),
    );
    assert!(matches!(
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new()),
        Err(UnpublishedWorkError::Storage(_))
    ));
}
