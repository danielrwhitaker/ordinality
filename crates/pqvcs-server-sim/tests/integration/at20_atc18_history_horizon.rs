//! M4 task 6.13 history-horizon qualification. Feature: m4-server-core,
//! AT-20 / AT-C18, requirements 11.5 / 14.3.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

use crate::common::closure_backup::{
    fixture as closure_fixture, paths as backup_paths, verification_input, GENERATION,
    MARKER_SIG_ALG, RECEIPT_SIG,
};
use crate::common::stop_observation as stop;
use pqvcs_server_core::history_horizon::{
    qualify_history_horizon, HistoryHorizonError, HistoryHorizonExecution, HorizonCase,
    HorizonCaseFact, HorizonObservation, ALARM_PROBE_EVENT_LIMIT,
    HISTORY_HORIZON_EXECUTION_SCHEMA_VERSION, REQUIRED_HELD_BACKUP_BYTES,
    REQUIRED_MONITOR_TICKET_LIMIT, REQUIRED_NO_LAND_ROUNDS, SETTLEMENT_CONSUMED_BYTES,
    SETTLEMENT_CONSUMED_EVENTS, SETTLEMENT_DIRECT_BYTES, SETTLEMENT_DIRECT_EVENTS,
    SETTLEMENT_HEADROOM_BYTES, SETTLEMENT_HEADROOM_EVENTS,
};
use pqvcs_server_core::land_receipt::LandReceiptV1;
use pqvcs_server_core::offline_bundle::{
    export_offline_bundle, read_offline_capsule, OfflineBundleBudget, OfflineBundleChunkSink,
    OfflineBundleExportSpool, OfflineBundleInput, OfflineBundleSectionInput, StorageObjectBytes,
};
use pqvcs_server_core::rec_codec::HashAlg;
use pqvcs_server_core::storage::{
    PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_core::{
    verify_backup_closure, verify_intake_response, BackupInstallOutcome, ByteLimits,
    CasObjectMeasurement, ClosureBackupError, ClosureBackupStore, ExactCutRequest, GroupCharge,
    HeadroomCharge, IndependentStopObservation, IntakeChallenge, MonitorPins, ObligationId,
    ObligationInput, ObligationKind, Profile, ProofIoCharge, QuotaLedger, QuotaLimits, QuotaScope,
    ReceiptSignatureVerifier, RedactionFence, ReservationId, RestoreOutcome, RetainedBytes,
    RetentionVerification, StopObservationError, StopObservationLimits, StorageFailure,
    UnpublishedWorkError, UnpublishedWorkLedger, UnpublishedWorkLimits, WorkCharge,
    HARD_MAX_COLD_BUNDLE_BYTES, HARD_MAX_JOURNAL_EVENTS,
};
use pqvcs_server_sim::{SimFs, SimStorageFs};

use crate::common::{b, charge, fill_id as typed_id, list, AcceptMarkers};
fn fact(case: HorizonCase, observation: HorizonObservation) -> HorizonCaseFact {
    HorizonCaseFact { case, observation }
}

fn obligation(
    id: u64,
    kind: ObligationKind,
    direct: WorkCharge,
    headroom: HeadroomCharge,
) -> ObligationInput {
    ObligationInput {
        id: ObligationId::from_u64(id),
        domain: [1; 16],
        account: [2; 16],
        generation: id,
        kind,
        direct,
        headroom,
    }
}

fn open_work(limits: UnpublishedWorkLimits) -> UnpublishedWorkLedger<SimFs> {
    UnpublishedWorkLedger::recover(SimFs::new(), limits, BTreeMap::new())
        .expect("empty ledger")
        .0
}

fn open_latched(limits: UnpublishedWorkLimits) -> UnpublishedWorkLedger<SimFs> {
    let mut ledger = open_work(limits);
    let latch = ledger
        .reserve(obligation(
            1,
            ObligationKind::ClosedLatch,
            charge(1, 64, 0, 0, 128),
            HeadroomCharge::ZERO,
        ))
        .expect("latch reserve");
    ledger
        .commit(latch.id, 1, HeadroomCharge::ZERO)
        .expect("latch commit");
    ledger
}

fn bounded_no_land_churn_fact() -> HorizonCaseFact {
    let mut ledger = open_latched(UnpublishedWorkLimits::finite_domain());
    let domain = [1; 16];
    let before = ledger.horizon_status(domain).expect("baseline").committed;
    let mut idle_pairs = 0u64;
    let mut monitor_tickets = 0u64;
    for round in 0..REQUIRED_NO_LAND_ROUNDS {
        let idle_id = 100u64.saturating_add(round.saturating_mul(2));
        let monitor_id = idle_id.saturating_add(1);
        let idle = ledger
            .reserve(obligation(
                idle_id,
                ObligationKind::IdlePublicationPair,
                charge(1, 10, 0, 0, 32),
                HeadroomCharge::ZERO,
            ))
            .expect("idle churn reserve");
        ledger
            .commit(idle.id, idle_id, HeadroomCharge::ZERO)
            .expect("idle churn commit");
        idle_pairs = idle_pairs.saturating_add(1);

        let monitor = ledger
            .reserve(obligation(
                monitor_id,
                ObligationKind::MonitorTicket,
                charge(1, 16, 0, 0, 24),
                HeadroomCharge::ZERO,
            ))
            .expect("monitor churn reserve");
        ledger
            .commit(monitor.id, monitor_id, HeadroomCharge::ZERO)
            .expect("monitor churn commit");
        monitor_tickets = monitor_tickets.saturating_add(1);
    }
    let after = ledger.horizon_status(domain).expect("after").committed;
    let committed_events = after
        .journal_events
        .checked_sub(before.journal_events)
        .expect("event delta");
    let committed_bytes = after
        .cold_bundle_bytes
        .checked_sub(before.cold_bundle_bytes)
        .expect("byte delta");
    assert_eq!(committed_events, 16);
    assert_eq!(committed_bytes, 448);
    assert!(ledger.active_by_sequence().is_empty());

    fact(
        HorizonCase::BoundedNoLandChurn,
        HorizonObservation::BoundedNoLandChurn {
            rounds: REQUIRED_NO_LAND_ROUNDS,
            ordinary_groups: 0,
            idle_pairs_committed: idle_pairs,
            monitor_tickets_committed: monitor_tickets,
            committed_journal_events: committed_events,
            committed_cold_bundle_bytes: committed_bytes,
        },
    )
}

fn alarm_fact() -> HorizonCaseFact {
    let limits = UnpublishedWorkLimits {
        max_journal_events: ALARM_PROBE_EVENT_LIMIT,
        ..UnpublishedWorkLimits::finite_domain()
    };
    let mut ledger = open_latched(limits);
    let domain = [1; 16];
    let warning_work = ledger
        .reserve(obligation(
            10,
            ObligationKind::OrdinaryGroup,
            charge(14, 100, 0, 0, 140),
            HeadroomCharge::ZERO,
        ))
        .expect("75 percent admission");
    ledger
        .commit(warning_work.id, 10, HeadroomCharge::ZERO)
        .expect("warning work commit");
    let warning = ledger.horizon_status(domain).expect("warning status");
    assert!(warning.warning);
    assert!(!warning.ordinary_inhibited);
    assert!(!warning.horizon_reached);
    assert_eq!(warning.journal_percent, 75);

    let operations_before = ledger.storage().operation_count();
    let files_before = ledger.storage().volatile_snapshot();
    let inhibit_direct = charge(3, 30, 0, 0, 30);
    let refusal = ledger
        .reserve(obligation(
            11,
            ObligationKind::OrdinaryGroup,
            inhibit_direct,
            HeadroomCharge::ZERO,
        ))
        .expect_err("90 percent ordinary inhibition");
    assert_eq!(
        refusal,
        UnpublishedWorkError::OrdinaryAdmissionInhibited { usage_percent: 90 }
    );
    let mutation_free = ledger.storage().operation_count() == operations_before
        && ledger.storage().volatile_snapshot() == files_before;
    assert!(mutation_free);

    fact(
        HorizonCase::AlarmBeforeIrreversibleCap,
        HorizonObservation::AlarmBeforeIrreversibleCap {
            event_limit: ALARM_PROBE_EVENT_LIMIT,
            warning_events: warning.projected.journal_events,
            warning_percent: warning.journal_percent,
            inhibit_events: warning
                .projected
                .journal_events
                .saturating_add(inhibit_direct.journal_frames),
            inhibit_percent: 90,
            inhibit_refusal_code: refusal.code().to_owned(),
            refusal_mutated_storage: !mutation_free,
            cap_reached_when_alarm_first_observed: warning.horizon_reached,
        },
    )
}

fn reserve_settlement_fact() -> HorizonCaseFact {
    let mut ledger = open_latched(UnpublishedWorkLimits::finite_domain());
    let domain = [1; 16];
    let baseline = ledger.horizon_status(domain).expect("baseline").committed;
    let mut headroom = HeadroomCharge::ZERO;
    headroom.settlement = charge(
        SETTLEMENT_HEADROOM_EVENTS,
        20,
        0,
        0,
        SETTLEMENT_HEADROOM_BYTES,
    );
    let reservation = ledger
        .reserve(obligation(
            30,
            ObligationKind::Settlement,
            charge(SETTLEMENT_DIRECT_EVENTS, 30, 0, 0, SETTLEMENT_DIRECT_BYTES),
            headroom,
        ))
        .expect("settlement reserve");
    let before = ledger.horizon_status(domain).expect("reserved");
    assert_eq!(
        before.projected.journal_events - baseline.journal_events,
        SETTLEMENT_DIRECT_EVENTS + SETTLEMENT_HEADROOM_EVENTS
    );
    assert_eq!(
        before.projected.cold_bundle_bytes - baseline.cold_bundle_bytes,
        SETTLEMENT_DIRECT_BYTES + SETTLEMENT_HEADROOM_BYTES
    );

    let mut consumed = HeadroomCharge::ZERO;
    consumed.settlement = charge(
        SETTLEMENT_CONSUMED_EVENTS,
        10,
        0,
        0,
        SETTLEMENT_CONSUMED_BYTES,
    );
    let first = ledger
        .commit(reservation.id, 31, consumed)
        .expect("settlement commit");
    assert!(!first.already_resolved);
    let retry = ledger
        .commit(reservation.id, 31, consumed)
        .expect("exact settlement retry");
    let after = ledger.horizon_status(domain).expect("settled");
    let committed_events = after
        .committed
        .journal_events
        .checked_sub(baseline.journal_events)
        .expect("commit event delta");
    let committed_bytes = after
        .committed
        .cold_bundle_bytes
        .checked_sub(baseline.cold_bundle_bytes)
        .expect("commit byte delta");
    let projected_events = after
        .projected
        .journal_events
        .checked_sub(baseline.journal_events)
        .expect("projected event delta");
    let projected_bytes = after
        .projected
        .cold_bundle_bytes
        .checked_sub(baseline.cold_bundle_bytes)
        .expect("projected byte delta");
    assert_eq!(committed_events, 4);
    assert_eq!(committed_bytes, 400);
    assert_eq!(projected_events, committed_events);
    assert_eq!(projected_bytes, committed_bytes);

    fact(
        HorizonCase::ReserveSettlement,
        HorizonObservation::ReserveSettlement {
            direct_journal_events: SETTLEMENT_DIRECT_EVENTS,
            direct_cold_bundle_bytes: SETTLEMENT_DIRECT_BYTES,
            reserved_headroom_events: SETTLEMENT_HEADROOM_EVENTS,
            reserved_headroom_bytes: SETTLEMENT_HEADROOM_BYTES,
            consumed_headroom_events: SETTLEMENT_CONSUMED_EVENTS,
            consumed_headroom_bytes: SETTLEMENT_CONSUMED_BYTES,
            committed_journal_events: committed_events,
            committed_cold_bundle_bytes: committed_bytes,
            projected_after_events: projected_events,
            projected_after_bytes: projected_bytes,
            unused_released_events: SETTLEMENT_HEADROOM_EVENTS - SETTLEMENT_CONSUMED_EVENTS,
            unused_released_bytes: SETTLEMENT_HEADROOM_BYTES - SETTLEMENT_CONSUMED_BYTES,
            exact_retry: retry.already_resolved,
        },
    )
}

fn boundary_fact() -> HorizonCaseFact {
    let mut ledger = open_latched(UnpublishedWorkLimits::finite_domain());
    let domain = [1; 16];
    let fill = ledger
        .reserve(obligation(
            40,
            ObligationKind::MonitorTicket,
            charge(HARD_MAX_JOURNAL_EVENTS - 1, 1, 0, 0, 1),
            HeadroomCharge::ZERO,
        ))
        .expect("fill exactly to the hard horizon");
    ledger
        .commit(fill.id, 40, HeadroomCharge::ZERO)
        .expect("hard-horizon fill commits");
    assert_eq!(
        ledger
            .horizon_status(domain)
            .expect("filled status")
            .committed
            .journal_events,
        HARD_MAX_JOURNAL_EVENTS
    );

    let overflow_input = obligation(
        41,
        ObligationKind::MonitorTicket,
        charge(1, 1, 0, 0, 1),
        HeadroomCharge::ZERO,
    );
    let overflow_id = overflow_input.id;
    let operations_before = ledger.storage().operation_count();
    let files_before = ledger.storage().volatile_snapshot();
    let refusal = ledger
        .reserve(overflow_input)
        .expect_err("65,537th journal occurrence refuses");
    match refusal {
        UnpublishedWorkError::HistoryHorizonReached {
            resource,
            limit,
            current,
            additional,
        } => {
            assert_eq!(resource, pqvcs_server_core::FiniteResource::JournalEvents);
            assert_eq!(limit, HARD_MAX_JOURNAL_EVENTS);
            assert_eq!(current, HARD_MAX_JOURNAL_EVENTS);
            assert_eq!(additional, 1);
        }
        other => panic!("unexpected boundary refusal: {other}"),
    }
    assert_eq!(
        ledger.check_signing_gate(overflow_id),
        Err(UnpublishedWorkError::UnknownObligation(overflow_id))
    );
    let storage_mutated = ledger.storage().operation_count() != operations_before
        || ledger.storage().volatile_snapshot() != files_before;
    assert!(!storage_mutated);
    assert_eq!(fill.sequence, 2);

    fact(
        HorizonCase::JournalOccurrence65537,
        HorizonObservation::JournalOccurrence65537 {
            accepted_journal_events: HARD_MAX_JOURNAL_EVENTS,
            attempted_occurrence: HARD_MAX_JOURNAL_EVENTS + 1,
            refusal_code: refusal.code().to_owned(),
            refusal_resource_journal_events: true,
            signing_gate_closed: true,
            storage_mutated,
        },
    )
}

fn cut_request(nonce_byte: u8) -> ExactCutRequest {
    ExactCutRequest {
        account: stop::ACCOUNT,
        lineage: stop::LINEAGE,
        nonce: [nonce_byte; 16],
        note_digest32: [0x44; 32],
        j_head: stop::id(0x31),
        cut_size: 40,
        cut_root: stop::id(0x33),
        policy: stop::id(0x32),
        lo_ms: 10,
        hi_ms: 20,
        expires_ms: 30,
    }
}

fn challenge(request: &ExactCutRequest) -> IntakeChallenge {
    IntakeChallenge {
        lineage: request.lineage,
        nonce: request.nonce,
        note_digest32: request.note_digest32,
        j_head: request.j_head.clone(),
        cut_size: request.cut_size,
        cut_root: request.cut_root.clone(),
        policy: request.policy.clone(),
        expires_ms: request.expires_ms,
    }
}

fn monitor_pins<'a>(fixture: &'a stop::MonitorFixture) -> MonitorPins<'a> {
    MonitorPins {
        domain: stop::DOMAIN,
        account: stop::ACCOUNT,
        roster: &fixture.roster,
        roster_epoch: 0,
        native_hash: HashAlg::Sha384,
        profiles: &fixture.profiles,
    }
}

fn empty_monitor_log_fact() -> HorizonCaseFact {
    let fixture = stop::MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/history-horizon/empty-monitor";
    let request = cut_request(0x51);
    let first = {
        let mut monitor = stop::bootstrap(&mut fs, &fixture, prefix);
        let mut signer = fixture.signer();
        monitor
            .respond_exact_cut(
                &request,
                &mut signer,
                &fixture.verifier(),
                &stop::native_digest,
            )
            .expect("empty response")
    };
    assert_eq!(first.response.payload.intake_size, 0);
    let response_includes_ticket = fs
        .volatile_snapshot()
        .keys()
        .any(|path| path.as_bytes().ends_with(b".ticket"));
    assert!(!response_includes_ticket);
    verify_intake_response(
        &first.response.payload,
        &monitor_pins(&fixture),
        &challenge(&request),
        20,
        &stop::TestKeys,
    )
    .expect("empty response verifies independently");

    fs.crash();
    let verifier = fixture.verifier();
    let mut reopened = IndependentStopObservation::open(
        &mut fs,
        stop::paths(prefix),
        fixture.pin.clone(),
        &verifier,
        &stop::native_digest,
    )
    .expect("reopen empty monitor");
    let mut signer = fixture.signer();
    let retry = reopened
        .respond_exact_cut(&request, &mut signer, &verifier, &stop::native_digest)
        .expect("exact empty retry");

    fact(
        HorizonCase::EmptyMonitorLog,
        HorizonObservation::EmptyMonitorLog {
            intake_tree_size: first.response.payload.intake_size,
            outstanding_tickets: u64::try_from(reopened.outstanding_domain()).expect("small count"),
            response_includes_ticket,
            exact_retry_after_restart: retry.replayed && retry.signed_bytes == first.signed_bytes,
        },
    )
}

#[derive(Debug)]
struct MutationProbeFs<'a> {
    inner: &'a mut SimFs,
    mutations: Rc<Cell<usize>>,
}

impl StorageFs for MutationProbeFs<'_> {
    fn max_read_bytes(&self) -> usize {
        self.inner.max_read_bytes()
    }
    fn max_object_bytes(&self) -> usize {
        self.inner.max_object_bytes()
    }
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.inner.read_at(path, offset, buf)
    }
    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }
    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.mutations.set(self.mutations.get().saturating_add(1));
        self.inner.create_exclusive(path, bytes)
    }
    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.mutations.set(self.mutations.get().saturating_add(1));
        self.inner.publish(path, bytes, mode)
    }
    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.sync_dir(path)
    }
}

fn full_monitor_log_fact() -> HorizonCaseFact {
    let fixture = stop::MonitorFixture::new();
    let mut fs = SimFs::new();
    let mutations = Rc::new(Cell::new(0usize));
    let probe = MutationProbeFs {
        inner: &mut fs,
        mutations: Rc::clone(&mutations),
    };
    let limits = StopObservationLimits {
        max_outstanding_per_account: usize::try_from(REQUIRED_MONITOR_TICKET_LIMIT)
            .expect("small limit"),
        max_outstanding_per_domain: usize::try_from(REQUIRED_MONITOR_TICKET_LIMIT)
            .expect("small limit"),
        ..StopObservationLimits::default()
    };
    let prefix = "m4/history-horizon/full-monitor";
    let mut monitor = IndependentStopObservation::bootstrap(
        probe,
        stop::paths(prefix),
        fixture.pin.clone(),
        limits,
        &fixture.roster,
        &fixture.profiles,
        &stop::TestKeys,
    )
    .expect("bootstrap full monitor probe");
    let mut signer = fixture.signer();
    let verifier = fixture.verifier();
    let first_input = stop::input(1);
    let first = monitor
        .observe_stop(&first_input, &mut signer, &verifier, &stop::native_digest)
        .expect("first ticket");
    monitor
        .observe_stop(
            &stop::input(2),
            &mut signer,
            &verifier,
            &stop::native_digest,
        )
        .expect("second ticket");
    assert_eq!(monitor.outstanding_domain(), 2);

    mutations.set(0);
    let refusal = monitor
        .observe_stop(
            &stop::input(3),
            &mut signer,
            &verifier,
            &stop::native_digest,
        )
        .expect_err("third ticket exceeds retention");
    assert_eq!(
        refusal,
        StopObservationError::RetentionExhausted { count: 2 }
    );
    let mutation_free = mutations.get() == 0;
    let retry = monitor
        .observe_stop(&first_input, &mut signer, &verifier, &stop::native_digest)
        .expect("first ticket exact retry");
    let first_still_exact = retry.replayed && retry.signed_bytes == first.signed_bytes;
    assert!(mutation_free);
    assert!(first_still_exact);

    fact(
        HorizonCase::FullMonitorLog,
        HorizonObservation::FullMonitorLog {
            ticket_limit: REQUIRED_MONITOR_TICKET_LIMIT,
            outstanding_tickets: u64::try_from(monitor.outstanding_domain()).expect("small count"),
            overflow_refusal_code: refusal.code().to_owned(),
            first_ticket_exact_after_refusal: first_still_exact,
            mutation_free_refusal: mutation_free,
        },
    )
}

fn quota_scope() -> QuotaScope {
    QuotaScope::new([1; 16], [2; 16], [3; 16], b"eu-1".to_vec()).expect("quota scope")
}

fn quota_limits(cap: u64) -> QuotaLimits {
    let bytes = ByteLimits {
        max_encoded_work_bytes: cap,
        max_operations: cap,
        max_proof_decoded_bytes: cap,
        max_proof_expansions: cap,
        max_proof_expanded_bytes: cap,
        max_proof_signature_checks: cap,
        max_proof_path_checks: cap,
        max_proof_outbound_bytes: cap,
        max_active_reservations: cap,
        max_staged_bytes: cap,
        max_retained_bytes: cap,
        max_backup_bytes: cap,
        max_physical_bytes: cap,
    };
    QuotaLimits {
        per_request: bytes,
        domain: bytes,
        org: bytes,
        account: bytes,
        region: bytes,
    }
}

fn backup_charge() -> GroupCharge {
    let object = typed_id(1);
    GroupCharge {
        encoded_work_bytes: 100,
        operation_count: 2,
        proof_io: ProofIoCharge {
            decoded_bytes: 11,
            expansion_count: 2,
            expanded_bytes: 13,
            signature_checks: 3,
            path_checks: 5,
            outbound_bytes: 7,
        },
        staged_peak_bytes: 300,
        closure_objects: vec![object.clone()],
        object_measurements: vec![CasObjectMeasurement {
            object: object.clone(),
            encoded_len: 100,
        }],
        verified_retained: vec![RetentionVerification {
            object,
            verified_same_region: false,
            authorized_same_scope: false,
        }],
        retained: RetainedBytes {
            journal_frame_bytes: 10,
            sidecar_bytes: 30,
            closure_preimage_bytes: 20,
            copy_bytes: 40,
            backup_bytes: REQUIRED_HELD_BACKUP_BYTES,
            allocator_block_bytes: 7,
            metadata_wal_slack_bytes: 3,
            recovery_working_bytes: 5,
            ..RetainedBytes::default()
        },
    }
}

#[derive(Debug)]
struct AcceptReceipts {
    payload: Vec<u8>,
}

impl ReceiptSignatureVerifier for AcceptReceipts {
    fn verify_receipt_signature(
        &self,
        _receipt: &LandReceiptV1,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        Some(algorithm == MARKER_SIG_ALG && signature == RECEIPT_SIG && payload == self.payload)
    }
}

fn hold_and_backup_fact() -> HorizonCaseFact {
    let id = ReservationId::from_u64(70);
    let scope = quota_scope();
    let mut quota = QuotaLedger::recover(SimFs::new(), quota_limits(10_000_000))
        .expect("empty quota ledger")
        .0;
    let charge = backup_charge();
    let reservation = quota
        .reserve(id, scope.clone(), 9, charge.clone())
        .expect("backup reservation");
    assert_eq!(
        reservation.totals().backup_bytes,
        REQUIRED_HELD_BACKUP_BYTES
    );
    let fs = quota.into_storage();
    let mut fs = fs;
    fs.crash();
    let (mut recovered, report) = QuotaLedger::recover(fs, quota_limits(10_000_000))
        .expect("recover held backup reservation");
    let held_across_restart = report.active_reservations == vec![id];
    assert!(held_across_restart);
    let retried = recovered
        .reserve(id, scope.clone(), 9, charge)
        .expect("exact active backup retry");
    assert_eq!(retried, reservation);
    let commit = recovered.commit(id, 10).expect("settle backup reservation");
    assert!(!commit.already_committed);
    let terminal_retry = recovered.commit(id, 10).expect("exact settlement retry");
    let usage = recovered.scoped_usage(&scope).expect("usage");
    let settled = usage.account.backup_bytes == REQUIRED_HELD_BACKUP_BYTES
        && usage.account.active_reservations == 0;
    assert!(settled);

    let fixture = closure_fixture();
    let receipts = AcceptReceipts {
        payload: fixture.receipt_item.payload.clone(),
    };
    let verification = verification_input(&fixture, &AcceptMarkers, &receipts, &[]);
    verify_backup_closure(&verification, &fixture.capsule_bytes).expect("backup closure verifies");
    let fence = RedactionFence {
        object: fixture.raw_item.original.clone(),
        tombstone_generation: GENERATION.saturating_add(1),
    };
    let held_fences = [fence];
    let held_input = verification_input(&fixture, &AcceptMarkers, &receipts, &held_fences);
    let hold_error = verify_backup_closure(&held_input, &fixture.capsule_bytes)
        .expect_err("hold fence refuses raw resurrection");
    assert_eq!(hold_error, ClosureBackupError::RedactedResurrection);

    let mut store = ClosureBackupStore::new(SimStorageFs::new(), backup_paths());
    let install = store
        .install_backup(&verification, &fixture.capsule_bytes)
        .expect("install verified backup");
    let backup_installed = matches!(install, BackupInstallOutcome::Installed(_));
    let restore = store.restore_backup(&verification).expect("restore backup");
    let backup_restored = matches!(
        restore,
        RestoreOutcome::Restored(report) if report.object_count == 2 && report.receipt_count == 1
    );
    assert!(backup_installed);
    assert!(backup_restored);

    fact(
        HorizonCase::HoldAndBackup,
        HorizonObservation::HoldAndBackup {
            backup_bytes_reserved: reservation.totals().backup_bytes,
            held_across_restart,
            settled_after_recovery: settled,
            exact_terminal_retry: terminal_retry.already_committed,
            backup_installed,
            backup_restored,
            hold_fence_refusal_code: hold_error.code().to_owned(),
        },
    )
}

fn u64be(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn wire_id(fill: u8) -> Vec<u8> {
    let mut out = b(b"sha384");
    out.extend(b(&[fill; 48]));
    out
}

fn manifest() -> Vec<u8> {
    let mut out = u64be(1);
    out.extend(b(&[0xd0; 16]));
    out.extend(b(&[0xa0; 16]));
    out.extend(wire_id(0x10));
    out.extend(wire_id(0x11));
    out.extend(u64be(41));
    out.extend(u64be(6));
    out.extend(list(&[wire_id(1), wire_id(2)]));
    out.extend(list(&[wire_id(3)]));
    out
}

fn bundle_input<'a>(manifest_bytes: &'a [u8]) -> OfflineBundleInput<'a> {
    let mut sections = Vec::new();
    for kind in 1..=12u64 {
        let items = match kind {
            1 => vec![&b"land-receipt"[..]],
            6 => vec![&b"occurrence-preimage"[..], &b"closure-preimage"[..]],
            11 => vec![&b"independent-strict-head"[..]],
            12 => vec![&b"raw-reference"[..]],
            _ => Vec::new(),
        };
        sections.push(OfflineBundleSectionInput { kind, items });
    }
    OfflineBundleInput {
        manifest_bytes,
        sections,
        profile: Profile::Strict,
    }
}

#[derive(Debug)]
struct SimFsSpool {
    fs: SimFs,
    target: StoragePath,
    temporary: StoragePath,
    staged: Vec<u8>,
    created_temporary: bool,
}

impl SimFsSpool {
    fn new(target: &str) -> Self {
        let target = StoragePath::parse(target.as_bytes()).expect("target");
        let temporary = StoragePath::parse(
            format!("{}.tmp", String::from_utf8_lossy(&target.as_bytes())).as_bytes(),
        )
        .expect("temporary");
        Self {
            fs: SimFs::new(),
            target,
            temporary,
            staged: Vec::new(),
            created_temporary: false,
        }
    }
}

impl OfflineBundleChunkSink for SimFsSpool {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.staged.extend_from_slice(bytes);
        Ok(())
    }
}

impl OfflineBundleExportSpool for SimFsSpool {
    fn sync_data(&mut self) -> Result<(), StorageFailure> {
        if !self.created_temporary {
            self.fs.create_exclusive(&self.temporary, &self.staged)?;
            self.created_temporary = true;
        }
        self.fs.sync_dir(&self.temporary.parent())
    }
    fn staged_len(&mut self) -> Result<u64, StorageFailure> {
        u64::try_from(self.staged.len()).map_err(|_| StorageFailure::BoundsExceeded)
    }
    fn read_staged_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        self.fs.read_at(&self.temporary, offset, buf)
    }
    fn publish_no_replace(&mut self) -> Result<PublishReceipt, StorageFailure> {
        self.fs
            .publish(&self.target, &self.staged, PublishMode::NoReplace)
    }
    fn sync_parent(&mut self) -> Result<(), StorageFailure> {
        self.fs.sync_dir(&self.target.parent())
    }
    fn read_published_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        self.fs.read_at(&self.target, offset, buf)
    }
    fn discard_staged(&mut self) -> Result<(), StorageFailure> {
        self.staged.clear();
        Ok(())
    }
}

fn cold_export_fact() -> HorizonCaseFact {
    let manifest = manifest();
    let input = bundle_input(&manifest);
    let mut spool = SimFsSpool::new("exports/history-horizon.pqcap");
    let receipt = export_offline_bundle(&mut spool, &input, &OfflineBundleBudget::default())
        .expect("cold export");
    assert!(receipt.byte_len > 0);
    assert!(receipt.byte_len <= HARD_MAX_COLD_BUNDLE_BYTES);
    let target = StoragePath::parse(b"exports/history-horizon.pqcap").expect("target");
    let mut fs = spool.fs;
    let mut object = StorageObjectBytes::new(&mut fs, &target, receipt.byte_len);
    let index = read_offline_capsule(
        &mut object,
        Profile::Strict,
        &OfflineBundleBudget::default(),
    )
    .expect("independent cold reread");
    let complete = index.section(1).is_some_and(|s| !s.items.is_empty())
        && index.section(6).is_some_and(|s| s.items.len() == 2)
        && index.section(11).is_some_and(|s| !s.items.is_empty())
        && index.section(12).is_some_and(|s| !s.items.is_empty());
    assert!(complete);
    assert_eq!(index.bundle_digest, receipt.bundle_digest);
    assert_eq!(index.manifest_hash, receipt.manifest_hash);

    fact(
        HorizonCase::ColdExport,
        HorizonObservation::ColdExport {
            byte_len: receipt.byte_len,
            bundle_digest: receipt.bundle_digest,
            reread_bundle_digest: index.bundle_digest,
            manifest_hash: receipt.manifest_hash,
            reread_manifest_hash: index.manifest_hash,
            strict_items: index.strict_item_count(),
            complete,
        },
    )
}

fn valid_facts() -> Vec<HorizonCaseFact> {
    vec![
        bounded_no_land_churn_fact(),
        empty_monitor_log_fact(),
        full_monitor_log_fact(),
        hold_and_backup_fact(),
        cold_export_fact(),
        alarm_fact(),
        reserve_settlement_fact(),
        boundary_fact(),
    ]
}

fn evidence(facts: &[HorizonCaseFact]) -> HistoryHorizonExecution<'_> {
    HistoryHorizonExecution {
        schema_version: HISTORY_HORIZON_EXECUTION_SCHEMA_VERSION,
        facts,
    }
}

#[test]
fn at20_atc18_positive_history_horizon_qualification_end_to_end() {
    let facts = valid_facts();
    let report = qualify_history_horizon(&evidence(&facts)).expect("complete qualification");
    assert_eq!(report.cases, 8);
    assert_eq!(report.no_land_rounds, REQUIRED_NO_LAND_ROUNDS);
    assert_eq!(report.monitor_ticket_limit, REQUIRED_MONITOR_TICKET_LIMIT);
    assert_eq!(report.backup_bytes, REQUIRED_HELD_BACKUP_BYTES);
    assert!(report.cold_export_bytes > 0);
    assert_eq!(report.hard_journal_events, HARD_MAX_JOURNAL_EVENTS);
}

#[test]
fn at20_negative_qualification_mutants_fail_closed() {
    let mut facts = valid_facts();
    let HorizonObservation::BoundedNoLandChurn {
        ordinary_groups, ..
    } = &mut facts[0].observation
    else {
        panic!("case shape");
    };
    *ordinary_groups = 1;
    let error = qualify_history_horizon(&evidence(&facts)).expect_err("land contamination");
    assert_eq!(error.code(), "ERR_HISTORY_HORIZON_QUALIFICATION_INCOMPLETE");
    let HistoryHorizonError::Incomplete(details) = error;
    assert!(details
        .invalid_facts
        .contains(&"bounded-no-land-churn:ordinaryGroups".to_owned()));

    let mut facts = valid_facts();
    let HorizonObservation::JournalOccurrence65537 {
        storage_mutated, ..
    } = &mut facts[7].observation
    else {
        panic!("case shape");
    };
    *storage_mutated = true;
    let error = qualify_history_horizon(&evidence(&facts))
        .expect_err("durable-state mutation refuses qualification");
    let HistoryHorizonError::Incomplete(details) = error;
    assert!(details
        .invalid_facts
        .contains(&"journal-occurrence-65537:storageMutated".to_owned()));

    let mut facts = valid_facts();
    let HorizonObservation::ColdExport {
        reread_manifest_hash,
        ..
    } = &mut facts[4].observation
    else {
        panic!("case shape");
    };
    reread_manifest_hash[0] ^= 1;
    let error = qualify_history_horizon(&evidence(&facts))
        .expect_err("manifest digest mismatch refuses qualification");
    let HistoryHorizonError::Incomplete(details) = error;
    assert!(details
        .invalid_facts
        .contains(&"cold-export:manifestHash".to_owned()));
}

#[test]
fn at20_positive_real_ledgers_hit_alarm_settlement_and_exact_hard_boundary() {
    let alarm = alarm_fact();
    let settlement = reserve_settlement_fact();
    let boundary = boundary_fact();
    let facts = vec![
        bounded_no_land_churn_fact(),
        empty_monitor_log_fact(),
        full_monitor_log_fact(),
        hold_and_backup_fact(),
        cold_export_fact(),
        alarm,
        settlement,
        boundary,
    ];
    qualify_history_horizon(&evidence(&facts)).expect("ledger-backed evidence");
}

#[test]
fn atc18_positive_monitor_backup_and_cold_export_cases_are_independently_verified() {
    let empty = empty_monitor_log_fact();
    let full = full_monitor_log_fact();
    let backup = hold_and_backup_fact();
    let export = cold_export_fact();
    let facts = vec![
        bounded_no_land_churn_fact(),
        empty,
        full,
        backup,
        export,
        alarm_fact(),
        reserve_settlement_fact(),
        boundary_fact(),
    ];
    qualify_history_horizon(&evidence(&facts)).expect("independent evidence");
}
