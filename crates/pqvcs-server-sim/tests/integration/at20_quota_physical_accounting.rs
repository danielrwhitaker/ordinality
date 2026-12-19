use pqvcs_server_core::{
    derive_closure_accounting, BackendError, BackendErrorKind, BudgetDimension, ByteLimits,
    CasObjectMeasurement, GroupCharge, ProofIoCharge, QuotaDenial, QuotaError, QuotaLedger,
    QuotaLimits, QuotaResource, QuotaScope, ReservationId, ReservationStatus, RetainedBytes,
    RetentionVerification, StorageFailure, StorageFs, StoragePath,
};
use pqvcs_server_sim::{SimFs, SimStorageOperation};

use crate::common::fill_id as typed_id;
fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn ledger_event_path(sequence: u64) -> StoragePath {
    path(&format!("quota/ledger/{sequence:016x}"))
}

fn scope() -> QuotaScope {
    QuotaScope::new([1u8; 16], [2u8; 16], [3u8; 16], b"eu-1".to_vec()).expect("valid test scope")
}

fn byte_limits(cap: u64) -> ByteLimits {
    ByteLimits {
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
    }
}

fn limits(cap: u64) -> QuotaLimits {
    let bytes = byte_limits(cap);
    QuotaLimits {
        per_request: bytes,
        domain: bytes,
        org: bytes,
        account: bytes,
        region: bytes,
    }
}

fn retained_components() -> RetainedBytes {
    RetainedBytes {
        journal_frame_bytes: 10,
        sidecar_bytes: 30,
        closure_preimage_bytes: 20,
        copy_bytes: 40,
        backup_bytes: 50,
        allocator_block_bytes: 7,
        metadata_wal_slack_bytes: 3,
        recovery_working_bytes: 5,
        ..RetainedBytes::default()
    }
}

fn proof_io() -> ProofIoCharge {
    ProofIoCharge {
        decoded_bytes: 11,
        expansion_count: 2,
        expanded_bytes: 13,
        signature_checks: 3,
        path_checks: 5,
        outbound_bytes: 7,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetentionMode {
    Omitted,
    Authorized,
    Unauthorized,
}

fn two_object_charge(shared_len: u64, new_len: u64, mode: RetentionMode) -> GroupCharge {
    let shared = typed_id(1);
    let new = typed_id(2);
    let verified_retained = match mode {
        RetentionMode::Omitted => Vec::new(),
        RetentionMode::Authorized => vec![RetentionVerification {
            object: shared.clone(),
            verified_same_region: true,
            authorized_same_scope: true,
        }],
        RetentionMode::Unauthorized => vec![RetentionVerification {
            object: shared.clone(),
            verified_same_region: true,
            authorized_same_scope: false,
        }],
    };
    GroupCharge {
        encoded_work_bytes: 100,
        operation_count: 2,
        proof_io: proof_io(),
        staged_peak_bytes: 300,
        closure_objects: vec![shared.clone(), new.clone()],
        object_measurements: vec![
            CasObjectMeasurement {
                object: shared,
                encoded_len: shared_len,
            },
            CasObjectMeasurement {
                object: new,
                encoded_len: new_len,
            },
        ],
        verified_retained,
        retained: retained_components(),
    }
}

fn open_ledger(cap: u64) -> QuotaLedger<SimFs> {
    QuotaLedger::recover(SimFs::new(), limits(cap))
        .expect("empty ledger opens")
        .0
}

#[test]
fn at20_positive_reservation_derives_authorized_new_reuse_and_persists_before_staging() {
    let mut ledger = open_ledger(10_000_000);
    let operations_before = ledger.storage().operation_count();
    let reservation = ledger
        .reserve(
            ReservationId::from_u64(1),
            scope(),
            7,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect("reservation admitted");

    assert_eq!(reservation.closure().new_objects, vec![typed_id(2)]);
    assert_eq!(reservation.closure().reused_objects, vec![typed_id(1)]);
    assert_eq!(reservation.totals().new_cas_bytes, 200);
    assert_eq!(reservation.totals().reused_cas_bytes, 100);
    assert_eq!(reservation.totals().encoded_work_bytes, 100);
    assert_eq!(reservation.totals().operation_count, 2);
    assert_eq!(reservation.totals().proof_io, proof_io());
    assert_eq!(reservation.totals().staged_peak_bytes, 300);
    assert_eq!(reservation.totals().retained_bytes, 365);
    assert_eq!(reservation.totals().backup_bytes, 50);
    assert!(reservation.totals().ledger_metadata_bytes > 0);
    assert_eq!(
        reservation.totals().physical_bytes,
        reservation.totals().staged_peak_bytes
            + reservation.totals().retained_bytes
            + reservation.totals().ledger_metadata_bytes
    );

    let event0 = ledger_event_path(0);
    let event0_len = ledger
        .storage()
        .volatile_bytes(&event0)
        .expect("reserve event exists before staging")
        .len() as u64;
    assert!(event0_len < reservation.totals().ledger_metadata_bytes);
    assert!(ledger.storage().dir_was_synced(&path("quota/ledger")));
    assert!(
        ledger
            .storage()
            .volatile_snapshot()
            .keys()
            .all(|path| path.as_bytes().starts_with(b"quota/ledger/")),
        "quota reservation must not itself perform CAS staging"
    );
    let counts = ledger.storage().counts();
    assert_eq!(counts.create_exclusive, 1);
    assert_eq!(counts.publish, 0);
    assert_eq!(counts.sync_dir, 1);
    assert!(ledger.storage().operation_count() > operations_before);
}

#[test]
fn at20_positive_commit_releases_staging_and_restart_recovers_without_double_charge() {
    let mut ledger = open_ledger(10_000_000);
    let id = ReservationId::from_u64(11);
    let charge = two_object_charge(100, 200, RetentionMode::Authorized);
    let reservation = ledger
        .reserve(id, scope(), 8, charge.clone())
        .expect("reservation admitted");
    assert!(!ledger
        .is_exact_terminal_commit(&reservation, 9)
        .expect("active reservation is readable"));
    ledger
        .check_commit_at_final_cas_preflight(&reservation, 9, true)
        .expect("active reservation is eligible before publication");
    let active_usage = ledger
        .scoped_usage(&scope())
        .expect("active usage reconstructs");

    let commit = ledger.commit(id, 9).expect("commit transition");
    assert!(!commit.already_committed);
    assert!(ledger
        .is_exact_terminal_commit(&reservation, 9)
        .expect("terminal reservation is readable"));
    ledger
        .check_commit_at_final_cas_preflight(&reservation, 9, false)
        .expect("exact terminal retry remains eligible");
    assert_eq!(
        ledger.check_commit_at_final_cas_preflight(&reservation, 9, true),
        Err(QuotaError::TerminalReservation(id)),
        "a terminal quota reservation cannot be reused for a first publication"
    );
    assert!(!ledger
        .is_exact_terminal_commit(&reservation, 10)
        .expect("terminal generation mismatch is readable"));
    assert_eq!(ledger.status(id), Some(ReservationStatus::Committed));
    let committed_usage = ledger
        .scoped_usage(&scope())
        .expect("committed usage reconstructs");
    assert_eq!(committed_usage.account.active_reservations, 0);
    assert_eq!(committed_usage.account.staged_bytes, 0);
    assert_eq!(
        committed_usage.account.retained_bytes,
        active_usage.account.retained_bytes
    );
    assert_eq!(
        committed_usage.account.backup_bytes,
        active_usage.account.backup_bytes
    );
    assert_eq!(
        committed_usage.account.physical_bytes,
        active_usage.account.physical_bytes - active_usage.account.staged_bytes
    );
    assert_eq!(
        commit.committed_physical_bytes,
        committed_usage.account.physical_bytes
    );

    let mut fs = ledger.into_storage();
    fs.crash();
    let (mut recovered, report) =
        QuotaLedger::recover(fs, limits(10_000_000)).expect("committed ledger recovers");
    assert_eq!(report.events_replayed, 2);
    assert_eq!(report.committed_reservations, vec![id]);
    assert!(report.active_reservations.is_empty());
    assert_eq!(
        recovered
            .scoped_usage(&scope())
            .expect("recovered usage reconstructs"),
        committed_usage
    );

    let operations_before_retry = recovered.storage().operation_count();
    let retry = recovered.commit(id, 9).expect("exact commit retry");
    assert!(retry.already_committed);
    assert_eq!(
        recovered.storage().operation_count(),
        operations_before_retry
    );
    assert!(!recovered
        .storage()
        .volatile_snapshot()
        .contains_key(&ledger_event_path(2)));
    assert_eq!(
        recovered.reserve(id, scope(), 8, charge),
        Err(QuotaError::TerminalReservation(id))
    );
}

#[test]
fn at20_positive_abort_releases_space_but_not_work_and_restart_recovers() {
    let mut ledger = open_ledger(10_000_000);
    let id = ReservationId::from_u64(21);
    let reservation = ledger
        .reserve(
            id,
            scope(),
            10,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect("reservation admitted");

    let abort = ledger.abort(id, 11).expect("abort transition");
    assert!(!abort.already_aborted);
    assert_eq!(
        abort.released_physical_bytes,
        reservation.totals().staged_peak_bytes + reservation.totals().retained_bytes
    );
    let usage = ledger
        .scoped_usage(&scope())
        .expect("post-abort usage reconstructs");
    assert_eq!(usage.account.encoded_work_bytes, 100);
    assert_eq!(usage.account.operation_count, 2);
    assert_eq!(usage.account.proof_decoded_bytes, 11);
    assert_eq!(usage.account.proof_expansion_count, 2);
    assert_eq!(usage.account.proof_expanded_bytes, 13);
    assert_eq!(usage.account.proof_signature_checks, 3);
    assert_eq!(usage.account.proof_path_checks, 5);
    assert_eq!(usage.account.proof_outbound_bytes, 7);
    assert_eq!(usage.account.staged_bytes, 0);
    assert_eq!(usage.account.retained_bytes, 0);
    assert_eq!(usage.account.backup_bytes, 0);
    assert_eq!(
        usage.account.physical_bytes,
        reservation.totals().ledger_metadata_bytes,
        "immutable ledger metadata is retained even though unpublished space is released"
    );

    let mut fs = ledger.into_storage();
    fs.crash();
    let (mut recovered, report) =
        QuotaLedger::recover(fs, limits(10_000_000)).expect("aborted ledger recovers");
    assert_eq!(report.events_replayed, 2);
    assert_eq!(report.aborted_reservations, vec![id]);
    assert_eq!(
        recovered
            .scoped_usage(&scope())
            .expect("recovered abort usage reconstructs"),
        usage
    );
    let operations_before_retry = recovered.storage().operation_count();
    let retry = recovered.abort(id, 11).expect("exact abort retry");
    assert!(retry.already_aborted);
    assert_eq!(
        recovered.storage().operation_count(),
        operations_before_retry
    );
}

#[test]
fn at20_positive_restart_active_reservation_exact_retry_does_not_double_charge() {
    let mut ledger = open_ledger(10_000_000);
    let id = ReservationId::from_u64(31);
    let charge = two_object_charge(100, 200, RetentionMode::Authorized);
    let original = ledger
        .reserve(id, scope(), 12, charge.clone())
        .expect("reservation admitted");
    let usage = ledger
        .scoped_usage(&scope())
        .expect("active usage reconstructs");
    let mut fs = ledger.into_storage();
    fs.crash();

    let (mut recovered, report) =
        QuotaLedger::recover(fs, limits(10_000_000)).expect("active ledger recovers");
    assert_eq!(report.events_replayed, 1);
    assert_eq!(report.active_reservations, vec![id]);
    assert_eq!(
        recovered
            .scoped_usage(&scope())
            .expect("recovered active usage reconstructs"),
        usage
    );
    let operations_before_retry = recovered.storage().operation_count();
    let retry = recovered
        .reserve(id, scope(), 12, charge.clone())
        .expect("exact active retry converges");
    assert_eq!(retry, original);
    assert_eq!(
        recovered.storage().operation_count(),
        operations_before_retry
    );
    assert!(!recovered
        .storage()
        .volatile_snapshot()
        .contains_key(&ledger_event_path(1)));

    let mut conflicting = charge;
    conflicting.encoded_work_bytes = 101;
    assert_eq!(
        recovered.reserve(id, scope(), 12, conflicting),
        Err(QuotaError::ReservationConflict(id))
    );
}

#[test]
fn at20_negative_budget_exceeded_refuses_before_storage_mutation() {
    let mut byte = byte_limits(10_000_000);
    byte.max_encoded_work_bytes = 99;
    let tight = QuotaLimits {
        per_request: byte,
        domain: byte,
        org: byte,
        account: byte,
        region: byte,
    };
    let (mut ledger, _) = QuotaLedger::recover(SimFs::new(), tight).expect("empty ledger opens");
    let operations_before = ledger.storage().operation_count();

    let error = ledger
        .reserve(
            ReservationId::from_u64(41),
            scope(),
            13,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect_err("work byte budget refuses admission");
    let QuotaError::BudgetExceeded(exceeded) = error else {
        panic!("expected budget exhaustion");
    };
    assert_eq!(exceeded.dimension, BudgetDimension::Request);
    assert_eq!(exceeded.resource, QuotaResource::EncodedWorkBytes);
    assert_eq!(exceeded.limit, 99);
    assert_eq!(exceeded.current, 0);
    assert_eq!(exceeded.additional, 100);
    assert_eq!(exceeded.projected, 100);
    assert_eq!(exceeded.denial, QuotaDenial::HardRequestLimit);
    assert_eq!(ledger.storage().operation_count(), operations_before);
    assert!(ledger.storage().volatile_snapshot().is_empty());
}

#[test]
fn at20_negative_object_over_256_mib_ceiling_refuses_before_storage_mutation() {
    let mut ledger = open_ledger(u64::MAX);
    let operations_before = ledger.storage().operation_count();
    let object = typed_id(8);
    let limit = pqvcs_server_core::MAX_ENCODED_OBJECT_BYTES;
    let charge = GroupCharge {
        encoded_work_bytes: 100,
        operation_count: 1,
        proof_io: proof_io(),
        staged_peak_bytes: 10,
        closure_objects: vec![object.clone()],
        object_measurements: vec![CasObjectMeasurement {
            object: object.clone(),
            encoded_len: limit + 1,
        }],
        verified_retained: Vec::new(),
        retained: retained_components(),
    };

    assert_eq!(
        ledger.reserve(ReservationId::from_u64(50), scope(), 14, charge),
        Err(QuotaError::ObjectBytesExceeded {
            object,
            actual: limit + 1,
            limit,
        })
    );
    assert_eq!(ledger.storage().operation_count(), operations_before);
    assert!(ledger.storage().volatile_snapshot().is_empty());
}

#[test]
fn at20_negative_incomplete_closure_measurement_refuses_before_storage_mutation() {
    let mut ledger = open_ledger(10_000_000);
    let operations_before = ledger.storage().operation_count();
    let object = typed_id(9);
    let charge = GroupCharge {
        encoded_work_bytes: 100,
        operation_count: 1,
        proof_io: proof_io(),
        staged_peak_bytes: 10,
        closure_objects: vec![object.clone()],
        object_measurements: Vec::new(),
        verified_retained: Vec::new(),
        retained: retained_components(),
    };

    assert_eq!(
        ledger.reserve(ReservationId::from_u64(51), scope(), 14, charge),
        Err(QuotaError::IncompleteClosure { object })
    );
    assert_eq!(ledger.storage().operation_count(), operations_before);
    assert!(ledger.storage().volatile_snapshot().is_empty());
}

#[test]
fn at20_negative_omitted_closure_retention_is_charged_new_and_exceeds_budget() {
    let shared_len = 1000u64;
    let new_len = 200u64;
    let mut verified_ledger = open_ledger(10_000_000);
    let verified = verified_ledger
        .reserve(
            ReservationId::from_u64(61),
            scope(),
            15,
            two_object_charge(shared_len, new_len, RetentionMode::Authorized),
        )
        .expect("authorized same-scope reuse is cheaper");

    let derived_unverified = derive_closure_accounting(&two_object_charge(
        shared_len,
        new_len,
        RetentionMode::Omitted,
    ))
    .expect("unverified closure derivation");
    assert_eq!(
        derived_unverified.new_objects,
        vec![typed_id(1), typed_id(2)]
    );
    assert!(derived_unverified.reused_objects.is_empty());
    let derived_unauthorized = derive_closure_accounting(&two_object_charge(
        shared_len,
        new_len,
        RetentionMode::Unauthorized,
    ))
    .expect("unauthorized closure derivation");
    assert_eq!(
        derived_unauthorized.new_objects,
        vec![typed_id(1), typed_id(2)]
    );
    assert!(derived_unauthorized.reused_objects.is_empty());

    // A sha384 retention entry is B(alg)||B(digest)||U(flags) = 62+8 bytes.
    // Omitting it makes the reserve event 70 bytes shorter but adds 1000 bytes
    // of newly retained CAS, so the conservative physical projection increases
    // by exactly 930 bytes.
    let retention_entry_len = 70u64;
    let unverified_projection = verified.totals().physical_bytes + shared_len - retention_entry_len;
    let cap = unverified_projection - 1;
    assert!(verified.totals().physical_bytes <= cap);
    let mut tight_bytes = byte_limits(10_000_000);
    tight_bytes.max_physical_bytes = cap;
    let tight = QuotaLimits {
        per_request: tight_bytes,
        domain: tight_bytes,
        org: tight_bytes,
        account: tight_bytes,
        region: tight_bytes,
    };
    let (mut tight_ledger, _) =
        QuotaLedger::recover(SimFs::new(), tight).expect("empty ledger opens");
    let operations_before = tight_ledger.storage().operation_count();

    let error = tight_ledger
        .reserve(
            ReservationId::from_u64(62),
            scope(),
            15,
            two_object_charge(shared_len, new_len, RetentionMode::Omitted),
        )
        .expect_err("omitted same-scope closure proof must be charged as new");
    let QuotaError::BudgetExceeded(exceeded) = error else {
        panic!("expected physical budget exhaustion");
    };
    assert_eq!(exceeded.resource, QuotaResource::PhysicalBytes);
    assert_eq!(exceeded.limit, cap);
    assert_eq!(exceeded.projected, unverified_projection);
    assert_eq!(tight_ledger.storage().operation_count(), operations_before);
    assert!(tight_ledger.storage().volatile_snapshot().is_empty());
}

#[test]
fn at20_negative_proof_io_and_active_concurrency_limits_refuse_before_mutation() {
    let mut proof_byte = byte_limits(10_000_000);
    proof_byte.max_proof_decoded_bytes = 10;
    let proof_limits = QuotaLimits {
        per_request: proof_byte,
        domain: proof_byte,
        org: proof_byte,
        account: proof_byte,
        region: proof_byte,
    };
    let (mut proof_ledger, _) =
        QuotaLedger::recover(SimFs::new(), proof_limits).expect("empty ledger opens");
    let proof_operations_before = proof_ledger.storage().operation_count();
    let error = proof_ledger
        .reserve(
            ReservationId::from_u64(71),
            scope(),
            16,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect_err("proof decode cap refuses admission");
    let QuotaError::BudgetExceeded(exceeded) = error else {
        panic!("expected proof budget exhaustion");
    };
    assert_eq!(exceeded.dimension, BudgetDimension::Request);
    assert_eq!(exceeded.resource, QuotaResource::ProofDecodedBytes);
    assert_eq!(exceeded.denial, QuotaDenial::HardRequestLimit);
    assert_eq!(
        proof_ledger.storage().operation_count(),
        proof_operations_before
    );
    assert!(proof_ledger.storage().volatile_snapshot().is_empty());

    let mut concurrency_byte = byte_limits(10_000_000);
    concurrency_byte.max_active_reservations = 1;
    let concurrency_limits = QuotaLimits {
        per_request: concurrency_byte,
        domain: concurrency_byte,
        org: concurrency_byte,
        account: concurrency_byte,
        region: concurrency_byte,
    };
    let (mut ledger, _) =
        QuotaLedger::recover(SimFs::new(), concurrency_limits).expect("empty ledger opens");
    ledger
        .reserve(
            ReservationId::from_u64(72),
            scope(),
            17,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect("first active reservation fits concurrency one");
    let operations_before = ledger.storage().operation_count();
    let error = ledger
        .reserve(
            ReservationId::from_u64(73),
            scope(),
            17,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect_err("second concurrent reservation exhausts aggregate concurrency");
    let QuotaError::BudgetExceeded(exceeded) = error else {
        panic!("expected concurrency exhaustion");
    };
    assert_eq!(exceeded.dimension, BudgetDimension::Domain);
    assert_eq!(exceeded.resource, QuotaResource::ActiveReservations);
    assert_eq!(exceeded.current, 1);
    assert_eq!(exceeded.additional, 1);
    assert_eq!(exceeded.projected, 2);
    assert_eq!(exceeded.denial, QuotaDenial::RetryableQuota);
    assert_eq!(ledger.storage().operation_count(), operations_before);
    assert!(!ledger
        .storage()
        .volatile_snapshot()
        .contains_key(&ledger_event_path(1)));
}

#[test]
fn at20_negative_unknown_or_corrupt_accounting_state_refuses_recovery() {
    let failure = StorageFailure::Backend(BackendError::with_detail(
        BackendErrorKind::Unavailable,
        "at20 deterministic unknown storage state",
    ));
    let mut unavailable = SimFs::new();
    unavailable.inject_failure(SimStorageOperation::ReadAt, failure);
    assert!(matches!(
        QuotaLedger::recover(unavailable, limits(10_000_000)),
        Err(QuotaError::Storage(_))
    ));

    let mut corrupt = SimFs::new();
    corrupt
        .create_exclusive(&ledger_event_path(0), b"not a quota event")
        .expect("seed corrupt event");
    corrupt
        .sync_dir(&path("quota/ledger"))
        .expect("sync corrupt event");
    assert!(matches!(
        QuotaLedger::recover(corrupt, limits(10_000_000)),
        Err(QuotaError::LedgerCorrupted(_))
    ));
}

#[test]
fn at20_recovery_syncs_visible_terminal_events_before_accepting_them() {
    let mut ledger = open_ledger(10_000_000);
    let id = ReservationId::from_u64(81);
    ledger
        .reserve(
            id,
            scope(),
            8,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect("reservation admitted");
    let mut fs = ledger.into_storage();
    fs.inject_failure_after(SimStorageOperation::SyncDir, 1, StorageFailure::Timeout);
    let (mut ledger, _) = QuotaLedger::recover(fs, limits(10_000_000))
        .expect("reserve replay sync consumes the first sync");
    assert_eq!(
        ledger.commit(id, 9),
        Err(QuotaError::Storage(StorageFailure::Timeout)),
        "commit fails after creating but before durably syncing its event"
    );

    let mut fs = ledger.into_storage();
    fs.clear_failure(SimStorageOperation::SyncDir);
    let (recovered, report) = QuotaLedger::recover(fs, limits(10_000_000))
        .expect("reopen accepts and syncs the visible terminal event");
    assert_eq!(report.committed_reservations, vec![id]);
    let mut crashed = recovered.into_storage();
    crashed.crash();
    let (_, post_crash_report) = QuotaLedger::recover(crashed, limits(10_000_000))
        .expect("terminal event survived because recovery synced it");
    assert_eq!(post_crash_report.committed_reservations, vec![id]);
}

#[test]
fn at20_recovery_propagates_terminal_durability_sync_failure() {
    let mut ledger = open_ledger(10_000_000);
    ledger
        .reserve(
            ReservationId::from_u64(82),
            scope(),
            8,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect("reservation admitted");
    let mut fs = ledger.into_storage();
    fs.inject_failure(SimStorageOperation::SyncDir, StorageFailure::Timeout);
    assert_eq!(
        QuotaLedger::recover(fs, limits(10_000_000)).err(),
        Some(QuotaError::Storage(StorageFailure::Timeout))
    );
}
