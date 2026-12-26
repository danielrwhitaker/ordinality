//! AT-C02/AT-C03 physical-disposal fence and crash-recovery evidence.
//!
//! Keys, hashes and signatures in this fixture are deterministic test artifacts
//! generated in memory; they are not cryptographic evidence or secret material.

use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::StorageObjectMetadata;
use pqvcs_server_foundation::storage::{
    BoundedStorageFs, FenceToken, PublishMode, StorageBounds, StorageFs, StoragePath,
};
use pqvcs_server_hosted::physical_disposal::{
    CopyAcknowledgementSigner, CopyDisposalReport, CopyDisposalRequest, ObjectFenceHold,
    PhysicalDisposalError, PhysicalDisposalFs, PhysicalDisposalStore,
};
use pqvcs_server_hosted::tombstones::{SyncedTombstone, TombstoneStore};
use pqvcs_server_sim::{CrashPlan, SimFs, SimStorageFs, SimStorageOperation};
use pqvcs_server_sim_test_support::closure_backup::HASHER;
use pqvcs_server_sim_test_support::tombstones::{
    authorization, digest, pins, redaction_payload, row, successor, successor_with_rows,
    tombstone_path, TOMBSTONE_GENERATION,
};

const COPY0: [u8; 16] = [0x10; 16];
const COPY1: [u8; 16] = [0x20; 16];
const HOLD_DIGEST: [u8; 48] = [0x55; 48];

#[derive(Debug)]
struct TestCopySigner;

impl CopyAcknowledgementSigner for TestCopySigner {
    fn sign_copy_ack(&self, input: &[u8], ack_key: &[u8; 48]) -> Option<Vec<u8>> {
        let mut ack = b"test-copy-ack:".to_vec();
        ack.extend_from_slice(ack_key);
        ack.extend_from_slice(input);
        Some(ack)
    }
}

#[derive(Debug)]
struct TestFs {
    inner: SimFs,
    short_reads: bool,
    fail_next_journal_sync: bool,
    fail_next_copy_sync: bool,
    copy_sync_error_after_inner: bool,
    timeout_after_successful_unlink: bool,
    sync_log: Vec<Vec<u8>>,
    unlink_calls: u64,
}

impl TestFs {
    fn new(inner: SimFs) -> Self {
        Self {
            inner,
            short_reads: false,
            fail_next_journal_sync: false,
            fail_next_copy_sync: false,
            copy_sync_error_after_inner: false,
            timeout_after_successful_unlink: false,
            sync_log: Vec::new(),
            unlink_calls: 0,
        }
    }

    fn unavailable() -> StorageFailure {
        StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable))
    }
}

impl StorageFs for TestFs {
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
        if self.short_reads {
            let limit = buf.len().min(4);
            self.inner.read_at(
                path,
                offset,
                buf.get_mut(..limit).expect("short read slice"),
            )
        } else {
            self.inner.read_at(path, offset, buf)
        }
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.inner.create_exclusive(path, bytes)
    }

    pqvcs_server_sim_test_support::storage::delegate_storage_fs!(publish => self.inner);

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.sync_log.push(path.as_bytes());
        if self.fail_next_journal_sync && *path == disposal_journal_path().parent() {
            self.fail_next_journal_sync = false;
            return Err(Self::unavailable());
        }
        if self.fail_next_copy_sync && *path == copy_path(0x10).parent() {
            self.fail_next_copy_sync = false;
            return Err(Self::unavailable());
        }
        if self.copy_sync_error_after_inner && *path == copy_path(0x10).parent() {
            self.copy_sync_error_after_inner = false;
            self.inner.sync_dir(path)?;
            return Err(Self::unavailable());
        }
        self.inner.sync_dir(path)
    }
}

impl PhysicalDisposalFs for TestFs {
    fn unlink_expected(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        self.unlink_calls = self.unlink_calls.saturating_add(1);
        let result = self.inner.unlink_expected(path, generation, fence);
        if result.is_ok() && self.timeout_after_successful_unlink {
            self.timeout_after_successful_unlink = false;
            return Err(StorageFailure::Timeout);
        }
        result
    }
}

#[derive(Debug)]
struct FailAfterFirstSigner {
    calls: std::cell::Cell<usize>,
}

impl CopyAcknowledgementSigner for FailAfterFirstSigner {
    fn sign_copy_ack(&self, input: &[u8], ack_key: &[u8; 48]) -> Option<Vec<u8>> {
        let call = self.calls.get();
        self.calls.set(call.saturating_add(1));
        if call == 0 {
            TestCopySigner.sign_copy_ack(input, ack_key)
        } else {
            None
        }
    }
}

#[derive(Debug)]
struct FixedAckSigner<const LEN: usize>;

impl<const LEN: usize> CopyAcknowledgementSigner for FixedAckSigner<LEN> {
    fn sign_copy_ack(&self, _input: &[u8], _ack_key: &[u8; 48]) -> Option<Vec<u8>> {
        Some(vec![0x42; LEN])
    }
}

#[derive(Debug, Default)]
struct GrowingAckSigner {
    calls: std::cell::Cell<usize>,
}

impl CopyAcknowledgementSigner for GrowingAckSigner {
    fn sign_copy_ack(&self, _input: &[u8], _ack_key: &[u8; 48]) -> Option<Vec<u8>> {
        let call = self.calls.get();
        self.calls.set(call.saturating_add(1));
        Some(vec![0x42; if call == 0 { 64 } else { 256 }])
    }
}

fn copy_path(copy: u8) -> StoragePath {
    StoragePath::parse(format!("region/copy-{copy:02x}.bin").as_bytes()).expect("copy path")
}

fn disposal_journal_path() -> StoragePath {
    StoragePath::parse(b"authority/disposal/journal.log").expect("journal path")
}

fn phase2_witness() -> SyncedTombstone {
    let mut store = TombstoneStore::new(SimStorageFs::new(), tombstone_path(), HashAlg::Sha384)
        .expect("tombstone store");
    let empty = store.initialize(&HASHER).expect("initialize tombstone log");
    let object_id = TypedId::sha384_filled(6);
    let first = authorization(&object_id);
    let first_report = store
        .append(&pins(empty), &first, &HASHER)
        .expect("append authorization");
    let intent = successor(&object_id, &first, &first, 2, 0, 11, 1, b"");
    assert_eq!(digest(&first).len(), 48);
    store
        .append(&pins(first_report.pin), &intent, &HASHER)
        .expect("append unlink intent")
        .synced
}

fn rows_for_copy(copy: u8, outcome: u64) -> Vec<Vec<u8>> {
    vec![
        row(copy, outcome, b""),
        row(copy.saturating_add(0x10), outcome, b""),
    ]
}

fn phase2_witness_for_copy(object_fill: u8, copy: u8) -> SyncedTombstone {
    let mut store = TombstoneStore::new(SimStorageFs::new(), tombstone_path(), HashAlg::Sha384)
        .expect("tombstone store");
    let empty = store.initialize(&HASHER).expect("initialize tombstone log");
    let object_id = TypedId::sha384_filled(object_fill);
    let first = redaction_payload(
        &object_id,
        TOMBSTONE_GENERATION,
        1,
        0,
        b"",
        b"",
        10,
        &rows_for_copy(copy, 0),
    );
    let first_report = store
        .append(&pins(empty), &first, &HASHER)
        .expect("append authorization");
    let intent = successor_with_rows(&object_id, &first, &first, 2, 11, &rows_for_copy(copy, 1));
    store
        .append(&pins(first_report.pin), &intent, &HASHER)
        .expect("append unlink intent")
        .synced
}

fn repeated_phase2_witnesses() -> (SyncedTombstone, SyncedTombstone) {
    let mut store = TombstoneStore::new(SimStorageFs::new(), tombstone_path(), HashAlg::Sha384)
        .expect("tombstone store");
    let empty = store.initialize(&HASHER).expect("initialize tombstone log");
    let object_id = TypedId::sha384_filled(6);
    let first = authorization(&object_id);
    let first_report = store
        .append(&pins(empty), &first, &HASHER)
        .expect("append authorization");
    let phase2_a = successor(&object_id, &first, &first, 2, 0, 11, 1, b"");
    let phase2_a_report = store
        .append(&pins(first_report.pin), &phase2_a, &HASHER)
        .expect("append first unlink intent");
    let phase3 = successor(&object_id, &first, &phase2_a, 3, 0, 12, 0, b"");
    let phase3_report = store
        .append(&pins(phase2_a_report.pin), &phase3, &HASHER)
        .expect("append phase three");
    let phase2_b = successor(&object_id, &first, &phase3, 2, 0, 13, 1, b"");
    let phase2_b_report = store
        .append(&pins(phase3_report.pin), &phase2_b, &HASHER)
        .expect("append repeated unlink intent");
    (phase2_a_report.synced, phase2_b_report.synced)
}

fn seeded_fs() -> SimFs {
    let mut fs = SimFs::new();
    fs.create_exclusive(&copy_path(0x10), b"copy zero bytes")
        .expect("create copy zero");
    fs.create_exclusive(&copy_path(0x20), b"copy one surviving bytes")
        .expect("create copy one");
    fs.sync_dir(&copy_path(0x10).parent())
        .expect("sync copy parent");
    fs
}

fn metadata(fs: &mut SimFs) -> StorageObjectMetadata {
    fs.stat(&copy_path(0x10)).expect("copy metadata")
}

fn hold(metadata: StorageObjectMetadata, open_hold: bool) -> ObjectFenceHold {
    ObjectFenceHold::new(metadata, open_hold, HOLD_DIGEST.to_vec(), true)
}

fn request<'a>(
    witness: &'a SyncedTombstone,
    metadata: StorageObjectMetadata,
    open_hold: bool,
) -> CopyDisposalRequest<'a> {
    CopyDisposalRequest {
        intent: witness,
        copy_index: 0,
        copy_path: copy_path(0x10),
        hold: hold(metadata, open_hold),
    }
}

fn request_copy1<'a>(
    witness: &'a SyncedTombstone,
    metadata: StorageObjectMetadata,
    open_hold: bool,
) -> CopyDisposalRequest<'a> {
    CopyDisposalRequest {
        intent: witness,
        copy_index: 1,
        copy_path: copy_path(0x20),
        hold: hold(metadata, open_hold),
    }
}

fn dispose_on(
    fs: &mut SimFs,
    witness: &SyncedTombstone,
    metadata: StorageObjectMetadata,
) -> Result<CopyDisposalReport, PhysicalDisposalError> {
    let mut store =
        PhysicalDisposalStore::new(fs, disposal_journal_path()).expect("disposal store");
    store.dispose_copy(request(witness, metadata, false), &TestCopySigner)
}

#[test]
fn atc03_positive_unlink_is_durable_idempotent_and_preserves_surviving_copy() {
    let witness = phase2_witness();
    let mut fs = seeded_fs();
    let copy_metadata = metadata(&mut fs);
    let report = dispose_on(&mut fs, &witness, copy_metadata).expect("dispose copy");

    assert_eq!(report.outcome, 2);
    assert!(report.removed);
    assert!(!report.partial_or_unknown);
    assert!(!report.ack.is_empty());
    assert!(fs.volatile_bytes(&copy_path(0x10)).is_none());
    assert_eq!(
        fs.volatile_bytes(&copy_path(0x20)),
        Some(&b"copy one surviving bytes"[..])
    );
    assert!(fs.dir_was_synced(&copy_path(0x10).parent()));

    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("reopen store");
    let replayed = store.replay().expect("replay disposal journal");
    assert_eq!(replayed.record_count(), 3);
    assert_eq!(
        replayed.latest_outcome(TOMBSTONE_GENERATION, COPY0),
        Some(2)
    );
    assert_eq!(
        replayed.latest_ack(TOMBSTONE_GENERATION, COPY0),
        Some(report.ack.as_slice())
    );

    let retry = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .expect("exact retry");
    assert!(retry.idempotent);
    assert_eq!(retry.outcome, report.outcome);
    assert_eq!(retry.ack, report.ack);
    assert_eq!(
        store.replay().expect("replay after retry").record_count(),
        3
    );
    assert!(store.storage().volatile_bytes(&copy_path(0x20)).is_some());

    let facts = retry.status_facts();
    assert!(facts.fresh_object_fence);
    assert!(facts.no_hold_rechecked_under_fence);
    assert!(!facts.copy_inventory_complete);
    assert!(!facts.backup_inventory_complete);
    assert!(!facts.witnessed_result);
}

#[test]
fn atc03_hold_before_unlink_refuses_without_mutation_or_unlink_dispatch() {
    let witness = phase2_witness();
    let mut fs = seeded_fs();
    let copy_metadata = metadata(&mut fs);
    let counts_before = fs.counts();
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");

    let error = store
        .dispose_copy(request(&witness, copy_metadata, true), &TestCopySigner)
        .unwrap_err();
    assert_eq!(error, PhysicalDisposalError::HoldOpen);
    assert_eq!(error.code(), "ERR_PHYSICAL_DISPOSAL_HOLD_OPEN");
    assert_eq!(
        store.storage().volatile_bytes(&copy_path(0x10)),
        Some(&b"copy zero bytes"[..])
    );
    assert_eq!(store.storage().counts().unlink, counts_before.unlink);
    assert_eq!(
        store.replay().expect("empty journal replay").record_count(),
        0
    );
}

#[test]
fn atc03_shared_copy_journal_directory_is_rejected_before_mutation() {
    let witness = phase2_witness();
    let mut fs = seeded_fs();
    let copy_metadata = metadata(&mut fs);
    let shared_journal_path = StoragePath::parse(b"region/journal.log").expect("journal path");
    let mut store =
        PhysicalDisposalStore::new(&mut fs, shared_journal_path).expect("disposal store");

    let error = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .unwrap_err();
    assert_eq!(
        error,
        PhysicalDisposalError::InvalidInput("copy path shares journal directory")
    );
    assert_eq!(
        store.storage().volatile_bytes(&copy_path(0x10)),
        Some(&b"copy zero bytes"[..])
    );
    assert_eq!(store.storage().counts().unlink, 0);
    assert_eq!(store.replay().expect("empty journal").record_count(), 0);
}

#[test]
fn atc02_stale_restore_copy_object_fence_refuses_before_intent_or_unlink() {
    let witness = phase2_witness();
    let mut fs = seeded_fs();
    let copy_metadata = metadata(&mut fs);
    let stale = StorageObjectMetadata {
        generation: copy_metadata.generation,
        fence: FenceToken::new(copy_metadata.fence.get().saturating_add(1)),
    };
    let counts_before = fs.counts();
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");

    let error = store
        .dispose_copy(request(&witness, stale, false), &TestCopySigner)
        .unwrap_err();
    assert_eq!(error, PhysicalDisposalError::StaleObjectFence);
    assert_eq!(error.code(), "ERR_PHYSICAL_DISPOSAL_STALE_FENCE");
    assert_eq!(
        store.storage().volatile_bytes(&copy_path(0x10)),
        Some(&b"copy zero bytes"[..])
    );
    assert_eq!(store.storage().counts().unlink, counts_before.unlink);
    assert_eq!(store.replay().expect("unchanged journal").record_count(), 0);
}

#[test]
fn atc03_crash_before_unlink_recovers_same_generation_and_removes_copy() {
    let witness = phase2_witness();
    let seed = seeded_fs();
    let copy_metadata = {
        let mut seed_probe = seed.clone();
        metadata(&mut seed_probe)
    };
    let mut probe = seed.clone();
    dispose_on(&mut probe, &witness, copy_metadata).expect("probe disposal");
    assert_eq!(
        probe
            .operation_count()
            .saturating_sub(seed.operation_count()),
        25
    );

    let crashed = SimFs::run_crash_plan(&seed, CrashPlan::before(12), |fs| {
        let _ = dispose_on(fs, &witness, copy_metadata).expect("disposal probe completes");
    })
    .expect("crash capture before unlink");

    assert_eq!(
        crashed.volatile_bytes(&copy_path(0x10)),
        Some(&b"copy zero bytes"[..])
    );
    let mut recovered = crashed;
    let outcome =
        dispose_on(&mut recovered, &witness, copy_metadata).expect("recover pending intent");
    assert_eq!(outcome.outcome, 2);
    assert!(outcome.removed);
    assert!(recovered.volatile_bytes(&copy_path(0x10)).is_none());
    assert!(recovered.volatile_bytes(&copy_path(0x20)).is_some());
}

#[test]
fn atc03_crash_after_unlink_and_sync_before_outcome_records_partial_not_success() {
    let witness = phase2_witness();
    let seed = seeded_fs();
    let copy_metadata = {
        let mut seed_probe = seed.clone();
        metadata(&mut seed_probe)
    };
    let crashed = SimFs::run_crash_plan(&seed, CrashPlan::after(20), |fs| {
        let _ = dispose_on(fs, &witness, copy_metadata).expect("disposal probe completes");
    })
    .expect("crash capture after unlink sync");

    assert!(crashed.volatile_bytes(&copy_path(0x10)).is_none());
    assert_eq!(
        crashed.volatile_bytes(&copy_path(0x20)),
        Some(&b"copy one surviving bytes"[..])
    );
    let mut recovered = crashed;
    let outcome =
        dispose_on(&mut recovered, &witness, copy_metadata).expect("recover pending intent");
    assert_eq!(outcome.outcome, 4);
    assert!(outcome.partial_or_unknown);
    assert!(!outcome.removed);

    let mut store = PhysicalDisposalStore::new(&mut recovered, disposal_journal_path())
        .expect("reopen recovered store");
    let replayed = store.replay().expect("replay recovered journal");
    assert_eq!(
        replayed.latest_outcome(TOMBSTONE_GENERATION, COPY0),
        Some(4)
    );
    assert!(replayed.latest_ack(TOMBSTONE_GENERATION, COPY0).is_some());
    assert!(store.storage().volatile_bytes(&copy_path(0x20)).is_some());
}

#[test]
fn atc03_unlink_errors_are_durable_outcomes_and_retry_is_bounded() {
    use pqvcs_server_error::error::{BackendError, BackendErrorKind};
    use pqvcs_server_sim::SimStorageOperation;

    let witness = phase2_witness();
    let mut fs = seeded_fs();
    let copy_metadata = metadata(&mut fs);
    fs.inject_failure(
        SimStorageOperation::Unlink,
        StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable)),
    );

    for attempt in 1..=3 {
        let report = dispose_on(&mut fs, &witness, copy_metadata).expect("durable error outcome");
        assert_eq!(report.outcome, 5);
        assert_eq!(report.attempt, attempt);
        assert!(report.partial_or_unknown);
        assert_eq!(
            fs.volatile_bytes(&copy_path(0x10)),
            Some(&b"copy zero bytes"[..])
        );
    }

    let error = dispose_on(&mut fs, &witness, copy_metadata).unwrap_err();
    assert_eq!(error, PhysicalDisposalError::RetryExhausted);
    assert_eq!(error.code(), "ERR_PHYSICAL_DISPOSAL_RETRY_EXHAUSTED");
    let mut store = PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("reopen");
    let replayed = store.replay().expect("replay retry journal");
    assert_eq!(replayed.attempt_count(TOMBSTONE_GENERATION, COPY0), 3);
    assert_eq!(replayed.record_count(), 9);
    assert_eq!(
        replayed.latest_outcome(TOMBSTONE_GENERATION, COPY0),
        Some(5)
    );
    assert_eq!(
        store.storage().volatile_bytes(&copy_path(0x10)),
        Some(&b"copy zero bytes"[..])
    );
}

#[test]
fn atc03_unlink_timeout_after_removal_is_reconciled_as_missing() {
    let witness = phase2_witness();
    let mut fs = TestFs::new(seeded_fs());
    let copy_metadata = fs.inner.stat(&copy_path(0x10)).expect("copy metadata");
    fs.timeout_after_successful_unlink = true;
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");

    let report = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .expect("reconcile an unlink timeout after removal");
    assert_eq!(report.outcome, 4);
    assert!(report.partial_or_unknown);
    assert!(!report.removed);
    assert_eq!(store.storage().unlink_calls, 1);
    assert!(store
        .storage()
        .inner
        .volatile_bytes(&copy_path(0x10))
        .is_none());
    let copy_parent = copy_path(0x10).parent().as_bytes();
    assert!(store.storage().sync_log.contains(&copy_parent));
    let replayed = store.replay().expect("replay reconciled journal");
    assert_eq!(replayed.record_count(), 3);
    assert_eq!(
        replayed.latest_outcome(TOMBSTONE_GENERATION, COPY0),
        Some(4)
    );

    let retry = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .expect("exact retry reuses the missing outcome");
    assert!(retry.idempotent);
    assert_eq!(retry.outcome, 4);
    assert_eq!(store.storage().unlink_calls, 1);
}

#[test]
fn atc03_unlink_timeout_reconciliation_waits_for_copy_directory_sync() {
    let witness = phase2_witness();
    let mut fs = TestFs::new(seeded_fs());
    let copy_metadata = fs.inner.stat(&copy_path(0x10)).expect("copy metadata");
    fs.timeout_after_successful_unlink = true;
    fs.fail_next_copy_sync = true;
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");

    let error = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .unwrap_err();
    assert!(matches!(error, PhysicalDisposalError::Storage(_)));
    let replayed = store.replay().expect("replay open journal");
    assert_eq!(replayed.record_count(), 2);
    assert_eq!(replayed.latest_outcome(TOMBSTONE_GENERATION, COPY0), None);
    assert!(store
        .storage()
        .inner
        .volatile_bytes(&copy_path(0x10))
        .is_none());

    let recovered = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .expect("finish the open attempt after copy-directory sync");
    assert_eq!(recovered.outcome, 4);
    assert!(!recovered.removed);
    assert_eq!(store.storage().unlink_calls, 1);
    assert_eq!(
        store
            .replay()
            .expect("replay completed journal")
            .latest_outcome(TOMBSTONE_GENERATION, COPY0),
        Some(4)
    );
}

#[test]
fn atc03_positive_short_reads_still_replay_complete_journal() {
    let witness = phase2_witness();
    let mut fs = TestFs::new(seeded_fs());
    fs.short_reads = true;
    let copy_metadata = fs.inner.stat(&copy_path(0x10)).expect("copy metadata");
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");

    let report = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .expect("dispose through short reads");
    assert_eq!(report.outcome, 2);
    assert_eq!(
        store.replay().expect("replay full journal").record_count(),
        3
    );
}

#[test]
fn atc03_retained_under_hold_checks_copy_and_does_not_claim_no_hold() {
    let witness = phase2_witness();
    let seed = seeded_fs();
    let copy_metadata = {
        let mut seed_probe = seed.clone();
        metadata(&mut seed_probe)
    };
    let crashed = SimFs::run_crash_plan(&seed, CrashPlan::before(12), |fs| {
        let _ = dispose_on(fs, &witness, copy_metadata).expect("disposal probe completes");
    })
    .expect("crash capture with open intent");

    let mut recovered = crashed;
    let mut store = PhysicalDisposalStore::new(&mut recovered, disposal_journal_path())
        .expect("reopen recovered store");
    let report = store
        .dispose_copy(request(&witness, copy_metadata, true), &TestCopySigner)
        .expect("retain existing copy under hold");
    assert_eq!(report.outcome, 3);
    assert!(report.retained_under_hold);
    let facts = report.status_facts();
    assert!(facts.fresh_object_fence);
    assert!(!facts.no_hold_rechecked_under_fence);
    assert_eq!(
        store.storage().volatile_bytes(&copy_path(0x10)),
        Some(&b"copy zero bytes"[..])
    );
}

#[test]
fn atc03_hold_recovery_with_dispatch_only_absence_stays_open_until_release() {
    let witness = phase2_witness();
    let seed = seeded_fs();
    let copy_metadata = {
        let mut seed_probe = seed.clone();
        metadata(&mut seed_probe)
    };
    let crashed = SimFs::run_crash_plan(&seed, CrashPlan::after(20), |fs| {
        let _ = dispose_on(fs, &witness, copy_metadata).expect("disposal probe completes");
    })
    .expect("crash capture after unlink sync");

    let mut recovered = crashed;
    let mut store = PhysicalDisposalStore::new(&mut recovered, disposal_journal_path())
        .expect("reopen recovered store");
    let held = store
        .dispose_copy(request(&witness, copy_metadata, true), &TestCopySigner)
        .unwrap_err();
    assert_eq!(held, PhysicalDisposalError::HoldOpen);
    assert_eq!(
        store
            .replay()
            .expect("replay open journal")
            .latest_outcome(TOMBSTONE_GENERATION, COPY0),
        None
    );

    let report = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .expect("missing copy is reported after hold release");
    assert_eq!(report.outcome, 4);
    assert!(!report.retained_under_hold);
    assert!(report.partial_or_unknown);
    assert!(report.status_facts().no_hold_rechecked_under_fence);
}

#[test]
fn atc03_repeated_phase2_payload_does_not_reuse_prior_acknowledgement() {
    let (phase2_a, phase2_b) = repeated_phase2_witnesses();
    let seed = seeded_fs();
    let copy_metadata = {
        let mut seed_probe = seed.clone();
        metadata(&mut seed_probe)
    };
    let crashed = SimFs::run_crash_plan(&seed, CrashPlan::before(12), |fs| {
        let _ = dispose_on(fs, &phase2_a, copy_metadata).expect("disposal probe completes");
    })
    .expect("crash capture with open intent");

    let mut fs = crashed;
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("reopen store");
    let retained = store
        .dispose_copy(request(&phase2_a, copy_metadata, true), &TestCopySigner)
        .expect("close first intent as retained");
    assert_eq!(retained.outcome, 3);

    let retried = store
        .dispose_copy(request(&phase2_b, copy_metadata, false), &TestCopySigner)
        .expect("repeated phase-two intent starts a new attempt");
    assert_eq!(retried.outcome, 2);
    assert_eq!(retried.attempt, 2);
    assert!(!retried.idempotent);
    assert_ne!(retried.ack, retained.ack);
    assert!(store.storage().volatile_bytes(&copy_path(0x10)).is_none());
}

#[test]
fn atc03_journal_original_is_checked_before_copy_attempt_lookup() {
    let witness_a = phase2_witness();
    let mut fs = seeded_fs();
    let copy_metadata = metadata(&mut fs);
    dispose_on(&mut fs, &witness_a, copy_metadata).expect("dispose first original");
    let witness_b = phase2_witness_for_copy(7, 0x30);
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("reopen store");

    let error = store
        .dispose_copy(request(&witness_b, copy_metadata, false), &TestCopySigner)
        .unwrap_err();
    assert_eq!(error, PhysicalDisposalError::EvidenceConflict("original"));
    assert_eq!(
        store
            .replay()
            .expect("journal remains valid")
            .record_count(),
        3
    );
}

#[test]
fn atc03_unlink_is_not_redispatched_when_error_outcome_cannot_be_signed() {
    let witness = phase2_witness();
    let mut inner = seeded_fs();
    let copy_metadata = metadata(&mut inner);
    inner.inject_failure(
        SimStorageOperation::Unlink,
        StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable)),
    );
    let mut fs = TestFs::new(inner);
    let signer = FailAfterFirstSigner {
        calls: std::cell::Cell::new(0),
    };
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");

    for _ in 0..3 {
        let error = store
            .dispose_copy(request(&witness, copy_metadata, false), &signer)
            .unwrap_err();
        assert!(
            matches!(error, PhysicalDisposalError::AcknowledgementUnavailable),
            "unexpected error: {error:?}"
        );
    }
    assert_eq!(store.storage().unlink_calls, 1);
    assert!(store
        .storage()
        .inner
        .volatile_bytes(&copy_path(0x10))
        .is_some());
}

#[test]
fn atc03_copy_sync_failure_is_recovered_without_redispatching_unlink() {
    let witness = phase2_witness();
    let mut fs = TestFs::new(seeded_fs());
    let copy_metadata = fs.inner.stat(&copy_path(0x10)).expect("copy metadata");
    fs.fail_next_copy_sync = true;
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");

    let error = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .unwrap_err();
    assert!(matches!(error, PhysicalDisposalError::Storage(_)));
    assert!(store
        .storage()
        .inner
        .volatile_bytes(&copy_path(0x10))
        .is_none());
    assert_eq!(store.storage().inner.counts().unlink, 1);

    let recovered = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .expect("recover after copy-directory sync");
    assert_eq!(recovered.outcome, 2);
    assert_eq!(store.storage().inner.counts().unlink, 1);
}

#[test]
fn atc03_recovered_intent_is_synced_before_copy_unlink() {
    let witness = phase2_witness();
    let mut fs = TestFs::new(seeded_fs());
    let copy_metadata = fs.inner.stat(&copy_path(0x10)).expect("copy metadata");
    fs.fail_next_journal_sync = true;
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");

    let error = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .unwrap_err();
    assert!(matches!(error, PhysicalDisposalError::Storage(_)));
    assert_eq!(store.storage().sync_log.len(), 1);

    let recovered = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .expect("retry after journal sync failure");
    assert_eq!(recovered.outcome, 2);
    assert!(store.storage().sync_log.len() > 1);
    assert_eq!(
        store.storage().sync_log[1],
        disposal_journal_path().parent().as_bytes()
    );
    let copy_parent = copy_path(0x10).parent().as_bytes();
    let first_copy_sync = store
        .storage()
        .sync_log
        .iter()
        .position(|path| *path == copy_parent)
        .expect("copy parent sync");
    assert!(first_copy_sync > 1);
    assert_eq!(store.storage().inner.counts().unlink, 1);
}

#[test]
fn atc03_outcome_space_is_reserved_before_unlink() {
    let witness = phase2_witness();
    let inner = seeded_fs();
    let bounds = StorageBounds::new(4096, 512, 256).expect("test storage bounds");
    let mut fs = BoundedStorageFs::new(inner, bounds);
    let copy_metadata = fs
        .inner_mut()
        .stat(&copy_path(0x10))
        .expect("copy metadata");
    let error = {
        let mut store =
            PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");
        store
            .dispose_copy(
                request(&witness, copy_metadata, false),
                &FixedAckSigner::<512>,
            )
            .unwrap_err()
    };
    assert_eq!(
        error,
        PhysicalDisposalError::Storage(StorageFailure::BoundsExceeded)
    );
    assert_eq!(fs.inner().counts().unlink, 0);
    assert!(fs.inner().volatile_bytes(&copy_path(0x10)).is_some());
}

#[test]
fn atc03_recreate_fences_are_fresh_in_sim_storage_fs() {
    let path = StoragePath::parse(b"region/recreated.bin").expect("path");
    let mut fs = SimStorageFs::new();
    fs.create_exclusive(&path, b"old").expect("create old");
    let old = fs.stat(&path).expect("old metadata");
    fs.unlink_expected(&path, old.generation, old.fence)
        .expect("unlink old");
    fs.create_exclusive(&path, b"new")
        .expect("create replacement");
    let new = fs.stat(&path).expect("new metadata");
    assert_ne!(old.fence, new.fence);
    assert!(matches!(
        fs.unlink_expected(&path, old.generation, old.fence),
        Err(StorageFailure::FenceMismatch { .. })
    ));

    let publish_path = StoragePath::parse(b"region/recreated-publish.bin").expect("publish path");
    let first_receipt = fs
        .publish(&publish_path, b"old", PublishMode::NoReplace)
        .expect("publish old");
    fs.unlink_expected(&publish_path, first_receipt.generation, first_receipt.fence)
        .expect("unlink published old");
    let replacement = fs
        .publish(&publish_path, b"new", PublishMode::NoReplace)
        .expect("publish replacement");
    assert_ne!(first_receipt.fence, replacement.fence);
    assert!(matches!(
        fs.unlink_expected(&publish_path, first_receipt.generation, first_receipt.fence),
        Err(StorageFailure::FenceMismatch { .. })
    ));
}

#[test]
fn atc03_recreate_fences_are_fresh_in_simfs_after_crash() {
    let path = StoragePath::parse(b"region/recreated.bin").expect("path");
    let mut fs = SimFs::new();
    fs.create_exclusive(&path, b"old").expect("create old");
    let old = fs.stat(&path).expect("old metadata");
    fs.unlink_expected(&path, old.generation, old.fence)
        .expect("unlink old");
    fs.sync_dir(&path.parent()).expect("sync unlink");
    fs.create_exclusive(&path, b"new")
        .expect("create replacement");
    fs.sync_dir(&path.parent()).expect("sync replacement");
    let mut recovered = fs.clone();
    recovered.crash();
    let new = recovered.stat(&path).expect("new metadata");
    assert_ne!(old.fence, new.fence);
    assert!(matches!(
        recovered.unlink_expected(&path, old.generation, old.fence),
        Err(StorageFailure::FenceMismatch { .. })
    ));

    let publish_path = StoragePath::parse(b"region/recreated-publish.bin").expect("publish path");
    let first_receipt = recovered
        .publish(&publish_path, b"old", PublishMode::NoReplace)
        .expect("publish old");
    recovered
        .unlink_expected(&publish_path, first_receipt.generation, first_receipt.fence)
        .expect("unlink published old");
    recovered
        .sync_dir(&publish_path.parent())
        .expect("sync publish unlink");
    let replacement = recovered
        .publish(&publish_path, b"new", PublishMode::NoReplace)
        .expect("publish replacement");
    assert_ne!(first_receipt.fence, replacement.fence);
    assert!(matches!(
        recovered.unlink_expected(&publish_path, first_receipt.generation, first_receipt.fence),
        Err(StorageFailure::FenceMismatch { .. })
    ));
}

fn disposal_succeeds_with_object_bound(
    witness: &SyncedTombstone,
    inner: SimFs,
    object_bytes: usize,
) -> bool {
    let bounds = StorageBounds::new(4096, object_bytes, 256).expect("test storage bounds");
    let mut fs = BoundedStorageFs::new(inner, bounds);
    let copy_metadata = metadata(fs.inner_mut());
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");
    store
        .dispose_copy(
            request(witness, copy_metadata, false),
            &FixedAckSigner::<64>,
        )
        .is_ok()
}

fn minimum_removed_object_bound() -> usize {
    static BOUND: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *BOUND.get_or_init(|| {
        let witness = phase2_witness();
        let seeded = seeded_fs();
        let mut low = 1usize;
        let mut high = 32 * 1024;
        assert!(
            disposal_succeeds_with_object_bound(&witness, seeded.clone(), high),
            "test upper bound must allow disposal"
        );
        while low < high {
            let mid = low + (high - low) / 2;
            if disposal_succeeds_with_object_bound(&witness, seeded.clone(), mid) {
                high = mid;
            } else {
                low = mid + 1;
            }
        }
        low
    })
}

#[test]
fn atc03_copy_sync_failure_recovery_fits_reserved_journal_space() {
    let object_bytes = minimum_removed_object_bound();
    let witness = phase2_witness();
    let bounds = StorageBounds::new(4096, object_bytes, 256).expect("test storage bounds");
    let mut fs = BoundedStorageFs::new(seeded_fs(), bounds);
    let copy_metadata = metadata(fs.inner_mut());
    fs.inner_mut().inject_failure_after(
        SimStorageOperation::SyncDir,
        2,
        StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable)),
    );
    let signer = GrowingAckSigner::default();
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");

    let error = store
        .dispose_copy(request(&witness, copy_metadata, false), &signer)
        .unwrap_err();
    assert!(matches!(error, PhysicalDisposalError::Storage(_)));
    assert_eq!(store.storage().inner().counts().unlink, 1);

    let mut recovery_request = request(&witness, copy_metadata, false);
    recovery_request.hold.hold_digest = vec![0x66; 64];
    let recovered = store
        .dispose_copy(recovery_request, &signer)
        .expect("recover within reserved journal capacity");
    assert_eq!(recovered.outcome, 2);
    assert_eq!(recovered.ack.len(), 256);
    assert_eq!(store.storage().inner().counts().unlink, 1);
}

#[test]
fn atc03_outstanding_recovery_reservation_blocks_second_intent_before_append() {
    let object_bytes = minimum_removed_object_bound();
    let witness = phase2_witness();
    let bounds = StorageBounds::new(4096, object_bytes, 256).expect("test storage bounds");
    let mut fs = BoundedStorageFs::new(seeded_fs(), bounds);
    let copy0_metadata = metadata(fs.inner_mut());
    let copy1_metadata = fs
        .inner_mut()
        .stat(&copy_path(0x20))
        .expect("copy one metadata");
    fs.inner_mut().inject_failure_after(
        SimStorageOperation::SyncDir,
        2,
        StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable)),
    );
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");

    let error = store
        .dispose_copy(
            request(&witness, copy0_metadata, false),
            &FixedAckSigner::<64>,
        )
        .unwrap_err();
    assert!(matches!(error, PhysicalDisposalError::Storage(_)));
    assert_eq!(
        store
            .replay()
            .expect("replay sync-pending journal")
            .record_count(),
        3
    );

    let error = store
        .dispose_copy(
            request_copy1(&witness, copy1_metadata, false),
            &FixedAckSigner::<64>,
        )
        .unwrap_err();
    assert_eq!(
        error,
        PhysicalDisposalError::Storage(StorageFailure::BoundsExceeded)
    );
    let replayed = store.replay().expect("replay unchanged journal");
    assert_eq!(replayed.record_count(), 3);
    assert_eq!(replayed.attempt_count(TOMBSTONE_GENERATION, COPY1), 0);
    assert!(store
        .storage()
        .inner()
        .volatile_bytes(&copy_path(0x20))
        .is_some());
    assert_eq!(store.storage().inner().counts().unlink, 1);
}

#[test]
fn atc03_sync_pending_hold_keeps_attempt_pending_until_hold_release() {
    let witness = phase2_witness();
    let mut fs = TestFs::new(seeded_fs());
    let copy_metadata = fs.inner.stat(&copy_path(0x10)).expect("copy metadata");
    fs.fail_next_copy_sync = true;
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");

    let error = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .unwrap_err();
    assert!(matches!(error, PhysicalDisposalError::Storage(_)));
    assert_eq!(
        store
            .replay()
            .expect("replay pending journal")
            .record_count(),
        3
    );

    let held = store
        .dispose_copy(request(&witness, copy_metadata, true), &TestCopySigner)
        .unwrap_err();
    assert_eq!(held, PhysicalDisposalError::HoldOpen);
    assert_eq!(
        store
            .replay()
            .expect("replay still-pending journal")
            .latest_outcome(TOMBSTONE_GENERATION, COPY0),
        None
    );
    assert_eq!(
        store.replay().expect("replay record count").record_count(),
        3
    );

    let recovered = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .expect("finish pending removal after hold release");
    assert_eq!(recovered.outcome, 2);
    assert_eq!(store.storage().inner.counts().unlink, 1);
}

#[test]
fn atc03_sync_pending_stat_failure_under_hold_leaves_attempt_open() {
    let witness = phase2_witness();
    let mut fs = TestFs::new(seeded_fs());
    let copy_metadata = fs.inner.stat(&copy_path(0x10)).expect("copy metadata");
    fs.fail_next_copy_sync = true;
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");

    let error = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .unwrap_err();
    assert!(matches!(error, PhysicalDisposalError::Storage(_)));
    assert_eq!(
        store
            .replay()
            .expect("replay sync-pending journal")
            .record_count(),
        3
    );

    store
        .storage_mut()
        .inner
        .inject_failure(SimStorageOperation::Stat, StorageFailure::PermissionDenied);
    let error = store
        .dispose_copy(request(&witness, copy_metadata, true), &TestCopySigner)
        .unwrap_err();
    assert_eq!(
        error,
        PhysicalDisposalError::Storage(StorageFailure::PermissionDenied)
    );
    let replayed = store.replay().expect("replay still-open journal");
    assert_eq!(replayed.record_count(), 3);
    assert_eq!(replayed.latest_outcome(TOMBSTONE_GENERATION, COPY0), None);

    store
        .storage_mut()
        .inner
        .clear_failure(SimStorageOperation::Stat);
    let recovered = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .expect("finish pending removal after the stat fault clears");
    assert_eq!(recovered.outcome, 2);
    assert_eq!(store.storage().inner.counts().unlink, 1);
}

#[test]
fn atc03_dispatch_only_uncertain_absence_under_hold_stays_open_until_release() {
    let witness = phase2_witness();
    let mut fs = TestFs::new(seeded_fs());
    let copy_metadata = fs.inner.stat(&copy_path(0x10)).expect("copy metadata");
    fs.copy_sync_error_after_inner = true;
    fs.inner
        .inject_failure_after(SimStorageOperation::SyncDir, 3, TestFs::unavailable());
    {
        let mut store =
            PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");
        let error = store
            .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
            .unwrap_err();
        assert!(matches!(error, PhysicalDisposalError::Storage(_)));
    }

    fs.inner.crash();
    assert!(fs.inner.volatile_bytes(&copy_path(0x10)).is_none());
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("reopen store");
    assert_eq!(
        store
            .replay()
            .expect("replay dispatch-only journal")
            .record_count(),
        2
    );

    let held = store
        .dispose_copy(request(&witness, copy_metadata, true), &TestCopySigner)
        .unwrap_err();
    assert_eq!(held, PhysicalDisposalError::HoldOpen);
    assert_eq!(
        store
            .replay()
            .expect("replay unchanged dispatch-only journal")
            .latest_outcome(TOMBSTONE_GENERATION, COPY0),
        None
    );

    let recovered = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .expect("report durable absence after hold release");
    assert_eq!(recovered.outcome, 4);
    assert_eq!(store.storage().inner.counts().unlink, 1);
}

#[test]
fn atc03_dispatch_only_stat_failure_under_hold_leaves_attempt_open() {
    let witness = phase2_witness();
    let mut fs = TestFs::new(seeded_fs());
    let copy_metadata = fs.inner.stat(&copy_path(0x10)).expect("copy metadata");
    fs.copy_sync_error_after_inner = true;
    fs.inner
        .inject_failure_after(SimStorageOperation::SyncDir, 3, TestFs::unavailable());
    {
        let mut store =
            PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");
        let error = store
            .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
            .unwrap_err();
        assert!(matches!(error, PhysicalDisposalError::Storage(_)));
    }

    fs.inner.crash();
    assert!(fs.inner.volatile_bytes(&copy_path(0x10)).is_none());
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("reopen store");
    assert_eq!(
        store
            .replay()
            .expect("replay dispatch-only journal")
            .record_count(),
        2
    );

    store.storage_mut().inner.inject_failure_after(
        SimStorageOperation::Stat,
        0,
        StorageFailure::PermissionDenied,
    );
    let error = store
        .dispose_copy(request(&witness, copy_metadata, true), &TestCopySigner)
        .unwrap_err();
    assert_eq!(
        error,
        PhysicalDisposalError::Storage(StorageFailure::PermissionDenied)
    );
    let replayed = store.replay().expect("replay still-open journal");
    assert_eq!(replayed.record_count(), 2);
    assert_eq!(replayed.latest_outcome(TOMBSTONE_GENERATION, COPY0), None);

    let recovered = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .expect("report missing copy after the stat fault and hold clear");
    assert_eq!(recovered.outcome, 4);
    assert_eq!(store.storage().inner.counts().unlink, 1);
}

#[test]
fn atc03_sync_pending_hold_after_crash_reports_surviving_copy_not_missing() {
    let witness = phase2_witness();
    let mut fs = TestFs::new(seeded_fs());
    let copy_metadata = fs.inner.stat(&copy_path(0x10)).expect("copy metadata");
    fs.fail_next_copy_sync = true;
    {
        let mut store =
            PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("disposal store");
        let error = store
            .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
            .unwrap_err();
        assert!(matches!(error, PhysicalDisposalError::Storage(_)));
    }

    fs.inner.crash();
    assert_eq!(
        fs.inner.volatile_bytes(&copy_path(0x10)),
        Some(&b"copy zero bytes"[..])
    );
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("reopen store");
    let survived = store
        .dispose_copy(request(&witness, copy_metadata, true), &TestCopySigner)
        .expect("report the surviving copy without claiming it missing");
    assert_eq!(survived.outcome, 5);
    assert!(!survived.removed);

    let retried = store
        .dispose_copy(request(&witness, copy_metadata, false), &TestCopySigner)
        .expect("retry after the surviving copy is no longer held");
    assert_eq!(retried.outcome, 2);
    assert_eq!(retried.attempt, 2);
    assert!(store
        .storage()
        .inner
        .volatile_bytes(&copy_path(0x10))
        .is_none());
}

#[test]
fn atc03_undispatched_open_intent_is_superseded_by_newer_phase2() {
    let (phase2_a, phase2_b) = repeated_phase2_witnesses();
    let seed = seeded_fs();
    let copy_metadata = {
        let mut seed_probe = seed.clone();
        metadata(&mut seed_probe)
    };
    let crashed = SimFs::run_crash_plan(&seed, CrashPlan::before(12), |fs| {
        let _ = dispose_on(fs, &phase2_a, copy_metadata).expect("disposal probe completes");
    })
    .expect("crash capture with undispatched open intent");

    let mut fs = crashed;
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("reopen store");
    let report = store
        .dispose_copy(request(&phase2_b, copy_metadata, false), &TestCopySigner)
        .expect("newer phase-two intent supersedes the undispatched attempt");
    assert_eq!(report.outcome, 2);
    assert_eq!(report.attempt, 2);
    assert!(store.storage().volatile_bytes(&copy_path(0x10)).is_none());

    let old_payload_error = store
        .dispose_copy(request(&phase2_a, copy_metadata, false), &TestCopySigner)
        .unwrap_err();
    assert_eq!(
        old_payload_error,
        PhysicalDisposalError::EvidenceConflict("intent payload")
    );
}

#[test]
fn atc03_older_phase2_cannot_supersede_undispatched_newer_intent() {
    let (phase2_a, phase2_b) = repeated_phase2_witnesses();
    let seed = seeded_fs();
    let copy_metadata = {
        let mut seed_probe = seed.clone();
        metadata(&mut seed_probe)
    };
    let crashed = SimFs::run_crash_plan(&seed, CrashPlan::before(12), |fs| {
        let _ = dispose_on(fs, &phase2_b, copy_metadata).expect("disposal probe completes");
    })
    .expect("crash capture with undispatched newer intent");

    let mut fs = crashed;
    let mut store =
        PhysicalDisposalStore::new(&mut fs, disposal_journal_path()).expect("reopen store");
    let error = store
        .dispose_copy(request(&phase2_a, copy_metadata, false), &TestCopySigner)
        .unwrap_err();
    assert_eq!(
        error,
        PhysicalDisposalError::EvidenceConflict("intent payload")
    );
    assert_eq!(
        store.storage().volatile_bytes(&copy_path(0x10)),
        Some(&b"copy zero bytes"[..])
    );
    assert_eq!(
        store
            .replay()
            .expect("replay unchanged journal")
            .attempt_count(TOMBSTONE_GENERATION, COPY0),
        1
    );

    let recovered = store
        .dispose_copy(request(&phase2_b, copy_metadata, false), &TestCopySigner)
        .expect("exact newer intent recovers");
    assert_eq!(recovered.outcome, 2);
    assert_eq!(recovered.attempt, 1);
    assert!(store.storage().volatile_bytes(&copy_path(0x10)).is_none());
}

#[test]
fn atc03_replacement_fences_are_fresh_in_sim_storage_fs() {
    let path = StoragePath::parse(b"region/replacement-fence.bin").expect("path");
    let mut fs = SimStorageFs::new();
    fs.create_exclusive(&path, b"version zero")
        .expect("create initial");
    let initial = fs.stat(&path).expect("initial metadata");
    let first = fs
        .publish(
            &path,
            b"first replacement",
            PublishMode::ReplaceExpected {
                generation: initial.generation,
                fence: initial.fence,
            },
        )
        .expect("first replacement");
    fs.unlink_expected(&path, first.generation, first.fence)
        .expect("unlink first replacement");
    fs.create_exclusive(&path, b"recreated version")
        .expect("recreate path");
    let recreated = fs.stat(&path).expect("recreated metadata");
    let second = fs
        .publish(
            &path,
            b"second replacement",
            PublishMode::ReplaceExpected {
                generation: recreated.generation,
                fence: recreated.fence,
            },
        )
        .expect("second replacement");

    assert_eq!(first.generation, second.generation);
    assert_ne!(first.fence, second.fence);
    assert!(matches!(
        fs.unlink_expected(&path, first.generation, first.fence),
        Err(StorageFailure::FenceMismatch { .. })
    ));
    fs.unlink_expected(&path, second.generation, second.fence)
        .expect("current replacement fence still unlinks");
}

#[test]
fn atc03_replacement_fences_stay_fresh_across_simfs_crash() {
    let path = StoragePath::parse(b"region/replacement-crash-fence.bin").expect("path");
    let mut fs = SimFs::new();
    fs.create_exclusive(&path, b"version zero")
        .expect("create initial");
    fs.sync_dir(&path.parent()).expect("sync initial create");
    let initial = fs.stat(&path).expect("initial metadata");
    let unsynced_replacement = fs
        .publish(
            &path,
            b"unsynced replacement",
            PublishMode::ReplaceExpected {
                generation: initial.generation,
                fence: initial.fence,
            },
        )
        .expect("unsynced replacement");

    let mut recovered = fs.clone();
    recovered.crash();
    let durable = recovered.stat(&path).expect("durable initial metadata");
    assert_eq!(durable, initial);
    let replacement_after_crash = recovered
        .publish(
            &path,
            b"replacement after crash",
            PublishMode::ReplaceExpected {
                generation: durable.generation,
                fence: durable.fence,
            },
        )
        .expect("replacement after crash");

    assert_eq!(
        unsynced_replacement.generation,
        replacement_after_crash.generation
    );
    assert_ne!(unsynced_replacement.fence, replacement_after_crash.fence);
    assert!(matches!(
        recovered.unlink_expected(
            &path,
            unsynced_replacement.generation,
            unsynced_replacement.fence
        ),
        Err(StorageFailure::FenceMismatch { .. })
    ));
    recovered
        .unlink_expected(
            &path,
            replacement_after_crash.generation,
            replacement_after_crash.fence,
        )
        .expect("current replacement fence still unlinks");
}
