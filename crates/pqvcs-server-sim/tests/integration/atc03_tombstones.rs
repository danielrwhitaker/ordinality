//! AT-C03/V-RED-01-07 tombstone synchronization, crash and anti-resurrection evidence.

use crate::common::closure_backup::{
    fixture, paths, verification_input, ClosureFixture, HASHER, MARKER_SIG_ALG, RECEIPT_SIG,
};
use crate::common::tombstones::*;
use pqvcs_server_core::land_receipt::LandReceiptV1;
use pqvcs_server_core::rec_codec::{HashAlg, TypedId};
use pqvcs_server_core::{
    CasNonce, CasStore, ClosureBackupError, ClosureBackupStore, Digest48, ObjectHasher,
    ReceiptSignatureVerifier, RetentionEvidence, StorageFailure, TombstoneAccessOperation,
    TombstoneError, TombstoneStore,
};
use pqvcs_server_sim::{SimStorageFs, SimStorageOperation};

use crate::common::{AcceptMarkers, FoldHasher};
/// TEST-ONLY non-cryptographic CAS hasher, matching existing simulation style.
fn object_for_bytes(bytes: &[u8]) -> (Digest48, TypedId) {
    let digest = FoldHasher.digest(bytes);
    (
        digest,
        TypedId {
            alg: HashAlg::Sha384,
            digest: digest.to_array().to_vec(),
        },
    )
}

fn tombstone_store() -> TombstoneStore<SimStorageFs> {
    TombstoneStore::new(SimStorageFs::new(), tombstone_path(), HashAlg::Sha384)
        .expect("tombstone store")
}

fn initialized_store() -> (
    TombstoneStore<SimStorageFs>,
    pqvcs_server_core::TombstonePin,
) {
    let mut store = tombstone_store();
    let pin = store.initialize(&HASHER).expect("initialize tombstone log");
    (store, pin)
}

fn append_first(
    store: &mut TombstoneStore<SimStorageFs>,
    empty: &pqvcs_server_core::TombstonePin,
    object_id: &pqvcs_server_core::rec_codec::TypedId,
) -> (Vec<u8>, pqvcs_server_core::TombstoneAppendReport) {
    let first = authorization(object_id);
    let report = store
        .append(&pins(empty.clone()), &first, &HASHER)
        .expect("append first tombstone");
    (first, report)
}

#[test]
fn v_red_01_positive_tombstone_syncs_before_unlink_fence_and_replay_produces_fence() {
    let (mut store, empty) = initialized_store();
    let object_id = object(6);
    let (_first, report) = append_first(&mut store, &empty, &object_id);

    assert!(report.published);
    assert!(report.publication.is_some());
    assert_eq!(report.pin.entry_count, 1);
    assert_eq!(report.synced.fence().object, object_id);
    assert_eq!(
        report.synced.fence().tombstone_generation,
        TOMBSTONE_GENERATION
    );
    let bytes = store
        .storage()
        .file_bytes(&tombstone_path())
        .expect("tombstone log bytes");
    assert_eq!(bytes.len() as u64, report.pin.end);
    assert!(store.storage().dir_was_synced(&tombstone_path().parent()));

    let replayed = store
        .replay_pinned(&pins(report.pin.clone()), &HASHER)
        .expect("replay exact synchronized tip");
    assert_eq!(replayed.redaction_fences(), vec![report.synced.fence()]);
    assert_eq!(replayed.entries().len(), 1);
}

#[test]
fn v_red_02_stale_or_missing_tombstone_feed_stays_offline_before_object_access() {
    let (mut store, empty) = initialized_store();
    let object_id = object(6);
    let (_first, report) = append_first(&mut store, &empty, &object_id);

    assert_eq!(
        store
            .replay_pinned(&pins(empty.clone()), &HASHER)
            .unwrap_err(),
        TombstoneError::PinMismatch
    );
    assert!(store.replay_pinned(&pins(report.pin), &HASHER).is_ok());

    let mut missing = tombstone_store();
    assert_eq!(
        missing.replay_pinned(&pins(empty), &HASHER).unwrap_err(),
        TombstoneError::MissingFeed
    );
}

#[test]
fn v_red_03_upload_copy_import_restore_and_unproven_reads_are_blocked_after_tombstone() {
    let bytes = b"surviving regional object bytes";
    let (cas_digest, object_id) = object_for_bytes(bytes);
    let mut cas = CasStore::new(SimStorageFs::new(), FoldHasher);
    cas.put(bytes, CasNonce::from_u64(1))
        .expect("object exists before any tombstone");

    let (mut store, empty) = initialized_store();
    let (first, report) = append_first(&mut store, &empty, &object_id);
    let canceled = successor(&object_id, &first, &first, 6, 5, 11, 3, COPY_ACK);
    let report = store
        .append(&pins(report.pin), &canceled, &HASHER)
        .expect("append cancellation");
    let replayed = store
        .replay_pinned(&pins(report.pin), &HASHER)
        .expect("replay cancellation");

    for operation in [
        TombstoneAccessOperation::Upload,
        TombstoneAccessOperation::CopyOrImport,
        TombstoneAccessOperation::Restore,
    ] {
        let error = replayed
            .check_access(&object_id, operation, RetentionEvidence::default())
            .unwrap_err();
        assert_eq!(error.code(), "ERR_TOMBSTONE_RESURRECTION_REFUSED");
    }
    assert!(replayed
        .check_access(
            &object_id,
            TombstoneAccessOperation::ReadSurvivingCopy,
            RetentionEvidence::default(),
        )
        .is_err());
    assert!(replayed
        .check_access(
            &object_id,
            TombstoneAccessOperation::ReadSurvivingCopy,
            RetentionEvidence {
                continuous_retention_proven: true,
                access_authorized: true,
            },
        )
        .is_ok());

    // Object-plane composition: the CAS upload is attempted only if the pinned
    // replay gate allows it. It does not, so no staging or publication occurs.
    let counts_before = cas.storage().counts();
    if replayed
        .check_access(
            &object_id,
            TombstoneAccessOperation::Upload,
            RetentionEvidence::default(),
        )
        .is_ok()
    {
        let _ = cas.put(bytes, CasNonce::from_u64(2));
    }
    assert_eq!(cas.storage().counts(), counts_before);

    // An unproven read is likewise not dispatched; the separately proven
    // canceled survivor read is the only narrow read exception and returns the
    // continuously retained bytes rather than resurrecting them.
    if replayed
        .check_access(
            &object_id,
            TombstoneAccessOperation::ReadSurvivingCopy,
            RetentionEvidence::default(),
        )
        .is_ok()
    {
        let _ = cas.get(cas_digest);
    }
    assert_eq!(cas.storage().counts(), counts_before);
    if replayed
        .check_access(
            &object_id,
            TombstoneAccessOperation::ReadSurvivingCopy,
            RetentionEvidence {
                continuous_retention_proven: true,
                access_authorized: true,
            },
        )
        .is_ok()
    {
        assert_eq!(cas.get(cas_digest).expect("surviving bytes"), bytes);
    }
}

#[test]
fn v_red_04_regional_lifecycle_replays_copy_acknowledgements_to_complete_at_cut() {
    let (mut store, empty) = initialized_store();
    let object_id = object(6);
    let (first, report) = append_first(&mut store, &empty, &object_id);
    let mut tip = report.pin;

    let intent = successor(&object_id, &first, &first, 2, 0, 11, 1, b"");
    let intent_report = store
        .append(&pins(tip), &intent, &HASHER)
        .expect("append unlink intent");
    tip = intent_report.pin;

    let partial = successor(&object_id, &first, &intent, 3, 3, 12, 4, COPY_ACK);
    let partial_report = store
        .append(&pins(tip), &partial, &HASHER)
        .expect("append partial status");
    tip = partial_report.pin;

    let complete = successor(&object_id, &first, &partial, 5, 0, 13, 2, COPY_ACK);
    let complete_report = store
        .append(&pins(tip), &complete, &HASHER)
        .expect("append complete status");

    let replayed = store
        .replay_pinned(&pins(complete_report.pin), &HASHER)
        .expect("replay complete lifecycle");
    let state = replayed.state(&object_id).expect("object state");
    assert_eq!(state.phase, 5);
    assert!(state.status.is_complete_at_cut());
    assert!(state
        .copy_rows
        .iter()
        .all(|row| row.outcome == 2 && row.ack == COPY_ACK));
    assert_eq!(replayed.entries().len(), 4);
}

#[test]
fn v_red_05_copy_inventory_digest_chain_and_phase_mutants_do_not_change_durable_log() {
    let (mut store, empty) = initialized_store();
    let object_id = object(6);
    let (first, report) = append_first(&mut store, &empty, &object_id);
    let before_bytes = store
        .storage()
        .file_bytes(&tombstone_path())
        .expect("log before mutants")
        .to_vec();
    let before_metadata = store.storage().metadata(&tombstone_path());

    let direct_complete = redaction_payload(
        &object_id,
        TOMBSTONE_GENERATION,
        5,
        0,
        &digest(&first),
        &digest(&first),
        11,
        &rows(2, COPY_ACK),
    );
    let error = store
        .append(&pins(report.pin.clone()), &direct_complete, &HASHER)
        .unwrap_err();
    assert_eq!(
        error,
        TombstoneError::Transition("illegal phase transition")
    );

    let changed_rows = vec![row(0x10, 1, b""), row(0x30, 1, b"")];
    let changed_inventory = successor_with_rows(&object_id, &first, &first, 2, 11, &changed_rows);
    let error = store
        .append(&pins(report.pin.clone()), &changed_inventory, &HASHER)
        .unwrap_err();
    assert_eq!(error, TombstoneError::Transition("copy inventory changed"));

    let wrong_prev = redaction_payload(
        &object_id,
        TOMBSTONE_GENERATION,
        2,
        0,
        &[0; 48],
        &digest(&first),
        11,
        &rows(1, b""),
    );
    let error = store
        .append(&pins(report.pin), &wrong_prev, &HASHER)
        .unwrap_err();
    assert_eq!(
        error,
        TombstoneError::Transition("previous status digest mismatch")
    );

    assert_eq!(
        store.storage().file_bytes(&tombstone_path()),
        Some(before_bytes.as_slice())
    );
    assert_eq!(store.storage().metadata(&tombstone_path()), before_metadata);
}

#[test]
fn atc03_hold_before_unlink_blocks_purge_and_partial_remains_uncertified() {
    let (mut store, empty) = initialized_store();
    let object_id = object(6);
    let (first, report) = append_first(&mut store, &empty, &object_id);
    let held = successor(&object_id, &first, &first, 4, 2, 11, 3, COPY_ACK);
    let held_report = store
        .append(&pins(report.pin), &held, &HASHER)
        .expect("append hold status");

    // A hold is not a purge path: direct completion from the held phase is not
    // a legal transition and leaves the durable log unchanged.
    let before = store
        .storage()
        .file_bytes(&tombstone_path())
        .expect("held log")
        .to_vec();
    let direct_complete = successor(&object_id, &first, &held, 5, 0, 12, 2, COPY_ACK);
    assert_eq!(
        store
            .append(&pins(held_report.pin.clone()), &direct_complete, &HASHER)
            .unwrap_err(),
        TombstoneError::Transition("illegal phase transition")
    );
    assert_eq!(
        store.storage().file_bytes(&tombstone_path()),
        Some(before.as_slice())
    );

    // After an authorized release is reflected by the status owner, a missing
    // copy is partial/unknown rather than complete. It still fences every
    // reintroduction operation and carries no global-erasure assurance.
    let partial = successor(&object_id, &first, &held, 3, 3, 13, 4, COPY_ACK);
    let partial_report = store
        .append(&pins(held_report.pin), &partial, &HASHER)
        .expect("append partial post-release status");
    let replayed = store
        .replay_pinned(&pins(partial_report.pin), &HASHER)
        .expect("replay partial");
    let state = replayed.state(&object_id).expect("partial state");
    assert_eq!(
        state.status,
        pqvcs_server_core::TombstoneStatus::PartialOrUnknown
    );
    assert!(!state.status.is_complete_at_cut());
    assert!(replayed
        .check_access(
            &object_id,
            TombstoneAccessOperation::Restore,
            RetentionEvidence::default(),
        )
        .is_err());
}

#[test]
fn v_red_06_superseded_generation_is_terminal_and_replacement_starts_new_chain() {
    let (mut store, empty) = initialized_store();
    let object_id = object(6);
    let (first, report) = append_first(&mut store, &empty, &object_id);
    let superseded = successor(&object_id, &first, &first, 7, 4, 11, 0, b"");
    let superseded_report = store
        .append(&pins(report.pin), &superseded, &HASHER)
        .expect("append superseded terminal");

    let replacement = redaction_payload(
        &object_id,
        TOMBSTONE_GENERATION + 1,
        1,
        1,
        &digest(&superseded),
        b"",
        12,
        &rows(0, b""),
    );
    let replacement_report = store
        .append(&pins(superseded_report.pin), &replacement, &HASHER)
        .expect("append replacement authorization");
    let replayed = store
        .replay_pinned(&pins(replacement_report.pin), &HASHER)
        .expect("replay replacement");
    let state = replayed.state(&object_id).expect("replacement state");
    assert_eq!(state.generation, TOMBSTONE_GENERATION + 1);
    assert_eq!(state.phase, 1);
    assert_eq!(
        replayed.redaction_fences()[0].tombstone_generation,
        TOMBSTONE_GENERATION + 1
    );
}

#[derive(Debug)]
struct FixtureReceipts {
    payload: Vec<u8>,
}

impl ReceiptSignatureVerifier for FixtureReceipts {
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

fn receipt_verifier(fixture: &ClosureFixture) -> FixtureReceipts {
    FixtureReceipts {
        payload: fixture.receipt_item.payload.clone(),
    }
}

#[test]
fn v_red_07_restore_verification_uses_replayed_tombstone_fence_and_never_resurrects_raw_bytes() {
    let closure_fixture = fixture();
    let object_id = closure_fixture.raw_item.original.clone();
    let (mut tombstones, empty) = initialized_store();
    let (_first, report) = append_first(&mut tombstones, &empty, &object_id);
    let replayed = tombstones
        .replay_pinned(&pins(report.pin), &HASHER)
        .expect("replay before restore verification");
    let fences = replayed.redaction_fences();

    let receipts = receipt_verifier(&closure_fixture);
    let verification = verification_input(&closure_fixture, &AcceptMarkers, &receipts, &fences);
    let mut backups = ClosureBackupStore::new(SimStorageFs::new(), paths());
    assert_eq!(
        backups.install_backup(&verification, &closure_fixture.capsule_bytes),
        Err(ClosureBackupError::RedactedResurrection)
    );
    assert!(backups
        .storage()
        .file_bytes(paths().backup_head())
        .is_none());
}

#[test]
fn atc03_crash_before_publish_leaves_header_exact_and_retry_publishes_once() {
    let (mut store, empty) = initialized_store();
    let object_id = object(6);
    let first = authorization(&object_id);
    let header = store
        .storage()
        .file_bytes(&tombstone_path())
        .expect("initialized header")
        .to_vec();
    let metadata = store.storage().metadata(&tombstone_path());

    store
        .storage_mut()
        .inject_failure(SimStorageOperation::Publish, StorageFailure::Timeout);
    let error = store
        .append(&pins(empty.clone()), &first, &HASHER)
        .unwrap_err();
    assert_eq!(error, TombstoneError::Storage(StorageFailure::Timeout));
    assert_eq!(
        store.storage().file_bytes(&tombstone_path()),
        Some(header.as_slice())
    );
    assert_eq!(store.storage().metadata(&tombstone_path()), metadata);

    store
        .storage_mut()
        .clear_failure(SimStorageOperation::Publish);
    let report = store
        .append(&pins(empty), &first, &HASHER)
        .expect("retry after pre-publish crash");
    assert!(report.published);
    assert_eq!(report.pin.entry_count, 1);
}

#[test]
fn atc03_crash_after_publish_before_sync_never_returns_fence_and_exact_retry_completes() {
    let (mut store, empty) = initialized_store();
    let object_id = object(6);
    let first = authorization(&object_id);

    store
        .storage_mut()
        .inject_failure(SimStorageOperation::SyncDir, StorageFailure::Timeout);
    let error = store
        .append(&pins(empty.clone()), &first, &HASHER)
        .unwrap_err();
    assert_eq!(error, TombstoneError::Storage(StorageFailure::Timeout));

    // No report or unlink fence exists from the crashed call, even though the
    // compare-published immutable image may have survived in the storage adapter.
    let advanced = store
        .storage()
        .file_bytes(&tombstone_path())
        .expect("advanced image")
        .to_vec();
    assert!(advanced.len() as u64 > empty.end);
    let publish_count = store.storage().counts().publish;

    store
        .storage_mut()
        .clear_failure(SimStorageOperation::SyncDir);
    let retry = store
        .append(&pins(empty), &first, &HASHER)
        .expect("exact retry completes synchronization");
    assert!(!retry.published);
    assert_eq!(retry.publication, None);
    assert_eq!(retry.pin.entry_count, 1);
    assert_eq!(store.storage().counts().publish, publish_count);
    assert!(store.storage().dir_was_synced(&tombstone_path().parent()));
    assert!(store.replay_pinned(&pins(retry.pin), &HASHER).is_ok());
}

#[test]
fn atc03_conflicting_advanced_image_is_not_overwritten_and_exact_retry_still_completes() {
    let (mut store, empty) = initialized_store();
    let object_id = object(6);
    let first = authorization(&object_id);

    store
        .storage_mut()
        .inject_failure(SimStorageOperation::SyncDir, StorageFailure::Timeout);
    assert!(store.append(&pins(empty.clone()), &first, &HASHER).is_err());
    store
        .storage_mut()
        .clear_failure(SimStorageOperation::SyncDir);
    let advanced = store
        .storage()
        .file_bytes(&tombstone_path())
        .expect("advanced image")
        .to_vec();

    let conflicting = authorization(&object(7));
    let error = store
        .append(&pins(empty.clone()), &conflicting, &HASHER)
        .unwrap_err();
    assert_eq!(
        error,
        TombstoneError::PublicationConflict(StorageFailure::Corrupted)
    );
    assert_eq!(
        store.storage().file_bytes(&tombstone_path()),
        Some(advanced.as_slice())
    );

    let retry = store
        .append(&pins(empty), &first, &HASHER)
        .expect("exact retry after conflict observation");
    assert_eq!(retry.pin.entry_count, 1);
}
