//! AT-03 closure backup install/restore crash and pin coverage (M4 task 3.5).

use crate::common::closure_backup::*;
use pqvcs_server_core::land_receipt::LandReceiptV1;
use pqvcs_server_core::rec_codec::TypedId;
use pqvcs_server_core::{
    BackupInstallOutcome, ClosureBackupError, ClosureBackupStore, ClosureVerificationInput,
    PublishMode, ReceiptSignatureVerifier, RedactionFence, RestoreOutcome, StorageFailure,
    StorageFs,
};
use pqvcs_server_sim::{SimFs, SimStorageFs, SimStorageOperation};

use crate::common::AcceptMarkers;
#[derive(Debug)]
struct FixtureReceipts {
    payload: Vec<u8>,
    accept: bool,
}

impl ReceiptSignatureVerifier for FixtureReceipts {
    fn verify_receipt_signature(
        &self,
        _receipt: &LandReceiptV1,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        Some(
            self.accept
                && algorithm == MARKER_SIG_ALG
                && signature == RECEIPT_SIG
                && payload == self.payload,
        )
    }
}

fn receipt_verifier(fixture: &ClosureFixture) -> FixtureReceipts {
    FixtureReceipts {
        payload: fixture.receipt_item.payload.clone(),
        accept: true,
    }
}

fn input<'a>(
    fixture: &'a ClosureFixture,
    receipts: &'a dyn ReceiptSignatureVerifier,
    redactions: &'a [RedactionFence],
) -> ClosureVerificationInput<'a> {
    verification_input(fixture, &AcceptMarkers, receipts, redactions)
}

fn store() -> ClosureBackupStore<SimStorageFs> {
    ClosureBackupStore::new(SimStorageFs::new(), paths())
}

fn object_file_bytes(
    store: &ClosureBackupStore<SimStorageFs>,
    bundle: &TypedId,
    item: &pqvcs_server_core::redacted::CapsuleItem,
) -> Option<Vec<u8>> {
    let path = paths()
        .object_path(bundle, &item.original)
        .expect("object path");
    store.storage().file_bytes(&path).map(<[u8]>::to_vec)
}

fn restore_head_present(store: &ClosureBackupStore<SimStorageFs>) -> bool {
    store.storage().file_bytes(paths().restore_head()).is_some()
}

fn injected_fault() -> StorageFailure {
    StorageFailure::Backend(pqvcs_server_core::BackendError::with_detail(
        pqvcs_server_core::BackendErrorKind::Unavailable,
        "at03 injected deterministic crash fault",
    ))
}

fn install_fixture<S: StorageFs>(
    store: &mut ClosureBackupStore<S>,
    fixture: &ClosureFixture,
) -> TypedId {
    let receipts = receipt_verifier(fixture);
    let verification = input(fixture, &receipts, &[]);
    let outcome = store
        .install_backup(&verification, &fixture.capsule_bytes)
        .expect("install backup");
    match outcome {
        BackupInstallOutcome::Installed(report) => report.bundle,
        BackupInstallOutcome::AlreadyInstalled => panic!("first install must create the backup"),
    }
}

#[test]
fn at03_positive_install_restore_and_exact_retry_are_durable_and_verified() {
    let fixture = fixture();
    let mut store = store();
    let bundle = install_fixture(&mut store, &fixture);

    let receipts = receipt_verifier(&fixture);
    let verification = input(&fixture, &receipts, &[]);
    assert_eq!(
        store.install_backup(&verification, &fixture.capsule_bytes),
        Ok(BackupInstallOutcome::AlreadyInstalled),
        "same verified backup generation installs idempotently"
    );

    let restored = store.restore_backup(&verification).expect("restore backup");
    let report = match restored {
        RestoreOutcome::Restored(report) => report,
        RestoreOutcome::AlreadyRestored(_) => panic!("first restore must publish a head"),
    };
    assert_eq!(report.object_count, 2);
    assert_eq!(report.receipt_count, 1);
    assert!(report.head_receipt.is_some());

    let raw_path = paths()
        .object_path(&bundle, &fixture.raw_item.original)
        .expect("raw path");
    let marker_path = paths()
        .object_path(&bundle, &fixture.marker_item.original)
        .expect("marker path");
    let receipt_path = paths()
        .receipt_path(&bundle, &fixture.receipt_item.key())
        .expect("receipt path");
    assert_eq!(
        store.storage().file_bytes(&raw_path),
        Some(fixture.raw_item.encode().expect("raw encode").as_slice())
    );
    assert_eq!(
        store.storage().file_bytes(&marker_path),
        Some(
            fixture
                .marker_item
                .encode()
                .expect("marker encode")
                .as_slice()
        )
    );
    assert_eq!(
        store.storage().file_bytes(&receipt_path),
        Some(
            fixture
                .receipt_item
                .encode()
                .expect("receipt encode")
                .as_slice()
        )
    );
    assert!(restore_head_present(&store));
    assert!(store
        .storage()
        .dir_was_synced(&pqvcs_server_core::StoragePath::parse(b"restore/objects").unwrap()));
    assert!(store
        .storage()
        .dir_was_synced(&pqvcs_server_core::StoragePath::parse(b"restore/receipts").unwrap()));

    let retried = store
        .restore_backup(&verification)
        .expect("exact restore retry");
    match retried {
        RestoreOutcome::AlreadyRestored(report) => {
            assert_eq!(report.object_count, 2);
            assert_eq!(report.receipt_count, 1);
            assert_eq!(report.head_receipt, None);
        }
        RestoreOutcome::Restored(_) => panic!("exact retry must not republish"),
    }

    let bundle_path = paths().bundle_path(&bundle).expect("bundle path");
    assert!(store.storage().file_bytes(&bundle_path).is_some());
}

#[test]
fn at03_mutant_redacted_raw_backup_fails_before_any_restore_state() {
    let fixture = fixture();
    let mut store = store();
    let fence = RedactionFence {
        object: fixture.raw_item.original.clone(),
        tombstone_generation: GENERATION.saturating_add(1),
    };
    let receipts = receipt_verifier(&fixture);
    let verification = input(&fixture, &receipts, std::slice::from_ref(&fence));

    assert_eq!(
        store.install_backup(&verification, &fixture.capsule_bytes),
        Err(ClosureBackupError::RedactedResurrection)
    );
    assert!(!restore_head_present(&store));
    assert!(store.storage().file_bytes(paths().backup_head()).is_none());
    assert!(object_file_bytes(&store, &fixture_bundle(&fixture), &fixture.raw_item).is_none());
    assert!(object_file_bytes(&store, &fixture_bundle(&fixture), &fixture.marker_item).is_none());
}

#[test]
fn at03_crash_before_restore_head_leaves_verifiable_tail_and_exact_retry_completes() {
    let fixture = fixture();
    let mut store = store();
    install_fixture(&mut store, &fixture);
    let receipts = receipt_verifier(&fixture);
    let verification = input(&fixture, &receipts, &[]);

    store
        .storage_mut()
        .inject_failure(SimStorageOperation::Publish, injected_fault());
    let error = store.restore_backup(&verification).unwrap_err();
    assert!(matches!(
        error,
        ClosureBackupError::PublicationConflict(_) | ClosureBackupError::Storage(_)
    ));
    assert!(object_file_bytes(&store, &fixture_bundle(&fixture), &fixture.raw_item).is_some());
    assert!(object_file_bytes(&store, &fixture_bundle(&fixture), &fixture.marker_item).is_some());
    assert!(!restore_head_present(&store));

    store
        .storage_mut()
        .clear_failure(SimStorageOperation::Publish);
    let outcome = store
        .restore_backup(&verification)
        .expect("retry completes");
    assert!(matches!(outcome, RestoreOutcome::Restored(_)));
    assert!(restore_head_present(&store));

    let outcome = store
        .restore_backup(&verification)
        .expect("second exact retry");
    assert!(matches!(outcome, RestoreOutcome::AlreadyRestored(_)));
}

#[test]
fn at03_crash_reopen_before_restore_head_keeps_only_durable_tail_and_retry_completes() {
    let fixture = fixture();
    let fs = SimFs::new();
    let mut store = ClosureBackupStore::new(fs, paths());
    let bundle = install_fixture(&mut store, &fixture);
    let receipts = receipt_verifier(&fixture);
    let verification = input(&fixture, &receipts, &[]);

    store
        .storage_mut()
        .inject_failure(SimStorageOperation::Publish, injected_fault());
    let error = store.restore_backup(&verification).unwrap_err();
    assert!(matches!(
        error,
        ClosureBackupError::PublicationConflict(_) | ClosureBackupError::Storage(_)
    ));
    store
        .storage_mut()
        .clear_failure(SimStorageOperation::Publish);

    // Restart from the simulated durable view, not from the same volatile
    // in-memory state. Files whose parent directory was not synchronized must
    // be absent before the exact retry is allowed to complete.
    store.storage_mut().crash();
    let raw_path = paths()
        .object_path(&bundle, &fixture.raw_item.original)
        .expect("raw path");
    assert!(store.storage().volatile_bytes(&raw_path).is_some());
    assert!(store
        .storage()
        .volatile_bytes(paths().restore_head())
        .is_none());

    let reopened = store.into_storage();
    let mut reopened = ClosureBackupStore::new(reopened, paths());
    let outcome = reopened
        .restore_backup(&verification)
        .expect("post-crash retry completes");
    assert!(matches!(outcome, RestoreOutcome::Restored(_)));
    assert!(reopened
        .storage()
        .volatile_bytes(paths().restore_head())
        .is_some());
}

#[test]
fn at03_corrupt_immutable_backup_fails_closed_and_does_not_materialize_objects() {
    let fixture = fixture();
    let mut store = store();
    let bundle = install_fixture(&mut store, &fixture);
    let bundle_path = paths().bundle_path(&bundle).expect("bundle path");
    let original = store
        .storage()
        .file_bytes(&bundle_path)
        .expect("bundle bytes")
        .to_vec();
    let mut corrupt = original.clone();
    let index = corrupt.len().saturating_sub(1);
    if let Some(byte) = corrupt.get_mut(index) {
        *byte ^= 1;
    }
    let (generation, fence) = store
        .storage()
        .metadata(&bundle_path)
        .expect("bundle metadata");
    store
        .storage_mut()
        .publish(
            &bundle_path,
            &corrupt,
            PublishMode::ReplaceExpected { generation, fence },
        )
        .expect("test mutation of immutable object");

    let receipts = receipt_verifier(&fixture);
    let verification = input(&fixture, &receipts, &[]);
    assert_eq!(
        store.restore_backup(&verification),
        Err(ClosureBackupError::Corrupt("bundle.digest"))
    );
    assert!(!restore_head_present(&store));
    assert!(object_file_bytes(&store, &fixture_bundle(&fixture), &fixture.raw_item).is_none());
    assert!(object_file_bytes(&store, &fixture_bundle(&fixture), &fixture.marker_item).is_none());

    let (generation, fence) = store
        .storage()
        .metadata(&bundle_path)
        .expect("mutated metadata");
    store
        .storage_mut()
        .publish(
            &bundle_path,
            &original,
            PublishMode::ReplaceExpected { generation, fence },
        )
        .expect("restore original test bytes");
    assert!(matches!(
        store
            .restore_backup(&verification)
            .expect("verified bytes restore"),
        RestoreOutcome::Restored(_)
    ));
}

#[test]
fn at03_backup_head_cannot_move_sideways_to_another_exclusive_pin_at_same_generation() {
    let fixture = fixture();
    let mut store = store();
    install_fixture(&mut store, &fixture);

    let mut old = fixture.clone();
    old.pin.mark = pqvcs_server_core::BoundaryMark::Old;
    retarget_witnesses(&mut old.witnesses, old.pin.descriptor.old.count);
    let receipts = receipt_verifier(&old);
    let old_input = input(&old, &receipts, &[]);
    assert_eq!(
        store.install_backup(&old_input, &old.capsule_bytes),
        Err(ClosureBackupError::BackupGenerationConflict)
    );
    let would_be_bundle = pqvcs_server_core::encode_backup_bundle(&old.pin, &old.capsule_bytes)
        .expect("encode refused old pin");
    let would_be_id = TypedId {
        alg: pqvcs_server_core::rec_codec::HashAlg::Sha384,
        digest: fake_hash(
            pqvcs_server_core::rec_codec::HashAlg::Sha384,
            &would_be_bundle,
        ),
    };
    let would_be_path = paths().bundle_path(&would_be_id).expect("would-be path");
    assert!(
        store.storage().file_bytes(&would_be_path).is_none(),
        "generation refusal must occur before any new durable backup bytes"
    );
    assert!(!restore_head_present(&store));

    let new_receipts = receipt_verifier(&fixture);
    let new_input = input(&fixture, &new_receipts, &[]);
    assert!(matches!(
        store
            .restore_backup(&new_input)
            .expect("original new pin still restores"),
        RestoreOutcome::Restored(_)
    ));
}

#[test]
fn at03_wrong_verified_pin_is_refused_without_overwriting_restore_head() {
    let fixture = fixture();
    let mut store = store();
    install_fixture(&mut store, &fixture);
    let receipts = receipt_verifier(&fixture);
    let verification = input(&fixture, &receipts, &[]);
    assert!(matches!(
        store
            .restore_backup(&verification)
            .expect("initial restore"),
        RestoreOutcome::Restored(_)
    ));
    let original_head = store
        .storage()
        .file_bytes(paths().restore_head())
        .expect("restore head")
        .to_vec();

    let mut wrong = fixture.clone();
    wrong.pin.mark = pqvcs_server_core::BoundaryMark::Old;
    retarget_witnesses(&mut wrong.witnesses, wrong.pin.descriptor.old.count);
    let wrong_receipts = receipt_verifier(&wrong);
    let wrong_input = input(&wrong, &wrong_receipts, &[]);
    assert_eq!(
        store.restore_backup(&wrong_input),
        Err(ClosureBackupError::PinMismatch)
    );
    assert_eq!(
        store.storage().file_bytes(paths().restore_head()),
        Some(original_head.as_slice()),
        "wrong-pin restore must leave the durable restore head byte-for-byte unchanged"
    );
}
