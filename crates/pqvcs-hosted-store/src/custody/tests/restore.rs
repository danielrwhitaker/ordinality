use super::*;
use crate::recovery::{
    quarantine_restore, PendingWorkReconciler, QuarantineRestoreReceipt, ReconciliationEvidence,
    RestoreAccessControl,
};

struct TestAccess(bool);

impl RestoreAccessControl for TestAccess {
    fn restore_allowed(&self, scope: &[u8; 48], restore_id: &[u8]) -> bool {
        let _ = scope;
        self.0 && restore_id == b"m8-restore-1"
    }
}

#[derive(Debug, Default)]
struct TestReconciler {
    journal_records: Vec<Vec<u8>>,
}

impl PendingWorkReconciler for TestReconciler {
    fn reconcile_pending_work(
        &mut self,
        scope: &[u8; 48],
        snapshot_state: &[u8],
        journal_records: &[Vec<u8>],
    ) -> Result<ReconciliationEvidence, RecoveryError> {
        if scope != &[1; 48] || snapshot_state != b"snapshot-state" {
            return Err(RecoveryError::ScopeMismatch);
        }
        self.journal_records = journal_records.to_vec();
        let mut state = snapshot_state.to_vec();
        for record in journal_records {
            state.extend_from_slice(record);
        }
        Ok(ReconciliationEvidence {
            acknowledged_subjects: journal_records.len() as u64,
            pending_intents: 1,
            reconciled_pending: 1,
            state_digest: sha384(&state),
        })
    }
}

fn prepare_restore_fixture() -> (Fixture, SealedSnapshot) {
    let mut fixture = Fixture::new();
    let (first, _) = fixture.commit_one();
    fixture.set_floors(1);
    let snapshot = SealedSnapshot::seal(
        fixture.scope,
        1,
        first.entry_hash,
        1,
        floors(1),
        b"snapshot-state",
        &fixture.keys,
        &fixture.manifest_auth,
    )
    .unwrap();
    cover_snapshot_before_ack(
        &mut fixture.store,
        &fixture.custodian,
        &fixture.manifest_auth,
        &fixture.floor_auth,
        &fixture.keys,
        &fixture.coverage_auth,
        &fixture.separation,
        &snapshot,
    )
    .expect("cover restore snapshot");
    fixture.set_floors(2);
    let second = fixture.entry(2, first.entry_hash, 1);
    fixture
        .cover_entry(&second)
        .expect("cover post-snapshot entry");
    (fixture, snapshot)
}

fn run_restore(
    fixture: &mut Fixture,
    snapshot: &SealedSnapshot,
    access: TestAccess,
) -> Result<(QuarantineRestoreReceipt, TestReconciler), RecoveryError> {
    let mut reconciler = TestReconciler::default();
    let result = quarantine_restore(
        &fixture.scope,
        b"m8-restore-1",
        &snapshot.manifest.id(),
        &mut fixture.store,
        &fixture.keys,
        &fixture.manifest_auth,
        &fixture.custodian,
        &fixture.floor_auth,
        &access,
        &mut reconciler,
    );
    result.map(|receipt| (receipt, reconciler))
}

#[test]
fn m8_custody_quarantined_restore_replays_independent_snapshot_and_ordered_journal() {
    let (mut fixture, snapshot) = prepare_restore_fixture();
    let (receipt, reconciler) =
        run_restore(&mut fixture, &snapshot, TestAccess(true)).expect("quarantine restore");
    assert_eq!(receipt.sequence, 2);
    assert_eq!(receipt.key_version, 1);
    assert_eq!(receipt.acknowledged_subjects, 1);
    assert_eq!(receipt.pending_intents, 1);
    assert_eq!(receipt.reconciled_pending, 1);
    assert_eq!(reconciler.journal_records, vec![b"committed-2".to_vec()]);
    assert_ne!(receipt.evidence_digest, [0; 48]);
}

#[test]
fn m8_custody_corrupt_gapped_stale_inaccessible_or_keyless_restore_never_readies() {
    let (mut corrupt_fixture, corrupt_snapshot) = prepare_restore_fixture();
    let snapshot_id = corrupt_snapshot.manifest.id();
    corrupt_fixture
        .custodian
        .snapshots
        .borrow_mut()
        .get_mut(&snapshot_id)
        .unwrap()
        .ciphertext[0] ^= 1;
    assert_eq!(
        run_restore(&mut corrupt_fixture, &corrupt_snapshot, TestAccess(true)).unwrap_err(),
        RecoveryError::CorruptManifest
    );

    let (mut gapped_fixture, gapped_snapshot) = prepare_restore_fixture();
    gapped_fixture.store.entries.remove(&2);
    gapped_fixture.custodian.entries.borrow_mut().remove(&2);
    assert!(matches!(
        run_restore(&mut gapped_fixture, &gapped_snapshot, TestAccess(true)).unwrap_err(),
        RecoveryError::JournalGap {
            expected: 2,
            actual: 1
        }
    ));

    let (mut stale_fixture, stale_snapshot) = prepare_restore_fixture();
    stale_fixture.set_floors(3);
    assert!(matches!(
        run_restore(&mut stale_fixture, &stale_snapshot, TestAccess(true)).unwrap_err(),
        RecoveryError::SafetyFloorNotCovered(_)
    ));

    let (mut inaccessible_fixture, inaccessible_snapshot) = prepare_restore_fixture();
    inaccessible_fixture
        .custodian
        .snapshots
        .borrow_mut()
        .remove(&inaccessible_snapshot.manifest.id());
    assert_eq!(
        run_restore(
            &mut inaccessible_fixture,
            &inaccessible_snapshot,
            TestAccess(true)
        )
        .unwrap_err(),
        RecoveryError::CustodyUnavailable
    );

    let (mut keyless_fixture, keyless_snapshot) = prepare_restore_fixture();
    keyless_fixture.keys.revoke(1);
    assert_eq!(
        run_restore(&mut keyless_fixture, &keyless_snapshot, TestAccess(true)).unwrap_err(),
        RecoveryError::KeyUnavailable
    );
}

#[test]
fn m8_custody_revoked_or_wrong_scope_restore_access_is_denied_before_readiness() {
    let (mut denied_fixture, denied_snapshot) = prepare_restore_fixture();
    assert_eq!(
        run_restore(&mut denied_fixture, &denied_snapshot, TestAccess(false)).unwrap_err(),
        RecoveryError::AccessRevoked
    );

    let (mut wrong_scope_fixture, wrong_scope_snapshot) = prepare_restore_fixture();
    let foreign = scope(9);
    let mut reconciler = TestReconciler::default();
    assert_eq!(
        quarantine_restore(
            &foreign,
            b"m8-restore-1",
            &wrong_scope_snapshot.manifest.id(),
            &mut wrong_scope_fixture.store,
            &wrong_scope_fixture.keys,
            &wrong_scope_fixture.manifest_auth,
            &wrong_scope_fixture.custodian,
            &wrong_scope_fixture.floor_auth,
            &TestAccess(true),
            &mut reconciler,
        ),
        Err(RecoveryError::ScopeMismatch)
    );
}
