use super::*;
use aws_lc_rs::aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};

fn scope(seed: u8) -> [u8; 48] {
    [seed; 48]
}

fn floor(revision: u64, seed: u8) -> SafetyFloor {
    SafetyFloor {
        revision,
        digest: sha384(&[seed, revision as u8]),
    }
}

fn floors(revision: u64) -> SafetyFloors {
    SafetyFloors {
        policy: floor(revision, 1),
        roster: floor(revision, 2),
        publication: floor(revision, 3),
        writer_fence: floor(revision, 4),
        deletion: floor(revision, 5),
        revocation: floor(revision, 6),
        cancellation: floor(revision, 7),
    }
}

struct TestKeys {
    active: RefCell<u64>,
    revoked: RefCell<Vec<u64>>,
    keys: HashMap<u64, [u8; 32]>,
}

impl TestKeys {
    fn new() -> Self {
        let mut keys = HashMap::new();
        keys.insert(1, [7; 32]);
        keys.insert(2, [8; 32]);
        Self {
            active: RefCell::new(1),
            revoked: RefCell::new(Vec::new()),
            keys,
        }
    }

    fn revoke(&self, version: u64) {
        self.revoked.borrow_mut().push(version);
    }

    fn available_for(&self, version: u64) -> Option<&[u8; 32]> {
        if self.revoked.borrow().contains(&version) {
            None
        } else {
            self.keys.get(&version)
        }
    }
}

impl RecoveryKeyCustody for TestKeys {
    fn active_key_version(&self, _scope: &[u8; 48]) -> Result<u64, RecoveryError> {
        Ok(*self.active.borrow())
    }

    fn key_available(&self, _scope: &[u8; 48], version: u64) -> bool {
        self.available_for(version).is_some()
    }

    fn encrypt(
        &self,
        _scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, RecoveryError> {
        let key_bytes = self
            .available_for(version)
            .ok_or(RecoveryError::KeyUnavailable)?;
        let key = RandomizedNonceKey::new(&AES_256_GCM, key_bytes)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let mut in_out = plaintext.to_vec();
        let nonce = key
            .seal_in_place_append_tag(Aad::from(aad), &mut in_out)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let mut out = nonce.as_ref().to_vec();
        out.extend_from_slice(&in_out);
        Ok(out)
    }

    fn decrypt(
        &self,
        _scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, RecoveryError> {
        if ciphertext.len() <= 12 + AES_256_GCM.tag_len() {
            return Err(RecoveryError::Malformed("aead ciphertext"));
        }
        let key_bytes = self
            .available_for(version)
            .ok_or(RecoveryError::KeyUnavailable)?;
        let key = RandomizedNonceKey::new(&AES_256_GCM, key_bytes)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let nonce = Nonce::try_assume_unique_for_key(&ciphertext[..12])
            .map_err(|_| RecoveryError::Malformed("aead nonce"))?;
        let mut in_out = ciphertext[12..].to_vec();
        let opened = key
            .open_in_place(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| RecoveryError::KeyUnavailable)?;
        Ok(opened.to_vec())
    }

    fn rotate_key(
        &self,
        scope: &[u8; 48],
        previous_version: u64,
        next_version: u64,
    ) -> Result<WrappedRecoveryKey, RecoveryError> {
        if previous_version != *self.active.borrow()
            || next_version != previous_version + 1
            || !self.key_available(scope, previous_version)
        {
            return Err(RecoveryError::KeyUnavailable);
        }
        *self.active.borrow_mut() = next_version;
        Ok(WrappedRecoveryKey {
            scope: *scope,
            previous_version,
            version: next_version,
            wrapped_key: sha384(b"wrapped").to_vec(),
            custody_receipt: b"custody-receipt".to_vec(),
        })
    }
}

struct TestManifestAuth;

impl RecoveryManifestAuthenticator for TestManifestAuth {
    fn sign(&self, scope: &[u8; 48], manifest: &[u8]) -> Result<Vec<u8>, RecoveryError> {
        let mut bytes = b"manifest-auth".to_vec();
        bytes.extend_from_slice(scope);
        bytes.extend_from_slice(manifest);
        Ok(sha384(&bytes).to_vec())
    }

    fn verify(&self, scope: &[u8; 48], manifest: &[u8], signature: &[u8]) -> bool {
        self.sign(scope, manifest)
            .map(|v| v == signature)
            .unwrap_or(false)
    }
}

struct TestFloorAuth;

impl SafetyFloorAuthenticator for TestFloorAuth {
    fn verify(&self, signing_bytes: &[u8], signature: &[u8]) -> bool {
        let mut bytes = b"floor-auth".to_vec();
        bytes.extend_from_slice(signing_bytes);
        sha384(&bytes).as_slice() == signature
    }
}

fn sign_floors(scope: [u8; 48], floors: SafetyFloors) -> SignedSafetyFloors {
    let mut statement = SignedSafetyFloors {
        scope,
        floors,
        signature: Vec::new(),
    };
    let mut bytes = b"floor-auth".to_vec();
    bytes.extend_from_slice(&statement.signing_bytes());
    statement.signature = sha384(&bytes).to_vec();
    statement
}

#[derive(Default)]
struct MemoryCustodian {
    snapshots: RefCell<HashMap<[u8; 48], SealedSnapshot>>,
    entries: RefCell<BTreeMap<u64, SealedJournalEntry>>,
    head: RefCell<Option<RecoveryJournalHead>>,
    floors: RefCell<Option<SignedSafetyFloors>>,
}

impl IndependentRecoveryCustodian for MemoryCustodian {
    fn store_snapshot(&self, snapshot: &SealedSnapshot) -> Result<CustodyReceipt, RecoveryError> {
        self.snapshots
            .borrow_mut()
            .insert(snapshot.manifest.id(), snapshot.clone());
        CustodyReceipt::new(b"snapshot-custody".to_vec())
    }

    fn read_snapshot(
        &self,
        _scope: &[u8; 48],
        snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, RecoveryError> {
        Ok(self.snapshots.borrow().get(snapshot_id).cloned())
    }

    fn store_journal_entry(
        &self,
        entry: &SealedJournalEntry,
    ) -> Result<CustodyReceipt, RecoveryError> {
        let current = (*self.head.borrow()).unwrap_or(RecoveryJournalHead {
            sequence: 0,
            hash: recovery_genesis(&entry.scope),
        });
        if entry.sequence <= current.sequence {
            if self.entries.borrow().get(&entry.sequence) == Some(entry) {
                return CustodyReceipt::new(format!("journal-{}", entry.sequence).into_bytes());
            }
            return Err(RecoveryError::JournalConflict {
                sequence: entry.sequence,
            });
        }
        let expected = current
            .sequence
            .checked_add(1)
            .ok_or(RecoveryError::Malformed("journal sequence overflow"))?;
        if entry.sequence != expected {
            return Err(RecoveryError::JournalGap {
                expected,
                actual: entry.sequence,
            });
        }
        if entry.previous_hash != current.hash {
            return Err(RecoveryError::JournalConflict {
                sequence: entry.sequence,
            });
        }
        self.entries
            .borrow_mut()
            .insert(entry.sequence, entry.clone());
        *self.head.borrow_mut() = Some(RecoveryJournalHead {
            sequence: entry.sequence,
            hash: entry.entry_hash,
        });
        CustodyReceipt::new(format!("journal-{}", entry.sequence).into_bytes())
    }

    fn read_journal(
        &self,
        _scope: &[u8; 48],
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, RecoveryError> {
        Ok(self
            .entries
            .borrow()
            .range(first..=last)
            .map(|(_, entry)| entry.clone())
            .collect())
    }

    fn journal_head(&self, scope: &[u8; 48]) -> Result<RecoveryJournalHead, RecoveryError> {
        Ok((*self.head.borrow()).unwrap_or(RecoveryJournalHead {
            sequence: 0,
            hash: recovery_genesis(scope),
        }))
    }

    fn safety_floors(&self, _scope: &[u8; 48]) -> Result<SignedSafetyFloors, RecoveryError> {
        self.floors
            .borrow()
            .clone()
            .ok_or(RecoveryError::CustodyUnavailable)
    }
}

#[derive(Clone)]
struct RestoreRow {
    snapshot_id: [u8; 48],
    fence: u64,
    status: u8,
    sequence: Option<u64>,
    key_version: Option<u64>,
    evidence: Option<[u8; 48]>,
}

struct MemoryStore {
    scope: [u8; 48],
    head: RecoveryJournalHead,
    entries: BTreeMap<u64, SealedJournalEntry>,
    snapshots: HashMap<[u8; 48], SealedSnapshot>,
    key_versions: BTreeMap<u64, WrappedRecoveryKey>,
    restores: HashMap<Vec<u8>, RestoreRow>,
    next_fence: u64,
    writer_fence: u64,
}

impl MemoryStore {
    fn new(scope: [u8; 48]) -> Self {
        Self {
            scope,
            head: RecoveryJournalHead {
                sequence: 0,
                hash: recovery_genesis(&scope),
            },
            entries: BTreeMap::new(),
            snapshots: HashMap::new(),
            key_versions: BTreeMap::new(),
            restores: HashMap::new(),
            next_fence: 100,
            writer_fence: 0,
        }
    }
}

impl RecoveryStore for MemoryStore {
    fn recovery_journal_head(&mut self) -> Result<RecoveryJournalHead, StorageFailure> {
        Ok(self.head)
    }

    fn append_recovery_journal(
        &mut self,
        entry: &SealedJournalEntry,
        _receipt: &CustodyReceipt,
    ) -> Result<RecoveryJournalHead, StorageFailure> {
        if entry.scope != self.scope {
            return Err(StorageFailure::PermissionDenied);
        }
        if entry.sequence != self.head.sequence + 1 || entry.previous_hash != self.head.hash {
            return Err(StorageFailure::GenerationMismatch {
                expected: self.head.sequence + 1,
                actual: entry.sequence,
            });
        }
        self.entries.insert(entry.sequence, entry.clone());
        self.head = RecoveryJournalHead {
            sequence: entry.sequence,
            hash: entry.entry_hash,
        };
        Ok(self.head)
    }

    fn store_recovery_snapshot(
        &mut self,
        snapshot: &SealedSnapshot,
        _receipt: &CustodyReceipt,
    ) -> Result<[u8; 48], StorageFailure> {
        if snapshot.manifest.scope != self.scope {
            return Err(StorageFailure::PermissionDenied);
        }
        if snapshot.manifest.sequence != self.head.sequence
            || snapshot.manifest.journal_head != self.head.hash
        {
            return Err(StorageFailure::Corrupted);
        }
        let id = snapshot.manifest.id();
        self.snapshots.insert(id, snapshot.clone());
        Ok(id)
    }

    fn load_recovery_snapshot(
        &mut self,
        snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, StorageFailure> {
        Ok(self.snapshots.get(snapshot_id).cloned())
    }

    fn read_recovery_journal(
        &mut self,
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, StorageFailure> {
        Ok(self
            .entries
            .range(first..=last)
            .map(|(_, entry)| entry.clone())
            .collect())
    }

    fn record_recovery_key_rotation(
        &mut self,
        key: &WrappedRecoveryKey,
    ) -> Result<(), StorageFailure> {
        if key.scope != self.scope {
            return Err(StorageFailure::PermissionDenied);
        }
        if let Some((latest, _)) = self.key_versions.iter().next_back()
            && *latest != key.previous_version
        {
            return Err(StorageFailure::GenerationMismatch {
                expected: *latest,
                actual: key.previous_version,
            });
        }
        self.key_versions.insert(key.version, key.clone());
        Ok(())
    }

    fn begin_quarantine_restore(
        &mut self,
        restore_id: &[u8],
        snapshot_id: &[u8; 48],
    ) -> Result<u64, StorageFailure> {
        if let Some(row) = self.restores.get(restore_id) {
            if row.snapshot_id == *snapshot_id {
                return Ok(row.fence);
            }
            return Err(StorageFailure::AlreadyExists);
        }
        self.next_fence += 1;
        self.writer_fence = self.next_fence;
        self.restores.insert(
            restore_id.to_vec(),
            RestoreRow {
                snapshot_id: *snapshot_id,
                fence: self.next_fence,
                status: 0,
                sequence: None,
                key_version: None,
                evidence: None,
            },
        );
        Ok(self.next_fence)
    }

    fn mark_quarantine_restore_checked(
        &mut self,
        ready: &ReadyRestore,
    ) -> Result<(), StorageFailure> {
        let row = self
            .restores
            .get_mut(&ready.restore_id)
            .ok_or(StorageFailure::NotFound)?;
        if row.snapshot_id != ready.snapshot_id {
            return Err(StorageFailure::AlreadyExists);
        }
        if row.status == 1
            && row.sequence == Some(ready.sequence)
            && row.key_version == Some(ready.key_version)
            && row.evidence == Some(ready.evidence_digest)
        {
            return Ok(());
        }
        if row.fence != ready.fence || self.writer_fence != ready.fence {
            return Err(StorageFailure::FenceMismatch {
                expected: ready.fence,
                actual: self.writer_fence,
            });
        }
        row.status = 1;
        row.sequence = Some(ready.sequence);
        row.key_version = Some(ready.key_version);
        row.evidence = Some(ready.evidence_digest);
        Ok(())
    }
}

struct AllowAccess(bool);

impl RestoreAccessControl for AllowAccess {
    fn restore_allowed(&self, _scope: &[u8; 48], _restore_id: &[u8]) -> bool {
        self.0
    }
}

struct RevokeAfterFirstAccess(Cell<bool>);

impl RevokeAfterFirstAccess {
    fn new() -> Self {
        Self(Cell::new(false))
    }
}

impl RestoreAccessControl for RevokeAfterFirstAccess {
    fn restore_allowed(&self, _scope: &[u8; 48], _restore_id: &[u8]) -> bool {
        if self.0.get() {
            return false;
        }
        self.0.set(true);
        true
    }
}

struct MemoryReconciler {
    snapshot_seen: Vec<u8>,
    journal_seen: Vec<Vec<u8>>,
    evidence: ReconciliationEvidence,
}

impl Default for MemoryReconciler {
    fn default() -> Self {
        Self {
            snapshot_seen: Vec::new(),
            journal_seen: Vec::new(),
            evidence: ReconciliationEvidence {
                acknowledged_subjects: 0,
                pending_intents: 0,
                reconciled_pending: 0,
                state_digest: [0; 48],
            },
        }
    }
}

impl PendingWorkReconciler for MemoryReconciler {
    fn reconcile_pending_work(
        &mut self,
        _scope: &[u8; 48],
        snapshot_state: &[u8],
        journal_records: &[Vec<u8>],
    ) -> Result<ReconciliationEvidence, RecoveryError> {
        self.snapshot_seen = snapshot_state.to_vec();
        self.journal_seen = journal_records.to_vec();
        Ok(self.evidence)
    }
}

struct Fixture {
    scope: [u8; 48],
    keys: TestKeys,
    manifest_auth: TestManifestAuth,
    floor_auth: TestFloorAuth,
    store: MemoryStore,
    custodian: MemoryCustodian,
    entries: Vec<SealedJournalEntry>,
    snapshot: SealedSnapshot,
    snapshot_id: [u8; 48],
}

fn fixture() -> Fixture {
    fixture_with_journal_count(2)
}

fn fixture_with_journal_count(count: u64) -> Fixture {
    let scope = scope(1);
    let keys = TestKeys::new();
    let manifest_auth = TestManifestAuth;
    let mut store = MemoryStore::new(scope);
    let custodian = MemoryCustodian::default();
    let mut entries = Vec::new();
    let mut previous = recovery_genesis(&scope);
    let mut snapshot = None;
    let mut snapshot_id = None;
    for sequence in 1..=count {
        let entry = SealedJournalEntry::seal(
            scope,
            sequence,
            previous,
            1,
            floors(sequence),
            format!("committed-{sequence}").as_bytes(),
            &keys,
        )
        .expect("seal journal");
        replicate_journal_before_ack(&mut store, &custodian, &entry).expect("replicate journal");
        previous = entry.entry_hash;
        entries.push(entry);
        if sequence == 1 {
            let sealed = SealedSnapshot::seal(
                scope,
                sequence,
                previous,
                1,
                floors(sequence),
                b"snapshot-state",
                &keys,
                &manifest_auth,
            )
            .expect("seal snapshot");
            let id = replicate_snapshot_before_ack(&mut store, &custodian, &sealed)
                .expect("replicate snapshot");
            snapshot = Some(sealed);
            snapshot_id = Some(id);
        }
    }
    let snapshot = snapshot.expect("fixture snapshot");
    let snapshot_id = snapshot_id.expect("fixture snapshot id");
    *custodian.floors.borrow_mut() = Some(sign_floors(scope, floors(count)));
    Fixture {
        scope,
        keys,
        manifest_auth,
        floor_auth: TestFloorAuth,
        store,
        custodian,
        entries,
        snapshot,
        snapshot_id,
    }
}

fn reconciler() -> MemoryReconciler {
    MemoryReconciler {
        evidence: ReconciliationEvidence {
            acknowledged_subjects: 3,
            pending_intents: 1,
            reconciled_pending: 1,
            state_digest: sha384(b"recovered-state"),
        },
        ..MemoryReconciler::default()
    }
}

fn restore_fixture(
    fixture: &mut Fixture,
    access: &dyn RestoreAccessControl,
    reconciler: &mut MemoryReconciler,
) -> Result<QuarantineRestoreReceipt, RecoveryError> {
    quarantine_restore(
        &fixture.scope,
        b"restore-1",
        &fixture.snapshot_id,
        &mut fixture.store,
        &fixture.keys,
        &fixture.manifest_auth,
        &fixture.custodian,
        &fixture.floor_auth,
        access,
        reconciler,
    )
}

#[test]
fn sealed_backup_is_encrypted_replicated_and_reread() {
    let mut fixture = fixture();
    assert_ne!(fixture.snapshot.ciphertext, b"snapshot-state");
    assert!(!fixture
        .snapshot
        .ciphertext
        .windows(b"snapshot-state".len())
        .any(|w| w == b"snapshot-state"));
    assert_eq!(fixture.entries.len(), 2);
    assert_eq!(fixture.store.recovery_journal_head().unwrap().sequence, 2);
    let reread = fixture
        .store
        .load_recovery_snapshot(&fixture.snapshot_id)
        .unwrap()
        .unwrap();
    assert_eq!(reread, fixture.snapshot);
    let plaintext = reread
        .open(&fixture.scope, &fixture.keys, &fixture.manifest_auth)
        .unwrap();
    assert_eq!(plaintext, b"snapshot-state");
}

#[test]
fn quarantined_restore_replays_reconciles_and_never_enables_traffic() {
    let mut fixture = fixture();
    let mut reconciler = reconciler();
    let receipt = restore_fixture(&mut fixture, &AllowAccess(true), &mut reconciler)
        .expect("restore passes independent floors");
    assert_eq!(receipt.sequence, 2);
    assert_eq!(receipt.acknowledged_subjects, 3);
    assert_eq!(receipt.pending_intents, 1);
    assert_eq!(receipt.reconciled_pending, 1);
    assert_eq!(reconciler.snapshot_seen, b"snapshot-state");
    assert_eq!(reconciler.journal_seen, vec![b"committed-2".to_vec()]);
    let row = fixture.store.restores.get(b"restore-1".as_slice()).unwrap();
    assert_eq!(
        row.status, 1,
        "checked means checked-quarantined, never traffic-enabled"
    );
    assert_eq!(row.fence, receipt.fence);
}

#[test]
fn scoped_key_rotation_records_exact_rewrap_and_rejects_wrong_scope() {
    let mut fixture = fixture();
    let rotated = rotate_scoped_key(&mut fixture.store, &fixture.keys, &fixture.scope)
        .expect("controlled rewrap");
    assert_eq!(rotated.previous_version, 1);
    assert_eq!(rotated.version, 2);
    assert!(fixture.store.key_versions.contains_key(&2));
    assert_eq!(
        fixture
            .snapshot
            .open(&fixture.scope, &fixture.keys, &fixture.manifest_auth)
            .unwrap(),
        b"snapshot-state"
    );
    let head = fixture.store.recovery_journal_head().unwrap();
    let rotated_snapshot = SealedSnapshot::seal(
        fixture.scope,
        head.sequence,
        head.hash,
        2,
        floors(2),
        b"rotated-snapshot-state",
        &fixture.keys,
        &fixture.manifest_auth,
    )
    .expect("seal with rotated scoped key");
    assert_eq!(rotated_snapshot.manifest.key_version, 2);
    assert_eq!(
        rotated_snapshot
            .open(&fixture.scope, &fixture.keys, &fixture.manifest_auth)
            .unwrap(),
        b"rotated-snapshot-state"
    );
    let wrong_scope = scope(2);
    let wrong = WrappedRecoveryKey {
        scope: wrong_scope,
        previous_version: 2,
        version: 3,
        wrapped_key: b"wrapped".to_vec(),
        custody_receipt: b"receipt".to_vec(),
    };
    assert_eq!(
        fixture.store.record_recovery_key_rotation(&wrong),
        Err(StorageFailure::PermissionDenied)
    );
}

#[test]
fn continuous_journal_replays_across_scoped_key_rotation() {
    let mut fixture = fixture();
    let rotated = rotate_scoped_key(&mut fixture.store, &fixture.keys, &fixture.scope)
        .expect("controlled rewrap");
    assert_eq!(rotated.version, 2);
    let head = fixture.store.recovery_journal_head().unwrap();
    let sequence = head.sequence.checked_add(1).unwrap();
    let entry = SealedJournalEntry::seal(
        fixture.scope,
        sequence,
        head.hash,
        2,
        floors(sequence),
        b"committed-3",
        &fixture.keys,
    )
    .expect("seal rotated journal entry");
    replicate_journal_before_ack(&mut fixture.store, &fixture.custodian, &entry)
        .expect("replicate rotated journal entry");
    *fixture.custodian.floors.borrow_mut() = Some(sign_floors(fixture.scope, floors(sequence)));

    let mut reconciler = reconciler();
    let receipt = restore_fixture(&mut fixture, &AllowAccess(true), &mut reconciler)
        .expect("restore replays across scoped key rotation");
    assert_eq!(receipt.sequence, sequence);
    assert_eq!(receipt.key_version, 2);
    assert_eq!(
        reconciler.journal_seen,
        vec![b"committed-2".to_vec(), b"committed-3".to_vec()]
    );
    assert_eq!(fixture.store.restores[&b"restore-1".to_vec()].status, 1);
}

#[test]
fn substituted_snapshot_manifest_never_marks_restore_checked() {
    let mut fixture = fixture();
    let substitute = SealedSnapshot::seal(
        fixture.scope,
        fixture.snapshot.manifest.sequence,
        fixture.snapshot.manifest.journal_head,
        1,
        fixture.snapshot.manifest.floors,
        b"substituted-state",
        &fixture.keys,
        &fixture.manifest_auth,
    )
    .expect("seal substitute snapshot");
    assert_ne!(substitute.manifest.id(), fixture.snapshot_id);
    fixture
        .store
        .snapshots
        .insert(fixture.snapshot_id, substitute.clone());
    fixture
        .custodian
        .snapshots
        .borrow_mut()
        .insert(fixture.snapshot_id, substitute);
    let mut reconciler = reconciler();
    assert_eq!(
        restore_fixture(&mut fixture, &AllowAccess(true), &mut reconciler),
        Err(RecoveryError::CorruptManifest)
    );
    assert_eq!(fixture.store.restores[&b"restore-1".to_vec()].status, 0);
}

#[test]
fn missing_key_never_marks_restore_checked() {
    let mut fixture = fixture();
    fixture.keys.revoke(1);
    let mut reconciler = reconciler();
    assert_eq!(
        restore_fixture(&mut fixture, &AllowAccess(true), &mut reconciler),
        Err(RecoveryError::KeyUnavailable)
    );
    assert_eq!(fixture.store.restores[&b"restore-1".to_vec()].status, 0);
}

#[test]
fn sequence_gap_never_marks_restore_checked() {
    let mut fixture = fixture();
    fixture.store.entries.remove(&2);
    fixture.custodian.entries.borrow_mut().remove(&2);
    let mut reconciler = reconciler();
    let result = restore_fixture(&mut fixture, &AllowAccess(true), &mut reconciler);
    assert!(matches!(result, Err(RecoveryError::JournalGap { .. })));
    assert_eq!(fixture.store.restores[&b"restore-1".to_vec()].status, 0);
}

#[test]
fn revoked_access_never_begins_or_enables_restore() {
    let mut fixture = fixture();
    let mut reconciler = reconciler();
    assert_eq!(
        restore_fixture(&mut fixture, &AllowAccess(false), &mut reconciler),
        Err(RecoveryError::AccessRevoked)
    );
    assert!(!fixture.store.restores.contains_key(b"restore-1".as_slice()));
}

#[test]
fn access_revoked_during_restore_still_never_marks_checked() {
    let mut fixture = fixture();
    let mut reconciler = reconciler();
    assert_eq!(
        restore_fixture(
            &mut fixture,
            &RevokeAfterFirstAccess::new(),
            &mut reconciler
        ),
        Err(RecoveryError::AccessRevoked)
    );
    assert_eq!(fixture.store.restores[&b"restore-1".to_vec()].status, 0);
}

#[test]
fn wrong_tenant_snapshot_never_marks_restore_checked() {
    let mut fixture = fixture();
    let wrong_scope = scope(9);
    let wrong_snapshot = SealedSnapshot::seal(
        wrong_scope,
        2,
        fixture.snapshot.manifest.journal_head,
        1,
        floors(2),
        b"foreign-state",
        &fixture.keys,
        &fixture.manifest_auth,
    )
    .unwrap();
    fixture
        .store
        .snapshots
        .insert(fixture.snapshot_id, wrong_snapshot.clone());
    fixture
        .custodian
        .snapshots
        .borrow_mut()
        .insert(fixture.snapshot_id, wrong_snapshot);
    let mut reconciler = reconciler();
    assert_eq!(
        restore_fixture(&mut fixture, &AllowAccess(true), &mut reconciler),
        Err(RecoveryError::ScopeMismatch)
    );
    assert_eq!(fixture.store.restores[&b"restore-1".to_vec()].status, 0);
}

#[test]
fn corrupt_manifest_never_marks_restore_checked() {
    let mut fixture = fixture();
    let mut corrupt = fixture.snapshot.clone();
    corrupt.manifest.ciphertext_digest.reverse();
    fixture
        .store
        .snapshots
        .insert(fixture.snapshot_id, corrupt.clone());
    fixture
        .custodian
        .snapshots
        .borrow_mut()
        .insert(fixture.snapshot_id, corrupt);
    let mut reconciler = reconciler();
    assert_eq!(
        restore_fixture(&mut fixture, &AllowAccess(true), &mut reconciler),
        Err(RecoveryError::CorruptManifest)
    );
    assert_eq!(fixture.store.restores[&b"restore-1".to_vec()].status, 0);
}

#[test]
fn independent_safety_floor_gap_refuses_restore() {
    let mut fixture = fixture();
    let mut required = floors(2);
    required.revocation = floor(3, 6);
    *fixture.custodian.floors.borrow_mut() = Some(sign_floors(fixture.scope, required));
    let mut reconciler = reconciler();
    assert_eq!(
        restore_fixture(&mut fixture, &AllowAccess(true), &mut reconciler),
        Err(RecoveryError::SafetyFloorNotCovered("revocation"))
    );
    assert_eq!(fixture.store.restores[&b"restore-1".to_vec()].status, 0);
}

#[test]
fn stale_restore_writer_cannot_complete_after_new_fence() {
    let mut fixture = fixture();
    let first = fixture
        .store
        .begin_quarantine_restore(b"restore-old", &fixture.snapshot_id)
        .unwrap();
    let second = fixture
        .store
        .begin_quarantine_restore(b"restore-new", &fixture.snapshot_id)
        .unwrap();
    assert!(second > first);
    let stale = ReadyRestore {
        restore_id: b"restore-old".to_vec(),
        snapshot_id: fixture.snapshot_id,
        sequence: 2,
        fence: first,
        key_version: 1,
        evidence_digest: [1; 48],
    };
    assert!(matches!(
        fixture.store.mark_quarantine_restore_checked(&stale),
        Err(StorageFailure::FenceMismatch { .. })
    ));
    assert_eq!(
        fixture.store.restores[&b"restore-old".to_vec()].status,
        0,
        "stale writer remains quarantined"
    );
}

#[test]
fn journal_decode_rejects_truncated_and_trailing_bytes() {
    let fixture = fixture();
    let bytes = fixture.entries[0].canonical_bytes();
    assert!(SealedJournalEntry::decode(&bytes).is_ok());
    assert!(SealedJournalEntry::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(SealedJournalEntry::decode(&trailing).is_err());
}

#[test]
fn recovery_schema_contains_partitioned_backup_and_quarantine_tables() {
    assert!(RECOVERY_SCHEMA_SQL.contains("recovery_journal"));
    assert!(RECOVERY_SCHEMA_SQL.contains("recovery_journal_digests"));
    assert!(RECOVERY_SCHEMA_SQL.contains("PRIMARY KEY(scope_key,coverage_digest)"));
    assert!(RECOVERY_SCHEMA_SQL.contains("recovery_journal_digests_scope_sequence_idx"));
    assert!(RECOVERY_SCHEMA_SQL.contains("recovery_snapshots"));
    assert!(RECOVERY_SCHEMA_SQL.contains("recovery_keys"));
    assert!(RECOVERY_SCHEMA_SQL.contains("recovery_restores"));
    assert!(RECOVERY_SCHEMA_SQL.contains("PRIMARY KEY(scope_key,sequence)"));
    assert!(RECOVERY_SCHEMA_SQL.contains("status IN (0,1)"));
}
