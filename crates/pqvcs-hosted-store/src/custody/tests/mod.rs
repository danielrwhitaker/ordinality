use super::*;
use aws_lc_rs::aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};

use crate::recovery::{recovery_genesis, SignedSafetyFloors, WrappedRecoveryKey};

mod coverage;
mod restore;

fn scope(seed: u8) -> [u8; 48] {
    [seed; 48]
}

fn floor(revision: u64, seed: u8) -> crate::recovery::SafetyFloor {
    crate::recovery::SafetyFloor {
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

fn operator(seed: u8) -> CustodyOperator {
    CustodyOperator {
        operator: [seed; 16],
        administration_domain: [seed + 10; 16],
        access_domain: [seed + 20; 16],
        failure_domain: [seed + 30; 16],
    }
}

fn separation() -> CustodyOperatorSeparation {
    CustodyOperatorSeparation::new(
        operator(1),
        operator(2),
        operator(3),
        operator(4),
        operator(5),
        operator(6),
    )
    .unwrap()
}

struct ScopedKeys {
    active: RefCell<u64>,
    revoked: RefCell<Vec<u64>>,
    keys: HashMap<([u8; 48], u64), [u8; 32]>,
}

impl ScopedKeys {
    fn new(scope: [u8; 48]) -> Self {
        Self {
            active: RefCell::new(1),
            revoked: RefCell::new(Vec::new()),
            keys: HashMap::from([((scope, 1), [7; 32]), ((scope, 2), [8; 32])]),
        }
    }

    fn revoke(&self, version: u64) {
        self.revoked.borrow_mut().push(version);
    }

    fn available_for(&self, scope: &[u8; 48], version: u64) -> Option<&[u8; 32]> {
        if self.revoked.borrow().contains(&version) {
            None
        } else {
            self.keys.get(&(*scope, version))
        }
    }
}

impl RecoveryKeyCustody for ScopedKeys {
    fn active_key_version(&self, _scope: &[u8; 48]) -> Result<u64, RecoveryError> {
        Ok(*self.active.borrow())
    }

    fn key_available(&self, scope: &[u8; 48], version: u64) -> bool {
        self.available_for(scope, version).is_some()
    }

    fn encrypt(
        &self,
        scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, RecoveryError> {
        let key_bytes = self
            .available_for(scope, version)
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
        scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, RecoveryError> {
        if ciphertext.len() <= 12 + AES_256_GCM.tag_len() {
            return Err(RecoveryError::Malformed("aead ciphertext"));
        }
        let key_bytes = self
            .available_for(scope, version)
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
            custody_receipt: b"rewrap-receipt".to_vec(),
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
            .map(|value| value == signature)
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

struct TestCoverageVerifier;

impl CoverageReceiptVerifier for TestCoverageVerifier {
    fn verify_coverage_receipt(&self, statement: &[u8], receipt: &[u8]) -> bool {
        let mut bytes = b"coverage-auth".to_vec();
        bytes.extend_from_slice(statement);
        sha384(&bytes).as_slice() == receipt
    }
}

#[derive(Default)]
struct MemoryCoverageCustodian {
    snapshots: RefCell<HashMap<[u8; 48], SealedSnapshot>>,
    entries: RefCell<BTreeMap<u64, SealedJournalEntry>>,
    head: RefCell<Option<RecoveryJournalHead>>,
    floors: RefCell<Option<SignedSafetyFloors>>,
    fail_attestation: RefCell<bool>,
    snapshot_writes: Cell<usize>,
    journal_writes: Cell<usize>,
}

impl MemoryCoverageCustodian {
    fn set_floors(&self, scope: [u8; 48], floors: SafetyFloors) {
        *self.floors.borrow_mut() = Some(sign_floors(scope, floors));
    }
}

impl IndependentRecoveryCustodian for MemoryCoverageCustodian {
    fn store_snapshot(&self, snapshot: &SealedSnapshot) -> Result<CustodyReceipt, RecoveryError> {
        self.snapshot_writes.set(self.snapshot_writes.get() + 1);
        self.snapshots
            .borrow_mut()
            .insert(snapshot.manifest.id(), snapshot.clone());
        CustodyReceipt::new(b"snapshot-custody".to_vec())
    }

    fn read_snapshot(
        &self,
        scope: &[u8; 48],
        snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, RecoveryError> {
        let snapshot = self.snapshots.borrow().get(snapshot_id).cloned();
        if snapshot
            .as_ref()
            .is_some_and(|snapshot| &snapshot.manifest.scope != scope)
        {
            return Err(RecoveryError::ScopeMismatch);
        }
        Ok(snapshot)
    }

    fn store_journal_entry(
        &self,
        entry: &SealedJournalEntry,
    ) -> Result<CustodyReceipt, RecoveryError> {
        self.journal_writes.set(self.journal_writes.get() + 1);
        let current = (*self.head.borrow()).unwrap_or(RecoveryJournalHead {
            sequence: 0,
            hash: recovery_genesis(&entry.scope),
        });
        if entry.sequence <= current.sequence {
            if self.entries.borrow().get(&entry.sequence) == Some(entry)
                && current.sequence == entry.sequence
                && current.hash == entry.entry_hash
            {
                return CustodyReceipt::new(format!("journal-{}", entry.sequence).into_bytes());
            }
            return Err(RecoveryError::JournalConflict {
                sequence: entry.sequence,
            });
        }
        let expected = current.sequence + 1;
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
        scope: &[u8; 48],
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, RecoveryError> {
        let entries = self
            .entries
            .borrow()
            .range(first..=last)
            .map(|(_, entry)| entry.clone())
            .collect::<Vec<_>>();
        if entries.iter().any(|entry| &entry.scope != scope) {
            return Err(RecoveryError::ScopeMismatch);
        }
        Ok(entries)
    }

    fn journal_head(&self, scope: &[u8; 48]) -> Result<RecoveryJournalHead, RecoveryError> {
        Ok((*self.head.borrow()).unwrap_or(RecoveryJournalHead {
            sequence: 0,
            hash: recovery_genesis(scope),
        }))
    }

    fn safety_floors(&self, scope: &[u8; 48]) -> Result<SignedSafetyFloors, RecoveryError> {
        let statement = self
            .floors
            .borrow()
            .clone()
            .ok_or(RecoveryError::CustodyUnavailable)?;
        if &statement.scope != scope {
            return Err(RecoveryError::ScopeMismatch);
        }
        Ok(statement)
    }
}

impl CoverageCustodian for MemoryCoverageCustodian {
    fn attest_coverage(
        &self,
        statement: &CoverageStatement,
    ) -> Result<CustodyReceipt, RecoveryError> {
        if *self.fail_attestation.borrow() {
            return Err(RecoveryError::CustodyUnavailable);
        }
        let mut bytes = b"coverage-auth".to_vec();
        bytes.extend_from_slice(&statement.canonical_bytes());
        CustodyReceipt::new(sha384(&bytes).to_vec())
    }
}

struct MemoryStore {
    scope: [u8; 48],
    head: RecoveryJournalHead,
    entries: BTreeMap<u64, SealedJournalEntry>,
    snapshots: HashMap<[u8; 48], SealedSnapshot>,
    key_versions: BTreeMap<u64, WrappedRecoveryKey>,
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
        if entry.sequence == self.head.sequence
            && entry.entry_hash == self.head.hash
            && self.entries.get(&entry.sequence) == Some(entry)
        {
            return Ok(self.head);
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
        if snapshot.manifest.scope != self.scope
            || snapshot.manifest.sequence != self.head.sequence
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
        self.key_versions.insert(key.version, key.clone());
        Ok(())
    }

    fn begin_quarantine_restore(
        &mut self,
        _restore_id: &[u8],
        _snapshot_id: &[u8; 48],
    ) -> Result<u64, StorageFailure> {
        Ok(1)
    }

    fn mark_quarantine_restore_checked(
        &mut self,
        _ready: &crate::recovery::ReadyRestore,
    ) -> Result<(), StorageFailure> {
        Ok(())
    }
}

struct Fixture {
    scope: [u8; 48],
    keys: ScopedKeys,
    manifest_auth: TestManifestAuth,
    floor_auth: TestFloorAuth,
    coverage_auth: TestCoverageVerifier,
    separation: CustodyOperatorSeparation,
    store: MemoryStore,
    custodian: MemoryCoverageCustodian,
}

impl Fixture {
    fn new() -> Self {
        let scope = scope(1);
        Self {
            scope,
            keys: ScopedKeys::new(scope),
            manifest_auth: TestManifestAuth,
            floor_auth: TestFloorAuth,
            coverage_auth: TestCoverageVerifier,
            separation: separation(),
            store: MemoryStore::new(scope),
            custodian: MemoryCoverageCustodian::default(),
        }
    }

    fn set_floors(&self, revision: u64) {
        self.custodian.set_floors(self.scope, floors(revision));
    }

    fn entry(&self, sequence: u64, previous: [u8; 48], key_version: u64) -> SealedJournalEntry {
        SealedJournalEntry::seal(
            self.scope,
            sequence,
            previous,
            key_version,
            floors(sequence),
            format!("committed-{sequence}").as_bytes(),
            &self.keys,
        )
        .unwrap()
    }

    fn cover_entry(
        &mut self,
        entry: &SealedJournalEntry,
    ) -> Result<CustodyCoverageReceipt, CustodyCoverageError> {
        cover_journal_entry_before_ack(
            &mut self.store,
            &self.custodian,
            &self.floor_auth,
            &self.keys,
            &self.coverage_auth,
            &self.separation,
            entry,
        )
    }

    fn commit_one(&mut self) -> (SealedJournalEntry, CustodyCoverageReceipt) {
        self.set_floors(1);
        let entry = self.entry(1, recovery_genesis(&self.scope), 1);
        let coverage = self.cover_entry(&entry).expect("cover first entry");
        (entry, coverage)
    }
}
