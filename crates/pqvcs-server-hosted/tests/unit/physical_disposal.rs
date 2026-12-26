use std::collections::BTreeMap;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{put_id, HashAlg, TypedId};
use pqvcs_server_foundation::storage::{
    FenceToken, PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_hosted::physical_disposal::{
    validate_journal, CopyAcknowledgementSigner, CopyDisposalRequest, DisposalRecord,
    ObjectFenceHold, PhysicalDisposalError, PhysicalDisposalFs, PhysicalDisposalStore,
    BASE_OUTCOME_FACTS, KIND_INTENT, KIND_OUTCOME, MAX_COPY_ACK_BYTES, OUTCOME_ERROR,
    OUTCOME_INTENT,
};
use pqvcs_server_hosted::tombstones::{SyncedTombstone, TombstoneReplayPins, TombstoneStore};
use pqvcs_server_proofs::proof_preimage::NativeHasher;
use pqvcs_wire_test_support::rec_codec as e;

fn typed(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn intent(payload_fill: u8, witness_entry_index: u64, attempt: u64) -> DisposalRecord {
    DisposalRecord {
        kind: KIND_INTENT,
        original: typed(0x06),
        original_seq: 42,
        intent_payload: typed(payload_fill),
        witness_entry_index,
        generation: 9,
        copy_id: [0x10; 16],
        ack_key: [0x20; 48],
        copy_generation: 1,
        copy_fence: 1,
        hold_digest: vec![0x55; 48],
        outcome: OUTCOME_INTENT,
        ack: Vec::new(),
        attempt,
        copy_path: b"region/copy-10.bin".to_vec(),
        status_fact_flags: 0,
    }
}

fn error_outcome(intent: &DisposalRecord) -> DisposalRecord {
    let mut outcome = intent.clone();
    outcome.kind = KIND_OUTCOME;
    outcome.outcome = OUTCOME_ERROR;
    outcome.ack = b"ack".to_vec();
    outcome.status_fact_flags = BASE_OUTCOME_FACTS;
    outcome
}

#[test]
fn replay_rejects_nonforward_supersession() {
    let error = validate_journal(vec![intent(0x12, 3, 1), intent(0x11, 1, 2)])
        .expect_err("older witness must not supersede a newer open intent");
    assert_eq!(
        error,
        PhysicalDisposalError::Corrupt("nonforward supersession")
    );
}

#[test]
fn replay_rejects_witness_regression_after_closed_attempt() {
    let newer = intent(0x12, 3, 1);
    let error = validate_journal(vec![
        newer.clone(),
        error_outcome(&newer),
        intent(0x11, 1, 2),
    ])
    .expect_err("an older witness must not restart a closed newer attempt");
    assert_eq!(
        error,
        PhysicalDisposalError::Corrupt("nonforward supersession")
    );
}

#[test]
fn replay_accepts_exact_retry_witness_and_forward_supersession() {
    let first = intent(0x11, 1, 1);
    validate_journal(vec![
        first.clone(),
        error_outcome(&first),
        intent(0x11, 1, 2),
    ])
    .expect("exact witness retry remains valid");
    validate_journal(vec![intent(0x11, 1, 1), intent(0x12, 3, 2)])
        .expect("forward witness supersession remains valid");
}

#[derive(Debug)]
struct TestHasher;

impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        let mut out = vec![0u8; alg.width()];
        for (index, byte) in bytes.iter().enumerate() {
            let slot = index % alg.width();
            out[slot] ^= byte.rotate_left((index % 8) as u32);
        }
        for (index, byte) in out.iter_mut().enumerate() {
            *byte ^= (index as u8).wrapping_mul(19).wrapping_add(7);
        }
        Some(out)
    }
}

#[derive(Debug, Clone)]
struct MemoryEntry {
    bytes: Vec<u8>,
    generation: u64,
    fence: FenceToken,
}

#[derive(Debug, Clone)]
struct MemoryDisposalFs {
    files: BTreeMap<StoragePath, MemoryEntry>,
    max_object_bytes: usize,
    next_generation: u64,
    next_fence: u64,
    fail_sync_dir_once: Option<StoragePath>,
}

impl MemoryDisposalFs {
    fn new(max_object_bytes: usize) -> Self {
        Self {
            files: BTreeMap::new(),
            max_object_bytes,
            next_generation: 1,
            next_fence: 1,
            fail_sync_dir_once: None,
        }
    }

    fn alloc_receipt(&mut self) -> PublishReceipt {
        let generation = self.next_generation;
        let fence = FenceToken::new(self.next_fence);
        self.next_generation += 1;
        self.next_fence += 1;
        PublishReceipt { generation, fence }
    }

    fn file_len(&self, path: &StoragePath) -> Option<usize> {
        self.files.get(path).map(|entry| entry.bytes.len())
    }
}

impl StorageFs for MemoryDisposalFs {
    fn max_read_bytes(&self) -> usize {
        65_536
    }

    fn max_object_bytes(&self) -> usize {
        self.max_object_bytes
    }

    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let entry = self.files.get(path).ok_or(StorageFailure::NotFound)?;
        let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if start >= entry.bytes.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let available = &entry.bytes[start..];
        let count = available.len().min(buf.len());
        buf[..count].copy_from_slice(&available[..count]);
        Ok(count)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let entry = self.files.get(path).ok_or(StorageFailure::NotFound)?;
        Ok(StorageObjectMetadata {
            generation: entry.generation,
            fence: entry.fence,
        })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.publish(path, bytes, PublishMode::NoReplace)?;
        Ok(())
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        if bytes.len() > self.max_object_bytes {
            return Err(StorageFailure::BoundsExceeded);
        }
        match mode {
            PublishMode::NoReplace => {
                if self.files.contains_key(path) {
                    return Err(StorageFailure::AlreadyExists);
                }
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let current = self.files.get(path).ok_or(StorageFailure::NotFound)?;
                if current.generation != generation || current.fence != fence {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: current.fence.get(),
                    });
                }
            }
        }
        let receipt = self.alloc_receipt();
        self.files.insert(
            path.clone(),
            MemoryEntry {
                bytes: bytes.to_vec(),
                generation: receipt.generation,
                fence: receipt.fence,
            },
        );
        Ok(receipt)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        if self.fail_sync_dir_once.as_ref() == Some(path) {
            self.fail_sync_dir_once = None;
            return Err(StorageFailure::Timeout);
        }
        Ok(())
    }
}

impl PhysicalDisposalFs for MemoryDisposalFs {
    fn unlink_expected(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        let current = self.files.get(path).ok_or(StorageFailure::NotFound)?;
        if current.generation != generation || current.fence != fence {
            return Err(StorageFailure::FenceMismatch {
                expected: fence.get(),
                actual: current.fence.get(),
            });
        }
        self.files.remove(path);
        Ok(())
    }
}

#[derive(Debug)]
struct MaxAckSigner;

impl CopyAcknowledgementSigner for MaxAckSigner {
    fn sign_copy_ack(&self, _input: &[u8], _ack_key: &[u8; 48]) -> Option<Vec<u8>> {
        Some(vec![0x42; MAX_COPY_ACK_BYTES])
    }
}

fn phase2_witness_for_alg(alg: HashAlg) -> SyncedTombstone {
    let hasher = TestHasher;
    let object_id = TypedId {
        alg,
        digest: vec![0x06; alg.width()],
    };
    let mut encoded_id = Vec::new();
    put_id(&mut encoded_id, &object_id).expect("encode typed id");
    let make_payload = |phase: u64, prev: &[u8], auth: &[u8], cut: u64, outcome: u64| {
        let row = [e::d(0x10), e::k(0x10), e::u(outcome), e::b(b"")].concat();
        [
            pqvcs_server_ops::redaction::TAG.to_vec(),
            e::sh_strict(),
            e::ctx(3),
            encoded_id.clone(),
            e::u(42),
            e::u(9),
            e::u(phase),
            e::u(0),
            e::b(b"eu-west-1"),
            e::b(prev),
            e::b(auth),
            e::u(cut),
            e::list(&[row]),
        ]
        .concat()
    };

    let tombstone_path = StoragePath::parse(b"authority/tombstone.log").expect("tombstone path");
    let mut store = TombstoneStore::new(MemoryDisposalFs::new(64 * 1024), tombstone_path, alg)
        .expect("tombstone store");
    let empty = store.initialize(&hasher).expect("init tombstone");
    let pins = |tip| TombstoneReplayPins {
        domain: [1; 16],
        journal: [2; 16],
        region: b"eu-west-1".to_vec(),
        native_hash: alg,
        tip,
    };
    let first = make_payload(1, b"", b"", 10, 0);
    let first_report = store
        .append(&pins(empty), &first, &hasher)
        .expect("append phase 1");
    let first_digest = hasher.hash(alg, &first).expect("hash phase 1");
    let second = make_payload(2, &first_digest, &first_digest, 11, 1);
    store
        .append(&pins(first_report.pin), &second, &hasher)
        .expect("append phase 2")
        .synced
}

#[test]
fn max_outcome_frame_len_matches_worst_case_encoded_frame_across_paths_and_algs() {
    let journal_path = StoragePath::parse(b"authority/disposal/journal.log").expect("journal path");
    let copy_paths: &[&[u8]] = &[
        b"a/b",
        b"region/copy-10.bin",
        b"region/deep/nested/copy-with-a-very-long-name-0123456789abcdef.bin",
    ];
    for alg in [HashAlg::Sha384, HashAlg::Sha512] {
        let witness = phase2_witness_for_alg(alg);
        for raw_copy_path in copy_paths {
            let copy_path = StoragePath::parse(raw_copy_path).expect("copy path");
            let run_sync_pending_recovery = |max_object_bytes: usize| {
                let mut fs = MemoryDisposalFs::new(max_object_bytes);
                fs.create_exclusive(&copy_path, b"copy bytes")
                    .expect("seed copy");
                let copy_meta = fs.stat(&copy_path).expect("copy metadata");
                fs.fail_sync_dir_once = Some(copy_path.parent());
                let mut store =
                    PhysicalDisposalStore::new(fs, journal_path.clone()).expect("disposal store");
                let make_request = || CopyDisposalRequest {
                    intent: &witness,
                    copy_index: 0,
                    copy_path: copy_path.clone(),
                    hold: ObjectFenceHold::new(copy_meta, false, vec![0x66; 64], true),
                };
                let first = store.dispose_copy(make_request(), &MaxAckSigner);
                if matches!(
                    first,
                    Err(PhysicalDisposalError::Storage(StorageFailure::Timeout))
                ) {
                    let second = store.dispose_copy(make_request(), &MaxAckSigner);
                    (second, store)
                } else {
                    (first, store)
                }
            };

            let (unbounded_result, unbounded_store) = run_sync_pending_recovery(64 * 1024);
            unbounded_result.expect("unbounded worst-case disposal succeeds");
            let exact_journal_len = unbounded_store
                .storage()
                .file_len(&journal_path)
                .expect("journal written");

            let (exact_result, exact_store) = run_sync_pending_recovery(exact_journal_len);
            exact_result.expect("disposal must succeed at exact reserved journal bound");
            assert_eq!(
                exact_store.storage().file_len(&journal_path),
                Some(exact_journal_len)
            );

            let (tight_result, mut tight_store) = run_sync_pending_recovery(exact_journal_len - 1);
            assert_eq!(
                tight_result
                    .expect_err("one byte below worst-case bound must reject before unlink"),
                PhysicalDisposalError::Storage(StorageFailure::BoundsExceeded)
            );
            assert_eq!(
                tight_store
                    .replay()
                    .expect("replay rejected journal")
                    .record_count(),
                1
            );
            assert!(
                tight_store.storage().file_len(&copy_path).is_some(),
                "copy must remain intact when reservation fails"
            );
        }
    }
}
