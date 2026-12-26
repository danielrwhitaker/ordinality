use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::storage::{StorageFs, StoragePath};
use pqvcs_server_ops::cas::{CasError, CasLimits, CasNonce, CasStore, ObjectHasher};
use pqvcs_server_sim::{SimStorageFs, SimStorageOperation};

use pqvcs_server_sim_test_support::FoldHasher;
/// resistant and must never be used as production evidence.
fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn object_path(digest: Digest48) -> StoragePath {
    path(&format!("cas/{digest}"))
}

fn staging_path(nonce: CasNonce) -> StoragePath {
    path(&format!("cas/tmp-{}", nonce.hex()))
}

fn store(max_object_bytes: usize, read_chunk_bytes: usize) -> CasStore<SimStorageFs, FoldHasher> {
    CasStore::with_limits(
        SimStorageFs::new(),
        FoldHasher,
        CasLimits::new(max_object_bytes, read_chunk_bytes).expect("test cas limits"),
    )
}

fn injected_failure() -> StorageFailure {
    StorageFailure::Backend(BackendError::with_detail(
        BackendErrorKind::Unavailable,
        "at12 injected deterministic storage fault",
    ))
}

#[test]
fn at12_positive_put_publishes_verifies_syncs_parent_and_get_reverifies() {
    let mut store = store(1024, 3);
    let bytes = b"abcdef";
    let nonce = CasNonce::from_u64(1);
    let digest = FoldHasher.digest(bytes);
    let final_path = object_path(digest);

    let reference = store.put(bytes, nonce).expect("durable cas put");
    assert_eq!(reference.digest(), digest);
    assert_eq!(reference.len(), bytes.len() as u64);
    assert_eq!(reference.path(), &final_path);
    assert_eq!(
        reference.path().as_bytes(),
        format!("cas/{digest}").into_bytes()
    );
    assert_eq!(
        store.storage().file_bytes(&final_path),
        Some(bytes.as_slice())
    );
    assert_eq!(
        store.storage().file_bytes(&staging_path(nonce)),
        Some(bytes.as_slice())
    );
    assert!(store.storage().dir_was_synced(&path("cas")));

    let counts = store.storage().counts();
    assert_eq!(counts.create_exclusive, 1);
    assert_eq!(counts.publish, 1);
    assert_eq!(counts.sync_dir, 1);
    assert_eq!(counts.read_at, 3);

    assert_eq!(store.get(digest).expect("verified get"), bytes.as_slice());
    assert_eq!(store.storage().counts().read_at, 6);
}

#[test]
fn at12_positive_dedup_reverifies_winner_and_syncs_parent_again() {
    let mut store = store(1024, 4);
    let bytes = b"shared immutable bytes";
    let digest = FoldHasher.digest(bytes);

    let first = store.put(bytes, CasNonce::from_u64(11)).expect("first put");
    let second = store.put(bytes, CasNonce::from_u64(12)).expect("dedup put");
    assert_eq!(first, second);
    assert_eq!(
        store.storage().file_bytes(&object_path(digest)),
        Some(bytes.as_slice())
    );
    assert!(store.storage().dir_was_synced(&path("cas")));

    let counts = store.storage().counts();
    assert_eq!(counts.create_exclusive, 2);
    assert_eq!(counts.publish, 2);
    assert_eq!(counts.sync_dir, 2);
    assert_eq!(counts.read_at, 12);
}

#[test]
fn at12_mutant_same_digest_different_winner_bytes_fail_closed() {
    let mut candidate = [0u8; 49];
    candidate[0] = 1;
    let mut different_winner = [0u8; 49];
    different_winner[48] = 1;
    let digest = FoldHasher.digest(&candidate);
    assert_eq!(
        digest,
        FoldHasher.digest(&different_winner),
        "this test-only fold collision is required for the mutant premise"
    );
    let final_path = object_path(digest);

    let mut sim = SimStorageFs::new();
    sim.create_exclusive(&final_path, &different_winner)
        .expect("seed colliding winner");
    let mut store = CasStore::with_limits(
        sim,
        FoldHasher,
        CasLimits::new(1024, 4).expect("test cas limits"),
    );

    assert_eq!(
        store.put(&candidate, CasNonce::from_u64(22)),
        Err(CasError::CorruptWinner),
        "a digest collision is not proof that a different winner is identical"
    );
    assert_eq!(
        store.storage().file_bytes(&final_path),
        Some(different_winner.as_slice())
    );
    assert!(!store.storage().dir_was_synced(&path("cas")));
}

#[test]
fn at12_mutant_corrupt_dedup_winner_fails_closed_and_is_not_replaced() {
    let bytes = b"good object bytes";
    let corrupt = b"corrupt winner bytes";
    let digest = FoldHasher.digest(bytes);
    let final_path = object_path(digest);
    let nonce = CasNonce::from_u64(21);

    let mut sim = SimStorageFs::new();
    sim.create_exclusive(&final_path, corrupt)
        .expect("seed corrupt winner");
    let mut store = CasStore::with_limits(
        sim,
        FoldHasher,
        CasLimits::new(1024, 4).expect("test cas limits"),
    );

    assert_eq!(
        store.put(bytes, nonce),
        Err(CasError::CorruptWinner),
        "exact error at the winner-verification position"
    );
    assert_eq!(
        store.storage().file_bytes(&final_path),
        Some(corrupt.as_slice()),
        "the rival winner must be left untouched"
    );
    assert_eq!(
        store.storage().file_bytes(&staging_path(nonce)),
        Some(bytes.as_slice()),
        "the loser's own temporary bytes remain unreferenced because storage has no delete"
    );
    assert!(!store.storage().dir_was_synced(&path("cas")));
}

#[test]
fn at12_mutant_get_rejects_present_bytes_whose_digest_does_not_match() {
    let requested = b"requested object";
    let corrupt = b"present but corrupt";
    let digest = FoldHasher.digest(requested);
    let final_path = object_path(digest);

    let mut sim = SimStorageFs::new();
    sim.create_exclusive(&final_path, corrupt)
        .expect("seed corrupt object");
    let mut store = CasStore::with_limits(
        sim,
        FoldHasher,
        CasLimits::new(1024, 4).expect("test cas limits"),
    );

    assert_eq!(store.get(digest), Err(CasError::CorruptWinner));
    assert_eq!(
        store.storage().file_bytes(&final_path),
        Some(corrupt.as_slice())
    );
    assert!(!store.storage().dir_was_synced(&path("cas")));
}

#[test]
fn at12_crash_after_staging_before_publish_retries_incomplete_publish_and_commits() {
    let mut store = store(1024, 4);
    let bytes = b"restart converges after staged write";
    let nonce = CasNonce::from_u64(31);
    let digest = FoldHasher.digest(bytes);
    let final_path = object_path(digest);
    let failure = injected_failure();
    store
        .storage_mut()
        .inject_failure(SimStorageOperation::Publish, failure);

    assert_eq!(
        store.put(bytes, nonce),
        Err(CasError::Storage(failure)),
        "exact error at the publish crash position"
    );
    assert_eq!(store.storage().file_bytes(&final_path), None);
    assert!(!store.storage().dir_was_synced(&path("cas")));

    store
        .storage_mut()
        .clear_failure(SimStorageOperation::Publish);
    let reference = store
        .put(bytes, nonce)
        .expect("exact retry resumes verified staged bytes and commits");
    assert_eq!(reference.digest(), digest);
    assert_eq!(
        store.storage().file_bytes(&final_path),
        Some(bytes.as_slice())
    );
    assert!(store.storage().dir_was_synced(&path("cas")));
}

#[test]
fn atc02_crash_after_publish_before_parent_sync_returns_no_reference_then_fresh_put_commits() {
    let mut store = store(1024, 4);
    let bytes = b"published but unconfirmed bytes";
    let first_nonce = CasNonce::from_u64(41);
    let restart_nonce = CasNonce::from_u64(42);
    let digest = FoldHasher.digest(bytes);
    let final_path = object_path(digest);
    let failure = injected_failure();
    store
        .storage_mut()
        .inject_failure(SimStorageOperation::SyncDir, failure);

    assert_eq!(
        store.put(bytes, first_nonce),
        Err(CasError::Storage(failure)),
        "exact error at the parent-sync crash position"
    );
    assert_eq!(
        store.storage().file_bytes(&final_path),
        Some(bytes.as_slice()),
        "the simulated crash is after publication"
    );
    assert!(
        !store.storage().dir_was_synced(&path("cas")),
        "no CasReference may be returned before this parent synchronization"
    );

    store
        .storage_mut()
        .clear_failure(SimStorageOperation::SyncDir);
    let reference = store
        .put(bytes, restart_nonce)
        .expect("fresh put verifies the published winner and converges to committed");
    assert_eq!(reference.digest(), digest);
    assert_eq!(reference.path(), &final_path);
    assert!(store.storage().dir_was_synced(&path("cas")));
}

#[test]
fn at12_positive_empty_object_is_verified_and_committed() {
    let mut store = store(1024, 3);
    let bytes = b"";
    let digest = FoldHasher.digest(bytes);

    let reference = store
        .put(bytes, CasNonce::from_u64(71))
        .expect("empty object put");
    assert_eq!(reference.len(), 0);
    assert!(reference.is_empty());
    assert_eq!(reference.digest(), digest);
    assert_eq!(
        store.get(digest).expect("empty object get"),
        bytes.as_slice()
    );
    assert!(store.storage().dir_was_synced(&path("cas")));
}

#[test]
fn at12_positive_exact_object_bound_is_accepted() {
    let mut store = store(4, 2);
    let bytes = b"1234";
    let reference = store
        .put(bytes, CasNonce::from_u64(81))
        .expect("exact bound is inside the limit");
    assert_eq!(reference.len(), bytes.len() as u64);
    assert_eq!(
        store
            .get(FoldHasher.digest(bytes))
            .expect("exact bound get"),
        bytes.as_slice()
    );
}

#[test]
fn at12_mutant_missing_get_is_not_reclassified_as_corruption_or_success() {
    let mut store = store(1024, 4);
    let digest = FoldHasher.digest(b"missing object");
    assert_eq!(
        store.get(digest),
        Err(CasError::Storage(StorageFailure::NotFound)),
        "exact error at the initial winner-read position"
    );
    assert!(!store.storage().dir_was_synced(&path("cas")));
}

#[test]
fn at12_mutant_oversize_put_is_refused_before_storage_dispatch_and_state_is_unchanged() {
    let mut store = store(4, 2);
    let digest_path_count = store.storage().counts();
    assert_eq!(digest_path_count.create_exclusive, 0);

    assert_eq!(
        store.put(b"12345", CasNonce::from_u64(51)),
        Err(CasError::BoundsExceeded)
    );
    let counts = store.storage().counts();
    assert_eq!(counts.create_exclusive, 0);
    assert_eq!(counts.publish, 0);
    assert_eq!(counts.read_at, 0);
    assert_eq!(counts.sync_dir, 0);
    assert!(!store.storage().dir_was_synced(&path("cas")));
}

#[test]
fn at12_mutant_nonce_reuse_with_different_bytes_conflicts_without_changing_durable_state() {
    let mut store = store(1024, 4);
    let first = b"first staged object";
    let second = b"second object must not reuse nonce";
    let nonce = CasNonce::from_u64(61);
    let first_digest = FoldHasher.digest(first);
    let second_digest = FoldHasher.digest(second);
    let first_reference = store.put(first, nonce).expect("first put");

    assert_eq!(first_reference.digest(), first_digest);
    assert_eq!(
        store.put(second, nonce),
        Err(CasError::StagingConflict),
        "exact error at the staged-temp verification position"
    );
    assert_eq!(
        store.storage().file_bytes(&staging_path(nonce)),
        Some(first.as_slice())
    );
    assert_eq!(
        store.storage().file_bytes(&object_path(first_digest)),
        Some(first.as_slice())
    );
    assert_eq!(
        store.storage().file_bytes(&object_path(second_digest)),
        None
    );
}

#[test]
fn at12_put_hashes_once_on_normal_write_and_exact_staging_retry_while_get_verifies_digest() {
    use std::cell::Cell;

    struct CountingHasher {
        calls: Cell<usize>,
    }

    impl CountingHasher {
        fn new() -> Self {
            Self {
                calls: Cell::new(0),
            }
        }

        fn reset(&self) {
            self.calls.set(0);
        }

        fn count(&self) -> usize {
            self.calls.get()
        }
    }

    impl ObjectHasher for CountingHasher {
        fn digest(&self, bytes: &[u8]) -> Digest48 {
            self.calls.set(self.calls.get() + 1);
            FoldHasher.digest(bytes)
        }
    }

    // 1. Normal put hashes exactly once.
    let mut store = CasStore::new(SimStorageFs::new(), CountingHasher::new());
    let bytes = b"single-hash-payload";
    let nonce = CasNonce::from_u64(71);
    let reference = store.put(bytes, nonce).expect("normal put");
    assert_eq!(store.hasher().count(), 1);

    // 2. Exact staging retry after publish failure hashes exactly once on the retry.
    let retry_bytes = b"exact-staging-retry-payload";
    let retry_nonce = CasNonce::from_u64(72);
    store
        .storage_mut()
        .inject_failure(SimStorageOperation::Publish, injected_failure());
    store.hasher().reset();
    assert_eq!(
        store.put(retry_bytes, retry_nonce),
        Err(CasError::Storage(injected_failure()))
    );
    assert_eq!(store.hasher().count(), 1);

    store
        .storage_mut()
        .clear_failure(SimStorageOperation::Publish);
    store.hasher().reset();
    let retry_ref = store
        .put(retry_bytes, retry_nonce)
        .expect("exact staging retry succeeds");
    assert_eq!(store.hasher().count(), 1);
    assert_eq!(
        store.storage().file_bytes(retry_ref.path()),
        Some(retry_bytes.as_slice())
    );

    // 3. CasStore::get still hashes and rejects corrupt bytes with CorruptWinner.
    let corrupt_target = b"target-for-corrupt-get";
    let target_digest = FoldHasher.digest(corrupt_target);
    let mut corrupt_sim = SimStorageFs::new();
    corrupt_sim
        .create_exclusive(&object_path(target_digest), b"corrupted-on-disk")
        .expect("seed corrupt object");
    let mut corrupt_store = CasStore::new(corrupt_sim, CountingHasher::new());
    assert_eq!(
        corrupt_store.get(target_digest),
        Err(CasError::CorruptWinner)
    );
    assert_eq!(corrupt_store.hasher().count(), 1);
    assert_eq!(store.get(reference.digest()).expect("valid get"), bytes);
}

#[test]
fn at12_default_cas_rereads_large_objects_in_at_most_two_calls_and_clamps_to_small_adapters() {
    use pqvcs_server_foundation::storage::{
        BoundedStorageFs, StorageBounds, DEFAULT_MAX_OBJECT_BYTES, MAX_STORAGE_PATH_BYTES,
    };

    use pqvcs_server_sim_test_support::prepare::Sha384;

    // 4 MiB and 16 MiB objects with default CasStore limits use at most 2 read_at calls per reread.
    let mut wide_store = CasStore::new(SimStorageFs::new(), Sha384);

    {
        let payload_4m = vec![0x42u8; 4 * 1024 * 1024];
        let ref_4m = wide_store
            .put(&payload_4m, CasNonce::from_u64(81))
            .expect("put 4 MiB");
        let after_put_4m = wide_store.storage().counts().read_at;
        assert!(
            after_put_4m <= 2,
            "4 MiB CasStore::put reread expected <= 2 read_at calls, got {after_put_4m}"
        );
        let got_4m = wide_store.get(ref_4m.digest()).expect("get 4 MiB");
        assert_eq!(got_4m.len(), payload_4m.len());
        let get_4m_reads = wide_store.storage().counts().read_at - after_put_4m;
        assert!(
            get_4m_reads <= 2,
            "4 MiB CasStore::get expected <= 2 read_at calls, got {get_4m_reads}"
        );
    }

    let payload_16m = vec![0x24u8; 16 * 1024 * 1024];
    let before_put_16m = wide_store.storage().counts().read_at;
    let ref_16m = wide_store
        .put(&payload_16m, CasNonce::from_u64(82))
        .expect("put 16 MiB");
    let put_16m_reads = wide_store.storage().counts().read_at - before_put_16m;
    assert!(
        put_16m_reads <= 2,
        "16 MiB CasStore::put reread expected <= 2 read_at calls, got {put_16m_reads}"
    );
    let got_16m = wide_store.get(ref_16m.digest()).expect("get 16 MiB");
    assert_eq!(got_16m.len(), payload_16m.len());
    let get_16m_reads = wide_store.storage().counts().read_at - before_put_16m - put_16m_reads;
    assert!(
        get_16m_reads <= 2,
        "16 MiB CasStore::get expected <= 2 read_at calls, got {get_16m_reads}"
    );

    // Small-read adapter (64-byte max_read_bytes) still succeeds with default 16 MiB CasLimits.
    let small_bounds =
        StorageBounds::new(64, DEFAULT_MAX_OBJECT_BYTES, MAX_STORAGE_PATH_BYTES).unwrap();
    let bounded = BoundedStorageFs::new(SimStorageFs::new(), small_bounds);
    let mut small_store = CasStore::new(bounded, Sha384);
    let small_payload = vec![0x77u8; 300];
    let small_ref = small_store
        .put(&small_payload, CasNonce::from_u64(83))
        .expect("small-read adapter put");
    assert_eq!(
        small_store.get(small_ref.digest()).expect("small-read get"),
        small_payload
    );
}

#[test]
fn at12_corrupt_winner_and_staging_conflict_longer_than_bytes_still_fail_closed() {
    // 1. Corrupt winner longer than `bytes` by 1 byte on CasStore::put -> CorruptWinner.
    let payload = b"expected-cas-payload";
    let digest = FoldHasher.digest(payload);
    let mut longer_one = payload.to_vec();
    longer_one.push(b'!');
    let mut sim = SimStorageFs::new();
    sim.create_exclusive(&object_path(digest), &longer_one)
        .expect("seed 1-byte-longer corrupt winner");
    let mut store = CasStore::new(sim, FoldHasher);
    assert_eq!(
        store.put(payload, CasNonce::from_u64(91)),
        Err(CasError::CorruptWinner)
    );
    assert_eq!(
        store.storage().file_bytes(&object_path(digest)),
        Some(longer_one.as_slice())
    );

    // 2. Corrupt winner much longer than `bytes` (multi-chunk) on CasStore::put -> CorruptWinner.
    let mut much_longer = payload.to_vec();
    much_longer.extend_from_slice(&[0xEEu8; 256]);
    let mut sim_long = SimStorageFs::new();
    sim_long
        .create_exclusive(&object_path(digest), &much_longer)
        .expect("seed multi-chunk longer corrupt winner");
    let mut store_long = CasStore::new(sim_long, FoldHasher);
    assert_eq!(
        store_long.put(payload, CasNonce::from_u64(92)),
        Err(CasError::CorruptWinner)
    );

    // 3. Empty `bytes` with a 1-byte corrupt winner -> CorruptWinner.
    let empty_digest = FoldHasher.digest(b"");
    let mut sim_empty = SimStorageFs::new();
    sim_empty
        .create_exclusive(&object_path(empty_digest), b"x")
        .expect("seed non-empty winner for empty payload");
    let mut store_empty = CasStore::new(sim_empty, FoldHasher);
    assert_eq!(
        store_empty.put(b"", CasNonce::from_u64(93)),
        Err(CasError::CorruptWinner)
    );

    // 4. Pre-existing staged object longer than `bytes` on ensure_staged -> StagingConflict.
    let conflict_nonce = CasNonce::from_u64(94);
    let mut sim_staged = SimStorageFs::new();
    sim_staged
        .create_exclusive(&staging_path(conflict_nonce), &longer_one)
        .expect("seed longer staged artifact");
    let mut store_staged = CasStore::new(sim_staged, FoldHasher);
    assert_eq!(
        store_staged.put(payload, conflict_nonce),
        Err(CasError::StagingConflict)
    );
    assert_eq!(
        store_staged.storage().file_bytes(&object_path(digest)),
        None
    );
}

#[test]
fn at12_small_cas_reads_complete_in_one_call_with_bounded_buffer() {
    use pqvcs_server_foundation::storage::{
        CreateExclusiveOutcome, PublishMode, PublishReceipt, StorageObjectMetadata,
    };

    struct RecordingStorage {
        inner: SimStorageFs,
        read_buf_lens: Vec<usize>,
    }

    impl StorageFs for RecordingStorage {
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
            self.read_buf_lens.push(buf.len());
            self.inner.read_at(path, offset, buf)
        }
        fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
            self.inner.stat(path)
        }
        fn create_exclusive(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            self.inner.create_exclusive(path, bytes)
        }
        fn create_exclusive_batch(
            &mut self,
            items: &[(&StoragePath, &[u8])],
        ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
            self.inner.create_exclusive_batch(items)
        }
        fn publish(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
            mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            self.inner.publish(path, bytes, mode)
        }
        fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
            self.inner.sync_dir(path)
        }
    }

    let storage = RecordingStorage {
        inner: SimStorageFs::new(),
        read_buf_lens: Vec::new(),
    };
    let mut store = CasStore::new(storage, FoldHasher);
    let payload = b"small-cas-object-under-64k";
    let reference = store
        .put(payload, CasNonce::from_u64(95))
        .expect("put small payload");
    assert_eq!(store.storage().read_buf_lens, vec![payload.len() + 1]);

    store.storage_mut().read_buf_lens.clear();
    let got = store.get(reference.digest()).expect("get small payload");
    assert_eq!(got, payload);
    assert_eq!(store.storage().read_buf_lens, vec![64 * 1024]);
}
