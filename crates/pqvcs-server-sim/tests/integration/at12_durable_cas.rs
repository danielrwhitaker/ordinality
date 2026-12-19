use pqvcs_server_core::{
    BackendError, BackendErrorKind, CasError, CasLimits, CasNonce, CasStore, Digest48,
    ObjectHasher, StorageFailure, StorageFs, StoragePath,
};
use pqvcs_server_sim::{SimStorageFs, SimStorageOperation};

use crate::common::FoldHasher;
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
