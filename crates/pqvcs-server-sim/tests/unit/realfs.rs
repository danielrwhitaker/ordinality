use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::storage::{
    CreateExclusiveOutcome, FenceToken, PublishMode, PublishReceipt, StorageFs,
    StorageObjectMetadata, StoragePath,
};
use pqvcs_server_ops::cas::{CasNonce, CasStore, ObjectHasher};
use pqvcs_server_proofs::floor_custody::FloorStorageFs;
use pqvcs_server_sim::realfs::{RealFs, RealFsArtifactScan};

const MAGIC: &[u8; 8] = b"ORFobj1\0";
const HEADER_LEN: usize = 32;

fn encode_object(
    generation: u64,
    fence: FenceToken,
    payload: &[u8],
) -> Result<Vec<u8>, StorageFailure> {
    let payload_len = u64::try_from(payload.len()).map_err(|_| StorageFailure::BoundsExceeded)?;
    let mut out = Vec::with_capacity(HEADER_LEN.saturating_add(payload.len()));
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&fence.get().to_be_bytes());
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

struct TempRoot {
    _dir: pqvcs_server_sim_test_support::RealOsTestDir,
    path: PathBuf,
}

impl TempRoot {
    fn new(label: &str) -> Self {
        let dir = pqvcs_server_sim_test_support::RealOsTestDir::new("pqvcs-realfs-unit", label);
        let path = dir.path().to_path_buf();
        Self { _dir: dir, path }
    }
}

#[test]
fn realfs_header_validation_and_seek_read_at() {
    let root = TempRoot::new("read-at");
    let mut storage = RealFs::new(root.path.clone());
    let path = StoragePath::parse(b"dir/object").expect("valid path");
    let payload = b"0123456789abcdef";
    storage
        .create_exclusive(&path, payload)
        .expect("create object");

    let meta = storage.stat(&path).expect("stat object");
    assert_eq!(meta.generation, 0);
    assert_eq!(meta.fence, FenceToken::new(0));
    assert_eq!(
        storage.object_metadata(&path).expect("floor metadata"),
        (0, FenceToken::new(0))
    );

    let mut chunk = [0u8; 6];
    assert_eq!(storage.read_at(&path, 0, &mut chunk).expect("chunk 0"), 6);
    assert_eq!(&chunk, b"012345");
    assert_eq!(storage.read_at(&path, 6, &mut chunk).expect("chunk 1"), 6);
    assert_eq!(&chunk, b"6789ab");
    assert_eq!(storage.read_at(&path, 12, &mut chunk).expect("chunk 2"), 4);
    assert_eq!(&chunk[..4], b"cdef");
    assert_eq!(storage.read_at(&path, 16, &mut chunk).expect("eof"), 0);
    assert_eq!(storage.read_at(&path, 4, &mut []).expect("empty buf"), 0);
    assert_eq!(
        storage.read_at(&path, 17, &mut chunk),
        Err(StorageFailure::OutOfRange)
    );
    assert_eq!(
        storage.read_at(&StoragePath::root(), 0, &mut chunk),
        Err(StorageFailure::InvalidPath)
    );
    assert_eq!(
        storage.stat(&StoragePath::root()),
        Err(StorageFailure::InvalidPath)
    );
    assert_eq!(
        storage.object_metadata(&StoragePath::root()),
        Err(StorageFailure::InvalidPath)
    );
}

#[test]
fn realfs_rejects_corrupt_truncated_and_oversized_objects() {
    let root = TempRoot::new("corrupt");
    let mut storage = RealFs::new(root.path.clone());
    let path = StoragePath::parse(b"obj").expect("valid path");
    let host = root.path.join("obj");
    let mut buf = [0u8; 16];

    // Truncated header (< 32 bytes)
    fs::write(&host, b"ORFobj1\0short").expect("write short");
    assert_eq!(storage.stat(&path), Err(StorageFailure::Corrupted));
    assert_eq!(
        storage.object_metadata(&path),
        Err(StorageFailure::Corrupted)
    );
    assert_eq!(
        storage.read_at(&path, 0, &mut buf),
        Err(StorageFailure::Corrupted)
    );

    // Bad magic with valid length
    let mut bad_magic = encode_object(1, FenceToken::new(1), b"hello").expect("encode");
    bad_magic[0] = b'X';
    fs::write(&host, &bad_magic).expect("write bad magic");
    assert_eq!(storage.stat(&path), Err(StorageFailure::Corrupted));
    assert_eq!(
        storage.object_metadata(&path),
        Err(StorageFailure::Corrupted)
    );
    assert_eq!(
        storage.read_at(&path, 0, &mut buf),
        Err(StorageFailure::Corrupted)
    );

    // Truncated payload
    let mut truncated = encode_object(1, FenceToken::new(1), b"hello").expect("encode");
    truncated.pop();
    fs::write(&host, &truncated).expect("write truncated");
    assert_eq!(storage.stat(&path), Err(StorageFailure::Corrupted));
    assert_eq!(
        storage.object_metadata(&path),
        Err(StorageFailure::Corrupted)
    );
    assert_eq!(
        storage.read_at(&path, 0, &mut buf),
        Err(StorageFailure::Corrupted)
    );

    // Oversized payload
    let mut oversized = encode_object(1, FenceToken::new(1), b"hello").expect("encode");
    oversized.push(0xff);
    fs::write(&host, &oversized).expect("write oversized");
    assert_eq!(storage.stat(&path), Err(StorageFailure::Corrupted));
    assert_eq!(
        storage.object_metadata(&path),
        Err(StorageFailure::Corrupted)
    );
    assert_eq!(
        storage.read_at(&path, 0, &mut buf),
        Err(StorageFailure::Corrupted)
    );
}

#[test]
fn realfs_create_exclusive_batch_preserves_durability_and_scan_invariants() {
    let root = TempRoot::new("batch");
    let mut storage = RealFs::new(root.path.clone());
    let p0 = StoragePath::parse(b"objects/a").expect("valid path");
    let p1 = StoragePath::parse(b"objects/b").expect("valid path");
    let p2 = StoragePath::parse(b"objects/c").expect("valid path");

    // Empty batch leaves root untouched.
    assert_eq!(storage.create_exclusive_batch(&[]), Ok(Vec::new()));
    assert_eq!(
        RealFs::scan_readonly(&root.path).expect("scan empty"),
        RealFsArtifactScan::default()
    );

    // Root path rejected before creating any object.
    let root_path = StoragePath::root();
    assert_eq!(
        storage.create_exclusive_batch(&[(&p0, b"alpha"), (&root_path, b"bad")]),
        Err(StorageFailure::InvalidPath)
    );
    assert_eq!(
        RealFs::scan_readonly(&root.path).expect("scan after invalid"),
        RealFsArtifactScan::default()
    );

    // Batch creates multiple objects atomically under one lock pass.
    let outcomes = storage
        .create_exclusive_batch(&[(&p0, b"alpha"), (&p1, b"beta")])
        .expect("initial batch");
    assert_eq!(
        outcomes,
        vec![
            CreateExclusiveOutcome::Created,
            CreateExclusiveOutcome::Created
        ]
    );
    let expected_bytes = (HEADER_LEN + 5 + HEADER_LEN + 4) as u64;
    assert_eq!(storage.bytes_written(), expected_bytes);
    assert_eq!(
        RealFs::scan_readonly(&root.path).expect("scan after initial batch"),
        RealFsArtifactScan {
            temporary_files: 0,
            lock_directories: 0,
            logical_objects: 2,
            corrupt_objects: 0,
            unexpected_entries: 0,
        }
    );

    // Mixed batch with existing object, new object, and duplicate path in same batch.
    let mixed = storage
        .create_exclusive_batch(&[
            (&p0, b"different-alpha"),
            (&p2, b"gamma"),
            (&p2, b"gamma-dup"),
        ])
        .expect("mixed batch");
    assert_eq!(
        mixed,
        vec![
            CreateExclusiveOutcome::AlreadyExists,
            CreateExclusiveOutcome::Created,
            CreateExclusiveOutcome::AlreadyExists,
        ]
    );
    assert_eq!(
        RealFs::scan_readonly(&root.path).expect("scan after mixed batch"),
        RealFsArtifactScan {
            temporary_files: 0,
            lock_directories: 0,
            logical_objects: 3,
            corrupt_objects: 0,
            unexpected_entries: 0,
        }
    );

    // Existing object bytes were not overwritten.
    let mut buf = [0u8; 16];
    let n0 = storage.read_at(&p0, 0, &mut buf).expect("read p0");
    assert_eq!(&buf[..n0], b"alpha");
    let n2 = storage.read_at(&p2, 0, &mut buf).expect("read p2");
    assert_eq!(&buf[..n2], b"gamma");
}

#[test]
fn realfs_cas_large_reread_uses_at_most_two_read_at_calls() {
    struct TestHasher;
    impl ObjectHasher for TestHasher {
        fn digest(&self, bytes: &[u8]) -> Digest48 {
            let mut out = [0u8; 48];
            for (i, b) in bytes.iter().enumerate() {
                out[i % 48] ^= b.wrapping_add((i % 251) as u8);
            }
            Digest48::from_array(out)
        }
    }

    struct CountingRealFs {
        inner: RealFs,
        read_calls: BTreeMap<StoragePath, usize>,
    }

    impl StorageFs for CountingRealFs {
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
            *self.read_calls.entry(path.clone()).or_default() += 1;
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

    let root = TempRoot::new("wide-reread");
    let storage = CountingRealFs {
        inner: RealFs::new(root.path.clone()),
        read_calls: BTreeMap::new(),
    };
    let mut store = CasStore::new(storage, TestHasher);
    let payload_4m = vec![0xABu8; 4 * 1024 * 1024];
    let reference = store
        .put(&payload_4m, CasNonce::from_u64(1))
        .expect("put 4 MiB on RealFs");
    let reads = store
        .storage()
        .read_calls
        .get(reference.path())
        .copied()
        .unwrap_or(0);
    assert!(
        reads <= 2,
        "4 MiB RealFs reread should issue at most 2 read_at calls, got {reads}"
    );
    let scan = RealFs::scan_readonly(&root.path).expect("scan readonly");
    assert_eq!(scan.temporary_files, 0);
    assert_eq!(scan.lock_directories, 0);
    assert_eq!(scan.corrupt_objects, 0);
    assert_eq!(scan.unexpected_entries, 0);
    assert_eq!(scan.logical_objects, 2);
}
