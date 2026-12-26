use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::{FsStore, MemoryStore, ObjectStore};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::object::{Blob, Chunk};
use pqvcs_kernel::store::{try_map_parallel, BatchWorkerPool, PreparedObject};
use pqvcs_kernel_test_support::unit_test_dir::TestDir;

fn random_id(alg: HashAlgorithm) -> ObjectId {
    let mut d = vec![0u8; alg.len()];
    aws_lc_rs::rand::fill(&mut d).unwrap();
    ObjectId::from_digest(alg, &d).unwrap()
}

fn each_backend(test: impl Fn(&dyn ObjectStore, HashAlgorithm)) {
    for alg in HashAlgorithm::ALL {
        test(&MemoryStore::new(alg), alg);
        let dir = TestDir::new("store");
        test(&FsStore::new(dir.path(), alg), alg);
    }
}

#[test]
fn random_absent_id_is_not_found() {
    each_backend(|store, alg| {
        let id = random_id(alg);
        assert!(matches!(store.get(&id), Err(KernelError::NotFound(ref i)) if *i == id));
        assert!(!store.contains(&id).unwrap());
    });
}

#[test]
fn put_get_and_put_again() {
    each_backend(|store, alg| {
        let blob = Blob {
            content: b"hello".to_vec(),
        }
        .encode()
        .unwrap();
        let id = store.put(&blob).unwrap();
        assert_eq!(id, ObjectId::of_encoded(alg, &blob));
        assert!(store.contains(&id).unwrap());
        assert_eq!(store.get(&id).unwrap(), blob);
        assert_eq!(store.put(&blob).unwrap(), id);
        assert_eq!(store.get(&id).unwrap(), blob);
    });
}

#[test]
fn put_rejects_bytes_that_are_not_an_object() {
    each_backend(|store, _| {
        assert!(matches!(
            store.put(b"not an object"),
            Err(KernelError::Decode(_))
        ));
        let mut bad = Chunk { content: vec![1] }.encode().unwrap();
        bad.push(0);
        assert!(matches!(store.put(&bad), Err(KernelError::Decode(_))));
    });
}

#[test]
fn fs_layout_and_no_temp_files_left() {
    let dir = TestDir::new("store-layout");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let blob = Blob { content: vec![] }.encode().unwrap();
    let id = store.put(&blob).unwrap();
    let hex = hex::encode(id.digest());
    let expected = dir
        .path()
        .join("objects")
        .join("sha384")
        .join(&hex[..2])
        .join(&hex[2..]);
    assert_eq!(store.object_path(&id), expected);
    assert_eq!(std::fs::read(&expected).unwrap(), blob);
    let names: Vec<_> = std::fs::read_dir(expected.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [std::ffi::OsString::from(&hex[2..])]);
}

#[test]
fn fs_corruption_is_an_integrity_error_and_put_does_not_rewrite() {
    let dir = TestDir::new("store-corrupt");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let blob = Blob {
        content: b"abc".to_vec(),
    }
    .encode()
    .unwrap();
    let id = store.put(&blob).unwrap();
    let path = store.object_path(&id);
    let mut corrupt = blob.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    std::fs::write(&path, &corrupt).unwrap();
    assert!(matches!(store.get(&id), Err(KernelError::Integrity(ref i)) if *i == id));
    // The store never overwrites an existing object file.
    store.put(&blob).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), corrupt);
}

#[test]
fn batch_put_and_get_round_trip_and_preserve_order() {
    each_backend(|store, alg| {
        assert!(store.put_batch(&[]).unwrap().is_empty());
        assert!(store.get_batch(&[]).unwrap().is_empty());

        let encoded: Vec<Vec<u8>> = (0..12)
            .map(|i| {
                Blob {
                    content: format!("batch-item-{i}").into_bytes(),
                }
                .encode()
                .unwrap()
            })
            .collect();
        let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();

        // Single-item fast path.
        let single_ids = store.put_batch(&refs[..1]).unwrap();
        assert_eq!(single_ids.len(), 1);
        assert_eq!(single_ids[0], ObjectId::of_encoded(alg, refs[0]));
        assert_eq!(
            store.get_batch(&[&single_ids[0]]).unwrap(),
            vec![encoded[0].clone()]
        );

        // Multi-item batch with duplicate entry.
        let mut with_dup = refs.clone();
        with_dup.push(refs[3]);
        let ids = store.put_batch(&with_dup).unwrap();
        assert_eq!(ids.len(), encoded.len() + 1);
        for (id, bytes) in ids.iter().zip(with_dup.iter()) {
            assert_eq!(*id, ObjectId::of_encoded(alg, bytes));
        }
        assert_eq!(ids[3], ids[encoded.len()]);

        let id_refs: Vec<&ObjectId> = ids.iter().collect();
        let fetched = store.get_batch(&id_refs).unwrap();
        assert_eq!(fetched.len(), with_dup.len());
        for (got, expected) in fetched.iter().zip(with_dup.iter()) {
            assert_eq!(got.as_slice(), *expected);
        }
    });
}

#[test]
fn batch_put_rejects_invalid_object_deterministically() {
    each_backend(|store, _| {
        let valid = Blob {
            content: b"ok".to_vec(),
        }
        .encode()
        .unwrap();
        let mut trailing = Chunk { content: vec![1] }.encode().unwrap();
        trailing.push(0);
        let inputs: [&[u8]; 4] = [&valid, b"not an object", &trailing, &valid];
        assert!(matches!(
            store.put_batch(&inputs),
            Err(KernelError::Decode(
                pqvcs_kernel::error::DecodeError::UnknownRecord { .. }
            ))
        ));
    });
}

#[test]
fn batch_get_returns_first_missing_id_deterministically() {
    each_backend(|store, alg| {
        let present = Blob {
            content: b"present".to_vec(),
        }
        .encode()
        .unwrap();
        let present_id = store.put(&present).unwrap();
        let missing_first = random_id(alg);
        let missing_second = random_id(alg);
        let err = store
            .get_batch(&[&present_id, &missing_first, &present_id, &missing_second])
            .unwrap_err();
        assert!(
            matches!(err, KernelError::NotFound(ref id) if *id == missing_first),
            "expected first missing id {missing_first}, got {err:?}"
        );
    });
}

#[test]
fn try_map_parallel_returns_lowest_index_error() {
    let items: Vec<usize> = (0..32).collect();
    let err = try_map_parallel(&items, |&i| {
        if i == 7 || i == 19 || i == 25 {
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &i.to_be_bytes());
            return Err(KernelError::NotFound(id));
        }
        Ok(i * 2)
    })
    .unwrap_err();
    let expected = ObjectId::of_encoded(HashAlgorithm::Sha384, &7usize.to_be_bytes());
    assert!(matches!(err, KernelError::NotFound(ref id) if *id == expected));
}

#[test]
fn put_prepared_batch_round_trip_and_preserves_order() {
    use std::cell::RefCell;

    struct NonSyncStore {
        inner: MemoryStore,
        puts: RefCell<usize>,
    }

    impl ObjectStore for NonSyncStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            *self.puts.borrow_mut() += 1;
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let make_prepared = |alg: HashAlgorithm| -> Vec<PreparedObject> {
        let mut items: Vec<PreparedObject> = (0..10)
            .map(|i| {
                let bytes = Chunk {
                    content: format!("prepared-item-{i}").into_bytes(),
                }
                .encode()
                .unwrap();
                let id = ObjectId::of_encoded(alg, &bytes);
                PreparedObject::new_validated(id, bytes)
            })
            .collect();
        // Include a duplicate entry to exercise idempotency.
        items.push(items[2].clone());
        items
    };

    each_backend(|store, alg| {
        assert!(store.put_prepared_batch(Vec::new()).unwrap().is_empty());
        let items = make_prepared(alg);
        let expected_ids: Vec<ObjectId> = items.iter().map(|p| p.id().clone()).collect();
        let expected_bytes: Vec<Vec<u8>> = items.iter().map(|p| p.as_bytes().to_vec()).collect();
        let ids = store.put_prepared_batch(items).unwrap();
        assert_eq!(ids, expected_ids);
        for (id, bytes) in ids.iter().zip(expected_bytes.iter()) {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    });

    // Also test FsStoreBatch and !Sync default implementation.
    for alg in HashAlgorithm::ALL {
        let dir = TestDir::new("prepared-fs-batch");
        let fs_store = FsStore::new(dir.path(), alg);
        let batch = fs_store.batch();
        assert!(batch.put_prepared_batch(Vec::new()).unwrap().is_empty());
        let items = make_prepared(alg);
        let expected_ids: Vec<ObjectId> = items.iter().map(|p| p.id().clone()).collect();
        let expected_bytes: Vec<Vec<u8>> = items.iter().map(|p| p.as_bytes().to_vec()).collect();
        let ids = batch.put_prepared_batch(items).unwrap();
        assert_eq!(ids, expected_ids);
        batch.finish().unwrap();
        for (id, bytes) in ids.iter().zip(expected_bytes.iter()) {
            assert_eq!(fs_store.get(id).unwrap(), *bytes);
        }

        let non_sync = NonSyncStore {
            inner: MemoryStore::new(alg),
            puts: RefCell::new(0),
        };
        let items = make_prepared(alg);
        let expected_ids: Vec<ObjectId> = items.iter().map(|p| p.id().clone()).collect();
        let ids = non_sync.put_prepared_batch(items).unwrap();
        assert_eq!(ids, expected_ids);
        assert_eq!(*non_sync.puts.borrow(), expected_ids.len());
    }
}

#[test]
fn put_prepared_batch_rejects_mismatched_algorithm_without_partial_writes() {
    let good_bytes = Chunk {
        content: b"good".to_vec(),
    }
    .encode()
    .unwrap();
    let bad_bytes = Chunk {
        content: b"wrong-alg".to_vec(),
    }
    .encode()
    .unwrap();
    let good_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &good_bytes);
    let bad_id = ObjectId::of_encoded(HashAlgorithm::Sha512, &bad_bytes);
    let make_mixed = || {
        vec![
            PreparedObject::new_validated(good_id.clone(), good_bytes.clone()),
            PreparedObject::new_validated(bad_id.clone(), bad_bytes.clone()),
        ]
    };

    let mem = MemoryStore::new(HashAlgorithm::Sha384);
    assert!(matches!(
        mem.put_prepared_batch(make_mixed()),
        Err(KernelError::InvalidParams(_))
    ));
    assert!(!mem.contains(&good_id).unwrap());

    let dir = TestDir::new("prepared-alg-mismatch-fs");
    let fs_store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    assert!(matches!(
        fs_store.put_prepared_batch(make_mixed()),
        Err(KernelError::InvalidParams(_))
    ));
    assert!(!fs_store.contains(&good_id).unwrap());

    let batch = fs_store.batch();
    assert!(matches!(
        batch.put_prepared_batch(make_mixed()),
        Err(KernelError::InvalidParams(_))
    ));
    assert!(!batch.contains(&good_id).unwrap());
    batch.finish().unwrap();
}

#[test]
fn prepared_object_prepare_validates_and_hashes_once() {
    let err = PreparedObject::prepare(
        HashAlgorithm::Sha384,
        b"not-valid-canonical-object".to_vec(),
    )
    .unwrap_err();
    assert!(matches!(err, KernelError::Decode(_)), "got {err:?}");

    let bytes = Chunk {
        content: b"prepared-payload".to_vec(),
    }
    .encode()
    .unwrap();
    let expected_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
    let prepared = PreparedObject::prepare(HashAlgorithm::Sha384, bytes.clone()).unwrap();
    assert_eq!(prepared.id(), &expected_id);
    assert_eq!(prepared.as_bytes(), bytes.as_slice());
}

#[test]
fn batch_worker_pool_preserves_order_and_reuses_workers() {
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex};
    use std::thread::ThreadId;

    let pool = BatchWorkerPool::new(4);
    assert_eq!(pool.active_workers(), 0, "pool must initialize lazily");

    let seen_threads = Arc::new(Mutex::new(HashSet::<ThreadId>::new()));
    let mut expected_active = 0;

    for round in 0..4usize {
        let items: Vec<usize> = (0..64).map(|i| round * 100 + i).collect();
        let threads = Arc::clone(&seen_threads);
        let out = pool
            .try_map_owned(items.clone(), move |&v| {
                threads.lock().unwrap().insert(std::thread::current().id());
                Ok(v * 3 + 1)
            })
            .unwrap();
        let expected: Vec<usize> = items.iter().map(|&v| v * 3 + 1).collect();
        assert_eq!(out, expected);

        if round == 0 {
            expected_active = pool.active_workers();
            assert!(expected_active < pool.max_workers());
        } else {
            assert_eq!(
                pool.active_workers(),
                expected_active,
                "pool must reuse workers without spawning extra threads on subsequent batches"
            );
        }
    }

    assert!(
        seen_threads.lock().unwrap().len() <= pool.max_workers(),
        "total distinct thread IDs must not exceed bounded max_workers"
    );

    pool.shutdown();
    assert_eq!(pool.active_workers(), 0);
}

#[test]
fn batch_worker_pool_reports_lowest_index_error_deterministically() {
    let pool = BatchWorkerPool::new(4);
    for _ in 0..8 {
        let items: Vec<usize> = (0..64).collect();
        let err = pool
            .try_map_owned(items, |&i| {
                if i == 11 || i == 23 || i == 47 {
                    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &i.to_be_bytes());
                    return Err(KernelError::NotFound(id));
                }
                Ok(i * 2)
            })
            .unwrap_err();
        let expected = ObjectId::of_encoded(HashAlgorithm::Sha384, &11usize.to_be_bytes());
        assert!(matches!(err, KernelError::NotFound(ref id) if *id == expected));
    }
}

#[test]
fn batch_worker_pool_handles_worker_panic_without_hanging() {
    let pool = BatchWorkerPool::new(4);

    let items: Vec<usize> = (0..32).collect();
    let err = pool
        .try_map_owned(items.clone(), |&i| {
            if i == 13 {
                panic!("synthetic try_map worker panic");
            }
            Ok(i)
        })
        .unwrap_err();
    assert!(
        matches!(err, KernelError::Io(ref e) if e.to_string().contains("panicked")),
        "expected panic Io error, got {err:?}"
    );

    let map_err = pool
        .map_owned(items, |&i| {
            if i == 7 {
                panic!("synthetic map worker panic");
            }
            i + 1
        })
        .unwrap_err();
    assert!(
        matches!(map_err, KernelError::Io(ref e) if e.to_string().contains("panicked")),
        "expected panic Io error, got {map_err:?}"
    );

    // Pool remains usable and shuts down cleanly on Drop after worker panics.
    let ok = pool.map_owned((0..16usize).collect(), |&i| i * 2).unwrap();
    assert_eq!(ok, (0..16usize).map(|i| i * 2).collect::<Vec<_>>());
    drop(pool);
}
