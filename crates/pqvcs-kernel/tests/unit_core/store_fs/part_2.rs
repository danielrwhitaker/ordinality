use super::*;

#[test]
fn fs_store_and_batch_put_get_batch_preserve_integrity_and_cleanup() {
    let dir = TestDir::new("fs-put-get-batch");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let objects: Vec<Vec<u8>> = (0..20)
        .map(|i| encoded_blob(format!("batch-fs-{i}").as_bytes()))
        .collect();
    let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();

    let batch = store.batch();
    let ids = batch.put_batch(&refs).unwrap();
    let id_refs: Vec<&ObjectId> = ids.iter().collect();
    // Readable via get_batch while still staged.
    assert_eq!(batch.get_batch(&id_refs).unwrap(), objects);
    batch.finish().unwrap();
    assert_no_temp_files(dir.path());

    // Readable via FsStore::get_batch after commit.
    assert_eq!(store.get_batch(&id_refs).unwrap(), objects);

    // Corrupting two objects deterministically reports the lower-indexed one.
    for idx in [4, 15] {
        let path = store.object_path(&ids[idx]);
        let mut corrupt = objects[idx].clone();
        *corrupt.last_mut().unwrap() ^= 0xFF;
        fs::write(&path, &corrupt).unwrap();
    }
    let err = store.get_batch(&id_refs).unwrap_err();
    assert!(
        matches!(err, KernelError::Integrity(ref id) if *id == ids[4]),
        "expected integrity error for index 4, got {err:?}"
    );
}

#[test]
fn fs_store_put_batch_rename_failure_leaves_no_temp_files() {
    let dir = TestDir::new("fs-put-batch-rename-failure");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let objects: Vec<Vec<u8>> = (0..8)
        .map(|i| encoded_blob(format!("put-batch-fail-{i}").as_bytes()))
        .collect();
    let blocked_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &objects[3]);
    let blocked_path = store.object_path(&blocked_id);
    // Make target a directory so rename fails for index 3; wait: try_exists()
    // returns true for a directory, so test FsStoreBatch::put_batch + finish()
    // where the directory is created after staging.
    let batch = store.batch();
    let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
    let ids = batch.put_batch(&refs).unwrap();
    assert_eq!(ids[3], blocked_id);
    fs::create_dir_all(&blocked_path).unwrap();

    let err = batch.finish().unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_no_temp_files(dir.path());
}

#[test]
fn pack_objects_and_transparent_reads_after_removing_loose_copies() {
    let dir = TestDir::new("fs-pack-transparent");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let b1 = encoded_blob(&b"alpha ".repeat(512));
    let b2 = encoded_blob(&b"beta ".repeat(512));
    let b3 = encoded_blob(b"short");
    let id1 = store.put(&b1).unwrap();
    let id2 = store.put(&b2).unwrap();
    let id3 = store.put(&b3).unwrap();

    let loose = store.list_loose_objects().unwrap();
    assert_eq!(loose.len(), 3);

    let summary = store
        .pack_objects(&[id1.clone(), id2.clone(), id3.clone()])
        .unwrap();
    assert_eq!(summary.object_count, 3);
    assert!(summary.pack_bytes < summary.uncompressed_bytes);
    assert!(store.pack_contains(&id1).unwrap());
    assert!(store.pack_contains(&id2).unwrap());
    assert!(store.pack_contains(&id3).unwrap());

    let removed = store
        .remove_loose_objects(&[id1.clone(), id2.clone(), id3.clone()])
        .unwrap();
    assert_eq!(removed.files_removed, 3);
    assert!(store.list_loose_objects().unwrap().is_empty());

    // Transparent reads and contains succeed from packfile.
    assert!(store.contains(&id1).unwrap());
    assert!(store.contains(&id2).unwrap());
    assert!(store.contains(&id3).unwrap());
    assert_eq!(store.get(&id1).unwrap(), b1);
    assert_eq!(store.get(&id2).unwrap(), b2);
    assert_eq!(store.get(&id3).unwrap(), b3);

    // Re-putting an already-packed object does not recreate a loose copy.
    assert_eq!(store.put(&b1).unwrap(), id1);
    assert!(store.list_loose_objects().unwrap().is_empty());
}

#[test]
fn pack_objects_transparent_batch_reads_and_dedup_writes() {
    let dir = TestDir::new("fs-pack-batch");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let objects: Vec<Vec<u8>> = (0..6)
        .map(|i| encoded_blob(format!("packed-batch-{i}").as_bytes()))
        .collect();
    let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
    let ids = store.put_batch(&refs).unwrap();
    store.pack_objects(&ids).unwrap();
    store.remove_loose_objects(&ids).unwrap();
    assert!(store.list_loose_objects().unwrap().is_empty());

    // Batch reads transparently serve packed objects.
    let id_refs: Vec<&ObjectId> = ids.iter().collect();
    assert_eq!(store.get_batch(&id_refs).unwrap(), objects);

    // Re-putting packed objects via FsStore::put_batch or FsStoreBatch::put_batch
    // does not recreate loose copies.
    assert_eq!(store.put_batch(&refs).unwrap(), ids);
    assert!(store.list_loose_objects().unwrap().is_empty());

    let batch = store.batch();
    assert_eq!(batch.put_batch(&refs).unwrap(), ids);
    assert_eq!(batch.get_batch(&id_refs).unwrap(), objects);
    batch.finish().unwrap();
    assert!(store.list_loose_objects().unwrap().is_empty());
}

#[test]
fn simulated_crash_before_pack_publication_leaves_loose_objects_readable() {
    let dir = TestDir::new("fs-pack-crash");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let b1 = encoded_blob(b"crash-safe object one");
    let b2 = encoded_blob(b"crash-safe object two");
    let id1 = store.put(&b1).unwrap();
    let id2 = store.put(&b2).unwrap();

    pack::publish_hook::fail_before_idx();
    assert!(store.pack_objects(&[id1.clone(), id2.clone()]).is_err());

    // Loose objects remain intact and readable.
    assert_eq!(store.list_loose_objects().unwrap().len(), 2);
    assert_eq!(store.get(&id1).unwrap(), b1);
    assert_eq!(store.get(&id2).unwrap(), b2);

    // Orphaned .pack file is listed as a temp file and can be removed.
    let temps = store.list_temp_files().unwrap();
    assert_eq!(temps.len(), 1);
    let paths: Vec<PathBuf> = temps.into_iter().map(|(p, _)| p).collect();
    let stats = store.remove_files(&paths).unwrap();
    assert_eq!(stats.files_removed, 1);
    assert!(store.list_temp_files().unwrap().is_empty());
}

#[test]
fn publish_immutable_object_succeeds_and_removes_temp_when_target_already_exists() {
    let dir = TestDir::new("fs-publish-existing-target");
    let temp = dir.path().join(".tmp-1");
    let target = dir.path().join("object");
    fs::write(&temp, b"same-bytes").unwrap();
    fs::write(&target, b"same-bytes").unwrap();

    publish_immutable_object_with(
        &temp,
        &target,
        |_, _| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        is_existing_regular_file,
    )
    .unwrap();

    assert!(!temp.exists());
    assert_eq!(fs::read(&target).unwrap(), b"same-bytes");
}

#[test]
fn publish_immutable_object_retries_transient_busy_error_without_sleeping() {
    let dir = TestDir::new("fs-publish-retry-success");
    let temp = dir.path().join(".tmp-2");
    let target = dir.path().join("object");
    fs::write(&temp, b"payload").unwrap();

    let mut attempts = 0usize;
    let mut waits = Vec::new();
    publish_immutable_object_with(
        &temp,
        &target,
        |from, to| {
            atomic_rename::rename_with_retry_for_platform(
                from,
                to,
                true,
                |src, dst| {
                    attempts += 1;
                    if attempts <= 2 {
                        Err(io::Error::from(io::ErrorKind::PermissionDenied))
                    } else {
                        #[allow(clippy::disallowed_methods)]
                        fs::rename(src, dst)
                    }
                },
                |ms| waits.push(ms),
            )
        },
        is_existing_regular_file,
    )
    .unwrap();

    assert_eq!(attempts, 3);
    assert_eq!(waits, vec![50, 100]);
    assert!(!temp.exists());
    assert_eq!(fs::read(&target).unwrap(), b"payload");
}

#[test]
fn publish_immutable_object_rejects_directory_target_and_removes_temp() {
    let dir = TestDir::new("fs-publish-dir-target");
    let temp = dir.path().join(".tmp-3");
    let target = dir.path().join("blocking-dir");
    fs::write(&temp, b"payload").unwrap();
    fs::create_dir(&target).unwrap();

    let err = publish_immutable_object_with(
        &temp,
        &target,
        |_, _| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        is_existing_regular_file,
    )
    .unwrap_err();

    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(!temp.exists());
    assert!(target.is_dir());
}

#[test]
fn pack_cache_reuses_verified_index_and_handle_across_repeated_reads() {
    let dir = TestDir::new("fs-pack-cache-reuse");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let objects: Vec<Vec<u8>> = (0..12)
        .map(|i| encoded_blob(format!("cached-fs-object-{i}-{}", "a".repeat(128)).as_bytes()))
        .collect();
    let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
    let ids = store.put_batch(&refs).unwrap();

    store.pack_objects(&ids).unwrap();
    store.remove_loose_objects(&ids).unwrap();

    // Repeated pack_contains, get, and get_batch calls (including through a cloned FsStore)
    // should load and CRC32C-verify the .idx file once and open the .pack file once.
    let cloned = store.clone();
    let id_refs: Vec<&ObjectId> = ids.iter().collect();
    for _ in 0..3 {
        for (id, expected) in ids.iter().zip(objects.iter()) {
            assert!(store.pack_contains(id).unwrap());
            assert_eq!(store.get(id).unwrap(), *expected);
        }
        assert_eq!(cloned.get_batch(&id_refs).unwrap(), objects);
    }

    assert_eq!(store.pack_cache().index_load_count(), 1);
    assert_eq!(store.pack_cache().pack_open_count(), 1);
    assert_eq!(store.pack_cache().open_handle_count(), 1);
}

#[test]
fn pack_cache_refreshes_incrementally_after_pack_objects_and_external_writer() {
    let dir = TestDir::new("fs-pack-cache-incremental");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let b1 = encoded_blob(b"pack-one-object");
    let id1 = store.put(&b1).unwrap();
    store.pack_objects(std::slice::from_ref(&id1)).unwrap();
    store
        .remove_loose_objects(std::slice::from_ref(&id1))
        .unwrap();

    assert_eq!(store.get(&id1).unwrap(), b1);
    assert_eq!(store.pack_cache().index_load_count(), 1);

    // Second pack published in-process via FsStore::pack_objects.
    let b2 = encoded_blob(b"pack-two-object");
    let id2 = store.put(&b2).unwrap();
    store.pack_objects(std::slice::from_ref(&id2)).unwrap();
    store
        .remove_loose_objects(std::slice::from_ref(&id2))
        .unwrap();

    assert!(store.pack_contains(&id2).unwrap());
    assert_eq!(store.get(&id2).unwrap(), b2);
    assert_eq!(store.pack_cache().index_load_count(), 2);

    // Third pack published by an external writer (simulated via a separate FsStore).
    let external = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let b3 = encoded_blob(b"pack-three-external-object");
    let id3 = external.put(&b3).unwrap();
    external.pack_objects(std::slice::from_ref(&id3)).unwrap();
    external
        .remove_loose_objects(std::slice::from_ref(&id3))
        .unwrap();

    assert!(store.pack_contains(&id3).unwrap());
    assert_eq!(store.get(&id3).unwrap(), b3);
    assert_eq!(store.get(&id1).unwrap(), b1);
    assert_eq!(store.pack_cache().index_load_count(), 3);
}

#[test]
fn pack_cache_preserves_error_parity_on_corrupt_index_and_pack() {
    let dir_idx = TestDir::new("fs-pack-cache-corrupt-idx");
    let store_idx = FsStore::new(dir_idx.path(), HashAlgorithm::Sha384);
    let b1 = encoded_blob(b"corrupt-index-target");
    let id1 = store_idx.put(&b1).unwrap();
    let summary1 = store_idx.pack_objects(std::slice::from_ref(&id1)).unwrap();
    store_idx
        .remove_loose_objects(std::slice::from_ref(&id1))
        .unwrap();

    let mut idx_bytes = fs::read(&summary1.idx_path).unwrap();
    idx_bytes[17] ^= 0x01;
    fs::write(&summary1.idx_path, &idx_bytes).unwrap();

    for _ in 0..2 {
        assert!(matches!(
            store_idx.get(&id1),
            Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert!(matches!(
            store_idx.pack_contains(&id1),
            Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
        ));
    }
    assert_eq!(store_idx.pack_cache().index_load_count(), 0);

    let dir_pack = TestDir::new("fs-pack-cache-corrupt-pack");
    let store_pack = FsStore::new(dir_pack.path(), HashAlgorithm::Sha384);
    let b2 = encoded_blob(&b"corrupt-pack-target ".repeat(64));
    let id2 = store_pack.put(&b2).unwrap();
    let summary2 = store_pack.pack_objects(std::slice::from_ref(&id2)).unwrap();
    store_pack
        .remove_loose_objects(std::slice::from_ref(&id2))
        .unwrap();

    let mut pack_bytes = fs::read(&summary2.pack_path).unwrap();
    let mid = pack_bytes.len() / 2;
    pack_bytes[mid] ^= 0xFF;
    fs::write(&summary2.pack_path, &pack_bytes).unwrap();

    assert!(matches!(
        store_pack.get(&id2),
        Err(KernelError::Integrity(ref got)) if *got == id2
    ));
}

#[test]
fn pack_index_snapshot_reuses_cache_and_invalidates_after_pack_objects() {
    let dir = TestDir::new("fs-pack-snapshot");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let b1 = encoded_blob(b"snapshot-pack-one");
    let b2 = encoded_blob(b"snapshot-pack-two");
    let id1 = store.put(&b1).unwrap();
    let id2 = store.put(&b2).unwrap();

    let snap0 = store.pack_index_snapshot().unwrap();
    assert!(!snap0.contains(&id1).unwrap());
    assert!(!snap0.contains(&id2).unwrap());
    assert_eq!(store.pack_cache().index_load_count(), 0);

    store.pack_objects(std::slice::from_ref(&id1)).unwrap();
    let snap1 = store.pack_index_snapshot().unwrap();
    assert!(snap1.contains(&id1).unwrap());
    assert!(!snap1.contains(&id2).unwrap());
    assert_eq!(store.pack_cache().index_load_count(), 1);

    // Subsequent snapshot and batch writes reuse the cached index without reloading.
    let batch = store.batch();
    let id1_again = batch.put(&b1).unwrap();
    assert_eq!(id1_again, id1);
    batch.finish().unwrap();
    assert_eq!(store.pack_cache().index_load_count(), 1);

    // Packing a second object invalidates the cache so a new snapshot sees both.
    store.pack_objects(std::slice::from_ref(&id2)).unwrap();
    let snap2 = store.pack_index_snapshot().unwrap();
    assert!(snap2.contains(&id1).unwrap());
    assert!(snap2.contains(&id2).unwrap());
    assert_eq!(store.pack_cache().index_load_count(), 2);
}

#[test]
fn in_place_corrupt_cached_index_is_detected_by_fs_store() {
    let dir = TestDir::new("fs-inplace-corrupt-idx");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let b1 = encoded_blob(b"warm-cached-idx-target");
    let id1 = store.put(&b1).unwrap();
    let summary = store.pack_objects(std::slice::from_ref(&id1)).unwrap();
    store
        .remove_loose_objects(std::slice::from_ref(&id1))
        .unwrap();

    // Warm the cache first.
    assert!(store.pack_contains(&id1).unwrap());
    assert_eq!(store.pack_cache().index_load_count(), 1);

    // Corrupt the cached .idx file in place (append a byte so length changes
    // without touching the parent directory's entry list).
    let mut idx_bytes = fs::read(&summary.idx_path).unwrap();
    idx_bytes.push(0xFF);
    fs::write(&summary.idx_path, &idx_bytes).unwrap();

    // Steady-state lookups serve from the verified immutable cache without re-stating `.idx`.
    assert!(store.pack_contains(&id1).unwrap());
    assert!(store.pack_index_snapshot().unwrap().contains(&id1).unwrap());
    assert_eq!(store.get(&id1).unwrap(), b1);

    // Explicit revalidation re-stats cached `.idx` files and detects in-place corruption.
    assert!(matches!(
        store.revalidate_pack_cache(),
        Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
    ));
}

#[test]
fn pack_objects_produces_byte_identical_pack_and_index_with_parallel_io() {
    let dir_a = TestDir::new("fs-pack-det-a");
    let dir_b = TestDir::new("fs-pack-det-b");
    let store_a = FsStore::new(dir_a.path(), HashAlgorithm::Sha384);
    let store_b = FsStore::new(dir_b.path(), HashAlgorithm::Sha384);

    let objects: Vec<Vec<u8>> = (0..48)
        .map(|i| encoded_blob(format!("parallel-pack-item-{i}-{}", "z".repeat(i * 16)).as_bytes()))
        .collect();
    let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
    let ids_a = store_a.put_batch(&refs).unwrap();
    let mut ids_b = store_b.put_batch(&refs).unwrap();
    ids_b.reverse();

    let sum_a = store_a.pack_objects(&ids_a).unwrap();
    let sum_b = store_b.pack_objects(&ids_b).unwrap();

    assert_eq!(sum_a.pack_path.file_name(), sum_b.pack_path.file_name());
    assert_eq!(
        fs::read(&sum_a.pack_path).unwrap(),
        fs::read(&sum_b.pack_path).unwrap()
    );
    assert_eq!(
        fs::read(&sum_a.idx_path).unwrap(),
        fs::read(&sum_b.idx_path).unwrap()
    );
}

#[test]
fn pack_prepared_objects_reuses_cached_payloads_and_fetches_uncached_ids() {
    let dir = TestDir::new("fs-pack-prepared");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let b1 = encoded_blob(&b"cached-one ".repeat(256));
    let b2 = encoded_blob(&b"cached-two ".repeat(256));
    let b3 = encoded_blob(&b"uncached-chunk ".repeat(256));
    let id1 = store.put(&b1).unwrap();
    let id2 = store.put(&b2).unwrap();
    let id3 = store.put(&b3).unwrap();

    let p1 = store.get_prepared(&id1).unwrap();
    let p2 = store.get_prepared(&id2).unwrap();

    // Remove the loose files for id1 and id2 before packing so any attempt to
    // re-read them from disk would fail with NotFound.
    store
        .remove_loose_objects(&[id1.clone(), id2.clone()])
        .unwrap();
    assert!(!store.object_path(&id1).exists());
    assert!(!store.object_path(&id2).exists());
    assert!(store.object_path(&id3).exists());

    // Pass id1 in both `prepared` and `remaining_ids` to verify deduplication
    // without re-reading cached loose files, alongside uncached `id3`.
    let summary = store
        .pack_prepared_objects(vec![p1, p2], &[id1.clone(), id3.clone(), id3.clone()])
        .unwrap();
    assert_eq!(summary.object_count, 3);
    assert!(store.pack_contains(&id1).unwrap());
    assert!(store.pack_contains(&id2).unwrap());
    assert!(store.pack_contains(&id3).unwrap());

    store
        .remove_loose_objects(std::slice::from_ref(&id3))
        .unwrap();
    assert!(store.list_loose_objects().unwrap().is_empty());

    assert_eq!(store.get(&id1).unwrap(), b1);
    assert_eq!(store.get(&id2).unwrap(), b2);
    assert_eq!(store.get(&id3).unwrap(), b3);
}

#[test]
fn pack_prepared_objects_rejects_mismatched_hash_algorithm() {
    let dir_a = TestDir::new("fs-pack-prepared-alg-a");
    let dir_b = TestDir::new("fs-pack-prepared-alg-b");
    let store_a = FsStore::new(dir_a.path(), HashAlgorithm::Sha384);
    let store_b = FsStore::new(dir_b.path(), HashAlgorithm::Sha512);

    let b = encoded_blob(b"wrong algorithm");
    let id_b = store_b.put(&b).unwrap();
    let prepared_b = store_b.get_prepared(&id_b).unwrap();

    let err = store_a
        .pack_prepared_objects(vec![prepared_b], &[])
        .unwrap_err();
    assert!(matches!(err, KernelError::InvalidParams(_)), "{err:?}");
}

#[test]
fn get_batch_over_packed_objects_validates_packs_dir_once() {
    let dir = TestDir::new("fs-get-batch-pack-stats");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let mut expected = Vec::with_capacity(64);
    for p in 0..16usize {
        let mut pack_ids = Vec::new();
        for idx in (p..64).step_by(16) {
            let blob = encoded_blob(format!("batch-stat-obj-{idx}").as_bytes());
            let id = store.put(&blob).unwrap();
            pack_ids.push(id.clone());
            expected.push((id, blob));
        }
        store.pack_objects(&pack_ids).unwrap();
        store.remove_loose_objects(&pack_ids).unwrap();
    }
    let id_refs: Vec<&ObjectId> = expected.iter().map(|(id, _)| id).collect();
    let _ = store.pack_index_snapshot().unwrap();
    let cache = store.pack_cache();
    assert_eq!(cache.index_load_count(), 16);

    let (stats_before, idx_before) = (cache.metadata_stat_count(), cache.index_stat_count());
    let fetched = store.get_batch(&id_refs).unwrap();
    let want: Vec<Vec<u8>> = expected.into_iter().map(|(_, b)| b).collect();
    assert_eq!(fetched, want);
    assert!(cache.metadata_stat_count().saturating_sub(stats_before) <= 2);
    assert_eq!(cache.index_stat_count().saturating_sub(idx_before), 0);
}
