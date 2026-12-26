use super::*;

#[test]
fn get_rejects_oversized_object() {
    let dir = TestDir::new("oversized-object");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"object");
    let path = store.object_path(&id);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    File::create(&path)
        .unwrap()
        .set_len(MAX_OBJECT_LEN + 1)
        .unwrap();
    assert!(matches!(
        store.get(&id),
        Err(KernelError::Io(e)) if e.kind() == io::ErrorKind::InvalidData
    ));
}

#[test]
fn read_object_from_preallocates_for_typical_object() {
    let payload = vec![0x5Au8; 4_114];
    let mut reader = CountingReader::new(payload.as_slice());

    let bytes = read_object_from(&mut reader, payload.len() as u64).unwrap();

    assert_eq!(bytes, payload);
    assert_eq!(
        reader.reads, 1,
        "expected exactly 1 read() call, got {}",
        reader.reads
    );
}

#[test]
fn read_object_from_handles_empty_object() {
    let mut reader = CountingReader::new([].as_slice());

    let bytes = read_object_from(&mut reader, 0).unwrap();

    assert!(bytes.is_empty());
    assert_eq!(
        reader.reads, 1,
        "expected exactly 1 read() call, got {}",
        reader.reads
    );
}

#[test]
fn read_object_from_handles_toctou_shrink() {
    let payload = vec![0xA5u8; 128];
    let mut reader = CountingReader::new(payload.as_slice());

    let bytes = read_object_from(&mut reader, 4_114).unwrap();

    assert_eq!(bytes, payload);
    assert!(
        reader.reads <= 2,
        "expected at most 2 read() calls, got {}",
        reader.reads
    );
}

#[test]
fn read_object_from_rejects_toctou_growth_past_max_object_len() {
    let mut reader = CountingReader::new(io::repeat(0xAB));

    let err = read_object_from(&mut reader, 64).unwrap_err();

    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn read_object_from_rejects_oversized_hint_before_reading() {
    let mut reader = CountingReader::new(io::repeat(0xAB));

    let err = read_object_from(&mut reader, MAX_OBJECT_LEN + 1).unwrap_err();

    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(reader.reads, 0);
}

#[test]
fn read_object_from_handles_chunked_short_reads() {
    let payload: Vec<u8> = (0u8..100).collect();
    let mut reader = ChunkedReader::new(&payload, 17);

    let bytes = read_object_from(&mut reader, payload.len() as u64).unwrap();

    assert_eq!(bytes, payload);
    // 100 bytes in 17-byte chunks takes 6 reads (5*17 + 15) with no trailing EOF probe.
    assert_eq!(reader.reads, 6);
}

#[test]
fn read_object_from_handles_concurrent_growth_within_limit() {
    let payload: Vec<u8> = (0u8..200).collect();
    let mut reader = CountingReader::new(payload.as_slice());

    let bytes = read_object_from(&mut reader, 64).unwrap();

    assert_eq!(bytes, payload);
}

#[test]
fn read_object_from_handles_concurrent_growth_from_empty_hint() {
    let payload: Vec<u8> = (0u8..42).collect();
    let mut reader = CountingReader::new(payload.as_slice());

    let bytes = read_object_from(&mut reader, 0).unwrap();

    assert_eq!(bytes, payload);
}

#[test]
fn read_object_from_retries_on_interrupted() {
    let payload: Vec<u8> = (0u8..50).collect();
    let mut reader = InterruptedReader {
        data: &payload,
        interrupt_every_other: true,
        step: 0,
    };

    let bytes = read_object_from(&mut reader, payload.len() as u64).unwrap();

    assert_eq!(bytes, payload);
    assert!(reader.step > 4);
}

#[cfg(unix)]
#[test]
fn get_refuses_object_symlinks_and_fifos() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new("not-regular-object");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let target = dir.path().join("object");
    fs::write(&target, b"object").unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"object");
    let path = store.object_path(&id);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    symlink(&target, &path).unwrap();
    assert!(matches!(store.get(&id), Err(KernelError::Io(_))));
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{mkfifoat, Mode, CWD};

        fs::remove_file(&path).unwrap();
        mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR).unwrap();
        assert!(matches!(
            store.get(&id),
            Err(KernelError::Io(e)) if e.kind() == io::ErrorKind::InvalidData
        ));
    }
}

#[test]
fn put_accepts_a_relative_store_root_when_its_top_directory_is_missing() {
    let _lock = CWD_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let dir = TestDir::new("fs-relative-root");
    let _cwd = CwdGuard::enter(dir.path());
    let store = FsStore::new("store", HashAlgorithm::Sha384);
    let encoded = encoded_blob(b"relative-root");

    let id = store.put(&encoded).unwrap();

    assert_eq!(store.get(&id).unwrap(), encoded);
    assert!(Path::new("store").is_dir());
}

#[test]
fn put_syncs_the_parent_of_every_directory_it_creates() {
    let dir = TestDir::new("fs-dir-sync");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let objects = dir.path().join("objects");
    let blob = pqvcs_kernel::object::Blob { content: vec![1] };
    let encoded = pqvcs_kernel::encoding::Canonical::encode(&blob).unwrap();
    synced::take();
    let id = store.put(&encoded).unwrap();
    let shard = store.object_path(&id).parent().unwrap().to_path_buf();
    let alg_dir = objects.join("sha384");
    // objects/ and objects/sha384/ and the shard were all new: each
    // one's parent is synced when it is created, top down, then the shard
    // after the rename.
    assert_eq!(
        synced::take(),
        vec![
            dir.path().to_path_buf(),
            objects.clone(),
            alg_dir.clone(),
            shard.clone()
        ]
    );

    // A second object in a new shard: only that shard is new.
    let other = (2u8..)
        .map(|n| {
            pqvcs_kernel::encoding::Canonical::encode(&pqvcs_kernel::object::Blob {
                content: vec![n],
            })
            .unwrap()
        })
        .find(|e| {
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, e);
            store.object_path(&id).parent().unwrap() != shard
        })
        .unwrap();
    let id2 = store.put(&other).unwrap();
    let shard2 = store.object_path(&id2).parent().unwrap().to_path_buf();
    assert_eq!(synced::take(), vec![alg_dir.clone(), shard2.clone()]);

    // Into an existing shard: just the shard, after the rename.
    let same_shard = (1000u32..)
        .map(|n| {
            pqvcs_kernel::encoding::Canonical::encode(&pqvcs_kernel::object::Blob {
                content: n.to_be_bytes().to_vec(),
            })
            .unwrap()
        })
        .find(|e| {
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, e);
            store.object_path(&id).parent().unwrap() == shard2
        })
        .unwrap();
    store.put(&same_shard).unwrap();
    assert_eq!(synced::take(), vec![shard2]);

    // An object already stored writes and syncs nothing.
    store.put(&encoded).unwrap();
    assert!(synced::take().is_empty());
}

#[test]
fn create_temp_retries_a_taken_name_and_only_that() {
    let dir = TestDir::new("fs-create-temp");
    let tried = RefCell::new(Vec::new());
    let (path, file) = create_temp_with(dir.path(), |p| {
        tried.borrow_mut().push(p.to_path_buf());
        if tried.borrow().len() <= 3 {
            std::fs::write(p, b"theirs")?;
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        OpenOptions::new().write(true).create_new(true).open(p)
    })
    .unwrap();
    drop(file);
    let tried = tried.into_inner();
    assert_eq!(tried.len(), 4);
    assert_eq!(tried.last(), Some(&path));
    let unique: std::collections::HashSet<_> = tried.iter().collect();
    assert_eq!(unique.len(), 4, "{tried:?}");
    let prefix = format!("{TEMP_PREFIX}{}-", std::process::id());
    for p in &tried {
        let name = p.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(&prefix), "{name}");
    }
    for p in &tried[..3] {
        assert_eq!(std::fs::read(p).unwrap(), b"theirs");
    }

    let calls = RefCell::new(0u32);
    let err = create_temp_with(dir.path(), |_| {
        *calls.borrow_mut() += 1;
        Err(io::ErrorKind::PermissionDenied.into())
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(calls.into_inner(), 1);
}

#[test]
fn create_temp_stops_after_a_thousand_taken_names() {
    let dir = TestDir::new("fs-create-temp-cap");
    let tried = RefCell::new(Vec::new());
    let err = create_temp_with(dir.path(), |p| {
        tried.borrow_mut().push(p.to_path_buf());
        Err(io::ErrorKind::AlreadyExists.into())
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    let tried = tried.into_inner();
    assert_eq!(tried.len(), 1_000);
    let unique: std::collections::HashSet<_> = tried.iter().collect();
    assert_eq!(unique.len(), 1_000, "{tried:?}");

    let (path, file) = create_temp(dir.path()).unwrap();
    drop(file);
    assert!(path.exists());
}

#[test]
fn batch_round_trip_across_chunks_and_no_temp_files_left() {
    let dir = TestDir::new("fs-batch-roundtrip");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();

    let count = BATCH_CHUNK_SIZE * 2 + 17;
    let mut expected = Vec::with_capacity(count);
    for i in 0..count {
        let bytes = encoded_blob(format!("object-{i}").as_bytes());
        let id = batch.put(&bytes).unwrap();
        assert!(batch.contains(&id).unwrap());
        assert_eq!(batch.get(&id).unwrap(), bytes);
        expected.push((id, bytes));
    }
    assert!(format!("{batch:?}").contains("FsStoreBatch"));

    batch.finish().unwrap();
    assert_no_temp_files(dir.path());

    for (id, bytes) in &expected {
        assert!(store.contains(id).unwrap());
        assert_eq!(store.get(id).unwrap(), *bytes);
    }
}

#[test]
fn batch_get_reads_an_object_flushed_between_staged_lookup_and_read() {
    let dir = TestDir::new("fs-batch-get-flush");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();
    let encoded = encoded_blob(b"flushed-before-read");
    let id = batch.put(&encoded).unwrap();

    let item = {
        let mut state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.staged.pop().unwrap()
    };
    let temp = item.temp.clone();
    let target = item.target.clone();
    batch_get_hook::set(move || {
        drop(item.file);
        #[allow(clippy::disallowed_methods)]
        fs::rename(&temp, &target).unwrap();
    });

    assert_eq!(batch.get(&id).unwrap(), encoded);
}

#[test]
fn batch_deduplicates_and_never_overwrites_existing() {
    let dir = TestDir::new("fs-batch-dedup");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let existing = encoded_blob(b"already-there");
    let existing_id = store.put(&existing).unwrap();
    let existing_path = store.object_path(&existing_id);
    let mut corrupt = existing.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&existing_path, &corrupt).unwrap();

    let dup = encoded_blob(b"duplicate-in-batch");
    let batch = store.batch();
    assert_eq!(batch.put(&existing).unwrap(), existing_id);
    let id1 = batch.put(&dup).unwrap();
    let id2 = batch.put(&dup).unwrap();
    assert_eq!(id1, id2);

    // Force a chunk flush, then put the same object again across chunks.
    for i in 0..BATCH_CHUNK_SIZE {
        batch
            .put(&encoded_blob(format!("filler-{i}").as_bytes()))
            .unwrap();
    }
    assert_eq!(batch.put(&dup).unwrap(), id1);
    batch.finish().unwrap();

    assert_no_temp_files(dir.path());
    assert_eq!(store.get(&id1).unwrap(), dup);
    assert_eq!(fs::read(&existing_path).unwrap(), corrupt);
}

#[test]
fn batch_drop_without_finish_removes_uncommitted_temp_files() {
    let dir = TestDir::new("fs-batch-drop");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let mut ids = Vec::new();
    {
        let batch = store.batch();
        for i in 0..5 {
            let bytes = encoded_blob(format!("uncommitted-{i}").as_bytes());
            let id = batch.put(&bytes).unwrap();
            assert!(batch.contains(&id).unwrap());
            assert!(!store.contains(&id).unwrap());
            ids.push(id);
        }
    }
    for id in &ids {
        assert!(!store.contains(id).unwrap());
    }
    assert_no_temp_files(dir.path());
}

#[test]
fn batch_rejects_invalid_objects_and_works_with_store_file() {
    let dir = TestDir::new("fs-batch-store-file");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();

    assert!(matches!(
        batch.put(b"not an object"),
        Err(KernelError::Decode(_))
    ));

    let data: Vec<u8> = (0u8..=255).cycle().take(1_500_000).collect();
    let params = pqvcs_kernel::chunk::ChunkerParams::default();
    let id =
        pqvcs_kernel::chunk::store_file(&batch, HashAlgorithm::Sha384, &data, &params).unwrap();
    batch.finish().unwrap();

    assert_no_temp_files(dir.path());
    assert_eq!(pqvcs_kernel::chunk::read_file(&store, &id).unwrap(), data);
}

#[test]
fn batch_empty_finish_is_ok() {
    let dir = TestDir::new("fs-batch-empty");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    store.batch().finish().unwrap();
    assert!(!dir.path().join("objects").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn batch_finish_sync_failure_removes_every_staged_temp_file() {
    let dir = TestDir::new("fs-batch-sync-failure");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();
    let mut ids = Vec::new();
    for i in 0..LINUX_SYNCFS_THRESHOLD {
        ids.push(
            batch
                .put(&encoded_blob(format!("sync-failure-{i}").as_bytes()))
                .unwrap(),
        );
    }

    // Inject a failure on Phase 1 syncfs (call index 0), before any rename.
    syncfs_hook::fail_on_call(0);
    let err = batch.finish().unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 1);
    assert_no_temp_files(dir.path());
    for id in &ids {
        assert!(!store.contains(id).unwrap());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn batch_finish_small_batches_use_targeted_sync_and_large_batches_use_syncfs() {
    let dir = TestDir::new("fs-batch-syncfs-threshold");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let objects = dir.path().join("objects");
    let alg_dir = objects.join("sha384");

    // Empty batch skips both syncfs and sync_dir calls.
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    store.batch().finish().unwrap();
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());

    // Small batches (below LINUX_SYNCFS_THRESHOLD) use parallel per-file
    // sync_data + targeted sync_dir and zero syncfs calls.
    let mut first_small_bytes = None;
    for count in 1..LINUX_SYNCFS_THRESHOLD {
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let batch = store.batch();
        let mut ids = Vec::with_capacity(count);
        let mut expected_shards = HashSet::new();
        let mut expected_parents = HashSet::new();
        for i in 0..count {
            let bytes = encoded_blob(format!("small-batch-{count}-{i}").as_bytes());
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
            let shard = store.object_path(&id).parent().unwrap().to_path_buf();
            if !shard.exists() {
                record_missing_parents(&shard, &mut expected_parents).unwrap();
            }
            expected_shards.insert(shard);
            let put_id = batch.put(&bytes).unwrap();
            assert_eq!(put_id, id);
            if first_small_bytes.is_none() {
                first_small_bytes = Some(bytes.clone());
            }
            ids.push((id, bytes));
        }
        {
            let state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(state.staged.len(), count);
            assert!(
                state.staged.iter().all(|item| item.file.is_some()),
                "count={count} should retain open file handles below threshold"
            );
        }
        batch.finish().unwrap();

        assert_eq!(syncfs_hook::take_count(), 0, "count={count}");
        assert_eq!(sync_data_hook::take_count(), count, "count={count}");

        let synced_dirs = synced::take();
        assert_eq!(
            synced_dirs.len(),
            expected_shards.len() + expected_parents.len(),
            "count={count}: {synced_dirs:?}"
        );
        let actual_shards: HashSet<PathBuf> = synced_dirs[..expected_shards.len()]
            .iter()
            .cloned()
            .collect();
        assert_eq!(actual_shards, expected_shards, "count={count}");

        let mut expected_parents_ordered: Vec<PathBuf> = expected_parents.into_iter().collect();
        expected_parents_ordered.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
        if count == 1 {
            // First batch on an empty store creates objects/, objects/sha384/,
            // and the shard, so parents are synced deepest-first:
            // alg_dir -> objects -> root.
            assert_eq!(
                expected_parents_ordered,
                vec![alg_dir.clone(), objects.clone(), dir.path().to_path_buf()]
            );
        }
        assert_eq!(
            &synced_dirs[expected_shards.len()..],
            expected_parents_ordered.as_slice(),
            "count={count}"
        );
        assert_no_temp_files(dir.path());
        for (id, bytes) in &ids {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    }

    // Two objects landing in the same existing shard use two-phase syncfs
    // once LINUX_SYNCFS_THRESHOLD <= 2.
    let same_shard_first = encoded_blob(b"same-shard-seed");
    let seed_id = store.put(&same_shard_first).unwrap();
    let target_shard = store.object_path(&seed_id).parent().unwrap().to_path_buf();
    let mut same_shard_objs = Vec::new();
    for n in 0u32.. {
        let bytes = encoded_blob(format!("same-shard-pair-{n}").as_bytes());
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
        if store.object_path(&id).parent().unwrap() == target_shard {
            same_shard_objs.push((id, bytes));
            if same_shard_objs.len() == 2 {
                break;
            }
        }
    }
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    let batch = store.batch();
    for (_, bytes) in &same_shard_objs {
        batch.put(bytes).unwrap();
    }
    batch.finish().unwrap();
    assert_eq!(syncfs_hook::take_count(), 2);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
    assert_no_temp_files(dir.path());

    // Batches at or above LINUX_SYNCFS_THRESHOLD drop retained handles and
    // use exactly 2 syncfs barriers and zero sync_dir / sync_data calls.
    for count in [
        LINUX_SYNCFS_THRESHOLD,
        LINUX_SYNCFS_THRESHOLD + 1,
        BATCH_CHUNK_SIZE * 2 + 17,
    ] {
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let batch = store.batch();
        let mut ids = Vec::with_capacity(count);
        for i in 0..count {
            let bytes = encoded_blob(format!("syncfs-count-{count}-{i}").as_bytes());
            ids.push((batch.put(&bytes).unwrap(), bytes));
        }
        {
            let state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(state.staged.len(), count);
            assert!(
                state.staged.iter().all(|item| item.file.is_none()),
                "count={count} should drop all retained file handles at/above threshold"
            );
        }
        batch.finish().unwrap();
        assert_eq!(syncfs_hook::take_count(), 2, "count={count}");
        assert_eq!(sync_data_hook::take_count(), 0, "count={count}");
        assert!(synced::take().is_empty(), "count={count}");
        assert_no_temp_files(dir.path());
        for (id, bytes) in &ids {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    }

    // Batch containing only already-existing objects skips syncfs, sync_data, and sync_dir.
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    let batch = store.batch();
    batch.put(first_small_bytes.as_ref().unwrap()).unwrap();
    batch.finish().unwrap();
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn batch_finish_small_sync_data_failure_removes_every_staged_temp_file() {
    let dir = TestDir::new("fs-batch-small-sync-data-failure");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();
    let mut ids = Vec::new();
    for i in 0..(LINUX_SYNCFS_THRESHOLD - 1) {
        ids.push(
            batch
                .put(&encoded_blob(format!("small-sync-failure-{i}").as_bytes()))
                .unwrap(),
        );
    }

    synced::take();
    syncfs_hook::reset();
    // Inject failure on the last staged file's sync_data call.
    let fail_index = ids.len().saturating_sub(1);
    sync_data_hook::fail_on_call(fail_index);
    let err = batch.finish().unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 0);
    let sync_data_calls = sync_data_hook::take_count();
    assert!(((fail_index + 1)..=ids.len()).contains(&sync_data_calls));
    assert!(synced::take().is_empty());
    assert_no_temp_files(dir.path());
    for id in &ids {
        assert!(!store.contains(id).unwrap());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn batch_finish_large_rename_failure_cleans_every_unrenamed_temp_file() {
    let dir = TestDir::new("fs-batch-large-rename-failure");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();
    let mut first = None;
    for i in 0..BATCH_CHUNK_SIZE + 5 {
        let encoded = encoded_blob(format!("large-rename-failure-{i}").as_bytes());
        let id = batch.put(&encoded).unwrap();
        first.get_or_insert(id);
    }
    fs::create_dir(store.object_path(first.as_ref().unwrap())).unwrap();

    syncfs_hook::reset();
    let err = batch.finish().unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    // Phase 1 syncfs ran, rename failed on the first item, Phase 2 skipped.
    assert_eq!(syncfs_hook::take_count(), 1);
    assert_no_temp_files(dir.path());
}

#[test]
fn run_bounded_parallel_processes_all_items_and_propagates_errors() {
    run_bounded_parallel::<usize>(&[], |_| Ok(())).unwrap();
    let single = AtomicUsize::new(0);
    run_bounded_parallel(&[1usize], |v| {
        single.fetch_add(*v, Ordering::Relaxed);
        Ok(())
    })
    .unwrap();
    assert_eq!(single.load(Ordering::Relaxed), 1);

    let items: Vec<usize> = (1..=32).collect();
    let sum = AtomicUsize::new(0);
    run_bounded_parallel(&items, |v| {
        sum.fetch_add(*v, Ordering::Relaxed);
        Ok(())
    })
    .unwrap();
    assert_eq!(sum.load(Ordering::Relaxed), 32 * 33 / 2);

    let err = run_bounded_parallel(&items, |v| {
        if *v == 17 {
            return Err(io::Error::other("boom"));
        }
        Ok(())
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Other);
}

#[test]
fn batch_finish_rename_failure_cleans_the_current_and_remaining_temp_files() {
    for failing in [0, 2, 4] {
        let dir = TestDir::new(&format!("fs-batch-rename-failure-{failing}"));
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch();
        let mut objects = Vec::new();
        for i in 0..5 {
            let encoded = encoded_blob(format!("rename-failure-{i}").as_bytes());
            let id = batch.put(&encoded).unwrap();
            objects.push((id, encoded));
        }

        fs::create_dir(store.object_path(&objects[failing].0)).unwrap();
        let err = batch.finish().unwrap_err();
        assert!(matches!(err, KernelError::Io(_)), "{err:?}");
        assert_no_temp_files(dir.path());

        for (i, (id, encoded)) in objects.iter().enumerate() {
            let path = store.object_path(id);
            if i < failing {
                assert_eq!(fs::read(&path).unwrap(), *encoded);
            } else if i == failing {
                assert!(
                    path.is_dir(),
                    "{} is not the blocking directory",
                    path.display()
                );
            } else {
                assert!(
                    !path.exists(),
                    "{} was renamed after the failure",
                    path.display()
                );
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn batch_put_chunk_flush_rename_failure_cleans_every_temp_file() {
    let dir = TestDir::new("fs-batch-put-flush-rename-failure");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();
    let mut first = None;
    for i in 0..BATCH_CHUNK_SIZE - 1 {
        let encoded = encoded_blob(format!("chunk-failure-{i}").as_bytes());
        let id = batch.put(&encoded).unwrap();
        first.get_or_insert(id);
    }
    fs::create_dir(store.object_path(first.as_ref().unwrap())).unwrap();

    let err = batch.put(&encoded_blob(b"chunk-failure-last")).unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_no_temp_files(dir.path());
}

#[test]
fn write_atomically_rename_failure_removes_the_temp_file() {
    let dir = TestDir::new("fs-write-atomically-rename-failure");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let encoded = encoded_blob(b"write-atomically-rename-failure");
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
    let target = store.object_path(&id);
    fs::create_dir_all(&target).unwrap();

    write_atomically(&target, &encoded).unwrap_err();
    assert!(target.is_dir());
    assert_no_temp_files(dir.path());
}

#[test]
fn record_missing_parents_walks_up_to_first_existing_ancestor() {
    let dir = TestDir::new("fs-batch-parents");
    let root = dir.path();
    let objects = root.join("objects");
    let alg = objects.join("sha384");
    let shard = alg.join("ab");

    // Empty root: shard, alg, and objects will all be created, so parents
    // needing sync are alg, objects, and root.
    let mut parents = HashSet::new();
    record_missing_parents(&shard, &mut parents).unwrap();
    assert_eq!(
        parents,
        HashSet::from([alg.clone(), objects.clone(), root.to_path_buf()])
    );

    // Once objects/ exists (as after `ord init`), only alg and objects need sync.
    fs::create_dir_all(&objects).unwrap();
    parents.clear();
    record_missing_parents(&shard, &mut parents).unwrap();
    assert_eq!(parents, HashSet::from([alg.clone(), objects.clone()]));

    // Once objects/<alg>/ exists, only alg needs sync for a new shard.
    fs::create_dir_all(&alg).unwrap();
    parents.clear();
    record_missing_parents(&shard, &mut parents).unwrap();
    assert_eq!(parents, HashSet::from([alg]));
}
