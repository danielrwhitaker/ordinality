use super::*;

#[test]
fn small_file_batching_uses_put_batch_and_validates_store_responses() {
    use std::cell::{Cell, RefCell};

    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        batch_sizes: RefCell<Vec<usize>>,
        single_puts: Cell<usize>,
    }

    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.single_puts.set(self.single_puts.get() + 1);
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
        fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
            self.batch_sizes.borrow_mut().push(encoded.len());
            self.inner.put_batch(encoded)
        }
    }

    let f = setup();
    let total_files = SMALL_BATCH_MAX_FILES * 2 + 12;
    for i in 0..total_files {
        let mut payload = vec![(i % 251) as u8; 4_096];
        payload[0] = (i & 0xff) as u8;
        payload[1] = ((i >> 8) & 0xff) as u8;
        write(&f, &format!("src/file_{i:04}.txt"), &payload);
    }

    let batch = f.repo.store().batch();
    let counting = CountingStore {
        inner: &batch,
        batch_sizes: RefCell::new(Vec::new()),
        single_puts: Cell::new(0),
    };
    let scan = scan_revision_with_store_and_rules(
        &f.repo,
        &f.idx,
        &[],
        &[],
        &counting,
        None,
        GitWcRules::default(),
        None,
    )
    .unwrap();
    let sizes = counting.batch_sizes.borrow().clone();
    batch.finish().unwrap();

    assert_eq!(
        sizes,
        vec![SMALL_BATCH_MAX_FILES, SMALL_BATCH_MAX_FILES, 12]
    );
    assert!(scan.changed.is_some());
    assert_eq!(scan.state.records.len(), total_files);

    // Wrong-length put_batch response -> InvalidParams.
    struct ShortBatchStore<'a>(&'a dyn ObjectStore);
    impl ObjectStore for ShortBatchStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.0.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.0.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.0.contains(id)
        }
        fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
            let mut ids = self.0.put_batch(encoded)?;
            ids.pop();
            Ok(ids)
        }
    }
    let err = scan_revision_with_store_and_rules(
        &f.repo,
        &f.idx,
        &[],
        &[],
        &ShortBatchStore(f.repo.store()),
        None,
        GitWcRules::default(),
        None,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        CliError::Kernel(KernelError::InvalidParams(_))
    ));

    // Wrong hash algorithm returned by put_batch -> InvalidParams.
    struct WrongAlgStore<'a> {
        inner: &'a dyn ObjectStore,
        other_alg: HashAlgorithm,
    }
    impl ObjectStore for WrongAlgStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
        fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
            Ok(encoded
                .iter()
                .map(|bytes| ObjectId::of_encoded(self.other_alg, bytes))
                .collect())
        }
    }
    let other_alg = if f.repo.config().hash == HashAlgorithm::Sha384 {
        HashAlgorithm::Sha512
    } else {
        HashAlgorithm::Sha384
    };
    let err = scan_revision_with_store_and_rules(
        &f.repo,
        &f.idx,
        &[],
        &[],
        &WrongAlgStore {
            inner: f.repo.store(),
            other_alg,
        },
        None,
        GitWcRules::default(),
        None,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        CliError::Kernel(KernelError::InvalidParams(_))
    ));
}

#[test]
fn small_file_batching_is_bit_identical_across_boundaries_and_path_states() {
    use pqvcs_kernel::chunk::store_file;

    let f = setup();
    let threshold = CHUNK_THRESHOLD as usize;
    let empty_bytes: Vec<u8> = Vec::new();
    let small_bytes = b"small regular file payload".to_vec();
    let below_threshold: Vec<u8> = (0..threshold - 1).map(|i| (i % 251) as u8).collect();
    let at_threshold: Vec<u8> = (0..threshold).map(|i| ((i * 7) % 251) as u8).collect();
    let symlink_as_file_bytes = b"../target/path".to_vec();
    let pending_disk_bytes = b"pending on disk".to_vec();
    let conflict_written_bytes = b"<<<<<<< conflict\n=======\n>>>>>>>\n".to_vec();

    write(&f, "a_empty.txt", &empty_bytes);
    write(&f, "b_small.txt", &small_bytes);
    write(&f, "c_below_1m.bin", &below_threshold);
    write(&f, "d_exact_1m.bin", &at_threshold);
    write(&f, "e_link_as_file", &symlink_as_file_bytes);
    write(&f, "f_pending.txt", &pending_disk_bytes);
    write(&f, "g_conflict.txt", &conflict_written_bytes);

    let store = f.repo.store();
    let alg = f.repo.config().hash;
    let params = ChunkerParams::default();
    let wanted_id = store_file(store, alg, b"wanted content", &params).unwrap();
    let pending_disk_id = store_file(store, alg, &pending_disk_bytes, &params).unwrap();
    let conflict_written_id = store_file(store, alg, &conflict_written_bytes, &params).unwrap();
    let conflict_obj_id = store_file(store, alg, b"conflict object placeholder", &params).unwrap();

    // Seed stale WC_State records for SymlinkAsFile, Pending, and ConflictWritten
    // (mtime_ns = 0 forces every file through the read + batch path).
    let mut seeded = WcState::new(0);
    seeded.records.insert(
        b"e_link_as_file".to_vec(),
        WcRecord {
            state: PathState::SymlinkAsFile {
                target: wanted_id.clone(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    seeded.records.insert(
        b"f_pending.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: Some(Entry {
                    kind: EntryKind::File,
                    target: wanted_id.clone(),
                }),
                disk: pending_disk_id.clone(),
                reason: b"locked".to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    seeded.records.insert(
        b"g_conflict.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: conflict_obj_id.clone(),
                written: Some(conflict_written_id.clone()),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );

    // Run once via FsStoreBatch (parallel put_batch) and once via a serial-put wrapper.
    struct SerialStore<'a>(&'a dyn ObjectStore);
    impl ObjectStore for SerialStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.0.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.0.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.0.contains(id)
        }
    }

    let batch = store.batch();
    let batched_scan = scan_revision_with_store_and_rules(
        &f.repo,
        &f.idx,
        &[],
        &[],
        &batch,
        Some(1_700_000_000_000),
        GitWcRules::default(),
        Some(seeded.clone()),
    )
    .unwrap();
    batch.finish().unwrap();

    let serial_scan = scan_revision_with_store_and_rules(
        &f.repo,
        &f.idx,
        &[],
        &[],
        &SerialStore(store),
        Some(1_700_000_000_000),
        GitWcRules::default(),
        Some(seeded),
    )
    .unwrap();

    assert_eq!(batched_scan.changed, serial_scan.changed);
    assert_eq!(batched_scan.state.records, serial_scan.state.records);
    assert_eq!(batched_scan.report, serial_scan.report);

    // Verify exact expected ObjectIds and PathStates.
    let (_, rev_id) = batched_scan.changed.unwrap();
    let rev = Change::decode(&store.get(&rev_id).unwrap()).unwrap();
    let root_tree = Tree::decode(&store.get(&rev.tree).unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flatten(store, &root_tree, &mut flat, None, EmptyDirs::Omit).unwrap();

    assert_eq!(
        flat[b"a_empty.txt".as_slice()].target,
        store_file(store, alg, &empty_bytes, &params).unwrap()
    );
    assert_eq!(
        flat[b"b_small.txt".as_slice()].target,
        store_file(store, alg, &small_bytes, &params).unwrap()
    );
    assert_eq!(
        flat[b"c_below_1m.bin".as_slice()].target,
        store_file(store, alg, &below_threshold, &params).unwrap()
    );
    assert_eq!(
        flat[b"d_exact_1m.bin".as_slice()].target,
        store_file(store, alg, &at_threshold, &params).unwrap()
    );
    assert_eq!(flat[b"e_link_as_file".as_slice()].kind, EntryKind::Symlink);
    assert_eq!(
        flat[b"e_link_as_file".as_slice()].target,
        store_file(store, alg, &symlink_as_file_bytes, &params).unwrap()
    );
    assert!(matches!(
        &batched_scan.state.records[b"e_link_as_file".as_slice()].state,
        PathState::SymlinkAsFile { .. }
    ));
    assert_eq!(flat[b"f_pending.txt".as_slice()].target, wanted_id);
    assert!(matches!(
        &batched_scan.state.records[b"f_pending.txt".as_slice()].state,
        PathState::Pending { disk, .. } if *disk == pending_disk_id
    ));
    assert_eq!(flat[b"g_conflict.txt".as_slice()].kind, EntryKind::Conflict);
    assert_eq!(flat[b"g_conflict.txt".as_slice()].target, conflict_obj_id);
    assert!(matches!(
        &batched_scan.state.records[b"g_conflict.txt".as_slice()].state,
        PathState::ConflictWritten { written: Some(w), .. } if *w == conflict_written_id
    ));
}

#[test]
fn small_file_scan_handles_growth_vanish_symlink_and_fifo_races() {
    use pqvcs_kernel::chunk::store_file;

    let f = setup();
    let store = f.repo.store();
    let alg = f.repo.config().hash;
    let params = ChunkerParams::default();

    // Create a tiny file to borrow a `< CHUNK_THRESHOLD` Metadata snapshot.
    write(&f, "tiny.txt", b"small");
    let small_meta = fs::symlink_metadata(root(&f).join("tiny.txt")).unwrap();
    assert!(small_meta.len() < CHUNK_THRESHOLD);

    // 1. File grows past CHUNK_THRESHOLD between symlink_metadata and read.
    let grown_bytes: Vec<u8> = (0..(CHUNK_THRESHOLD as usize + 4_096))
        .map(|i| ((i * 13) % 251) as u8)
        .collect();
    write(&f, "grown.bin", &grown_bytes);
    let expected_grown_id = store_file(store, alg, &grown_bytes, &params).unwrap();

    // 2. File vanishes between symlink_metadata and open_read_only.
    let vanished_path = root(&f).join("vanished.txt");

    let old = BTreeMap::new();
    let old_state = WcState::default();
    let include: Vec<Vec<u8>> = Vec::new();
    let mut scan = Scan {
        batch: store,
        alg,
        params,
        max_new: 0,
        include: &include,
        path_scope: Vec::new(),
        scope_folded: Vec::new(),
        old: &old,
        old_state: &old_state,
        started: 0,
        rules: IgnoreRules::new(),
        symlinks_as_files: false,
        folding: NameFolding::default(),
        skip_paths: BTreeSet::new(),
        skip_folded: BTreeSet::new(),
        new: BTreeMap::new(),
        visited_records: Vec::new(),
        upserts: BTreeMap::new(),
        gains_freshness: false,
        watch_seen: HashSet::new(),
        seen: HashSet::new(),
        kept: Vec::new(),
        small_batch: Vec::new(),
        small_batch_bytes: 0,
        read_buf: Vec::new(),
        report: SnapshotReport::default(),
    };

    // Simulate growth race.
    scan.seen.insert(b"grown.bin");
    scan.file(
        &root(&f).join("grown.bin"),
        b"grown.bin".to_vec(),
        &small_meta,
        None,
        None,
    )
    .unwrap();
    scan.flush_small_batch().unwrap();
    assert_eq!(scan.new[b"grown.bin".as_slice()].target, expected_grown_id);
    assert_eq!(
        scan.upserts[b"grown.bin".as_slice()].size,
        grown_bytes.len() as u64
    );
    assert_eq!(scan.upserts[b"grown.bin".as_slice()].fingerprint, None);

    // Simulate vanish race.
    scan.seen.insert(b"vanished.txt");
    scan.file(
        &vanished_path,
        b"vanished.txt".to_vec(),
        &small_meta,
        None,
        None,
    )
    .unwrap();
    assert!(!scan.seen.contains(b"vanished.txt".as_slice()));
    assert!(!scan.new.contains_key(b"vanished.txt".as_slice()));
    assert!(scan.report.warnings.is_empty());

    // Simulate symlink and FIFO replacement races on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let link_path = root(&f).join("replaced_by_symlink");
        symlink(root(&f).join("tiny.txt"), &link_path).unwrap();
        scan.seen.insert(b"replaced_by_symlink");
        scan.file(
            &link_path,
            b"replaced_by_symlink".to_vec(),
            &small_meta,
            None,
            None,
        )
        .unwrap();
        assert!(!scan.new.contains_key(b"replaced_by_symlink".as_slice()));
        assert!(scan.kept.contains(&b"replaced_by_symlink".to_vec()));
        assert!(scan.report.warnings.iter().any(|w| matches!(
            w,
            Warning::Unreadable { path, .. } if path == b"replaced_by_symlink"
        )));

        let fifo_path = root(&f).join("replaced_by_fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status();
        if status.is_ok_and(|s| s.success()) {
            scan.seen.insert(b"replaced_by_fifo");
            scan.file(
                &fifo_path,
                b"replaced_by_fifo".to_vec(),
                &small_meta,
                None,
                None,
            )
            .unwrap();
            assert!(!scan.new.contains_key(b"replaced_by_fifo".as_slice()));
            assert!(scan.kept.contains(&b"replaced_by_fifo".to_vec()));
            assert!(scan.report.warnings.iter().any(|w| matches!(
                w,
                Warning::Unreadable { path, .. } if path == b"replaced_by_fifo"
            )));
        }
    }
}
