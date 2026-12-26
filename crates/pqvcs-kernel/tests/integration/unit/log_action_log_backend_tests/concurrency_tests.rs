use super::*;

#[test]
fn close_batch_and_metadata_reads_do_not_block_on_append_batch_sync() {
    let w = world();
    let (c, boxed_clock) = clock();
    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    // Batch 1 commits entry 0; Batch 2 blocks mid-sync while readers and
    // `close_batch` query the durable prefix.
    spy.block_batch = Some(BatchBlock {
        batch: 2,
        started: started_tx,
        release: release_rx,
    });
    let inner = ActionLog::open(spy, config(LogKind::Repo), boxed_clock).unwrap();
    let log = ConcurrentActionLog::new(inner);
    let log_key = key();

    let mut rec0 = action(w.alice.key_id(), None, &[b"src/0"]);
    rec0.client_time = 1;
    let s0 = signed(&rec0, &w.alice);
    let env0 = log
        .append(&s0.payload, &s0.signature, w.keys(), w.position())
        .unwrap();
    let pre_root = log.root().unwrap();

    let mut rec1 = action(w.alice.key_id(), None, &[b"src/1"]);
    rec1.client_time = 2;
    let s1 = signed(&rec1, &w.alice);
    let id1 = ALG.digest(&s1.payload);

    let env1 = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let s1 = &s1;
        let log_key = &log_key;
        let release_guard = ReleaseOnDrop(release_tx.clone());

        let writer =
            scope.spawn(move || log.append(&s1.payload, &s1.signature, w.keys(), w.position()));
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("batch 2 did not reach storage.append_batch");

        // While batch 2 is blocked inside `storage.append_batch`, all metadata
        // reads and `close_batch` must complete without blocking and observe
        // only the pre-batch durable prefix (entry 0).
        c.set(T0 + 500);
        assert_eq!(log.len().unwrap(), 1);
        assert!(!log.is_empty().unwrap());
        assert_eq!(log.index_of(&env0.entry_id).unwrap(), Some(0));
        assert_eq!(log.index_of(&id1).unwrap(), None);
        assert_eq!(log.root().unwrap(), pre_root);

        let cp = log.close_batch(log_key).unwrap();
        cp.verify(P, log_key.public()).unwrap();
        let decoded = cp.decode_record().unwrap();
        assert_eq!(decoded.tree_size, 1);
        assert_eq!(decoded.root_hash, pre_root);
        assert_eq!(decoded.time, T0 + 500);

        drop(release_guard);
        writer.join().unwrap().unwrap()
    });

    assert_eq!(env1.index, 1);
    assert_eq!(log.len().unwrap(), 2);
    assert_eq!(log.index_of(&id1).unwrap(), Some(1));
    let post_root = log.root().unwrap();
    assert_ne!(post_root, pre_root);

    let post_cp = log.close_batch(&log_key).unwrap().decode_record().unwrap();
    assert_eq!(post_cp.tree_size, 2);
    assert_eq!(post_cp.root_hash, post_root);
}

#[test]
fn failed_append_batch_preserves_read_state_and_failed_rollback_poisons_storage() {
    use std::io::{Seek, SeekFrom, Write};

    use pqvcs_kernel::log::frames::{self, AppendIo, AppendState, Frame, TailRule};

    struct FaultAppendIo {
        file: std::fs::File,
        fail_write: bool,
        fail_truncate: bool,
    }

    impl AppendIo for FaultAppendIo {
        fn seek_to(&mut self, offset: u64) -> io::Result<()> {
            self.file.seek(SeekFrom::Start(offset)).map(|_| ())
        }

        fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
            if self.fail_write {
                let partial = frame.len().min(5);
                self.file.write_all(&frame[..partial])?;
                return Err(io::Error::other("injected write failure"));
            }
            self.file.write_all(frame)
        }

        fn sync_data(&mut self) -> io::Result<()> {
            self.file.sync_data()
        }

        fn truncate(&mut self, len: u64) -> io::Result<()> {
            if self.fail_truncate {
                return Err(io::Error::other("injected rollback truncate failure"));
            }
            self.file.set_len(len)
        }
    }

    struct FaultFileStorage {
        io: FaultAppendIo,
        frames: Vec<Frame>,
        end: u64,
        append_state: AppendState,
        entries: Vec<StoredEntry>,
        fail_on_batch: std::collections::HashMap<usize, bool>,
        batch_calls: usize,
    }

    impl FaultFileStorage {
        fn open(path: &std::path::Path) -> Self {
            let opened =
                frames::open(path, TailRule::M1, |body| StoredEntry::decode(body).ok()).unwrap();
            Self {
                io: FaultAppendIo {
                    file: opened.file,
                    fail_write: false,
                    fail_truncate: false,
                },
                frames: opened.frames,
                end: opened.end,
                append_state: AppendState::default(),
                entries: opened.bodies,
                fail_on_batch: std::collections::HashMap::new(),
                batch_calls: 0,
            }
        }
    }

    impl LogStorage for FaultFileStorage {
        fn append(&mut self, stored: &StoredEntry) -> Result<(), KernelError> {
            self.append_batch(std::slice::from_ref(stored))
        }

        fn append_batch(&mut self, entries: &[StoredEntry]) -> Result<(), KernelError> {
            self.batch_calls += 1;
            if let Some(&fail_truncate) = self.fail_on_batch.get(&self.batch_calls) {
                self.io.fail_write = true;
                self.io.fail_truncate = fail_truncate;
            } else {
                self.io.fail_write = false;
                self.io.fail_truncate = false;
            }
            frames::append_batch_with(
                &mut self.io,
                &mut self.frames,
                &mut self.end,
                &mut self.append_state,
                entries,
                StoredEntry::encoded_len_hint,
                |entry, buf| Ok(entry.encode_into(buf)?),
            )?;
            self.entries.extend_from_slice(entries);
            Ok(())
        }

        fn len(&self) -> u64 {
            self.entries.len() as u64
        }

        fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
            self.entries
                .get(index as usize)
                .cloned()
                .ok_or(KernelError::InvalidParams("log index out of range"))
        }

        fn iter(&self) -> Box<dyn Iterator<Item = Result<StoredEntry, KernelError>> + '_> {
            Box::new(self.entries.iter().cloned().map(Ok))
        }
    }

    let dir = TestDir::new("concurrent-fault-rollback");
    let path = dir.path().join("log.bin");
    let mut storage = FaultFileStorage::open(&path);
    // Batch 2 fails write with successful rollback; Batch 4 fails write AND rollback.
    storage.fail_on_batch.insert(2, false);
    storage.fail_on_batch.insert(4, true);

    let w = world();
    let log_key = key();
    let inner = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    // Batch 1 succeeds.
    let mut r0 = action(w.alice.key_id(), None, &[b"src/0"]);
    r0.client_time = 1;
    let s0 = signed(&r0, &w.alice);
    let env0 = log
        .append(&s0.payload, &s0.signature, w.keys(), w.position())
        .unwrap();
    let pre_root = log.root().unwrap();

    // Batch 2 fails write; rollback succeeds -> read state stays at entry 0.
    let mut r1 = action(w.alice.key_id(), None, &[b"src/1"]);
    r1.client_time = 2;
    let s1 = signed(&r1, &w.alice);
    let id1 = ALG.digest(&s1.payload);
    assert!(matches!(
        log.append(&s1.payload, &s1.signature, w.keys(), w.position()),
        Err(KernelError::Io(_))
    ));
    assert_eq!(log.len().unwrap(), 1);
    assert_eq!(log.root().unwrap(), pre_root);
    assert_eq!(log.index_of(&env0.entry_id).unwrap(), Some(0));
    assert_eq!(log.index_of(&id1).unwrap(), None);
    let cp = log.close_batch(&log_key).unwrap().decode_record().unwrap();
    assert_eq!(cp.tree_size, 1);
    assert_eq!(cp.root_hash, pre_root);

    // Batch 3 retries r1 and succeeds.
    let env1 = log
        .append(&s1.payload, &s1.signature, w.keys(), w.position())
        .unwrap();
    assert_eq!(env1.index, 1);
    let root_after_1 = log.root().unwrap();

    // Batch 4 fails write AND rollback -> AppendRollbackUncertain, read state unchanged.
    let mut r2 = action(w.alice.key_id(), None, &[b"src/2"]);
    r2.client_time = 3;
    let s2 = signed(&r2, &w.alice);
    let id2 = ALG.digest(&s2.payload);
    assert!(matches!(
        log.append(&s2.payload, &s2.signature, w.keys(), w.position()),
        Err(KernelError::AppendRollbackUncertain { .. })
    ));
    assert_eq!(log.len().unwrap(), 2);
    assert_eq!(log.root().unwrap(), root_after_1);
    assert_eq!(log.index_of(&id2).unwrap(), None);
    let cp2 = log.close_batch(&log_key).unwrap().decode_record().unwrap();
    assert_eq!(cp2.tree_size, 2);
    assert_eq!(cp2.root_hash, root_after_1);

    // Batch 5 must be refused with AppendStateUncertain.
    let mut r3 = action(w.alice.key_id(), None, &[b"src/3"]);
    r3.client_time = 4;
    let s3 = signed(&r3, &w.alice);
    assert!(matches!(
        log.append(&s3.payload, &s3.signature, w.keys(), w.position()),
        Err(KernelError::AppendStateUncertain)
    ));
    assert_eq!(log.len().unwrap(), 2);
}
