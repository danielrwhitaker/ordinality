use super::*;
use fastcdc::v2020;
use pqvcs_kernel::chunk::cdc::{rounded_log2, select_masks};

#[test]
fn store_file_pipelined_matches_serial_and_single_chunk_manifests() {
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

    // Small chunks over 2 MiB produce > MAX_BATCH_CHUNKS (64), exercising multiple windows.
    let data = filler(2 * MIB);
    let params = ChunkerParams {
        min: 8 << 10,
        avg: 16 << 10,
        max: 32 << 10,
        normalization: 1,
    };

    // Build reference manifest via the direct serial path.
    let serial_store = MemoryStore::new(HashAlgorithm::Sha384);
    let cdc = FastCDC::with_level(
        &data,
        params.min as usize,
        params.avg as usize,
        params.max as usize,
        v2020::Normalization::Level1,
    );
    let serial_chunks = store_chunks_serial(
        &serial_store,
        HashAlgorithm::Sha384,
        cdc.map(|c| slice_chunk(&data, c.offset, c.length)),
    )
    .unwrap();
    assert!(serial_chunks.len() > MAX_BATCH_CHUNKS);
    let expected_manifest = FileManifest {
        chunker_id: CHUNKER_ID.to_owned(),
        params,
        total_length: data.len() as u64,
        chunks: serial_chunks,
    };
    let expected_manifest_bytes = expected_manifest.encode().unwrap();
    let expected_id = serial_store.put(&expected_manifest_bytes).unwrap();

    // Pipelined MemoryStore.
    let mem = MemoryStore::new(HashAlgorithm::Sha384);
    let mem_id = store_file(&mem, HashAlgorithm::Sha384, &data, &params).unwrap();
    assert_eq!(mem_id, expected_id);
    assert_eq!(mem.get(&mem_id).unwrap(), expected_manifest_bytes);
    assert_eq!(read_file(&mem, &mem_id).unwrap(), data);

    // Pipelined FsStore.
    let dir_fs = pqvcs_kernel_test_support::unit_test_dir::TestDir::new("chunk-pipelined-fs");
    let fs_store = pqvcs_kernel::store::FsStore::new(dir_fs.path(), HashAlgorithm::Sha384);
    let fs_id = store_file(&fs_store, HashAlgorithm::Sha384, &data, &params).unwrap();
    assert_eq!(fs_id, expected_id);
    assert_eq!(fs_store.get(&fs_id).unwrap(), expected_manifest_bytes);
    assert_eq!(read_file(&fs_store, &fs_id).unwrap(), data);

    // Pipelined FsStoreBatch.
    let dir_batch = pqvcs_kernel_test_support::unit_test_dir::TestDir::new("chunk-pipelined-batch");
    let fs_store_b = pqvcs_kernel::store::FsStore::new(dir_batch.path(), HashAlgorithm::Sha384);
    let batch = fs_store_b.batch();
    let batch_id = store_file(&batch, HashAlgorithm::Sha384, &data, &params).unwrap();
    batch.finish().unwrap();
    assert_eq!(batch_id, expected_id);
    assert_eq!(fs_store_b.get(&batch_id).unwrap(), expected_manifest_bytes);
    assert_eq!(read_file(&fs_store_b, &batch_id).unwrap(), data);

    // Pipelined !Sync store.
    let non_sync = NonSyncStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        puts: RefCell::new(0),
    };
    let ns_id = store_file(&non_sync, HashAlgorithm::Sha384, &data, &params).unwrap();
    assert_eq!(ns_id, expected_id);
    assert_eq!(non_sync.get(&ns_id).unwrap(), expected_manifest_bytes);
    assert!(*non_sync.puts.borrow() > MAX_BATCH_CHUNKS);
    assert_eq!(read_file(&non_sync, &ns_id).unwrap(), data);

    // Single-chunk file >= CHUNK_THRESHOLD takes the direct no-thread path.
    let single_data = filler(MIB);
    let single_params = ChunkerParams {
        min: MIB as u32,
        avg: MIB as u32,
        max: MIB as u32,
        normalization: 1,
    };
    let single_mem = MemoryStore::new(HashAlgorithm::Sha384);
    let single_id = store_file(
        &single_mem,
        HashAlgorithm::Sha384,
        &single_data,
        &single_params,
    )
    .unwrap();
    let single_manifest = manifest_of(&single_mem, &single_id);
    assert_eq!(single_manifest.chunks.len(), 1);
    assert_eq!(read_file(&single_mem, &single_id).unwrap(), single_data);
}

#[test]
fn store_file_chunked_rejects_mismatched_algorithm_across_stores() {
    use std::cell::RefCell;

    struct NonSyncStore {
        inner: MemoryStore,
        _marker: RefCell<()>,
    }

    impl ObjectStore for NonSyncStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let data = filler(2 * MIB);
    let params = ChunkerParams::default();

    let mem = MemoryStore::new(HashAlgorithm::Sha512);
    assert!(matches!(
        store_file(&mem, HashAlgorithm::Sha384, &data, &params),
        Err(KernelError::InvalidParams(_))
    ));

    let dir = pqvcs_kernel_test_support::unit_test_dir::TestDir::new("chunk-alg-mismatch-fs");
    let fs_store = pqvcs_kernel::store::FsStore::new(dir.path(), HashAlgorithm::Sha512);
    assert!(matches!(
        store_file(&fs_store, HashAlgorithm::Sha384, &data, &params),
        Err(KernelError::InvalidParams(_))
    ));

    let batch = fs_store.batch();
    assert!(matches!(
        store_file(&batch, HashAlgorithm::Sha384, &data, &params),
        Err(KernelError::InvalidParams(_))
    ));
    batch.finish().unwrap();

    let non_sync = NonSyncStore {
        inner: MemoryStore::new(HashAlgorithm::Sha512),
        _marker: RefCell::new(()),
    };
    assert!(matches!(
        store_file(&non_sync, HashAlgorithm::Sha384, &data, &params),
        Err(KernelError::InvalidParams(_))
    ));
}

#[test]
fn run_pipelined_chunks_reports_lowest_index_error_deterministically() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let payloads: Vec<Vec<u8>> = (0..32)
        .map(|i| format!("chunk-payload-{i}").into_bytes())
        .collect();
    let iter = payloads.iter().map(|p| Ok((p.as_slice(), p.len() as u64)));

    let err = run_pipelined_chunks(&store, HashAlgorithm::Sha384, iter, 4, |idx, content| {
        if idx == 7 {
            // Delay index 7 so higher-index errors arrive at the consumer first.
            std::thread::sleep(std::time::Duration::from_millis(20));
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &idx.to_be_bytes());
            return Err(KernelError::NotFound(id));
        }
        if idx == 19 || idx == 25 {
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &idx.to_be_bytes());
            return Err(KernelError::NotFound(id));
        }
        hash_chunk(HashAlgorithm::Sha384, content)
    })
    .unwrap_err();

    let expected = ObjectId::of_encoded(HashAlgorithm::Sha384, &7usize.to_be_bytes());
    assert!(
        matches!(err, KernelError::NotFound(ref id) if *id == expected),
        "expected lowest-index error for index 7, got {err:?}"
    );
}

#[test]
fn run_pipelined_chunks_propagates_worker_panic_without_deadlock() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let payloads: Vec<Vec<u8>> = (0..96)
        .map(|i| format!("panic-payload-{i}").into_bytes())
        .collect();
    let iter = payloads.iter().map(|p| Ok((p.as_slice(), p.len() as u64)));

    let err = run_pipelined_chunks(&store, HashAlgorithm::Sha384, iter, 3, |idx, content| {
        if idx == 5 {
            panic!("synthetic worker panic for deadlock regression test");
        }
        hash_chunk(HashAlgorithm::Sha384, content)
    })
    .unwrap_err();

    assert!(
        matches!(err, KernelError::Io(_)),
        "expected Io error for worker panic, got {err:?}"
    );
}

#[test]
fn store_file_reader_uses_put_batch_and_read_file_to_writer_uses_get_batch() {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    struct CountingBatchStore {
        inner: MemoryStore,
        put_calls: Cell<usize>,
        put_batch_calls: Cell<usize>,
        put_prepared_batch_calls: Cell<usize>,
        max_put_prepared_batch: Cell<usize>,
        get_calls: Cell<usize>,
        get_batch_calls: Cell<usize>,
        max_get_batch: Cell<usize>,
    }

    impl CountingBatchStore {
        fn new() -> Self {
            Self {
                inner: MemoryStore::new(HashAlgorithm::Sha384),
                put_calls: Cell::new(0),
                put_batch_calls: Cell::new(0),
                put_prepared_batch_calls: Cell::new(0),
                max_put_prepared_batch: Cell::new(0),
                get_calls: Cell::new(0),
                get_batch_calls: Cell::new(0),
                max_get_batch: Cell::new(0),
            }
        }

        fn reset_counts(&self) {
            self.put_calls.set(0);
            self.put_batch_calls.set(0);
            self.put_prepared_batch_calls.set(0);
            self.max_put_prepared_batch.set(0);
            self.get_calls.set(0);
            self.get_batch_calls.set(0);
            self.max_get_batch.set(0);
        }
    }

    impl ObjectStore for CountingBatchStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.put_calls.set(self.put_calls.get() + 1);
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.get_calls.set(self.get_calls.get() + 1);
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }

        fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
            self.put_batch_calls.set(self.put_batch_calls.get() + 1);
            self.inner.put_batch(encoded)
        }

        fn put_prepared_batch(
            &self,
            objects: Vec<pqvcs_kernel::store::PreparedObject>,
        ) -> Result<Vec<ObjectId>, KernelError> {
            self.put_prepared_batch_calls
                .set(self.put_prepared_batch_calls.get() + 1);
            self.max_put_prepared_batch
                .set(self.max_put_prepared_batch.get().max(objects.len()));
            self.inner.put_prepared_batch(objects)
        }

        fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
            self.get_batch_calls.set(self.get_batch_calls.get() + 1);
            self.max_get_batch
                .set(self.max_get_batch.get().max(ids.len()));
            self.inner.get_batch(ids)
        }
    }

    struct NonSendReader {
        inner: io::Cursor<Vec<u8>>,
        _not_send: Rc<RefCell<()>>,
    }

    impl io::Read for NonSendReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf)
        }
    }

    // Small chunks over 2 MiB exceed MAX_BATCH_CHUNKS (64), exercising multiple windows.
    let data = filler(2 * MIB);
    let params = ChunkerParams {
        min: 8 << 10,
        avg: 16 << 10,
        max: 32 << 10,
        normalization: 1,
    };

    let ref_store = MemoryStore::new(HashAlgorithm::Sha384);
    let expected_id = store_file(&ref_store, HashAlgorithm::Sha384, &data, &params).unwrap();

    let store = CountingBatchStore::new();
    let reader = NonSendReader {
        inner: io::Cursor::new(data.clone()),
        _not_send: Rc::new(RefCell::new(())),
    };
    let (stream_id, stream_len) =
        store_file_reader(&store, HashAlgorithm::Sha384, reader, &params).unwrap();
    assert_eq!(stream_id, expected_id);
    assert_eq!(stream_len, data.len() as u64);
    assert_eq!(
        store.put_batch_calls.get(),
        0,
        "store_file_reader should use put_prepared_batch, not put_batch"
    );
    assert!(
        store.put_prepared_batch_calls.get() >= 2,
        "expected multiple put_prepared_batch windows, got {}",
        store.put_prepared_batch_calls.get()
    );
    assert!(store.max_put_prepared_batch.get() <= MAX_BATCH_CHUNKS);
    assert_eq!(store.put_calls.get(), 1, "only root manifest uses put");
    assert_eq!(
        store.inner.get(&stream_id).unwrap(),
        ref_store.get(&expected_id).unwrap()
    );

    // read_file_to_writer fetches manifest chunks via get_batch in bounded windows.
    store.reset_counts();
    let mut out = Vec::new();
    let written = read_file_to_writer(&store, &stream_id, &mut out).unwrap();
    assert_eq!(written, data.len() as u64);
    assert_eq!(out, data);
    assert_eq!(store.get_calls.get(), 1, "only root manifest uses get");
    assert!(
        store.get_batch_calls.get() >= 2,
        "expected multiple get_batch windows, got {}",
        store.get_batch_calls.get()
    );
    assert!(store.max_get_batch.get() <= MAX_BATCH_CHUNKS);

    // read_file_prefix remains strictly lazy: 2 get calls (manifest + first chunk) and 0 get_batch calls.
    store.reset_counts();
    let prefix = read_file_prefix(&store, &stream_id, 4_096).unwrap();
    assert_eq!(prefix, &data[..4_096]);
    assert_eq!(store.get_calls.get(), 2);
    assert_eq!(store.get_batch_calls.get(), 0);

    // Single-chunk manifest uses put and get directly without batch calls.
    let single_data = filler(MIB);
    let single_params = ChunkerParams {
        min: MIB as u32,
        avg: MIB as u32,
        max: MIB as u32,
        normalization: 1,
    };
    store.reset_counts();
    let (single_id, single_len) = store_file_reader(
        &store,
        HashAlgorithm::Sha384,
        io::Cursor::new(&single_data),
        &single_params,
    )
    .unwrap();
    assert_eq!(single_len, single_data.len() as u64);
    assert_eq!(store.put_batch_calls.get(), 0);
    assert_eq!(store.put_prepared_batch_calls.get(), 0);
    assert_eq!(
        store.put_calls.get(),
        2,
        "single-chunk manifest uses put for chunk and manifest"
    );

    store.reset_counts();
    let mut single_out = Vec::new();
    let single_written = read_file_to_writer(&store, &single_id, &mut single_out).unwrap();
    assert_eq!(single_written, single_data.len() as u64);
    assert_eq!(single_out, single_data);
    assert_eq!(store.get_batch_calls.get(), 0);
    assert_eq!(store.get_calls.get(), 2);
}

#[test]
fn store_file_reader_and_read_file_to_writer_batch_error_paths() {
    use std::cell::Cell;

    struct ShortPutBatchStore {
        inner: MemoryStore,
        put_batch_calls: Cell<usize>,
    }
    impl ObjectStore for ShortPutBatchStore {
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
            self.put_batch_calls.set(self.put_batch_calls.get() + 1);
            let mut ids = self.inner.put_batch(encoded)?;
            ids.pop();
            Ok(ids)
        }
        fn put_prepared_batch(
            &self,
            objects: Vec<pqvcs_kernel::store::PreparedObject>,
        ) -> Result<Vec<ObjectId>, KernelError> {
            let mut ids = self.inner.put_prepared_batch(objects)?;
            ids.pop();
            Ok(ids)
        }
    }

    struct ShortGetBatchStore(MemoryStore);
    impl ObjectStore for ShortGetBatchStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.0.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.0.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.0.contains(id)
        }
        fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
            let mut vals = self.0.get_batch(ids)?;
            vals.pop();
            Ok(vals)
        }
    }

    struct FailingWriter {
        remaining: usize,
    }
    impl io::Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "synthetic write error",
                ));
            }
            let n = buf.len().min(self.remaining);
            self.remaining -= n;
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let data = filler(2 * MIB);
    let params = ChunkerParams::default();

    // Short put_prepared_batch response -> InvalidParams, with zero put_batch calls.
    let short_put = ShortPutBatchStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        put_batch_calls: Cell::new(0),
    };
    assert!(matches!(
        store_file_reader(
            &short_put,
            HashAlgorithm::Sha384,
            io::Cursor::new(&data),
            &params
        ),
        Err(KernelError::InvalidParams(_))
    ));
    assert_eq!(short_put.put_batch_calls.get(), 0);

    // Wrong hash algorithm from store -> InvalidParams.
    let wrong_alg = MemoryStore::new(HashAlgorithm::Sha512);
    assert!(matches!(
        store_file_reader(
            &wrong_alg,
            HashAlgorithm::Sha384,
            io::Cursor::new(&data),
            &params
        ),
        Err(KernelError::InvalidParams(_))
    ));

    // Short get_batch response -> Integrity(manifest_id).
    let inner = MemoryStore::new(HashAlgorithm::Sha384);
    let id = store_file(&inner, HashAlgorithm::Sha384, &data, &params).unwrap();
    let short_get = ShortGetBatchStore(inner);
    let mut sink = Vec::new();
    assert!(matches!(
        read_file_to_writer(&short_get, &id, &mut sink),
        Err(KernelError::Integrity(ref bad)) if *bad == id
    ));

    // Non-file object (Chunk) -> InvalidParams.
    let chunk_id = short_get.0.put(&encode_chunk(b"hello").unwrap()).unwrap();
    assert!(matches!(
        read_file_to_writer(&short_get.0, &chunk_id, &mut sink),
        Err(KernelError::InvalidParams(_))
    ));

    // Mid-window writer error stops streaming and surfaces KernelError::Io.
    struct WindowCountStore {
        inner: MemoryStore,
        get_batch_calls: Cell<usize>,
    }
    impl ObjectStore for WindowCountStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
        fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
            self.get_batch_calls.set(self.get_batch_calls.get() + 1);
            self.inner.get_batch(ids)
        }
    }
    let small_params = ChunkerParams {
        min: 8 << 10,
        avg: 16 << 10,
        max: 32 << 10,
        normalization: 1,
    };
    let wc_store = WindowCountStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        get_batch_calls: Cell::new(0),
    };
    let multi_win_id =
        store_file(&wc_store.inner, HashAlgorithm::Sha384, &data, &small_params).unwrap();
    let mut failing = FailingWriter { remaining: 1024 };
    assert!(matches!(
        read_file_to_writer(&wc_store, &multi_win_id, &mut failing),
        Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::BrokenPipe
    ));
    assert_eq!(
        wc_store.get_batch_calls.get(),
        1,
        "should stop after first window when writer fails mid-window"
    );

    // Deterministic lowest-index corruption error across multiple corrupt chunks in FsStore.
    let dir = pqvcs_kernel_test_support::unit_test_dir::TestDir::new("chunk-rftw-corrupt-lowest");
    let fs_store = pqvcs_kernel::store::FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let fs_id = store_file(&fs_store, HashAlgorithm::Sha384, &data, &params).unwrap();
    let manifest = FileManifest::decode(&fs_store.get(&fs_id).unwrap()).unwrap();
    assert!(manifest.chunks.len() >= 4);
    let corrupt_low = manifest.chunks[1].0.clone();
    let corrupt_high = manifest.chunks[3].0.clone();
    for bad_cid in [&corrupt_low, &corrupt_high] {
        let path = fs_store.object_path(bad_cid);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[0] ^= 0xff;
        std::fs::write(&path, bytes).unwrap();
    }
    let mut out = Vec::new();
    assert!(matches!(
        read_file_to_writer(&fs_store, &fs_id, &mut out),
        Err(KernelError::Integrity(ref bad)) if *bad == corrupt_low
    ));
}

#[test]
fn integer_mask_selection_matches_fastcdc_across_all_average_sizes() {
    use fastcdc::v2020::Normalization;

    let levels = [
        (0u8, Normalization::Level0),
        (1u8, Normalization::Level1),
        (2u8, Normalization::Level2),
        (3u8, Normalization::Level3),
    ];

    for avg in v2020::AVERAGE_MIN..=v2020::AVERAGE_MAX {
        let expected_bits = (avg as f64).log2().round() as u32;
        assert_eq!(
            rounded_log2(avg).unwrap(),
            expected_bits,
            "rounded_log2 mismatch at avg={avg}"
        );
        for (norm_u8, norm_enum) in levels {
            assert_eq!(
                select_masks(avg, norm_u8).unwrap(),
                v2020::select_masks(avg, norm_enum),
                "select_masks mismatch at avg={avg}, level={norm_u8}"
            );
        }
    }
}
