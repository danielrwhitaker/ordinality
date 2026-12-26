use super::*;

type ScriptedStep = Box<dyn FnMut(u64, &mut [u8]) -> Result<usize, StorageFailure>>;

struct ScriptedStorage {
    max_read: usize,
    steps: std::collections::VecDeque<ScriptedStep>,
    seen_calls: Vec<(u64, usize)>,
}

impl ScriptedStorage {
    fn new(max_read: usize) -> Self {
        Self {
            max_read,
            steps: std::collections::VecDeque::new(),
            seen_calls: Vec::new(),
        }
    }

    fn push_step<F>(&mut self, step: F)
    where
        F: FnMut(u64, &mut [u8]) -> Result<usize, StorageFailure> + 'static,
    {
        self.steps.push_back(Box::new(step));
    }

    fn push_bytes(&mut self, data: &'static [u8]) {
        self.push_step(move |_offset, buf| {
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok(n)
        });
    }

    fn push_err(&mut self, err: StorageFailure) {
        self.push_step(move |_offset, _buf| Err(err));
    }
}

impl StorageFs for ScriptedStorage {
    fn max_read_bytes(&self) -> usize {
        self.max_read
    }

    fn read_at(
        &mut self,
        _path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.seen_calls.push((offset, buf.len()));
        match self.steps.pop_front() {
            Some(mut step) => step(offset, buf),
            None => Ok(0),
        }
    }

    fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        Err(StorageFailure::NotFound)
    }

    fn create_exclusive(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        Ok(())
    }

    fn publish(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
        _mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        Ok(PublishReceipt {
            generation: 1,
            fence: FenceToken::new(1),
        })
    }

    fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }
}

fn test_path() -> StoragePath {
    StoragePath::parse(b"test/object").unwrap()
}

#[test]
fn reads_multi_chunk_with_start_offset_and_unbounded() {
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_bytes(b"abcd");
    storage.push_bytes(b"ef");
    storage.push_bytes(b"");

    let mut opts = BoundedReadOptions::new(4, None);
    opts.start_offset = 10;
    let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
    assert_eq!(out.bytes, b"abcdef");
    assert_eq!(out.effective_chunk_bytes, 4);
    assert_eq!(storage.seen_calls, vec![(10, 4), (14, 4), (16, 4)]);
}

#[test]
fn stop_on_short_read_terminates_without_trailing_zero_read() {
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_bytes(b"abcd");
    storage.push_bytes(b"ef");
    storage.push_err(StorageFailure::Busy);

    let mut opts = BoundedReadOptions::new(4, Some(10));
    opts.stop_on_short_read = true;
    let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
    assert_eq!(out.bytes, b"abcdef");
    assert_eq!(storage.seen_calls, vec![(0, 4), (4, 4)]);
}

#[test]
fn clamp_to_adapter_max_and_zero_read_bound() {
    let mut storage = ScriptedStorage::new(3);
    storage.push_bytes(b"abc");
    storage.push_bytes(b"de");

    let mut opts = BoundedReadOptions::new(8, Some(10));
    opts.clamp_to_adapter_max = true;
    opts.stop_on_short_read = true;
    let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
    assert_eq!(out.bytes, b"abcde");
    assert_eq!(storage.seen_calls, vec![(0, 3), (3, 3)]);

    let mut zero_storage = ScriptedStorage::new(0);
    let err = read_bounded_object(&mut zero_storage, &test_path(), opts).unwrap_err();
    assert_eq!(err, BoundedReadError::ZeroReadBound);

    let mut zero_chunk_storage = ScriptedStorage::new(8);
    let err = read_bounded_object(
        &mut zero_chunk_storage,
        &test_path(),
        BoundedReadOptions::new(0, Some(10)),
    )
    .unwrap_err();
    assert_eq!(err, BoundedReadError::ZeroReadBound);
}

#[test]
fn stop_at_limit_caps_reads_and_handles_zero_limit() {
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_bytes(b"abcd");
    storage.push_bytes(b"ef");
    storage.push_err(StorageFailure::Busy);

    let mut opts = BoundedReadOptions::new(4, Some(6));
    opts.stop_at_limit = true;
    let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
    assert_eq!(out.bytes, b"abcdef");
    assert_eq!(storage.seen_calls, vec![(0, 4), (4, 2)]);

    let mut empty_storage = ScriptedStorage::new(0);
    let mut zero_opts = BoundedReadOptions::new(4, Some(0));
    zero_opts.clamp_to_adapter_max = true;
    zero_opts.stop_at_limit = true;
    let out = read_bounded_object(&mut empty_storage, &test_path(), zero_opts).unwrap();
    assert!(out.bytes.is_empty());
    assert!(empty_storage.seen_calls.is_empty());
}

#[test]
fn out_of_range_policies() {
    // Error policy propagates OutOfRange.
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_err(StorageFailure::OutOfRange);
    let opts = BoundedReadOptions::new(4, Some(10));
    assert_eq!(
        read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
        BoundedReadError::Storage(StorageFailure::OutOfRange)
    );

    // EofAfterStart errors at offset 0, succeeds after reading bytes.
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_err(StorageFailure::OutOfRange);
    let mut opts = BoundedReadOptions::new(4, Some(10));
    opts.out_of_range = OutOfRangePolicy::EofAfterStart;
    assert_eq!(
        read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
        BoundedReadError::Storage(StorageFailure::OutOfRange)
    );

    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_bytes(b"abcd");
    storage.push_err(StorageFailure::OutOfRange);
    let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
    assert_eq!(out.bytes, b"abcd");

    // EofAlways succeeds even at offset 0.
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_err(StorageFailure::OutOfRange);
    opts.out_of_range = OutOfRangePolicy::EofAlways;
    let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
    assert!(out.bytes.is_empty());
}

#[test]
fn halve_on_bounds_exceeded_retries_and_returns_effective_chunk() {
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_step(|_offset, buf| {
        if buf.len() > 2 {
            Err(StorageFailure::BoundsExceeded)
        } else {
            buf[..2].copy_from_slice(b"ab");
            Ok(2)
        }
    });
    storage.push_step(|_offset, buf| {
        if buf.len() > 2 {
            Err(StorageFailure::BoundsExceeded)
        } else {
            buf[..2].copy_from_slice(b"ab");
            Ok(2)
        }
    });
    storage.push_bytes(b"ab");
    storage.push_bytes(b"c");
    storage.push_bytes(b"");

    let mut opts = BoundedReadOptions::new(8, Some(10));
    opts.halve_on_bounds_exceeded = true;
    let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
    assert_eq!(out.bytes, b"abc");
    assert_eq!(out.effective_chunk_bytes, 2);
    assert_eq!(
        storage.seen_calls,
        vec![(0, 8), (0, 4), (0, 2), (2, 2), (3, 2)]
    );

    // Fails with Storage(BoundsExceeded) once chunk_size reaches 1.
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_err(StorageFailure::BoundsExceeded);
    storage.push_err(StorageFailure::BoundsExceeded);
    let mut opts = BoundedReadOptions::new(2, Some(10));
    opts.halve_on_bounds_exceeded = true;
    assert_eq!(
        read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
        BoundedReadError::Storage(StorageFailure::BoundsExceeded)
    );
}

#[test]
fn distinguishes_not_found_at_start_and_mid_read() {
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_err(StorageFailure::NotFound);
    let opts = BoundedReadOptions::new(4, Some(10));
    assert_eq!(
        read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
        BoundedReadError::NotFoundAtStart
    );

    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_bytes(b"abcd");
    storage.push_err(StorageFailure::NotFound);
    assert_eq!(
        read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
        BoundedReadError::NotFoundMidRead
    );
}

#[test]
fn detects_size_limit_offset_overflow_and_protocol_violation() {
    // SizeLimitExceeded
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_bytes(b"abcd");
    storage.push_bytes(b"ef");
    let opts = BoundedReadOptions::new(4, Some(5));
    assert_eq!(
        read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
        BoundedReadError::SizeLimitExceeded { bytes_read: 4 }
    );

    // OffsetOverflow
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_bytes(b"ab");
    let mut opts = BoundedReadOptions::new(4, None);
    opts.start_offset = u64::MAX - 1;
    assert_eq!(
        read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
        BoundedReadError::OffsetOverflow {
            offset: u64::MAX - 1,
        }
    );

    // ProtocolCountViolation
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_bytes(b"abcd");
    storage.push_step(|_offset, buf| Ok(buf.len() + 1));
    let opts = BoundedReadOptions::new(4, Some(16));
    assert_eq!(
        read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
        BoundedReadError::ProtocolCountViolation { bytes_read: 4 }
    );

    // Generic Storage failure
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_err(StorageFailure::Busy);
    assert_eq!(
        read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
        BoundedReadError::Storage(StorageFailure::Busy)
    );
}

#[test]
fn storage_path_starts_with_checks_segment_boundaries() {
    let root = StoragePath::root();
    let prefix = StoragePath::parse(b"unpublished/ledger").unwrap();
    let child = StoragePath::parse(b"unpublished/ledger/0000000000000000").unwrap();
    let nested = StoragePath::parse(b"unpublished/ledger/sub/item").unwrap();
    let sibling = StoragePath::parse(b"unpublished/ledger2/0000000000000000").unwrap();

    assert!(prefix.starts_with(&root));
    assert!(child.starts_with(&root));
    assert!(prefix.starts_with(&prefix));
    assert!(child.starts_with(&prefix));
    assert!(nested.starts_with(&prefix));
    assert!(!sibling.starts_with(&prefix));
    assert!(!root.starts_with(&prefix));
}

struct StubListStorage {
    response: Result<Option<Vec<StoragePath>>, StorageFailure>,
}

impl StorageFs for StubListStorage {
    fn read_at(
        &mut self,
        _path: &StoragePath,
        _offset: u64,
        _buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        Err(StorageFailure::NotFound)
    }

    fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        Err(StorageFailure::NotFound)
    }

    fn create_exclusive(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        Ok(())
    }

    fn publish(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
        _mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        Ok(PublishReceipt {
            generation: 1,
            fence: FenceToken::new(1),
        })
    }

    fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }

    fn list_prefix(
        &mut self,
        _prefix: &StoragePath,
        _max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        self.response.clone()
    }
}

#[test]
fn list_prefix_default_returns_none_and_bounded_enforces_limits() {
    let prefix = StoragePath::parse(b"a/b").unwrap();
    let p0 = StoragePath::parse(b"a/b/0").unwrap();
    let p1 = StoragePath::parse(b"a/b/1").unwrap();

    // Default implementation returns Ok(None).
    let mut scripted = ScriptedStorage::new(usize::MAX);
    assert_eq!(scripted.list_prefix(&prefix, 8), Ok(None));

    // BoundedStorageFs enforces max_path_bytes on prefix.
    let tight_bounds = StorageBounds::new(64, 64, 2).unwrap();
    let mut bounded = BoundedStorageFs::new(
        StubListStorage {
            response: Ok(Some(vec![p0.clone()])),
        },
        tight_bounds,
    );
    assert_eq!(
        bounded.list_prefix(&prefix, 8),
        Err(StorageFailure::BoundsExceeded)
    );
    // Root prefix has encoded_len 0 and is allowed.
    assert_eq!(
        bounded.list_prefix(&StoragePath::root(), 1),
        Ok(Some(vec![p0.clone()]))
    );

    // BoundedStorageFs rejects inner returning more than max_entries as ProtocolViolation.
    let mut violating = BoundedStorageFs::new(
        StubListStorage {
            response: Ok(Some(vec![p0.clone(), p1.clone()])),
        },
        StorageBounds::interface_default(),
    );
    assert_eq!(
        violating.list_prefix(&prefix, 1),
        Err(StorageFailure::Backend(BackendError::new(
            BackendErrorKind::ProtocolViolation
        )))
    );

    // &mut T blanket impl forwards list_prefix.
    let mut inner = StubListStorage {
        response: Ok(Some(vec![p0, p1])),
    };
    let mut_ref: &mut StubListStorage = &mut inner;
    let listed = StorageFs::list_prefix(&mut &mut *mut_ref, &prefix, 2).unwrap();
    assert_eq!(listed.as_ref().map(Vec::len), Some(2));
}

#[test]
fn read_bounded_object_with_scratch_reuses_buffer_across_reads() {
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_bytes(b"hello");
    storage.push_bytes(b"world!");

    let mut opts = BoundedReadOptions::new(16, Some(64));
    opts.stop_on_short_read = true;

    let mut scratch = Vec::new();
    let first =
        read_bounded_object_with_scratch(&mut storage, &test_path(), opts, &mut scratch).unwrap();
    assert_eq!(first.bytes, b"hello");
    let ptr_after_first = scratch.as_ptr();
    let cap_after_first = scratch.capacity();
    assert_eq!(scratch.len(), 16);

    let second =
        read_bounded_object_with_scratch(&mut storage, &test_path(), opts, &mut scratch).unwrap();
    assert_eq!(second.bytes, b"world!");
    assert_eq!(scratch.as_ptr(), ptr_after_first);
    assert_eq!(scratch.capacity(), cap_after_first);
}

#[test]
fn initial_chunk_bytes_escalates_after_full_probe_and_stops_on_short_probe() {
    // Full initial probe escalates to chunk_bytes on the second call.
    let mut storage = ScriptedStorage::new(usize::MAX);
    storage.push_bytes(b"abcd");
    storage.push_bytes(b"efghijklmnop");
    storage.push_bytes(b"qr");

    let mut opts = BoundedReadOptions::new(12, Some(64));
    opts.initial_chunk_bytes = Some(4);
    opts.stop_on_short_read = true;
    let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
    assert_eq!(out.bytes, b"abcdefghijklmnopqr");
    assert_eq!(out.effective_chunk_bytes, 12);
    assert_eq!(storage.seen_calls, vec![(0, 4), (4, 12), (16, 12)]);

    // Short read on initial probe terminates immediately without escalating.
    let mut short_storage = ScriptedStorage::new(usize::MAX);
    short_storage.push_bytes(b"abc");
    short_storage.push_err(StorageFailure::Busy);

    let out = read_bounded_object(&mut short_storage, &test_path(), opts).unwrap();
    assert_eq!(out.bytes, b"abc");
    assert_eq!(out.effective_chunk_bytes, 4);
    assert_eq!(short_storage.seen_calls, vec![(0, 4)]);
}

#[test]
fn initial_chunk_bytes_respects_adapter_clamping_halving_and_bounds() {
    // Adapter max smaller than initial_chunk_bytes clamps every call.
    let mut small_adapter = ScriptedStorage::new(3);
    small_adapter.push_bytes(b"abc");
    small_adapter.push_bytes(b"de");

    let mut opts = BoundedReadOptions::new(16, Some(64));
    opts.initial_chunk_bytes = Some(8);
    opts.clamp_to_adapter_max = true;
    opts.stop_on_short_read = true;
    let out = read_bounded_object(&mut small_adapter, &test_path(), opts).unwrap();
    assert_eq!(out.bytes, b"abcde");
    assert_eq!(small_adapter.seen_calls, vec![(0, 3), (3, 3)]);

    // Adapter max between initial_chunk_bytes and chunk_bytes clamps escalated calls.
    let mut mid_adapter = ScriptedStorage::new(10);
    mid_adapter.push_bytes(b"abcd");
    mid_adapter.push_bytes(b"efghij");

    let mut mid_opts = BoundedReadOptions::new(32, Some(64));
    mid_opts.initial_chunk_bytes = Some(4);
    mid_opts.clamp_to_adapter_max = true;
    mid_opts.stop_on_short_read = true;
    let out = read_bounded_object(&mut mid_adapter, &test_path(), mid_opts).unwrap();
    assert_eq!(out.bytes, b"abcdefghij");
    assert_eq!(mid_adapter.seen_calls, vec![(0, 4), (4, 10)]);

    // Halving on BoundsExceeded disables escalation so subsequent reads stay halved.
    let mut halving_storage = ScriptedStorage::new(usize::MAX);
    halving_storage.push_err(StorageFailure::BoundsExceeded);
    halving_storage.push_bytes(b"ab");
    halving_storage.push_bytes(b"cd");
    halving_storage.push_bytes(b"");

    let mut halve_opts = BoundedReadOptions::new(16, Some(64));
    halve_opts.initial_chunk_bytes = Some(4);
    halve_opts.halve_on_bounds_exceeded = true;
    let out = read_bounded_object(&mut halving_storage, &test_path(), halve_opts).unwrap();
    assert_eq!(out.bytes, b"abcd");
    assert_eq!(out.effective_chunk_bytes, 2);
    assert_eq!(
        halving_storage.seen_calls,
        vec![(0, 4), (0, 2), (2, 2), (4, 2)]
    );

    // Zero initial_chunk_bytes returns ZeroReadBound.
    let mut zero_storage = ScriptedStorage::new(usize::MAX);
    let mut zero_opts = BoundedReadOptions::new(16, Some(64));
    zero_opts.initial_chunk_bytes = Some(0);
    assert_eq!(
        read_bounded_object(&mut zero_storage, &test_path(), zero_opts).unwrap_err(),
        BoundedReadError::ZeroReadBound
    );

    // initial_chunk_bytes larger than chunk_bytes clamps to chunk_bytes.
    let mut clamp_storage = ScriptedStorage::new(usize::MAX);
    clamp_storage.push_bytes(b"ab");
    let mut clamp_opts = BoundedReadOptions::new(4, Some(64));
    clamp_opts.initial_chunk_bytes = Some(32);
    clamp_opts.stop_on_short_read = true;
    let out = read_bounded_object(&mut clamp_storage, &test_path(), clamp_opts).unwrap();
    assert_eq!(out.bytes, b"ab");
    assert_eq!(clamp_storage.seen_calls, vec![(0, 4)]);
}

struct StubBatchStorage {
    create_results: std::collections::VecDeque<Result<(), StorageFailure>>,
    batch_override: Option<Result<Vec<CreateExclusiveOutcome>, StorageFailure>>,
    batch_calls: usize,
    single_calls: usize,
}

impl StorageFs for StubBatchStorage {
    fn read_at(
        &mut self,
        _path: &StoragePath,
        _offset: u64,
        _buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        Err(StorageFailure::NotFound)
    }

    fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        Err(StorageFailure::NotFound)
    }

    fn create_exclusive(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        self.single_calls += 1;
        self.create_results.pop_front().unwrap_or(Ok(()))
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        self.batch_calls += 1;
        if let Some(override_result) = &self.batch_override {
            return override_result.clone();
        }
        let mut outcomes = Vec::with_capacity(items.len());
        for (path, bytes) in items {
            match self.create_exclusive(path, bytes) {
                Ok(()) => outcomes.push(CreateExclusiveOutcome::Created),
                Err(StorageFailure::AlreadyExists) => {
                    outcomes.push(CreateExclusiveOutcome::AlreadyExists);
                }
                Err(failure) => return Err(failure),
            }
        }
        Ok(outcomes)
    }

    fn publish(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
        _mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        Ok(PublishReceipt {
            generation: 1,
            fence: FenceToken::new(1),
        })
    }

    fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }
}

#[test]
fn create_exclusive_batch_default_bounded_and_mut_ref_forwarding() {
    use std::collections::VecDeque;

    let p0 = StoragePath::parse(b"a/0").unwrap();
    let p1 = StoragePath::parse(b"a/1").unwrap();
    let p2 = StoragePath::parse(b"a/2").unwrap();

    // Default loop fallback on StubListStorage (does not override create_exclusive_batch).
    let mut default_storage = StubListStorage { response: Ok(None) };
    let items: Vec<(&StoragePath, &[u8])> = vec![(&p0, b"one"), (&p1, b"two")];
    assert_eq!(
        default_storage.create_exclusive_batch(&items),
        Ok(vec![
            CreateExclusiveOutcome::Created,
            CreateExclusiveOutcome::Created
        ])
    );
    assert_eq!(default_storage.create_exclusive_batch(&[]), Ok(Vec::new()));

    // Preserves AlreadyExists per-item and propagates non-AlreadyExists errors.
    let mut mixed = StubBatchStorage {
        create_results: VecDeque::from([Ok(()), Err(StorageFailure::AlreadyExists), Ok(())]),
        batch_override: None,
        batch_calls: 0,
        single_calls: 0,
    };
    let three: Vec<(&StoragePath, &[u8])> = vec![(&p0, b"a"), (&p1, b"b"), (&p2, b"c")];
    assert_eq!(
        mixed.create_exclusive_batch(&three),
        Ok(vec![
            CreateExclusiveOutcome::Created,
            CreateExclusiveOutcome::AlreadyExists,
            CreateExclusiveOutcome::Created,
        ])
    );
    mixed.create_results = VecDeque::from([Ok(()), Err(StorageFailure::Timeout)]);
    assert_eq!(
        mixed.create_exclusive_batch(&items),
        Err(StorageFailure::Timeout)
    );

    // BoundedStorageFs validates every path and object before dispatching to inner.
    let tight = StorageBounds::new(64, 4, 3).unwrap();
    let mut bounded = BoundedStorageFs::new(
        StubBatchStorage {
            create_results: VecDeque::new(),
            batch_override: None,
            batch_calls: 0,
            single_calls: 0,
        },
        tight,
    );
    let root = StoragePath::root();
    let long_path = StoragePath::parse(b"a/01").unwrap();
    assert_eq!(
        bounded.create_exclusive_batch(&[(&p0, b"ok"), (&root, b"ok")]),
        Err(StorageFailure::InvalidPath)
    );
    assert_eq!(
        bounded.create_exclusive_batch(&[(&p0, b"ok"), (&long_path, b"ok")]),
        Err(StorageFailure::BoundsExceeded)
    );
    assert_eq!(
        bounded.create_exclusive_batch(&[(&p0, b"ok"), (&p1, b"12345")]),
        Err(StorageFailure::BoundsExceeded)
    );
    assert_eq!(
        bounded.inner().batch_calls,
        0,
        "inner must not be called when any batch item violates bounds"
    );

    // BoundedStorageFs rejects inner returning mismatched outcome length.
    let mut violating = BoundedStorageFs::new(
        StubBatchStorage {
            create_results: VecDeque::new(),
            batch_override: Some(Ok(vec![CreateExclusiveOutcome::Created])),
            batch_calls: 0,
            single_calls: 0,
        },
        StorageBounds::interface_default(),
    );
    assert_eq!(
        violating.create_exclusive_batch(&items),
        Err(StorageFailure::Backend(BackendError::new(
            BackendErrorKind::ProtocolViolation
        )))
    );

    // &mut T forwards create_exclusive_batch directly to the underlying impl.
    let mut inner = StubBatchStorage {
        create_results: VecDeque::new(),
        batch_override: Some(Ok(vec![
            CreateExclusiveOutcome::Created,
            CreateExclusiveOutcome::AlreadyExists,
        ])),
        batch_calls: 0,
        single_calls: 0,
    };
    let mut mut_ref: &mut StubBatchStorage = &mut inner;
    assert_eq!(
        StorageFs::create_exclusive_batch(&mut mut_ref, &items),
        Ok(vec![
            CreateExclusiveOutcome::Created,
            CreateExclusiveOutcome::AlreadyExists
        ])
    );
    assert_eq!(inner.batch_calls, 1);
    assert_eq!(inner.single_calls, 0);
}
