use super::*;

#[test]
fn leader_panic_during_commit_batch_wakes_all_waiters_with_poisoned() {
    let w = world();
    let mut spy = CountingStorage::new(std::time::Duration::from_millis(0));
    spy.panic_on_batch = Some(2);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    spy.block_batch = Some(BatchBlock {
        batch: 1,
        started: started_tx,
        release: release_rx,
    });
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let mut log = ConcurrentActionLog::new(inner);
    // Cap batch size at 2 so Batch 2 has 1 leader + 1 in-flight follower,
    // leaving 2 additional followers still queued in `q.pending`.
    log.max_batch_size = 2;

    let mut first_rec = action(w.alice.key_id(), None, &[b"src/0"]);
    first_rec.client_time = 1;
    let first_signed = signed(&first_rec, &w.alice);

    let queued_records: Vec<_> = (0..4)
        .map(|i| {
            let mut rec = action(w.alice.key_id(), None, &[b"src/q"]);
            rec.client_time = 10 + i;
            signed(&rec, &w.alice)
        })
        .collect();

    let (writer_outcomes, ex_outcome) = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let first = &first_signed;
        let release_guard = ReleaseOnDrop(release_tx.clone());

        let lead = scope
            .spawn(move || log.append(&first.payload, &first.signature, w.keys(), w.position()));
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("batch 1 did not reach storage");

        let writer_handles: Vec<_> = queued_records
            .iter()
            .map(|s| {
                scope.spawn(move || {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        log.append(&s.payload, &s.signature, w.keys(), w.position())
                    }))
                })
            })
            .collect();

        // Wait until all 4 writers are queued in `q.pending`.
        let start = std::time::Instant::now();
        loop {
            let pending = log.queue.lock().unwrap().pending.len();
            if pending == queued_records.len() {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "timed out waiting for pending writers: pending={pending}"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        // Also queue an exclusive waiter so we verify it wakes with poisoned.
        let ex_handle = scope.spawn(move || log.with_exclusive_log(|| log.len()));
        loop {
            let ex_len = log.queue.lock().unwrap().exclusive_waiters.len();
            if ex_len == 1 {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "timed out waiting for exclusive waiter"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        drop(release_guard);
        lead.join().unwrap().unwrap();
        let outcomes: Vec<_> = writer_handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        let ex = ex_handle.join().unwrap();
        (outcomes, ex)
    });

    // Note: Batch 1 prefers exclusive_waiters next, so the exclusive waiter
    // runs cleanly first (returning Ok(1)), then hands off to Batch 2 which
    // panics. Wait: let's check both possibilities (exclusive ran before
    // panic or got poisoned). All non-panicking writers must get poisoned!
    let panicked = writer_outcomes.iter().filter(|r| r.is_err()).count();
    assert_eq!(panicked, 1, "exactly one batch leader must panic");
    let poisoned = writer_outcomes
        .iter()
        .filter(|r| {
            matches!(
                r,
                Ok(Err(KernelError::InvalidParams(
                    "concurrent action log lock poisoned"
                )))
            )
        })
        .count();
    assert_eq!(
        poisoned,
        queued_records.len() - 1,
        "every in-flight and queued follower must wake with lock_poisoned"
    );
    assert!(
        matches!(
            ex_outcome,
            Ok(1)
                | Err(KernelError::InvalidParams(
                    "concurrent action log lock poisoned"
                ))
        ),
        "unexpected exclusive outcome: {ex_outcome:?}"
    );

    // Subsequent appends must also immediately report lock_poisoned.
    let mut after_rec = action(w.alice.key_id(), None, &[b"src/after"]);
    after_rec.client_time = 999;
    let after_signed = signed(&after_rec, &w.alice);
    assert!(matches!(
        log.append(
            &after_signed.payload,
            &after_signed.signature,
            w.keys(),
            w.position()
        ),
        Err(KernelError::InvalidParams(
            "concurrent action log lock poisoned"
        ))
    ));
}

#[test]
fn leader_panic_during_exclusive_log_wakes_all_waiters_with_poisoned() {
    let w = world();
    let (repo_log, _) = repo();
    let log = ConcurrentActionLog::new(repo_log);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (panic_tx, panic_rx) = mpsc::channel();

    let follower_recs: Vec<_> = (0..3)
        .map(|i| {
            let mut rec = action(w.alice.key_id(), None, &[b"src/f"]);
            rec.client_time = 50 + i;
            signed(&rec, &w.alice)
        })
        .collect();

    let (ex_panic, follower_results, queued_ex_result) = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;

        let panicker = scope.spawn(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = log.with_exclusive_log(|| -> Result<(), KernelError> {
                    let _ = entered_tx.send(());
                    let _ = panic_rx.recv();
                    panic!("simulated panic in with_exclusive_log");
                });
            }))
        });

        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("exclusive leader did not enter");

        let f_handles: Vec<_> = follower_recs
            .iter()
            .map(|s| {
                scope.spawn(move || log.append(&s.payload, &s.signature, w.keys(), w.position()))
            })
            .collect();

        let ex2 = scope.spawn(move || log.with_exclusive_log(|| log.len()));

        let start = std::time::Instant::now();
        loop {
            let (p, e) = {
                let q = log.queue.lock().unwrap();
                (q.pending.len(), q.exclusive_waiters.len())
            };
            if p == follower_recs.len() && e == 1 {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "timed out waiting for waiters: pending={p}, exclusive={e}"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        let _ = panic_tx.send(());
        let ex_panic = panicker.join().unwrap();
        let f_res: Vec<_> = f_handles.into_iter().map(|h| h.join().unwrap()).collect();
        let ex2_res = ex2.join().unwrap();
        (ex_panic, f_res, ex2_res)
    });

    assert!(ex_panic.is_err());
    for res in follower_results {
        assert!(
            matches!(
                res,
                Err(KernelError::InvalidParams(
                    "concurrent action log lock poisoned"
                ))
            ),
            "expected lock_poisoned for follower, got {res:?}"
        );
    }
    assert!(
        matches!(
            queued_ex_result,
            Err(KernelError::InvalidParams(
                "concurrent action log lock poisoned"
            ))
        ),
        "expected lock_poisoned for exclusive waiter, got {queued_ex_result:?}"
    );
}

#[test]
fn concurrent_append_preserves_error_precedence() {
    let w = world();
    let (repo_log, _) = repo();
    let log = ConcurrentActionLog::new(repo_log);

    // 1. Unknown record tag (identity record sent to repo log).
    let enroll = signed(&enrollment(&w.alice), &w.alice);
    assert!(matches!(
        log.append(&enroll.payload, &enroll.signature, w.keys(), w.position()),
        Err(KernelError::Decode(DecodeError::UnknownRecord { .. }))
    ));

    // 2. Profile mismatch (Strict action sent to Default repo log).
    let strict_key = KeyPair::generate(Profile::Strict).unwrap();
    let strict_rec = action(strict_key.key_id(), None, &[b"src/s"]);
    let strict_signed = SignedRecord::sign(&strict_rec, &strict_key, Profile::Strict).unwrap();
    assert!(matches!(
        log.append(
            &strict_signed.payload,
            &strict_signed.signature,
            w.keys(),
            w.position()
        ),
        Err(KernelError::ProfileMismatch {
            expected: Profile::Default,
            ..
        })
    ));

    // 3. Algorithm mismatch (Default payload with Strict signature alg).
    let good = signed(&action(w.alice.key_id(), None, &[b"src/a"]), &w.alice);
    let wrong_alg_sig = Signature::new(
        pqvcs_kernel::crypto::SigAlgorithm::MlDsa87,
        good.signature.bytes().to_vec(),
    );
    assert!(matches!(
        log.append(&good.payload, &wrong_alg_sig, w.keys(), w.position()),
        Err(KernelError::Signature(SigError::AlgorithmMismatch))
    ));

    // 4. Delegation exceeding MAX_DELEGATION_MS.
    let agent = key();
    let too_long = signed(
        &delegation(&w.alice, &agent, MAX_DELEGATION_MS + 1),
        &w.alice,
    );
    assert!(matches!(
        log.append(
            &too_long.payload,
            &too_long.signature,
            w.keys(),
            w.position()
        ),
        Err(KernelError::Delegation(DelegationError::TooLong))
    ));

    // 5. Unknown actor key.
    let stranger = key();
    let stranger_act = signed(&action(stranger.key_id(), None, &[b"src/x"]), &stranger);
    assert!(matches!(
        log.append(
            &stranger_act.payload,
            &stranger_act.signature,
            w.keys(),
            w.position()
        ),
        Err(KernelError::KeyState {
            state: KeyState::NotYetAdded,
            ..
        })
    ));

    assert_eq!(log.len().unwrap(), 0);
}

#[test]
fn open_file_matches_open_recovers_torn_tail_and_detects_corruption() {
    let w = world();
    let dir = TestDir::new("action-log-open-file");
    let path = dir.path().join("repo.log");

    // Populate a file-backed repo log using ActionLog::open_file.
    let (mut log, report) = ActionLog::open_file(&path, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    assert!(report.sidecar.is_none());
    let mut expected_envelopes = Vec::new();
    for i in 0..4u64 {
        let mut rec = action(w.alice.key_id(), None, &[b"src/a"]);
        rec.client_time = 100 + i;
        let s = signed(&rec, &w.alice);
        expected_envelopes.push(append(&mut log, &s, &w).unwrap());
    }
    let expected_snap = snapshot(&log);
    let clean_bytes = std::fs::read(&path).unwrap();
    drop(log);

    // Parity between ActionLog::open_file and FileLogStorage::open + ActionLog::open.
    let (reopened_fast, fast_report) =
        ActionLog::open_file(&path, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(fast_report.discarded_tail_bytes, 0);
    assert_eq!(fast_report.sidecar, None);
    assert_eq!(snapshot(&reopened_fast), expected_snap);
    for (i, env) in expected_envelopes.iter().enumerate() {
        assert_eq!(reopened_fast.index_of(&env.entry_id), Some(i as u64));
    }
    drop(reopened_fast);

    let (storage, slow_report) = FileLogStorage::open(&path).unwrap();
    let reopened_slow = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(slow_report, fast_report);
    assert_eq!(snapshot(&reopened_slow), expected_snap);
    drop(reopened_slow);

    // Torn tail appended to disk is moved to a sidecar and truncated away.
    let torn_tail = [0xde, 0xad, 0xbe, 0xef, 0x42];
    let mut with_tail = clean_bytes.clone();
    with_tail.extend_from_slice(&torn_tail);
    std::fs::write(&path, &with_tail).unwrap();
    let (recovered, tail_report) =
        ActionLog::open_file(&path, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(tail_report.discarded_tail_bytes, torn_tail.len() as u64);
    assert_eq!(tail_report.discarded_tail_offset, clean_bytes.len() as u64);
    let sidecar = tail_report.sidecar.expect("torn tail sidecar");
    assert_eq!(std::fs::read(&sidecar).unwrap(), torn_tail);
    std::fs::remove_file(sidecar).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), clean_bytes);
    assert_eq!(snapshot(&recovered), expected_snap);

    // Post-open corruption on disk is still detected by get and storage().iter().
    let mut damaged = clean_bytes.clone();
    damaged[12] ^= 0x01;
    std::fs::write(&path, &damaged).unwrap();
    assert!(matches!(
        recovered.get(0),
        Err(KernelError::Corrupt { index: 0 })
    ));
    let mut iter = recovered.storage().iter();
    assert!(matches!(
        iter.next(),
        Some(Err(KernelError::Corrupt { index: 0 }))
    ));
    drop(iter);
    drop(recovered);

    // Reopening with a damaged first/middle frame returns Corrupt without modifying the file.
    assert!(matches!(
        ActionLog::open_file(&path, config(LogKind::Repo), clock().1),
        Err(KernelError::Corrupt { index: 0 })
    ));
    assert_eq!(std::fs::read(&path).unwrap(), damaged);
}
