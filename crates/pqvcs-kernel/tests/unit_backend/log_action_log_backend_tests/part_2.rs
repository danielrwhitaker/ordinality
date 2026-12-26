use super::*;

#[test]
fn concurrent_log_supports_delegation_identity_and_close_batch() {
    let w = world();
    let (repo_log, _) = repo();
    let concurrent = ConcurrentActionLog::new(repo_log);
    let agent = key();
    let del = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    let del_env = concurrent
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap();

    let act = signed(
        &action(agent.key_id(), Some(del_env.entry_id.clone()), &[b"src/a"]),
        &agent,
    );
    let act_env = concurrent
        .append(&act.payload, &act.signature, w.keys(), w.position())
        .unwrap();
    assert_eq!(act_env.index, 1);

    let log_key = key();
    let cp = concurrent.close_batch(&log_key).unwrap();
    let decoded = cp.decode_record().unwrap();
    assert_eq!(decoded.tree_size, 2);
    assert_eq!(decoded.root_hash, concurrent.root().unwrap());

    // Identity log through ConcurrentActionLog.
    let id_concurrent = ConcurrentActionLog::new(w.identity);
    let phone = key();
    let add = signed(&addition(b"alice", &phone), &w.alice);
    let env = id_concurrent
        .append(&add.payload, &add.signature, &KeyStateModel::new(), 0)
        .unwrap();
    assert_eq!(env.index, 1);
    assert_eq!(id_concurrent.len().unwrap(), 2);
}

#[test]
fn delegation_cache_populated_on_commit_and_not_on_failed_persist() {
    let w = world();
    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    spy.fail_on_append = Some(2);
    let get_calls = spy.get_calls.clone();
    let mut log = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();

    let agent = key();
    let d1 = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let d1_env = append(&mut log, &d1, &w).unwrap();
    assert!(log.state.delegations.contains_key(&d1_env.entry_id));

    // Second append fails at storage; delegation must NOT enter cache.
    let agent2 = key();
    let d2 = signed(&delegation(&w.alice, &agent2, 1_000), &w.alice);
    let d2_id = ALG.digest(&d2.payload);
    assert!(matches!(append(&mut log, &d2, &w), Err(KernelError::Io(_))));
    assert!(!log.state.delegations.contains_key(&d2_id));

    // Delegated actions against d1 hit cache without reading storage.
    for i in 0..2u64 {
        let mut rec = action(agent.key_id(), Some(d1_env.entry_id.clone()), &[b"src/a"]);
        rec.client_time = i + 1;
        append(&mut log, &signed(&rec, &agent), &w).unwrap();
    }
    assert_eq!(
        get_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "cached delegation lookup must not read storage"
    );

    // Failed batch commit on ConcurrentActionLog must also not cache delegation.
    let mut spy2 = CountingStorage::new(std::time::Duration::ZERO);
    spy2.fail_on_batch = Some(1);
    let inner = ActionLog::open(spy2, config(LogKind::Repo), clock().1).unwrap();
    let concurrent = ConcurrentActionLog::new(inner);
    let d3 = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let d3_id = ALG.digest(&d3.payload);
    assert!(matches!(
        concurrent.append(&d3.payload, &d3.signature, w.keys(), w.position()),
        Err(KernelError::AppendRollbackUncertain { .. })
    ));
    assert!(!concurrent
        .read_delegation_cache()
        .unwrap()
        .contains_key(&d3_id));
    assert!(!concurrent
        .read_state()
        .unwrap()
        .delegations
        .contains_key(&d3_id));
}

#[test]
fn reopened_log_lazily_verifies_delegation_once_and_caches() {
    let w = world();
    let agent = key();
    let (mut log, _) = repo();
    let d = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let d_env = append(&mut log, &d, &w).unwrap();
    let stored_del = log.get(0).unwrap();

    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    spy.inner.append(&stored_del).unwrap();
    let get_calls = spy.get_calls.clone();
    let mut reopened = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();

    // ActionLog::open replays without verifying or caching delegations.
    assert_eq!(reopened.state.delegations.len(), 0);
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    // First delegated action lazily reads and verifies the delegation once.
    let mut a1 = action(agent.key_id(), Some(d_env.entry_id.clone()), &[b"src/1"]);
    a1.client_time = 1;
    append(&mut reopened, &signed(&a1, &agent), &w).unwrap();
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(reopened.state.delegations.contains_key(&d_env.entry_id));

    // Second delegated action hits the cache with zero additional storage reads.
    let mut a2 = action(agent.key_id(), Some(d_env.entry_id.clone()), &[b"src/2"]);
    a2.client_time = 2;
    append(&mut reopened, &signed(&a2, &agent), &w).unwrap();
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn concurrent_delegated_appends_coalesce_into_append_batch() {
    let w = world();
    let spy = CountingStorage::new(std::time::Duration::from_millis(5));
    let append_calls = spy.append_calls.clone();
    let batch_calls = spy.batch_calls.clone();
    let get_calls = spy.get_calls.clone();
    let max_batch_seen = spy.max_batch_seen.clone();
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    let agent = key();
    let del = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    let del_env = log
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap();
    let did = del_env.entry_id;

    let threads = 12usize;
    let per_thread = 3usize;
    let total = threads * per_thread;
    let barrier = std::sync::Barrier::new(threads);

    std::thread::scope(|scope| {
        for t in 0..threads {
            let b = &barrier;
            let log = &log;
            let w = &w;
            let agent = &agent;
            let did = &did;
            scope.spawn(move || {
                let records: Vec<_> = (0..per_thread)
                    .map(|i| {
                        let mut rec =
                            action(agent.key_id(), Some(did.clone()), &[b"src/delegated"]);
                        rec.client_time = (t * 100 + i) as u64;
                        signed(&rec, agent)
                    })
                    .collect();
                b.wait();
                for s in &records {
                    log.append(&s.payload, &s.signature, w.keys(), w.position())
                        .unwrap();
                }
            });
        }
    });

    assert_eq!(log.len().unwrap(), (total + 1) as u64);
    assert_eq!(
        append_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "cached delegated appends must use append_batch, not single append"
    );
    assert_eq!(
        get_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "cached delegated appends must not read storage"
    );
    let batches = batch_calls.load(std::sync::atomic::Ordering::SeqCst);
    let max_batch = max_batch_seen.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        batches < total / 2,
        "expected delegated group commit coalescing, got {batches} batches for {total} entries"
    );
    assert!(
        max_batch >= 2,
        "expected multi-entry delegated batch, max seen was {max_batch}"
    );
}

#[test]
fn concurrent_cache_miss_fallback_for_replayed_and_in_flight_delegation() {
    let w = world();
    let agent = key();

    // Part A: Replayed log wrapped in ConcurrentActionLog has a cold cache.
    let (mut seed_log, _) = repo();
    let d = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let d_env = append(&mut seed_log, &d, &w).unwrap();
    let stored_del = seed_log.get(0).unwrap();

    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    spy.inner.append(&stored_del).unwrap();
    let append_calls = spy.append_calls.clone();
    let batch_calls = spy.batch_calls.clone();
    let get_calls = spy.get_calls.clone();
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let concurrent = ConcurrentActionLog::new(inner);
    assert_eq!(concurrent.read_delegation_cache().unwrap().len(), 0);

    // First delegated action misses cache, loads and verifies via single-flight
    // off-lock, syncs mirror, and commits via append_batch.
    let mut a1 = action(agent.key_id(), Some(d_env.entry_id.clone()), &[b"src/1"]);
    a1.client_time = 1;
    let s1 = signed(&a1, &agent);
    concurrent
        .append(&s1.payload, &s1.signature, w.keys(), w.position())
        .unwrap();
    assert_eq!(append_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(batch_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(concurrent
        .read_delegation_cache()
        .unwrap()
        .contains_key(&d_env.entry_id));

    // Second delegated action hits the mirror cache and goes through append_batch.
    let mut a2 = action(agent.key_id(), Some(d_env.entry_id.clone()), &[b"src/2"]);
    a2.client_time = 2;
    let s2 = signed(&a2, &agent);
    concurrent
        .append(&s2.payload, &s2.signature, w.keys(), w.position())
        .unwrap();
    assert_eq!(append_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(batch_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Missing delegation returns DelegationError::Missing.
    let missing = signed(
        &action(agent.key_id(), Some(vec![9; 48]), &[b"src/missing"]),
        &agent,
    );
    assert!(matches!(
        concurrent.append(&missing.payload, &missing.signature, w.keys(), w.position()),
        Err(KernelError::Delegation(DelegationError::Missing))
    ));

    // Part B: Delegated action arriving while delegation commit is in-flight.
    let mut spy2 = CountingStorage::new(std::time::Duration::ZERO);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    spy2.block_batch = Some(BatchBlock {
        batch: 1,
        started: started_tx,
        release: release_rx,
    });
    let inner2 = ActionLog::open(spy2, config(LogKind::Repo), clock().1).unwrap();
    let concurrent2 = ConcurrentActionLog::new(inner2);
    let del2 = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let del2_id = ALG.digest(&del2.payload);
    let act2 = signed(
        &action(agent.key_id(), Some(del2_id.clone()), &[b"src/race"]),
        &agent,
    );

    std::thread::scope(|scope| {
        let log = &concurrent2;
        let w = &w;
        let del2 = &del2;
        let act2 = &act2;
        let release_guard = ReleaseOnDrop(release_tx.clone());
        let del_handle =
            scope.spawn(move || log.append(&del2.payload, &del2.signature, w.keys(), w.position()));
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("delegation batch did not reach storage");
        let act_handle =
            scope.spawn(move || log.append(&act2.payload, &act2.signature, w.keys(), w.position()));
        // Give the delegated action thread time to hit cache miss and wait on exclusive log.
        std::thread::sleep(std::time::Duration::from_millis(10));
        drop(release_guard);
        let del_env = del_handle.join().unwrap().unwrap();
        let act_env = act_handle.join().unwrap().unwrap();
        assert_eq!(del_env.index, 0);
        assert_eq!(act_env.index, 1);
    });
}

#[test]
fn cached_delegation_enforces_revocation_at_newer_identity_position() {
    let mut w = world();
    let (repo_log, _) = repo();
    let concurrent = ConcurrentActionLog::new(repo_log);
    let agent = key();
    let pos_before = w.position();

    let del = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let del_env = concurrent
        .append(&del.payload, &del.signature, w.keys(), pos_before)
        .unwrap();
    assert!(concurrent
        .read_delegation_cache()
        .unwrap()
        .contains_key(&del_env.entry_id));

    // Valid before revocation.
    let mut a1 = action(agent.key_id(), Some(del_env.entry_id.clone()), &[b"src/1"]);
    a1.client_time = 1;
    let s1 = signed(&a1, &agent);
    concurrent
        .append(&s1.payload, &s1.signature, w.keys(), pos_before)
        .unwrap();

    // Revoke alice in the identity log.
    let revoke = identity_rec(
        b"alice",
        &w.alice,
        IdentityChange::Revocation {
            suspected_compromise: None,
        },
    );
    let rev_signed = signed(&revoke, &w.alice);
    w.identity
        .append(
            &rev_signed.payload,
            &rev_signed.signature,
            &KeyStateModel::new(),
            0,
        )
        .unwrap();
    let pos_after = w.position();

    // At the newer identity_position, cached delegation must still reject with Revoked.
    let mut a2 = action(agent.key_id(), Some(del_env.entry_id.clone()), &[b"src/2"]);
    a2.client_time = 2;
    let s2 = signed(&a2, &agent);
    assert!(matches!(
        concurrent.append(&s2.payload, &s2.signature, w.keys(), pos_after),
        Err(KernelError::KeyState {
            state: KeyState::Revoked,
            ..
        })
    ));

    // At the earlier identity_position, it is still accepted.
    concurrent
        .append(&s2.payload, &s2.signature, w.keys(), pos_before)
        .unwrap();
}

#[test]
fn mixed_group_commit_batch_rejects_outside_window_and_preserves_duplicate_precedence() {
    let w = world();
    let (c, boxed_clock) = clock();
    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    // Batch 1 = delegation, Batch 2 = initial delegated action, Batch 3 = lead blocker.
    spy.block_batch = Some(BatchBlock {
        batch: 3,
        started: started_tx,
        release: release_rx,
    });
    let inner = ActionLog::open(spy, config(LogKind::Repo), boxed_clock).unwrap();
    let log = ConcurrentActionLog::new(inner);

    let agent = key();
    let del = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let del_env = log
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap();
    let did = del_env.entry_id;

    // Commit one initial delegated action while inside the window.
    let mut dup_rec = action(agent.key_id(), Some(did.clone()), &[b"src/dup"]);
    dup_rec.client_time = 10;
    let dup_signed = signed(&dup_rec, &agent);
    let dup_env = log
        .append(
            &dup_signed.payload,
            &dup_signed.signature,
            w.keys(),
            w.position(),
        )
        .unwrap();

    let mut lead_rec = action(w.alice.key_id(), None, &[b"src/lead"]);
    lead_rec.client_time = 11;
    let lead_signed = signed(&lead_rec, &w.alice);

    // Coalesced batch items: one valid direct action, one delegated action that
    // will be OutsideWindow when committed, one out-of-scope delegated action
    // (also OutsideWindow -> OutsideWindow takes precedence over NotCovered),
    // and one duplicate of dup_signed (DuplicateEntry takes precedence over OutsideWindow).
    let mut direct_rec = action(w.alice.key_id(), None, &[b"src/direct"]);
    direct_rec.client_time = 20;
    let direct_signed = signed(&direct_rec, &w.alice);

    let mut expired_rec = action(agent.key_id(), Some(did.clone()), &[b"src/expired"]);
    expired_rec.client_time = 21;
    let expired_signed = signed(&expired_rec, &agent);

    let mut expired_oob_rec = action(agent.key_id(), Some(did.clone()), &[b"docs/oob"]);
    expired_oob_rec.client_time = 22;
    let expired_oob_signed = signed(&expired_oob_rec, &agent);

    let (direct_res, expired_res, expired_oob_res, dup_res) = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let lead = &lead_signed;
        let direct = &direct_signed;
        let expired = &expired_signed;
        let expired_oob = &expired_oob_signed;
        let dup = &dup_signed;
        let release_guard = ReleaseOnDrop(release_tx.clone());

        let lead_h =
            scope.spawn(move || log.append(&lead.payload, &lead.signature, w.keys(), w.position()));
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("lead batch did not reach storage");

        let direct_h = scope
            .spawn(move || log.append(&direct.payload, &direct.signature, w.keys(), w.position()));
        let expired_h = scope.spawn(move || {
            log.append(&expired.payload, &expired.signature, w.keys(), w.position())
        });
        let expired_oob_h = scope.spawn(move || {
            log.append(
                &expired_oob.payload,
                &expired_oob.signature,
                w.keys(),
                w.position(),
            )
        });
        let dup_h =
            scope.spawn(move || log.append(&dup.payload, &dup.signature, w.keys(), w.position()));

        let start = std::time::Instant::now();
        loop {
            let pending = log.queue.lock().unwrap().pending.len();
            if pending == 4 {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "timed out waiting for coalesced batch items: pending={pending}"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        // Expire the delegation BEFORE releasing batch 3 so batch 4 observes T0 + 2000.
        c.set(T0 + 2_000);
        drop(release_guard);

        lead_h.join().unwrap().unwrap();
        (
            direct_h.join().unwrap(),
            expired_h.join().unwrap(),
            expired_oob_h.join().unwrap(),
            dup_h.join().unwrap(),
        )
    });

    let direct_env = direct_res.expect("valid direct action in mixed batch must commit");
    assert_eq!(direct_env.index, 3);
    assert!(matches!(
        expired_res,
        Err(KernelError::Delegation(DelegationError::OutsideWindow))
    ));
    assert!(matches!(
        expired_oob_res,
        Err(KernelError::Delegation(DelegationError::OutsideWindow))
    ));
    assert!(matches!(
        dup_res,
        Err(KernelError::DuplicateEntry { existing, .. }) if *existing == dup_env
    ));
    assert_eq!(log.len().unwrap(), 4);
}

#[test]
fn delegation_cache_eviction_is_deterministic_and_falls_back_to_storage() {
    let w = world();
    let spy = CountingStorage::new(std::time::Duration::ZERO);
    let get_calls = spy.get_calls.clone();
    let mut log = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    log.state.delegations = DelegationCache::with_capacity(2);

    let agent = key();
    let mut ids = Vec::new();
    for i in 0..3u64 {
        let mut rec = delegation(&w.alice, &agent, 1_000 + i);
        rec.agent_run = format!("run-{i}").into_bytes();
        let env = append(&mut log, &signed(&rec, &w.alice), &w).unwrap();
        ids.push(env.entry_id);
    }

    // Capacity is 2: oldest (ids[0]) evicted, ids[1] and ids[2] retained.
    assert_eq!(log.state.delegations.len(), 2);
    assert!(!log.state.delegations.contains_key(&ids[0]));
    assert!(log.state.delegations.contains_key(&ids[1]));
    assert!(log.state.delegations.contains_key(&ids[2]));
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    // Action referencing evicted ids[0] falls back to storage, re-verifies, and re-caches.
    let mut a0 = action(agent.key_id(), Some(ids[0].clone()), &[b"src/0"]);
    a0.agent_run = Some(b"run-0".to_vec());
    a0.client_time = 1;
    append(&mut log, &signed(&a0, &agent), &w).unwrap();
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(log.state.delegations.contains_key(&ids[0]));
    assert!(!log.state.delegations.contains_key(&ids[1]));

    // Subsequent action referencing ids[0] hits cache again.
    let mut a0_second = action(agent.key_id(), Some(ids[0].clone()), &[b"src/0b"]);
    a0_second.agent_run = Some(b"run-0".to_vec());
    a0_second.client_time = 2;
    append(&mut log, &signed(&a0_second, &agent), &w).unwrap();
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn verifier_full_log_parity_for_concurrent_delegated_log() {
    let w = world();
    let (repo_log, _) = repo();
    let log = ConcurrentActionLog::new(repo_log);
    let agent = key();

    let del = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    let del_env = log
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap();
    let did = del_env.entry_id;

    let threads = 6usize;
    let per_thread = 4usize;
    let barrier = std::sync::Barrier::new(threads);

    std::thread::scope(|scope| {
        for t in 0..threads {
            let b = &barrier;
            let log = &log;
            let w = &w;
            let agent = &agent;
            let did = &did;
            scope.spawn(move || {
                let records: Vec<_> = (0..per_thread)
                    .map(|i| {
                        if i % 2 == 0 {
                            let mut rec =
                                action(agent.key_id(), Some(did.clone()), &[b"src/agent"]);
                            rec.client_time = (t * 100 + i) as u64;
                            signed(&rec, agent)
                        } else {
                            let mut rec = action(w.alice.key_id(), None, &[b"src/direct"]);
                            rec.client_time = (t * 100 + i) as u64;
                            signed(&rec, &w.alice)
                        }
                    })
                    .collect();
                b.wait();
                for s in &records {
                    log.append(&s.payload, &s.signature, w.keys(), w.position())
                        .unwrap();
                }
            });
        }
    });

    let inner = log.into_inner().unwrap();
    let root = inner.root().unwrap();
    let entries: Vec<StoredEntry> = (0..inner.len()).map(|i| inner.get(i).unwrap()).collect();

    let verifier = pqvcs_kernel::verify::Verifier::new(P, ALG);
    let report = verifier.verify_full_log(entries, w.keys(), w.keys(), Some(&root));
    assert!(
        report.first_failure.is_none(),
        "unexpected failure: {:?}",
        report.first_failure
    );
    assert_eq!(report.entries_checked, inner.len());
    assert!(report.passed());
    assert!(report.flagged.is_empty());
}

#[test]
fn concurrent_append_and_close_batch_stress_linearizable() {
    let w = world();
    let spy = CountingStorage::new(std::time::Duration::from_millis(1));
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);
    let log_key = key();
    let agent = key();

    // Append a delegation first so an exclusive writer can submit
    // delegation-referencing actions concurrently with group commits.
    let del = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    let del_env = log
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap();

    let direct_writers = 8usize;
    let per_writer = 8usize;
    let delegated_count = 6usize;
    let total = 1 + direct_writers * per_writer + delegated_count;
    let done = std::sync::atomic::AtomicBool::new(false);
    let barrier = std::sync::Barrier::new(direct_writers + 3);

    let (envelopes, checkpoints) = std::thread::scope(|scope| {
        let mut writer_handles = Vec::new();
        for t in 0..direct_writers {
            let log = &log;
            let w = &w;
            let barrier = &barrier;
            writer_handles.push(scope.spawn(move || {
                let records: Vec<_> = (0..per_writer)
                    .map(|i| {
                        let mut rec = action(w.alice.key_id(), None, &[b"src/a"]);
                        rec.client_time = (t * 100 + i + 10) as u64;
                        signed(&rec, &w.alice)
                    })
                    .collect();
                barrier.wait();
                records
                    .iter()
                    .map(|s| {
                        log.append(&s.payload, &s.signature, w.keys(), w.position())
                            .unwrap()
                    })
                    .collect::<Vec<_>>()
            }));
        }

        // Exclusive-path writer submitting delegation-referencing actions.
        let del_handle = {
            let log = &log;
            let w = &w;
            let agent = &agent;
            let del_id = del_env.entry_id.clone();
            let barrier = &barrier;
            scope.spawn(move || {
                let records: Vec<_> = (0..delegated_count)
                    .map(|i| {
                        let mut rec = action(agent.key_id(), Some(del_id.clone()), &[b"src/a"]);
                        rec.client_time = (10_000 + i) as u64;
                        signed(&rec, agent)
                    })
                    .collect();
                barrier.wait();
                records
                    .iter()
                    .map(|s| {
                        log.append(&s.payload, &s.signature, w.keys(), w.position())
                            .unwrap()
                    })
                    .collect::<Vec<_>>()
            })
        };

        // Two concurrent checkpoint closers.
        let cp_handles: Vec<_> = (0..2)
            .map(|_| {
                let log = &log;
                let log_key = &log_key;
                let done = &done;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let mut cps = Vec::new();
                    while !done.load(std::sync::atomic::Ordering::Acquire) {
                        cps.push(log.close_batch(log_key).unwrap());
                        std::thread::yield_now();
                    }
                    cps.push(log.close_batch(log_key).unwrap());
                    cps
                })
            })
            .collect();

        let mut all_envelopes = vec![del_env];
        for h in writer_handles {
            all_envelopes.extend(h.join().unwrap());
        }
        all_envelopes.extend(del_handle.join().unwrap());
        done.store(true, std::sync::atomic::Ordering::Release);

        let mut all_cps = Vec::new();
        for h in cp_handles {
            all_cps.extend(h.join().unwrap());
        }
        (all_envelopes, all_cps)
    });

    assert_eq!(envelopes.len(), total);
    let mut by_index = envelopes;
    by_index.sort_by_key(|e| e.index);
    let mut expected_prev = ALG.zero();
    for (i, env) in by_index.iter().enumerate() {
        assert_eq!(env.index, i as u64);
        assert_eq!(env.prev_entry_hash, expected_prev);
        expected_prev = ALG.digest(&env.encode().unwrap());
    }

    let inner = log.into_inner().unwrap();
    assert_eq!(inner.len(), total as u64);
    assert!(!checkpoints.is_empty());
    for cp in &checkpoints {
        cp.verify(P, log_key.public()).unwrap();
        let decoded = cp.decode_record().unwrap();
        assert!(decoded.tree_size <= total as u64);
        assert_eq!(
            decoded.root_hash,
            inner.tree().root(decoded.tree_size).unwrap()
        );
    }
}

#[test]
fn close_batch_rejects_wrong_profile_without_locking_log() {
    let (repo_log, _) = repo();
    let concurrent = ConcurrentActionLog::new(repo_log);
    let wrong_key = KeyPair::generate(Profile::Strict).unwrap();

    // Even while `self.log` is held, profile validation fails immediately
    // without blocking on `self.log` or `self.queue`.
    let _state_guard = concurrent.state.write().unwrap();
    let _storage_guard = concurrent.storage.lock().unwrap();
    let _clock_guard = concurrent.clock.lock().unwrap();
    match concurrent.close_batch(&wrong_key) {
        Err(KernelError::ProfileMismatch { expected, found }) => {
            assert_eq!(expected, Profile::Default);
            assert_eq!(found, Profile::Strict.id());
        }
        other => panic!("expected ProfileMismatch, got {other:?}"),
    }
}
