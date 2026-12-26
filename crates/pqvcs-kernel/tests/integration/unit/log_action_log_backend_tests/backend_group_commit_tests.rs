use std::sync::{mpsc, Mutex};

use super::*;
use super::{
    action, addition, append, clock, config, delegation, enrollment, key, repo, signed, world,
    BatchBlock, CountingStorage, ReleaseOnDrop, ALG, P,
};
use pqvcs_kernel::crypto::keys::PublicKey;
use pqvcs_kernel::identity::MAX_DELEGATION_MS;
use pqvcs_kernel::record::{ApproverRole, IdentityChange, SignedHeader};
use pqvcs_kernel_test_support::unit_test_helpers::{approval, identity_rec};

#[test]
fn concurrent_identity_appends_coalesce_into_append_batch_and_pass_verifier() {
    let admins = [key(), key()];
    let policy = RecoveryPolicy::new(
        &[admins[0].public().clone(), admins[1].public().clone()],
        2,
        false,
    )
    .unwrap();
    let spy = CountingStorage::new(std::time::Duration::from_millis(5));
    let append_calls = spy.append_calls.clone();
    let batch_calls = spy.batch_calls.clone();
    let max_batch_seen = spy.max_batch_seen.clone();
    let inner = ActionLog::open(
        spy,
        config(LogKind::Identity {
            policy: policy.clone(),
        }),
        clock().1,
    )
    .unwrap();
    let log = ConcurrentActionLog::new(inner);

    let threads = 16usize;
    let per_thread = 2usize;
    let total = threads * per_thread;
    let barrier = std::sync::Barrier::new(threads);

    let envelopes = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for t in 0..threads {
            let b = &barrier;
            let log = &log;
            handles.push(scope.spawn(move || {
                let records: Vec<_> = (0..per_thread)
                    .map(|i| {
                        let k = key();
                        let account = format!("user-{t}-{i}");
                        let rec = identity_rec(
                            account.as_bytes(),
                            &k,
                            IdentityChange::FirstDeviceEnrollment {
                                public_key: k.public().clone(),
                            },
                        );
                        signed(&rec, &k)
                    })
                    .collect();
                b.wait();
                records
                    .iter()
                    .map(|s| {
                        log.append(&s.payload, &s.signature, &KeyStateModel::new(), 999)
                            .unwrap()
                    })
                    .collect::<Vec<_>>()
            }));
        }
        let mut out = Vec::with_capacity(total);
        for h in handles {
            out.extend(h.join().unwrap());
        }
        out
    });

    assert_eq!(envelopes.len(), total);
    for env in &envelopes {
        assert_eq!(
            env.identity_position, env.index,
            "identity log envelope must set identity_position == index"
        );
    }
    assert_eq!(
        append_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "carried-key identity enrollments must use append_batch, not single append"
    );
    let batches = batch_calls.load(std::sync::atomic::Ordering::SeqCst);
    let max_batch = max_batch_seen.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        batches < total / 2,
        "expected identity group commit coalescing, got {batches} batches for {total} entries"
    );
    assert!(
        max_batch >= 2,
        "expected multi-entry identity batch, max seen was {max_batch}"
    );

    let inner = log.into_inner().unwrap();
    let root = inner.root().unwrap();
    let entries: Vec<StoredEntry> = (0..inner.len()).map(|i| inner.get(i).unwrap()).collect();
    let verifier = pqvcs_kernel::verify::Verifier::new(P, ALG);
    let (report, rebuilt) = verifier.verify_identity_log(entries, &policy, Some(&root));
    assert!(
        report.first_failure.is_none(),
        "unexpected verifier failure: {:?}",
        report.first_failure
    );
    assert_eq!(report.entries_checked, total as u64);
    assert!(report.passed());
    assert_eq!(rebuilt, *inner.key_state_model().unwrap());
}

#[test]
fn identity_intra_batch_approval_and_approved_record_and_sibling_isolation() {
    let admins = [key(), key()];
    let policy = RecoveryPolicy::new(
        &[admins[0].public().clone(), admins[1].public().clone()],
        2,
        false,
    )
    .unwrap();
    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    // Batch 1 = alice enrollment (blocks so batch 2 coalesces).
    spy.block_batch = Some(BatchBlock {
        batch: 1,
        started: started_tx,
        release: release_rx,
    });
    let inner = ActionLog::open(
        spy,
        config(LogKind::Identity {
            policy: policy.clone(),
        }),
        clock().1,
    )
    .unwrap();
    let log = ConcurrentActionLog::new(inner);

    let alice = key();
    let alice_enroll = signed(&enrollment(&alice), &alice);

    // Recovery device addition for alice (self-signed by the new key, requiring
    // 2 org-admin approvals under the recovery policy).
    let recovered_key = key();
    let recovery_rec = addition(b"alice", &recovered_key);
    let recovery_signed = signed(&recovery_rec, &recovered_key);
    let recovery_id = ALG.digest(&recovery_signed.payload);

    let app0 = signed(&approval(&recovery_id, ApproverRole::OrgAdmin), &admins[0]);
    let app1 = signed(&approval(&recovery_id, ApproverRole::OrgAdmin), &admins[1]);
    // Unauthorized: an AccountDevice approval signed by an admin key (which is
    // in the mirror, not in the key-state model -> KeyState::NotYetAdded).
    let bad_approval = signed(
        &approval(&recovery_id, ApproverRole::AccountDevice),
        &admins[0],
    );

    let (app0_res, app1_res, bad_res, rec_res) = std::thread::scope(|scope| {
        let log = &log;
        let alice_enroll = &alice_enroll;
        let app0 = &app0;
        let app1 = &app1;
        let bad_approval = &bad_approval;
        let recovery_signed = &recovery_signed;
        let release_guard = ReleaseOnDrop(release_tx.clone());

        let lead = scope.spawn(move || {
            log.append(
                &alice_enroll.payload,
                &alice_enroll.signature,
                &KeyStateModel::new(),
                0,
            )
        });
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("lead enrollment did not reach storage");

        // Enqueue in strict order: app0, bad_approval, app1, recovery_signed.
        let wait_pending = |target: usize| {
            let start = std::time::Instant::now();
            loop {
                let n = log.queue.lock().unwrap().pending.len();
                if n >= target {
                    break;
                }
                assert!(
                    start.elapsed() < std::time::Duration::from_secs(5),
                    "timed out waiting for pending={target}, got {n}"
                );
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };

        let h_app0 = scope
            .spawn(move || log.append(&app0.payload, &app0.signature, &KeyStateModel::new(), 0));
        wait_pending(1);
        let h_bad = scope.spawn(move || {
            log.append(
                &bad_approval.payload,
                &bad_approval.signature,
                &KeyStateModel::new(),
                0,
            )
        });
        wait_pending(2);
        let h_app1 = scope
            .spawn(move || log.append(&app1.payload, &app1.signature, &KeyStateModel::new(), 0));
        wait_pending(3);
        let h_rec = scope.spawn(move || {
            log.append(
                &recovery_signed.payload,
                &recovery_signed.signature,
                &KeyStateModel::new(),
                0,
            )
        });
        wait_pending(4);

        drop(release_guard);
        lead.join().unwrap().unwrap();
        (
            h_app0.join().unwrap(),
            h_app1.join().unwrap(),
            h_bad.join().unwrap(),
            h_rec.join().unwrap(),
        )
    });

    let env_app0 = app0_res.expect("first admin approval must commit");
    let env_app1 = app1_res.expect("second admin approval must commit");
    let env_rec = rec_res.expect("approved recovery in same batch must commit");
    assert!(matches!(
        bad_res,
        Err(KernelError::KeyState {
            state: KeyState::NotYetAdded,
            ..
        })
    ));
    assert_eq!(env_app0.index, 1);
    assert_eq!(env_app1.index, 2);
    assert_eq!(env_rec.index, 3);
    assert_eq!(env_rec.identity_position, 3);
    assert!(log
        .read_identity_signers()
        .unwrap()
        .contains_key(&SignedHeader::for_key(recovered_key.public())));

    let inner = log.into_inner().unwrap();
    let root = inner.root().unwrap();
    let entries: Vec<StoredEntry> = (0..inner.len()).map(|i| inner.get(i).unwrap()).collect();
    let verifier = pqvcs_kernel::verify::Verifier::new(P, ALG);
    let (report, _) = verifier.verify_identity_log(entries, &policy, Some(&root));
    assert!(
        report.passed(),
        "verifier failed: {:?}",
        report.first_failure
    );
}

#[test]
fn identity_unknown_signer_fallback_linearizable_with_in_flight_enrollment() {
    let admins = [key(), key()];
    let policy = RecoveryPolicy::new(
        &[admins[0].public().clone(), admins[1].public().clone()],
        2,
        false,
    )
    .unwrap();
    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    spy.block_batch = Some(BatchBlock {
        batch: 1,
        started: started_tx,
        release: release_rx,
    });
    let inner = ActionLog::open(spy, config(LogKind::Identity { policy }), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    let bob = key();
    let bob_phone = key();
    let bob_enroll = signed(
        &identity_rec(
            b"bob",
            &bob,
            IdentityChange::FirstDeviceEnrollment {
                public_key: bob.public().clone(),
            },
        ),
        &bob,
    );
    // Signed by bob (not yet in identity_signers mirror while batch 1 is in-flight).
    let bob_add = signed(&addition(b"bob", &bob_phone), &bob);

    let (enroll_env, add_env) = std::thread::scope(|scope| {
        let log = &log;
        let bob_enroll = &bob_enroll;
        let bob_add = &bob_add;
        let release_guard = ReleaseOnDrop(release_tx.clone());

        let h_enroll = scope.spawn(move || {
            log.append(
                &bob_enroll.payload,
                &bob_enroll.signature,
                &KeyStateModel::new(),
                0,
            )
        });
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("enrollment batch did not reach storage");

        let h_add = scope.spawn(move || {
            log.append(
                &bob_add.payload,
                &bob_add.signature,
                &KeyStateModel::new(),
                0,
            )
        });
        // Wait for bob_add to miss the mirror and enqueue as an exclusive waiter.
        let start = std::time::Instant::now();
        loop {
            if log.queue.lock().unwrap().exclusive_waiters.len() == 1 {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "timed out waiting for exclusive fallback waiter"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        drop(release_guard);
        (
            h_enroll.join().unwrap().unwrap(),
            h_add.join().unwrap().unwrap(),
        )
    });

    assert_eq!(enroll_env.index, 0);
    assert_eq!(add_env.index, 1);
    assert!(log
        .read_identity_signers()
        .unwrap()
        .contains_key(&SignedHeader::for_key(bob.public())));
    assert!(log
        .read_identity_signers()
        .unwrap()
        .contains_key(&SignedHeader::for_key(bob_phone.public())));
}

#[test]
fn identity_failed_append_batch_rolls_back_state_and_allows_retry() {
    let admins = [key(), key()];
    let policy = RecoveryPolicy::new(
        &[admins[0].public().clone(), admins[1].public().clone()],
        2,
        false,
    )
    .unwrap();
    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    spy.block_batch = Some(BatchBlock {
        batch: 1,
        started: started_tx,
        release: release_rx,
    });
    spy.fail_on_batch = Some(2);
    let inner = ActionLog::open(
        spy,
        config(LogKind::Identity {
            policy: policy.clone(),
        }),
        clock().1,
    )
    .unwrap();
    let log = ConcurrentActionLog::new(inner);

    let alice = key();
    let alice_enroll = signed(&enrollment(&alice), &alice);

    let bob = key();
    let bob_enroll = signed(
        &identity_rec(
            b"bob",
            &bob,
            IdentityChange::FirstDeviceEnrollment {
                public_key: bob.public().clone(),
            },
        ),
        &bob,
    );
    let recovered = key();
    let recovery_rec = addition(b"alice", &recovered);
    let recovery_signed = signed(&recovery_rec, &recovered);
    let recovery_id = ALG.digest(&recovery_signed.payload);
    let app0 = signed(&approval(&recovery_id, ApproverRole::OrgAdmin), &admins[0]);
    let app1 = signed(&approval(&recovery_id, ApproverRole::OrgAdmin), &admins[1]);

    let results = std::thread::scope(|scope| {
        let log = &log;
        let alice_enroll = &alice_enroll;
        let bob_enroll = &bob_enroll;
        let app0 = &app0;
        let app1 = &app1;
        let recovery_signed = &recovery_signed;
        let release_guard = ReleaseOnDrop(release_tx.clone());

        let lead = scope.spawn(move || {
            log.append(
                &alice_enroll.payload,
                &alice_enroll.signature,
                &KeyStateModel::new(),
                0,
            )
        });
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("lead batch did not reach storage");

        let wait_pending = |target: usize| {
            let start = std::time::Instant::now();
            loop {
                if log.queue.lock().unwrap().pending.len() >= target {
                    break;
                }
                assert!(start.elapsed() < std::time::Duration::from_secs(5));
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };

        let h_bob = scope.spawn(move || {
            log.append(
                &bob_enroll.payload,
                &bob_enroll.signature,
                &KeyStateModel::new(),
                0,
            )
        });
        wait_pending(1);
        let h_app0 = scope
            .spawn(move || log.append(&app0.payload, &app0.signature, &KeyStateModel::new(), 0));
        wait_pending(2);
        let h_app1 = scope
            .spawn(move || log.append(&app1.payload, &app1.signature, &KeyStateModel::new(), 0));
        wait_pending(3);
        let h_rec = scope.spawn(move || {
            log.append(
                &recovery_signed.payload,
                &recovery_signed.signature,
                &KeyStateModel::new(),
                0,
            )
        });
        wait_pending(4);

        drop(release_guard);
        lead.join().unwrap().unwrap();
        vec![
            h_bob.join().unwrap(),
            h_app0.join().unwrap(),
            h_app1.join().unwrap(),
            h_rec.join().unwrap(),
        ]
    });

    assert!(
        results
            .iter()
            .all(|r| matches!(r, Err(KernelError::AppendRollbackUncertain { .. }))),
        "all batch items must receive storage error, got {results:?}"
    );
    assert_eq!(log.len().unwrap(), 1);
    assert!(!log
        .read_identity_signers()
        .unwrap()
        .contains_key(&SignedHeader::for_key(bob.public())));
    assert!(!log
        .read_identity_signers()
        .unwrap()
        .contains_key(&SignedHeader::for_key(recovered.public())));
    {
        let state = log.read_state().unwrap();
        let model = &state.identity.as_ref().unwrap().model;
        assert_eq!(model.state(&alice.key_id(), 1), KeyState::Valid);
        assert_eq!(model.state(&bob.key_id(), 10), KeyState::NotYetAdded);
        assert_eq!(model.state(&recovered.key_id(), 10), KeyState::NotYetAdded);
        assert!(!state.entry_ids.contains_key(&recovery_id));
    }

    // Subsequent retry of all 4 records succeeds cleanly because rollback left
    // IdentityState, approvals, Merkle tree, and entry_ids pristine.
    log.append(
        &bob_enroll.payload,
        &bob_enroll.signature,
        &KeyStateModel::new(),
        0,
    )
    .unwrap();
    log.append(&app0.payload, &app0.signature, &KeyStateModel::new(), 0)
        .unwrap();
    log.append(&app1.payload, &app1.signature, &KeyStateModel::new(), 0)
        .unwrap();
    log.append(
        &recovery_signed.payload,
        &recovery_signed.signature,
        &KeyStateModel::new(),
        0,
    )
    .unwrap();

    let inner = log.into_inner().unwrap();
    assert_eq!(inner.len(), 5);
    let root = inner.root().unwrap();
    let entries: Vec<StoredEntry> = (0..inner.len()).map(|i| inner.get(i).unwrap()).collect();
    let verifier = pqvcs_kernel::verify::Verifier::new(P, ALG);
    let (report, _) = verifier.verify_identity_log(entries, &policy, Some(&root));
    assert!(
        report.passed(),
        "verifier failed: {:?}",
        report.first_failure
    );
}

#[test]
fn post_reopen_delegated_burst_single_flight_verifies_once_and_batches() {
    let w = world();
    let agent = key();
    let (mut seed_log, _) = repo();
    let d = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    let d_env = append(&mut seed_log, &d, &w).unwrap();
    let stored_del = seed_log.get(0).unwrap();

    let mut spy = CountingStorage::new(std::time::Duration::from_millis(5));
    spy.inner.append(&stored_del).unwrap();
    let append_calls = spy.append_calls.clone();
    let batch_calls = spy.batch_calls.clone();
    let get_calls = spy.get_calls.clone();
    let max_batch_seen = spy.max_batch_seen.clone();
    let reopened = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(reopened);

    assert_eq!(log.read_delegation_cache().unwrap().len(), 0);
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    let threads = 16usize;
    let barrier = std::sync::Barrier::new(threads);
    std::thread::scope(|scope| {
        for t in 0..threads {
            let b = &barrier;
            let log = &log;
            let w = &w;
            let agent = &agent;
            let did = &d_env.entry_id;
            scope.spawn(move || {
                let mut rec = action(agent.key_id(), Some(did.clone()), &[b"src/burst"]);
                rec.client_time = (t + 1) as u64;
                let s = signed(&rec, agent);
                b.wait();
                log.append(&s.payload, &s.signature, w.keys(), w.position())
                    .unwrap();
            });
        }
    });

    assert_eq!(log.len().unwrap(), (threads + 1) as u64);
    assert_eq!(
        get_calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "single-flight loader must read stored delegation exactly once"
    );
    assert_eq!(
        append_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "post-reopen delegated burst must use append_batch, not single append"
    );
    let batches = batch_calls.load(std::sync::atomic::Ordering::SeqCst);
    let max_batch = max_batch_seen.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        batches < threads,
        "expected batched flushes on cold-cache burst, got {batches} batches for {threads} writers"
    );
    assert!(
        max_batch >= 2,
        "expected multi-entry batch after single-flight load, max seen was {max_batch}"
    );

    let inner = log.into_inner().unwrap();
    let root = inner.root().unwrap();
    let entries: Vec<StoredEntry> = (0..inner.len()).map(|i| inner.get(i).unwrap()).collect();
    let verifier = pqvcs_kernel::verify::Verifier::new(P, ALG);
    let report = verifier.verify_full_log(entries, w.keys(), w.keys(), Some(&root));
    assert!(
        report.passed(),
        "verifier failed: {:?}",
        report.first_failure
    );
}

#[test]
fn single_flight_loader_failure_wakes_waiters_to_retry_with_valid_resolver() {
    struct BlockingEmptyResolver {
        entered: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }

    impl KeyResolver for BlockingEmptyResolver {
        fn public_key(&self, _key_id: &KeyId) -> Option<PublicKey> {
            let _ = self.entered.send(());
            let _ = self.release.lock().unwrap().recv();
            None
        }

        fn key_state(&self, _key_id: &KeyId, _identity_position: u64) -> KeyState {
            KeyState::NotYetAdded
        }
    }

    let w = world();
    let agent = key();
    let (mut seed_log, _) = repo();
    let d = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    let d_env = append(&mut seed_log, &d, &w).unwrap();
    let stored_del = seed_log.get(0).unwrap();

    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    spy.inner.append(&stored_del).unwrap();
    let reopened = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(reopened);

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let bad_resolver = BlockingEmptyResolver {
        entered: entered_tx,
        release: Mutex::new(release_rx),
    };

    let bad_act = signed(
        &action(agent.key_id(), Some(d_env.entry_id.clone()), &[b"src/bad"]),
        &agent,
    );
    let good_acts: Vec<_> = (1..=4u64)
        .map(|i| {
            let mut rec = action(agent.key_id(), Some(d_env.entry_id.clone()), &[b"src/ok"]);
            rec.client_time = i;
            signed(&rec, &agent)
        })
        .collect();

    let (bad_res, good_res) = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let bad_resolver = &bad_resolver;
        let bad_act = &bad_act;
        let release_guard = ReleaseOnDrop(release_tx.clone());

        // First loader enters verify_stored_delegation with a failing KeyResolver.
        let bad_h =
            scope.spawn(move || log.append(&bad_act.payload, &bad_act.signature, bad_resolver, 0));
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("first loader did not reach resolver");

        // Concurrent callers with valid resolvers join the single-flight slot.
        let good_handles: Vec<_> = good_acts
            .iter()
            .map(|s| {
                scope.spawn(move || log.append(&s.payload, &s.signature, w.keys(), w.position()))
            })
            .collect();

        // Give waiters a brief moment to block on the flight before failing the loader.
        std::thread::sleep(std::time::Duration::from_millis(10));
        drop(release_guard);

        let bad_out = bad_h.join().unwrap();
        let good_out: Vec<_> = good_handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        (bad_out, good_out)
    });

    assert!(matches!(
        bad_res,
        Err(KernelError::KeyState {
            state: KeyState::NotYetAdded,
            ..
        })
    ));
    for res in good_res {
        res.expect("peer caller with valid resolver must retry and succeed");
    }
    assert_eq!(log.len().unwrap(), 5);
    assert!(log
        .read_delegation_cache()
        .unwrap()
        .contains_key(&d_env.entry_id));
}

#[test]
fn warm_delegations_populates_cache_after_reopen_and_skips_unknown_delegators() {
    let mut w = world();
    let bob = key();
    let bob_enroll = signed(
        &identity_rec(
            b"bob",
            &bob,
            IdentityChange::FirstDeviceEnrollment {
                public_key: bob.public().clone(),
            },
        ),
        &bob,
    );
    w.identity
        .append(
            &bob_enroll.payload,
            &bob_enroll.signature,
            &KeyStateModel::new(),
            0,
        )
        .unwrap();

    let agent_a = key();
    let agent_b = key();
    let (mut seed_log, _) = repo();
    let d_alice = signed(&delegation(&w.alice, &agent_a, MAX_DELEGATION_MS), &w.alice);
    let d_bob = signed(&delegation(&bob, &agent_b, MAX_DELEGATION_MS), &bob);
    let d_alice_env = append(&mut seed_log, &d_alice, &w).unwrap();
    let d_bob_env = append(&mut seed_log, &d_bob, &w).unwrap();

    let mut spy = CountingStorage::new(std::time::Duration::ZERO);
    spy.inner.append(&seed_log.get(0).unwrap()).unwrap();
    spy.inner.append(&seed_log.get(1).unwrap()).unwrap();
    let get_calls = spy.get_calls.clone();
    let reopened = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(reopened);

    // Open did not verify or cache delegations.
    assert_eq!(log.read_delegation_cache().unwrap().len(), 0);
    assert_eq!(get_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    // Resolver that only knows alice (skips bob's delegation without erroring).
    struct OnlyKey {
        pk: PublicKey,
    }
    impl KeyResolver for OnlyKey {
        fn public_key(&self, key_id: &KeyId) -> Option<PublicKey> {
            (*key_id == self.pk.key_id()).then(|| self.pk.clone())
        }
        fn key_state(&self, key_id: &KeyId, _identity_position: u64) -> KeyState {
            if *key_id == self.pk.key_id() {
                KeyState::Valid
            } else {
                KeyState::NotYetAdded
            }
        }
    }

    let only_alice = OnlyKey {
        pk: w.alice.public().clone(),
    };
    let warmed_first = log.warm_delegations(&only_alice, 1).unwrap();
    assert_eq!(warmed_first, 1);
    assert!(log
        .read_delegation_cache()
        .unwrap()
        .contains_key(&d_alice_env.entry_id));
    assert!(!log
        .read_delegation_cache()
        .unwrap()
        .contains_key(&d_bob_env.entry_id));

    let gets_after_first_warm = get_calls.load(std::sync::atomic::Ordering::SeqCst);
    // Delegated action for alice hits warm cache with zero storage reads.
    let act_a = signed(
        &action(
            agent_a.key_id(),
            Some(d_alice_env.entry_id.clone()),
            &[b"src/a"],
        ),
        &agent_a,
    );
    log.append(&act_a.payload, &act_a.signature, w.keys(), w.position())
        .unwrap();
    assert_eq!(
        get_calls.load(std::sync::atomic::Ordering::SeqCst),
        gets_after_first_warm
    );

    // Second warm_delegations with full resolver only warms the remaining uncached delegation.
    let warmed_second = log.warm_delegations(w.keys(), w.position()).unwrap();
    assert_eq!(warmed_second, 1);
    assert!(log
        .read_delegation_cache()
        .unwrap()
        .contains_key(&d_bob_env.entry_id));
}
