use super::*;

#[test]
fn envelopes_link_and_the_first_previous_hash_is_zero() {
    let w = world();
    let (mut log, c) = repo();
    let a = signed(&action(w.alice.key_id(), None, &[b"src/a"]), &w.alice);
    let e0 = append(&mut log, &a, &w).unwrap();
    assert_eq!(e0.index, 0);
    assert_eq!(e0.prev_entry_hash, vec![0; 48]);
    assert_eq!(e0.entry_id, ALG.digest(&a.payload));
    assert_eq!(e0.sig_hash, ALG.digest(a.signature.bytes()));
    assert_eq!(e0.server_time, T0);
    assert_eq!(e0.identity_position, 1);
    assert_eq!(e0.merge_record, None);

    c.advance(7);
    let mut second = action(w.alice.key_id(), None, &[b"src/b"]);
    second.client_time = 6;
    let b = signed(&second, &w.alice);
    let e1 = append(&mut log, &b, &w).unwrap();
    assert_eq!(e1.index, 1);
    assert_eq!(e1.prev_entry_hash, ALG.digest(&e0.encode().unwrap()));
    assert_eq!(e1.server_time, T0 + 7);

    // Storage holds the envelope, payload and signature; the tree has the envelopes.
    let stored = log.get(1).unwrap();
    assert_eq!(stored.envelope, e1.encode().unwrap());
    assert_eq!(stored.payload, b.payload);
    assert_eq!(stored.signature, b.signature);
    let mut tree = MerkleTree::new(ALG);
    tree.push(&e0.encode().unwrap());
    tree.push(&e1.encode().unwrap());
    assert_eq!(log.root().unwrap(), tree.root(2).unwrap());
    assert_eq!(log.index_of(&e1.entry_id), Some(1));
    assert_eq!(log.envelope(0).unwrap(), e0);
}

#[test]
fn sha512_logs_use_sha512_throughout() {
    let w = world();
    let mut cfg = config(LogKind::Repo);
    cfg.alg = HashAlgorithm::Sha512;
    let mut log = ActionLog::open(MemoryLogStorage::new(), cfg, clock().1).unwrap();
    let a = signed(&action(w.alice.key_id(), None, &[]), &w.alice);
    let e = append(&mut log, &a, &w).unwrap();
    assert_eq!(e.prev_entry_hash, vec![0; 64]);
    assert_eq!(e.entry_id, HashAlgorithm::Sha512.digest(&a.payload));
    assert_eq!(e.sig_hash.len(), 64);
}

#[test]
fn each_log_kind_rejects_the_other_kinds_records() {
    let mut w = world();
    let (mut log, _) = repo();
    fn unknown(tag: &'static str) -> impl Fn(Result<ServerEnvelope, KernelError>) -> bool {
        move |r| matches!(r, Err(KernelError::Decode(DecodeError::UnknownRecord { tag: t })) if t == tag.as_bytes())
    }
    let bob = key();
    let id_rec = signed(&addition(b"alice", &bob), &w.alice);
    let appr = signed(&approval(&[1; 48], ApproverRole::OrgAdmin), &w.admins[0]);
    assert!(unknown("pqvcs/identity/v1")(append(&mut log, &id_rec, &w)));
    assert!(unknown("pqvcs/approval/v1")(append(&mut log, &appr, &w)));
    assert!(log.is_empty());

    let act = signed(&action(w.alice.key_id(), None, &[]), &w.alice);
    let del = signed(&delegation(&w.alice, &bob, 10), &w.alice);
    let before = snapshot(&w.identity);
    let keys = KeyStateModel::new();
    let r = w.identity.append(&act.payload, &act.signature, &keys, 0);
    assert!(unknown("pqvcs/action/v1")(r));
    let r = w.identity.append(&del.payload, &del.signature, &keys, 0);
    assert!(unknown("pqvcs/delegation/v1")(r));
    assert_eq!(snapshot(&w.identity), before);

    // Record types neither kind accepts.
    let mut blob = pqvcs_kernel::encoding::Encoder::new(DomainTag::BLOB);
    blob.bytes(b"x");
    let blob = blob.finish().unwrap();
    assert!(unknown("pqvcs/blob/v1")(log.append(
        &blob,
        &act.signature,
        &keys,
        0
    )));
    assert!(unknown("pqvcs/blob/v1")(w.identity.append(
        &blob,
        &act.signature,
        &keys,
        0
    )));
}

#[test]
fn a_first_device_enrollment_signed_by_its_new_key_is_accepted() {
    let w = world();
    let e = w.identity.envelope(0).unwrap();
    assert_eq!(e.identity_position, 0, "an identity log's own length");
    let m = w.keys();
    assert_eq!(m.state(&w.alice.key_id(), 0), KeyState::NotYetAdded);
    assert_eq!(m.state(&w.alice.key_id(), 1), KeyState::Valid);
    assert_eq!(
        KeyResolver::public_key(m, &w.alice.key_id()).as_ref(),
        Some(w.alice.public())
    );
}

#[test]
fn identity_records_are_authorized_by_the_key_state_rules() {
    let mut w = world();
    let keys = KeyStateModel::new();
    // A second enrollment into alice's account, self-signed: rejected (11.14).
    let mallory = key();
    let s = signed(&enrollment(&mallory), &mallory);
    let before = snapshot(&w.identity);
    assert!(matches!(
        w.identity.append(&s.payload, &s.signature, &keys, 0),
        Err(KernelError::Policy(_))
    ));
    assert_eq!(snapshot(&w.identity), before);
    let model_before = w.keys().clone();

    // A device addition signed by alice's valid key: accepted.
    let phone = key();
    let s = signed(&addition(b"alice", &phone), &w.alice);
    let e = w
        .identity
        .append(&s.payload, &s.signature, &keys, 0)
        .unwrap();
    assert_eq!(e.identity_position, 1);
    assert_ne!(w.keys(), &model_before);
    assert_eq!(w.keys().state(&phone.key_id(), 2), KeyState::Valid);

    // Self-signed by the new key: needs two admin approvals of its Entry_ID.
    let laptop = key();
    let s = signed(&addition(b"alice", &laptop), &laptop);
    let id = ALG.digest(&s.payload);
    assert!(matches!(
        w.identity.append(&s.payload, &s.signature, &keys, 0),
        Err(KernelError::Policy(_))
    ));
    let a0 = signed(&approval(&id, ApproverRole::OrgAdmin), &w.admins[0]);
    w.identity
        .append(&a0.payload, &a0.signature, &keys, 0)
        .unwrap();
    assert!(matches!(
        w.identity.append(&s.payload, &s.signature, &keys, 0),
        Err(KernelError::Policy(_))
    ));
    let a1 = signed(&approval(&id, ApproverRole::OrgAdmin), &w.admins[1]);
    w.identity
        .append(&a1.payload, &a1.signature, &keys, 0)
        .unwrap();
    w.identity
        .append(&s.payload, &s.signature, &keys, 0)
        .unwrap();

    // A record signed by a key the log can't name.
    let stranger = key();
    let s = signed(&addition(b"alice", &key()), &stranger);
    assert!(matches!(
        w.identity.append(&s.payload, &s.signature, &keys, 0),
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));
    // A forged signature: alice's header, another key's signature.
    let target = key();
    let honest = signed(&addition(b"alice", &target), &w.alice);
    let forged = stranger.sign(&honest.payload).unwrap();
    assert!(matches!(
        w.identity.append(&honest.payload, &forged, &keys, 0),
        Err(KernelError::Signature(_))
    ));
}

#[test]
fn approvals_must_come_from_the_role_they_claim() {
    let mut w = world();
    let keys = KeyStateModel::new();
    let before = snapshot(&w.identity);
    // An org-admin approval by a non-admin device.
    let s = signed(&approval(&[9; 48], ApproverRole::OrgAdmin), &w.alice);
    assert!(matches!(
        w.identity.append(&s.payload, &s.signature, &keys, 0),
        Err(KernelError::Policy(_))
    ));
    // An account-device approval by an admin key that isn't a device.
    let s = signed(
        &approval(&[9; 48], ApproverRole::AccountDevice),
        &w.admins[0],
    );
    assert!(matches!(
        w.identity.append(&s.payload, &s.signature, &keys, 0),
        Err(KernelError::KeyState {
            state: KeyState::NotYetAdded,
            ..
        })
    ));
    // An approval by an unknown key.
    let s = signed(&approval(&[9; 48], ApproverRole::OrgAdmin), &key());
    assert!(matches!(
        w.identity.append(&s.payload, &s.signature, &keys, 0),
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));
    assert_eq!(snapshot(&w.identity), before);
    // Each role from a key that holds it.
    let s = signed(&approval(&[9; 48], ApproverRole::AccountDevice), &w.alice);
    w.identity
        .append(&s.payload, &s.signature, &keys, 0)
        .unwrap();
    let s = signed(&approval(&[9; 48], ApproverRole::OrgAdmin), &w.admins[1]);
    w.identity
        .append(&s.payload, &s.signature, &keys, 0)
        .unwrap();
}

#[test]
fn duplicates_carry_the_existing_envelope() {
    let w = world();
    let (mut log, c) = repo();
    let rec = action(w.alice.key_id(), None, &[]);
    let first = signed(&rec, &w.alice);
    let env = append(&mut log, &first, &w).unwrap();
    c.advance(1);
    // A fresh signature of the same payload has the same Entry_ID.
    let again = signed(&rec, &w.alice);
    assert_ne!(again.signature, first.signature);
    let before = snapshot(&log);
    match append(&mut log, &again, &w) {
        Err(KernelError::DuplicateEntry { entry_id, existing }) => {
            assert_eq!(entry_id, hex::encode(&env.entry_id));
            assert_eq!(*existing, env);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(snapshot(&log), before);
}

#[test]
fn profile_signature_and_key_state_are_checked() {
    let w = world();
    let (mut log, _) = repo();
    let before = snapshot(&log);
    // A Strict_Profile entry in a Default_Profile log.
    let strict = KeyPair::generate(Profile::Strict).unwrap();
    let s = SignedRecord::sign(
        &action(strict.key_id(), None, &[]),
        &strict,
        Profile::Strict,
    )
    .unwrap();
    assert!(matches!(
        append(&mut log, &s, &w),
        Err(KernelError::ProfileMismatch { expected: P, .. })
    ));
    // A changed signature byte.
    let mut s = signed(&action(w.alice.key_id(), None, &[]), &w.alice);
    let mut bytes = s.signature.bytes().to_vec();
    bytes[10] ^= 1;
    s.signature = Signature::new(s.signature.alg(), bytes);
    assert!(matches!(
        append(&mut log, &s, &w),
        Err(KernelError::Signature(_))
    ));
    // A key that isn't valid yet at the Identity_Position.
    let s = signed(&action(w.alice.key_id(), None, &[]), &w.alice);
    assert!(matches!(
        log.append(&s.payload, &s.signature, w.keys(), 0),
        Err(KernelError::KeyState {
            state: KeyState::NotYetAdded,
            ..
        })
    ));
    // A key nobody added.
    let stranger = key();
    let s = signed(&action(stranger.key_id(), None, &[]), &stranger);
    assert!(matches!(
        append(&mut log, &s, &w),
        Err(KernelError::KeyState { .. })
    ));
    // An actor Key_ID that isn't the signer's.
    let s = signed(&action(stranger.key_id(), None, &[]), &w.alice);
    assert!(matches!(
        append(&mut log, &s, &w),
        Err(KernelError::KeyState { .. })
    ));
    let s = signed(&action(w.alice.key_id(), None, &[]), &stranger);
    assert!(matches!(
        append(&mut log, &s, &w),
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));
    assert_eq!(snapshot(&log), before);
}

#[test]
fn agent_actions_need_a_covering_earlier_delegation() {
    let mut w = world();
    let (mut log, c) = repo();
    let agent = key();
    let d = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let d_env = append(&mut log, &d, &w).unwrap();
    let did = d_env.entry_id.clone();
    let act = |paths: &[&[u8]], delegation: &[u8]| {
        action(agent.key_id(), Some(delegation.to_vec()), paths)
    };

    // Covered: accepted.
    append(&mut log, &signed(&act(&[b"src/a.rs"], &did), &agent), &w).unwrap();
    let before = snapshot(&log);
    fn err(
        log: &mut ActionLog<MemoryLogStorage>,
        s: SignedRecord<ActionRecord>,
        w: &World,
    ) -> KernelError {
        append(log, &s, w).unwrap_err()
    }
    // Missing delegation.
    assert!(matches!(
        err(&mut log, signed(&act(&[b"src/b"], &[7; 48]), &agent), &w),
        KernelError::Delegation(DelegationError::Missing)
    ));
    // An earlier entry that isn't a delegation.
    let not_a_delegation = log.envelope(1).unwrap().entry_id;
    assert!(matches!(
        err(
            &mut log,
            signed(&act(&[b"src/b"], &not_a_delegation), &agent),
            &w
        ),
        KernelError::Delegation(DelegationError::Missing)
    ));
    // Paths outside the scope.
    assert!(matches!(
        err(&mut log, signed(&act(&[b"docs/x"], &did), &agent), &w),
        KernelError::Delegation(DelegationError::NotCovered { reason: "paths" })
    ));
    // Another agent run, or another workload, under the same delegation.
    let mut other_run = act(&[b"src/b"], &did);
    other_run.agent_run = Some(b"run-2".to_vec());
    assert!(matches!(
        err(&mut log, signed(&other_run, &agent), &w),
        KernelError::Delegation(DelegationError::NotCovered {
            reason: "agent run"
        })
    ));
    let mut other_workload = act(&[b"src/b"], &did);
    other_workload.device = b"laptop".to_vec();
    assert!(matches!(
        err(&mut log, signed(&other_workload, &agent), &w),
        KernelError::Delegation(DelegationError::NotCovered { reason: "workload" })
    ));
    // Another agent key, signing for itself.
    let other = key();
    let s = signed(
        &action(other.key_id(), Some(did.clone()), &[b"src/c"]),
        &other,
    );
    assert!(matches!(
        err(&mut log, s, &w),
        KernelError::Delegation(DelegationError::NotCovered {
            reason: "agent key"
        })
    ));
    // The delegated agent's Key_ID, signed by another key.
    assert!(matches!(
        err(&mut log, signed(&act(&[b"src/d"], &did), &other), &w),
        KernelError::Signature(SigError::KeyIdMismatch)
    ));
    // After the window.
    c.advance(1_001);
    assert!(matches!(
        err(&mut log, signed(&act(&[b"src/e"], &did), &agent), &w),
        KernelError::Delegation(DelegationError::OutsideWindow)
    ));
    c.set(T0 + 500);
    assert_eq!(snapshot(&log), before);

    // The delegator's key revoked before the Identity_Position.
    let revoke = identity_rec(
        b"alice",
        &w.alice,
        IdentityChange::Revocation {
            suspected_compromise: None,
        },
    );
    let s = signed(&revoke, &w.alice);
    w.identity
        .append(&s.payload, &s.signature, &KeyStateModel::new(), 0)
        .unwrap();
    assert!(matches!(
        err(&mut log, signed(&act(&[b"src/f"], &did), &agent), &w),
        KernelError::KeyState {
            state: KeyState::Revoked,
            ..
        }
    ));
    // At an Identity_Position before the revocation it is still covered.
    let s = signed(&act(&[b"src/f"], &did), &agent);
    log.append(&s.payload, &s.signature, w.keys(), 1).unwrap();
}

#[test]
fn delegations_need_a_valid_delegator_and_at_most_seven_days() {
    let w = world();
    let (mut log, _) = repo();
    let agent = key();
    let stranger = key();
    let s = signed(&delegation(&stranger, &agent, 10), &stranger);
    assert!(matches!(
        append(&mut log, &s, &w),
        Err(KernelError::KeyState { .. })
    ));
    let s = signed(
        &delegation(&w.alice, &agent, MAX_DELEGATION_MS + 1),
        &w.alice,
    );
    assert!(matches!(
        append(&mut log, &s, &w),
        Err(KernelError::Delegation(DelegationError::TooLong))
    ));
    assert!(log.is_empty());
    let s = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    append(&mut log, &s, &w).unwrap();
}

#[test]
fn reopening_a_file_log_rebuilds_its_state() {
    let dir = TestDir::new("action-log");
    let path = dir.path().join("repo.log");
    let w = world();
    let agent = key();
    let (envelopes, root, dup) = {
        let (storage, _) = FileLogStorage::open(&path).unwrap();
        let mut log = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
        let d = signed(&delegation(&w.alice, &agent, 100), &w.alice);
        let d_env = append(&mut log, &d, &w).unwrap();
        let a = signed(
            &action(agent.key_id(), Some(d_env.entry_id.clone()), &[b"src/x"]),
            &agent,
        );
        let a_env = append(&mut log, &a, &w).unwrap();
        (vec![d_env, a_env], log.root().unwrap(), a)
    };
    let (storage, _) = FileLogStorage::open(&path).unwrap();
    let mut log = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!(log.root().unwrap(), root);
    for (i, e) in envelopes.iter().enumerate() {
        assert_eq!(&log.envelope(i as u64).unwrap(), e);
        assert_eq!(log.index_of(&e.entry_id), Some(i as u64));
    }
    // The duplicate index survived the reopen.
    assert!(matches!(
        append(&mut log, &dup, &w),
        Err(KernelError::DuplicateEntry { existing, .. }) if *existing == envelopes[1]
    ));
    // So did the delegation lookup and the hash chain.
    let a = signed(
        &action(
            agent.key_id(),
            Some(envelopes[0].entry_id.clone()),
            &[b"src/y"],
        ),
        &agent,
    );
    let e = append(&mut log, &a, &w).unwrap();
    assert_eq!(e.index, 2);
    assert_eq!(
        e.prev_entry_hash,
        ALG.digest(&envelopes[1].encode().unwrap())
    );
}

#[test]
fn reopening_an_identity_log_rebuilds_the_key_state() {
    let mut w = world();
    let keys = KeyStateModel::new();
    let phone = key();
    let s = signed(&addition(b"alice", &phone), &w.alice);
    w.identity
        .append(&s.payload, &s.signature, &keys, 0)
        .unwrap();
    let a = signed(&approval(&[3; 48], ApproverRole::OrgAdmin), &w.admins[0]);
    w.identity
        .append(&a.payload, &a.signature, &keys, 0)
        .unwrap();

    let mut copy = MemoryLogStorage::new();
    for i in 0..w.identity.len() {
        copy.append(&w.identity.get(i).unwrap()).unwrap();
    }
    let policy = w.identity.policy().unwrap().clone();
    let mut reopened = ActionLog::open(
        copy,
        config(LogKind::Identity {
            policy: policy.clone(),
        }),
        clock().1,
    )
    .unwrap();
    assert_eq!(reopened.key_state_model(), w.identity.key_state_model());
    assert_eq!(reopened.root().unwrap(), w.identity.root().unwrap());
    // The rebuilt state authorizes the next record the same way.
    let tablet = key();
    let s = signed(&addition(b"alice", &tablet), &phone);
    let e1 = w
        .identity
        .append(&s.payload, &s.signature, &keys, 0)
        .unwrap();
    let e2 = reopened.append(&s.payload, &s.signature, &keys, 0).unwrap();
    assert_eq!(e1, e2);
}

#[test]
fn opening_rejects_stored_entries_that_do_not_fit() {
    let w = world();
    let (mut log, _) = repo();
    for t in 0..3 {
        let mut rec = action(w.alice.key_id(), None, &[]);
        rec.client_time = t;
        append(&mut log, &signed(&rec, &w.alice), &w).unwrap();
    }
    let entries: Vec<StoredEntry> = (0..3).map(|i| log.get(i).unwrap()).collect();
    let open_with = |change: &dyn Fn(&mut Vec<StoredEntry>)| {
        let mut e = entries.clone();
        change(&mut e);
        let mut s = MemoryLogStorage::new();
        for x in &e {
            s.append(x).unwrap();
        }
        ActionLog::open(s, config(LogKind::Repo), clock().1).map(|_| ())
    };
    assert!(open_with(&|_| {}).is_ok());
    let corrupt_at = |i: u64| move |r: Result<(), KernelError>| matches!(r, Err(KernelError::Corrupt { index }) if index == i);
    // Swapped entries: index and chain break at 0.
    assert!(corrupt_at(0)(open_with(&|e| e.swap(0, 1))));
    // A changed payload: its Entry_ID no longer matches.
    assert!(corrupt_at(1)(open_with(&|e| {
        let last = e[1].payload.len() - 1;
        e[1].payload[last] ^= 1;
    })));
    // A replaced signature: the signature hash no longer matches.
    assert!(corrupt_at(2)(open_with(&|e| {
        e[2].signature = e[1].signature.clone();
    })));
    // A changed server time in an envelope: that envelope still decodes and
    // nothing checks the time on open, but the next previous hash breaks.
    // The time's last byte follows the tag, the index and three 48-byte hashes.
    let time_last_byte = b"pqvcs/envelope/v1\0".len() + 8 + 3 * (4 + 48) + 7;
    assert!(corrupt_at(2)(open_with(&|e| {
        e[1].envelope[time_last_byte] ^= 1;
    })));
    // A damaged envelope encoding is reported at its own index.
    assert!(corrupt_at(1)(open_with(&|e| {
        e[1].envelope.push(0);
    })));
    // Opened as the other log kind.
    let mut s = MemoryLogStorage::new();
    for x in &entries {
        s.append(x).unwrap();
    }
    let policy = w.identity.policy().unwrap().clone();
    assert!(matches!(
        ActionLog::open(s, config(LogKind::Identity { policy }), clock().1),
        Err(KernelError::Corrupt { index: 0 })
    ));
}

#[test]
fn concurrent_appends_coalesce_batches_and_replay_cleanly() {
    let w = world();
    let dir = TestDir::new("concurrent-replay");
    let path = dir.path().join("repo.log");
    let (storage, _) = FileLogStorage::open(&path).unwrap();
    let inner = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    let threads = 8usize;
    let per_thread = 6usize;
    let total = threads * per_thread;
    let barrier = std::sync::Barrier::new(threads);

    let envelopes: Vec<ServerEnvelope> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for t in 0..threads {
            let b = &barrier;
            let log = &log;
            let w = &w;
            handles.push(scope.spawn(move || {
                let records: Vec<_> = (0..per_thread)
                    .map(|i| {
                        let mut rec = action(w.alice.key_id(), None, &[b"src/a"]);
                        rec.client_time = (t * 100 + i) as u64;
                        signed(&rec, &w.alice)
                    })
                    .collect();
                b.wait();
                records
                    .iter()
                    .map(|s| {
                        log.append(&s.payload, &s.signature, w.keys(), w.position())
                            .unwrap()
                    })
                    .collect::<Vec<_>>()
            }));
        }
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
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
    let root = inner.root().unwrap();
    assert_eq!(inner.len(), total as u64);
    drop(inner);

    // Reopen from disk and verify exact replay.
    let (reopened_storage, report) = FileLogStorage::open(&path).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    let reopened = ActionLog::open(reopened_storage, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(reopened.len(), total as u64);
    assert_eq!(reopened.root().unwrap(), root);
    for env in &by_index {
        assert_eq!(&reopened.envelope(env.index).unwrap(), env);
    }
}

#[test]
fn concurrent_writers_coalesce_fewer_syncs_than_entries() {
    let w = world();
    let spy = CountingStorage::new(std::time::Duration::from_millis(5));
    let batch_calls = spy.batch_calls.clone();
    let append_calls = spy.append_calls.clone();
    let max_batch_seen = spy.max_batch_seen.clone();
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    let threads = 12usize;
    let per_thread = 3usize;
    let total = threads * per_thread;
    let barrier = std::sync::Barrier::new(threads);

    std::thread::scope(|scope| {
        for t in 0..threads {
            let b = &barrier;
            let log = &log;
            let w = &w;
            scope.spawn(move || {
                let records: Vec<_> = (0..per_thread)
                    .map(|i| {
                        let mut rec = action(w.alice.key_id(), None, &[b"src/x"]);
                        rec.client_time = (t * 100 + i) as u64;
                        signed(&rec, &w.alice)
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

    assert_eq!(log.len().unwrap(), total as u64);
    assert_eq!(
        append_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "group commit must use append_batch, not single append"
    );
    let batches = batch_calls.load(std::sync::atomic::Ordering::SeqCst);
    let max_batch = max_batch_seen.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        batches < total / 2,
        "expected group commit coalescing, got {batches} batches for {total} entries"
    );
    assert!(
        max_batch >= 2,
        "expected multi-entry batch, max seen was {max_batch}"
    );
}

#[test]
fn intra_batch_duplicate_returns_first_entry_envelope() {
    let w = world();
    let spy = CountingStorage::new(std::time::Duration::from_millis(20));
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    // One distinct entry to hold the leader busy while duplicates queue up.
    let mut lead_rec = action(w.alice.key_id(), None, &[b"src/lead"]);
    lead_rec.client_time = 1;
    let lead_signed = signed(&lead_rec, &w.alice);

    // Identical signed payload submitted concurrently by 4 threads.
    let mut dup_rec = action(w.alice.key_id(), None, &[b"src/dup"]);
    dup_rec.client_time = 2;
    let dup_signed = signed(&dup_rec, &w.alice);
    let dup_id_hex = hex::encode(ALG.digest(&dup_signed.payload));

    let results: Vec<Result<ServerEnvelope, KernelError>> = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let lead = &lead_signed;
        let dup = &dup_signed;

        let lead_handle =
            scope.spawn(move || log.append(&lead.payload, &lead.signature, w.keys(), w.position()));
        // Let the leader enter append_batch so the duplicate threads land in
        // the same pending batch.
        std::thread::sleep(std::time::Duration::from_millis(5));
        let dup_handles: Vec<_> = (0..4)
            .map(|_| {
                scope
                    .spawn(move || log.append(&dup.payload, &dup.signature, w.keys(), w.position()))
            })
            .collect();

        lead_handle.join().unwrap().unwrap();
        dup_handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut accepted = Vec::new();
    let mut duplicates = Vec::new();
    for res in results {
        match res {
            Ok(env) => accepted.push(env),
            Err(KernelError::DuplicateEntry { entry_id, existing }) => {
                assert_eq!(entry_id, dup_id_hex);
                duplicates.push(*existing);
            }
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
    assert_eq!(accepted.len(), 1, "exactly one duplicate must be accepted");
    assert_eq!(duplicates.len(), 3, "other three must be DuplicateEntry");
    for existing in &duplicates {
        assert_eq!(existing, &accepted[0]);
    }
    assert_eq!(log.len().unwrap(), 2);
}

#[test]
fn failed_batch_returns_error_to_all_waiters_and_preserves_state() {
    let w = world();
    let mut spy = CountingStorage::new(std::time::Duration::from_millis(0));
    spy.fail_on_batch = Some(2);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    spy.block_batch = Some(BatchBlock {
        batch: 1,
        started: started_tx,
        release: release_rx,
    });
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    // First entry succeeds and holds the leader busy so the next batch
    // coalesces multiple writers.
    let mut first_rec = action(w.alice.key_id(), None, &[b"src/0"]);
    first_rec.client_time = 1;
    let first_signed = signed(&first_rec, &w.alice);

    let batch_records: Vec<_> = (0..4)
        .map(|i| {
            let mut rec = action(w.alice.key_id(), None, &[b"src/fail"]);
            rec.client_time = 10 + i;
            signed(&rec, &w.alice)
        })
        .collect();

    let results: Vec<Result<ServerEnvelope, KernelError>> = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let first = &first_signed;
        let release_guard = ReleaseOnDrop(release_tx.clone());
        let lead = scope
            .spawn(move || log.append(&first.payload, &first.signature, w.keys(), w.position()));
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("first batch did not reach storage");
        let handles: Vec<_> = batch_records
            .iter()
            .map(|s| {
                scope.spawn(move || log.append(&s.payload, &s.signature, w.keys(), w.position()))
            })
            .collect();
        let start = std::time::Instant::now();
        loop {
            let pending = log.queue.lock().unwrap().pending.len();
            if pending == batch_records.len() {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "timed out waiting for coalesced writers: pending={pending}"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        drop(release_guard);
        lead.join().unwrap().unwrap();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    // Batch 2 failed with AppendRollbackUncertain; every entry in that
    // batch must get AppendRollbackUncertain and none of them may mutate
    // LogState.
    assert!(
        results
            .iter()
            .all(|r| matches!(r, Err(KernelError::AppendRollbackUncertain { .. }))),
        "expected every coalesced waiter to receive AppendRollbackUncertain, got {results:?}"
    );
    assert_eq!(log.len().unwrap(), 1);
}
