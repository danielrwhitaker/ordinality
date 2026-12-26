use super::*;

#[test]
fn honest_logs_pass_with_their_roots() {
    let mut w = world();
    // Identity log: a device added by alice, then an approval.
    let phone = key();
    let add = identity_rec(
        b"alice",
        &phone,
        IdentityChange::DeviceAddition {
            public_key: phone.public().clone(),
        },
    );
    w.append(&signed(&add, &w.alice));
    w.append(&signed(
        &approval(&[5; 48], ApproverRole::OrgAdmin),
        &w.admins[0],
    ));
    let root = w.identity.root().unwrap();
    let (report, model) =
        verifier().verify_identity_log(entries(&w.identity), &w.policy, Some(&root));
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.entries_checked, 3);
    assert!(report.flagged.is_empty());
    assert_eq!(&model, w.model());

    // Repo log: a delegation, an agent action under it, a device action.
    let (mut repo, c) = open(LogKind::Repo);
    let agent = key();
    let pos = w.identity.len();
    let d = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let d_env = repo
        .append(&d.payload, &d.signature, w.model(), pos)
        .unwrap();
    c.advance(10);
    let a = signed(
        &action(agent.key_id(), Some(d_env.entry_id), b"src/a", 1),
        &agent,
    );
    repo.append(&a.payload, &a.signature, w.model(), pos)
        .unwrap();
    let b = signed(&action(phone.key_id(), None, b"docs/b", 2), &phone);
    repo.append(&b.payload, &b.signature, w.model(), pos)
        .unwrap();

    let root = repo.root().unwrap();
    let v = verifier();
    let report = v.verify_full_log(entries(&repo), &model, &model, Some(&root));
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.entries_checked, 3);
    // Without a root, and with the wrong one.
    assert!(v
        .verify_full_log(entries(&repo), &model, &model, None)
        .passed());
    let report = v.verify_full_log(entries(&repo), &model, &model, Some(&[0; 48]));
    assert!(matches!(failure(&report), (2, VerifyFailure::RootMismatch)));
    assert_eq!(report.entries_checked, 3);
    // An empty log's root is H("").
    let empty = v.verify_full_log(Vec::new(), &model, &model, Some(&ALG.digest(b"")));
    assert!(empty.passed());
    let empty = v.verify_full_log(Vec::new(), &model, &model, Some(&root));
    assert!(matches!(failure(&empty), (0, VerifyFailure::RootMismatch)));
    // Another profile or hash algorithm doesn't verify it.
    let strict = Verifier::new(Profile::Strict, ALG);
    let report = strict.verify_full_log(entries(&repo), &model, &model, None);
    assert!(matches!(
        failure(&report),
        (
            0,
            VerifyFailure::Rejected(KernelError::ProfileMismatch { .. })
        )
    ));
    let sha512 = Verifier::new(P, HashAlgorithm::Sha512);
    let report = sha512.verify_full_log(entries(&repo), &model, &model, None);
    assert!(matches!(
        failure(&report),
        (0, VerifyFailure::PrevEntryHash)
    ));
}

#[test]
fn repo_entries_fail_with_the_append_errors() {
    let mut w = world();
    let agent = key();
    let v = verifier();
    let pos = 1;
    let d = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let did = ALG.digest(&d.payload);
    let covered = signed(
        &action(agent.key_id(), Some(did.clone()), b"src/a", 1),
        &agent,
    );
    let check = |items: &[(Vec<u8>, Signature, u64, u64)], model: &KeyStateModel| {
        v.verify_full_log(chained(items), model, model, None)
    };

    // The honest pair passes.
    let honest = [item(&d, T0, pos), item(&covered, T0 + 1, pos)];
    assert!(check(&honest, w.model()).passed());
    // The same delegation, claimed by another agent run: not covered.
    let mut rec = action(agent.key_id(), Some(did.clone()), b"src/a", 1);
    rec.agent_run = Some(b"run-2".to_vec());
    let other_run = signed(&rec, &agent);
    let r = check(
        &[item(&d, T0, pos), item(&other_run, T0 + 1, pos)],
        w.model(),
    );
    assert!(matches!(
        failure(&r),
        (
            1,
            VerifyFailure::Rejected(KernelError::Delegation(DelegationError::NotCovered {
                reason: "agent run"
            }))
        )
    ));
    // The agent action before its delegation: Missing.
    let r = check(&[item(&covered, T0, pos), item(&d, T0, pos)], w.model());
    assert!(matches!(
        failure(&r),
        (
            0,
            VerifyFailure::Rejected(KernelError::Delegation(DelegationError::Missing))
        )
    ));
    assert_eq!(r.entries_checked, 0);
    // An action naming an earlier entry that isn't a delegation: Missing.
    let plain = signed(&action(w.alice.key_id(), None, b"src/p", 3), &w.alice);
    let names_plain = signed(
        &action(
            agent.key_id(),
            Some(ALG.digest(&plain.payload)),
            b"src/q",
            4,
        ),
        &agent,
    );
    let r = check(
        &[item(&plain, T0, pos), item(&names_plain, T0, pos)],
        w.model(),
    );
    assert!(matches!(
        failure(&r),
        (
            1,
            VerifyFailure::Rejected(KernelError::Delegation(DelegationError::Missing))
        )
    ));
    // Outside the delegation's window at the envelope's server time.
    let r = check(
        &[item(&d, T0, pos), item(&covered, T0 + 1_001, pos)],
        w.model(),
    );
    assert!(matches!(
        failure(&r),
        (
            1,
            VerifyFailure::Rejected(KernelError::Delegation(DelegationError::OutsideWindow))
        )
    ));
    // A delegation longer than 7 days.
    let long = signed(
        &delegation(&w.alice, &agent, MAX_DELEGATION_MS + 1),
        &w.alice,
    );
    let r = check(&[item(&long, T0, pos)], w.model());
    assert!(matches!(
        failure(&r),
        (
            0,
            VerifyFailure::Rejected(KernelError::Delegation(DelegationError::TooLong))
        )
    ));
    // A key not yet added at the envelope's Identity_Position.
    let r = check(&[item(&plain, T0, 0)], w.model());
    assert!(matches!(
        failure(&r),
        (
            0,
            VerifyFailure::Rejected(KernelError::KeyState {
                state: KeyState::NotYetAdded,
                ..
            })
        )
    ));
    // A repeated Entry_ID.
    let r = check(&[item(&plain, T0, pos), item(&plain, T0, pos)], w.model());
    assert!(matches!(
        failure(&r),
        (1, VerifyFailure::DuplicateEntry { first: 0 })
    ));
    // An identity record in a repo log.
    let idrec = w.identity.get(0).unwrap();
    let r = check(&items(&[idrec]), w.model());
    assert!(matches!(
        failure(&r),
        (
            0,
            VerifyFailure::Rejected(KernelError::Decode(DecodeError::UnknownRecord { .. }))
        )
    ));

    // The delegator revoked at index 1: its delegation is still valid at
    // position 1, and no longer at position 2.
    let revoke = identity_rec(
        b"alice",
        &w.alice,
        IdentityChange::Revocation {
            suspected_compromise: None,
        },
    );
    w.append(&signed(&revoke, &w.alice));
    assert!(check(&honest, w.model()).passed());
    let r = check(&[item(&d, T0, 1), item(&covered, T0 + 1, 2)], w.model());
    assert!(matches!(
        failure(&r),
        (
            1,
            VerifyFailure::Rejected(KernelError::KeyState {
                state: KeyState::Revoked,
                ..
            })
        )
    ));
}

#[test]
fn key_state_comes_from_the_identity_model_not_the_resolver() {
    let w = world();
    let s = signed(&action(w.alice.key_id(), None, b"src/a", 1), &w.alice);
    // A resolver that knows the key, with a model that never added it.
    let report = verifier().verify_full_log(
        chained(&[item(&s, T0, 1)]),
        w.model(),
        &KeyStateModel::new(),
        None,
    );
    assert!(matches!(
        failure(&report),
        (
            0,
            VerifyFailure::Rejected(KernelError::KeyState {
                state: KeyState::NotYetAdded,
                ..
            })
        )
    ));
}

#[test]
fn envelopes_are_checked_field_by_field() {
    let w = world();
    let v = verifier();
    let model = w.model();
    let s0 = signed(&action(w.alice.key_id(), None, b"src/a", 1), &w.alice);
    let s1 = signed(&action(w.alice.key_id(), None, b"src/b", 2), &w.alice);
    let good = chained(&[item(&s0, T0, 1), item(&s1, T0, 1)]);
    let run = |change: &dyn Fn(&mut Vec<StoredEntry>)| {
        let mut e = good.clone();
        change(&mut e);
        v.verify_full_log(e, model, model, None)
    };
    let reenvelope = |e: &mut StoredEntry, f: &dyn Fn(&mut ServerEnvelope)| {
        let mut env = ServerEnvelope::decode(&e.envelope).unwrap();
        f(&mut env);
        e.envelope = env.encode().unwrap();
    };
    assert!(run(&|_| {}).passed());
    let r = run(&|e| e[1].envelope.push(0));
    assert!(matches!(
        failure(&r),
        (1, VerifyFailure::Envelope(DecodeError::TrailingBytes))
    ));
    let r = run(&|e| reenvelope(&mut e[1], &|env| env.index = 7));
    assert!(matches!(
        failure(&r),
        (1, VerifyFailure::Index { found: 7 })
    ));
    let r = run(&|e| reenvelope(&mut e[0], &|env| env.prev_entry_hash = vec![1; 48]));
    assert!(matches!(failure(&r), (0, VerifyFailure::PrevEntryHash)));
    let r = run(&|e| e[1].payload = s0.payload.clone());
    assert!(matches!(failure(&r), (1, VerifyFailure::EntryId)));
    let r = run(&|e| e[1].signature = s0.signature.clone());
    assert!(matches!(failure(&r), (1, VerifyFailure::SigHash)));
    let r = run(&|e| reenvelope(&mut e[0], &|env| env.merge_record = Some(b"m".to_vec())));
    assert!(matches!(failure(&r), (0, VerifyFailure::MergeRecord)));
    // A changed server time passes at its own index; the next envelope's
    // previous hash catches it.
    let r = run(&|e| reenvelope(&mut e[0], &|env| env.server_time += 1));
    assert!(matches!(failure(&r), (1, VerifyFailure::PrevEntryHash)));
    assert_eq!(r.entries_checked, 1);
}

#[test]
fn identity_log_envelopes_name_their_own_index_as_identity_position() {
    let w = world();
    let mut it = items(&entries(&w.identity));
    it[0].3 = 5;
    let (report, model) = verifier().verify_identity_log(chained(&it), &w.policy, None);
    assert!(matches!(
        failure(&report),
        (0, VerifyFailure::IdentityPosition { found: 5 })
    ));
    assert_eq!(model, KeyStateModel::new());
}

#[test]
fn an_identity_log_with_a_forged_approval_signature_fails_at_that_index() {
    let mut w = world();
    // A device self-signed by its new key, approved by both admins.
    let laptop = key();
    let add = signed(
        &identity_rec(
            b"alice",
            &laptop,
            IdentityChange::DeviceAddition {
                public_key: laptop.public().clone(),
            },
        ),
        &laptop,
    );
    let id = ALG.digest(&add.payload);
    for i in 0..2 {
        let a = signed(&approval(&id, ApproverRole::OrgAdmin), &w.admins[i]);
        w.append(&a);
    }
    w.append(&add);
    let honest = entries(&w.identity);
    let (report, _) = verifier().verify_identity_log(honest.clone(), &w.policy, None);
    assert!(report.passed(), "{report:?}");

    // The second approval names admin 1 in its header, but someone else
    // signed it. The log owner re-chains the envelopes to match.
    let mut forged = items(&honest);
    forged[2].1 = key().sign(&forged[2].0).unwrap();
    let forged = chained(&forged);
    // Opening doesn't verify signatures, so the log opens...
    let mut storage = MemoryLogStorage::new();
    for e in &forged {
        storage.append(e).unwrap();
    }
    let config = LogConfig {
        log_id: b"log".to_vec(),
        kind: LogKind::Identity {
            policy: w.policy.clone(),
        },
        profile: P,
        alg: ALG,
    };
    let reopened = ActionLog::open(storage, config, clock().1).unwrap();
    assert_eq!(reopened.key_state_model(), w.identity.key_state_model());
    // ...but the Verifier fails it at the approval's index, and the model
    // it returns has only what came before.
    let (report, model) = verifier().verify_identity_log(forged, &w.policy, None);
    assert!(matches!(
        failure(&report),
        (2, VerifyFailure::Rejected(KernelError::Signature(_)))
    ));
    assert_eq!(report.entries_checked, 2);
    assert_eq!(model.state(&laptop.key_id(), 5), KeyState::NotYetAdded);
    assert_eq!(model.state(&w.alice.key_id(), 5), KeyState::Valid);
}

#[test]
fn identity_entries_fail_with_the_append_errors() {
    let w = world();
    let v = verifier();
    let enroll = items(&entries(&w.identity)).remove(0);
    let check = |extra: Vec<(Vec<u8>, Signature, u64, u64)>| {
        let mut all = vec![enroll.clone()];
        all.extend(extra);
        v.verify_identity_log(chained(&all), &w.policy, None).0
    };
    // An org-admin approval from a device key.
    let a = signed(&approval(&[1; 48], ApproverRole::OrgAdmin), &w.alice);
    assert!(matches!(
        failure(&check(vec![item(&a, T0, 1)])),
        (1, VerifyFailure::Rejected(KernelError::Policy(_)))
    ));
    // An account-device approval from an admin key.
    let a = signed(
        &approval(&[1; 48], ApproverRole::AccountDevice),
        &w.admins[0],
    );
    assert!(matches!(
        failure(&check(vec![item(&a, T0, 1)])),
        (
            1,
            VerifyFailure::Rejected(KernelError::KeyState {
                state: KeyState::NotYetAdded,
                ..
            })
        )
    ));
    // A record whose header names no known key.
    let stranger = key();
    let r = identity_rec(
        b"alice",
        &key(),
        IdentityChange::Revocation {
            suspected_compromise: None,
        },
    );
    assert!(matches!(
        failure(&check(vec![item(&signed(&r, &stranger), T0, 1)])),
        (
            1,
            VerifyFailure::Rejected(KernelError::Signature(SigError::KeyIdMismatch))
        )
    ));
    // A device addition nobody authorized.
    let laptop = key();
    let add = identity_rec(
        b"alice",
        &laptop,
        IdentityChange::DeviceAddition {
            public_key: laptop.public().clone(),
        },
    );
    assert!(matches!(
        failure(&check(vec![item(&signed(&add, &laptop), T0, 1)])),
        (1, VerifyFailure::Rejected(KernelError::Policy(_)))
    ));
}

#[test]
fn suspected_compromise_flags_entries_without_failing() {
    let mut w = world();
    let (mut repo, c) = open(LogKind::Repo);
    // Two actions by alice at Identity_Position 1, at T0 and T0 + 100.
    let a0 = signed(&action(w.alice.key_id(), None, b"src/a", 1), &w.alice);
    repo.append(&a0.payload, &a0.signature, w.model(), 1)
        .unwrap();
    c.advance(100);
    let a1 = signed(&action(w.alice.key_id(), None, b"src/b", 2), &w.alice);
    repo.append(&a1.payload, &a1.signature, w.model(), 1)
        .unwrap();
    // Alice revokes her key at index 1, suspecting compromise since T0 + 50.
    let revoke = identity_rec(
        b"alice",
        &w.alice,
        IdentityChange::Revocation {
            suspected_compromise: Some(T0 + 50),
        },
    );
    w.clock.advance(101);
    let revoke = signed(&revoke, &w.alice);
    w.append(&revoke);

    let (id_report, model) = verifier().verify_identity_log(entries(&w.identity), &w.policy, None);
    assert!(id_report.passed());
    // The enrollment is at T0 (not after T0 + 50); the revocation is
    // signed by the key, logged after T0 + 50, at index 1: flagged.
    let flag = FlagReason::SuspectedCompromise {
        key: w.alice.key_id(),
        revoked_at: 1,
        since: T0 + 50,
    };
    assert_eq!(id_report.flagged, vec![(1, flag.clone())]);
    let report = verifier().verify_full_log(entries(&repo), &model, &model, None);
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.flagged, vec![(1, flag)]);
}

#[test]
fn a_delegation_logged_after_the_suspected_compromise_flags_every_agent_action_under_it() {
    let (report, alice, _) = under_delegation(T0 + 60, false);
    let under = FlagReason::UnderFlaggedDelegation {
        delegation_index: 0,
    };
    assert_eq!(
        report.flagged,
        vec![
            (
                0,
                FlagReason::SuspectedCompromise {
                    key: alice,
                    revoked_at: 1,
                    since: T0 + 50,
                }
            ),
            (1, under.clone()),
            (2, under.clone()),
            (3, under),
        ]
    );
}

#[test]
fn a_delegation_logged_before_the_suspected_compromise_flags_no_agent_action() {
    // The agent actions are logged after T0 + 50, but signed by the
    // agent key under a delegation logged before it.
    let (report, _, _) = under_delegation(T0 + 40, false);
    assert_eq!(report.flagged, vec![]);
    let (report, _, _) = under_delegation(T0 + 50, false);
    assert_eq!(report.flagged, vec![], "not after the compromise time");
}

#[test]
fn an_agent_action_is_flagged_by_its_own_key_and_by_its_delegation() {
    let (report, alice, agent) = under_delegation(T0 + 60, true);
    let own = |key| FlagReason::SuspectedCompromise {
        key,
        revoked_at: if key == alice { 2 } else { 3 },
        since: T0 + 50,
    };
    let under = FlagReason::UnderFlaggedDelegation {
        delegation_index: 0,
    };
    let mut expected = vec![(0, own(alice))];
    for i in 1..=3 {
        expected.push((i, own(agent)));
        expected.push((i, under.clone()));
    }
    assert_eq!(report.flagged, expected);
}

#[test]
fn the_first_local_operation_has_a_zero_previous_hash() {
    let device = key();
    let op = |previous: Vec<u8>, n: u64| LocalOperationRecord {
        operation_type: 1,
        repository: b"acme/widgets".to_vec(),
        signer: device.key_id(),
        delegation: None,
        agent_run: None,
        previous,
        inputs: vec![],
        outputs: vec![],
        client_time: n,
    };
    let first = signed(&op(ALG.zero(), 0), &device);
    assert_eq!(first.decode_record().unwrap().previous, vec![0u8; 48]);
    let second = signed(&op(ALG.digest(&first.payload), 1), &device);
    let v = verifier();
    v.verify_local_ops(&[first.clone(), second.clone()], device.public())
        .unwrap();
    v.verify_local_ops(&[], device.public()).unwrap();
    // A first operation with any other previous hash breaks the chain at 0.
    let not_zero = signed(&op(vec![1; 48], 0), &device);
    assert!(matches!(
        v.verify_local_ops(&[not_zero], device.public()),
        Err(KernelError::BrokenChain { position: 0 })
    ));
    // Out of order: broken at 0.
    assert!(matches!(
        v.verify_local_ops(&[second.clone(), first.clone()], device.public()),
        Err(KernelError::BrokenChain { position: 0 })
    ));
    // Another device's key.
    assert!(matches!(
        v.verify_local_ops(std::slice::from_ref(&first), key().public()),
        Err(KernelError::Signature(SigError::KeyIdMismatch))
    ));
    // A changed signature byte.
    let mut bad = second;
    let mut bytes = bad.signature.bytes().to_vec();
    bytes[3] ^= 1;
    bad.signature = Signature::new(bad.signature.alg(), bytes);
    assert!(matches!(
        v.verify_local_ops(&[first, bad], device.public()),
        Err(KernelError::Signature(_))
    ));
}

#[test]
fn error_precedence_reports_signature_before_post_sig_and_later_chain_errors() {
    let mut w = world();
    let agent = key();
    let v = verifier();

    // Revoke alice at index 1 with suspected compromise since T0 + 50, so
    // entries at position 1 after T0 + 50 are flagged, and position 2 is revoked.
    let revoke = identity_rec(
        b"alice",
        &w.alice,
        IdentityChange::Revocation {
            suspected_compromise: Some(T0 + 50),
        },
    );
    w.append(&signed(&revoke, &w.alice));
    let model = w.model();

    // Entry 0: valid delegation at T0 + 60, position 1 (flagged!).
    let d = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let did = ALG.digest(&d.payload);
    // Entry 1: valid direct action at T0 + 70, position 1 (flagged!).
    let a1 = signed(&action(w.alice.key_id(), None, b"src/1", 1), &w.alice);

    // Case 1: Entry k=2 (direct action) has BOTH a bad signature AND fails
    // require_valid (position 2, where alice is revoked). Must report
    // Signature error at index 2, entries_checked == 2, flagged only < 2.
    let a2 = signed(&action(w.alice.key_id(), None, b"src/2", 2), &w.alice);
    let a2_bad = (a2.payload.clone(), corrupt_sig(&a2.signature), T0 + 80, 2);
    let a3_ok = signed(&action(w.alice.key_id(), None, b"src/3", 3), &w.alice);
    let report = v.verify_full_log(
        chained(&[
            item(&d, T0 + 60, 1),
            item(&a1, T0 + 70, 1),
            a2_bad,
            item(&a3_ok, T0 + 90, 1),
        ]),
        model,
        model,
        None,
    );
    assert!(matches!(
        failure(&report),
        (2, VerifyFailure::Rejected(KernelError::Signature(_)))
    ));
    assert_eq!(report.entries_checked, 2);
    assert_eq!(report.flagged.len(), 2);
    assert!(report.flagged.iter().all(|(idx, _)| *idx < 2));

    // Case 2: Entry k=2 (delegated action) has BOTH a bad signature AND
    // fails delegation_covers (outside window T0 + 2_000). Must report
    // Signature error at index 2, entries_checked == 2, flagged only < 2.
    let ag = signed(
        &action(agent.key_id(), Some(did.clone()), b"src/ag", 4),
        &agent,
    );
    let ag_bad = (
        ag.payload.clone(),
        corrupt_sig(&ag.signature),
        T0 + 2_000,
        1,
    );
    let report = v.verify_full_log(
        chained(&[item(&d, T0 + 60, 1), item(&a1, T0 + 70, 1), ag_bad]),
        model,
        model,
        None,
    );
    assert!(matches!(
        failure(&report),
        (2, VerifyFailure::Rejected(KernelError::Signature(_)))
    ));
    assert_eq!(report.entries_checked, 2);
    assert_eq!(report.flagged.len(), 2);
    assert!(report.flagged.iter().all(|(idx, _)| *idx < 2));

    // Case 3: Entry k=2 has a bad signature AND entry k+1=3 has a bad
    // PrevEntryHash in the same batch. Must report Signature error at index 2.
    let mut entries = chained(&[
        item(&d, T0 + 60, 1),
        item(&a1, T0 + 70, 1),
        (a2.payload.clone(), corrupt_sig(&a2.signature), T0 + 80, 1),
        item(&a3_ok, T0 + 90, 1),
    ]);
    let mut env3 = ServerEnvelope::decode(&entries[3].envelope).unwrap();
    env3.prev_entry_hash = vec![0xAA; 48];
    entries[3].envelope = env3.encode().unwrap();
    let report = v.verify_full_log(entries, model, model, None);
    assert!(matches!(
        failure(&report),
        (2, VerifyFailure::Rejected(KernelError::Signature(_)))
    ));
    assert_eq!(report.entries_checked, 2);
    assert_eq!(report.flagged.len(), 2);
    assert!(report.flagged.iter().all(|(idx, _)| *idx < 2));

    // Case 4: Entry k=0 is a Delegation with a bad signature AND TooLong,
    // followed in the same batch by an Action referencing it. Must report
    // Signature error at index 0.
    let long_d = signed(
        &delegation(&w.alice, &agent, MAX_DELEGATION_MS + 1),
        &w.alice,
    );
    let long_did = ALG.digest(&long_d.payload);
    let under_long = signed(&action(agent.key_id(), Some(long_did), b"src/x", 5), &agent);
    let report = v.verify_full_log(
        chained(&[
            (
                long_d.payload.clone(),
                corrupt_sig(&long_d.signature),
                T0 + 10,
                1,
            ),
            item(&under_long, T0 + 20, 1),
        ]),
        model,
        model,
        None,
    );
    assert!(matches!(
        failure(&report),
        (0, VerifyFailure::Rejected(KernelError::Signature(_)))
    ));
    assert_eq!(report.entries_checked, 0);
    assert!(report.flagged.is_empty());
}

#[test]
fn delegated_actions_cache_keys_and_verified_delegations_across_batches() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingResolver<'a> {
        inner: &'a KeyStateModel,
        public_key_calls: AtomicUsize,
    }

    impl KeyResolver for CountingResolver<'_> {
        fn public_key(&self, key_id: &KeyId) -> Option<PublicKey> {
            self.public_key_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.public_key(key_id).cloned()
        }

        fn key_state(&self, key_id: &KeyId, identity_position: u64) -> KeyState {
            self.inner.state(key_id, identity_position)
        }
    }

    let w = world();
    let agent = key();
    let v = verifier();
    let pos = 1;

    // 1 delegation + 140 delegated actions (> VERIFY_BATCH_SIZE = 128)
    // so we exercise both intra-batch and cross-batch delegation caching.
    let d = signed(&delegation(&w.alice, &agent, 10_000), &w.alice);
    let did = ALG.digest(&d.payload);
    let mut raw = Vec::with_capacity(141);
    raw.push(item(&d, T0, pos));
    for i in 0..140u64 {
        let path = format!("src/file_{i}.rs");
        let a = signed(
            &action(agent.key_id(), Some(did.clone()), path.as_bytes(), i),
            &agent,
        );
        raw.push(item(&a, T0 + 1 + i, pos));
    }
    let log_entries = chained(&raw);
    let mut tree = MerkleTree::new(ALG);
    for e in &log_entries {
        tree.push(&e.envelope);
    }
    let expected_root = tree.root(tree.len()).unwrap();

    let counting = CountingResolver {
        inner: w.model(),
        public_key_calls: AtomicUsize::new(0),
    };
    let report = v.verify_full_log(log_entries, &counting, w.model(), Some(&expected_root));
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.entries_checked, 141);
    // Delegator key is resolved once and cached for all 140 delegated actions.
    assert_eq!(counting.public_key_calls.load(Ordering::Relaxed), 1);
}

#[test]
fn verify_local_ops_parallel_and_error_precedence() {
    let device = key();
    let v = verifier();
    let make_op = |previous: Vec<u8>, n: u64| LocalOperationRecord {
        operation_type: 1,
        repository: b"acme/widgets".to_vec(),
        signer: device.key_id(),
        delegation: None,
        agent_run: None,
        previous,
        inputs: vec![],
        outputs: vec![],
        client_time: n,
    };

    // 12 operations (> PARALLEL_THRESHOLD) verify in parallel.
    let mut ops = Vec::with_capacity(12);
    let mut prev = ALG.zero();
    for n in 0..12u64 {
        let s = signed(&make_op(prev, n), &device);
        prev = ALG.digest(&s.payload);
        ops.push(s);
    }
    v.verify_local_ops(&ops, device.public()).unwrap();

    // Op 5 has a bad signature AND op 6 has a BrokenChain: must report Signature error.
    let mut bad_ops = ops.clone();
    bad_ops[5].signature = corrupt_sig(&bad_ops[5].signature);
    let broken = signed(&make_op(vec![0xFF; 48], 6), &device);
    bad_ops[6] = broken;
    assert!(matches!(
        v.verify_local_ops(&bad_ops, device.public()),
        Err(KernelError::Signature(_))
    ));
}
