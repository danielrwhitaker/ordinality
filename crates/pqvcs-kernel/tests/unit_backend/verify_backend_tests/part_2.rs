use super::*;

#[test]
fn identity_log_error_precedence_signature_before_policy_keystate_and_later_errors() {
    let w = world();
    let v = verifier();
    let enroll = items(&entries(&w.identity)).remove(0);

    // Case 1: Entry 1 is an unauthorized DeviceAddition with a corrupted signature.
    // Signature error must precede Policy error, and model must equal 0..1.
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
    let (expected_rep, expected_model) =
        v.verify_identity_log(chained(std::slice::from_ref(&enroll)), &w.policy, None);
    assert!(expected_rep.passed());

    let (report, model) = v.verify_identity_log(
        chained(&[
            enroll.clone(),
            (add.payload.clone(), corrupt_sig(&add.signature), T0 + 1, 1),
        ]),
        &w.policy,
        None,
    );
    assert!(matches!(
        failure(&report),
        (1, VerifyFailure::Rejected(KernelError::Signature(_)))
    ));
    assert_eq!(report.entries_checked, 1);
    assert_eq!(model, expected_model);

    // Case 2: Entry 1 is an OrgAdmin approval signed by alice (Policy error)
    // with a corrupted signature. Signature error must precede Policy error.
    let bad_admin_appr = signed(&approval(&[0x11; 48], ApproverRole::OrgAdmin), &w.alice);
    let (report, model) = v.verify_identity_log(
        chained(&[
            enroll.clone(),
            (
                bad_admin_appr.payload.clone(),
                corrupt_sig(&bad_admin_appr.signature),
                T0 + 2,
                1,
            ),
        ]),
        &w.policy,
        None,
    );
    assert!(matches!(
        failure(&report),
        (1, VerifyFailure::Rejected(KernelError::Signature(_)))
    ));
    assert_eq!(report.entries_checked, 1);
    assert_eq!(model, expected_model);

    // Case 3: Entry 1 is an AccountDevice approval signed by an admin key
    // (KeyState::NotYetAdded error) with a corrupted signature.
    // Signature error must precede KeyState error.
    let bad_dev_appr = signed(
        &approval(&[0x22; 48], ApproverRole::AccountDevice),
        &w.admins[0],
    );
    let (report, model) = v.verify_identity_log(
        chained(&[
            enroll.clone(),
            (
                bad_dev_appr.payload.clone(),
                corrupt_sig(&bad_dev_appr.signature),
                T0 + 3,
                1,
            ),
        ]),
        &w.policy,
        None,
    );
    assert!(matches!(
        failure(&report),
        (1, VerifyFailure::Rejected(KernelError::Signature(_)))
    ));
    assert_eq!(report.entries_checked, 1);
    assert_eq!(model, expected_model);

    // Case 4: Entry 1 has a bad signature AND entry 2 in the same batch has a
    // broken PrevEntryHash. Must report Signature error at index 1.
    let valid_add = signed(
        &identity_rec(
            b"alice",
            &laptop,
            IdentityChange::DeviceAddition {
                public_key: laptop.public().clone(),
            },
        ),
        &w.alice,
    );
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
    let mut log_entries = chained(&[
        enroll.clone(),
        (
            valid_add.payload.clone(),
            corrupt_sig(&valid_add.signature),
            T0 + 10,
            1,
        ),
        item(&bob_enroll, T0 + 20, 2),
    ]);
    let mut env2 = ServerEnvelope::decode(&log_entries[2].envelope).unwrap();
    env2.prev_entry_hash = vec![0xCC; 48];
    log_entries[2].envelope = env2.encode().unwrap();
    let (report, model) = v.verify_identity_log(log_entries, &w.policy, None);
    assert!(matches!(
        failure(&report),
        (1, VerifyFailure::Rejected(KernelError::Signature(_)))
    ));
    assert_eq!(report.entries_checked, 1);
    assert_eq!(model, expected_model);

    // Case 5: Entry 1 has a bad signature AND entry 2 in the same batch has a
    // malformed payload (DecodeError). Must report Signature error at index 1.
    let bad_payload = (
        b"not-a-valid-tag".to_vec(),
        valid_add.signature.clone(),
        T0 + 30,
        2,
    );
    let (report, model) = v.verify_identity_log(
        chained(&[
            enroll,
            (
                valid_add.payload.clone(),
                corrupt_sig(&valid_add.signature),
                T0 + 10,
                1,
            ),
            bad_payload,
        ]),
        &w.policy,
        None,
    );
    assert!(matches!(
        failure(&report),
        (1, VerifyFailure::Rejected(KernelError::Signature(_)))
    ));
    assert_eq!(report.entries_checked, 1);
    assert_eq!(model, expected_model);
}

#[test]
fn identity_log_mid_batch_signature_failure_rolls_back_all_mutation_kinds() {
    let v = verifier();
    let admins: Vec<KeyPair> = (0..2).map(|_| key()).collect();
    let admin_pks: Vec<PublicKey> = admins.iter().map(|k| k.public().clone()).collect();
    let policy = RecoveryPolicy::new(&admin_pks, 1, false).unwrap();

    let alice1 = key();
    let alice2 = key();
    let alice3 = key();
    let bob1 = key();
    let carol1 = key();

    // Build a single-batch identity log exercising every mutation kind:
    // 0: FirstDeviceEnrollment (alice1)
    // 1: DeviceAddition (alice2, signed by alice1)
    // 2: Rotation (alice3 retiring alice2, signed by alice1)
    // 3: Expiry (alice3, signed by alice1)
    // 4: Revocation (alice1 with suspected_compromise, signed by alice1)
    // 5: FirstDeviceEnrollment (bob1)
    // 6: Approval (OrgAdmin approving entry 7, signed by admins[0])
    // 7: DeviceAddition (carol1 for account carol, authorized by approval 6, signed by carol1)
    let e0 = signed(
        &identity_rec(
            b"alice",
            &alice1,
            IdentityChange::FirstDeviceEnrollment {
                public_key: alice1.public().clone(),
            },
        ),
        &alice1,
    );
    let e1 = signed(
        &identity_rec(
            b"alice",
            &alice2,
            IdentityChange::DeviceAddition {
                public_key: alice2.public().clone(),
            },
        ),
        &alice1,
    );
    let e2 = signed(
        &identity_rec(
            b"alice",
            &alice3,
            IdentityChange::Rotation {
                public_key: alice3.public().clone(),
                retired: alice2.key_id(),
            },
        ),
        &alice1,
    );
    let e3 = signed(
        &identity_rec(b"alice", &alice3, IdentityChange::Expiry),
        &alice1,
    );
    let e4 = signed(
        &identity_rec(
            b"alice",
            &alice1,
            IdentityChange::Revocation {
                suspected_compromise: Some(T0 + 1),
            },
        ),
        &alice1,
    );
    let e5 = signed(
        &identity_rec(
            b"bob",
            &bob1,
            IdentityChange::FirstDeviceEnrollment {
                public_key: bob1.public().clone(),
            },
        ),
        &bob1,
    );
    let e7 = signed(
        &identity_rec(
            b"carol",
            &carol1,
            IdentityChange::DeviceAddition {
                public_key: carol1.public().clone(),
            },
        ),
        &carol1,
    );
    let e7_id = ALG.digest(&e7.payload);
    let e6 = signed(&approval(&e7_id, ApproverRole::OrgAdmin), &admins[0]);

    let raw = vec![
        item(&e0, T0, 0),
        item(&e1, T0 + 10, 1),
        item(&e2, T0 + 20, 2),
        item(&e3, T0 + 30, 3),
        item(&e4, T0 + 40, 4),
        item(&e5, T0 + 50, 5),
        item(&e6, T0 + 60, 6),
        item(&e7, T0 + 70, 7),
    ];

    // Sanity check: the honest log passes with its Merkle root.
    let honest = chained(&raw);
    let mut tree = MerkleTree::new(ALG);
    for e in &honest {
        tree.push(&e.envelope);
    }
    let root = tree.root(tree.len()).unwrap();
    let (rep, full_model) = v.verify_identity_log(honest, &policy, Some(&root));
    assert!(rep.passed(), "{rep:?}");
    assert_eq!(rep.entries_checked, 8);
    assert_eq!(full_model.state(&alice1.key_id(), 8), KeyState::Revoked);
    assert_eq!(full_model.state(&alice2.key_id(), 8), KeyState::Expired);
    assert_eq!(full_model.state(&alice3.key_id(), 8), KeyState::Expired);
    assert_eq!(full_model.state(&bob1.key_id(), 8), KeyState::Valid);
    assert_eq!(full_model.state(&carol1.key_id(), 8), KeyState::Valid);

    // Corrupt the signature at every index k in 0..8 and verify exact rollback
    // of entries k..8: returned KeyStateModel must equal the model from 0..k,
    // entries_checked == k, and flagged entries must match the 0..k prefix.
    for k in 0..raw.len() {
        let (prefix_rep, prefix_model) = v.verify_identity_log(chained(&raw[..k]), &policy, None);
        assert!(prefix_rep.passed(), "prefix {k} failed: {prefix_rep:?}");

        let mut corrupted = raw.clone();
        corrupted[k].1 = corrupt_sig(&corrupted[k].1);
        let (fail_rep, fail_model) =
            v.verify_identity_log(chained(&corrupted), &policy, Some(&root));
        assert!(
            matches!(
                failure(&fail_rep),
                (idx, VerifyFailure::Rejected(KernelError::Signature(_))) if idx == k as u64
            ),
            "expected signature failure at {k}, got {:?}",
            fail_rep.first_failure
        );
        assert_eq!(fail_rep.entries_checked, k as u64);
        assert_eq!(
            fail_model, prefix_model,
            "rollback mismatch when failing at index {k}"
        );
        assert_eq!(
            fail_rep.flagged, prefix_rep.flagged,
            "compromise flags mismatch when failing at index {k}"
        );
    }
}

#[test]
fn identity_log_intra_batch_and_cross_batch_dependencies_with_merkle_root() {
    let v = verifier();
    let admins: Vec<KeyPair> = (0..2).map(|_| key()).collect();
    let admin_pks: Vec<PublicKey> = admins.iter().map(|k| k.public().clone()).collect();
    let policy = RecoveryPolicy::new(&admin_pks, 1, false).unwrap();

    // Build > VERIFY_BATCH_SIZE (128) entries:
    // - Entries 0..126: 126 account enrollments (plus intra-batch device addition at 1).
    // - Entry 126: enrolls boundary_key1.
    // - Entry 127 (last entry of batch 1): OrgAdmin approval for entry 128.
    // - Entry 128 (first entry of batch 2): DeviceAddition for cross_batch_key
    //   authorized by the approval at 127.
    // - Entry 129: DeviceAddition for boundary_key2 signed by boundary_key1
    //   (enrolled in batch 1, used in batch 2).
    // - Entries 130..145: more enrollments in batch 2.
    let mut raw = Vec::with_capacity(146);

    let first_key = key();
    let e0 = signed(
        &identity_rec(
            b"acct-0",
            &first_key,
            IdentityChange::FirstDeviceEnrollment {
                public_key: first_key.public().clone(),
            },
        ),
        &first_key,
    );
    raw.push(item(&e0, T0, 0));

    // Intra-batch dependency: entry 1 uses key enrolled at entry 0.
    let second_device = key();
    let e1 = signed(
        &identity_rec(
            b"acct-0",
            &second_device,
            IdentityChange::DeviceAddition {
                public_key: second_device.public().clone(),
            },
        ),
        &first_key,
    );
    raw.push(item(&e1, T0 + 1, 1));

    for idx in 2..126u64 {
        let k = key();
        let acct = format!("acct-{idx}");
        let rec = signed(
            &identity_rec(
                acct.as_bytes(),
                &k,
                IdentityChange::FirstDeviceEnrollment {
                    public_key: k.public().clone(),
                },
            ),
            &k,
        );
        raw.push(item(&rec, T0 + idx, idx));
    }

    // Index 126: enroll boundary_key1.
    let boundary_key1 = key();
    let e126 = signed(
        &identity_rec(
            b"boundary",
            &boundary_key1,
            IdentityChange::FirstDeviceEnrollment {
                public_key: boundary_key1.public().clone(),
            },
        ),
        &boundary_key1,
    );
    raw.push(item(&e126, T0 + 126, 126));

    // Index 128 (prepared first so index 127 can approve its Entry_ID).
    let cross_batch_key = key();
    let e128 = signed(
        &identity_rec(
            b"cross-batch",
            &cross_batch_key,
            IdentityChange::DeviceAddition {
                public_key: cross_batch_key.public().clone(),
            },
        ),
        &cross_batch_key,
    );
    let e128_id = ALG.digest(&e128.payload);

    // Index 127 (last slot in batch 1): OrgAdmin approval for index 128.
    let e127 = signed(&approval(&e128_id, ApproverRole::OrgAdmin), &admins[0]);
    raw.push(item(&e127, T0 + 127, 127));
    raw.push(item(&e128, T0 + 128, 128));

    // Index 129: uses boundary_key1 from batch 1 to add boundary_key2 in batch 2.
    let boundary_key2 = key();
    let e129 = signed(
        &identity_rec(
            b"boundary",
            &boundary_key2,
            IdentityChange::DeviceAddition {
                public_key: boundary_key2.public().clone(),
            },
        ),
        &boundary_key1,
    );
    raw.push(item(&e129, T0 + 129, 129));

    for idx in 130..145u64 {
        let k = key();
        let acct = format!("acct-{idx}");
        let rec = signed(
            &identity_rec(
                acct.as_bytes(),
                &k,
                IdentityChange::FirstDeviceEnrollment {
                    public_key: k.public().clone(),
                },
            ),
            &k,
        );
        raw.push(item(&rec, T0 + idx, idx));
    }

    let log_entries = chained(&raw);
    let mut tree = MerkleTree::new(ALG);
    for e in &log_entries {
        tree.push(&e.envelope);
    }
    let expected_root = tree.root(tree.len()).unwrap();

    let (report, model) = v.verify_identity_log(log_entries, &policy, Some(&expected_root));
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.entries_checked, 145);
    assert_eq!(model.state(&second_device.key_id(), 145), KeyState::Valid);
    assert_eq!(model.state(&cross_batch_key.key_id(), 145), KeyState::Valid);
    assert_eq!(model.state(&boundary_key2.key_id(), 145), KeyState::Valid);

    // Corrupt an entry in batch 2 (index 135) and confirm exact rollback to 0..135.
    let (prefix_rep, prefix_model) = v.verify_identity_log(chained(&raw[..135]), &policy, None);
    assert!(prefix_rep.passed());

    let mut bad_raw = raw;
    bad_raw[135].1 = corrupt_sig(&bad_raw[135].1);
    let (fail_rep, fail_model) =
        v.verify_identity_log(chained(&bad_raw), &policy, Some(&expected_root));
    assert!(matches!(
        failure(&fail_rep),
        (135, VerifyFailure::Rejected(KernelError::Signature(_)))
    ));
    assert_eq!(fail_rep.entries_checked, 135);
    assert_eq!(fail_model, prefix_model);
}
