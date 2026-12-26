use super::*;
use super::{
    action, chained, corrupt_sig, entries, failure, item, items, key, signed, verifier, world, ALG,
    T0,
};
use pqvcs_kernel::crypto::KeyPair;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::log::ServerEnvelope;
use pqvcs_kernel::record::{ApproverRole, IdentityChange};
use pqvcs_kernel_test_support::unit_test_helpers::{approval, identity_rec};

/// Re-chains `entries` from `start` onwards after mutating `entries[start].envelope`
/// so later entries keep a valid `prev_entry_hash` chain.
fn rechain_from(entries: &mut [StoredEntry], start: usize) {
    for idx in (start + 1)..entries.len() {
        let prev_hash = ALG.digest(&entries[idx - 1].envelope);
        let mut env = ServerEnvelope::decode(&entries[idx].envelope).unwrap();
        env.prev_entry_hash = prev_hash;
        entries[idx].envelope = env.encode().unwrap();
    }
}

fn flip_first_byte(bytes: &mut [u8]) {
    bytes[0] ^= 0xFF;
}

#[test]
fn repo_log_digest_error_precedence_over_later_entry_faults() {
    let mut w = world();
    let v = verifier();

    // Enroll bob and revoke him at identity index 1 so we can also trigger a post_sig_error.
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
    w.append(&bob_enroll);
    let bob_revoke = signed(
        &identity_rec(
            b"bob",
            &bob,
            IdentityChange::Revocation {
                suspected_compromise: None,
            },
        ),
        &bob,
    );
    w.append(&bob_revoke);
    let model = w.model().clone();

    let a0 = signed(&action(w.alice.key_id(), None, b"a.rs", T0), &w.alice);
    let a1 = signed(&action(w.alice.key_id(), None, b"b.rs", T0 + 1), &w.alice);
    let revoked_a1 = signed(&action(bob.key_id(), None, b"c.rs", T0 + 2), &bob);

    // Helper: mutate entry 1's envelope and/or payload/signature and verify the exact failure.
    let check_case = |mut log_entries: Vec<StoredEntry>,
                      mutate: &dyn Fn(&mut StoredEntry, &mut ServerEnvelope),
                      expect_entry_id: bool| {
        let mut env = ServerEnvelope::decode(&log_entries[1].envelope).unwrap();
        mutate(&mut log_entries[1], &mut env);
        log_entries[1].envelope = env.encode().unwrap();
        let report = v.verify_full_log(log_entries, &model, &model, None);
        assert_eq!(report.entries_checked, 1);
        if expect_entry_id {
            assert!(
                matches!(failure(&report), (1, VerifyFailure::EntryId)),
                "expected EntryId, got {:?}",
                report.first_failure
            );
        } else {
            assert!(
                matches!(failure(&report), (1, VerifyFailure::SigHash)),
                "expected SigHash, got {:?}",
                report.first_failure
            );
        }
    };

    for corrupt_entry_id in [true, false] {
        let base = chained(&[item(&a0, T0, 3), item(&a1, T0 + 1, 3)]);

        // 1. Digest fault + MergeRecord
        check_case(
            base.clone(),
            &|_, env| {
                if corrupt_entry_id {
                    flip_first_byte(&mut env.entry_id);
                } else {
                    flip_first_byte(&mut env.sig_hash);
                }
                env.merge_record = Some(b"merge".to_vec());
            },
            corrupt_entry_id,
        );

        // 2. Digest fault + DuplicateEntry (entry 1 reuses entry 0's entry_id)
        let dup_base = chained(&[item(&a0, T0, 3), item(&a0, T0 + 1, 3)]);
        check_case(
            dup_base,
            &|_, env| {
                if corrupt_entry_id {
                    flip_first_byte(&mut env.entry_id);
                } else {
                    flip_first_byte(&mut env.sig_hash);
                }
            },
            corrupt_entry_id,
        );
        // Also when entry 1 has a distinct payload but its corrupted entry_id collides with entry 0
        if corrupt_entry_id {
            let e0_id = ALG.digest(&a0.payload);
            check_case(
                base.clone(),
                &|_, env| {
                    env.entry_id = e0_id.clone();
                },
                true,
            );
        }

        // 3. Digest fault + bad payload decode (Phase 1 Rejected)
        check_case(
            base.clone(),
            &|entry, env| {
                entry.payload = b"not-a-valid-payload".to_vec();
                if corrupt_entry_id {
                    // env.entry_id still holds old payload's hash, so it mismatches entry.payload
                } else {
                    env.entry_id = ALG.digest(&entry.payload);
                    flip_first_byte(&mut env.sig_hash);
                }
            },
            corrupt_entry_id,
        );

        // 4. Digest fault + bad signature (Phase 2 Rejected)
        check_case(
            base.clone(),
            &|entry, env| {
                entry.signature = corrupt_sig(&entry.signature);
                if corrupt_entry_id {
                    env.sig_hash = ALG.digest(entry.signature.bytes());
                    flip_first_byte(&mut env.entry_id);
                } else {
                    // env.sig_hash still holds original signature's hash, so it mismatches
                }
            },
            corrupt_entry_id,
        );

        // 5. Digest fault + post_sig_error (revoked actor key)
        let revoked_base = chained(&[item(&a0, T0, 3), item(&revoked_a1, T0 + 2, 3)]);
        check_case(
            revoked_base,
            &|_, env| {
                if corrupt_entry_id {
                    flip_first_byte(&mut env.entry_id);
                } else {
                    flip_first_byte(&mut env.sig_hash);
                }
            },
            corrupt_entry_id,
        );
    }

    // 6. Both EntryId and SigHash corrupted -> EntryId takes precedence over SigHash.
    let base = chained(&[item(&a0, T0, 3), item(&a1, T0 + 1, 3)]);
    check_case(
        base.clone(),
        &|_, env| {
            flip_first_byte(&mut env.entry_id);
            flip_first_byte(&mut env.sig_hash);
        },
        true,
    );

    // 7. PrevEntryHash still takes precedence over EntryId.
    let mut bad_prev = base;
    let mut env1 = ServerEnvelope::decode(&bad_prev[1].envelope).unwrap();
    flip_first_byte(&mut env1.prev_entry_hash);
    flip_first_byte(&mut env1.entry_id);
    bad_prev[1].envelope = env1.encode().unwrap();
    let report = v.verify_full_log(bad_prev, &model, &model, None);
    assert!(matches!(
        failure(&report),
        (1, VerifyFailure::PrevEntryHash)
    ));
    assert_eq!(report.entries_checked, 1);
}

#[test]
fn identity_log_digest_error_precedence_over_later_entry_faults() {
    let w = world();
    let v = verifier();
    let enroll = items(&entries(&w.identity)).remove(0);

    let laptop = key();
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
    // Unauthorized DeviceAddition (post_sig_error = Policy).
    let unauth_add = signed(
        &identity_rec(
            b"alice",
            &laptop,
            IdentityChange::DeviceAddition {
                public_key: laptop.public().clone(),
            },
        ),
        &laptop,
    );

    let check_case = |mut log_entries: Vec<StoredEntry>,
                      mutate: &dyn Fn(&mut StoredEntry, &mut ServerEnvelope),
                      expect_entry_id: bool| {
        let mut env = ServerEnvelope::decode(&log_entries[1].envelope).unwrap();
        mutate(&mut log_entries[1], &mut env);
        log_entries[1].envelope = env.encode().unwrap();
        let (report, _model) = v.verify_identity_log(log_entries, &w.policy, None);
        assert_eq!(report.entries_checked, 1);
        if expect_entry_id {
            assert!(
                matches!(failure(&report), (1, VerifyFailure::EntryId)),
                "expected EntryId, got {:?}",
                report.first_failure
            );
        } else {
            assert!(
                matches!(failure(&report), (1, VerifyFailure::SigHash)),
                "expected SigHash, got {:?}",
                report.first_failure
            );
        }
    };

    for corrupt_entry_id in [true, false] {
        let base = chained(&[enroll.clone(), item(&valid_add, T0 + 1, 1)]);

        // 1. Digest fault + MergeRecord
        check_case(
            base.clone(),
            &|_, env| {
                if corrupt_entry_id {
                    flip_first_byte(&mut env.entry_id);
                } else {
                    flip_first_byte(&mut env.sig_hash);
                }
                env.merge_record = Some(b"merge".to_vec());
            },
            corrupt_entry_id,
        );

        // 2. Digest fault + IdentityPosition
        check_case(
            base.clone(),
            &|_, env| {
                if corrupt_entry_id {
                    flip_first_byte(&mut env.entry_id);
                } else {
                    flip_first_byte(&mut env.sig_hash);
                }
                env.identity_position = 99;
            },
            corrupt_entry_id,
        );

        // 3. Digest fault + DuplicateEntry
        let dup_base = chained(&[
            enroll.clone(),
            (enroll.0.clone(), enroll.1.clone(), T0 + 1, 1),
        ]);
        check_case(
            dup_base,
            &|_, env| {
                if corrupt_entry_id {
                    flip_first_byte(&mut env.entry_id);
                } else {
                    flip_first_byte(&mut env.sig_hash);
                }
            },
            corrupt_entry_id,
        );

        // 4. Digest fault + bad payload decode
        check_case(
            base.clone(),
            &|entry, env| {
                entry.payload = b"not-a-valid-identity-payload".to_vec();
                if !corrupt_entry_id {
                    env.entry_id = ALG.digest(&entry.payload);
                    flip_first_byte(&mut env.sig_hash);
                }
            },
            corrupt_entry_id,
        );

        // 5. Digest fault + bad signature
        check_case(
            base.clone(),
            &|entry, env| {
                entry.signature = corrupt_sig(&entry.signature);
                if corrupt_entry_id {
                    env.sig_hash = ALG.digest(entry.signature.bytes());
                    flip_first_byte(&mut env.entry_id);
                }
            },
            corrupt_entry_id,
        );

        // 6. Digest fault + post_sig_error (unauthorized DeviceAddition)
        let unauth_base = chained(&[enroll.clone(), item(&unauth_add, T0 + 1, 1)]);
        check_case(
            unauth_base,
            &|_, env| {
                if corrupt_entry_id {
                    flip_first_byte(&mut env.entry_id);
                } else {
                    flip_first_byte(&mut env.sig_hash);
                }
            },
            corrupt_entry_id,
        );
    }
}

#[test]
fn identity_log_phase2_digest_failure_rolls_back_speculative_state() {
    let v = verifier();
    let admins: Vec<KeyPair> = (0..2).map(|_| key()).collect();
    let admin_pks: Vec<PublicKey> = admins.iter().map(|k| k.public().clone()).collect();
    let policy = RecoveryPolicy::new(&admin_pks, 1, false).unwrap();

    let alice1 = key();
    let alice2 = key();
    let alice3 = key();
    let bob1 = key();
    let carol1 = key();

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

    for corrupt_entry_id in [true, false] {
        for k in 0..raw.len() {
            let (prefix_rep, prefix_model) =
                v.verify_identity_log(chained(&raw[..k]), &policy, None);
            assert!(prefix_rep.passed(), "prefix {k} failed: {prefix_rep:?}");

            let mut corrupted = chained(&raw);
            let mut env = ServerEnvelope::decode(&corrupted[k].envelope).unwrap();
            if corrupt_entry_id {
                flip_first_byte(&mut env.entry_id);
            } else {
                flip_first_byte(&mut env.sig_hash);
            }
            corrupted[k].envelope = env.encode().unwrap();
            rechain_from(&mut corrupted, k);

            let (fail_rep, fail_model) = v.verify_identity_log(corrupted, &policy, None);
            if corrupt_entry_id {
                assert!(
                    matches!(failure(&fail_rep), (idx, VerifyFailure::EntryId) if idx == k as u64),
                    "expected EntryId at {k}, got {:?}",
                    fail_rep.first_failure
                );
            } else {
                assert!(
                    matches!(failure(&fail_rep), (idx, VerifyFailure::SigHash) if idx == k as u64),
                    "expected SigHash at {k}, got {:?}",
                    fail_rep.first_failure
                );
            }
            assert_eq!(fail_rep.entries_checked, k as u64);
            assert_eq!(
                fail_model, prefix_model,
                "rollback mismatch for corrupt_entry_id={corrupt_entry_id} at index {k}"
            );
            assert_eq!(
                fail_rep.flagged, prefix_rep.flagged,
                "flag mismatch for corrupt_entry_id={corrupt_entry_id} at index {k}"
            );
        }
    }
}

#[test]
fn corrupted_entry_id_at_j_reported_ahead_of_phase1_failure_at_later_index_k() {
    let w = world();
    let v = verifier();
    let model = w.model().clone();

    // Repository log: 5 entries in one batch; corrupt entry_id at j=1 and put a
    // Phase 1 failure (broken PrevEntryHash) at k=3.
    let acts: Vec<_> = (0..5u64)
        .map(|i| {
            let s = signed(
                &action(
                    w.alice.key_id(),
                    None,
                    format!("f{i}.rs").as_bytes(),
                    T0 + i,
                ),
                &w.alice,
            );
            item(&s, T0 + i, 1)
        })
        .collect();
    let mut repo_entries = chained(&acts);
    let mut env1 = ServerEnvelope::decode(&repo_entries[1].envelope).unwrap();
    flip_first_byte(&mut env1.entry_id);
    repo_entries[1].envelope = env1.encode().unwrap();
    rechain_from(&mut repo_entries, 1);

    // Inject Phase 1 failure at k = 3 (bad PrevEntryHash).
    let mut env3 = ServerEnvelope::decode(&repo_entries[3].envelope).unwrap();
    flip_first_byte(&mut env3.prev_entry_hash);
    repo_entries[3].envelope = env3.encode().unwrap();

    let report = v.verify_full_log(repo_entries, &model, &model, None);
    assert!(
        matches!(failure(&report), (1, VerifyFailure::EntryId)),
        "expected EntryId at 1 ahead of Phase 1 failure at 3, got {:?}",
        report.first_failure
    );
    assert_eq!(report.entries_checked, 1);

    // Identity log: 4 entries in one batch; corrupt entry_id at j=1 and put a
    // Phase 1 failure (malformed envelope bytes) at k=3. Verify j=1 is reported
    // and speculative state for j..k is rolled back cleanly.
    let enroll = items(&entries(&w.identity)).remove(0);
    let d1 = key();
    let d2 = key();
    let e1 = signed(
        &identity_rec(
            b"alice",
            &d1,
            IdentityChange::DeviceAddition {
                public_key: d1.public().clone(),
            },
        ),
        &w.alice,
    );
    let e2 = signed(
        &identity_rec(
            b"bob",
            &d2,
            IdentityChange::FirstDeviceEnrollment {
                public_key: d2.public().clone(),
            },
        ),
        &d2,
    );
    let d3 = key();
    let e3 = signed(
        &identity_rec(
            b"carol",
            &d3,
            IdentityChange::FirstDeviceEnrollment {
                public_key: d3.public().clone(),
            },
        ),
        &d3,
    );

    let (prefix_rep, prefix_model) =
        v.verify_identity_log(chained(std::slice::from_ref(&enroll)), &w.policy, None);
    assert!(prefix_rep.passed());

    let mut id_entries = chained(&[
        enroll,
        item(&e1, T0 + 1, 1),
        item(&e2, T0 + 2, 2),
        item(&e3, T0 + 3, 3),
    ]);
    let mut id_env1 = ServerEnvelope::decode(&id_entries[1].envelope).unwrap();
    flip_first_byte(&mut id_env1.entry_id);
    id_entries[1].envelope = id_env1.encode().unwrap();
    rechain_from(&mut id_entries, 1);
    // Inject Phase 1 Envelope decode failure at k = 3.
    id_entries[3].envelope = b"corrupt-envelope".to_vec();

    let (id_report, id_model) = v.verify_identity_log(id_entries, &w.policy, None);
    assert!(
        matches!(failure(&id_report), (1, VerifyFailure::EntryId)),
        "expected EntryId at 1 ahead of Phase 1 failure at 3, got {:?}",
        id_report.first_failure
    );
    assert_eq!(id_report.entries_checked, 1);
    assert_eq!(id_model, prefix_model);
}
