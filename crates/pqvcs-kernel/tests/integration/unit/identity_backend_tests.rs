use pqvcs_kernel::crypto::{KeyId, Profile};
use pqvcs_kernel::error::{DelegationError, KernelError, PrimitiveError};
use pqvcs_kernel::identity::{
    delegation_covers, path_matches, split_scope_patterns, verify_delegation, Approval, KeyState,
    KeyStateModel, RecoveryPolicy, MAX_DELEGATION_MS,
};
use pqvcs_kernel::record::{
    ActionRecord, ApprovalRecord, ApproverRole, DelegationRecord, IdentityChange, IdentityRecord,
    SignedRecord,
};

use pqvcs_kernel::crypto::PublicKey;

fn key(n: u8) -> KeyId {
    KeyId([n; 48])
}

fn pk(n: u8) -> PublicKey {
    PublicKey::strict(&[n; 2592]).unwrap()
}

fn rec(account: &[u8], subject: KeyId, change: IdentityChange) -> IdentityRecord {
    IdentityRecord {
        account: account.to_vec(),
        subject,
        change,
        client_time: 0,
    }
}

fn enroll(n: u8) -> IdentityRecord {
    rec(
        b"alice",
        key(n),
        IdentityChange::FirstDeviceEnrollment { public_key: pk(n) },
    )
}

fn add(account: &[u8], n: u8) -> IdentityRecord {
    rec(
        account,
        key(n),
        IdentityChange::DeviceAddition { public_key: pk(n) },
    )
}

/// The Key_ID of the admin key [`pk`]`(n)`, as the policy derives it.
fn admin(n: u8) -> KeyId {
    pk(n).key_id()
}

fn admin_approval(admin_key: u8, entry: &[u8]) -> Approval {
    Approval {
        approver: admin(admin_key),
        record: ApprovalRecord {
            approved: entry.to_vec(),
            role: ApproverRole::OrgAdmin,
            client_time: 0,
        },
    }
}

fn policy() -> RecoveryPolicy {
    RecoveryPolicy::new(&[pk(200), pk(201), pk(202)], 2, false).unwrap()
}

#[test]
fn policy_rejects_zero_and_oversized_thresholds() {
    let admins = [pk(1), pk(2)];
    assert!(matches!(
        RecoveryPolicy::new(&admins, 0, false),
        Err(KernelError::Policy(_))
    ));
    assert!(matches!(
        RecoveryPolicy::new(&admins, 3, false),
        Err(KernelError::Policy(_))
    ));
    assert!(RecoveryPolicy::new(&admins, 2, false).is_ok());
    // Duplicates count once.
    assert!(matches!(
        RecoveryPolicy::new(&[pk(1), pk(1)], 2, false),
        Err(KernelError::Policy(_))
    ));
    assert!(matches!(
        RecoveryPolicy::new(&[], 1, true),
        Err(KernelError::Policy(_))
    ));
}

#[test]
fn admin_key_ids_are_derived_from_the_typed_keys() {
    let p = policy();
    let ids: Vec<KeyId> = p.admin_key_ids().copied().collect();
    let mut expected = vec![admin(200), admin(201), admin(202)];
    expected.sort();
    assert_eq!(ids, expected);
    for n in [200, 201, 202] {
        assert_eq!(p.admin_key(&admin(n)), Some(&pk(n)));
    }
    assert_eq!(p.admin_keys().count(), 3);
    // A Key_ID that merely looks like an admin's names no key.
    assert_eq!(p.admin_key(&key(200)), None);
    // The same key bytes under the two composite bindings are two admin keys.
    let ecdsa = pqvcs_kernel::crypto::keys::test_ecdsa_point(3);
    let bound = |alg| PublicKey::composite(alg, &[3; 2592], &ecdsa).unwrap();
    let two = [
        bound(pqvcs_kernel::crypto::SigAlgorithm::CompositeMlDsa87EcdsaP384),
        bound(pqvcs_kernel::crypto::SigAlgorithm::InterimMlDsa87EcdsaP384),
    ];
    assert_eq!(
        RecoveryPolicy::new(&two, 2, false)
            .unwrap()
            .admin_key_ids()
            .count(),
        2
    );
}

#[test]
fn approval_signatures_verify_from_the_policy_alone() {
    let admins: Vec<KeyPair> = (0..2)
        .map(|_| KeyPair::generate(Profile::Default).unwrap())
        .collect();
    let publics: Vec<PublicKey> = admins.iter().map(|k| k.public().clone()).collect();
    let p = RecoveryPolicy::new(&publics, 2, false).unwrap();
    let approval = ApprovalRecord {
        approved: vec![7; 48],
        role: ApproverRole::OrgAdmin,
        client_time: 1,
    };
    for k in &admins {
        let signed = SignedRecord::sign(&approval, k, Profile::Default).unwrap();
        let key = p.admin_key(&k.key_id()).unwrap();
        signed.verify(Profile::Default, key).unwrap();
    }
    let outsider = KeyPair::generate(Profile::Default).unwrap();
    assert!(p.admin_key(&outsider.key_id()).is_none());
}

#[test]
fn enrollment_is_self_signed_and_only_once_per_account() {
    let p = policy();
    let mut m = KeyStateModel::new();
    assert!(m.apply(0, b"e0", &enroll(1), &key(2), &[], &p).is_err());
    m.apply(0, b"e0", &enroll(1), &key(1), &[], &p).unwrap();
    assert_eq!(m.state(&key(1), 0), KeyState::NotYetAdded);
    assert_eq!(m.state(&key(1), 1), KeyState::Valid);
    // A second self-signed enrollment into the same account is refused.
    assert!(matches!(
        m.apply(1, b"e1", &enroll(3), &key(3), &[], &p),
        Err(KernelError::Policy("account already enrolled"))
    ));
    // Re-adding the same key is refused.
    assert!(matches!(
        m.apply(1, b"e1", &add(b"alice", 1), &key(1), &[], &p),
        Err(KernelError::Policy("key already added"))
    ));
}

#[test]
fn enrollment_can_require_admins() {
    let p = RecoveryPolicy::new(&[pk(200), pk(201)], 2, true).unwrap();
    let mut m = KeyStateModel::new();
    let one = [admin_approval(200, b"e0")];
    assert!(m.apply(0, b"e0", &enroll(1), &key(1), &one, &p).is_err());
    let two = [admin_approval(200, b"e0"), admin_approval(201, b"e0")];
    m.apply(0, b"e0", &enroll(1), &key(1), &two, &p).unwrap();
}

#[test]
fn device_addition_by_a_valid_device_of_the_same_account() {
    let p = policy();
    let mut m = KeyStateModel::new();
    m.apply(0, b"e0", &enroll(1), &key(1), &[], &p).unwrap();
    // Self-signed addition by the new key: not authorized.
    assert!(m
        .apply(1, b"e1", &add(b"alice", 2), &key(2), &[], &p)
        .is_err());
    m.apply(1, b"e1", &add(b"alice", 2), &key(1), &[], &p)
        .unwrap();
    // A device of another account can't add to alice.
    m.apply(
        2,
        b"e2",
        &rec(
            b"bob",
            key(9),
            IdentityChange::FirstDeviceEnrollment { public_key: pk(9) },
        ),
        &key(9),
        &[],
        &p,
    )
    .unwrap();
    assert!(matches!(
        m.apply(3, b"e3", &add(b"alice", 3), &key(9), &[], &p),
        Err(KernelError::Policy("device addition not authorized"))
    ));
    // The key added at index 1 can sign at index 2 and later, not at index 1.
    assert_eq!(m.state(&key(2), 1), KeyState::NotYetAdded);
    m.apply(3, b"e3", &add(b"alice", 3), &key(2), &[], &p)
        .unwrap();
    assert_eq!(m.account(&key(3)), Some(&b"alice"[..]));
}

#[test]
fn component_keys_are_not_reused_across_bindings() {
    use pqvcs_kernel::crypto::SigAlgorithm;
    let p = policy();
    let ecdsa = pqvcs_kernel::crypto::keys::test_ecdsa_point(7);
    let composite = |alg, mldsa: &[u8]| PublicKey::composite(alg, mldsa, &ecdsa).unwrap();
    let rfc = composite(SigAlgorithm::CompositeMlDsa87EcdsaP384, &[7; 2592]);
    let interim = composite(SigAlgorithm::InterimMlDsa87EcdsaP384, &[7; 2592]);
    assert_ne!(rfc.key_id(), interim.key_id());
    let addition = |n, public_key| {
        rec(
            b"alice",
            key(n),
            IdentityChange::DeviceAddition { public_key },
        )
    };
    let mut m = KeyStateModel::new();
    m.apply(0, b"e0", &enroll(1), &key(1), &[], &p).unwrap();
    m.apply(1, b"e1", &addition(2, rfc), &key(1), &[], &p)
        .unwrap();
    let reused = |r: Result<(), KernelError>| {
        matches!(r, Err(KernelError::Policy("component key already in use")))
    };
    // The same key bytes under the other composite binding.
    assert!(reused(m.authorize(
        2,
        b"e2",
        &addition(3, interim.clone()),
        &key(1),
        &[],
        &p
    )));
    // Its ML-DSA half as a strict key.
    let strict = PublicKey::strict(&[7; 2592]).unwrap();
    assert!(reused(m.authorize(
        2,
        b"e2",
        &addition(4, strict.clone()),
        &key(1),
        &[],
        &p
    )));
    // Its ECDSA half with another ML-DSA key, by rotation or by a new enrollment.
    let rotation = rec(
        b"alice",
        key(5),
        IdentityChange::Rotation {
            public_key: composite(SigAlgorithm::CompositeMlDsa87EcdsaP384, &[8; 2592]),
            retired: key(1),
        },
    );
    assert!(reused(m.authorize(2, b"e2", &rotation, &key(1), &[], &p)));
    let bob = rec(
        b"bob",
        key(6),
        IdentityChange::FirstDeviceEnrollment { public_key: strict },
    );
    assert!(reused(m.authorize(2, b"e2", &bob, &key(6), &[], &p)));
    // The enrolled key again, under another subject Key_ID.
    assert!(reused(m.authorize(
        2,
        b"e2",
        &addition(9, pk(1)),
        &key(1),
        &[],
        &p
    )));
    // Fresh component keys are still accepted, and a refusal changed nothing.
    let before = m.clone();
    assert!(m
        .apply(2, b"e2", &addition(3, interim), &key(1), &[], &p)
        .is_err());
    assert_eq!(m, before);
    m.apply(2, b"e2", &addition(10, pk(10)), &key(1), &[], &p)
        .unwrap();
}

#[test]
fn admin_approvals_count_distinct_admins_of_this_entry_only() {
    let p = policy();
    let base = || {
        let mut m = KeyStateModel::new();
        m.apply(0, b"e0", &enroll(1), &key(1), &[], &p).unwrap();
        m
    };
    let try_with =
        |approvals: &[Approval]| base().apply(1, b"e1", &add(b"alice", 5), &key(5), approvals, &p);
    assert!(try_with(&[admin_approval(200, b"e1"), admin_approval(201, b"e1")]).is_ok());
    // The same admin twice counts once.
    assert!(try_with(&[admin_approval(200, b"e1"), admin_approval(200, b"e1")]).is_err());
    // An approval of another entry doesn't count.
    assert!(try_with(&[admin_approval(200, b"e1"), admin_approval(201, b"ex")]).is_err());
    // A non-admin key doesn't count.
    assert!(try_with(&[admin_approval(200, b"e1"), admin_approval(7, b"e1")]).is_err());
    // The account-device role doesn't count toward the admin threshold.
    let mut device_role = admin_approval(201, b"e1");
    device_role.record.role = ApproverRole::AccountDevice;
    assert!(try_with(&[admin_approval(200, b"e1"), device_role]).is_err());
}

#[test]
fn rotation_adds_and_retires_at_one_index() {
    let p = policy();
    let mut m = KeyStateModel::new();
    m.apply(0, b"e0", &enroll(1), &key(1), &[], &p).unwrap();
    let rot = rec(
        b"alice",
        key(2),
        IdentityChange::Rotation {
            public_key: pk(2),
            retired: key(1),
        },
    );
    m.apply(4, b"e4", &rot, &key(1), &[], &p).unwrap();
    assert_eq!(m.state(&key(1), 4), KeyState::Valid);
    assert_eq!(m.state(&key(2), 4), KeyState::NotYetAdded);
    assert_eq!(m.state(&key(1), 5), KeyState::Expired);
    assert_eq!(m.state(&key(2), 5), KeyState::Valid);
    // The retired key can't sign anything later.
    assert!(m
        .apply(5, b"e5", &add(b"alice", 3), &key(1), &[], &p)
        .is_err());
    // Rotating a key that isn't valid is refused.
    let again = rec(
        b"alice",
        key(3),
        IdentityChange::Rotation {
            public_key: pk(3),
            retired: key(1),
        },
    );
    assert!(m.apply(6, b"e6", &again, &key(2), &[], &p).is_err());
}

#[test]
fn expiry_revocation_and_compromise_flags() {
    let p = policy();
    let mut m = KeyStateModel::new();
    m.apply(0, b"e0", &enroll(1), &key(1), &[], &p).unwrap();
    m.apply(1, b"e1", &add(b"alice", 2), &key(1), &[], &p)
        .unwrap();
    m.apply(
        2,
        b"e2",
        &rec(b"alice", key(1), IdentityChange::Expiry),
        &key(2),
        &[],
        &p,
    )
    .unwrap();
    assert_eq!(m.state(&key(1), 3), KeyState::Expired);
    // An expired key can still be revoked, with a compromise time.
    let revoke = |n, t| {
        rec(
            b"alice",
            key(n),
            IdentityChange::Revocation {
                suspected_compromise: t,
            },
        )
    };
    m.apply(5, b"e5", &revoke(1, Some(1000)), &key(2), &[], &p)
        .unwrap();
    assert_eq!(m.state(&key(1), 3), KeyState::Expired);
    assert_eq!(m.state(&key(1), 6), KeyState::Revoked);
    assert_eq!(m.compromise_since(&key(1)), Some((5, 1000)));
    assert!(m.is_flagged(&key(1), 1001, 5));
    assert!(
        !m.is_flagged(&key(1), 1000, 5),
        "not after the compromise time"
    );
    assert!(
        !m.is_flagged(&key(1), 1001, 6),
        "after the revocation index"
    );
    assert!(!m.is_flagged(&key(2), 5000, 1));
    // Revoking twice is refused, and so is revoking an unknown key.
    assert!(m
        .apply(6, b"e6", &revoke(1, None), &key(2), &[], &p)
        .is_err());
    assert!(m
        .apply(6, b"e6", &revoke(9, None), &key(2), &[], &p)
        .is_err());
    // Admins can revoke the last device.
    let approvals = [admin_approval(201, b"e6"), admin_approval(202, b"e6")];
    m.apply(6, b"e6", &revoke(2, None), &key(9), &approvals, &p)
        .unwrap();
    assert_eq!(m.state(&key(2), 7), KeyState::Revoked);
    assert_eq!(m.compromise_since(&key(2)), None);
}

#[test]
fn rejected_records_change_nothing_and_order_is_enforced() {
    let p = policy();
    let mut m = KeyStateModel::new();
    m.apply(3, b"e3", &enroll(1), &key(1), &[], &p).unwrap();
    let before = m.clone();
    assert!(m
        .apply(4, b"e4", &add(b"alice", 2), &key(7), &[], &p)
        .is_err());
    assert_eq!(m, before);
    assert!(matches!(
        m.apply(3, b"e3b", &add(b"alice", 2), &key(1), &[], &p),
        Err(KernelError::Policy("identity records out of order"))
    ));
    assert_eq!(m, before);
    m.apply(4, b"e4", &add(b"alice", 2), &key(1), &[], &p)
        .unwrap();
}

#[test]
fn path_patterns() {
    let yes = [
        ("src/**", "src/a.rs"),
        ("src/**", "src/a/b/c.rs"),
        ("src/**", "src"),
        ("**", ""),
        ("**", "a/b"),
        ("**/*.rs", "lib.rs"),
        ("**/*.rs", "a/b/lib.rs"),
        ("docs/*.md", "docs/README.md"),
        ("docs/*.md", "docs/.md"),
        ("a/**/b", "a/b"),
        ("a/**/b", "a/x/y/b"),
        ("*", "anything"),
        ("*", ""),
        ("a*b*c", "aXbYc"),
        ("a*b*c", "abc"),
        ("**/**", "x"),
        ("", ""),
        ("x/", "x/"),
    ];
    let no = [
        ("docs/*.md", "docs/sub/README.md"),
        ("docs/*.md", "docs/README.MD"),
        ("src/**", "srcs/a.rs"),
        ("*", "a/b"),
        ("a/**/b", "a/x/c"),
        ("a*b*c", "aXbY"),
        ("Src/**", "src/a"),
        ("x", "x/"),
        ("", "a"),
        ("a/b", "a"),
    ];
    for (p, s) in yes {
        assert!(
            path_matches(p.as_bytes(), s.as_bytes()),
            "{p} should match {s}"
        );
    }
    for (p, s) in no {
        assert!(
            !path_matches(p.as_bytes(), s.as_bytes()),
            "{p} should not match {s}"
        );
    }
}

#[test]
fn non_utf8_paths_match_byte_by_byte() {
    // 0xFF and 0xFE never occur in UTF-8.
    let path: &[u8] = b"data/\xff\xfe-blob.bin";
    assert!(path_matches(b"data/*.bin", path));
    assert!(path_matches(b"data/\xff*", path));
    assert!(path_matches(b"**", path));
    assert!(!path_matches(b"data/\xfe*", path));
    // No case folding, including for bytes above 0x7F.
    assert!(!path_matches(b"DATA/*.bin", path));
}

#[test]
fn many_stars_stay_fast() {
    let pattern = [b"*a".repeat(30), b"*b".to_vec()].concat();
    let text = vec![b'a'; 2000];
    assert!(!path_matches(&pattern, &text));
    let deep = b"**/".repeat(40);
    let path = b"x/".repeat(500);
    assert!(path_matches(
        &[deep.as_slice(), b"y"].concat(),
        &[path.as_slice(), b"y"].concat()
    ));
}

use pqvcs_kernel::crypto::KeyPair;
use pqvcs_kernel::record::{ActionScope, ActionType, DelegationScope};

fn delegation(not_before: u64, expiry: u64) -> DelegationRecord {
    DelegationRecord {
        delegator: key(1),
        agent_public_key: pk(2),
        workload: b"ci".to_vec(),
        agent_run: b"run".to_vec(),
        scopes: vec![
            DelegationScope {
                repository: b"acme/widgets".to_vec(),
                patterns: vec![b"src/**".to_vec(), b"docs/*.md".to_vec()],
                actions: vec![ActionType::Land, ActionType::Review],
            },
            DelegationScope {
                repository: b"acme/widgets".to_vec(),
                patterns: vec![b"ci/*".to_vec()],
                actions: vec![ActionType::Attestation],
            },
        ],
        not_before,
        expiry,
    }
}

fn action(t: ActionType, repo: &[u8], paths: &[&[u8]]) -> ActionRecord {
    ActionRecord {
        action_type: t,
        actor: key(2),
        device: b"ci".to_vec(),
        delegation: Some(vec![1; 48]),
        agent_run: Some(b"run".to_vec()),
        scope: ActionScope {
            repository: repo.to_vec(),
            paths: paths.iter().map(|p| p.to_vec()).collect(),
        },
        base: None,
        inputs: vec![],
        outputs: vec![],
        intent: None,
        client_time: 0,
    }
}

#[test]
fn coverage_needs_one_scope_with_repository_type_and_every_path() {
    let d = delegation(100, 200);
    let repo = b"acme/widgets";
    let ok = action(ActionType::Land, repo, &[b"src/a.rs", b"docs/x.md"]);
    assert_eq!(delegation_covers(&d, &ok, 150), Ok(()));
    let not = |reason| Err(DelegationError::NotCovered { reason });
    assert_eq!(
        delegation_covers(
            &d,
            &action(ActionType::Land, b"acme/other", &[b"src/a"]),
            150
        ),
        not("repository")
    );
    assert_eq!(
        delegation_covers(&d, &action(ActionType::Undo, repo, &[b"src/a"]), 150),
        not("action type")
    );
    assert_eq!(
        delegation_covers(
            &d,
            &action(ActionType::Land, repo, &[b"src/a", b"ci/x"]),
            150
        ),
        not("paths")
    );
    // Paths and the type must be covered by the same scope.
    assert_eq!(
        delegation_covers(&d, &action(ActionType::Attestation, repo, &[b"src/a"]), 150),
        not("paths")
    );
    assert_eq!(
        delegation_covers(&d, &action(ActionType::Attestation, repo, &[b"ci/x"]), 150),
        Ok(())
    );
}

#[test]
fn deny_patterns_override_allow_patterns_regardless_of_order() {
    let mut d = delegation(100, 200);
    d.scopes = vec![DelegationScope {
        repository: b"acme/widgets".to_vec(),
        patterns: vec![
            b"!Cargo.lock".to_vec(),
            b"crates/**".to_vec(),
            b"!crates/secret/**".to_vec(),
            b"**".to_vec(),
        ],
        actions: vec![ActionType::Land],
    }];
    let repo = b"acme/widgets";
    assert_eq!(
        delegation_covers(
            &d,
            &action(ActionType::Land, repo, &[b"crates/a/lib.rs"]),
            150
        ),
        Ok(())
    );
    assert_eq!(
        delegation_covers(&d, &action(ActionType::Land, repo, &[b"Cargo.lock"]), 150),
        Err(DelegationError::NotCovered { reason: "paths" })
    );
    assert_eq!(
        delegation_covers(
            &d,
            &action(
                ActionType::Land,
                repo,
                &[b"crates/a/lib.rs", b"crates/secret/key.rs"]
            ),
            150
        ),
        Err(DelegationError::NotCovered { reason: "paths" })
    );
    let (allow, deny) = split_scope_patterns(&d.scopes[0].patterns);
    assert_eq!(allow, vec![&b"crates/**"[..], &b"**"[..]]);
    assert_eq!(deny, vec![&b"Cargo.lock"[..], &b"crates/secret/**"[..]]);
}

#[test]
fn deny_only_scope_allows_nothing() {
    let mut d = delegation(100, 200);
    d.scopes = vec![DelegationScope {
        repository: b"acme/widgets".to_vec(),
        patterns: vec![b"!Cargo.lock".to_vec()],
        actions: vec![ActionType::Land],
    }];
    assert_eq!(
        delegation_covers(
            &d,
            &action(ActionType::Land, b"acme/widgets", &[b"docs/guide.md"]),
            150
        ),
        Err(DelegationError::NotCovered { reason: "paths" })
    );
}

#[test]
fn coverage_needs_the_delegations_agent_run_and_workload() {
    let d = delegation(100, 200);
    let ok = action(ActionType::Land, b"acme/widgets", &[b"src/a"]);
    assert_eq!(delegation_covers(&d, &ok, 150), Ok(()));
    let not = |reason| Err(DelegationError::NotCovered { reason });
    for run in [Some(b"run-2".to_vec()), None] {
        let mut other = ok.clone();
        other.agent_run = run;
        assert_eq!(delegation_covers(&d, &other, 150), not("agent run"));
    }
    let mut other = ok.clone();
    other.device = b"laptop".to_vec();
    assert_eq!(delegation_covers(&d, &other, 150), not("workload"));
}

#[test]
fn coverage_window_is_inclusive() {
    let d = delegation(100, 200);
    let a = action(ActionType::Land, b"acme/widgets", &[b"src/a"]);
    for t in [100, 150, 200] {
        assert_eq!(delegation_covers(&d, &a, t), Ok(()), "{t}");
    }
    for t in [0, 99, 201, u64::MAX] {
        assert_eq!(
            delegation_covers(&d, &a, t),
            Err(DelegationError::OutsideWindow),
            "{t}"
        );
    }
    // An inverted window covers nothing.
    assert_eq!(
        delegation_covers(&delegation(200, 100), &a, 150),
        Err(DelegationError::OutsideWindow)
    );
}

#[test]
fn seven_days_is_accepted_and_one_more_millisecond_is_not() {
    let a = action(ActionType::Land, b"acme/widgets", &[b"src/a"]);
    let exactly = delegation(1_000, 1_000 + MAX_DELEGATION_MS);
    assert_eq!(MAX_DELEGATION_MS, 7 * 24 * 60 * 60 * 1000);
    assert_eq!(delegation_covers(&exactly, &a, 5_000), Ok(()));
    let longer = delegation(1_000, 1_000 + MAX_DELEGATION_MS + 1);
    assert_eq!(
        delegation_covers(&longer, &a, 5_000),
        Err(DelegationError::TooLong)
    );

    let k = KeyPair::generate(Profile::Strict).unwrap();
    let mut ok = exactly.clone();
    ok.delegator = k.key_id();
    let s = SignedRecord::sign(&ok, &k, Profile::Strict).unwrap();
    assert_eq!(
        verify_delegation(&s, Profile::Strict, k.public()).unwrap(),
        ok
    );
    let mut long = longer.clone();
    long.delegator = k.key_id();
    let s = SignedRecord::sign(&long, &k, Profile::Strict).unwrap();
    assert!(matches!(
        verify_delegation(&s, Profile::Strict, k.public()),
        Err(PrimitiveError::Delegation(DelegationError::TooLong))
    ));
}

#[test]
fn delegation_signed_by_the_wrong_key_is_rejected() {
    let delegator = KeyPair::generate(Profile::Strict).unwrap();
    let other = KeyPair::generate(Profile::Strict).unwrap();
    let mut d = delegation(0, 10);
    d.delegator = delegator.key_id();
    let bad = |r: Result<DelegationRecord, PrimitiveError>| {
        matches!(
            r,
            Err(PrimitiveError::Delegation(DelegationError::BadSignature))
        )
    };
    // Signed by another key but naming the delegator.
    let forged = SignedRecord::sign(&d, &other, Profile::Strict).unwrap();
    assert!(bad(verify_delegation(
        &forged,
        Profile::Strict,
        delegator.public()
    )));
    // Checked against a key other than the one it names.
    let honest = SignedRecord::sign(&d, &delegator, Profile::Strict).unwrap();
    assert!(bad(verify_delegation(
        &honest,
        Profile::Strict,
        other.public()
    )));
    // A tampered payload.
    let mut tampered = honest.clone();
    *tampered.payload.last_mut().unwrap() ^= 1;
    assert!(bad(verify_delegation(
        &tampered,
        Profile::Strict,
        delegator.public()
    )));
    assert!(verify_delegation(&honest, Profile::Strict, delegator.public()).is_ok());
}
