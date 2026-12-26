use pqvcs_kernel_primitives::crypto::keys::Profile;
use pqvcs_kernel_primitives::crypto::KeyPair;
use pqvcs_kernel_primitives::delegation::VerifiedDelegation;
use pqvcs_kernel_primitives::error::DelegationError;
use pqvcs_kernel_primitives::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel_primitives::record::warrant_enforcement::{
    enforce_warrant, enforce_warrant_with_verified_delegation, enforcement_test_counters,
    reset_enforcement_test_counters, AcceptedWarrantUse, EnforcementTestCounters,
    VerifiedWarrantContext, WarrantContext, WarrantEnforcementError, WarrantEnforcementResult,
};
use pqvcs_kernel_primitives::record::{
    sign_warrant, warrant_object_id, ActionScope, Base, DelegationScope, SignedRecord,
};
use pqvcs_kernel_primitives::record::{
    ActionRecord, ActionType, AgentChangeWarrant, DelegationRecord, WarrantUseState,
};

struct Fixture {
    device: KeyPair,
    agent: KeyPair,
    delegation: SignedRecord<DelegationRecord>,
    warrant: SignedRecord<AgentChangeWarrant>,
    action: SignedRecord<ActionRecord>,
    repository: Vec<u8>,
    previous_revision: ObjectId,
    previous_tree: ObjectId,
    proposal: ObjectId,
    policy: ObjectId,
}

impl Fixture {
    fn new(path: &[u8]) -> Self {
        let profile = Profile::Strict;
        let device = KeyPair::generate(profile).unwrap();
        let agent = KeyPair::generate(profile).unwrap();
        let repository = HashAlgorithm::Sha384.digest(&device.public().encode())[..16].to_vec();
        let previous_revision =
            ObjectId::of_encoded(HashAlgorithm::Sha384, &device.public().encode());
        let previous_tree = ObjectId::of_encoded(HashAlgorithm::Sha384, &agent.public().encode());
        let proposal_bytes = [device.public().encode(), agent.public().encode()].concat();
        let proposal = ObjectId::of_encoded(HashAlgorithm::Sha384, &proposal_bytes);
        let policy = ObjectId::of_encoded(HashAlgorithm::Sha384, &repository);
        let run = HashAlgorithm::Sha384.digest(&agent.public().encode());
        let workload = HashAlgorithm::Sha384.digest(&device.public().encode());
        let delegated = DelegationRecord {
            delegator: device.key_id(),
            agent_public_key: agent.public().clone(),
            workload: workload.clone(),
            agent_run: run[..24].to_vec(),
            scopes: vec![DelegationScope {
                repository: repository.clone(),
                patterns: vec![b"src/**".to_vec()],
                actions: vec![ActionType::Land],
            }],
            not_before: 100,
            expiry: 500,
        };
        let delegation = SignedRecord::sign(&delegated, &device, profile).unwrap();
        let delegation_id = delegation.entry_id(HashAlgorithm::Sha384);
        let nonce = HashAlgorithm::Sha384
            .digest(&[device.public().encode(), agent.public().encode()].concat());
        let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
        let use_key = pqvcs_kernel_primitives::record::compute_use_key(
            HashAlgorithm::Sha384,
            &repository,
            &warrant_id,
            &proposal,
        )
        .unwrap();
        let record = AgentChangeWarrant {
            warrant_id: warrant_id.clone(),
            nonce,
            repository: repository.clone(),
            branch_or_target: b"refs/heads/main".to_vec(),
            run: delegated.agent_run,
            delegation: delegation_id.clone(),
            agent_key: agent.key_id(),
            delegator_key: device.key_id(),
            action: ActionType::Land,
            paths: vec![path.to_vec()],
            previous_revision: previous_revision.clone(),
            previous_tree: previous_tree.clone(),
            proposal: proposal.clone(),
            policy_digest: policy.clone(),
            policy_epoch: 7,
            not_before: 100,
            expiry: 200,
            maximum_one_use_window: 100,
            use_key,
        };
        let warrant = sign_warrant(&record, &device, profile).unwrap();
        let action_record = ActionRecord {
            action_type: ActionType::Land,
            actor: agent.key_id(),
            device: workload,
            delegation: Some(delegation_id),
            agent_run: Some(record.run.clone()),
            scope: ActionScope {
                repository: repository.clone(),
                paths: vec![path.to_vec()],
            },
            base: Some(Base {
                index: 0,
                entry_id: previous_revision.digest().to_vec(),
            }),
            inputs: vec![],
            outputs: vec![],
            intent: Some(warrant_object_id(&warrant, HashAlgorithm::Sha384)),
            client_time: 150,
        };
        let action = SignedRecord::sign(&action_record, &agent, profile).unwrap();
        Self {
            device,
            agent,
            delegation,
            warrant,
            action,
            repository,
            previous_revision,
            previous_tree,
            proposal,
            policy,
        }
    }

    fn context<'a>(
        &'a self,
        state: &'a WarrantUseState,
        proposal: &'a ObjectId,
    ) -> WarrantContext<'a> {
        WarrantContext {
            profile: Profile::Strict,
            device_key: self.device.public(),
            agent_key: self.agent.public(),
            delegation: &self.delegation,
            action: &self.action,
            repository: &self.repository,
            hash_algorithm: HashAlgorithm::Sha384,
            branch_or_target: b"refs/heads/main",
            previous_revision: &self.previous_revision,
            previous_tree: &self.previous_tree,
            proposal,
            policy_digest: &self.policy,
            policy_epoch: 7,
            evaluation_time: 150,
            use_state: state,
        }
    }
}

#[test]
fn agent_change_warrant_enforcement_admits_exact_retry_and_rejects_changed_payload() {
    let fixture = Fixture::new(b"src/change.rs");
    let state = WarrantUseState::default();
    let context = fixture.context(&state, &fixture.proposal);
    assert_eq!(
        enforce_warrant(&fixture.warrant, &context),
        Ok(WarrantEnforcementResult::Admitted)
    );

    let record = fixture.warrant.decode_record().unwrap();
    let accepted = AcceptedWarrantUse {
        repository: record.repository,
        warrant_id: record.warrant_id,
        nonce: record.nonce,
        proposal: record.proposal,
        branch_or_target: record.branch_or_target,
        policy_digest: record.policy_digest,
        policy_epoch: record.policy_epoch,
        previous_revision: record.previous_revision,
        previous_tree: record.previous_tree,
        paths: record.paths,
        warrant_payload: fixture.warrant.payload.clone(),
        action_payload: fixture.action.payload.clone(),
        receipt: b"durable-receipt-from-owner".to_vec(),
    };
    let used = WarrantUseState {
        accepted: Some(accepted),
    };
    assert_eq!(
        enforce_warrant(&fixture.warrant, &fixture.context(&used, &fixture.proposal)),
        Ok(WarrantEnforcementResult::ExactRetry {
            receipt: b"durable-receipt-from-owner".to_vec()
        })
    );
    let changed = ObjectId::of_encoded(HashAlgorithm::Sha384, b"different proposed result");
    assert_eq!(
        enforce_warrant(&fixture.warrant, &fixture.context(&used, &changed)),
        Err(WarrantEnforcementError::AlreadyUsed)
    );
}

#[test]
fn agent_change_warrant_enforcement_reports_the_first_uncovered_path() {
    let fixture = Fixture::new(b"src/change.rs");
    let state = WarrantUseState::default();
    let action_record = ActionRecord {
        scope: ActionScope {
            repository: fixture.repository.clone(),
            paths: vec![b"src/change.rs".to_vec(), b"src/uncovered.rs".to_vec()],
        },
        ..fixture.action.decode_record().unwrap()
    };
    let action = SignedRecord::sign(&action_record, &fixture.agent, Profile::Strict).unwrap();
    let context = WarrantContext {
        action: &action,
        ..fixture.context(&state, &fixture.proposal)
    };
    assert_eq!(
        enforce_warrant(&fixture.warrant, &context),
        Err(WarrantEnforcementError::Scope {
            path: b"src/uncovered.rs".to_vec()
        })
    );
}

impl Fixture {
    fn with_paths(warrant_paths: Vec<Vec<u8>>, action_paths: Vec<Vec<u8>>) -> Self {
        let base = Self::new(b"src/change.rs");
        let mut record = base.warrant.decode_record().unwrap();
        record.paths = warrant_paths;
        let warrant = sign_warrant(&record, &base.device, Profile::Strict).unwrap();
        let mut action_record = base.action.decode_record().unwrap();
        action_record.scope.paths = action_paths;
        action_record.intent = Some(warrant_object_id(&warrant, HashAlgorithm::Sha384));
        let action = SignedRecord::sign(&action_record, &base.agent, Profile::Strict).unwrap();
        Self {
            warrant,
            action,
            ..base
        }
    }
}

#[test]
fn agent_change_warrant_enforcement_refusal_precedence_and_unsorted_paths() {
    let state = WarrantUseState::default();

    // Missing path takes precedence over extra warrant paths.
    let missing_and_extra = Fixture::with_paths(
        vec![b"src/a.rs".to_vec(), b"src/b.rs".to_vec()],
        vec![b"src/b.rs".to_vec(), b"src/c.rs".to_vec()],
    );
    assert_eq!(
        enforce_warrant(
            &missing_and_extra.warrant,
            &missing_and_extra.context(&state, &missing_and_extra.proposal),
        ),
        Err(WarrantEnforcementError::Scope {
            path: b"src/c.rs".to_vec()
        })
    );

    // Extra warrant paths when all proposed paths are covered -> PathSetMismatch.
    let extra_only = Fixture::with_paths(
        vec![b"src/a.rs".to_vec(), b"src/b.rs".to_vec()],
        vec![b"src/a.rs".to_vec()],
    );
    assert_eq!(
        enforce_warrant(
            &extra_only.warrant,
            &extra_only.context(&state, &extra_only.proposal),
        ),
        Err(WarrantEnforcementError::PathSetMismatch)
    );

    // Unsorted proposed paths -> PathSetMismatch.
    let unsorted = Fixture::with_paths(
        vec![b"src/a.rs".to_vec(), b"src/b.rs".to_vec()],
        vec![b"src/b.rs".to_vec(), b"src/a.rs".to_vec()],
    );
    assert_eq!(
        enforce_warrant(
            &unsorted.warrant,
            &unsorted.context(&state, &unsorted.proposal),
        ),
        Err(WarrantEnforcementError::PathSetMismatch)
    );

    // Duplicate proposed paths -> PathSetMismatch.
    let duplicate = Fixture::with_paths(
        vec![b"src/a.rs".to_vec()],
        vec![b"src/a.rs".to_vec(), b"src/a.rs".to_vec()],
    );
    assert_eq!(
        enforce_warrant(
            &duplicate.warrant,
            &duplicate.context(&state, &duplicate.proposal),
        ),
        Err(WarrantEnforcementError::PathSetMismatch)
    );
}

#[test]
fn agent_change_warrant_enforcement_linear_scaling_regression() {
    fn make_paths(n: usize) -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| format!("src/module_{:04}/file_{:06}.rs", i / 100, i).into_bytes())
            .collect()
    }

    fn min_elapsed_ns(fixture: &Fixture, runs: usize) -> u128 {
        let state = WarrantUseState::default();
        let context = fixture.context(&state, &fixture.proposal);
        assert_eq!(
            enforce_warrant(&fixture.warrant, &context),
            Ok(WarrantEnforcementResult::Admitted)
        );
        (0..runs)
            .map(|_| {
                let start = std::time::Instant::now();
                assert_eq!(
                    enforce_warrant(&fixture.warrant, &context),
                    Ok(WarrantEnforcementResult::Admitted)
                );
                start.elapsed().as_nanos()
            })
            .min()
            .unwrap()
    }

    let small_paths = make_paths(500);
    let large_paths = make_paths(5_000);
    let small = Fixture::with_paths(small_paths.clone(), small_paths);
    let large = Fixture::with_paths(large_paths.clone(), large_paths);

    let small_ns = min_elapsed_ns(&small, 3).max(100_000);
    let large_ns = min_elapsed_ns(&large, 3);
    // 10x input growth: linear scales <= ~10x; quadratic scales ~100x.
    assert!(
        large_ns < small_ns.saturating_mul(35),
        "enforce_warrant scaling regression: 500 paths={small_ns}ns, 5000 paths={large_ns}ns (ratio={:.2}x)",
        large_ns as f64 / small_ns as f64
    );
}

struct ProfiledFixture {
    profile: Profile,
    device: KeyPair,
    agent: KeyPair,
    delegation: SignedRecord<DelegationRecord>,
    verified_delegation: VerifiedDelegation,
    warrant: SignedRecord<AgentChangeWarrant>,
    action: SignedRecord<ActionRecord>,
    repository: Vec<u8>,
    previous_revision: ObjectId,
    previous_tree: ObjectId,
    proposal: ObjectId,
    policy: ObjectId,
}

impl ProfiledFixture {
    fn new(profile: Profile, warrant_paths: Vec<Vec<u8>>, action_paths: Vec<Vec<u8>>) -> Self {
        let device = KeyPair::generate(profile).unwrap();
        let agent = KeyPair::generate(profile).unwrap();
        let repository = HashAlgorithm::Sha384.digest(&device.public().encode())[..16].to_vec();
        let previous_revision =
            ObjectId::of_encoded(HashAlgorithm::Sha384, &device.public().encode());
        let previous_tree = ObjectId::of_encoded(HashAlgorithm::Sha384, &agent.public().encode());
        let proposal_bytes = [device.public().encode(), agent.public().encode()].concat();
        let proposal = ObjectId::of_encoded(HashAlgorithm::Sha384, &proposal_bytes);
        let policy = ObjectId::of_encoded(HashAlgorithm::Sha384, &repository);
        let run = HashAlgorithm::Sha384.digest(&agent.public().encode());
        let workload = HashAlgorithm::Sha384.digest(&device.public().encode());
        let delegated = DelegationRecord {
            delegator: device.key_id(),
            agent_public_key: agent.public().clone(),
            workload: workload.clone(),
            agent_run: run[..24].to_vec(),
            scopes: vec![DelegationScope {
                repository: repository.clone(),
                patterns: vec![b"src/**".to_vec()],
                actions: vec![ActionType::Land],
            }],
            not_before: 100,
            expiry: 500,
        };
        let delegation = SignedRecord::sign(&delegated, &device, profile).unwrap();
        let verified_delegation =
            VerifiedDelegation::verify(&delegation, profile, device.public()).unwrap();
        let delegation_id = delegation.entry_id(HashAlgorithm::Sha384);
        let nonce = HashAlgorithm::Sha384
            .digest(&[device.public().encode(), agent.public().encode()].concat());
        let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
        let use_key = pqvcs_kernel_primitives::record::compute_use_key(
            HashAlgorithm::Sha384,
            &repository,
            &warrant_id,
            &proposal,
        )
        .unwrap();
        let record = AgentChangeWarrant {
            warrant_id: warrant_id.clone(),
            nonce,
            repository: repository.clone(),
            branch_or_target: b"refs/heads/main".to_vec(),
            run: delegated.agent_run,
            delegation: delegation_id.clone(),
            agent_key: agent.key_id(),
            delegator_key: device.key_id(),
            action: ActionType::Land,
            paths: warrant_paths,
            previous_revision: previous_revision.clone(),
            previous_tree: previous_tree.clone(),
            proposal: proposal.clone(),
            policy_digest: policy.clone(),
            policy_epoch: 7,
            not_before: 100,
            expiry: 200,
            maximum_one_use_window: 100,
            use_key,
        };
        let warrant = sign_warrant(&record, &device, profile).unwrap();
        let action_record = ActionRecord {
            action_type: ActionType::Land,
            actor: agent.key_id(),
            device: workload,
            delegation: Some(delegation_id),
            agent_run: Some(record.run.clone()),
            scope: ActionScope {
                repository: repository.clone(),
                paths: action_paths,
            },
            base: Some(Base {
                index: 0,
                entry_id: previous_revision.digest().to_vec(),
            }),
            inputs: vec![],
            outputs: vec![],
            intent: Some(warrant_object_id(&warrant, HashAlgorithm::Sha384)),
            client_time: 150,
        };
        let action = SignedRecord::sign(&action_record, &agent, profile).unwrap();
        Self {
            profile,
            device,
            agent,
            delegation,
            verified_delegation,
            warrant,
            action,
            repository,
            previous_revision,
            previous_tree,
            proposal,
            policy,
        }
    }

    fn uncached_context<'a>(
        &'a self,
        state: &'a WarrantUseState,
        proposal: &'a ObjectId,
    ) -> WarrantContext<'a> {
        WarrantContext {
            profile: self.profile,
            device_key: self.device.public(),
            agent_key: self.agent.public(),
            delegation: &self.delegation,
            action: &self.action,
            repository: &self.repository,
            hash_algorithm: HashAlgorithm::Sha384,
            branch_or_target: b"refs/heads/main",
            previous_revision: &self.previous_revision,
            previous_tree: &self.previous_tree,
            proposal,
            policy_digest: &self.policy,
            policy_epoch: 7,
            evaluation_time: 150,
            use_state: state,
        }
    }

    fn verified_context<'a>(
        &'a self,
        state: &'a WarrantUseState,
        proposal: &'a ObjectId,
    ) -> VerifiedWarrantContext<'a> {
        VerifiedWarrantContext {
            profile: self.profile,
            device_key: self.device.public(),
            agent_key: self.agent.public(),
            delegation: &self.verified_delegation,
            action: &self.action,
            repository: &self.repository,
            hash_algorithm: HashAlgorithm::Sha384,
            branch_or_target: b"refs/heads/main",
            previous_revision: &self.previous_revision,
            previous_tree: &self.previous_tree,
            proposal,
            policy_digest: &self.policy,
            policy_epoch: 7,
            evaluation_time: 150,
            use_state: state,
        }
    }
}

#[test]
fn verified_delegation_precomputes_entry_ids_and_metadata() {
    for profile in [Profile::Strict, Profile::Default] {
        let f = ProfiledFixture::new(
            profile,
            vec![b"src/lib.rs".to_vec()],
            vec![b"src/lib.rs".to_vec()],
        );
        assert_eq!(f.verified_delegation.delegator(), f.device.key_id());
        assert_eq!(f.verified_delegation.profile(), profile);
        assert_eq!(f.verified_delegation.agent_key_id(), f.agent.key_id());
        for alg in HashAlgorithm::ALL {
            assert_eq!(
                f.verified_delegation.entry_id(alg),
                f.delegation.entry_id(alg).as_slice()
            );
        }
    }
}

#[test]
fn enforce_warrant_with_verified_delegation_matches_uncached_across_all_outcomes() {
    for profile in [Profile::Strict, Profile::Default] {
        let f = ProfiledFixture::new(
            profile,
            vec![b"src/change.rs".to_vec()],
            vec![b"src/change.rs".to_vec()],
        );
        let empty = WarrantUseState::default();

        // 1. Admission
        let uncached = enforce_warrant(&f.warrant, &f.uncached_context(&empty, &f.proposal));
        let cached = enforce_warrant_with_verified_delegation(
            &f.warrant,
            &f.verified_context(&empty, &f.proposal),
        );
        assert_eq!(uncached, Ok(WarrantEnforcementResult::Admitted));
        assert_eq!(cached, uncached);

        // 2. Exact retry & 3. Already used
        let record = f.warrant.decode_record().unwrap();
        let used = WarrantUseState {
            accepted: Some(AcceptedWarrantUse {
                repository: record.repository,
                warrant_id: record.warrant_id,
                nonce: record.nonce,
                proposal: record.proposal,
                branch_or_target: record.branch_or_target,
                policy_digest: record.policy_digest,
                policy_epoch: record.policy_epoch,
                previous_revision: record.previous_revision,
                previous_tree: record.previous_tree,
                paths: record.paths,
                warrant_payload: f.warrant.payload.clone(),
                action_payload: f.action.payload.clone(),
                receipt: b"receipt-1".to_vec(),
            }),
        };
        assert_eq!(
            enforce_warrant_with_verified_delegation(
                &f.warrant,
                &f.verified_context(&used, &f.proposal),
            ),
            enforce_warrant(&f.warrant, &f.uncached_context(&used, &f.proposal))
        );
        let other_proposal = ObjectId::of_encoded(HashAlgorithm::Sha384, b"other-proposal");
        assert_eq!(
            enforce_warrant_with_verified_delegation(
                &f.warrant,
                &f.verified_context(&used, &other_proposal),
            ),
            Err(WarrantEnforcementError::AlreadyUsed)
        );
        assert_eq!(
            enforce_warrant_with_verified_delegation(
                &f.warrant,
                &f.verified_context(&used, &other_proposal),
            ),
            enforce_warrant(&f.warrant, &f.uncached_context(&used, &other_proposal))
        );

        // 4. Scope failure
        let scope_f = ProfiledFixture::new(
            profile,
            vec![b"src/a.rs".to_vec()],
            vec![b"src/a.rs".to_vec(), b"src/b.rs".to_vec()],
        );
        let expected_scope = enforce_warrant(
            &scope_f.warrant,
            &scope_f.uncached_context(&empty, &scope_f.proposal),
        );
        assert_eq!(
            expected_scope,
            Err(WarrantEnforcementError::Scope {
                path: b"src/b.rs".to_vec()
            })
        );
        assert_eq!(
            enforce_warrant_with_verified_delegation(
                &scope_f.warrant,
                &scope_f.verified_context(&empty, &scope_f.proposal),
            ),
            expected_scope
        );

        // 5. Expired warrant & not-yet-valid warrant
        for eval_time in [50u64, 250u64] {
            let mut uctx = f.uncached_context(&empty, &f.proposal);
            uctx.evaluation_time = eval_time;
            let mut vctx = f.verified_context(&empty, &f.proposal);
            vctx.evaluation_time = eval_time;
            let expected = enforce_warrant(&f.warrant, &uctx);
            assert_eq!(
                enforce_warrant_with_verified_delegation(&f.warrant, &vctx),
                expected
            );
        }

        // 6. Wrong delegator key (both warrant mismatch and delegation delegator mismatch)
        let other_device = KeyPair::generate(profile).unwrap();
        let mut uctx = f.uncached_context(&empty, &f.proposal);
        uctx.device_key = other_device.public();
        let mut vctx = f.verified_context(&empty, &f.proposal);
        vctx.device_key = other_device.public();
        assert_eq!(
            enforce_warrant_with_verified_delegation(&f.warrant, &vctx),
            enforce_warrant(&f.warrant, &uctx)
        );

        // Warrant signed by other_device referencing f.delegation (signed by f.device)
        let mut other_warrant_rec = f.warrant.decode_record().unwrap();
        other_warrant_rec.delegator_key = other_device.key_id();
        let other_warrant = sign_warrant(&other_warrant_rec, &other_device, profile).unwrap();
        let mut other_action_rec = f.action.decode_record().unwrap();
        other_action_rec.intent = Some(warrant_object_id(&other_warrant, HashAlgorithm::Sha384));
        let other_action = SignedRecord::sign(&other_action_rec, &f.agent, profile).unwrap();
        let uctx = WarrantContext {
            device_key: other_device.public(),
            action: &other_action,
            ..f.uncached_context(&empty, &f.proposal)
        };
        let vctx = VerifiedWarrantContext {
            device_key: other_device.public(),
            action: &other_action,
            ..f.verified_context(&empty, &f.proposal)
        };
        let expected_wrong_del = enforce_warrant(&other_warrant, &uctx);
        assert_eq!(
            expected_wrong_del,
            Err(WarrantEnforcementError::DelegationRejected(
                DelegationError::BadSignature
            ))
        );
        assert_eq!(
            enforce_warrant_with_verified_delegation(&other_warrant, &vctx),
            expected_wrong_del
        );

        // 7. Wrong delegation Entry_ID
        let other_fixture = ProfiledFixture::new(
            profile,
            vec![b"src/change.rs".to_vec()],
            vec![b"src/change.rs".to_vec()],
        );
        let uctx = WarrantContext {
            delegation: &other_fixture.delegation,
            ..f.uncached_context(&empty, &f.proposal)
        };
        let vctx = VerifiedWarrantContext {
            delegation: &other_fixture.verified_delegation,
            ..f.verified_context(&empty, &f.proposal)
        };
        let expected_id_mismatch = enforce_warrant(&f.warrant, &uctx);
        assert_eq!(
            expected_id_mismatch,
            Err(WarrantEnforcementError::DelegationMismatch)
        );
        assert_eq!(
            enforce_warrant_with_verified_delegation(&f.warrant, &vctx),
            expected_id_mismatch
        );

        // 8. Uncovered action (path outside delegation scope `src/**`)
        let uncovered = ProfiledFixture::new(
            profile,
            vec![b"docs/secret.md".to_vec()],
            vec![b"docs/secret.md".to_vec()],
        );
        let expected_uncovered = enforce_warrant(
            &uncovered.warrant,
            &uncovered.uncached_context(&empty, &uncovered.proposal),
        );
        assert_eq!(
            expected_uncovered,
            Err(WarrantEnforcementError::DelegationRejected(
                DelegationError::NotCovered { reason: "paths" }
            ))
        );
        assert_eq!(
            enforce_warrant_with_verified_delegation(
                &uncovered.warrant,
                &uncovered.verified_context(&empty, &uncovered.proposal),
            ),
            expected_uncovered
        );
    }
}

#[test]
fn enforce_warrant_with_verified_delegation_avoids_reverification_on_500_paths() {
    let paths: Vec<Vec<u8>> = (0..500)
        .map(|i| format!("src/module_{:04}/file_{:06}.rs", i / 100, i).into_bytes())
        .collect();
    let state = WarrantUseState::default();
    let runs = 9;

    for profile in [Profile::Default, Profile::Strict] {
        let f = ProfiledFixture::new(profile, paths.clone(), paths.clone());
        let uctx = f.uncached_context(&state, &f.proposal);
        let vctx = f.verified_context(&state, &f.proposal);

        reset_enforcement_test_counters();
        for _ in 0..runs {
            assert_eq!(
                enforce_warrant(&f.warrant, &uctx),
                Ok(WarrantEnforcementResult::Admitted)
            );
        }
        let uncached = enforcement_test_counters();
        assert_eq!(
            uncached,
            EnforcementTestCounters {
                delegation_verifications: runs,
                agent_key_parses: runs,
                delegation_entry_id_hashes: runs,
            },
            "expected uncached enforce_warrant to verify delegation on every call for {profile:?}"
        );

        reset_enforcement_test_counters();
        for _ in 0..runs {
            assert_eq!(
                enforce_warrant_with_verified_delegation(&f.warrant, &vctx),
                Ok(WarrantEnforcementResult::Admitted)
            );
        }
        let cached = enforcement_test_counters();
        assert_eq!(
            cached,
            EnforcementTestCounters {
                delegation_verifications: 0,
                agent_key_parses: 0,
                delegation_entry_id_hashes: 0,
            },
            "expected VerifiedDelegation path to avoid delegation reverification, key parsing, and Entry_ID hashing for {profile:?}"
        );
    }
}
