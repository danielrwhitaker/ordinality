use super::*;

fn frame(rule: &[u8], decision: &[u8], reason: &[u8]) -> Vec<u8> {
    let mut out = 3u32.to_be_bytes().to_vec();
    for item in [rule, decision, reason] {
        out.extend_from_slice(&u32::try_from(item.len()).unwrap().to_be_bytes());
        out.extend_from_slice(item);
    }
    out
}

fn fixture() -> (
    HostedPolicyExpected<'static>,
    HostedPolicyReleaseFacts,
    HostedPolicyDecisionFacts,
) {
    let policy_bytes = b"portable policy bytes".to_vec();
    let digest = canonical_policy_digest(&policy_bytes);
    let expected = HostedPolicyExpected {
        team_id: [1; 16],
        repository: [7; 16],
        branch_or_target: b"refs/heads/main",
        policy_id: [8; 48],
        epoch: 1,
        version: 3,
        policy_digest: digest,
        proposal_digest: [5; 48],
    };
    let release = HostedPolicyReleaseFacts {
        team_id: vec![1; 16],
        repository: vec![7; 16],
        branch_or_target: b"refs/heads/main".to_vec(),
        policy_id: vec![8; 48],
        epoch: 1,
        version: 3,
        policy_digest: digest.to_vec(),
        predecessor_policy_digest: vec![6; 48],
        policy_bytes,
    };
    let decision = HostedPolicyDecisionFacts {
        repository: vec![7; 16],
        branch_or_target: b"refs/heads/main".to_vec(),
        policy_id: vec![8; 48],
        epoch: 1,
        version: 3,
        policy_digest: digest.to_vec(),
        proposal_digest: vec![5; 48],
        decision_frames: vec![frame(b"path-scope", b"allow", b"within scope")],
    };
    (expected, release, decision)
}

#[test]
fn positive_boundary_is_locally_complete() {
    let (expected, release, decision) = fixture();
    let accepted =
        evaluate_hosted_policy_boundary(&expected, &release, &decision, false, false).unwrap();
    assert_eq!(accepted.decision_frame_count, 1);
    assert!(!accepted.network_required());
    assert!(!accepted.retention_service_required());
}

#[test]
fn epoch_zero_version_zero_boundary_is_accepted() {
    let (mut expected, mut release, mut decision) = fixture();
    expected.epoch = 0;
    expected.version = 0;
    release.epoch = 0;
    release.version = 0;
    release.predecessor_policy_digest.clear();
    decision.epoch = 0;
    decision.version = 0;
    assert!(evaluate_hosted_policy_boundary(&expected, &release, &decision, false, false).is_ok());
}

#[test]
fn digest_and_binding_mutants_are_refused() {
    let (expected, release, decision) = fixture();
    let mut bad_release = release.clone();
    bad_release.policy_digest[0] ^= 1;
    assert_eq!(
        evaluate_hosted_policy_boundary(&expected, &bad_release, &decision, false, false)
            .unwrap_err()
            .kind,
        HostedPolicyErrorKind::PolicyDigestMismatch
    );

    let mut bad_decision = decision.clone();
    bad_decision.epoch = 2;
    assert_eq!(
        evaluate_hosted_policy_boundary(&expected, &release, &bad_decision, false, false)
            .unwrap_err()
            .kind,
        HostedPolicyErrorKind::DecisionBindingMismatch
    );
}

#[test]
fn network_or_retention_requirement_is_refused() {
    let (expected, release, decision) = fixture();
    assert_eq!(
        evaluate_hosted_policy_boundary(&expected, &release, &decision, true, false)
            .unwrap_err()
            .kind,
        HostedPolicyErrorKind::NetworkRequired
    );
    assert_eq!(
        evaluate_hosted_policy_boundary(&expected, &release, &decision, false, true)
            .unwrap_err()
            .kind,
        HostedPolicyErrorKind::RetentionRequired
    );
}

#[test]
fn malformed_frame_shape_is_refused() {
    assert!(validate_decision_frame(&[]).is_err());
    assert!(validate_decision_frame(&2u32.to_be_bytes()).is_err());
    let mut trailing = frame(b"rule", b"allow", b"reason");
    trailing.push(0);
    assert!(validate_decision_frame(&trailing).is_err());

    let (expected, release, mut decision) = fixture();
    let repeated = decision.decision_frames[0].clone();
    decision.decision_frames.push(repeated);
    assert_eq!(
        evaluate_hosted_policy_boundary(&expected, &release, &decision, false, false)
            .unwrap_err()
            .kind,
        HostedPolicyErrorKind::DecisionFrameMalformed
    );

    decision.decision_frames = vec![
        frame(b"automated-actor-warrant", b"allow", b"warrant present"),
        frame(b"path-scope", b"allow", b"within scope"),
    ];
    assert_eq!(
        evaluate_hosted_policy_boundary(&expected, &release, &decision, false, false)
            .unwrap_err()
            .kind,
        HostedPolicyErrorKind::DecisionFrameMalformed
    );
}
fn strict_typed_pk() -> Vec<u8> {
    let mut out = Vec::new();
    crate::rec_codec::put_b(&mut out, b"ML-DSA-87").unwrap();
    crate::rec_codec::put_b(&mut out, &vec![1; 2_592]).unwrap();
    out
}

fn canonical_policy(with_grant: bool) -> Vec<u8> {
    let mut rules = vec![Rule::Merge {
        pattern: b"**".to_vec(),
        mode: 1,
    }];
    if with_grant {
        rules.insert(
            0,
            Rule::Grant {
                purpose: 1,
                account: [30; 16],
                pattern: b"src/**".to_vec(),
                effect: 1,
            },
        );
    }
    Policy {
        domain: [1; 16],
        repo: None,
        epoch: 0,
        previous: Vec::new(),
        proposer_account: [10; 16],
        proposer_key: [17; 48],
        update_threshold: 1,
        voters: vec![crate::policy::Voter {
            account: [20; 16],
            typed_pk: strict_typed_pk(),
            role: 1,
        }],
        e5_human: 1,
        e5_agent: 2,
        wait_enabled: false,
        max_requests: 8,
        request_lifetime_ms: 3_600_000,
        rules,
    }
    .encode()
    .unwrap()
}

#[test]
fn policy_rule_delta_preview_reports_added_removed_and_unchanged_rules() {
    let before = canonical_policy(false);
    let after = canonical_policy(true);
    let preview = policy_rule_delta_preview(Some(&before), &after).unwrap();
    assert!(preview.starts_with("rules added=[grant"));
    assert!(preview.contains("pattern=\"src/**\""));
    assert!(preview.ends_with("removed=[]"));
    assert_eq!(
        policy_rule_delta_preview(Some(&after), &after),
        Some("rules unchanged".to_owned())
    );
    assert!(policy_rule_delta_preview(Some(b"not a policy"), &after).is_none());
}

fn activation_fixture(epoch: u64, fill: u8, predecessor: &[u8]) -> HostedPolicyReleaseFacts {
    let policy_bytes = vec![fill; 32];
    HostedPolicyReleaseFacts {
        team_id: vec![1; 16],
        repository: vec![2; 16],
        branch_or_target: b"refs/heads/main".to_vec(),
        policy_id: vec![8; 48],
        epoch,
        version: epoch,
        policy_digest: canonical_policy_digest(&policy_bytes).to_vec(),
        predecessor_policy_digest: predecessor.to_vec(),
        policy_bytes,
    }
}

fn activation_pins(active: Option<HostedPolicyPin>) -> PolicyActivationPins<'static> {
    PolicyActivationPins {
        team_id: [1; 16],
        repository: [2; 16],
        branch_or_target: b"refs/heads/main",
        trusted_policy_publisher: [4; 48],
        active_policy: active,
    }
}

fn authenticated(facts: &HostedPolicyReleaseFacts) -> AuthenticatedPolicyRelease<'_> {
    AuthenticatedPolicyRelease {
        signer_key_id: [4; 48],
        facts,
    }
}

#[test]
fn policy_activation_accepts_genesis_and_next_predecessor() {
    let genesis = activation_fixture(0, 10, &[]);
    let decision = evaluate_policy_activation(&activation_pins(None), authenticated(&genesis))
        .expect("genesis activation");
    let PolicyActivationDecision::Activate(active) = decision else {
        panic!("genesis must activate");
    };
    assert_eq!(active.epoch, 0);

    let next = activation_fixture(1, 11, &active.digest);
    let decision = evaluate_policy_activation(&activation_pins(Some(active)), authenticated(&next))
        .expect("next activation");
    assert!(matches!(decision, PolicyActivationDecision::Activate(_)));
}

#[test]
fn policy_activation_rejects_rollback_fork_gap_and_wrong_signer() {
    let genesis = activation_fixture(0, 10, &[]);
    let PolicyActivationDecision::Activate(active) =
        evaluate_policy_activation(&activation_pins(None), authenticated(&genesis)).unwrap()
    else {
        panic!("genesis must activate");
    };
    let next = activation_fixture(1, 11, &active.digest);
    let PolicyActivationDecision::Activate(current) =
        evaluate_policy_activation(&activation_pins(Some(active)), authenticated(&next)).unwrap()
    else {
        panic!("next must activate");
    };

    assert_eq!(
        evaluate_policy_activation(&activation_pins(Some(current)), authenticated(&genesis))
            .unwrap_err()
            .kind,
        PolicyActivationErrorKind::PolicyRollback
    );

    let fork = activation_fixture(1, 12, &active.digest);
    assert_eq!(
        evaluate_policy_activation(&activation_pins(Some(current)), authenticated(&fork))
            .unwrap_err()
            .kind,
        PolicyActivationErrorKind::SameEpochDivergence
    );

    let gap = activation_fixture(3, 13, &current.digest);
    assert_eq!(
        evaluate_policy_activation(&activation_pins(Some(current)), authenticated(&gap))
            .unwrap_err()
            .kind,
        PolicyActivationErrorKind::ChainGap
    );

    let mut wrong = authenticated(&next);
    wrong.signer_key_id = [9; 48];
    assert_eq!(
        evaluate_policy_activation(&activation_pins(Some(active)), wrong)
            .unwrap_err()
            .kind,
        PolicyActivationErrorKind::WrongSigner
    );
}

#[test]
fn policy_activation_identical_pin_is_inert_and_bad_predecessor_is_refused() {
    let genesis = activation_fixture(0, 10, &[]);
    let PolicyActivationDecision::Activate(active) =
        evaluate_policy_activation(&activation_pins(None), authenticated(&genesis)).unwrap()
    else {
        panic!("genesis must activate");
    };
    assert_eq!(
        evaluate_policy_activation(&activation_pins(Some(active)), authenticated(&genesis))
            .unwrap(),
        PolicyActivationDecision::AlreadyActive(active)
    );

    let bad = activation_fixture(1, 11, &[7; 48]);
    assert_eq!(
        evaluate_policy_activation(&activation_pins(Some(active)), authenticated(&bad))
            .unwrap_err()
            .kind,
        PolicyActivationErrorKind::PredecessorMismatch
    );
}

#[test]
fn policy_activation_handles_u64_max_active_epoch_without_saturation() {
    let max_release = activation_fixture(u64::MAX, 20, &[1; 48]);
    let active = HostedPolicyPin {
        policy_id: [8; 48],
        epoch: u64::MAX,
        digest: canonical_policy_digest(&max_release.policy_bytes),
    };
    assert_eq!(
        evaluate_policy_activation(&activation_pins(Some(active)), authenticated(&max_release),)
            .unwrap(),
        PolicyActivationDecision::AlreadyActive(active)
    );
    let fork = activation_fixture(u64::MAX, 21, &active.digest);
    assert_eq!(
        evaluate_policy_activation(&activation_pins(Some(active)), authenticated(&fork))
            .unwrap_err()
            .kind,
        PolicyActivationErrorKind::SameEpochDivergence
    );
}

#[test]
fn canonical_policy_activation_accepts_valid_and_refuses_undecodable_bytes() {
    let mut valid = activation_fixture(0, 0, &[]);
    valid.policy_bytes = canonical_policy(true);
    valid.policy_digest = canonical_policy_digest(&valid.policy_bytes).to_vec();
    assert!(matches!(
        evaluate_canonical_policy_activation(&activation_pins(None), authenticated(&valid)),
        Ok(PolicyActivationDecision::Activate(_))
    ));

    let invalid = activation_fixture(0, 10, &[]);
    let error =
        evaluate_canonical_policy_activation(&activation_pins(None), authenticated(&invalid))
            .unwrap_err();
    assert_eq!(error.kind, PolicyActivationErrorKind::MalformedInput);
    assert_eq!(error.position, "canonical policy bytes");
}
