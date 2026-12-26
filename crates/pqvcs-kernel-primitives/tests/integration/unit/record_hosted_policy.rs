use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::hosted_policy::{HostedPolicyDecision, HostedPolicyRelease};
use pqvcs_kernel_primitives::record::Payload;

fn release() -> HostedPolicyRelease {
    HostedPolicyRelease {
        team_id: vec![1; 16],
        repository: vec![7; 16],
        branch_or_target: b"refs/heads/main".to_vec(),
        policy_id: vec![8; 48],
        epoch: 1,
        version: 3,
        policy_digest: vec![9; 48],
        predecessor_policy_digest: vec![6; 48],
        policy_bytes: b"policy".to_vec(),
    }
}

fn frame(rule: &[u8], decision: &[u8], reason: &[u8]) -> Vec<u8> {
    let mut out = 3u32.to_be_bytes().to_vec();
    for item in [rule, decision, reason] {
        out.extend_from_slice(&u32::try_from(item.len()).unwrap().to_be_bytes());
        out.extend_from_slice(item);
    }
    out
}

fn decision() -> HostedPolicyDecision {
    HostedPolicyDecision {
        repository: vec![7; 16],
        branch_or_target: b"refs/heads/main".to_vec(),
        policy_id: vec![8; 48],
        epoch: 1,
        version: 3,
        policy_digest: vec![9; 48],
        proposal_digest: vec![5; 48],
        decision_frames: vec![frame(b"path-scope", b"allow", b"within scope")],
    }
}

#[test]
fn release_and_decision_round_trip() {
    {
        let (release, decision) = (release(), decision());
        let encoded = Payload {
            header: pqvcs_kernel_primitives::record::SignedHeader {
                profile: pqvcs_kernel_primitives::crypto::Profile::Default,
                alg: pqvcs_kernel_primitives::crypto::default_composite_algorithm(),
                component_key_ids: vec![
                    pqvcs_kernel_primitives::crypto::KeyId::from_slice(&[1; 48]).unwrap(),
                    pqvcs_kernel_primitives::crypto::KeyId::from_slice(&[2; 48]).unwrap(),
                ],
            },
            record: release.clone(),
        }
        .encode()
        .unwrap();
        let decoded = Payload::<HostedPolicyRelease>::decode(&encoded).unwrap();
        assert_eq!(decoded.record, release);

        let encoded = Payload {
            header: pqvcs_kernel_primitives::record::SignedHeader {
                profile: pqvcs_kernel_primitives::crypto::Profile::Default,
                alg: pqvcs_kernel_primitives::crypto::default_composite_algorithm(),
                component_key_ids: vec![
                    pqvcs_kernel_primitives::crypto::KeyId::from_slice(&[1; 48]).unwrap(),
                    pqvcs_kernel_primitives::crypto::KeyId::from_slice(&[2; 48]).unwrap(),
                ],
            },
            record: decision.clone(),
        }
        .encode()
        .unwrap();
        let decoded = Payload::<HostedPolicyDecision>::decode(&encoded).unwrap();
        assert_eq!(decoded.record, decision);
    }
}

#[test]
fn epoch_zero_version_zero_release_round_trips() {
    let mut genesis = release();
    genesis.epoch = 0;
    genesis.version = 0;
    genesis.predecessor_policy_digest.clear();
    let encoded = Payload {
        header: pqvcs_kernel_primitives::record::SignedHeader {
            profile: pqvcs_kernel_primitives::crypto::Profile::Default,
            alg: pqvcs_kernel_primitives::crypto::default_composite_algorithm(),
            component_key_ids: vec![
                pqvcs_kernel_primitives::crypto::KeyId::from_slice(&[1; 48]).unwrap(),
                pqvcs_kernel_primitives::crypto::KeyId::from_slice(&[2; 48]).unwrap(),
            ],
        },
        record: genesis.clone(),
    }
    .encode()
    .unwrap();
    let decoded = Payload::<HostedPolicyRelease>::decode(&encoded).unwrap();
    assert_eq!(decoded.record, genesis);
}

#[test]
fn malformed_release_is_refused() {
    let mut bad = release();
    bad.policy_bytes.clear();
    assert!(Payload {
        header: pqvcs_kernel_primitives::record::SignedHeader {
            profile: pqvcs_kernel_primitives::crypto::Profile::Default,
            alg: pqvcs_kernel_primitives::crypto::default_composite_algorithm(),
            component_key_ids: vec![
                pqvcs_kernel_primitives::crypto::KeyId::from_slice(&[1; 48]).unwrap(),
                pqvcs_kernel_primitives::crypto::KeyId::from_slice(&[2; 48]).unwrap(),
            ],
        },
        record: bad,
    }
    .encode()
    .is_err());

    let mut bad = release();
    bad.epoch = 0;
    assert!(Payload {
        header: pqvcs_kernel_primitives::record::SignedHeader {
            profile: pqvcs_kernel_primitives::crypto::Profile::Default,
            alg: pqvcs_kernel_primitives::crypto::default_composite_algorithm(),
            component_key_ids: vec![
                pqvcs_kernel_primitives::crypto::KeyId::from_slice(&[1; 48]).unwrap(),
                pqvcs_kernel_primitives::crypto::KeyId::from_slice(&[2; 48]).unwrap(),
            ],
        },
        record: bad,
    }
    .encode()
    .is_err());
}

#[test]
fn noncanonical_decision_frame_order_is_refused() {
    let mut bad = decision();
    let repeated = bad.decision_frames[0].clone();
    bad.decision_frames.push(repeated);
    assert!(Payload {
        header: pqvcs_kernel_primitives::record::SignedHeader {
            profile: pqvcs_kernel_primitives::crypto::Profile::Default,
            alg: pqvcs_kernel_primitives::crypto::default_composite_algorithm(),
            component_key_ids: vec![
                pqvcs_kernel_primitives::crypto::KeyId::from_slice(&[1; 48]).unwrap(),
                pqvcs_kernel_primitives::crypto::KeyId::from_slice(&[2; 48]).unwrap(),
            ],
        },
        record: bad,
    }
    .encode()
    .is_err());

    let mut bad = decision();
    bad.decision_frames = vec![
        frame(b"automated-actor-warrant", b"allow", b"warrant present"),
        frame(b"path-scope", b"allow", b"within scope"),
    ];
    assert!(Payload {
        header: pqvcs_kernel_primitives::record::SignedHeader {
            profile: pqvcs_kernel_primitives::crypto::Profile::Default,
            alg: pqvcs_kernel_primitives::crypto::default_composite_algorithm(),
            component_key_ids: vec![
                pqvcs_kernel_primitives::crypto::KeyId::from_slice(&[1; 48]).unwrap(),
                pqvcs_kernel_primitives::crypto::KeyId::from_slice(&[2; 48]).unwrap(),
            ],
        },
        record: bad,
    }
    .encode()
    .is_err());
}
