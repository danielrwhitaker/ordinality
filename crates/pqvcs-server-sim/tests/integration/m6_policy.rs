//! M6-2.1 signed-policy distribution scenario checks.
//!
//! The reducer input is typed as already authenticated release facts, matching
//! the hosted adapter boundary. These tests exercise the service-side active-pin
//! comparison and the client-side chain decision without network, clock or
//! filesystem access.

use std::collections::BTreeSet;

use pqvcs_evidence_gate_adapter::hosted_policy::{
    evaluate_hosted_policy_response, HostedPolicyTrustedKeys, HOSTED_POLICY_ADAPTER_SCHEMA,
};
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::{
    HostedPolicyDecision, HostedPolicyRelease, Signable, SignedRecord, StoredRecord,
};
use pqvcs_server_hosted::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService, MutationReceipt,
    ScopedPolicyRelease,
};
use pqvcs_server_proofs::change_proof::{
    canonical_policy_digest, decode as decode_proof, encode as encode_proof, evaluate, PccValue,
    ProofVerdict, RecordKind, RefusalCode,
};
use pqvcs_server_sim_test_support::test_keys::{load_key_pair, TEST_ONLY_DEFAULT_PUBLISHER_KEY};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedPolicyPin, HostedRepositoryIdentity,
    HostedScope, LocalEnrollmentPin, RetentionTerms, SyncHealth, TransferChoices, TransferKind,
};
use pqvcs_wire::hosted_policy::{
    evaluate_policy_activation, AuthenticatedPolicyRelease, HostedPolicyExpected,
    HostedPolicyReleaseFacts, PolicyActivationDecision, PolicyActivationErrorKind,
    PolicyActivationPins,
};

const ADMIN: [u8; 16] = [10; 16];
const CLIENT_A: [u8; 16] = [11; 16];
const CLIENT_B: [u8; 16] = [12; 16];
const TRUSTED_PUBLISHER: [u8; 48] = [41; 48];

const POSITIVE_PROOF: &[u8] =
    include_bytes!("../../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");

fn digest(fill: u8) -> [u8; 48] {
    [fill; 48]
}

fn scope() -> HostedScope {
    let repository = HostedRepositoryIdentity::new(
        [2; 16],
        1,
        b"sha384".to_vec(),
        b"pqvcs-profile-strict-v1".to_vec(),
    )
    .unwrap();
    HostedScope::new(
        [1; 16],
        repository,
        [31; 16],
        [62; 16],
        b"refs/heads/main".to_vec(),
    )
    .unwrap()
}

fn preview_for(scope: &HostedScope, trusted_publisher: [u8; 48]) -> EnrollmentPreview {
    EnrollmentPreview::new(
        scope.clone(),
        trusted_publisher,
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::PolicyPublisher,
            HostedGrant::EvidenceWriter,
            HostedGrant::EvidenceReader,
            HostedGrant::Exporter,
        ]),
        TransferChoices::none()
            .with(TransferKind::PolicyDistribution)
            .with(TransferKind::EvidenceRetention),
        BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::PolicyReleases,
            EvidenceClass::AcceptedProofBytes,
        ]),
        RetentionTerms {
            retention_ms: 30_000,
            cancellation_export_ms: 5_000,
        },
        digest(42),
    )
    .unwrap()
}

fn preview(scope: &HostedScope) -> EnrollmentPreview {
    preview_for(scope, TRUSTED_PUBLISHER)
}

fn request(text: &str) -> HostedRequestId {
    HostedRequestId::new(text.as_bytes().to_vec()).unwrap()
}

fn signed_stored<T: Signable>(record: &T, key: &KeyPair) -> Vec<u8> {
    let signed = SignedRecord::sign(record, key, Profile::Default).unwrap();
    StoredRecord::from_signed(&signed).encode().unwrap()
}

fn decision_frame() -> Vec<u8> {
    let mut out = 3u32.to_be_bytes().to_vec();
    for item in [
        b"policy".as_slice(),
        b"allow".as_slice(),
        b"local".as_slice(),
    ] {
        out.extend_from_slice(&u32::try_from(item.len()).unwrap().to_be_bytes());
        out.extend_from_slice(item);
    }
    out
}

fn adapter_response(release: &[u8], decision: &[u8]) -> Vec<u8> {
    format!(
        "{{\"schema\":\"{HOSTED_POLICY_ADAPTER_SCHEMA}\",\"localAcceptance\":{{\"networkRequired\":false,\"retentionRequired\":false}},\"release\":{{\"storedRecordHex\":\"{}\"}},\"decision\":{{\"storedRecordHex\":\"{}\"}}}}",
        lowercase_hex(release),
        lowercase_hex(decision),
    )
    .into_bytes()
}

fn lowercase_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn publisher_grants() -> BTreeSet<HostedGrant> {
    BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::PolicyPublisher,
        HostedGrant::EvidenceWriter,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
    ])
}

fn reader_grants() -> BTreeSet<HostedGrant> {
    BTreeSet::from([HostedGrant::EnrolledReader, HostedGrant::EvidenceReader])
}

struct Fixture {
    service: HostedScopeService,
    scope: HostedScope,
    publisher: HostedCaller,
    client_a: HostedCaller,
    client_b: HostedCaller,
}

fn fixture() -> Fixture {
    let scope = scope();
    let mut service = HostedScopeService::new();
    let outcome = service
        .enroll(
            &request("policy-enroll"),
            preview(&scope),
            vec![
                (ADMIN, BTreeSet::from([HostedGrant::EnrolledReader])),
                (CLIENT_A, publisher_grants()),
                (CLIENT_B, reader_grants()),
            ],
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::Accepted(_)));
    Fixture {
        service,
        scope,
        publisher: HostedCaller::enrolled([1; 16], CLIENT_A),
        client_a: HostedCaller::enrolled([1; 16], CLIENT_A),
        client_b: HostedCaller::enrolled([1; 16], CLIENT_B),
    }
}

fn release(
    scope: &HostedScope,
    epoch: u64,
    fill: u8,
    predecessor: Option<[u8; 48]>,
) -> ScopedPolicyRelease {
    let policy_bytes = [b"policy-".as_slice(), &[fill]].concat();
    ScopedPolicyRelease {
        scope: scope.clone(),
        team_id: scope.team_id,
        repository: scope.repository.repository_id,
        branch_or_target: scope.target.clone(),
        policy_id: digest(40),
        epoch,
        version: epoch,
        digest: canonical_policy_digest(&policy_bytes),
        predecessor_policy_digest: predecessor,
        policy_bytes,
        signer_key_id: TRUSTED_PUBLISHER,
        bytes: [b"signed-release-".as_slice(), &[fill]].concat(),
    }
}

fn publish(
    fx: &mut Fixture,
    request_id: &str,
    release: ScopedPolicyRelease,
) -> HostOutcome<MutationReceipt> {
    fx.service
        .publish_policy(fx.publisher, &fx.scope, &request(request_id), release)
        .unwrap()
}

fn accept(outcome: HostOutcome<MutationReceipt>) -> MutationReceipt {
    match outcome {
        HostOutcome::Accepted(receipt) => receipt,
        other => panic!("expected accepted publication, got {}", other.token()),
    }
}

fn facts(release: &ScopedPolicyRelease) -> HostedPolicyReleaseFacts {
    HostedPolicyReleaseFacts {
        team_id: release.team_id.to_vec(),
        repository: release.repository.to_vec(),
        branch_or_target: release.branch_or_target.clone(),
        policy_id: release.policy_id.to_vec(),
        epoch: release.epoch,
        version: release.version,
        policy_digest: release.digest.to_vec(),
        predecessor_policy_digest: release
            .predecessor_policy_digest
            .map_or_else(Vec::new, |digest| digest.to_vec()),
        policy_bytes: release.policy_bytes.clone(),
    }
}

fn local_client(scope: &HostedScope) -> LocalEnrollmentPin {
    local_client_for(scope, TRUSTED_PUBLISHER)
}

fn local_client_for(scope: &HostedScope, trusted_publisher: [u8; 48]) -> LocalEnrollmentPin {
    let preview = preview_for(scope, trusted_publisher);
    let digest = preview.digest().unwrap();
    LocalEnrollmentPin::approve(preview, digest).unwrap()
}

fn activate(
    local: &mut LocalEnrollmentPin,
    release: &ScopedPolicyRelease,
) -> PolicyActivationDecision {
    let facts = facts(release);
    let decision = evaluate_policy_activation(
        &PolicyActivationPins {
            team_id: local.preview.scope.team_id,
            repository: local.preview.scope.repository.repository_id,
            branch_or_target: &local.preview.scope.target,
            trusted_policy_publisher: TRUSTED_PUBLISHER,
            active_policy: local.active_policy,
        },
        AuthenticatedPolicyRelease {
            signer_key_id: release.signer_key_id,
            facts: &facts,
        },
    )
    .unwrap();
    if let PolicyActivationDecision::Activate(pin) = decision {
        local.activate_policy(pin).unwrap();
    }
    decision
}

fn activation_error(
    local: &LocalEnrollmentPin,
    release: &ScopedPolicyRelease,
) -> PolicyActivationErrorKind {
    let facts = facts(release);
    evaluate_policy_activation(
        &PolicyActivationPins {
            team_id: local.preview.scope.team_id,
            repository: local.preview.scope.repository.repository_id,
            branch_or_target: &local.preview.scope.target,
            trusted_policy_publisher: TRUSTED_PUBLISHER,
            active_policy: local.active_policy,
        },
        AuthenticatedPolicyRelease {
            signer_key_id: release.signer_key_id,
            facts: &facts,
        },
    )
    .unwrap_err()
    .kind
}

fn active_release(fx: &Fixture) -> ScopedPolicyRelease {
    match fx.service.read_policy(fx.client_b, &fx.scope) {
        HostOutcome::Accepted(release) => release,
        other => panic!("expected active policy, got {}", other.token()),
    }
}

fn publish_genesis_and_update(fx: &mut Fixture) -> (ScopedPolicyRelease, ScopedPolicyRelease) {
    let p0 = release(&fx.scope, 0, 10, None);
    accept(publish(fx, "publish-p0", p0.clone()));
    let p1 = release(&fx.scope, 1, 11, Some(p0.digest));
    accept(publish(fx, "publish-p1", p1.clone()));
    (p0, p1)
}

#[test]
fn m6_policy_signed_publish_sync_import_activates_both_clients_through_adapter() {
    let scope = scope();
    let key = load_key_pair(TEST_ONLY_DEFAULT_PUBLISHER_KEY);
    let publisher_key_id = *key.key_id().as_bytes();
    let mut service = HostedScopeService::new();
    let enrolled = service
        .enroll(
            &request("adapter-flow-enroll"),
            preview_for(&scope, publisher_key_id),
            vec![
                (ADMIN, BTreeSet::from([HostedGrant::EnrolledReader])),
                (CLIENT_A, publisher_grants()),
                (CLIENT_B, reader_grants()),
            ],
        )
        .unwrap();
    assert!(matches!(enrolled, HostOutcome::Accepted(_)));
    let publisher = HostedCaller::enrolled(scope.team_id, CLIENT_A);
    let client_a = HostedCaller::enrolled(scope.team_id, CLIENT_A);
    let client_b = HostedCaller::enrolled(scope.team_id, CLIENT_B);
    let mut local_a = local_client_for(&scope, publisher_key_id);
    let mut local_b = local_client_for(&scope, publisher_key_id);

    let mut predecessor = None;
    for (epoch, fill) in [(0u64, 10u8), (1, 11)] {
        let policy_bytes = [b"adapter-policy-".as_slice(), &[fill]].concat();
        let policy_digest = canonical_policy_digest(&policy_bytes);
        let record = HostedPolicyRelease {
            team_id: scope.team_id.to_vec(),
            repository: scope.repository.repository_id.to_vec(),
            branch_or_target: scope.target.clone(),
            policy_id: digest(40).to_vec(),
            epoch,
            version: epoch,
            policy_digest: policy_digest.to_vec(),
            predecessor_policy_digest: predecessor
                .map_or_else(Vec::new, |value: [u8; 48]| value.to_vec()),
            policy_bytes: policy_bytes.clone(),
        };
        let release_bytes = signed_stored(&record, &key);
        let release = ScopedPolicyRelease {
            scope: scope.clone(),
            team_id: scope.team_id,
            repository: scope.repository.repository_id,
            branch_or_target: scope.target.clone(),
            policy_id: digest(40),
            epoch,
            version: epoch,
            digest: policy_digest,
            predecessor_policy_digest: predecessor,
            policy_bytes: policy_bytes.clone(),
            signer_key_id: publisher_key_id,
            bytes: release_bytes.clone(),
        };
        let published = service
            .publish_policy(
                publisher,
                &scope,
                &request(&format!("adapter-flow-publish-{epoch}")),
                release,
            )
            .unwrap();
        assert!(matches!(published, HostOutcome::Accepted(_)));

        // A sync/fetch at each epoch makes the newly active immutable release
        // available to both enrolled clients through the service boundary.
        let fetched_a = match service.read_policy(client_a, &scope) {
            HostOutcome::Accepted(value) => value,
            other => panic!("client A fetch failed: {}", other.token()),
        };
        let fetched_b = match service.read_policy(client_b, &scope) {
            HostOutcome::Accepted(value) => value,
            other => panic!("client B fetch failed: {}", other.token()),
        };
        assert_eq!(fetched_a.bytes, release_bytes);
        assert_eq!(fetched_a, fetched_b);

        let decision = HostedPolicyDecision {
            repository: scope.repository.repository_id.to_vec(),
            branch_or_target: scope.target.clone(),
            policy_id: digest(40).to_vec(),
            epoch,
            version: epoch,
            policy_digest: policy_digest.to_vec(),
            proposal_digest: digest(55).to_vec(),
            decision_frames: vec![decision_frame()],
        };
        let decision_bytes = signed_stored(&decision, &key);
        let response = adapter_response(&fetched_a.bytes, &decision_bytes);
        let mut imported_pins = Vec::new();
        for local in [&mut local_a, &mut local_b] {
            assert!(local.transfer_permitted(TransferKind::PolicyDistribution));
            let expected = HostedPolicyExpected {
                team_id: local.preview.scope.team_id,
                repository: local.preview.scope.repository.repository_id,
                branch_or_target: &local.preview.scope.target,
                policy_id: digest(40),
                epoch,
                version: epoch,
                policy_digest,
                proposal_digest: digest(55),
            };
            let imported = evaluate_hosted_policy_response(
                &response,
                HostedPolicyTrustedKeys {
                    release: &[key.public().clone()],
                    decision: &[key.public().clone()],
                },
                &expected,
            )
            .unwrap();
            assert_eq!(imported.release_record_bytes, fetched_a.bytes);
            assert_eq!(imported.release.team_id, scope.team_id);
            let activation = evaluate_policy_activation(
                &PolicyActivationPins {
                    team_id: local.preview.scope.team_id,
                    repository: local.preview.scope.repository.repository_id,
                    branch_or_target: &local.preview.scope.target,
                    trusted_policy_publisher: publisher_key_id,
                    active_policy: local.active_policy,
                },
                AuthenticatedPolicyRelease {
                    signer_key_id: publisher_key_id,
                    facts: &imported.release,
                },
            )
            .unwrap();
            match activation {
                PolicyActivationDecision::Activate(pin) => local.activate_policy(pin).unwrap(),
                PolicyActivationDecision::AlreadyActive(_) => {}
            }
            local.record_sync_health(SyncHealth::Synced);
            imported_pins.push(local.active_policy);
        }
        assert_eq!(imported_pins[0], imported_pins[1]);
        predecessor = Some(policy_digest);
    }
    assert_eq!(local_a.active_policy, local_b.active_policy);
    assert_eq!(local_a.last_sync, SyncHealth::Synced);
    assert_eq!(local_b.last_sync, SyncHealth::Synced);
}

#[test]
fn m6_policy_two_clients_converge_and_exact_retry_is_inert() {
    let mut fx = fixture();
    let (p0, p1) = publish_genesis_and_update(&mut fx);
    assert_eq!(fx.service.policy_release_count(&fx.scope), 2);
    assert_eq!(fx.service.policy_activation_count(&fx.scope), 2);

    let retry = publish(&mut fx, "publish-p1", p1.clone());
    assert!(matches!(retry, HostOutcome::InertRetry(_)));
    assert_eq!(fx.service.policy_release_count(&fx.scope), 2);
    assert_eq!(fx.service.policy_activation_count(&fx.scope), 2);

    let served_a = match fx.service.read_policy(fx.client_a, &fx.scope) {
        HostOutcome::Accepted(release) => release,
        other => panic!("client A must read policy, got {}", other.token()),
    };
    let served_b = active_release(&fx);
    assert_eq!(served_a, served_b);
    assert_eq!(served_a.digest, p1.digest);

    let mut local_a = local_client(&fx.scope);
    let mut local_b = local_client(&fx.scope);
    activate(&mut local_a, &p0);
    activate(&mut local_a, &p1);
    activate(&mut local_b, &p0);
    activate(&mut local_b, &p1);
    assert_eq!(local_a.active_policy, local_b.active_policy);
    assert_eq!(
        local_a.active_policy,
        Some(HostedPolicyPin {
            policy_id: digest(40),
            epoch: 1,
            digest: p1.digest,
        })
    );
    local_a.record_sync_health(SyncHealth::Synced);
    local_b.record_sync_health(SyncHealth::Unavailable);
    assert_eq!(local_a.active_policy, local_b.active_policy);
    assert_eq!(local_a.last_sync, SyncHealth::Synced);
    assert_eq!(local_b.last_sync, SyncHealth::Unavailable);

    assert!(matches!(
        evaluate(POSITIVE_PROOF),
        ProofVerdict::Accepted(_)
    ));
}

#[test]
fn m6_policy_rollback_fork_gap_and_bad_predecessor_do_not_move_pin() {
    let mut fx = fixture();
    let (p0, p1) = publish_genesis_and_update(&mut fx);
    let releases = fx.service.policy_release_count(&fx.scope);
    let activations = fx.service.policy_activation_count(&fx.scope);

    assert_eq!(
        publish(&mut fx, "stale-p0-new-request", p0.clone()),
        HostOutcome::Conflict
    );
    let fork = release(&fx.scope, 1, 30, Some(p0.digest));
    assert_eq!(
        publish(&mut fx, "fork-p1", fork.clone()),
        HostOutcome::Conflict
    );
    let wrong_predecessor = release(&fx.scope, 2, 31, Some(digest(99)));
    assert_eq!(
        publish(&mut fx, "wrong-predecessor", wrong_predecessor.clone()),
        HostOutcome::Conflict
    );
    let gap = release(&fx.scope, 3, 32, Some(digest(98)));
    assert_eq!(
        publish(&mut fx, "chain-gap", gap.clone()),
        HostOutcome::Conflict
    );
    let mut wrong_identity = release(&fx.scope, 2, 33, Some(p1.digest));
    wrong_identity.policy_id = digest(43);
    assert_eq!(
        publish(&mut fx, "wrong-policy-identity", wrong_identity.clone()),
        HostOutcome::Conflict
    );

    assert_eq!(fx.service.policy_release_count(&fx.scope), releases);
    assert_eq!(fx.service.policy_activation_count(&fx.scope), activations);
    assert_eq!(active_release(&fx).digest, p1.digest);
    assert_eq!(
        fx.service.active_policy_pin(&fx.scope),
        Some(HostedPolicyPin {
            policy_id: digest(40),
            epoch: 1,
            digest: p1.digest,
        })
    );

    let mut local = local_client(&fx.scope);
    activate(&mut local, &p0);
    activate(&mut local, &p1);
    assert_eq!(
        activation_error(&local, &p0),
        PolicyActivationErrorKind::PolicyRollback
    );
    assert_eq!(
        activation_error(&local, &fork),
        PolicyActivationErrorKind::SameEpochDivergence
    );
    assert_eq!(
        activation_error(&local, &wrong_predecessor),
        PolicyActivationErrorKind::PredecessorMismatch
    );
    assert_eq!(
        activation_error(&local, &gap),
        PolicyActivationErrorKind::ChainGap
    );
    assert_eq!(
        activation_error(&local, &wrong_identity),
        PolicyActivationErrorKind::ReleaseBindingMismatch
    );
    assert_eq!(
        local.active_policy,
        Some(HostedPolicyPin {
            policy_id: digest(40),
            epoch: 1,
            digest: p1.digest,
        })
    );
}

#[test]
fn m6_policy_epoch_race_loser_conflicts_and_higher_epoch_restore_converges() {
    let mut fx = fixture();
    let p0 = release(&fx.scope, 0, 10, None);
    accept(publish(&mut fx, "race-p0", p0.clone()));
    let p1 = release(&fx.scope, 1, 11, Some(p0.digest));
    accept(publish(&mut fx, "race-winner-p1", p1.clone()));

    let count = fx.service.policy_release_count(&fx.scope);
    let loser = fx
        .service
        .publish_policy_with_report(
            fx.publisher,
            &fx.scope,
            &request("race-loser-p1"),
            p1.clone(),
        )
        .unwrap();
    assert_eq!(loser.outcome, HostOutcome::Conflict);
    let advice = loser.conflict.expect("conflict advice");
    assert_eq!(
        advice.current_pin,
        Some(HostedPolicyPin {
            policy_id: digest(40),
            epoch: 1,
            digest: p1.digest,
        })
    );
    assert_eq!(
        advice.next_action,
        pqvcs_server_hosted::hosted_scope::POLICY_CONFLICT_NEXT_ACTION
    );
    assert_eq!(fx.service.policy_release_count(&fx.scope), count);
    assert_eq!(active_release(&fx).digest, p1.digest);

    let p2 = release(&fx.scope, 2, 12, Some(p1.digest));
    accept(publish(&mut fx, "publish-p2", p2.clone()));
    let p3 = release(&fx.scope, 3, 11, Some(p2.digest));
    assert_eq!(p3.digest, p1.digest, "epoch 3 restores the epoch-1 rules");
    accept(publish(&mut fx, "publish-p3-restore", p3.clone()));
    assert_eq!(
        fx.service.active_policy_pin(&fx.scope),
        Some(HostedPolicyPin {
            policy_id: digest(40),
            epoch: 3,
            digest: p1.digest,
        })
    );
    assert_eq!(fx.service.policy_release_count(&fx.scope), 4);
    let activations = fx.service.policy_activation_count(&fx.scope);
    assert!(matches!(
        publish(&mut fx, "publish-p2", p2.clone()),
        HostOutcome::InertRetry(_)
    ));
    assert_eq!(
        publish(&mut fx, "replay-p1-after-p3", p1.clone()),
        HostOutcome::Conflict
    );
    assert_eq!(
        publish(&mut fx, "replay-p2-after-p3", p2.clone()),
        HostOutcome::Conflict
    );
    assert_eq!(fx.service.policy_activation_count(&fx.scope), activations);
    assert_eq!(
        fx.service.active_policy_pin(&fx.scope),
        Some(HostedPolicyPin {
            policy_id: digest(40),
            epoch: 3,
            digest: p1.digest,
        })
    );

    let mut local = local_client(&fx.scope);
    for item in [&p0, &p1, &p2, &p3] {
        activate(&mut local, item);
    }
    assert_eq!(
        local.active_policy,
        Some(HostedPolicyPin {
            policy_id: digest(40),
            epoch: 3,
            digest: p1.digest,
        })
    );
}

#[test]
fn m6_policy_wrong_signer_is_denied_before_storage_or_activation() {
    let mut fx = fixture();
    let p0 = release(&fx.scope, 0, 10, None);
    accept(publish(&mut fx, "publish-p0", p0.clone()));
    let mutations = fx.service.mutation_count(&fx.scope);
    let releases = fx.service.policy_release_count(&fx.scope);

    let mut wrong = release(&fx.scope, 1, 60, Some(p0.digest));
    wrong.signer_key_id = digest(99);
    assert_eq!(
        publish(&mut fx, "wrong-signer", wrong.clone()),
        HostOutcome::DenyScope
    );
    assert_eq!(fx.service.mutation_count(&fx.scope), mutations);
    assert_eq!(fx.service.policy_release_count(&fx.scope), releases);
    assert_eq!(fx.service.policy_activation_count(&fx.scope), 1);
    assert_eq!(active_release(&fx).digest, p0.digest);

    let mut local = local_client(&fx.scope);
    activate(&mut local, &p0);
    assert_eq!(
        activation_error(&local, &wrong),
        PolicyActivationErrorKind::WrongSigner
    );

    let mut wrong_target = release(&fx.scope, 1, 61, Some(p0.digest));
    wrong_target.branch_or_target = b"refs/heads/other".to_vec();
    assert_eq!(
        publish(&mut fx, "wrong-target", wrong_target.clone()),
        HostOutcome::DenyScope
    );
    assert_eq!(fx.service.policy_release_count(&fx.scope), releases);
    assert_eq!(
        activation_error(&local, &wrong_target),
        PolicyActivationErrorKind::ReleaseBindingMismatch
    );
    assert_eq!(
        local.active_policy,
        Some(HostedPolicyPin {
            policy_id: digest(40),
            epoch: 0,
            digest: p0.digest,
        })
    );
}

#[test]
fn m6_policy_offline_import_converges_without_marking_stale_sync_current() {
    let mut fx = fixture();
    let (p0, p1) = publish_genesis_and_update(&mut fx);

    let mut imported_a = local_client(&fx.scope);
    let mut imported_b = local_client(&fx.scope);
    for local in [&mut imported_a, &mut imported_b] {
        activate(local, &p0);
        local.record_sync_health(SyncHealth::Unavailable);
        activate(local, &p1);
    }

    assert_eq!(imported_a.active_policy, imported_b.active_policy);
    assert_eq!(
        imported_a.active_policy,
        Some(HostedPolicyPin {
            policy_id: digest(40),
            epoch: 1,
            digest: p1.digest,
        })
    );
    assert_eq!(imported_a.last_sync, SyncHealth::Unavailable);
    assert_eq!(imported_b.last_sync, SyncHealth::Unavailable);
    assert_eq!(active_release(&fx).digest, p1.digest);

    assert!(matches!(
        evaluate(POSITIVE_PROOF),
        ProofVerdict::Accepted(_)
    ));
}

#[test]
fn m6_policy_mid_run_epoch_change_refuses_stale_warrant_without_transfer() {
    assert!(matches!(
        evaluate(POSITIVE_PROOF),
        ProofVerdict::Accepted(_)
    ));

    let mut envelope = decode_proof(POSITIVE_PROOF).expect("positive proof decodes");
    let policy = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Policy)
        .expect("policy record");
    let epoch = policy
        .fields
        .iter_mut()
        .find(|field| field.id == 2)
        .expect("policy epoch field");
    let PccValue::Uint(original_epoch) = epoch.value else {
        panic!("policy epoch must be an integer");
    };
    epoch.value = PccValue::Uint(original_epoch + 1);
    let stale_after_epoch_race = encode_proof(&envelope).expect("mutated proof re-encodes");

    match evaluate(&stale_after_epoch_race) {
        ProofVerdict::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::AcwPolicyMismatch);
            assert_eq!(refusal.code.as_str(), "ERR_ACW_POLICY_MISMATCH");
        }
        other => panic!("stale epoch-zero warrant must be refused, got {other:?}"),
    }
}
