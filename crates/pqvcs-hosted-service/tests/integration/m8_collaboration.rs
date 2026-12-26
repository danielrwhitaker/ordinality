//! M8-2.4 two-client policy and exception-review persistence integration tests.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::{AuthenticatedClient, HostedScope as WireScope};
use pqvcs_hosted_service::payload;
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::{
    HostedPolicyRelease, PublicKeyFile, SignedRecord, StoredRecord,
};
use pqvcs_server_foundation::rec_codec::Reader;
use pqvcs_server_proofs::change_proof::{
    canonical_policy_digest, decode as proof_decode, encode as proof_encode, evaluate,
    publication_digest, sha384, PccValue, ProofVerdict, RecordKind,
};
use pqvcs_wire::hosted_enrollment::{HostedPolicyPin, HostedScope};
use pqvcs_wire::hosted_policy::{
    evaluate_policy_activation, AuthenticatedPolicyRelease, HostedPolicyReleaseFacts,
    PolicyActivationDecision, PolicyActivationPins,
};

use crate::support::control_plane_harness::{
    client, enroll, exchange, scope_for_proof, start, wire, Server,
};
use crate::support::real_proof;

fn tempdir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("m8-control-{name}-{}-{nanos}", std::process::id()))
}
fn release(
    key: &KeyPair,
    scope: &HostedScope,
    policy_id: [u8; 48],
    epoch: u64,
    version: u64,
    policy_bytes: Vec<u8>,
    predecessor: Option<[u8; 48]>,
) -> (Vec<u8>, Vec<u8>, [u8; 48]) {
    let digest = canonical_policy_digest(&policy_bytes);
    let record = HostedPolicyRelease {
        team_id: scope.team_id.to_vec(),
        repository: scope.repository.repository_id.to_vec(),
        branch_or_target: scope.target.clone(),
        policy_id: policy_id.to_vec(),
        epoch,
        version,
        policy_digest: digest.to_vec(),
        predecessor_policy_digest: predecessor.map_or_else(Vec::new, |x| x.to_vec()),
        policy_bytes,
    };
    let signed = SignedRecord::sign(&record, key, Profile::Strict).unwrap();
    let bytes = StoredRecord::from_signed(&signed).encode().unwrap();
    let key_file = PublicKeyFile {
        key: key.public().clone(),
    }
    .encode()
    .unwrap();
    (key_file, bytes, digest)
}
fn replacement_proof_with_fill(proof_bytes: &[u8], fill: u8) -> Vec<u8> {
    let mut envelope = proof_decode(proof_bytes).unwrap();
    let publication = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Publication)
        .unwrap();
    for field in &mut publication.fields {
        if field.id == 4 {
            field.value = PccValue::Bytes([fill; 32].to_vec());
        }
    }
    let digest = publication_digest(publication).unwrap();
    for field in &mut publication.fields {
        if field.id == 14 {
            field.value = PccValue::Bytes(digest.to_vec());
        }
    }
    let bytes = proof_encode(&envelope).unwrap();
    assert!(matches!(evaluate(&bytes), ProofVerdict::Accepted(_)));
    bytes
}
fn ingest_subject(bytes: &[u8]) -> ([u8; 16], u64, Vec<[u8; 16]>) {
    let (_, subject, duplicates, superseded) = payload::ingest_result(bytes).unwrap();
    (subject, duplicates, superseded)
}
type AuditRow = (u64, Vec<u8>, Option<Vec<u8>>, String, String);

struct Item {
    kind: String,
    basis: String,
    state: String,
    assignee: Option<Vec<u8>>,
    revision: u64,
    duplicates: u64,
    first_received_ms: u64,
    superseded_by: Option<Vec<u8>>,
    audit: Vec<AuditRow>,
    policy_id: Vec<u8>,
    policy_epoch: u64,
    policy_version: u64,
    proof_digest: Option<Vec<u8>>,
    report_digest: Option<Vec<u8>>,
    next_action: Vec<u8>,
    first_exception: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    intake_attempt_id: Vec<u8>,
    supersedes: Vec<Vec<u8>>,
}
fn rbtest(r: &mut Reader<'_>) -> Vec<u8> {
    r.b().unwrap().bytes.to_vec()
}
fn opttest(r: &mut Reader<'_>) -> Option<Vec<u8>> {
    match r.u64().unwrap() {
        0 => None,
        1 => Some(rbtest(r)),
        _ => panic!("bad option"),
    }
}
fn parse_item(bytes: &[u8]) -> Item {
    let mut r = Reader::new(bytes);
    let _subject = rbtest(&mut r);
    let kind = String::from_utf8(rbtest(&mut r)).unwrap();
    let _outcome = rbtest(&mut r);
    let basis = String::from_utf8(rbtest(&mut r)).unwrap();
    let state = String::from_utf8(rbtest(&mut r)).unwrap();
    let _run = rbtest(&mut r);
    let _target = rbtest(&mut r);
    let _policy = rbtest(&mut r);
    let assignee = opttest(&mut r);
    let revision = r.u64().unwrap();
    let duplicates = r.u64().unwrap();
    let first_received_ms = r.u64().unwrap();
    let superseded_by = opttest(&mut r);
    let count = r.n().unwrap();
    let mut audit = Vec::new();
    for _ in 0..count {
        let rev = r.u64().unwrap();
        let actor = rbtest(&mut r);
        let assignee = opttest(&mut r);
        let op = String::from_utf8(rbtest(&mut r)).unwrap();
        let result = String::from_utf8(rbtest(&mut r)).unwrap();
        let _time = r.u64().unwrap();
        audit.push((rev, actor, assignee, op, result));
    }
    let policy_id = rbtest(&mut r);
    let policy_epoch = r.u64().unwrap();
    let policy_version = r.u64().unwrap();
    let proof_digest = opttest(&mut r);
    let report_digest = opttest(&mut r);
    let next_action = rbtest(&mut r);
    let first_exception = match r.u64().unwrap() {
        0 => None,
        1 => Some((rbtest(&mut r), rbtest(&mut r), rbtest(&mut r))),
        _ => panic!("bad first-exception option"),
    };
    let intake_attempt_id = rbtest(&mut r);
    let _delegation_id = rbtest(&mut r);
    let supersede_count = r.n().unwrap();
    let mut supersedes = Vec::new();
    for _ in 0..supersede_count {
        supersedes.push(rbtest(&mut r));
    }
    Item {
        kind,
        basis,
        state,
        assignee,
        revision,
        duplicates,
        first_received_ms,
        superseded_by,
        audit,
        policy_id,
        policy_epoch,
        policy_version,
        proof_digest,
        report_digest,
        next_action,
        first_exception,
        intake_attempt_id,
        supersedes,
    }
}

fn stale_acw_proof(proof_bytes: &[u8]) -> Vec<u8> {
    let mut envelope = proof_decode(proof_bytes).unwrap();
    let policy = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Policy)
        .unwrap();
    for field in &mut policy.fields {
        if field.id == 2 {
            let PccValue::Uint(original) = field.value else {
                panic!("policy epoch must be an integer");
            };
            field.value = PccValue::Uint(original + 1);
        } else if field.id == 7 {
            let PccValue::Bytes(digest) = &mut field.value else {
                panic!("policy digest must be bytes");
            };
            digest[0] ^= 0xff;
        }
    }
    let bytes = proof_encode(&envelope).unwrap();
    assert!(matches!(evaluate(&bytes), ProofVerdict::Refused(_)));
    bytes
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Pin {
    policy_id: [u8; 48],
    epoch: u64,
    version: u64,
    digest: [u8; 48],
}

fn fixture_policy(proof_bytes: &[u8]) -> (Pin, Vec<u8>) {
    let envelope = proof_decode(proof_bytes).unwrap();
    let policy = envelope.record(RecordKind::Policy).unwrap();
    let bytes = policy.bytes(4).unwrap().to_vec();
    let digest: [u8; 48] = policy.bytes(7).unwrap().try_into().unwrap();
    assert_eq!(digest, canonical_policy_digest(&bytes));
    (
        Pin {
            policy_id: policy.bytes(1).unwrap().try_into().unwrap(),
            epoch: policy.uint(2).unwrap(),
            version: policy.uint(3).unwrap(),
            digest,
        },
        bytes,
    )
}

fn verified_pin(
    release_bytes: &[u8],
    key: &KeyPair,
    wire: &WireScope,
    active_policy: Option<HostedPolicyPin>,
) -> (Pin, HostedPolicyPin) {
    let stored = StoredRecord::decode(release_bytes).unwrap();
    let signed = stored.to_signed::<HostedPolicyRelease>().unwrap();
    let payload = signed.decode_payload().unwrap();
    let expected_key_ids = key
        .public()
        .component_key_ids()
        .into_iter()
        .map(|(_, key_id)| key_id)
        .collect::<Vec<_>>();
    assert_eq!(payload.header.component_key_ids, expected_key_ids);
    signed.verify(Profile::Strict, key.public()).unwrap();
    let record = payload.record;
    assert_eq!(record.team_id.as_slice(), wire.team);
    assert_eq!(record.repository.as_slice(), wire.repository);
    assert_eq!(record.branch_or_target.as_slice(), wire.target.as_bytes());
    let digest: [u8; 48] = record.policy_digest.clone().try_into().unwrap();
    assert_eq!(digest, canonical_policy_digest(&record.policy_bytes));
    let pin = Pin {
        policy_id: record.policy_id.clone().try_into().unwrap(),
        epoch: record.epoch,
        version: record.version,
        digest,
    };
    let facts = HostedPolicyReleaseFacts {
        team_id: record.team_id,
        repository: record.repository,
        branch_or_target: record.branch_or_target,
        policy_id: record.policy_id,
        epoch: record.epoch,
        version: record.version,
        policy_digest: record.policy_digest,
        predecessor_policy_digest: record.predecessor_policy_digest,
        policy_bytes: record.policy_bytes,
    };
    let signer_key_id: [u8; 48] = *key.key_id().as_bytes();
    let decision = evaluate_policy_activation(
        &PolicyActivationPins {
            team_id: wire.team,
            repository: wire.repository,
            branch_or_target: wire.target.as_bytes(),
            trusted_policy_publisher: signer_key_id,
            active_policy,
        },
        AuthenticatedPolicyRelease {
            signer_key_id,
            facts: &facts,
        },
    )
    .unwrap();
    let activated = match decision {
        PolicyActivationDecision::Activate(pin) | PolicyActivationDecision::AlreadyActive(pin) => {
            pin
        }
    };
    assert_eq!(activated.policy_id, pin.policy_id);
    assert_eq!(activated.epoch, pin.epoch);
    assert_eq!(activated.digest, pin.digest);
    (pin, activated)
}

fn reread_pin(
    client: &AuthenticatedClient,
    wire: WireScope,
    request_id: &str,
    key: &KeyPair,
    active_policy: Option<HostedPolicyPin>,
) -> (Pin, HostedPolicyPin) {
    let response = exchange(client, wire.clone(), "policy-sync", request_id, Vec::new());
    assert_eq!(response.outcome, "host-accepted");
    verified_pin(&response.result, key, &wire, active_policy)
}

fn publish(
    client: &AuthenticatedClient,
    wire: &WireScope,
    request_id: &str,
    key_file: &[u8],
    release_bytes: &[u8],
) -> pqvcs_hosted_net::HostedResponse {
    exchange(
        client,
        wire.clone(),
        "policy-publish",
        request_id,
        payload::policy(wire, key_file, release_bytes),
    )
}

fn publish_fixture_chain(
    server: &Server,
    scope: &HostedScope,
    key: &KeyPair,
    pin: &Pin,
    policy_bytes: &[u8],
    alice_active: &mut Option<HostedPolicyPin>,
    bob_active: &mut Option<HostedPolicyPin>,
) -> (Vec<u8>, Vec<u8>, [u8; 48]) {
    let wire = wire(scope);
    let alice = client(server, "alice");
    let mut predecessor = None;
    let mut epoch6_digest = [0; 48];
    let mut key_file = Vec::new();
    let mut final_release = Vec::new();
    for epoch in 0..=pin.epoch {
        let final_epoch = epoch == pin.epoch;
        let (bytes, version) = if final_epoch {
            (policy_bytes.to_vec(), pin.version)
        } else {
            (
                format!("m8-intermediate-policy-{epoch}").into_bytes(),
                epoch,
            )
        };
        let (next_key_file, next_release, digest) = release(
            key,
            scope,
            pin.policy_id,
            epoch,
            version,
            bytes,
            predecessor,
        );
        let response = publish(
            &alice,
            &wire,
            &format!("m8-publish-chain-{epoch}"),
            &next_key_file,
            &next_release,
        );
        assert_eq!(response.outcome, "host-accepted");
        let bob = client(server, "bob");
        let (_, next_alice) = reread_pin(
            &alice,
            wire.clone(),
            &format!("m8-alice-activate-{epoch}"),
            key,
            *alice_active,
        );
        *alice_active = Some(next_alice);
        let (_, next_bob) = reread_pin(
            &bob,
            wire.clone(),
            &format!("m8-bob-activate-{epoch}"),
            key,
            *bob_active,
        );
        *bob_active = Some(next_bob);
        if epoch + 1 == pin.epoch {
            epoch6_digest = digest;
        }
        predecessor = Some(digest);
        key_file = next_key_file;
        final_release = next_release;
    }
    assert_eq!(predecessor, Some(pin.digest));
    (key_file, final_release, epoch6_digest)
}

fn publish_changed_pin(
    server: &Server,
    wire: &WireScope,
    scope: &HostedScope,
    key: &KeyPair,
    key_file: &[u8],
    pin: &Pin,
    predecessor: [u8; 48],
) -> (Vec<u8>, Pin) {
    let changed_bytes = b"m8 changed policy: fresh evaluation and warrant required\n".to_vec();
    let (_, changed_release, changed_digest) = release(
        key,
        scope,
        pin.policy_id,
        pin.epoch + 1,
        pin.version + 1,
        changed_bytes,
        Some(predecessor),
    );
    let alice = client(server, "alice");
    let response = publish(
        &alice,
        wire,
        "m8-publish-changed-pin",
        key_file,
        &changed_release,
    );
    assert_eq!(response.outcome, "host-accepted");
    (
        changed_release,
        Pin {
            policy_id: pin.policy_id,
            epoch: pin.epoch + 1,
            version: pin.version + 1,
            digest: changed_digest,
        },
    )
}

fn audit_projection(item: &Item) -> Vec<(String, Option<String>, String, String)> {
    item.audit
        .iter()
        .map(|(_, actor, assignee, op, result)| {
            (
                String::from_utf8(actor.clone()).unwrap(),
                assignee.clone().map(|x| String::from_utf8(x).unwrap()),
                op.clone(),
                result.clone(),
            )
        })
        .collect()
}

#[test]
fn m8_collaboration_restart_matching_pins_refusals_and_review_history() {
    let dir = tempdir("m8-collab");
    let server = start(&dir);
    let produced = real_proof::produce_real_proof();
    let scope = scope_for_proof(&produced.proof_bytes);
    let wire = wire(&scope);
    let key = KeyPair::generate(Profile::Strict).unwrap();
    enroll(&server, &scope, &key);
    let alice = client(&server, "alice");
    let bob = client(&server, "bob");
    let trust_refs: Vec<(&[u8], &[u8])> = produced
        .trust_keys
        .iter()
        .map(|(alg, pk)| (alg.as_slice(), pk.as_slice()))
        .collect();
    let anchors = exchange(
        &alice,
        wire.clone(),
        "review",
        "m8-trust-anchors",
        payload::trust_anchors(&wire, &trust_refs),
    );
    assert_eq!(anchors.outcome, "host-accepted");
    let (pin, policy_bytes) = fixture_policy(&produced.proof_bytes);
    let mut alice_active = None;
    let mut bob_active = None;
    let (key_file, final_release, epoch6_digest) = publish_fixture_chain(
        &server,
        &scope,
        &key,
        &pin,
        &policy_bytes,
        &mut alice_active,
        &mut bob_active,
    );

    let (alice_pin, next_alice) =
        reread_pin(&alice, wire.clone(), "m8-alice-pin-1", &key, alice_active);
    alice_active = Some(next_alice);
    let (bob_pin, next_bob) = reread_pin(&bob, wire.clone(), "m8-bob-pin-1", &key, bob_active);
    bob_active = Some(next_bob);
    assert_eq!(alice_pin, pin);
    assert_eq!(bob_pin, pin);
    let sync = exchange(
        &bob,
        wire.clone(),
        "policy-fetch",
        "m8-bob-bytes-1",
        Vec::new(),
    );
    assert_eq!(sync.result, final_release);

    let ingested = exchange(
        &alice,
        wire.clone(),
        "review",
        "m8-proof-alice",
        payload::proof(&wire, b"m8-proof-attempt-a", &produced.proof_bytes, 100),
    );
    assert_eq!(ingested.outcome, "host-accepted");
    let (subject, _, _) = ingest_subject(&ingested.result);
    let grouped = exchange(
        &bob,
        wire.clone(),
        "review",
        "m8-proof-bob",
        payload::proof(&wire, b"m8-proof-attempt-b", &produced.proof_bytes, 101),
    );
    assert_eq!(grouped.outcome, "host-accepted");
    assert_eq!(ingest_subject(&grouped.result).0, subject);
    assert_eq!(ingest_subject(&grouped.result).1, 1);

    let report_payload = payload::report(
        &wire,
        b"m8-report-attempt-a",
        b"ERR_ACW_SCOPE demo/out-of-scope.txt",
        b"m8-run-report",
        b"refs/heads/m8-report",
        (pin.policy_id, pin.epoch, pin.version, pin.digest),
        b"ERR_ACW_SCOPE",
        b"demo/out-of-scope.txt",
        b"narrow the delegation and rerun",
        110,
    );
    let before_report_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let report = exchange(
        &alice,
        wire.clone(),
        "review",
        "m8-report-alice",
        report_payload.clone(),
    );
    let after_report_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    assert_eq!(report.outcome, "host-accepted");
    let (report_subject, _, _) = ingest_subject(&report.result);
    let report_payload_bob = payload::report(
        &wire,
        b"m8-report-attempt-b",
        b"ERR_ACW_SCOPE demo/out-of-scope.txt",
        b"m8-run-report",
        b"refs/heads/m8-report",
        (pin.policy_id, pin.epoch, pin.version, pin.digest),
        b"ERR_ACW_SCOPE",
        b"demo/out-of-scope.txt",
        b"narrow the delegation and rerun",
        111,
    );
    let grouped_report = exchange(
        &bob,
        wire.clone(),
        "review",
        "m8-report-bob",
        report_payload_bob,
    );
    assert_eq!(grouped_report.outcome, "host-accepted");
    assert_eq!(ingest_subject(&grouped_report.result).0, report_subject);
    assert_eq!(ingest_subject(&grouped_report.result).1, 1);

    let report_claim = exchange(
        &alice,
        wire.clone(),
        "review",
        "m8-report-claim",
        payload::claim(&wire, report_subject, 0, 125),
    );
    assert_eq!(report_claim.outcome, "host-accepted");
    let report_handoff = exchange(
        &alice,
        wire.clone(),
        "review",
        "m8-report-handoff",
        payload::handoff(&wire, report_subject, 1, 126, b"bob", b"grouped refusal"),
    );
    assert_eq!(report_handoff.outcome, "host-accepted");

    let claim = exchange(
        &alice,
        wire.clone(),
        "review",
        "m8-claim",
        payload::claim(&wire, subject, 0, 130),
    );
    assert_eq!(claim.outcome, "host-accepted");
    let handoff = exchange(
        &alice,
        wire.clone(),
        "review",
        "m8-handoff",
        payload::handoff(&wire, subject, 1, 140, b"bob", b"please review"),
    );
    assert_eq!(handoff.outcome, "host-accepted");

    server.stop();
    let server = start(&dir);
    let alice = client(&server, "alice");
    let bob = client(&server, "bob");
    let (restart_alice_pin, next_alice) = reread_pin(
        &alice,
        wire.clone(),
        "m8-alice-pin-restart",
        &key,
        alice_active,
    );
    alice_active = Some(next_alice);
    let (restart_bob_pin, next_bob) =
        reread_pin(&bob, wire.clone(), "m8-bob-pin-restart", &key, bob_active);
    bob_active = Some(next_bob);
    assert_eq!(restart_alice_pin, pin);
    assert_eq!(restart_bob_pin, pin);

    let retry = exchange(
        &bob,
        wire.clone(),
        "review",
        "m8-proof-bob",
        payload::proof(&wire, b"m8-proof-attempt-b", &produced.proof_bytes, 101),
    );
    assert_eq!(retry.outcome, "host-inert-retry");
    assert_eq!(ingest_subject(&retry.result).1, 1);
    let third_copy = exchange(
        &alice,
        wire.clone(),
        "review",
        "m8-proof-third-copy",
        payload::proof(&wire, b"m8-proof-attempt-c", &produced.proof_bytes, 120),
    );
    assert_eq!(ingest_subject(&third_copy.result).1, 2);

    let losing = exchange(
        &bob,
        wire.clone(),
        "review",
        "m8-losing-revision",
        payload::reviewed(&wire, subject, 1, 150, b"stale revision"),
    );
    assert_eq!(losing.outcome, "host-conflict");
    let reviewed = exchange(
        &bob,
        wire.clone(),
        "review",
        "m8-reviewed",
        payload::reviewed(&wire, subject, 2, 160, b"reviewed"),
    );
    assert_eq!(reviewed.outcome, "host-accepted");

    let replacement = exchange(
        &alice,
        wire.clone(),
        "review",
        "m8-proof-replacement",
        payload::proof(
            &wire,
            b"m8-replacement-attempt",
            &produced.replacement_proof_bytes,
            170,
        ),
    );
    assert_eq!(replacement.outcome, "host-accepted");
    let (new_subject, _, superseded) = ingest_subject(&replacement.result);
    assert_eq!(superseded, vec![subject]);

    server.stop();
    let server = start(&dir);
    let alice = client(&server, "alice");
    let bob = client(&server, "bob");
    let (second_restart_pin, next_alice) = reread_pin(
        &alice,
        wire.clone(),
        "m8-alice-pin-second-restart",
        &key,
        alice_active,
    );
    alice_active = Some(next_alice);
    assert_eq!(second_restart_pin, pin);
    let old = parse_item(
        &exchange(
            &bob,
            wire.clone(),
            "review",
            "m8-get-old",
            payload::get(&wire, subject),
        )
        .result,
    );
    assert_eq!(old.state, "superseded");
    assert_eq!(old.revision, 4);
    assert_eq!(old.duplicates, 2);
    assert_eq!(old.superseded_by, Some(new_subject.to_vec()));
    let history = audit_projection(&old);
    assert!(history.contains(&(
        "bob".to_owned(),
        None,
        "mark-reviewed".to_owned(),
        "host-conflict".to_owned(),
    )));
    assert!(history.contains(&(
        "alice".to_owned(),
        Some("bob".to_owned()),
        "hand-off".to_owned(),
        "applied".to_owned(),
    )));
    assert_eq!(history.last().unwrap().2, "supersede");

    let new = parse_item(
        &exchange(
            &bob,
            wire.clone(),
            "review",
            "m8-get-new",
            payload::get(&wire, new_subject),
        )
        .result,
    );
    assert_eq!(new.state, "new");
    assert_eq!(new.revision, 0);
    assert_eq!(new.assignee, None);
    assert!(new.audit.is_empty());
    assert_eq!(new.supersedes, vec![subject.to_vec()]);
    assert_eq!(new.intake_attempt_id, b"m8-replacement-attempt".to_vec());
    assert_eq!(
        new.proof_digest,
        Some(
            proof_decode(&produced.replacement_proof_bytes)
                .unwrap()
                .transport_digest
                .to_vec()
        )
    );

    let report_detail = parse_item(
        &exchange(
            &bob,
            wire.clone(),
            "review",
            "m8-get-report",
            payload::get(&wire, report_subject),
        )
        .result,
    );
    assert_eq!(report_detail.kind, "refusal-report");
    assert_eq!(report_detail.basis, "reported-failure");
    assert_eq!(report_detail.duplicates, 1);
    assert!(
        (before_report_ms..=after_report_ms).contains(&report_detail.first_received_ms),
        "expected server-stamped first_received_ms in [{before_report_ms}, {after_report_ms}], got {}",
        report_detail.first_received_ms
    );
    assert_eq!(report_detail.state, "claimed");
    assert_eq!(report_detail.assignee, Some(b"bob".to_vec()));
    assert_eq!(report_detail.revision, 2);
    assert_eq!(report_detail.policy_id, pin.policy_id.to_vec());
    assert_eq!(report_detail.policy_epoch, pin.epoch);
    assert_eq!(report_detail.policy_version, pin.version);
    assert_eq!(report_detail.proof_digest, None);
    assert_eq!(
        report_detail.report_digest,
        Some(sha384(b"ERR_ACW_SCOPE demo/out-of-scope.txt").to_vec())
    );
    assert_eq!(
        report_detail.next_action,
        b"assigned reviewer inspects evidence and completes review".to_vec()
    );
    assert_eq!(
        report_detail.first_exception,
        Some((
            b"ERR_ACW_SCOPE".to_vec(),
            b"demo/out-of-scope.txt".to_vec(),
            b"narrow the delegation and rerun".to_vec(),
        ))
    );
    assert_eq!(
        report_detail.intake_attempt_id,
        b"m8-report-attempt-a".to_vec()
    );
    let report_history = audit_projection(&report_detail);
    assert!(report_history.contains(&(
        "alice".to_owned(),
        Some("alice".to_owned()),
        "claim".to_owned(),
        "applied".to_owned(),
    )));
    assert!(report_history.contains(&(
        "alice".to_owned(),
        Some("bob".to_owned()),
        "hand-off".to_owned(),
        "applied".to_owned(),
    )));

    let (_, fork_release, _) = release(
        &key,
        &scope,
        pin.policy_id,
        pin.epoch + 1,
        pin.version + 1,
        b"m8 fork policy bytes\n".to_vec(),
        Some(epoch6_digest),
    );
    let fork = publish(&alice, &wire, "m8-publish-fork", &key_file, &fork_release);
    assert_eq!(fork.outcome, "host-conflict");
    let (after_fork_pin, next_bob) =
        reread_pin(&bob, wire.clone(), "m8-pin-after-fork", &key, bob_active);
    bob_active = Some(next_bob);
    assert_eq!(after_fork_pin, pin);

    let (_, changed_pin) =
        publish_changed_pin(&server, &wire, &scope, &key, &key_file, &pin, pin.digest);
    let (alice_changed, next_alice) = reread_pin(
        &alice,
        wire.clone(),
        "m8-alice-changed-pin",
        &key,
        alice_active,
    );
    alice_active = Some(next_alice);
    let (bob_changed, next_bob) =
        reread_pin(&bob, wire.clone(), "m8-bob-changed-pin", &key, bob_active);
    bob_active = Some(next_bob);
    assert_eq!(alice_changed, changed_pin);
    assert_eq!(bob_changed, changed_pin);

    server.stop();
    let server = start(&dir);
    let alice = client(&server, "alice");
    let bob = client(&server, "bob");
    let (alice_final, next_alice) = reread_pin(
        &alice,
        wire.clone(),
        "m8-alice-final-pin",
        &key,
        alice_active,
    );
    let (bob_final, next_bob) =
        reread_pin(&bob, wire.clone(), "m8-bob-final-pin", &key, bob_active);
    assert_eq!(alice_final, changed_pin);
    assert_eq!(bob_final, changed_pin);
    assert_eq!(next_alice, next_bob);
    assert_eq!(next_alice.epoch, changed_pin.epoch);
    assert_eq!(next_alice.digest, changed_pin.digest);
    assert_eq!(next_bob.epoch, changed_pin.epoch);
    assert_eq!(next_bob.digest, changed_pin.digest);

    let stale_warrant = exchange(
        &alice,
        wire.clone(),
        "review",
        "m8-stale-warrant",
        payload::proof(
            &wire,
            b"m8-stale-warrant-attempt",
            &replacement_proof_with_fill(&produced.proof_bytes, 0x98),
            180,
        ),
    );
    assert_eq!(stale_warrant.outcome, "host-conflict");
    let malformed_stale = exchange(
        &bob,
        wire.clone(),
        "review",
        "m8-malformed-stale-acw",
        payload::proof(
            &wire,
            b"m8-malformed-stale-acw-attempt",
            &stale_acw_proof(&produced.proof_bytes),
            181,
        ),
    );
    assert_eq!(malformed_stale.outcome, "host-conflict");

    let replacement_after_restart = parse_item(
        &exchange(
            &bob,
            wire.clone(),
            "review",
            "m8-get-new-final",
            payload::get(&wire, new_subject),
        )
        .result,
    );
    assert_eq!(replacement_after_restart.state, "new");
    assert_eq!(replacement_after_restart.revision, 0);
    assert!(replacement_after_restart.audit.is_empty());
    server.stop();
}
