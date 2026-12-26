//! Contract tests for the M5 hosted-policy adapter boundary.

use crate::common::test_keys::{
    load_key_pair, TEST_ONLY_DEFAULT_HOSTED_POLICY_TRUSTED_KEY,
    TEST_ONLY_DEFAULT_HOSTED_POLICY_WRONG_KEY,
};
use pqvcs_evidence_gate_adapter::hosted_policy::{
    evaluate_hosted_policy_response, HostedPolicyTrustedKeys, HOSTED_POLICY_ADAPTER_SCHEMA,
};
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::{
    HostedPolicyDecision, HostedPolicyRelease, Signable, SignedRecord, StoredRecord,
};
use pqvcs_server_proofs::change_proof::canonical_policy_digest;
use pqvcs_wire::hosted_policy::{HostedPolicyErrorKind, HostedPolicyExpected};

fn frame(rule: &[u8], decision: &[u8], reason: &[u8]) -> Vec<u8> {
    let mut out = 3u32.to_be_bytes().to_vec();
    for item in [rule, decision, reason] {
        out.extend_from_slice(&u32::try_from(item.len()).unwrap().to_be_bytes());
        out.extend_from_slice(item);
    }
    out
}

fn signed_stored<T: Signable>(record: &T, key: &KeyPair) -> Vec<u8> {
    let signed = SignedRecord::sign(record, key, Profile::Default).unwrap();
    StoredRecord::from_signed(&signed).encode().unwrap()
}

struct Fixture {
    key: KeyPair,
    repository: [u8; 16],
    target: Vec<u8>,
    policy_id: [u8; 48],
    proposal: [u8; 48],
    policy_bytes: Vec<u8>,
    policy_digest: [u8; 48],
    release_hex: String,
    decision_hex: String,
    response: Vec<u8>,
}

fn release_record(fixture_policy: &[u8], digest: [u8; 48]) -> HostedPolicyRelease {
    HostedPolicyRelease {
        team_id: vec![1; 16],
        repository: vec![7; 16],
        branch_or_target: b"refs/heads/main".to_vec(),
        policy_id: vec![8; 48],
        epoch: 1,
        version: 3,
        policy_digest: digest.to_vec(),
        predecessor_policy_digest: vec![6; 48],
        policy_bytes: fixture_policy.to_vec(),
    }
}

fn decision_record(digest: [u8; 48], frames: Vec<Vec<u8>>) -> HostedPolicyDecision {
    HostedPolicyDecision {
        repository: vec![7; 16],
        branch_or_target: b"refs/heads/main".to_vec(),
        policy_id: vec![8; 48],
        epoch: 1,
        version: 3,
        policy_digest: digest.to_vec(),
        proposal_digest: vec![5; 48],
        decision_frames: frames,
    }
}

fn response_json(release_hex: &str, decision_hex: &str) -> Vec<u8> {
    format!(
        "{{\"schema\":\"{HOSTED_POLICY_ADAPTER_SCHEMA}\",\"localAcceptance\":{{\"networkRequired\":false,\"retentionRequired\":false}},\"release\":{{\"storedRecordHex\":\"{release_hex}\"}},\"decision\":{{\"storedRecordHex\":\"{decision_hex}\"}}}}"
    )
    .into_bytes()
}

fn fixture() -> Fixture {
    let key = load_key_pair(TEST_ONLY_DEFAULT_HOSTED_POLICY_TRUSTED_KEY);
    let policy_bytes = b"m5 hosted adapter portable policy bytes\n".to_vec();
    let policy_digest = canonical_policy_digest(&policy_bytes);
    // Canonical byte lists are strictly byte-ordered. Because each frame's
    // first item length precedes the item bytes, the shorter path-scope frame
    // sorts before the longer automated-actor-warrant frame.
    let frames = vec![
        frame(b"path-scope", b"allow", b"all paths are in scope"),
        frame(
            b"automated-actor-warrant",
            b"allow",
            b"warrant binds exact proposal",
        ),
    ];
    let release_bytes = signed_stored(&release_record(&policy_bytes, policy_digest), &key);
    let decision_bytes = signed_stored(&decision_record(policy_digest, frames), &key);
    let release_hex = hex::encode(&release_bytes);
    let decision_hex = hex::encode(&decision_bytes);
    let response = response_json(&release_hex, &decision_hex);
    Fixture {
        key,
        repository: [7; 16],
        target: b"refs/heads/main".to_vec(),
        policy_id: [8; 48],
        proposal: [5; 48],
        policy_bytes,
        policy_digest,
        release_hex,
        decision_hex,
        response,
    }
}

impl Fixture {
    fn expected(&self) -> HostedPolicyExpected<'_> {
        HostedPolicyExpected {
            team_id: [1; 16],
            repository: self.repository,
            branch_or_target: &self.target,
            policy_id: self.policy_id,
            epoch: 1,
            version: 3,
            policy_digest: self.policy_digest,
            proposal_digest: self.proposal,
        }
    }

    fn evaluate(
        &self,
        response: &[u8],
    ) -> Result<
        pqvcs_evidence_gate_adapter::hosted_policy::HostedPolicyAdapterOutput,
        pqvcs_evidence_gate_adapter::AdapterError,
    > {
        evaluate_hosted_policy_response(
            response,
            HostedPolicyTrustedKeys {
                release: &[self.key.public().clone()],
                decision: &[self.key.public().clone()],
            },
            &self.expected(),
        )
    }
}

fn replace_bool(response: &[u8], field: &str, value: bool) -> Vec<u8> {
    let needle = format!("\"{field}\":false");
    String::from_utf8(response.to_vec())
        .unwrap()
        .replace(&needle, &format!("\"{field}\":{value}"))
        .into_bytes()
}

#[cfg(target_os = "linux")]
fn reexecute_with_network_namespace_disabled() -> bool {
    use std::process::{Command, Stdio};

    let probe = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !matches!(probe, Ok(status) if status.success()) {
        return false;
    }
    let executable = std::env::current_exe().unwrap();
    let output = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net"])
        .arg(executable)
        .args([
            "--exact",
            "hosted_policy::contract_evaluation_with_network_disabled_returns_locally_complete_evidence",
        ])
        .env("PQVCS_HOSTED_POLICY_OFFLINE_CHILD", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "network-disabled child failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

#[test]
fn contract_evaluation_with_network_disabled_returns_locally_complete_evidence() {
    #[cfg(target_os = "linux")]
    if std::env::var_os("PQVCS_HOSTED_POLICY_OFFLINE_CHILD").is_none()
        && reexecute_with_network_namespace_disabled()
    {
        return;
    }

    let fixture = fixture();
    let output = fixture.evaluate(&fixture.response).unwrap();
    assert_eq!(output.acceptance.policy_digest, fixture.policy_digest);
    assert_eq!(output.acceptance.proposal_digest, fixture.proposal);
    assert_eq!(output.acceptance.decision_frame_count, 2);
    assert_eq!(output.release.policy_bytes, fixture.policy_bytes);
    assert!(!output.acceptance.network_required());
    assert!(!output.acceptance.retention_service_required());
    assert_eq!(
        output.release_record_bytes,
        hex::decode(&fixture.release_hex).unwrap()
    );
    assert_eq!(
        output.decision_record_bytes,
        hex::decode(&fixture.decision_hex).unwrap()
    );
}

#[test]
fn adapter_boundary_has_no_network_or_retention_surface() {
    let source = include_str!("../../src/hosted_policy.rs");
    for forbidden in [
        "std::net",
        "TcpStream",
        "UdpSocket",
        "reqwest",
        "hyper",
        "http://",
        "https://",
    ] {
        assert!(!source.contains(forbidden), "boundary contains {forbidden}");
    }
}

#[test]
fn unknown_and_duplicate_fields_are_rejected_before_evaluation() {
    let fixture = fixture();
    let mut value: serde_json::Value = serde_json::from_slice(&fixture.response).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("unexpected".to_owned(), serde_json::Value::Null);
    let unknown = serde_json::to_vec(&value).unwrap();
    let error = fixture.evaluate(&unknown).unwrap_err().to_string();
    assert!(error.contains("object keys differ"), "{error}");

    let duplicated = String::from_utf8(fixture.response.clone())
        .unwrap()
        .replacen(
            "\"schema\":",
            &format!("\"schema\":\"{HOSTED_POLICY_ADAPTER_SCHEMA}\",\"schema\":"),
            1,
        )
        .into_bytes();
    let error = fixture.evaluate(&duplicated).unwrap_err().to_string();
    assert!(error.contains("duplicate object key"), "{error}");

    let mut value: serde_json::Value = serde_json::from_slice(&fixture.response).unwrap();
    value
        .get_mut("release")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert("redundantPolicyDigest".to_owned(), serde_json::Value::Null);
    let nested = serde_json::to_vec(&value).unwrap();
    let error = fixture.evaluate(&nested).unwrap_err().to_string();
    assert!(error.contains("object keys differ"), "{error}");
}

#[test]
fn unsupported_schema_is_rejected() {
    let fixture = fixture();
    let response = String::from_utf8(fixture.response.clone())
        .unwrap()
        .replace(
            HOSTED_POLICY_ADAPTER_SCHEMA,
            "pqvcs/hosted-policy-adapter/v0",
        )
        .into_bytes();
    let error = fixture.evaluate(&response).unwrap_err().to_string();
    assert!(
        error.contains("unsupported hosted-policy adapter schema"),
        "{error}"
    );
}

#[test]
fn release_scope_version_and_predecessor_binding_are_exact() {
    let fixture = fixture();
    for mutate in [0usize, 1, 2, 3] {
        let mut release = release_record(&fixture.policy_bytes, fixture.policy_digest);
        match mutate {
            0 => release.repository[0] ^= 1,
            1 => release.version = 4,
            2 => release.branch_or_target = b"refs/heads/other".to_vec(),
            _ => release.predecessor_policy_digest.clear(),
        }
        let bytes = signed_stored(&release, &fixture.key);
        let response = response_json(&hex::encode(bytes), &fixture.decision_hex);
        let error = fixture.evaluate(&response).unwrap_err();
        match error {
            pqvcs_evidence_gate_adapter::AdapterError::HostedPolicy(error) => {
                let expected = if mutate == 3 {
                    HostedPolicyErrorKind::PredecessorBindingMismatch
                } else {
                    HostedPolicyErrorKind::ReleaseBindingMismatch
                };
                assert_eq!(error.kind, expected);
            }
            other => panic!("unexpected error {other}"),
        }
    }
}

#[test]
fn malformed_hex_and_stored_record_bytes_are_rejected() {
    let fixture = fixture();
    let uppercase = String::from_utf8(fixture.response.clone())
        .unwrap()
        .replace(&fixture.release_hex, &fixture.release_hex.to_uppercase())
        .into_bytes();
    assert!(fixture.evaluate(&uppercase).is_err());

    let odd = String::from_utf8(fixture.response.clone())
        .unwrap()
        .replace(&fixture.release_hex, &fixture.release_hex[1..])
        .into_bytes();
    assert!(fixture.evaluate(&odd).is_err());

    let mut truncated = hex::decode(&fixture.release_hex).unwrap();
    truncated.pop();
    let response = response_json(&hex::encode(truncated), &fixture.decision_hex);
    assert!(fixture.evaluate(&response).is_err());
}

#[test]
fn signatures_must_verify_under_a_locally_trusted_key() {
    let fixture = fixture();
    let wrong_key = load_key_pair(TEST_ONLY_DEFAULT_HOSTED_POLICY_WRONG_KEY);
    let error = evaluate_hosted_policy_response(
        &fixture.response,
        HostedPolicyTrustedKeys {
            release: &[wrong_key.public().clone()],
            decision: &[wrong_key.public().clone()],
        },
        &fixture.expected(),
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("signature is not valid"), "{error}");
}

#[test]
fn signed_policy_digest_must_match_inline_policy_bytes() {
    let fixture = fixture();
    let wrong_digest = [9u8; 48];
    let release = signed_stored(
        &release_record(&fixture.policy_bytes, wrong_digest),
        &fixture.key,
    );
    let response = response_json(&hex::encode(release), &fixture.decision_hex);
    let error = fixture.evaluate(&response).unwrap_err();
    match error {
        pqvcs_evidence_gate_adapter::AdapterError::HostedPolicy(error) => {
            assert_eq!(error.kind, HostedPolicyErrorKind::PolicyDigestMismatch)
        }
        other => panic!("unexpected error {other}"),
    }

    let decision = signed_stored(
        &decision_record(
            wrong_digest,
            vec![frame(b"path-scope", b"allow", b"within scope")],
        ),
        &fixture.key,
    );
    let response = response_json(
        &hex::encode(release_record_bytes(&fixture, wrong_digest)),
        &hex::encode(decision),
    );
    let error = fixture.evaluate(&response).unwrap_err();
    match error {
        pqvcs_evidence_gate_adapter::AdapterError::HostedPolicy(error) => {
            assert_eq!(error.kind, HostedPolicyErrorKind::PolicyDigestMismatch)
        }
        other => panic!("unexpected error {other}"),
    }
}

fn release_record_bytes(fixture: &Fixture, digest: [u8; 48]) -> Vec<u8> {
    signed_stored(&release_record(&fixture.policy_bytes, digest), &fixture.key)
}

#[test]
fn same_epoch_divergent_policy_digest_is_rejected() {
    let fixture = fixture();
    let divergent_policy = b"divergent policy bytes for the same epoch".to_vec();
    let divergent_digest = canonical_policy_digest(&divergent_policy);
    let release = signed_stored(
        &release_record(&divergent_policy, divergent_digest),
        &fixture.key,
    );
    let decision = signed_stored(
        &decision_record(
            divergent_digest,
            vec![frame(b"path-scope", b"allow", b"within scope")],
        ),
        &fixture.key,
    );
    let response = response_json(&hex::encode(release), &hex::encode(decision));
    let error = fixture.evaluate(&response).unwrap_err();
    match error {
        pqvcs_evidence_gate_adapter::AdapterError::HostedPolicy(error) => {
            assert_eq!(error.kind, HostedPolicyErrorKind::ReleaseBindingMismatch)
        }
        other => panic!("unexpected error {other}"),
    }
}

#[test]
fn decision_scope_and_proposal_binding_are_exact() {
    let fixture = fixture();
    let mut decision = decision_record(
        fixture.policy_digest,
        vec![frame(b"path-scope", b"allow", b"within scope")],
    );
    decision.epoch = 2;
    let bytes = signed_stored(&decision, &fixture.key);
    let response = response_json(&fixture.release_hex, &hex::encode(bytes));
    let error = fixture.evaluate(&response).unwrap_err();
    assert!(matches!(
        error,
        pqvcs_evidence_gate_adapter::AdapterError::HostedPolicy(_)
    ));

    let mut decision = decision_record(
        fixture.policy_digest,
        vec![frame(b"path-scope", b"allow", b"within scope")],
    );
    decision.proposal_digest = vec![4; 48];
    let bytes = signed_stored(&decision, &fixture.key);
    let response = response_json(&fixture.release_hex, &hex::encode(bytes));
    let error = fixture.evaluate(&response).unwrap_err();
    assert!(matches!(
        error,
        pqvcs_evidence_gate_adapter::AdapterError::HostedPolicy(_)
    ));
}

#[test]
fn malformed_signed_decision_frame_is_rejected_semantically() {
    let fixture = fixture();
    let decision = decision_record(fixture.policy_digest, vec![2u32.to_be_bytes().to_vec()]);
    let bytes = signed_stored(&decision, &fixture.key);
    let response = response_json(&fixture.release_hex, &hex::encode(bytes));
    let error = fixture.evaluate(&response).unwrap_err();
    assert!(matches!(
        error,
        pqvcs_evidence_gate_adapter::AdapterError::HostedPolicy(_)
    ));
}

#[test]
fn network_or_retention_requirement_is_not_locally_acceptable() {
    let fixture = fixture();
    for (field, kind) in [
        ("networkRequired", HostedPolicyErrorKind::NetworkRequired),
        (
            "retentionRequired",
            HostedPolicyErrorKind::RetentionRequired,
        ),
    ] {
        let response = replace_bool(&fixture.response, field, true);
        let error = fixture.evaluate(&response).unwrap_err();
        match error {
            pqvcs_evidence_gate_adapter::AdapterError::HostedPolicy(error) => {
                assert_eq!(error.kind, kind)
            }
            other => panic!("unexpected error {other}"),
        }
    }
}
