use pqvcs_hosted_service::operators::OperatorWitnessChallenge;
use pqvcs_kernel_primitives::crypto::SigAlgorithm;
use std::path::Path;

use std::fs;

use pqvcs_hosted_service::daemon_witness::{
    encode_strict_statement, load_keypair, StrictHeadInput,
};
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_server_foundation::time::TimeIntervalMs;

fn write_key(path: &Path, profile: Profile) -> (Vec<u8>, [u8; 48]) {
    let (pair, secret) = KeyPair::generate_exportable(profile).unwrap();
    let text = secret.to_text().unwrap();
    fs::write(path, text.as_str()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let key_id = pair.key_id();
    (Vec::new(), *key_id.as_bytes())
}

#[test]
fn strict_statement_round_trip_shape_is_bounded() {
    let input = StrictHeadInput {
        domain: [1; 16],
        log: [2; 16],
        kind: 1,
        size: 9,
        native_hash_algorithm: b"sha384".to_vec(),
        native_root: vec![3; 48],
        cut_size: 4,
        cut_hash_algorithm: b"sha384".to_vec(),
        cut_root: vec![4; 48],
        head_payload_algorithm: b"sha384".to_vec(),
        head_payload: vec![5; 48],
        origin: b"origin".to_vec(),
        publication_position: 7,
    };
    let challenge = OperatorWitnessChallenge {
        request_digest: [8; 48],
        roster_epoch: 0,
        roster_digest: [9; 48],
        note_text: b"note\n".to_vec(),
        strict_head_count: 1,
        service_time: TimeIntervalMs::new(10, 20).unwrap(),
    };
    let (pair, _secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let bytes = encode_strict_statement(&input, &challenge, [7; 16], &pair).unwrap();
    assert!(bytes.starts_with(b"pqvcs/strict-witness/v1\0"));
    let pin = pqvcs_server_ops::strict_witness::WitnessPin {
        domain: input.domain,
        log: input.log,
        kind: input.kind,
        native_hash: b"sha384",
        roster_epoch: 0,
        operators: &[([7; 16], *pair.key_id().as_bytes())],
    };
    let decoded = pqvcs_server_ops::strict_witness::decode(
        &bytes,
        &pqvcs_server_foundation::config::ProfileSet::all(),
        &pin,
    )
    .unwrap();
    assert_eq!(decoded.operator, [7; 16]);
}

#[test]
fn key_generation_secret_text_fixture_loads() {
    let root = std::env::temp_dir().join(format!("pqvcs-witness-key-test-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let path = root.join("key.txt");
    let _ = write_key(&path, Profile::Strict);
    let loaded = load_keypair(&path).unwrap();
    assert_eq!(loaded.alg(), SigAlgorithm::MlDsa87);
    let _ = fs::remove_dir_all(root);
}
