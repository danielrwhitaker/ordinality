use pqvcs_kernel_primitives::crypto::KeyId;
use pqvcs_kernel_primitives::encoding::{DomainTag, Encoder};
use pqvcs_kernel_primitives::error::{DecodeError, PrimitiveError, SigError};
use pqvcs_kernel_primitives::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel_primitives::record::agent_change_warrant::{
    compute_use_key, sign_warrant, verify_warrant_device_signature, warrant_object_id,
    AgentChangeWarrant, MAX_BRANCH_OR_TARGET_BYTES, MAX_NONCE_LEN, MAX_RUN_BYTES,
    MAX_WARRANT_PATHS, MAX_WARRANT_PATH_BYTES, MAX_WARRANT_PATH_SEGMENT_BYTES, MIN_NONCE_LEN,
};
use pqvcs_kernel_primitives::record::ActionType;

use crate::unit::test_helpers::strict_header;
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::Payload;

fn object(byte: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[byte])
}

fn record(delegator: KeyId) -> AgentChangeWarrant {
    let proposal = object(9);
    let warrant_id = vec![7; 48];
    let repository = vec![17; 16];
    let use_key =
        compute_use_key(HashAlgorithm::Sha384, &repository, &warrant_id, &proposal).unwrap();
    AgentChangeWarrant {
        warrant_id,
        nonce: b"m5-public-test-nonce".to_vec(),
        repository,
        branch_or_target: b"refs/heads/main".to_vec(),
        run: b"public-test-run".to_vec(),
        delegation: vec![8; 48],
        agent_key: KeyId([3; 48]),
        delegator_key: delegator,
        action: ActionType::Land,
        paths: vec![b"docs/agent-note.md".to_vec(), b"src/main.rs".to_vec()],
        previous_revision: object(1),
        previous_tree: object(2),
        proposal,
        policy_digest: object(4),
        policy_epoch: 7,
        not_before: 10,
        expiry: 20,
        maximum_one_use_window: 5,
        use_key,
    }
}

fn payload(record: AgentChangeWarrant) -> Payload<AgentChangeWarrant> {
    Payload {
        header: strict_header(),
        record,
    }
}

fn write_fields_unchecked(e: &mut Encoder, record: &AgentChangeWarrant) {
    e.bytes(&record.warrant_id);
    e.bytes(&record.nonce);
    e.bytes(&record.repository);
    e.bytes(&record.branch_or_target);
    e.bytes(&record.run);
    e.bytes(&record.delegation);
    e.bytes(record.agent_key.as_bytes());
    e.bytes(record.delegator_key.as_bytes());
    e.u64(record.action.code());
    e.list(&record.paths, |e, path| e.bytes(path));
    record.previous_revision.encode_into(e);
    record.previous_tree.encode_into(e);
    record.proposal.encode_into(e);
    record.policy_digest.encode_into(e);
    e.u64(record.policy_epoch);
    e.u64(record.not_before);
    e.u64(record.expiry);
    e.u64(record.maximum_one_use_window);
    record.use_key.encode_into(e);
}

fn unchecked_payload(record: &AgentChangeWarrant) -> Vec<u8> {
    let mut e = Encoder::new(DomainTag::AGENT_CHANGE_WARRANT);
    strict_header().encode_into(&mut e);
    write_fields_unchecked(&mut e, record);
    e.finish().unwrap()
}

#[test]
fn agent_change_warrant_round_trips_and_uses_the_required_tag() {
    let p = payload(record(KeyId([1; 48])));
    let encoded = p.encode().unwrap();
    assert!(encoded.starts_with(b"pqvcs/agent-change-warrant/v1\0"));
    assert_eq!(Payload::<AgentChangeWarrant>::decode(&encoded).unwrap(), p);
}

#[test]
fn agent_change_warrant_nonce_boundaries_round_trip() {
    for len in [MIN_NONCE_LEN, MAX_NONCE_LEN] {
        let mut r = record(KeyId([1; 48]));
        r.nonce = vec![9; len];
        let p = payload(r);
        assert_eq!(
            Payload::<AgentChangeWarrant>::decode(&p.encode().unwrap()).unwrap(),
            p
        );
    }
}

#[test]
fn agent_change_warrant_signs_and_verifies_under_each_profile() {
    for profile in Profile::ALL {
        let key = KeyPair::generate(profile).unwrap();
        let r = record(key.key_id());
        let signed = sign_warrant(&r, &key, profile).unwrap();
        verify_warrant_device_signature(&signed, profile, key.public()).unwrap();
        assert_eq!(signed.decode_record().unwrap(), r);
        assert_eq!(
            signed.payload,
            sign_warrant(&r, &key, profile).unwrap().payload
        );
    }
}

#[test]
fn agent_change_warrant_rejects_wrong_device_key_and_wrong_profile() {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let other = KeyPair::generate(Profile::Default).unwrap();
    let strict = KeyPair::generate(Profile::Strict).unwrap();
    let r = record(key.key_id());
    assert!(matches!(
        sign_warrant(&r, &other, Profile::Default),
        Err(PrimitiveError::InvalidParams(_))
    ));
    let signed = sign_warrant(&r, &key, Profile::Default).unwrap();
    assert!(matches!(
        verify_warrant_device_signature(&signed, Profile::Default, other.public()),
        Err(PrimitiveError::Signature(SigError::KeyIdMismatch))
    ));
    assert!(matches!(
        verify_warrant_device_signature(&signed, Profile::Strict, key.public()),
        Err(PrimitiveError::ProfileMismatch { .. })
    ));
    assert!(matches!(
        sign_warrant(&r, &strict, Profile::Default),
        Err(PrimitiveError::InvalidParams(_))
    ));
}

#[test]
fn agent_change_warrant_decode_rejects_out_of_bound_fields() {
    let base = record(KeyId([1; 48]));
    let cases: Vec<(AgentChangeWarrant, &'static str)> = [Vec::new(), vec![7; 47], vec![7; 65]]
        .into_iter()
        .map(|warrant_id| {
            let mut r = base.clone();
            r.warrant_id = warrant_id;
            (r, "warrant id")
        })
        .chain([15, 65].into_iter().map(|len| {
            let mut r = base.clone();
            r.nonce = vec![9; len];
            (r, "nonce")
        }))
        .chain([15, 17].into_iter().map(|len| {
            let mut r = base.clone();
            r.repository = vec![1; len];
            (r, "repository")
        }))
        .chain([0, MAX_BRANCH_OR_TARGET_BYTES + 1].into_iter().map(|len| {
            let mut r = base.clone();
            r.branch_or_target = vec![b'a'; len];
            (r, "branch or target")
        }))
        .chain([0, MAX_RUN_BYTES + 1].into_iter().map(|len| {
            let mut r = base.clone();
            r.run = vec![b'r'; len];
            (r, "run")
        }))
        .chain([0, 47, 65].into_iter().map(|len| {
            let mut r = base.clone();
            r.delegation = vec![8; len];
            (r, "delegation")
        }))
        .collect();
    for (bad, field) in cases {
        assert!(matches!(
            payload(bad.clone()).encode(),
            Err(PrimitiveError::InvalidParams(_))
        ));
        assert_eq!(
            Payload::<AgentChangeWarrant>::decode(&unchecked_payload(&bad)),
            Err(DecodeError::InvalidValue { field })
        );
    }
}

#[test]
fn agent_change_warrant_rejects_noncanonical_or_invalid_paths() {
    let base = record(KeyId([1; 48]));
    let mut long_segment = vec![b'a'; MAX_WARRANT_PATH_SEGMENT_BYTES + 1];
    long_segment.insert(0, b'x');
    let long_path = vec![b'a'; MAX_WARRANT_PATH_BYTES + 1];
    let cases: Vec<(Vec<Vec<u8>>, &'static str)> = vec![
        (vec![b"src/z".to_vec(), b"src/a".to_vec()], "paths"),
        (vec![b"src/a".to_vec(), b"src/a".to_vec()], "paths"),
        (vec![b"src\\a".to_vec()], "path"),
        (vec![b".".to_vec()], "path"),
        (vec![b"..".to_vec()], "path"),
        (vec![b"src//a".to_vec()], "path"),
        (vec![b"src/\x80".to_vec()], "path"),
        (vec![Vec::new()], "path"),
        (vec![long_segment], "path"),
        (vec![long_path], "path"),
    ];
    for (paths, field) in cases {
        let mut bad = base.clone();
        bad.paths = paths;
        assert!(matches!(
            payload(bad.clone()).encode(),
            Err(PrimitiveError::InvalidParams(_))
        ));
        assert_eq!(
            Payload::<AgentChangeWarrant>::decode(&unchecked_payload(&bad)),
            Err(DecodeError::InvalidValue { field })
        );
    }
}

#[test]
fn agent_change_warrant_rejects_too_many_paths_before_allocation() {
    let r = record(KeyId([1; 48]));
    let mut e = Encoder::new(DomainTag::AGENT_CHANGE_WARRANT);
    strict_header().encode_into(&mut e);
    e.bytes(&r.warrant_id);
    e.bytes(&r.nonce);
    e.bytes(&r.repository);
    e.bytes(&r.branch_or_target);
    e.bytes(&r.run);
    e.bytes(&r.delegation);
    e.bytes(r.agent_key.as_bytes());
    e.bytes(r.delegator_key.as_bytes());
    e.u64(r.action.code());
    let mut bytes = e.finish().unwrap();
    bytes.extend_from_slice(&(MAX_WARRANT_PATHS as u32 + 1).to_be_bytes());
    assert_eq!(
        Payload::<AgentChangeWarrant>::decode(&bytes),
        Err(DecodeError::InvalidValue { field: "paths" })
    );
}

#[test]
fn agent_change_warrant_use_key_and_object_id_are_deterministic() {
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let r = record(key.key_id());
    let signed = sign_warrant(&r, &key, Profile::Strict).unwrap();
    for alg in HashAlgorithm::ALL {
        assert_eq!(
            warrant_object_id(&signed, alg),
            ObjectId::of_encoded(alg, &signed.payload)
        );
        assert_eq!(
            warrant_object_id(&signed, alg).digest(),
            signed.entry_id(alg).as_slice()
        );
    }
    let expected_input = [
        r.repository.as_slice(),
        r.warrant_id.as_slice(),
        r.proposal.digest(),
    ]
    .concat();
    assert_eq!(
        r.use_key.digest(),
        HashAlgorithm::Sha384.digest(&expected_input)
    );
    assert!(compute_use_key(HashAlgorithm::Sha384, &[1; 15], &r.warrant_id, &r.proposal).is_err());
}

#[test]
fn agent_change_warrant_decode_preserves_typed_wire_errors() {
    let p = payload(record(KeyId([1; 48])));
    let encoded = p.encode().unwrap();
    assert_eq!(
        Payload::<AgentChangeWarrant>::decode(&encoded[..encoded.len() - 1]),
        Err(DecodeError::LengthExceedsInput)
    );
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        Payload::<AgentChangeWarrant>::decode(&trailing),
        Err(DecodeError::TrailingBytes)
    );
    assert!(matches!(
        Payload::<AgentChangeWarrant>::decode(b"pqvcs/action/v1\0"),
        Err(DecodeError::UnknownRecord { .. })
    ));
}
