use pqvcs_kernel_primitives::crypto::KeyId;
use pqvcs_kernel_primitives::encoding::{DomainTag, Encoder};
use pqvcs_kernel_primitives::error::DecodeError;
use pqvcs_kernel_primitives::hash::ObjectId;
use pqvcs_kernel_primitives::record::action::{ActionRecord, ActionScope, ActionType, Base};

use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::hash::HashAlgorithm;
use pqvcs_kernel_primitives::record::action::encode_optional_object_id;
use pqvcs_kernel_primitives::record::{Payload, SignedHeader, SignedRecord};

fn record() -> ActionRecord {
    ActionRecord {
        action_type: ActionType::Land,
        actor: KeyId([1; 48]),
        device: b"laptop".to_vec(),
        delegation: None,
        agent_run: None,
        scope: ActionScope {
            repository: b"repo".to_vec(),
            paths: vec![b"src/a.rs".to_vec()],
        },
        base: None,
        inputs: vec![],
        outputs: vec![ObjectId::of_encoded(HashAlgorithm::Sha384, b"x")],
        intent: None,
        client_time: 5,
    }
}

fn payload(record: ActionRecord) -> Payload<ActionRecord> {
    Payload {
        header: SignedHeader {
            profile: Profile::Strict,
            alg: pqvcs_kernel_primitives::crypto::SigAlgorithm::MlDsa87,
            component_key_ids: vec![KeyId([2; 48])],
        },
        record,
    }
}

#[test]
fn action_type_codes_are_one_to_ten() {
    let codes: Vec<u64> = ActionType::ALL.iter().map(ActionType::code).collect();
    assert_eq!(codes, (1..=10).collect::<Vec<_>>());
    for t in ActionType::ALL {
        assert_eq!(ActionType::from_code(t.code()), Some(t));
    }
    assert_eq!(ActionType::from_code(0), None);
    assert_eq!(ActionType::from_code(11), None);
}

#[test]
fn unknown_action_type_is_rejected() {
    let p = payload(record());
    let mut bytes = p.encode().unwrap();
    // The action type is the first u64 after the header; its last byte is 1.
    let header_len = {
        let mut e = Encoder::new(DomainTag::ACTION);
        p.header.encode_into(&mut e);
        e.finish().unwrap().len()
    };
    assert_eq!(bytes[header_len + 7], 1);
    bytes[header_len + 7] = 11;
    assert_eq!(
        Payload::<ActionRecord>::decode(&bytes),
        Err(DecodeError::InvalidValue {
            field: "action type"
        })
    );
}

#[test]
fn no_base_has_one_encoding() {
    let mut r = record();
    r.base = Some(Base {
        index: 0,
        entry_id: vec![9; 48],
    });
    let p = payload(r);
    assert_eq!(
        Payload::<ActionRecord>::decode(&p.encode().unwrap()).unwrap(),
        p
    );
    // Empty Base.entry_id is refused at encode time for any index.
    for index in [0, 3] {
        let mut r = record();
        r.base = Some(Base {
            index,
            entry_id: vec![],
        });
        assert!(matches!(
            payload(r).encode(),
            Err(pqvcs_kernel_primitives::error::PrimitiveError::InvalidParams(_))
        ));
    }
    // Index 3 with an empty Entry_ID in raw bytes is not a valid "no base".
    let mut r = record();
    r.base = Some(Base {
        index: 3,
        entry_id: vec![9; 48],
    });
    let p = payload(r);
    let mut e = Encoder::new(DomainTag::ACTION);
    p.header.encode_into(&mut e);
    e.u64(p.record.action_type.code());
    e.bytes(p.record.actor.as_bytes());
    e.bytes(&p.record.device);
    e.optional(p.record.delegation.as_deref());
    e.optional(p.record.agent_run.as_deref());
    e.bytes(&p.record.scope.repository);
    e.list(&p.record.scope.paths, |e, path| e.bytes(path));
    e.u64(3);
    e.absent();
    e.list(&p.record.inputs, |e, id| id.encode_into(e));
    e.list(&p.record.outputs, |e, id| id.encode_into(e));
    encode_optional_object_id(&mut e, p.record.intent.as_ref());
    e.u64(p.record.client_time);
    let raw = e.finish().unwrap();
    assert_eq!(
        Payload::<ActionRecord>::decode(&raw),
        Err(DecodeError::InvalidValue { field: "base" })
    );
}

#[test]
fn optional_fields_round_trip() {
    let mut r = record();
    r.delegation = Some(vec![3; 48]);
    r.agent_run = Some(b"run-1".to_vec());
    r.intent = Some(ObjectId::of_encoded(HashAlgorithm::Sha512, b"intent"));
    r.base = Some(Base {
        index: 12,
        entry_id: vec![4; 48],
    });
    r.inputs = vec![ObjectId::of_encoded(HashAlgorithm::Sha384, b"in")];
    let p = payload(r);
    assert_eq!(
        Payload::<ActionRecord>::decode(&p.encode().unwrap()).unwrap(),
        p
    );
}

#[test]
fn delegation_and_agent_run_appear_together_and_non_empty() {
    let key = KeyPair::generate(Profile::Default).unwrap();
    for (delegation, agent_run) in [
        (Some(vec![3; 48]), None),
        (None, Some(b"run".to_vec())),
        (Some(vec![]), Some(b"run".to_vec())),
        (Some(vec![3; 48]), Some(vec![])),
        (Some(vec![]), Some(vec![])),
    ] {
        let mut r = record();
        r.actor = key.key_id();
        r.delegation = delegation;
        r.agent_run = agent_run;
        assert!(matches!(
            payload(r.clone()).encode(),
            Err(pqvcs_kernel_primitives::error::PrimitiveError::InvalidParams(_))
        ));
        assert!(matches!(
            SignedRecord::sign(&r, &key, Profile::Default),
            Err(pqvcs_kernel_primitives::error::PrimitiveError::InvalidParams(_))
        ));
    }

    // Raw bytes with mismatched delegation/agent_run are also rejected on decode.
    for (delegation, agent_run) in [
        (Some(vec![3; 48].as_slice()), None),
        (None, Some(b"run".as_slice())),
    ] {
        let p = payload(record());
        let mut e = Encoder::new(DomainTag::ACTION);
        p.header.encode_into(&mut e);
        e.u64(p.record.action_type.code());
        e.bytes(p.record.actor.as_bytes());
        e.bytes(&p.record.device);
        e.optional(delegation);
        e.optional(agent_run);
        e.bytes(&p.record.scope.repository);
        e.list(&p.record.scope.paths, |e, path| e.bytes(path));
        e.u64(0);
        e.absent();
        e.list(&p.record.inputs, |e, id| id.encode_into(e));
        e.list(&p.record.outputs, |e, id| id.encode_into(e));
        encode_optional_object_id(&mut e, p.record.intent.as_ref());
        e.u64(p.record.client_time);
        assert_eq!(
            Payload::<ActionRecord>::decode(&e.finish().unwrap()),
            Err(DecodeError::InvalidValue { field: "agent run" })
        );
    }
}

#[test]
fn signed_action_verifies() {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let mut r = record();
    r.actor = key.key_id();
    let s = SignedRecord::sign(&r, &key, Profile::Default).unwrap();
    s.verify(Profile::Default, key.public()).unwrap();
    assert_eq!(s.decode_record().unwrap(), r);
}
