use pqvcs_kernel_primitives::crypto::KeyId;
use pqvcs_kernel_primitives::encoding::{DomainTag, Encoder};
use pqvcs_kernel_primitives::error::DecodeError;
use pqvcs_kernel_primitives::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel_primitives::record::localop::{previous_operation_hash, LocalOperationRecord};
use pqvcs_kernel_primitives::record::SignedRecord;

use pqvcs_kernel_primitives::crypto::{KeyPair, Profile, SigAlgorithm};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::{Payload, SignedHeader};

fn op(signer: KeyId, previous: Vec<u8>, n: u64) -> LocalOperationRecord {
    LocalOperationRecord {
        operation_type: n,
        repository: b"acme/widgets".to_vec(),
        signer,
        delegation: None,
        agent_run: None,
        previous,
        inputs: vec![],
        outputs: vec![ObjectId::of_encoded(HashAlgorithm::Sha384, b"o")],
        client_time: n,
    }
}

#[test]
fn round_trips() {
    let mut r = op(KeyId([3; 48]), vec![0; 48], 1);
    r.delegation = Some(vec![4; 48]);
    r.agent_run = Some(b"run".to_vec());
    r.inputs = vec![ObjectId::of_encoded(HashAlgorithm::Sha512, b"i")];
    let p = Payload {
        header: SignedHeader {
            profile: Profile::Strict,
            alg: SigAlgorithm::MlDsa87,
            component_key_ids: vec![KeyId([2; 48])],
        },
        record: r,
    };
    assert_eq!(
        Payload::<LocalOperationRecord>::decode(&p.encode().unwrap()).unwrap(),
        p
    );
}

#[test]
fn delegation_and_agent_run_appear_together_and_non_empty() {
    let key = KeyPair::generate(Profile::Default).unwrap();
    for (delegation, agent_run) in [
        (Some(vec![4; 48]), None),
        (None, Some(b"run".to_vec())),
        (Some(vec![]), Some(b"run".to_vec())),
        (Some(vec![4; 48]), Some(vec![])),
        (Some(vec![]), Some(vec![])),
    ] {
        let mut r = op(key.key_id(), vec![0; 48], 1);
        r.delegation = delegation;
        r.agent_run = agent_run;
        let p = Payload {
            header: SignedHeader {
                profile: Profile::Strict,
                alg: SigAlgorithm::MlDsa87,
                component_key_ids: vec![KeyId([2; 48])],
            },
            record: r.clone(),
        };
        assert!(matches!(
            p.encode(),
            Err(pqvcs_kernel_primitives::error::PrimitiveError::InvalidParams(_))
        ));
        assert!(matches!(
            SignedRecord::sign(&r, &key, Profile::Default),
            Err(pqvcs_kernel_primitives::error::PrimitiveError::InvalidParams(_))
        ));
    }

    // Raw bytes with mismatched delegation/agent_run are also rejected on decode.
    for (delegation, agent_run) in [
        (Some(vec![4; 48].as_slice()), None),
        (None, Some(b"run".as_slice())),
    ] {
        let r = op(KeyId([3; 48]), vec![0; 48], 1);
        let header = SignedHeader {
            profile: Profile::Strict,
            alg: SigAlgorithm::MlDsa87,
            component_key_ids: vec![KeyId([2; 48])],
        };
        let mut e = Encoder::new(DomainTag::LOCAL_OP);
        header.encode_into(&mut e);
        e.u64(r.operation_type);
        e.bytes(&r.repository);
        e.bytes(r.signer.as_bytes());
        e.optional(delegation);
        e.optional(agent_run);
        e.bytes(&r.previous);
        e.list(&r.inputs, |e, id| id.encode_into(e));
        e.list(&r.outputs, |e, id| id.encode_into(e));
        e.u64(r.client_time);
        assert_eq!(
            Payload::<LocalOperationRecord>::decode(&e.finish().unwrap()),
            Err(DecodeError::InvalidValue { field: "agent run" })
        );
    }
}

#[test]
fn first_operation_links_to_the_zero_hash() {
    for alg in HashAlgorithm::ALL {
        let h = previous_operation_hash(None, alg);
        assert_eq!(h, vec![0; alg.len()]);
    }
}

#[test]
fn chain_links_hash_the_payload_and_ignore_the_signature() {
    let key = KeyPair::generate(Profile::Default).unwrap();
    for alg in HashAlgorithm::ALL {
        let first = op(key.key_id(), previous_operation_hash(None, alg), 1);
        let a = SignedRecord::sign(&first, &key, Profile::Default).unwrap();
        let b = SignedRecord::sign(&first, &key, Profile::Default).unwrap();
        assert_ne!(a.signature, b.signature);
        let link = previous_operation_hash(Some(&a), alg);
        assert_eq!(link, alg.digest(&a.payload));
        assert_eq!(link, a.entry_id(alg));
        // A fresh signature on the same payload gives the same link.
        assert_eq!(previous_operation_hash(Some(&b), alg), link);
        let second = op(key.key_id(), link.clone(), 2);
        let s = SignedRecord::sign(&second, &key, Profile::Default).unwrap();
        assert_eq!(s.decode_record().unwrap().previous, link);
    }
}
