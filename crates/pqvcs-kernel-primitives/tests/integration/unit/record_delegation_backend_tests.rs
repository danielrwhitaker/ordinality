use pqvcs_kernel_primitives::crypto::{KeyId, PublicKey};
use pqvcs_kernel_primitives::encoding::{DomainTag, Encoder};
use pqvcs_kernel_primitives::error::DecodeError;
use pqvcs_kernel_primitives::record::delegation::{DelegationRecord, DelegationScope};
use pqvcs_kernel_primitives::record::{ActionType, SignedHeader};

use crate::unit::test_helpers::strict_header;
use pqvcs_kernel_primitives::crypto::{Profile, SigAlgorithm};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::Payload;

#[test]
fn round_trips_with_several_scopes() {
    let p = Payload {
        header: strict_header(),
        record: DelegationRecord {
            delegator: KeyId([1; 48]),
            agent_public_key: PublicKey::strict(&[9; 2592]).unwrap(),
            workload: b"ci".to_vec(),
            agent_run: b"run-7".to_vec(),
            scopes: vec![
                DelegationScope {
                    repository: b"acme/widgets".to_vec(),
                    patterns: vec![b"src/**".to_vec(), b"docs/*.md".to_vec()],
                    actions: vec![ActionType::Land, ActionType::Review],
                },
                DelegationScope {
                    repository: b"acme/other".to_vec(),
                    patterns: vec![],
                    actions: vec![],
                },
            ],
            not_before: 10,
            expiry: 20,
        },
    };
    assert_eq!(
        Payload::<DelegationRecord>::decode(&p.encode().unwrap()).unwrap(),
        p
    );
}

#[test]
fn unknown_action_type_in_a_scope_is_rejected() {
    let mut e = Encoder::new(DomainTag::DELEGATION);
    strict_header().encode_into(&mut e);
    e.bytes(&[1; 48]);
    PublicKey::strict(&[9; 2592])
        .unwrap()
        .encode_typed_into(&mut e);
    e.bytes(b"ci");
    e.bytes(b"run");
    e.list(&[()], |e, ()| {
        e.bytes(b"repo");
        e.list::<Vec<u8>>(&[], |_, _| {});
        e.list(&[11u64], |e, v| e.u64(*v));
    });
    e.u64(1);
    e.u64(2);
    assert_eq!(
        Payload::<DelegationRecord>::decode(&e.finish().unwrap()),
        Err(DecodeError::InvalidValue {
            field: "permitted action type"
        })
    );
}

#[test]
fn agent_key_is_typed_and_belongs_to_the_profile() {
    let ecdsa = pqvcs_kernel_primitives::crypto::keys::test_ecdsa_point(9);
    let composite =
        PublicKey::composite(SigAlgorithm::InterimMlDsa87EcdsaP384, &[9; 2592], &ecdsa).unwrap();
    let record = |agent_public_key| DelegationRecord {
        delegator: KeyId([1; 48]),
        agent_public_key,
        workload: b"ci".to_vec(),
        agent_run: b"run".to_vec(),
        scopes: vec![],
        not_before: 0,
        expiry: 1,
    };
    // A composite agent key in a strict delegation is rejected.
    let p = Payload {
        header: strict_header(),
        record: record(composite.clone()),
    };
    assert_eq!(
        Payload::<DelegationRecord>::decode(&p.encode().unwrap()),
        Err(DecodeError::InvalidValue {
            field: "public key profile"
        })
    );
    // In a default-profile delegation it round trips with its binding.
    let p = Payload {
        header: SignedHeader {
            profile: Profile::Default,
            alg: SigAlgorithm::InterimMlDsa87EcdsaP384,
            component_key_ids: vec![KeyId([2; 48]), KeyId([3; 48])],
        },
        record: record(composite),
    };
    let back = Payload::<DelegationRecord>::decode(&p.encode().unwrap()).unwrap();
    assert_eq!(back, p);
    assert_eq!(
        back.record.agent_public_key.alg(),
        SigAlgorithm::InterimMlDsa87EcdsaP384
    );
    // An unknown algorithm ID or a wrong-length key is rejected.
    for (alg, key, field) in [
        (&b"RSA"[..], vec![9u8; 2592], "public key algorithm"),
        (SigAlgorithm::MlDsa87.id(), vec![9u8; 2591], "public key"),
    ] {
        let mut e = Encoder::new(DomainTag::DELEGATION);
        strict_header().encode_into(&mut e);
        e.bytes(&[1; 48]);
        e.bytes(alg);
        e.bytes(&key);
        e.bytes(b"ci");
        e.bytes(b"run");
        e.list::<()>(&[], |_, _| {});
        e.u64(0);
        e.u64(1);
        assert_eq!(
            Payload::<DelegationRecord>::decode(&e.finish().unwrap()),
            Err(DecodeError::InvalidValue { field })
        );
    }
}
