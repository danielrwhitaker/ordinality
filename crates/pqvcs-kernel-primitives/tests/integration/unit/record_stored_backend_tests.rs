use pqvcs_kernel_primitives::crypto::{SigAlgorithm, Signature};
use pqvcs_kernel_primitives::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel_primitives::error::DecodeError;
use pqvcs_kernel_primitives::record::stored::{PublicKeyFile, StoredRecord};
use pqvcs_kernel_primitives::record::SignedRecord;

use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_kernel_primitives::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel_primitives::record::{
    op_id, op_type, previous_operation_hash, LocalOperationRecord,
};

fn op(key: &KeyPair) -> LocalOperationRecord {
    LocalOperationRecord {
        operation_type: op_type::SNAPSHOT,
        repository: vec![9; 16],
        signer: key.key_id(),
        delegation: None,
        agent_run: None,
        previous: HashAlgorithm::Sha384.zero(),
        inputs: vec![ObjectId::of_encoded(HashAlgorithm::Sha384, b"v0")],
        outputs: vec![ObjectId::of_encoded(HashAlgorithm::Sha384, b"v1")],
        client_time: 1,
    }
}

#[test]
fn layout_and_round_trip() {
    let r = StoredRecord {
        payload: b"pay".to_vec(),
        signature: Signature::new(SigAlgorithm::MlDsa87, b"sig!".to_vec()),
    };
    let mut expected = b"pqvcs/storedrecord/v1\0".to_vec();
    for field in [&b"pay"[..], b"ML-DSA-87", b"sig!"] {
        expected.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
        expected.extend_from_slice(field);
    }
    assert_eq!(r.encode().unwrap(), expected);
    assert_eq!(StoredRecord::decode(&expected).unwrap(), r);
    let mut e = Encoder::new(DomainTag::STORED_RECORD);
    e.bytes(b"pay");
    e.bytes(b"ML-DSA-65");
    e.bytes(b"sig");
    assert_eq!(
        StoredRecord::decode(&e.finish().unwrap()),
        Err(DecodeError::InvalidValue {
            field: "signature algorithm id"
        })
    );
    assert!(!format!("{r:?}").contains("sig!"));
}

#[test]
fn signed_records_round_trip_and_verify() {
    for profile in Profile::ALL {
        let key = KeyPair::generate(profile).unwrap();
        let signed = SignedRecord::sign(&op(&key), &key, profile).unwrap();
        let stored = StoredRecord::from_signed(&signed);
        let back: SignedRecord<LocalOperationRecord> =
            StoredRecord::decode(&stored.encode().unwrap())
                .unwrap()
                .to_signed()
                .unwrap();
        assert_eq!(back, signed);
        back.verify(profile, key.public()).unwrap();
        assert_eq!(back.decode_record().unwrap(), op(&key));
        assert_eq!(
            stored
                .decode_signed_payload::<LocalOperationRecord>()
                .unwrap(),
            back.decode_payload().unwrap()
        );
    }
}

#[test]
fn to_signed_rejects_another_algorithm_or_record_type() {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let signed = SignedRecord::sign(&op(&key), &key, Profile::Default).unwrap();
    for alg in SigAlgorithm::ALL {
        if alg == signed.signature.alg() {
            continue;
        }
        let stored = StoredRecord {
            payload: signed.payload.clone(),
            signature: Signature::new(alg, signed.signature.bytes().to_vec()),
        };
        assert_eq!(
            stored.to_signed::<LocalOperationRecord>().unwrap_err(),
            DecodeError::InvalidValue {
                field: "signature algorithm id"
            }
        );
        assert_eq!(
            stored
                .decode_signed_payload::<LocalOperationRecord>()
                .unwrap_err(),
            DecodeError::InvalidValue {
                field: "signature algorithm id"
            }
        );
    }
    let stored = StoredRecord::from_signed(&signed);
    assert!(matches!(
        stored.to_signed::<pqvcs_kernel_primitives::record::DelegationRecord>(),
        Err(DecodeError::UnknownRecord { .. })
    ));
}

#[test]
fn op_id_is_the_chain_link_of_the_same_record() {
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let a = SignedRecord::sign(&op(&key), &key, Profile::Strict).unwrap();
    let b = SignedRecord::sign(&op(&key), &key, Profile::Strict).unwrap();
    for alg in HashAlgorithm::ALL {
        let id = op_id(&a, alg);
        assert_eq!(id.alg(), alg);
        assert_eq!(id.digest(), previous_operation_hash(Some(&a), alg));
        assert_eq!(id, ObjectId::of_encoded(alg, &a.payload));
        // Payload only: a fresh signature gives the same Op_ID (E1).
        assert_ne!(a.signature, b.signature);
        assert_eq!(op_id(&b, alg), id);
    }
}

#[test]
fn op_type_codes() {
    assert_eq!(
        [
            op_type::INIT,
            op_type::SNAPSHOT,
            op_type::SAVE,
            op_type::UNDO,
            op_type::RESTORE,
            op_type::RUN_START,
            op_type::RUN_END,
            op_type::UNDO_RUN,
            op_type::RESCUE,
            op_type::RUN_CLOSED,
        ],
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
    );
}

#[test]
fn public_key_files_round_trip_for_every_algorithm() {
    for profile in Profile::ALL {
        let key = KeyPair::generate(profile).unwrap();
        let f = PublicKeyFile {
            key: key.public().clone(),
        };
        let enc = f.encode().unwrap();
        let mut expected = b"pqvcs/publickey/v1\0".to_vec();
        for field in [key.alg().id(), &key.public().encode()[..]] {
            expected.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
            expected.extend_from_slice(field);
        }
        assert_eq!(enc, expected);
        assert_eq!(PublicKeyFile::decode(&enc).unwrap(), f);
        let mut bad = enc.clone();
        bad.pop();
        assert!(PublicKeyFile::decode(&bad).is_err());
    }
}
