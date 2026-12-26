use pqvcs_kernel_primitives::crypto::{KeyPair, Profile, SigAlgorithm, Signature};
use pqvcs_kernel_primitives::encoding::{Canonical, Decoder, DomainTag, Encoder};
use pqvcs_kernel_primitives::error::{DecodeError, PrimitiveError, SigError};
use pqvcs_kernel_primitives::hash::HashAlgorithm;
use pqvcs_kernel_primitives::record::{
    verify_payload, Payload, Signable, SignedHeader, SignedRecord,
};

use pqvcs_kernel_primitives::crypto::{default_composite_algorithm, MLDSA87_SIGNATURE_LEN};

/// A minimal signed record for these tests.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Note {
    text: Vec<u8>,
    n: u64,
}

impl Signable for Note {
    const TAG: DomainTag = DomainTag::ACTION;
    fn encode_fields(&self, e: &mut Encoder) {
        e.bytes(&self.text);
        e.u64(self.n);
    }
    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            text: d.bytes()?.to_vec(),
            n: d.u64()?,
        })
    }
}

fn note() -> Note {
    Note {
        text: b"hello".to_vec(),
        n: 7,
    }
}

#[test]
fn header_layout() {
    let k = KeyPair::generate(Profile::Default).unwrap();
    let r = SignedRecord::sign(&note(), &k, Profile::Default).unwrap();
    let ids = k.public().component_key_ids();
    let alg = default_composite_algorithm();
    let mut expected = b"pqvcs/action/v1\0".to_vec();
    for b in [Profile::Default.id(), alg.id()] {
        expected.extend_from_slice(&u32::try_from(b.len()).unwrap().to_be_bytes());
        expected.extend_from_slice(b);
    }
    expected.extend_from_slice(&[0, 0, 0, 2]);
    for (_, id) in &ids {
        expected.extend_from_slice(&[0, 0, 0, 48]);
        expected.extend_from_slice(id.as_bytes());
    }
    expected.extend_from_slice(&[0, 0, 0, 5]);
    expected.extend_from_slice(b"hello");
    expected.extend_from_slice(&7u64.to_be_bytes());
    assert_eq!(r.payload, expected);

    let p = r.decode_payload().unwrap();
    assert_eq!(p.header, SignedHeader::for_key(k.public()));
    assert_eq!(p.record, note());
    assert_eq!(Payload::<Note>::decode(&p.encode().unwrap()).unwrap(), p);
}

#[test]
fn sign_verify_and_entry_id() {
    for profile in Profile::ALL {
        let k = KeyPair::generate(profile).unwrap();
        let a = SignedRecord::sign(&note(), &k, profile).unwrap();
        a.verify(profile, k.public()).unwrap();
        let b = SignedRecord::sign(&note(), &k, profile).unwrap();
        assert_eq!(a.payload, b.payload);
        for alg in HashAlgorithm::ALL {
            assert_eq!(a.entry_id(alg), alg.digest(&a.payload));
            assert_eq!(a.entry_id(alg), b.entry_id(alg));
        }
    }
}

#[test]
fn signing_with_a_key_of_the_other_profile_is_refused() {
    let k = KeyPair::generate(Profile::Strict).unwrap();
    assert!(matches!(
        SignedRecord::sign(&note(), &k, Profile::Default),
        Err(PrimitiveError::ProfileMismatch { .. })
    ));
}

#[test]
fn verifier_profile_must_match_the_declared_profile() {
    for (signed, configured) in [
        (Profile::Default, Profile::Strict),
        (Profile::Strict, Profile::Default),
    ] {
        let k = KeyPair::generate(signed).unwrap();
        let r = SignedRecord::sign(&note(), &k, signed).unwrap();
        match r.verify(configured, k.public()) {
            Err(PrimitiveError::ProfileMismatch { expected, found }) => {
                assert_eq!(expected, configured);
                assert_eq!(found, signed.id());
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn declared_key_ids_must_match_the_supplied_key() {
    let k = KeyPair::generate(Profile::Default).unwrap();
    let other = KeyPair::generate(Profile::Default).unwrap();
    let r = SignedRecord::sign(&note(), &k, Profile::Default).unwrap();
    assert!(matches!(
        r.verify(Profile::Default, other.public()),
        Err(PrimitiveError::Signature(SigError::KeyIdMismatch))
    ));
}

#[test]
fn declared_algorithm_must_match_the_signature() {
    let k = KeyPair::generate(Profile::Default).unwrap();
    let r = SignedRecord::sign(&note(), &k, Profile::Default).unwrap();
    for alg in SigAlgorithm::ALL {
        if alg == r.signature.alg() {
            continue;
        }
        let relabeled: SignedRecord<Note> = SignedRecord::from_parts(
            r.payload.clone(),
            Signature::new(alg, r.signature.bytes().to_vec()),
        );
        assert!(matches!(
            relabeled.verify(Profile::Default, k.public()),
            Err(PrimitiveError::Signature(SigError::AlgorithmMismatch))
        ));
    }
}

#[test]
fn other_record_types_and_bad_headers_are_rejected() {
    let k = KeyPair::generate(Profile::Default).unwrap();
    let r = SignedRecord::sign(&note(), &k, Profile::Default).unwrap();
    assert!(matches!(
        verify_payload(
            DomainTag::IDENTITY,
            Profile::Default,
            k.public(),
            &r.payload,
            &r.signature
        ),
        Err(PrimitiveError::Decode(DecodeError::UnknownRecord { .. }))
    ));
    assert!(matches!(
        verify_payload(
            DomainTag::ACTION,
            Profile::Default,
            k.public(),
            b"pqvcs/action/v1\0",
            &r.signature
        ),
        Err(PrimitiveError::Decode(DecodeError::Truncated))
    ));
}

#[test]
fn stripped_ecdsa_half_is_rejected() {
    let k = KeyPair::generate(Profile::Default).unwrap();
    let r = SignedRecord::sign(&note(), &k, Profile::Default).unwrap();
    let stripped: SignedRecord<Note> = SignedRecord::from_parts(
        r.payload.clone(),
        Signature::new(
            r.signature.alg(),
            r.signature.bytes()[..MLDSA87_SIGNATURE_LEN].to_vec(),
        ),
    );
    assert!(matches!(
        stripped.verify(Profile::Default, k.public()),
        Err(PrimitiveError::Signature(SigError::Malformed))
    ));
}

#[test]
fn header_decoding_rejects_inconsistent_headers() {
    let k = KeyPair::generate(Profile::Default).unwrap();
    let ids = SignedHeader::for_key(k.public()).component_key_ids;
    let cases = [
        (Profile::Default, SigAlgorithm::MlDsa87, ids.clone()),
        (Profile::Strict, default_composite_algorithm(), ids.clone()),
        (
            Profile::Default,
            default_composite_algorithm(),
            ids[..1].to_vec(),
        ),
        (Profile::Strict, SigAlgorithm::MlDsa87, ids.clone()),
    ];
    for (profile, alg, component_key_ids) in cases {
        let p = Payload {
            header: SignedHeader {
                profile,
                alg,
                component_key_ids,
            },
            record: note(),
        };
        assert!(matches!(
            Payload::<Note>::decode(&p.encode().unwrap()),
            Err(DecodeError::InvalidValue { .. })
        ));
    }
    let mut e = Encoder::new(DomainTag::ACTION);
    e.bytes(b"pqvcs-profile-other");
    let bytes = e.finish().unwrap();
    assert_eq!(
        Payload::<Note>::decode(&bytes),
        Err(DecodeError::InvalidValue {
            field: "profile id"
        })
    );
}

#[test]
fn debug_shows_sizes_only() {
    let k = KeyPair::generate(Profile::Strict).unwrap();
    let r = SignedRecord::sign(&note(), &k, Profile::Strict).unwrap();
    assert_eq!(
        format!("{r:?}"),
        format!(
            "SignedRecord {{ payload_len: {}, signature_alg: MlDsa87, signature_len: 4627 }}",
            r.payload.len()
        )
    );
}
