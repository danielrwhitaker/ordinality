use aws_lc_rs::digest;
use pqvcs_kernel_primitives::crypto::backend::{
    default_backend, MlDsaBackend, MLDSA87_SIGNATURE_LEN,
};
use pqvcs_kernel_primitives::crypto::keys::{KeyPair, PublicKey, SigAlgorithm};
use pqvcs_kernel_primitives::error::{PrimitiveError, SigError};

use pqvcs_kernel_primitives::crypto::backend::AwsLcRsBackend;
use pqvcs_kernel_primitives::crypto::keys::{
    composite_algorithm_for, default_composite_algorithm, EcdsaPrivate, MlDsaPrivate, Profile,
    MLDSA_SEED_LEN,
};
use pqvcs_kernel_primitives::crypto::sign::{
    composite_message, verify_signature, verify_with, Signature, MAX_ECDSA_P384_DER_LEN,
};

fn field(text: &str, name: &str) -> Vec<u8> {
    let line = text
        .lines()
        .find(|l| l.split_once(" = ").map(|(k, _)| k) == Some(name))
        .unwrap();
    hex::decode(line.split_once(" = ").unwrap().1).unwrap()
}

const COMPOSITE: &str =
    include_str!("../../../../pqvcs-kernel/vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt");
const MLDSA87: &str = include_str!("../../../../pqvcs-kernel/vectors/rfc10073/id-ml-dsa-87.txt");

fn rfc_key_pair(alg: SigAlgorithm) -> KeyPair {
    let sk = field(COMPOSITE, "sk");
    let (seed, ec_der) = sk.split_at(MLDSA_SEED_LEN);
    let mldsa = MlDsaPrivate::from_seed(seed.try_into().unwrap()).unwrap();
    let ecdsa = EcdsaPrivate::from_private_key_der(ec_der).unwrap();
    KeyPair::from_parts(alg, mldsa, Some(ecdsa)).unwrap()
}

#[test]
fn composite_message_layout() {
    let m = composite_message(b"payload");
    assert_eq!(m.len(), 32 + 33 + 1 + 64);
    assert_eq!(&m[..32], b"CompositeAlgorithmSignatures2025");
    assert_eq!(&m[32..65], b"COMPSIG-MLDSA87-ECDSA-P384-SHA512");
    assert_eq!(m[65], 0);
    assert_eq!(
        &m[66..],
        digest::digest(&digest::SHA512, b"payload").as_ref()
    );
}

#[test]
fn algorithm_id_selection_per_backend() {
    assert_eq!(
        composite_algorithm_for(&AwsLcRsBackend),
        SigAlgorithm::InterimMlDsa87EcdsaP384
    );
    #[cfg(feature = "mldsa-context")]
    assert_eq!(
        composite_algorithm_for(&pqvcs_kernel_primitives::crypto::backend::AwsLcSysContextBackend),
        SigAlgorithm::CompositeMlDsa87EcdsaP384
    );
    assert_eq!(
        default_composite_algorithm(),
        composite_algorithm_for(default_backend())
    );
    let k = KeyPair::generate(Profile::Default).unwrap();
    let sig = k.sign(b"p").unwrap();
    assert_eq!(sig.alg(), default_composite_algorithm());
    if default_backend().supports_context() {
        assert_eq!(sig.alg(), SigAlgorithm::CompositeMlDsa87EcdsaP384);
    } else {
        assert_eq!(sig.alg(), SigAlgorithm::InterimMlDsa87EcdsaP384);
    }
}

#[test]
fn sign_and_verify_round_trip_for_every_algorithm_this_build_can_sign() {
    let mut keys = vec![
        KeyPair::generate(Profile::Default).unwrap(),
        KeyPair::generate(Profile::Strict).unwrap(),
        KeyPair::generate_composite(SigAlgorithm::InterimMlDsa87EcdsaP384).unwrap(),
    ];
    if default_backend().supports_context() {
        keys.push(KeyPair::generate_composite(SigAlgorithm::CompositeMlDsa87EcdsaP384).unwrap());
    }
    for k in &keys {
        let sig = k.sign(b"payload").unwrap();
        assert_eq!(sig.alg(), k.alg());
        if k.alg().is_composite() {
            assert!(sig.bytes().len() > MLDSA87_SIGNATURE_LEN);
            assert!(sig.bytes().len() <= MLDSA87_SIGNATURE_LEN + MAX_ECDSA_P384_DER_LEN);
            assert_eq!(sig.bytes()[MLDSA87_SIGNATURE_LEN], 0x30, "DER sequence");
        } else {
            assert_eq!(sig.bytes().len(), MLDSA87_SIGNATURE_LEN);
        }
        verify_signature(k.public(), b"payload", &sig).unwrap();
        assert!(verify_signature(k.public(), b"payloaD", &sig).is_err());
    }
}

#[test]
fn signing_under_another_algorithm_is_refused() {
    let k = KeyPair::generate_composite(SigAlgorithm::InterimMlDsa87EcdsaP384).unwrap();
    for other in [
        SigAlgorithm::CompositeMlDsa87EcdsaP384,
        SigAlgorithm::MlDsa87,
    ] {
        assert!(matches!(
            k.sign_as(other, b"p"),
            Err(PrimitiveError::Signature(SigError::AlgorithmMismatch))
        ));
    }
    let s = KeyPair::generate(Profile::Strict).unwrap();
    assert!(matches!(
        s.sign_as(SigAlgorithm::InterimMlDsa87EcdsaP384, b"p"),
        Err(PrimitiveError::Signature(SigError::AlgorithmMismatch))
    ));
}

#[test]
fn signature_algorithm_must_match_the_key_binding() {
    let k = KeyPair::generate(Profile::Default).unwrap();
    let sig = k.sign(b"p").unwrap();
    for other in SigAlgorithm::ALL {
        if other != sig.alg() {
            let relabeled = Signature::new(other, sig.bytes().to_vec());
            assert_eq!(
                verify_signature(k.public(), b"p", &relabeled),
                Err(SigError::AlgorithmMismatch)
            );
        }
    }
}

#[test]
fn interim_signature_labeled_with_the_rfc_id_is_rejected() {
    // The same component keys bound to each algorithm.
    let interim = rfc_key_pair(SigAlgorithm::InterimMlDsa87EcdsaP384);
    let rfc_pk = rfc_key_pair(SigAlgorithm::CompositeMlDsa87EcdsaP384)
        .public()
        .clone();
    let sig = interim.sign(b"p").unwrap();
    verify_signature(interim.public(), b"p", &sig).unwrap();
    let relabeled = Signature::new(
        SigAlgorithm::CompositeMlDsa87EcdsaP384,
        sig.bytes().to_vec(),
    );
    assert_eq!(
        verify_signature(&rfc_pk, b"p", &relabeled),
        Err(SigError::MlDsaFailed)
    );
}

#[test]
fn both_halves_are_required() {
    let k = KeyPair::generate(Profile::Default).unwrap();
    let sig = k.sign(b"p").unwrap();
    let (mldsa, ecdsa) = sig.bytes().split_at(MLDSA87_SIGNATURE_LEN);
    let alg = sig.alg();
    for bytes in [
        mldsa.to_vec(),
        ecdsa.to_vec(),
        Vec::new(),
        [mldsa, ecdsa, &[0]].concat(),
        [mldsa, &[0x30; MAX_ECDSA_P384_DER_LEN + 1][..]].concat(),
    ] {
        assert!(verify_signature(k.public(), b"p", &Signature::new(alg, bytes)).is_err());
    }
    let mut bad = sig.bytes().to_vec();
    bad[0] ^= 1;
    assert_eq!(
        verify_signature(k.public(), b"p", &Signature::new(alg, bad)),
        Err(SigError::MlDsaFailed)
    );
    let mut bad = sig.bytes().to_vec();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify_signature(k.public(), b"p", &Signature::new(alg, bad)),
        Err(SigError::EcdsaFailed)
    );
}

#[test]
fn strict_failures_are_reported_as_strict() {
    let k = KeyPair::generate(Profile::Strict).unwrap();
    let sig = k.sign(b"p").unwrap();
    assert_eq!(
        verify_signature(k.public(), b"q", &sig),
        Err(SigError::StrictFailed)
    );
    let short = Signature::new(SigAlgorithm::MlDsa87, sig.bytes()[1..].to_vec());
    assert_eq!(
        verify_signature(k.public(), b"p", &short),
        Err(SigError::Malformed)
    );
}

#[test]
fn strict_signature_is_pure_mldsa_over_the_payload() {
    // The standalone RFC 10073 ML-DSA-87 vector is pure ML-DSA-87 with an
    // empty context, which is exactly the Strict_Profile signature.
    let pk = PublicKey::strict(&field(MLDSA87, "pk")).unwrap();
    let m = field(MLDSA87, "m");
    let s = Signature::new(SigAlgorithm::MlDsa87, field(MLDSA87, "s"));
    verify_signature(&pk, &m, &s).unwrap();
    for b in [&AwsLcRsBackend as &dyn MlDsaBackend, default_backend()] {
        verify_with(b, &pk, &m, &s).unwrap();
    }
}

#[cfg(feature = "mldsa-context")]
#[test]
fn rfc_private_key_signs_and_the_rfc_vector_verifies_through_the_kernel() {
    // RFC 10073 Appendix E: verify `s`, then load `sk`, sign and verify.
    let k = rfc_key_pair(SigAlgorithm::CompositeMlDsa87EcdsaP384);
    assert_eq!(k.public().encode(), field(COMPOSITE, "pk"));
    let m = field(COMPOSITE, "m");
    let s = Signature::new(
        SigAlgorithm::CompositeMlDsa87EcdsaP384,
        field(COMPOSITE, "s"),
    );
    verify_signature(k.public(), &m, &s).unwrap();
    let fresh = k.sign(&m).unwrap();
    verify_signature(k.public(), &m, &fresh).unwrap();
}

#[test]
fn a_backend_without_context_support_never_signs_under_the_rfc_id() {
    // A key generated by aws-lc-rs and bound to the RFC algorithm can't sign:
    // the backend refuses the label rather than producing an interim signature.
    let mldsa = AwsLcRsBackend.generate().unwrap();
    let ecdsa = EcdsaPrivate::generate().unwrap();
    let k =
        KeyPair::from_parts(SigAlgorithm::CompositeMlDsa87EcdsaP384, mldsa, Some(ecdsa)).unwrap();
    assert!(matches!(
        k.sign(b"p"),
        Err(PrimitiveError::ContextUnavailable)
    ));
}

#[test]
fn composite_signature_preallocates_without_reallocation() {
    let k = KeyPair::generate(Profile::Default).unwrap();
    let sig = k.sign(b"payload").unwrap();
    assert_eq!(
        sig.bytes_capacity(),
        MLDSA87_SIGNATURE_LEN + MAX_ECDSA_P384_DER_LEN
    );
    verify_signature(k.public(), b"payload", &sig).unwrap();
}
