//! RFC 10073 Appendix E known-answer tests through the kernel's public API
//! (Requirements 6.1, 6.2, 6.3, 6.7).
//!
//! The kernel signs with an empty application context, so the vector that
//! applies to it is `s`. `sWithContext` was made over an `M'` with the RFC's
//! application context and must not verify as an empty-context signature.
//!
//! In a build without `mldsa-context` the RFC algorithm can't be verified;
//! the vector must then be rejected (fail closed), never accepted.

use crate::vector_file;

use pqvcs_kernel_primitives::crypto::{
    composite_message, verify_signature, PublicKey, SigAlgorithm, Signature,
};
use pqvcs_kernel_primitives::SigError;
use vector_file::parse;

fn composite_case() -> vector_file::Case {
    let mut cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt"
    ));
    assert_eq!(cases.len(), 1);
    cases.remove(0)
}

#[cfg(feature = "mldsa-context")]
#[test]
fn composite_vector_verifies_under_the_rfc_algorithm() {
    let case = composite_case();
    let pk =
        PublicKey::from_encoded(SigAlgorithm::CompositeMlDsa87EcdsaP384, case.one("pk")).unwrap();
    let s = Signature::new(
        SigAlgorithm::CompositeMlDsa87EcdsaP384,
        case.one("s").to_vec(),
    );
    verify_signature(&pk, case.one("m"), &s).unwrap();

    // Changed message, changed half, or relabeled as interim: all rejected.
    assert!(verify_signature(&pk, b"The quick brown fox", &s).is_err());
    let mut bad = case.one("s").to_vec();
    bad[pqvcs_kernel_primitives::crypto::MLDSA87_SIGNATURE_LEN - 1] ^= 1;
    assert_eq!(
        verify_signature(
            &pk,
            case.one("m"),
            &Signature::new(SigAlgorithm::CompositeMlDsa87EcdsaP384, bad)
        ),
        Err(SigError::MlDsaFailed)
    );
    let interim_pk =
        PublicKey::from_encoded(SigAlgorithm::InterimMlDsa87EcdsaP384, case.one("pk")).unwrap();
    let relabeled = Signature::new(
        SigAlgorithm::InterimMlDsa87EcdsaP384,
        case.one("s").to_vec(),
    );
    assert_eq!(
        verify_signature(&interim_pk, case.one("m"), &relabeled),
        Err(SigError::MlDsaFailed)
    );
}

#[cfg(feature = "mldsa-context")]
#[test]
fn signature_with_application_context_is_not_an_empty_context_signature() {
    let case = composite_case();
    let pk =
        PublicKey::from_encoded(SigAlgorithm::CompositeMlDsa87EcdsaP384, case.one("pk")).unwrap();
    let s = Signature::new(
        SigAlgorithm::CompositeMlDsa87EcdsaP384,
        case.one("sWithContext").to_vec(),
    );
    assert!(verify_signature(&pk, case.one("m"), &s).is_err());
}

#[cfg(not(feature = "mldsa-context"))]
#[test]
fn without_context_support_the_rfc_vector_is_rejected() {
    let case = composite_case();
    let pk =
        PublicKey::from_encoded(SigAlgorithm::CompositeMlDsa87EcdsaP384, case.one("pk")).unwrap();
    let s = Signature::new(
        SigAlgorithm::CompositeMlDsa87EcdsaP384,
        case.one("s").to_vec(),
    );
    assert_eq!(
        verify_signature(&pk, case.one("m"), &s),
        Err(SigError::MlDsaFailed)
    );
}

#[test]
fn composite_message_matches_rfc_section_3_2() {
    // M' = Prefix || Label || len(ctx) || ctx || SHA-512(M), ctx empty.
    let m = composite_message(b"The quick brown fox jumps over the lazy dog.");
    let mut expected =
        b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA87-ECDSA-P384-SHA512".to_vec();
    expected.push(0);
    // SHA-512("The quick brown fox jumps over the lazy dog.")
    expected.extend_from_slice(
        &hex::decode(
            "91ea1245f20d46ae9a037a989f54f1f790f0a47607eeb8a14d12890cea77a1bb\
             c6c7ed9cf205e67b7f2b8fd4c7dfd3a7a8617e45f3c463d481c7e586c39ac1ed",
        )
        .unwrap(),
    );
    assert_eq!(m, expected);
}

#[test]
fn standalone_mldsa87_vector_verifies_as_a_strict_signature() {
    let mut cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/rfc10073/id-ml-dsa-87.txt"
    ));
    let case = cases.remove(0);
    let pk = PublicKey::strict(case.one("pk")).unwrap();
    let s = Signature::new(SigAlgorithm::MlDsa87, case.one("s").to_vec());
    verify_signature(&pk, case.one("m"), &s).unwrap();
    assert_eq!(
        verify_signature(&pk, b"other", &s),
        Err(SigError::StrictFailed)
    );
}
