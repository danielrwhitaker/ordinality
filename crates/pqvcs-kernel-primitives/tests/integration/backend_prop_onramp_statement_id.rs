//! Statement_IDs and signature malleability for the signing on-ramp (E1,
//! design.md "Correctness Properties", Property 10).
//!
//! Neither profile gives one signature per statement, so a `.pqsig` is never
//! an identifier: the Statement_ID hashes the statement bytes only, and every
//! valid re-signing or malleated signature keeps it.

use crate::der;
use crate::strategies;
use crate::vector_file;

use der::{ecdsa_half, high_s, parse_der, with_ecdsa};
use pqvcs_kernel_primitives::artifact::{
    verify_artifact, ArtifactDigest, SignatureFile, VerifiedArtifact, VerifyOptions,
};
use pqvcs_kernel_primitives::crypto::{KeyId, Profile, Signature};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel_primitives::record::SignedRecord;
use pqvcs_kernel_primitives::{ArtifactError, SigError};
use proptest::prelude::*;
use strategies::{artifact_bytes, claims, exportable_key, hash_algorithm, secret_key_alg};

/// `file` with its signature replaced.
fn resigned(file: &SignatureFile, signature: Signature) -> SignatureFile {
    SignatureFile {
        signed: SignedRecord::from_parts(file.signed.payload.clone(), signature),
    }
}

fn verify(
    file: &SignatureFile,
    data: &[u8],
    pin: KeyId,
    name: &[u8],
) -> Result<VerifiedArtifact, ArtifactError> {
    let pins = [pin];
    let opts = VerifyOptions {
        pins: &pins,
        profile: None,
        digest_pin: None,
        expected_name: name,
        expected_repo: None,
        expected_revision: None,
        expected_tag: None,
        expected_run: None,
    };
    verify_artifact(&file.encode().unwrap(), &mut &data[..], &opts)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(crate::cases::cases(100)))]

    // Feature: signing-onramp, Property 10: Statement IDs ignore signature bytes
    #[test]
    fn prop_10_statement_ids_ignore_signature_bytes(
        alg in secret_key_alg(),
        data in artifact_bytes(),
        hash in hash_algorithm(),
        mut claims in claims(),
    ) {
        // Named, so every variant passes verification all the way through.
        let name = claims.name.get_or_insert(b"artifact".to_vec()).clone();
        let (key, _) = exportable_key(alg);
        let (digest, length) = ArtifactDigest::of_reader(hash, &mut &data[..]).unwrap();
        // Two independent signings of one statement.
        let a = SignatureFile::sign(&key, digest.clone(), length, claims.clone()).unwrap();
        let b = SignatureFile::sign(&key, digest, length, claims.clone()).unwrap();
        prop_assert_eq!(&a.signed.payload, &b.signed.payload);
        prop_assert_ne!(&a.signed.signature, &b.signed.signature);

        let mut files = vec![a.clone(), b.clone()];
        if alg.profile() == Profile::Default {
            let (sa, sb) = (&a.signed.signature, &b.signed.signature);
            files.push(resigned(&a, high_s(sa)));
            files.push(resigned(&b, high_s(sb)));
            files.push(resigned(&a, with_ecdsa(sa, ecdsa_half(sb))));
            files.push(resigned(&a, with_ecdsa(sb, ecdsa_half(sa))));
        }

        let id = a.statement_id().unwrap();
        prop_assert_eq!(id.alg(), hash);
        prop_assert_eq!(id.digest(), a.signed.entry_id(hash));
        prop_assert_eq!(&id, &ObjectId::of_encoded(hash, &a.signed.payload));
        for (i, f) in files.iter().enumerate() {
            for (j, g) in files.iter().enumerate().skip(i + 1) {
                prop_assert_ne!(&f.signed.signature, &g.signed.signature, "{} {}", i, j);
            }
            prop_assert_eq!(&f.statement_id().unwrap(), &id);
            let v = verify(f, &data, key.key_id(), &name).unwrap();
            prop_assert_eq!(&v.statement_id, &id);
        }
    }
}

/// The interim composite golden vector, which verifies in both builds.
fn interim_vector() -> (SignatureFile, Vec<u8>, KeyId, Vec<u8>) {
    let case = vector_file::parse(include_str!(
        "../../../pqvcs-kernel/vectors/onramp/signature-file-interim-composite.txt"
    ))
    .remove(0);
    (
        SignatureFile::decode(case.one("encoding")).unwrap(),
        case.one("artifact").to_vec(),
        KeyId::from_slice(case.one("key_id")).unwrap(),
        case.one("name").to_vec(),
    )
}

#[test]
fn high_s_variant_of_a_composite_signature_file_verifies_with_the_same_statement_id() {
    let (file, data, pin, name) = interim_vector();
    let original = verify(&file, &data, pin, &name).unwrap();
    let variant = resigned(&file, high_s(&file.signed.signature));
    assert_ne!(variant.encode().unwrap(), file.encode().unwrap());
    let v = verify(&variant, &data, pin, &name).expect("(r, n - s) verifies");
    assert_eq!(v.statement_id, original.statement_id);
    assert_eq!(
        variant.statement_id().unwrap(),
        file.statement_id().unwrap()
    );
    assert_eq!(v.statement_id.alg(), HashAlgorithm::Sha384);
}

#[test]
fn non_der_ecdsa_half_is_rejected() {
    let (file, data, pin, name) = interim_vector();
    let der = ecdsa_half(&file.signed.signature).to_vec();
    let (r, s) = parse_der(&der);
    let padded_s = {
        // An extra leading zero in s: the same integer, not DER.
        let mut body = der::tlv(0x02, &der::der_int(&r));
        let mut c = vec![0u8];
        c.extend(der::der_int(&s));
        body.extend(der::tlv(0x02, &c));
        der::tlv(0x30, &body)
    };
    for bad in [[&der[..], &[0]].concat(), padded_s] {
        let variant = resigned(&file, with_ecdsa(&file.signed.signature, &bad));
        let r = verify(&variant, &data, pin, &name);
        assert!(
            matches!(
                r,
                Err(ArtifactError::BadSignature(
                    SigError::EcdsaFailed | SigError::Malformed
                ))
            ),
            "{r:?}"
        );
    }
}
