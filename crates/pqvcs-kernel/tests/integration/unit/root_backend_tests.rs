use pqvcs_kernel::crypto::KeyPair;
use pqvcs_kernel::crypto::{KeyId, Profile, PublicKey};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::error::{DecodeError, KernelError};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::root::{
    issue_log_key_certificate, log_key_certificate_digest, LogKeyCertificate, Remaining, RootSigner,
};
use pqvcs_kernel_test_support::test_root::TestRootSigner;

use pqvcs_kernel::crypto::{default_composite_algorithm, verify_signature, SigAlgorithm};

fn log_key(profile: Profile) -> PublicKey {
    KeyPair::generate(profile).unwrap().public().clone()
}

fn cert_for(root: &TestRootSigner, log_pk: PublicKey) -> LogKeyCertificate {
    LogKeyCertificate {
        log_public_key: log_pk,
        not_before: 1_000,
        not_after: 2_000,
        root_key_id: root.public_key().key_id(),
    }
}

#[test]
fn production_flag_is_refused() {
    assert!(matches!(
        TestRootSigner::new(true),
        Err(KernelError::ProductionProfile)
    ));
    assert!(TestRootSigner::new(false).is_ok());
}

#[test]
fn signs_digests_with_a_default_profile_composite_key() {
    let root = TestRootSigner::new(false).unwrap();
    let pk = root.public_key();
    assert_eq!(pk.profile(), Profile::Default);
    assert_eq!(pk.alg(), default_composite_algorithm());
    assert!(pk.alg().is_composite());
    let digest = HashAlgorithm::Sha384.digest(b"digest");
    let signed = root.sign(&digest).unwrap();
    assert_eq!(signed.one_time_index, None);
    assert_eq!(signed.signature.alg(), pk.alg());
    verify_signature(pk, &digest, &signed.signature).unwrap();
    let other = HashAlgorithm::Sha384.digest(b"other");
    assert!(verify_signature(pk, &other, &signed.signature).is_err());
}

#[test]
fn remaining_signatures_are_unlimited() {
    let root = TestRootSigner::new(false).unwrap();
    assert_eq!(root.remaining_signatures(), Remaining::Unlimited);
    // Signing doesn't use anything up.
    root.sign(b"a").unwrap();
    root.sign(b"b").unwrap();
    assert_eq!(root.remaining_signatures(), Remaining::Unlimited);
}

#[test]
fn attestation_reports_the_test_signer_and_no_private_state() {
    let root = TestRootSigner::new(false).unwrap();
    let a = root.attest_state();
    assert_eq!(a.kind, "test-software-root");
    assert_eq!(a.remaining, Remaining::Unlimited);
    assert!(a.detail.is_empty());
}

#[test]
fn debug_prints_only_the_key_id() {
    let root = TestRootSigner::new(false).unwrap();
    let text = format!("{root:?}");
    assert!(text.contains(&hex::encode(root.public_key().key_id().as_bytes())));
    assert!(text.len() < 300, "{text}");
}

#[test]
fn the_trait_object_signs_like_the_signer() {
    let root = TestRootSigner::new(false).unwrap();
    let dynamic: &dyn RootSigner = &root;
    let sig = dynamic.sign(b"d").unwrap();
    verify_signature(dynamic.public_key(), b"d", &sig.signature).unwrap();
}

#[test]
fn certificate_layout() {
    let pk = PublicKey::strict(&[7; 2592]).unwrap();
    let cert = LogKeyCertificate {
        log_public_key: pk.clone(),
        not_before: 5,
        not_after: 9,
        root_key_id: KeyId([3; 48]),
    };
    let mut expected = b"pqvcs/logkeycert/v1\0".to_vec();
    expected.extend_from_slice(&[0, 0, 0, 48]);
    expected.extend_from_slice(pk.key_id().as_bytes());
    expected.extend_from_slice(&[0, 0, 0, 9]);
    expected.extend_from_slice(b"ML-DSA-87");
    expected.extend_from_slice(&[0, 0, 0x0a, 0x20]);
    expected.extend_from_slice(&[7; 2592]);
    expected.extend_from_slice(&[0, 0, 0, 23]);
    expected.extend_from_slice(b"pqvcs-profile-strict-v1");
    expected.extend_from_slice(&5u64.to_be_bytes());
    expected.extend_from_slice(&9u64.to_be_bytes());
    expected.extend_from_slice(&[0, 0, 0, 48]);
    expected.extend_from_slice(&[3; 48]);
    assert_eq!(cert.encode().unwrap(), expected);
    assert_eq!(LogKeyCertificate::decode(&expected).unwrap(), cert);
    assert_eq!(cert.log_key_id(), pk.key_id());
    assert_eq!(cert.profile(), Profile::Strict);
}

#[test]
fn certificates_round_trip_for_every_key_binding() {
    let mut keys = vec![
        log_key(Profile::Default),
        log_key(Profile::Strict),
        KeyPair::generate_composite(SigAlgorithm::InterimMlDsa87EcdsaP384)
            .unwrap()
            .public()
            .clone(),
    ];
    if default_composite_algorithm() == SigAlgorithm::CompositeMlDsa87EcdsaP384 {
        keys.push(
            KeyPair::generate_composite(SigAlgorithm::CompositeMlDsa87EcdsaP384)
                .unwrap()
                .public()
                .clone(),
        );
    }
    for pk in keys {
        let cert = LogKeyCertificate {
            log_public_key: pk,
            not_before: 0,
            not_after: u64::MAX,
            root_key_id: KeyId([9; 48]),
        };
        let decoded = LogKeyCertificate::decode(&cert.encode().unwrap()).unwrap();
        assert_eq!(decoded, cert);
        assert_eq!(decoded.log_public_key.alg(), cert.log_public_key.alg());
    }
}

/// A certificate written field by field, with the typed key as given.
fn raw_cert(id: &[u8], alg: &[u8], key: &[u8], profile: &[u8], root: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new(DomainTag::LOG_KEY_CERT);
    e.bytes(id);
    e.bytes(alg);
    e.bytes(key);
    e.bytes(profile);
    e.u64(1);
    e.u64(2);
    e.bytes(root);
    e.finish().unwrap()
}

#[test]
fn decoding_rejects_inconsistent_certificates() {
    let pk = log_key(Profile::Default);
    let id = pk.key_id();
    let (alg, key) = (pk.alg().id(), pk.encode());
    let default = Profile::Default.id();
    let invalid = |field| Err(DecodeError::InvalidValue { field });
    let decode = |b: Vec<u8>| LogKeyCertificate::decode(&b);
    assert!(decode(raw_cert(id.as_bytes(), alg, &key, default, &[1; 48])).is_ok());

    // The stated Key_ID is not the key's.
    let mut other_id = *id.as_bytes();
    other_id[0] ^= 1;
    assert_eq!(
        decode(raw_cert(&other_id, alg, &key, default, &[1; 48])),
        invalid("log public key")
    );
    // Another profile's ID for a composite key.
    assert_eq!(
        decode(raw_cert(
            id.as_bytes(),
            alg,
            &key,
            Profile::Strict.id(),
            &[1; 48]
        )),
        invalid("public key profile")
    );
    // An unknown profile, and Key_IDs of the wrong length.
    assert_eq!(
        decode(raw_cert(
            id.as_bytes(),
            alg,
            &key,
            b"pqvcs-profile-other",
            &[1; 48]
        )),
        invalid("profile id")
    );
    assert_eq!(
        decode(raw_cert(&[0; 47], alg, &key, default, &[1; 48])),
        invalid("log key id")
    );
    assert_eq!(
        decode(raw_cert(id.as_bytes(), alg, &key, default, &[1; 49])),
        invalid("root key id")
    );
    // An unknown algorithm, and a key of the wrong length for its algorithm.
    for bad_alg in [&b"ML-DSA-65"[..], b""] {
        assert_eq!(
            decode(raw_cert(id.as_bytes(), bad_alg, &key, default, &[1; 48])),
            invalid("public key algorithm")
        );
    }
    assert_eq!(
        decode(raw_cert(
            id.as_bytes(),
            alg,
            &key[..key.len() - 1],
            default,
            &[1; 48]
        )),
        invalid("public key")
    );
    assert_eq!(
        decode(raw_cert(
            id.as_bytes(),
            SigAlgorithm::MlDsa87.id(),
            &key,
            default,
            &[1; 48]
        )),
        invalid("public key")
    );

    // Trailing bytes and every strict prefix of a good certificate.
    let good = LogKeyCertificate {
        log_public_key: pk.clone(),
        not_before: 1,
        not_after: 2,
        root_key_id: KeyId([1; 48]),
    }
    .encode()
    .unwrap();
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(
        LogKeyCertificate::decode(&longer),
        Err(DecodeError::TrailingBytes)
    );
    for n in 0..good.len() {
        assert!(
            matches!(
                LogKeyCertificate::decode(&good[..n]),
                Err(DecodeError::Truncated
                    | DecodeError::LengthExceedsInput
                    | DecodeError::CountExceedsInput)
            ),
            "prefix of {n} bytes"
        );
    }
}

#[test]
fn the_binding_is_taken_from_the_certificate_not_guessed() {
    // The same key bytes under the interim ID, with the RFC-bound Key_ID:
    // rejected, although the other binding would match the Key_ID.
    let ecdsa = pqvcs_kernel::crypto::keys::test_ecdsa_point(5);
    let rfc =
        PublicKey::composite(SigAlgorithm::CompositeMlDsa87EcdsaP384, &[5; 2592], &ecdsa).unwrap();
    let interim = SigAlgorithm::InterimMlDsa87EcdsaP384;
    let bytes = raw_cert(
        rfc.key_id().as_bytes(),
        interim.id(),
        &rfc.encode(),
        Profile::Default.id(),
        &[1; 48],
    );
    assert_eq!(
        LogKeyCertificate::decode(&bytes),
        Err(DecodeError::InvalidValue {
            field: "log public key"
        })
    );
    // Named with its own binding, it decodes to that binding.
    let bytes = raw_cert(
        rfc.key_id().as_bytes(),
        rfc.alg().id(),
        &rfc.encode(),
        Profile::Default.id(),
        &[1; 48],
    );
    assert_eq!(
        LogKeyCertificate::decode(&bytes).unwrap().log_public_key,
        rfc
    );
}

#[test]
fn root_digest_is_sha384_of_the_tagged_encoding() {
    let digest = log_key_certificate_digest(b"abc").unwrap();
    let mut expected = b"pqvcs/rootdigest/v1\0".to_vec();
    expected.extend_from_slice(&[0, 0, 0, 3]);
    expected.extend_from_slice(b"abc");
    assert_eq!(digest, HashAlgorithm::Sha384.digest(&expected));
    assert_eq!(digest.len(), 48);
}

#[test]
fn issued_certificates_carry_the_roots_signature_over_the_root_digest() {
    let root = TestRootSigner::new(false).unwrap();
    let cert = cert_for(&root, log_key(Profile::Default));
    let issued = issue_log_key_certificate(&root, &cert).unwrap();
    assert_eq!(issued.certificate, cert.encode().unwrap());
    assert_eq!(issued.decode_certificate().unwrap(), cert);
    let digest = issued.digest().unwrap();
    assert_eq!(
        digest,
        log_key_certificate_digest(&cert.encode().unwrap()).unwrap()
    );
    verify_signature(root.public_key(), &digest, &issued.signature.signature).unwrap();
    // The signature is over the digest, not over the certificate bytes.
    assert!(verify_signature(
        root.public_key(),
        &issued.certificate,
        &issued.signature.signature
    )
    .is_err());
    // Another certificate's digest doesn't verify.
    let mut other = cert.clone();
    other.not_after += 1;
    let other_digest = log_key_certificate_digest(&other.encode().unwrap()).unwrap();
    assert!(verify_signature(
        root.public_key(),
        &other_digest,
        &issued.signature.signature
    )
    .is_err());
}

#[test]
fn issuing_refuses_a_certificate_that_names_another_root() {
    let root = TestRootSigner::new(false).unwrap();
    let other = TestRootSigner::new(false).unwrap();
    let cert = cert_for(&other, log_key(Profile::Strict));
    assert!(matches!(
        issue_log_key_certificate(&root, &cert),
        Err(KernelError::Certificate(_))
    ));
}

#[test]
fn issuing_refuses_an_inverted_validity_period() {
    let root = TestRootSigner::new(false).unwrap();
    let mut cert = cert_for(&root, log_key(Profile::Default));
    cert.not_before = 3;
    cert.not_after = 2;
    assert!(matches!(
        issue_log_key_certificate(&root, &cert),
        Err(KernelError::Certificate(_))
    ));
    // A single instant is a valid period.
    cert.not_after = 3;
    issue_log_key_certificate(&root, &cert).unwrap();
}
