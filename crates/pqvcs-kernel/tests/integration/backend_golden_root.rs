//! Golden Log_Key_Certificates (vectors/root/log-key-cert.txt), Requirements 10.10 and 13.6.
//!
//! The expected bytes and digests were computed outside the kernel. If this
//! test fails, the certificate encoding or the root digest changed, and every
//! certificate a root has signed stops verifying.
use pqvcs_kernel_test_support::vector_file;

use pqvcs_kernel::crypto::{KeyId, Profile, PublicKey, SigAlgorithm};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::root::{log_key_certificate_digest, LogKeyCertificate};
use vector_file::parse;

#[test]
fn log_key_certificate_vectors() {
    let cases = parse(include_str!("../../vectors/root/log-key-cert.txt"));
    assert_eq!(cases.len(), 3);
    for case in &cases {
        let alg = SigAlgorithm::from_id(case.one("alg")).unwrap();
        let log_public_key = if alg.is_composite() {
            PublicKey::composite(alg, case.one("mldsa_pk"), case.one("ecdsa_pk")).unwrap()
        } else {
            PublicKey::strict(case.one("mldsa_pk")).unwrap()
        };
        let cert = LogKeyCertificate {
            log_public_key,
            not_before: case.u64("not_before"),
            not_after: case.u64("not_after"),
            root_key_id: KeyId::from_slice(case.one("root_key_id")).unwrap(),
        };
        let encoding = case.one("encoding");
        assert_eq!(cert.encode().unwrap(), encoding, "{}: encoding", case.id);
        assert_eq!(
            cert.log_key_id(),
            KeyId::from_slice(case.one("log_key_id")).unwrap(),
            "{}: log_key_id",
            case.id
        );
        assert_eq!(cert.profile().id(), case.one("profile"), "{}", case.id);
        assert_eq!(
            LogKeyCertificate::decode(encoding).unwrap(),
            cert,
            "{}: decode",
            case.id
        );
        // The root signs SHA-384 of the ROOT_DIGEST-tagged encoding.
        assert_eq!(
            HashAlgorithm::Sha384.digest(case.one("digest_input")),
            case.one("digest"),
            "{}: digest of digest_input",
            case.id
        );
        assert_eq!(
            log_key_certificate_digest(encoding).unwrap(),
            case.one("digest"),
            "{}: root digest",
            case.id
        );
    }
    // The two bindings of the same public keys differ in the Key_ID and the
    // typed key's algorithm ID, so in the certificate and its digest, and
    // decoding rebuilds each key with the binding the certificate names.
    let rfc = cases
        .iter()
        .find(|c| c.id == "composite-rfc-bound")
        .unwrap();
    let interim = cases
        .iter()
        .find(|c| c.id == "composite-interim-bound")
        .unwrap();
    assert_ne!(rfc.one("encoding"), interim.one("encoding"));
    assert_ne!(rfc.one("digest"), interim.one("digest"));
    let decoded = |c: &vector_file::Case| LogKeyCertificate::decode(c.one("encoding")).unwrap();
    assert_eq!(
        decoded(rfc).log_public_key.alg(),
        SigAlgorithm::CompositeMlDsa87EcdsaP384
    );
    assert_eq!(
        decoded(interim).log_public_key.alg(),
        SigAlgorithm::InterimMlDsa87EcdsaP384
    );
    let strict = cases.iter().find(|c| c.id == "strict").unwrap();
    assert_eq!(decoded(strict).profile(), Profile::Strict);
}
