//! Golden Key_IDs (vectors/keys/key-ids.txt), Requirements 5.3, 5.4, 5.5 and 5.7.
//!
//! The expected IDs were computed outside the kernel. If this test fails, the
//! Key_ID formula changed, and with it every signed payload's header.

use crate::vector_file;

use pqvcs_kernel_primitives::crypto::{KeyId, PublicKey, SigAlgorithm, SigAlgorithmComponent};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::{IdentityRecord, Payload};
use pqvcs_kernel_primitives::{DecodeError, SigError};
use vector_file::parse;

#[test]
fn key_id_vectors() {
    let cases = parse(include_str!(
        "../../../pqvcs-kernel/vectors/keys/key-ids.txt"
    ));
    assert_eq!(cases.len(), 3);
    for case in &cases {
        let alg = SigAlgorithm::from_id(case.one("alg")).unwrap();
        let mldsa = case.one("mldsa_pk");
        let pk = if alg.is_composite() {
            let ecdsa = case.one("ecdsa_pk");
            let pk = PublicKey::composite(alg, mldsa, ecdsa).unwrap();
            assert_eq!(pk.encode(), [mldsa, ecdsa].concat(), "{}", case.id);
            assert_eq!(pk.encode().len(), 2689);
            pk
        } else {
            PublicKey::strict(mldsa).unwrap()
        };
        assert_eq!(
            pk.key_id(),
            KeyId::from_slice(case.one("key_id")).unwrap(),
            "{}: key_id",
            case.id
        );
        let mut expected = vec![(
            SigAlgorithmComponent::MlDsa87,
            KeyId::from_slice(case.one("mldsa_key_id")).unwrap(),
        )];
        if alg.is_composite() {
            expected.push((
                SigAlgorithmComponent::EcdsaP384,
                KeyId::from_slice(case.one("ecdsa_key_id")).unwrap(),
            ));
        }
        assert_eq!(pk.component_key_ids(), expected, "{}", case.id);
        assert_eq!(PublicKey::from_encoded(alg, &pk.encode()), Ok(pk));
    }

    // The two bindings of the same public keys differ only in the composite Key_ID.
    let rfc = cases
        .iter()
        .find(|c| c.id == "composite-rfc-bound")
        .unwrap();
    let interim = cases
        .iter()
        .find(|c| c.id == "composite-interim-bound")
        .unwrap();
    assert_eq!(rfc.one("mldsa_pk"), interim.one("mldsa_pk"));
    assert_eq!(rfc.one("ecdsa_pk"), interim.one("ecdsa_pk"));
    assert_ne!(rfc.one("key_id"), interim.one("key_id"));
}

/// Requirement 5.11: an ECDSA point off P-384 is rejected when a key is built,
/// and a golden identity record carrying it no longer decodes.
#[test]
fn off_curve_ecdsa_points_are_rejected_at_decode() {
    let keys = parse(include_str!(
        "../../../pqvcs-kernel/vectors/keys/key-ids.txt"
    ));
    let rfc = keys.iter().find(|c| c.id == "composite-rfc-bound").unwrap();
    let (mldsa, ecdsa) = (rfc.one("mldsa_pk"), rfc.one("ecdsa_pk"));
    // y changed by one.
    let mut off = ecdsa.to_vec();
    *off.last_mut().unwrap() ^= 1;
    for alg in [
        SigAlgorithm::CompositeMlDsa87EcdsaP384,
        SigAlgorithm::InterimMlDsa87EcdsaP384,
    ] {
        assert!(PublicKey::composite(alg, mldsa, ecdsa).is_ok());
        assert_eq!(
            PublicKey::composite(alg, mldsa, &off),
            Err(SigError::Malformed)
        );
    }

    let records = parse(include_str!(
        "../../../pqvcs-kernel/vectors/records/identity.txt"
    ));
    let addition = records.iter().find(|c| c.id == "device-addition").unwrap();
    let golden = addition.one("encoding");
    assert!(Payload::<IdentityRecord>::decode(golden).is_ok());
    let at = golden
        .windows(ecdsa.len())
        .position(|w| w == ecdsa)
        .expect("the record carries the point");
    let mut bad = golden.to_vec();
    bad[at + ecdsa.len() - 1] ^= 1;
    assert_eq!(
        Payload::<IdentityRecord>::decode(&bad),
        Err(DecodeError::InvalidValue {
            field: "public key"
        })
    );
}
