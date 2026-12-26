//! Verification properties of the signing on-ramp (design.md, "Correctness
//! Properties"). Each case signs with a fresh Exportable_Key.

use crate::reference;
use crate::strategies;

use pqvcs_kernel_primitives::artifact::{
    verify_artifact, ArtifactDigest, Claims, SignatureFile, VerifiedArtifact, VerifyOptions,
};
use pqvcs_kernel_primitives::crypto::{KeyId, KeyPair};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::hash::HashAlgorithm;
use pqvcs_kernel_primitives::ArtifactError;
use proptest::prelude::*;
use reference::hash::digest_by_name;
use strategies::{artifact_bytes, claims, exportable_key, hash_algorithm, secret_key_alg};

fn signing() -> ProptestConfig {
    ProptestConfig::with_cases(crate::cases::cases(100))
}

/// Claims that always carry an artifact name.
fn named_claims() -> impl Strategy<Value = Claims> {
    (claims(), prop::collection::vec(any::<u8>(), 1..64)).prop_map(|(mut c, name)| {
        c.name.get_or_insert(name);
        c
    })
}

/// The reference digest of `data`.
fn spec_digest(alg: HashAlgorithm, data: &[u8]) -> ArtifactDigest {
    let name = match alg {
        HashAlgorithm::Sha384 => "sha384",
        HashAlgorithm::Sha512 => "sha512",
    };
    ArtifactDigest::new(alg, &digest_by_name(name, data)).unwrap()
}

/// Signs `data` the way the tool does: a streaming digest, then the statement.
fn sign(key: &KeyPair, hash: HashAlgorithm, data: &[u8], claims: Claims) -> Vec<u8> {
    let (digest, length) = ArtifactDigest::of_reader(hash, &mut &data[..]).unwrap();
    SignatureFile::sign(key, digest, length, claims)
        .unwrap()
        .encode()
        .unwrap()
}

/// Verifies with `pins`, the signer's own profile and no digest pin.
fn verify(
    file: &[u8],
    data: &[u8],
    pins: &[KeyId],
    name: &[u8],
    tag: Option<&[u8]>,
) -> Result<VerifiedArtifact, ArtifactError> {
    let opts = VerifyOptions {
        pins,
        profile: None,
        digest_pin: None,
        expected_name: name,
        expected_repo: None,
        expected_revision: None,
        expected_tag: tag,
        expected_run: None,
    };
    verify_artifact(file, &mut &data[..], &opts)
}

proptest! {
    #![proptest_config(signing())]

    // Feature: signing-onramp, Property 6: Honest signatures verify under the pinned key
    #[test]
    fn prop_6_honest_signatures_verify_under_the_pinned_key(
        alg in secret_key_alg(),
        data in artifact_bytes(),
        hash in hash_algorithm(),
        claims in named_claims(),
        expect_tag in any::<bool>(),
    ) {
        let (key, _) = exportable_key(alg);
        let file = sign(&key, hash, &data, claims.clone());
        let name = claims.name.clone().unwrap();
        let tag = claims.release_tag.as_deref().filter(|_| expect_tag);
        let v = verify(&file, &data, &[key.key_id()], &name, tag).unwrap();
        prop_assert_eq!(&v.digest, &spec_digest(hash, &data));
        prop_assert_eq!(v.length, data.len() as u64);
        prop_assert_eq!(v.key_id, key.key_id());
        prop_assert_eq!(v.profile, alg.profile());
        prop_assert_eq!(v.alg, alg);
        prop_assert_eq!(&v.claims, &claims);
    }
}

// ---- Property 7 (task 3.8) ----

/// Where the statement bytes start inside a Signature_File encoding: the tag,
/// its zero byte and the 4-byte length.
const STATEMENT_OFFSET: usize = "pqvcs/artifactsigfile/v1".len() + 1 + 4;

proptest! {
    #![proptest_config(signing())]

    // Feature: signing-onramp, Property 7: Any changed byte, name or tag is rejected
    #[test]
    fn prop_7_any_changed_byte_name_or_tag_is_rejected(
        alg in secret_key_alg(),
        data in artifact_bytes(),
        hash in hash_algorithm(),
        claims in named_claims(),
        at in any::<prop::sample::Index>(),
        flip in 1u8..=255,
        extra in prop::collection::vec(any::<u8>(), 1..8),
        statement_at in any::<prop::sample::Index>(),
        signature_at in any::<prop::sample::Index>(),
        other_name in prop::collection::vec(any::<u8>(), 0..64),
        other_tag in prop::collection::vec(any::<u8>(), 0..16),
    ) {
        let (key, _) = exportable_key(alg);
        let pins = [key.key_id()];
        let name = claims.name.clone().unwrap();
        let file = sign(&key, hash, &data, claims.clone());
        prop_assert!(verify(&file, &data, &pins, &name, None).is_ok());

        // The artifact: one byte changed, bytes appended, bytes cut off.
        if !data.is_empty() {
            let i = at.index(data.len());
            let mut changed = data.clone();
            changed[i] ^= flip;
            prop_assert!(matches!(
                verify(&file, &changed, &pins, &name, None),
                Err(ArtifactError::DigestMismatch)
            ));
            prop_assert!(matches!(
                verify(&file, &data[..i], &pins, &name, None),
                Err(ArtifactError::LengthMismatch { .. })
            ), "expected a length mismatch");
        }
        let longer = [&data[..], &extra].concat();
        prop_assert!(matches!(
            verify(&file, &longer, &pins, &name, None),
            Err(ArtifactError::LengthMismatch { .. })
        ), "expected a length mismatch");

        // One byte of the statement, or of the signature, inside the file.
        let parsed = SignatureFile::decode(&file).unwrap();
        let statement_len = parsed.signed.payload.len();
        let signature_len = parsed.signed.signature.bytes().len();
        let mut bad = file.clone();
        bad[STATEMENT_OFFSET + statement_at.index(statement_len)] ^= flip;
        prop_assert!(verify(&bad, &data, &pins, &name, None).is_err());
        let mut bad = file.clone();
        let sig_start = file.len() - signature_len;
        bad[sig_start + signature_at.index(signature_len)] ^= flip;
        prop_assert!(verify(&bad, &data, &pins, &name, None).is_err());

        // Another expected name, or a statement without a name.
        if other_name != name {
            prop_assert!(matches!(
                verify(&file, &data, &pins, &other_name, None),
                Err(ArtifactError::NameMismatch)
            ));
        }
        let unnamed = sign(&key, hash, &data, Claims { name: None, ..claims.clone() });
        prop_assert!(matches!(
            verify(&unnamed, &data, &pins, &name, None),
            Err(ArtifactError::NameMismatch)
        ));
        prop_assert!(matches!(
            verify(&unnamed, &data, &pins, b"", None),
            Err(ArtifactError::NameMismatch)
        ));

        // Another expected tag, or a statement without a tag.
        if claims.release_tag.as_deref() != Some(&other_tag[..]) {
            prop_assert!(matches!(
                verify(&file, &data, &pins, &name, Some(&other_tag)),
                Err(ArtifactError::TagMismatch)
            ));
        }
        let untagged = sign(&key, hash, &data, Claims { release_tag: None, ..claims.clone() });
        prop_assert!(matches!(
            verify(&untagged, &data, &pins, &name, Some(&other_tag)),
            Err(ArtifactError::TagMismatch)
        ));
    }
}

// ---- Property 8 (task 3.9) ----

proptest! {
    #![proptest_config(signing())]

    // Feature: signing-onramp, Property 8: Only pinned keys are accepted
    #[test]
    fn prop_8_only_pinned_keys_are_accepted(
        alg in secret_key_alg(),
        other_alg in secret_key_alg(),
        data in artifact_bytes(),
        hash in hash_algorithm(),
        claims in named_claims(),
        others in prop::collection::vec(strategies::key_id(), 1..4),
        at in any::<prop::sample::Index>(),
    ) {
        let (key, _) = exportable_key(alg);
        let name = claims.name.clone().unwrap();
        let file = sign(&key, hash, &data, claims.clone());
        prop_assume!(!others.contains(&key.key_id()));

        // Pins without the signer: key not pinned, naming the signer.
        let r = verify(&file, &data, &others, &name, None);
        prop_assert!(
            matches!(r, Err(ArtifactError::KeyNotPinned { signer }) if signer == key.key_id()),
            "{:?}", r
        );

        // Another key's valid statement and signature under the original pins.
        let (other_key, _) = exportable_key(other_alg);
        let swapped = sign(&other_key, hash, &data, claims.clone());
        let r = verify(&swapped, &data, &[key.key_id()], &name, None);
        prop_assert!(
            matches!(r, Err(ArtifactError::KeyNotPinned { signer }) if signer == other_key.key_id()),
            "{:?}", r
        );

        // The signer added anywhere among other pins: accepted.
        let mut pins = others.clone();
        pins.insert(at.index(pins.len() + 1), key.key_id());
        prop_assert!(verify(&file, &data, &pins, &name, None).is_ok());

        // No pins at all.
        prop_assert!(matches!(verify(&file, &data, &[], &name, None), Err(ArtifactError::NoPins)));
    }
}

// ---- Property 9 (task 3.10) ----

use pqvcs_kernel_primitives::crypto::Profile;

proptest! {
    #![proptest_config(signing())]

    // Feature: signing-onramp, Property 9: No cross-profile acceptance
    #[test]
    fn prop_9_no_cross_profile_acceptance(
        alg in secret_key_alg(),
        data in artifact_bytes(),
        hash in hash_algorithm(),
        claims in named_claims(),
    ) {
        let (key, _) = exportable_key(alg);
        let name = claims.name.clone().unwrap();
        let file = sign(&key, hash, &data, claims);
        let pins = [key.key_id()];
        let other = match alg.profile() {
            Profile::Default => Profile::Strict,
            Profile::Strict => Profile::Default,
        };
        let opts = |profile| VerifyOptions {
            pins: &pins,
            profile: Some(profile),
            digest_pin: None,
            expected_name: &name,
            expected_repo: None,
            expected_revision: None,
            expected_tag: None,
            expected_run: None,
        };
        let r = verify_artifact(&file, &mut &data[..], &opts(other));
        prop_assert!(
            matches!(r, Err(ArtifactError::ProfileMismatch { expected, found })
                if expected == other && found == alg.profile()),
            "{:?}", r
        );
        prop_assert!(verify_artifact(&file, &mut &data[..], &opts(alg.profile())).is_ok());
    }
}

// ---- Property 12 (task 3.12) ----

proptest! {
    #![proptest_config(signing())]

    // Feature: signing-onramp, Property 12: Digest pins accept exactly the matching digest
    #[test]
    fn prop_12_digest_pins_accept_exactly_the_matching_digest(
        alg in secret_key_alg(),
        data in artifact_bytes(),
        hash in hash_algorithm(),
        pin_alg in hash_algorithm(),
        claims in named_claims(),
        matching in any::<bool>(),
        random in prop::collection::vec(any::<u8>(), 64),
        flip_at in any::<prop::sample::Index>(),
    ) {
        let (key, _) = exportable_key(alg);
        let name = claims.name.clone().unwrap();
        let file = sign(&key, hash, &data, claims);
        let pins = [key.key_id()];
        let reference = spec_digest(pin_alg, &data);
        let pin = if matching {
            reference.clone()
        } else if random[0] & 1 == 0 {
            ArtifactDigest::new(pin_alg, &random[..pin_alg.len()]).unwrap()
        } else {
            let mut d = reference.digest().to_vec();
            let i = flip_at.index(d.len());
            d[i] ^= 1;
            ArtifactDigest::new(pin_alg, &d).unwrap()
        };
        let opts = VerifyOptions {
            pins: &pins,
            profile: None,
            digest_pin: Some(&pin),
            expected_name: &name,
            expected_repo: None,
            expected_revision: None,
            expected_tag: None,
            expected_run: None,
        };
        let r = verify_artifact(&file, &mut &data[..], &opts);
        if pin == reference {
            let v = r.unwrap();
            prop_assert_eq!(&v.digest, &spec_digest(hash, &data));
        } else {
            prop_assert!(matches!(r, Err(ArtifactError::DigestNotPinned)), "{:?}", r);
        }
    }
}
