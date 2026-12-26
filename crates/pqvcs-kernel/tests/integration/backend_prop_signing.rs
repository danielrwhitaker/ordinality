//! Property tests for keys, signatures and signed payloads (design.md
//! Properties 10 to 14). Signing keys are generated once per profile and
//! reused across the 100 cases per property.

use std::sync::LazyLock;

use pqvcs_kernel_test_support::reference;
use pqvcs_kernel_test_support::spec_records;
use pqvcs_kernel_test_support::strategies;

use pqvcs_kernel::crypto::{verify_signature, KeyPair, Profile, Signature};
use pqvcs_kernel::KernelError;
use proptest::prelude::*;
use reference::encoding::{encode_record, Field};
use reference::keys as spec;
use strategies::{any_signed_for, hash_algorithm, signed_case, AnySigned};

fn signing() -> ProptestConfig {
    ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(100))
}

/// Two distinct key pairs per profile, generated once per test binary so the
/// 100-case property tests don't pay key generation on every case.
fn shared_keys(profile: Profile) -> &'static (KeyPair, KeyPair) {
    static DEFAULT: LazyLock<(KeyPair, KeyPair)> = LazyLock::new(|| {
        (
            KeyPair::generate(Profile::Default).unwrap(),
            KeyPair::generate(Profile::Default).unwrap(),
        )
    });
    static STRICT: LazyLock<(KeyPair, KeyPair)> = LazyLock::new(|| {
        (
            KeyPair::generate(Profile::Strict).unwrap(),
            KeyPair::generate(Profile::Strict).unwrap(),
        )
    });
    match profile {
        Profile::Default => &DEFAULT,
        Profile::Strict => &STRICT,
    }
}

/// The spec's profile ID for a profile.
fn spec_profile_id(p: Profile) -> &'static str {
    match p {
        Profile::Default => spec::PROFILE_DEFAULT,
        Profile::Strict => spec::PROFILE_STRICT,
    }
}

/// The algorithm a fresh key of `p` signs under in this build (Requirements 6.5, 6.6).
fn spec_alg_id(p: Profile) -> &'static str {
    match p {
        Profile::Strict => spec::ALG_STRICT,
        Profile::Default if cfg!(feature = "mldsa-context") => spec::ALG_RFC,
        Profile::Default => spec::ALG_INTERIM,
    }
}

/// The record's tag and fields after the header, in the reference vocabulary.
fn spec_record(r: &AnySigned) -> (&'static str, Vec<Field>) {
    match r {
        AnySigned::Note(n) => (
            "pqvcs/action/v1",
            vec![
                Field::Bytes(n.text.clone()),
                Field::U64(n.n),
                Field::List(
                    n.items
                        .iter()
                        .map(|b| vec![Field::Bytes(b.clone())])
                        .collect(),
                ),
            ],
        ),
        AnySigned::Action(a) => ("pqvcs/action/v1", spec_records::action(a)),
        AnySigned::Identity(r) => ("pqvcs/identity/v1", spec_records::identity(r)),
        AnySigned::Approval(r) => ("pqvcs/approval/v1", spec_records::approval(r)),
        AnySigned::Delegation(r) => ("pqvcs/delegation/v1", spec_records::delegation(r)),
        AnySigned::LocalOp(r) => ("pqvcs/localop/v1", spec_records::local_operation(r)),
    }
}

/// The full payload the spec says a key with this encoded public key signs.
fn spec_payload(r: &AnySigned, profile: Profile, encoded_pk: &[u8]) -> Vec<u8> {
    let (tag, body) = spec_record(r);
    let mut fields =
        spec::header_fields(spec_profile_id(profile), spec_alg_id(profile), encoded_pk);
    fields.extend(body);
    encode_record(tag, &fields)
}

proptest! {
    #![proptest_config(signing())]

    // Feature: m1-trust-kernel, Property 10: Signatures verify, and payloads name their signer
    #[test]
    fn prop_10_signatures_verify_and_payloads_name_their_signer(
        (profile, record) in signed_case(),
    ) {
        let key = &shared_keys(profile).0;
        let (payload, sig) = record.sign(key, profile);
        prop_assert!(record.verify(profile, key.public(), &payload, &sig).is_ok());
        // The header declares exactly the profile, the signature's algorithm ID
        // and the key's component Key_IDs; the whole payload matches the spec.
        prop_assert_eq!(sig.alg().id(), spec_alg_id(profile).as_bytes());
        prop_assert_eq!(&payload, &spec_payload(&record, profile, &key.public().encode()));
    }

    // Feature: m1-trust-kernel, Property 11: Any changed byte is rejected
    #[test]
    fn prop_11_any_changed_byte_is_rejected(
        (profile, record) in signed_case(),
        region in 0u8..3,
        at in any::<prop::sample::Index>(),
        flip in 1u8..=255,
    ) {
        let key = &shared_keys(profile).0;
        let (mut payload, sig) = record.sign(key, profile);
        let mut sig_bytes = sig.bytes().to_vec();
        // Regions: the payload, the ML-DSA-87 half, the ECDSA half (composite only).
        let (start, len, target) = match (region, profile) {
            (0, _) => (0, payload.len(), &mut payload),
            (1, _) | (2, Profile::Strict) => (0, spec::MLDSA87_SIG_LEN, &mut sig_bytes),
            _ => {
                let len = sig_bytes.len() - spec::MLDSA87_SIG_LEN;
                (spec::MLDSA87_SIG_LEN, len, &mut sig_bytes)
            }
        };
        let pos = start + at.index(len);
        target[pos] ^= flip;
        let changed = Signature::new(sig.alg(), sig_bytes);
        prop_assert!(
            record.verify(profile, key.public(), &payload, &changed).is_err(),
            "region {} byte {} accepted after xor {:#04x}", region, pos, flip
        );
    }

    // Feature: m1-trust-kernel, Property 12: Hybrid halves can't be stripped, swapped or mixed
    #[test]
    fn prop_12_hybrid_halves_cant_be_stripped_swapped_or_mixed(
        r1 in any_signed_for(Profile::Default),
        r2 in any_signed_for(Profile::Default),
    ) {
        prop_assume!(r1 != r2);
        let p = Profile::Default;
        let (k1, k2) = shared_keys(p);
        let (p1, s1) = r1.sign(k1, p); // r1 by k1
        let (p1_k2, s1_k2) = r1.sign(k2, p); // r1 by k2
        let (p2, s2) = r2.sign(k1, p); // r2 by k1
        prop_assert_ne!(&p1, &p2);
        let split = |s: &Signature| {
            let (m, e) = s.bytes().split_at(spec::MLDSA87_SIG_LEN);
            (m.to_vec(), e.to_vec())
        };
        let join = |m: &[u8], e: &[u8]| Signature::new(s1.alg(), [m, e].concat());

        // Stripped: the ML-DSA-87 half alone.
        let (m1, e1) = split(&s1);
        prop_assert!(r1.verify(p, k1.public(), &p1, &join(&m1, &[])).is_err());

        // Swapped keys: halves from k1 and k2 fail against either key.
        let (m1k2, e1k2) = split(&s1_k2);
        for mixed in [join(&m1, &e1k2), join(&m1k2, &e1)] {
            prop_assert!(r1.verify(p, k1.public(), &p1, &mixed).is_err());
            prop_assert!(r1.verify(p, k2.public(), &p1_k2, &mixed).is_err());
        }
        // The same at the primitive level, with both keys signing identical bytes,
        // so only the cryptographic binding (not the header) can catch it.
        let a = k1.sign(&p1).unwrap();
        let b = k2.sign(&p1).unwrap();
        let ((ma, ea), (mb, eb)) = (split(&a), split(&b));
        for mixed in [join(&ma, &eb), join(&mb, &ea)] {
            prop_assert!(verify_signature(k1.public(), &p1, &mixed).is_err());
            prop_assert!(verify_signature(k2.public(), &p1, &mixed).is_err());
        }

        // Mixed payloads: halves from signatures over p1 and p2 fail against either.
        let (m2, e2) = split(&s2);
        for mixed in [join(&m1, &e2), join(&m2, &e1)] {
            prop_assert!(r1.verify(p, k1.public(), &p1, &mixed).is_err());
            prop_assert!(r2.verify(p, k1.public(), &p2, &mixed).is_err());
        }
    }

    // Feature: m1-trust-kernel, Property 13: No cross-profile acceptance
    #[test]
    fn prop_13_no_cross_profile_acceptance((declared, record) in signed_case()) {
        let configured = match declared {
            Profile::Default => Profile::Strict,
            Profile::Strict => Profile::Default,
        };
        let key = &shared_keys(declared).0;
        let other_key = &shared_keys(configured).0;
        let (payload, sig) = record.sign(key, declared);
        // Rejected whichever key the verifier is handed.
        for pk in [key.public(), other_key.public()] {
            match record.verify(configured, pk, &payload, &sig) {
                Err(KernelError::ProfileMismatch { expected, found }) => {
                    prop_assert_eq!(expected, configured);
                    prop_assert_eq!(found, spec_profile_id(declared).as_bytes().to_vec());
                }
                other => prop_assert!(false, "expected ProfileMismatch, got {:?}", other),
            }
        }
    }

    // Feature: m1-trust-kernel, Property 14: Entry IDs ignore signature bytes
    #[test]
    fn prop_14_entry_ids_ignore_signature_bytes(
        (profile, record) in signed_case(),
        alg in hash_algorithm(),
        flip_at in any::<prop::sample::Index>(),
    ) {
        let key = &shared_keys(profile).0;
        let (payload, sig_a) = record.sign(key, profile);
        let (payload_b, sig_b) = record.sign(key, profile);
        prop_assert_eq!(&payload, &payload_b);
        let expected = reference::hash::digest_by_name(spec_records::alg_name(alg), &payload);
        prop_assert_eq!(record.entry_id(&payload, &sig_a, alg), expected.clone());
        // Two independent signings of the same payload.
        prop_assert_eq!(record.entry_id(&payload_b, &sig_b, alg), expected.clone());
        // Any other signature bytes, valid or not.
        let mut bytes = sig_a.bytes().to_vec();
        let i = flip_at.index(bytes.len());
        bytes[i] ^= 0xFF;
        let other = Signature::new(sig_a.alg(), bytes);
        prop_assert_eq!(record.entry_id(&payload, &other, alg), expected);
    }
}
