//! Signature malleability examples (E1, `docs/e1-euf-cma-analysis.md`;
//! Requirements 6.8, 6.9, 8.3, 8.6).
//!
//! Neither profile gives one signature per payload. These examples pin what the
//! kernel does about it:
//! - `(r, n − s)` is a second valid ECDSA half; it verifies and has the same Entry_ID;
//! - ML-DSA and ECDSA halves from two signings of one payload combine, verify
//!   and have the same Entry_ID;
//! - an ECDSA half that is not strict DER is rejected (Requirement 6.9).

use crate::support::der;

use der::{der_int, der_sig, ecdsa_half, parse_der, sub, tlv, with_ecdsa, P384_N};
use pqvcs_kernel::crypto::{verify_signature, KeyPair, Profile};
use pqvcs_kernel::encoding::{Decoder, DomainTag, Encoder};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::record::{Signable, SignedRecord};
use pqvcs_kernel::{DecodeError, KernelError, PrimitiveError, SigError};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Note(Vec<u8>);

impl Signable for Note {
    const TAG: DomainTag = DomainTag::ACTION;
    fn encode_fields(&self, e: &mut Encoder) {
        e.bytes(&self.0);
    }
    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(d.bytes()?.to_vec()))
    }
}

fn signed() -> (KeyPair, SignedRecord<Note>) {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let rec = SignedRecord::sign(&Note(b"malleable".to_vec()), &key, Profile::Default).unwrap();
    (key, rec)
}

#[test]
fn der_helpers_round_trip_the_kernels_ecdsa_half() {
    let (_, rec) = signed();
    let (r, s) = parse_der(ecdsa_half(&rec.signature));
    assert_eq!(der_sig(&r, &s), ecdsa_half(&rec.signature));
}

#[test]
fn high_s_variant_verifies_and_has_the_same_entry_id() {
    let (key, rec) = signed();
    let (r, s) = parse_der(ecdsa_half(&rec.signature));
    let n = hex::decode(P384_N).unwrap();
    let flipped = der_sig(&r, &sub(&n, &s));
    assert_ne!(flipped, ecdsa_half(&rec.signature));
    let variant =
        SignedRecord::<Note>::from_parts(rec.payload.clone(), with_ecdsa(&rec.signature, &flipped));
    assert_ne!(variant.signature, rec.signature);
    variant
        .verify(Profile::Default, key.public())
        .expect("(r, n - s) verifies: ECDSA is malleable and low-S is not enforced");
    for alg in HashAlgorithm::ALL {
        assert_eq!(variant.entry_id(alg), rec.entry_id(alg));
    }
}

#[test]
fn halves_from_two_signings_of_one_payload_combine() {
    let (key, a) = signed();
    let b = SignedRecord::sign(&Note(b"malleable".to_vec()), &key, Profile::Default).unwrap();
    assert_eq!(a.payload, b.payload);
    assert_ne!(
        a.signature, b.signature,
        "ML-DSA and ECDSA sign with fresh randomness"
    );
    let mixed = SignedRecord::<Note>::from_parts(
        a.payload.clone(),
        with_ecdsa(&a.signature, ecdsa_half(&b.signature)),
    );
    assert_ne!(mixed.signature, a.signature);
    assert_ne!(mixed.signature, b.signature);
    mixed.verify(Profile::Default, key.public()).unwrap();
    for alg in HashAlgorithm::ALL {
        assert_eq!(mixed.entry_id(alg), a.entry_id(alg));
    }
}

/// Non-DER encodings of the same `(r, s)`, each named.
fn non_der_variants(der: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let (r, s) = parse_der(der);
    let (ri, si) = (tlv(0x02, &der_int(&r)), tlv(0x02, &der_int(&s)));
    let body = [ri.clone(), si.clone()].concat();
    let long_seq = [&[0x30, 0x81, body.len() as u8][..], &body].concat();
    let long_int = {
        let c = der_int(&r);
        let r_long = [&[0x02, 0x81, c.len() as u8][..], &c].concat();
        let b = [r_long, si.clone()].concat();
        tlv(0x30, &b)
    };
    let padded_r = {
        let mut c = vec![0u8];
        c.extend(der_int(&r));
        tlv(0x30, &[tlv(0x02, &c), si.clone()].concat())
    };
    let padded_s = {
        let mut c = vec![0u8];
        c.extend(der_int(&s));
        tlv(0x30, &[ri.clone(), tlv(0x02, &c)].concat())
    };
    let indefinite = [&[0x30, 0x80][..], &body, &[0, 0]].concat();
    let trailing = [der, &[0x00][..]].concat();
    let trailing_ff = [der, &[0xFF][..]].concat();
    let mut variants = vec![
        ("long-form sequence length", long_seq),
        ("long-form integer length", long_int),
        ("extra leading zero in r", padded_r),
        ("extra leading zero in s", padded_s),
        ("indefinite length", indefinite),
        ("trailing zero byte", trailing),
        ("trailing 0xFF byte", trailing_ff),
    ];
    // A negative encoding: drop the 0x00 pad of a value with its high bit set.
    for (name, v, other, r_first) in [("r", &r, &si, true), ("s", &s, &ri, false)] {
        if v[0] & 0x80 != 0 {
            let neg = tlv(0x02, v);
            let b = if r_first {
                [neg, other.clone()].concat()
            } else {
                [other.clone(), neg].concat()
            };
            variants.push((
                if name == "r" {
                    "negative r (missing 0x00 pad)"
                } else {
                    "negative s (missing 0x00 pad)"
                },
                tlv(0x30, &b),
            ));
        }
    }
    variants
}

#[test]
fn non_der_ecdsa_halves_are_rejected() {
    // Several signings, so that some r or s values have their high bit set.
    let mut negatives = 0;
    for _ in 0..8 {
        let (key, rec) = signed();
        rec.verify(Profile::Default, key.public()).unwrap();
        for (name, bad) in non_der_variants(ecdsa_half(&rec.signature)) {
            if name.starts_with("negative") {
                negatives += 1;
            }
            let variant = SignedRecord::<Note>::from_parts(
                rec.payload.clone(),
                with_ecdsa(&rec.signature, &bad),
            );
            let r = variant.verify(Profile::Default, key.public());
            assert!(
                matches!(
                    r,
                    Err(PrimitiveError::Signature(
                        SigError::EcdsaFailed | SigError::Malformed
                    ))
                ),
                "{name}: {r:?}"
            );
            assert!(verify_signature(key.public(), &rec.payload, &variant.signature).is_err());
        }
    }
    assert!(negatives > 0, "no signing produced a high-bit r or s");
}

/// Settles the E1 "Unsure" item and guards upgrades: AWS-LC's own ECDSA P-384
/// verifier (called directly, bypassing the kernel's length checks) accepts
/// high-S but rejects every non-DER encoding. The kernel relies on this for
/// Requirement 6.9; if an upgrade makes this test fail, the kernel must add
/// the re-encode-and-compare check from design.md.
#[test]
fn aws_lc_itself_is_strict_der_and_accepts_high_s() {
    use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_ASN1};
    use pqvcs_kernel::crypto::composite_message;

    let n = hex::decode(P384_N).unwrap();
    for _ in 0..8 {
        let (key, rec) = signed();
        let m = composite_message(&rec.payload);
        let pk = UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, key.public().ecdsa().unwrap());
        let der = ecdsa_half(&rec.signature);
        pk.verify(&m, der).expect("original");
        let (r, s) = parse_der(der);
        pk.verify(&m, &der_sig(&r, &sub(&n, &s)))
            .expect("AWS-LC accepts high-S");
        let mut extra = non_der_variants(der);
        extra.push((
            "empty r",
            tlv(0x30, &[tlv(0x02, &[]), tlv(0x02, &der_int(&s))].concat()),
        ));
        extra.push(("SET instead of SEQUENCE", {
            let mut v = der.to_vec();
            v[0] = 0x31;
            v
        }));
        extra.push(("sequence length one short", {
            let mut v = der.to_vec();
            v[1] -= 1;
            v
        }));
        for (name, bad) in extra {
            assert!(pk.verify(&m, &bad).is_err(), "AWS-LC accepted {name}");
        }
    }
}

// ---- lane B (12.5) ----
//
// Log-level examples (Requirements 8.6, 9.3, 9.10): the log keys duplicates
// on the Entry_ID, so `(r, n − s)` is the same entry; the envelope's signature
// hash pins the exact bytes, so substituting it into a stored entry is caught.

mod lane_b {
    use std::sync::Arc;

    use super::*;
    use pqvcs_kernel::clock::FixedClock;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::identity::{KeyStateModel, RecoveryPolicy};
    use pqvcs_kernel::log::{
        ActionLog, LogConfig, LogKind, MemoryLogStorage, ServerEnvelope, StoredEntry,
    };
    use pqvcs_kernel::record::{
        ActionRecord, ActionScope, ActionType, IdentityChange, IdentityRecord,
    };
    use pqvcs_kernel::verify::{Verifier, VerifyFailure};

    const ALG: HashAlgorithm = HashAlgorithm::Sha384;

    /// A Default_Profile device key enrolled at Identity_Log index 0, and a
    /// repo log with three of its actions.
    fn logged() -> (KeyPair, KeyStateModel, ActionLog<MemoryLogStorage>) {
        let key = KeyPair::generate(Profile::Default).unwrap();
        let admin = KeyPair::generate(Profile::Default).unwrap();
        let policy = RecoveryPolicy::new(&[admin.public().clone()], 1, false).unwrap();
        let enroll = IdentityRecord {
            account: b"alice".to_vec(),
            subject: key.key_id(),
            change: IdentityChange::FirstDeviceEnrollment {
                public_key: key.public().clone(),
            },
            client_time: 0,
        };
        let mut model = KeyStateModel::new();
        model
            .apply(0, b"enroll", &enroll, &key.key_id(), &[], &policy)
            .unwrap();
        let config = LogConfig {
            log_id: b"repo".to_vec(),
            kind: LogKind::Repo,
            profile: Profile::Default,
            alg: ALG,
        };
        let clock = Arc::new(FixedClock::new(1_000));
        let mut log = ActionLog::open(MemoryLogStorage::new(), config, Box::new(clock)).unwrap();
        for t in 0..3 {
            let rec = ActionRecord {
                action_type: ActionType::Land,
                actor: key.key_id(),
                device: b"laptop".to_vec(),
                delegation: None,
                agent_run: None,
                scope: ActionScope {
                    repository: b"acme/widgets".to_vec(),
                    paths: vec![b"src/a.rs".to_vec()],
                },
                base: None,
                inputs: vec![],
                outputs: vec![],
                intent: None,
                client_time: t,
            };
            let s = SignedRecord::sign(&rec, &key, Profile::Default).unwrap();
            log.append(&s.payload, &s.signature, &model, 1).unwrap();
        }
        (key, model, log)
    }

    fn stored(log: &ActionLog<MemoryLogStorage>) -> Vec<StoredEntry> {
        (0..log.len()).map(|i| log.get(i).unwrap()).collect()
    }

    #[test]
    fn appending_the_high_s_variant_is_a_duplicate_of_the_original() {
        let (key, model, mut log) = logged();
        let original = log.get(1).unwrap();
        let variant = der::high_s(&original.signature);
        assert_ne!(variant, original.signature);
        verify_signature(key.public(), &original.payload, &variant)
            .expect("(r, n - s) is a valid signature");
        let before = stored(&log);
        match log.append(&original.payload, &variant, &model, 1) {
            Err(KernelError::DuplicateEntry { entry_id, existing }) => {
                assert_eq!(entry_id, hex::encode(ALG.digest(&original.payload)));
                assert_eq!(*existing, log.envelope(1).unwrap());
                assert_eq!(existing.sig_hash, ALG.digest(original.signature.bytes()));
            }
            other => panic!("expected DuplicateEntry, got {other:?}"),
        }
        assert_eq!(stored(&log), before);
    }

    #[test]
    fn substituting_the_high_s_variant_fails_full_log_verification_at_that_index() {
        let (_, model, log) = logged();
        let root = log.root().unwrap();
        let v = Verifier::new(Profile::Default, ALG);
        assert!(v
            .verify_full_log(stored(&log), &model, &model, Some(&root))
            .passed());

        let mut entries = stored(&log);
        entries[1].signature = der::high_s(&entries[1].signature);
        let report = v.verify_full_log(entries.clone(), &model, &model, Some(&root));
        assert!(
            matches!(report.first_failure, Some((1, VerifyFailure::SigHash))),
            "{report:?}"
        );
        assert_eq!(report.entries_checked, 1);

        // A log owner who also rewrites the envelopes to match gets a log
        // whose entries all check, but whose root is no longer the one
        // published: the expected root catches it at the last index.
        let mut prev = ALG.zero();
        for e in &mut entries {
            let mut env = ServerEnvelope::decode(&e.envelope).unwrap();
            env.prev_entry_hash = prev;
            env.sig_hash = ALG.digest(e.signature.bytes());
            e.envelope = env.encode().unwrap();
            prev = ALG.digest(&e.envelope);
        }
        assert!(v
            .verify_full_log(entries.clone(), &model, &model, None)
            .passed());
        let report = v.verify_full_log(entries, &model, &model, Some(&root));
        assert!(
            matches!(report.first_failure, Some((2, VerifyFailure::RootMismatch))),
            "{report:?}"
        );
    }
}
