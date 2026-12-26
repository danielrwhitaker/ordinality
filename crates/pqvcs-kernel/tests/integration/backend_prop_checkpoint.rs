//! Property test for checkpoints (design.md Property 22).
//! It signs but is cheap, so it runs 300 cases.
//!
//! The reference model is a boolean built from the generated scenario alone:
//! who signed the certificate, which Log_Key it names, and whether the
//! checkpoint time is in the window. The expected checkpoint bytes come from
//! the reference encoder and the reference Merkle tree.

use pqvcs_kernel_test_support::fixtures::reference_checkpoint;
use pqvcs_kernel_test_support::reference;
use pqvcs_kernel_test_support::spec_records::alg_name;

use std::sync::Arc;

use pqvcs_kernel::clock::FixedClock;
use pqvcs_kernel::crypto::sign::VerifyScratch;
use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, PublicKey, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::identity::KeyState;
use pqvcs_kernel::log::{
    verify_checkpoint, ActionLog, CheckpointVerifier, KeyResolver, LogConfig, LogKind,
    MemoryLogStorage, VerifiedLogKeyCertificate,
};
use pqvcs_kernel::record::{ActionRecord, ActionScope, ActionType, SignedRecord};
use pqvcs_kernel::root::{
    issue_log_key_certificate, log_key_certificate_digest, LogKeyCertificate, RootSigner,
    SignedLogKeyCertificate,
};
use pqvcs_kernel_test_support::test_root::TestRootSigner;
use proptest::prelude::*;
use reference::merkle;

fn signing() -> ProptestConfig {
    ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(300))
}

// ---- Fixture ----------------------------------------------------------------

/// Keys made once per thread: two roots (the first is the expected one), three
/// Log_Keys of mixed profiles, and one writer key per profile.
struct Pool {
    roots: [TestRootSigner; 2],
    log_keys: [KeyPair; 3],
    writers: [KeyPair; 2],
}

thread_local! {
    static POOL: Pool = Pool {
        roots: [TestRootSigner::new(false).unwrap(), TestRootSigner::new(false).unwrap()],
        log_keys: [
            KeyPair::generate(Profile::Default).unwrap(),
            KeyPair::generate(Profile::Strict).unwrap(),
            KeyPair::generate(Profile::Default).unwrap(),
        ],
        writers: [
            KeyPair::generate(Profile::Default).unwrap(),
            KeyPair::generate(Profile::Strict).unwrap(),
        ],
    };
}

/// A resolver that knows one key, always valid.
struct OneKey(PublicKey);

impl KeyResolver for OneKey {
    fn public_key(&self, id: &KeyId) -> Option<PublicKey> {
        (*id == self.0.key_id()).then(|| self.0.clone())
    }
    fn key_state(&self, _: &KeyId, _: u64) -> KeyState {
        KeyState::Valid
    }
}

// ---- Scenarios ----------------------------------------------------------------

/// Who signs the certificate and which root it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Issuer {
    /// The expected root, naming itself.
    Expected,
    /// Another root, naming itself.
    Other,
    /// Another root's signature on a certificate that names the expected root.
    OtherNamingExpected,
}

/// One changed byte, as an index into the part and an XOR mask.
#[derive(Debug, Clone, Copy)]
enum Tamper {
    CheckpointPayload(prop::sample::Index, u8),
    CheckpointSignature(prop::sample::Index, u8),
    CertificateBytes(prop::sample::Index, u8),
    CertificateSignature(prop::sample::Index, u8),
}

fn tamper() -> impl Strategy<Value = Option<Tamper>> {
    let at = || (any::<prop::sample::Index>(), 1u8..=255);
    prop_oneof![
        4 => Just(None),
        1 => at().prop_map(|(i, x)| Some(Tamper::CheckpointPayload(i, x))),
        1 => at().prop_map(|(i, x)| Some(Tamper::CheckpointSignature(i, x))),
        1 => at().prop_map(|(i, x)| Some(Tamper::CertificateBytes(i, x))),
        1 => at().prop_map(|(i, x)| Some(Tamper::CertificateSignature(i, x))),
    ]
}

/// A window edge as a signed offset from the checkpoint time, mostly within a
/// few milliseconds of it so that the boundaries are exercised.
fn offset() -> impl Strategy<Value = i64> {
    prop_oneof![3 => -3i64..=3, 1 => -5_000i64..=5_000]
}

fn flip(bytes: &mut [u8], at: prop::sample::Index, x: u8) {
    let i = at.index(bytes.len());
    bytes[i] ^= x;
}

proptest! {
    #![proptest_config(signing())]

    // Feature: m1-trust-kernel, Property 22: Checkpoints verify only under a valid certificate
    #[test]
    fn prop_22_checkpoints_verify_only_under_a_valid_certificate(
        alg in prop_oneof![Just(HashAlgorithm::Sha384), Just(HashAlgorithm::Sha512)],
        entries in 0usize..=4,
        log_key_ix in 0usize..3,
        cert_key_offset in prop_oneof![3 => Just(0usize), 1 => 1usize..3],
        issuer in prop_oneof![
            4 => Just(Issuer::Expected),
            1 => Just(Issuer::Other),
            1 => Just(Issuer::OtherNamingExpected),
        ],
        time in 1_000_000u64..2_000_000,
        edges in (offset(), offset()),
        tamper in tamper(),
    ) {
        POOL.with(|pool| -> Result<(), TestCaseError> {
            let expected_root = &pool.roots[0];
            let other_root = &pool.roots[1];
            let log_key = &pool.log_keys[log_key_ix];
            // A log's Log_Key has the log's profile.
            let log_profile = log_key.profile();
            // The certificate names the checkpoint's Log_Key (offset 0) or another
            // one, which may be of either profile.
            let cert_key = &pool.log_keys[(log_key_ix + cert_key_offset) % 3];

            // A log with some entries, and a batch closed at `time`.
            let writer = &pool.writers[match log_profile {
                Profile::Default => 0,
                Profile::Strict => 1,
            }];
            let clock = Arc::new(FixedClock::new(time));
            let mut log = ActionLog::open(
                MemoryLogStorage::new(),
                LogConfig {
                    log_id: b"repo".to_vec(),
                    kind: LogKind::Repo,
                    profile: log_profile,
                    alg,
                },
                Box::new(clock.clone()),
            )
            .unwrap();
            for n in 0..entries {
                let record = ActionRecord {
                    action_type: ActionType::Land,
                    actor: writer.key_id(),
                    device: b"device".to_vec(),
                    delegation: None,
                    agent_run: None,
                    scope: ActionScope { repository: b"acme/widgets".to_vec(), paths: vec![] },
                    base: None,
                    inputs: vec![],
                    outputs: vec![],
                    intent: None,
                    client_time: n as u64,
                };
                let s = SignedRecord::sign(&record, writer, log_profile).unwrap();
                log.append(&s.payload, &s.signature, &OneKey(writer.public().clone()), 0)
                    .unwrap();
            }
            let checkpoint = log.close_batch(log_key).unwrap();

            // The checkpoint carries the tree's size and root, as the reference
            // encoder and the reference tree give them.
            let envelopes: Vec<Vec<u8>> =
                (0..log.len()).map(|i| log.get(i).unwrap().envelope).collect();
            let root = merkle::mth(alg_name(alg), &envelopes);
            prop_assert_eq!(
                &checkpoint.payload,
                &reference_checkpoint(log_key, b"repo", entries as u64, &root, time)
            );
            let decoded = checkpoint.decode_record().unwrap();
            prop_assert_eq!(decoded.tree_size, entries as u64);
            prop_assert_eq!(&decoded.root_hash, &root);
            prop_assert_eq!(decoded.time, time);

            // The certificate: window `[time + a, time + b]` in either order.
            let (a, b) = edges;
            let edge = |off: i64| time.checked_add_signed(off).unwrap();
            let (not_before, not_after) = (edge(a.min(b)), edge(a.max(b)));
            let cert_body = |root_key_id| LogKeyCertificate {
                log_public_key: cert_key.public().clone(),
                not_before,
                not_after,
                root_key_id,
            };
            let mut cert = match issuer {
                Issuer::Expected => {
                    issue_log_key_certificate(expected_root, &cert_body(expected_root.public_key().key_id()))
                        .unwrap()
                }
                Issuer::Other => {
                    issue_log_key_certificate(other_root, &cert_body(other_root.public_key().key_id()))
                        .unwrap()
                }
                Issuer::OtherNamingExpected => {
                    let certificate = cert_body(expected_root.public_key().key_id()).encode().unwrap();
                    let digest = log_key_certificate_digest(&certificate).unwrap();
                    SignedLogKeyCertificate { certificate, signature: other_root.sign(&digest).unwrap() }
                }
            };
            let mut checkpoint = checkpoint;

            // The reference model: the three conditions, then any changed byte.
            let signed_by_expected_root = issuer == Issuer::Expected;
            let names_the_log_key = cert_key_offset == 0;
            let time_in_window = a.min(b) <= 0 && 0 <= a.max(b);
            let expected_accept = signed_by_expected_root
                && names_the_log_key
                && time_in_window
                && tamper.is_none();

            match tamper {
                None => {}
                Some(Tamper::CheckpointPayload(at, x)) => flip(&mut checkpoint.payload, at, x),
                Some(Tamper::CheckpointSignature(at, x)) => {
                    let mut bytes = checkpoint.signature.bytes().to_vec();
                    flip(&mut bytes, at, x);
                    checkpoint.signature = Signature::new(checkpoint.signature.alg(), bytes);
                }
                Some(Tamper::CertificateBytes(at, x)) => flip(&mut cert.certificate, at, x),
                Some(Tamper::CertificateSignature(at, x)) => {
                    let mut bytes = cert.signature.signature.bytes().to_vec();
                    flip(&mut bytes, at, x);
                    cert.signature.signature = Signature::new(cert.signature.signature.alg(), bytes);
                }
            }

            let result = verify_checkpoint(
                &checkpoint,
                &cert,
                expected_root.public_key(),
                Profile::Default,
            );
            prop_assert_eq!(
                result.is_ok(),
                expected_accept,
                "issuer {:?}, names log key {}, in window {}, tamper {:?}: {:?}",
                issuer, names_the_log_key, time_in_window, tamper, result
            );

            // Cached verification paths must return the exact same Ok/Err variant.
            let verified_res = VerifiedLogKeyCertificate::verify(
                &cert,
                expected_root.public_key(),
                Profile::Default,
            );
            let via_verified = verified_res
                .as_ref()
                .map_err(|e| format!("{e:?}"))
                .and_then(|v| v.verify_checkpoint(&checkpoint).map_err(|e| format!("{e:?}")));
            let via_scratch = verified_res
                .as_ref()
                .map_err(|e| format!("{e:?}"))
                .and_then(|v| {
                    let mut scratch = VerifyScratch::new().unwrap();
                    v.verify_checkpoint_with_scratch(&mut scratch, &checkpoint)
                        .map_err(|e| format!("{e:?}"))
                });
            let via_verifier = CheckpointVerifier::from_certificate(
                &cert,
                expected_root.public_key(),
                Profile::Default,
            )
            .and_then(|mut v| v.verify(&checkpoint))
            .map_err(|e| format!("{e:?}"));
            let stateless_dbg = result.map_err(|e| format!("{e:?}"));

            prop_assert_eq!(&via_verified, &stateless_dbg);
            prop_assert_eq!(&via_scratch, &stateless_dbg);
            prop_assert_eq!(&via_verifier, &stateless_dbg);
            Ok(())
        })?;
    }
}
