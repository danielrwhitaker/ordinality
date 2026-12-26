use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, PublicKey};
use pqvcs_kernel::error::{DecodeError, KernelError};
use pqvcs_kernel::log::{
    verify_checkpoint, ActionLog, Checkpoint, CheckpointVerifier, KeyResolver, LogConfig, LogKind,
    MemoryLogStorage, VerifiedLogKeyCertificate,
};
use pqvcs_kernel::record::SignedRecord;
use pqvcs_kernel_test_support::test_root::TestRootSigner;

use std::sync::Arc;

use pqvcs_kernel::clock::FixedClock;
use pqvcs_kernel::crypto::sign::VerifyScratch;
use pqvcs_kernel::crypto::Signature;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::identity::KeyState;
use pqvcs_kernel::merkle::{leaf_hash, verify_consistency, verify_inclusion};
use pqvcs_kernel::record::{ActionRecord, ActionScope, ActionType, Payload, SignedHeader};
use pqvcs_kernel::root::{
    issue_log_key_certificate, LogKeyCertificate, RootSigner, SignedLogKeyCertificate,
};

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

const ALG: HashAlgorithm = HashAlgorithm::Sha384;

fn log(clock: &Arc<FixedClock>) -> ActionLog<MemoryLogStorage> {
    log_of(Profile::Default, clock)
}

fn log_of(profile: Profile, clock: &Arc<FixedClock>) -> ActionLog<MemoryLogStorage> {
    ActionLog::open(
        MemoryLogStorage::new(),
        LogConfig {
            log_id: b"repo".to_vec(),
            kind: LogKind::Repo,
            profile,
            alg: ALG,
        },
        Box::new(clock.clone()),
    )
    .unwrap()
}

fn append(log: &mut ActionLog<MemoryLogStorage>, key: &KeyPair, n: u64) {
    let rec = ActionRecord {
        action_type: ActionType::Land,
        actor: key.key_id(),
        device: b"d".to_vec(),
        delegation: None,
        agent_run: None,
        scope: ActionScope {
            repository: b"r".to_vec(),
            paths: vec![],
        },
        base: None,
        inputs: vec![],
        outputs: vec![],
        intent: None,
        client_time: n,
    };
    let s = SignedRecord::sign(&rec, key, Profile::Default).unwrap();
    log.append(&s.payload, &s.signature, &OneKey(key.public().clone()), 0)
        .unwrap();
}

fn certificate(
    root: &TestRootSigner,
    log_key: &KeyPair,
    not_before: u64,
    not_after: u64,
) -> SignedLogKeyCertificate {
    issue_log_key_certificate(
        root,
        &LogKeyCertificate {
            log_public_key: log_key.public().clone(),
            not_before,
            not_after,
            root_key_id: root.public_key().key_id(),
        },
    )
    .unwrap()
}

#[test]
fn layout() {
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let cp = Checkpoint {
        log_id: b"repo".to_vec(),
        tree_size: 5,
        root_hash: vec![9; 48],
        time: 77,
        log_key_id: key.key_id(),
    };
    let header = SignedHeader::for_key(key.public());
    let bytes = Payload {
        header: header.clone(),
        record: cp.clone(),
    }
    .encode()
    .unwrap();
    let mut expected = b"pqvcs/checkpoint/v1\0".to_vec();
    for b in [Profile::Strict.id(), b"ML-DSA-87"] {
        expected.extend_from_slice(&(b.len() as u32).to_be_bytes());
        expected.extend_from_slice(b);
    }
    expected.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 48]);
    expected.extend_from_slice(header.component_key_ids[0].as_bytes());
    expected.extend_from_slice(&[0, 0, 0, 4]);
    expected.extend_from_slice(b"repo");
    expected.extend_from_slice(&5u64.to_be_bytes());
    expected.extend_from_slice(&[0, 0, 0, 48]);
    expected.extend_from_slice(&[9; 48]);
    expected.extend_from_slice(&77u64.to_be_bytes());
    expected.extend_from_slice(&[0, 0, 0, 48]);
    expected.extend_from_slice(key.key_id().as_bytes());
    assert_eq!(bytes, expected);
    assert_eq!(
        Payload::<Checkpoint>::decode(&bytes).unwrap(),
        Payload { header, record: cp }
    );
}

#[test]
fn decoding_rejects_bad_input() {
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let clock = Arc::new(FixedClock::new(5));
    let good = log_of(Profile::Strict, &clock)
        .close_batch(&key)
        .unwrap()
        .payload;
    for n in 0..good.len() {
        assert!(
            matches!(
                Payload::<Checkpoint>::decode(&good[..n]),
                Err(DecodeError::Truncated
                    | DecodeError::LengthExceedsInput
                    | DecodeError::CountExceedsInput)
            ),
            "prefix of {n} bytes"
        );
    }
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(
        Payload::<Checkpoint>::decode(&longer),
        Err(DecodeError::TrailingBytes)
    );
    // A log Key_ID of the wrong length.
    let mut short = good[..good.len() - 48 - 4].to_vec();
    short.extend_from_slice(&[0, 0, 0, 47]);
    short.extend_from_slice(&[1; 47]);
    assert_eq!(
        Payload::<Checkpoint>::decode(&short),
        Err(DecodeError::InvalidValue {
            field: "log key id"
        })
    );
}

#[test]
fn close_batch_signs_the_current_size_root_and_time() {
    let clock = Arc::new(FixedClock::new(1_000));
    let mut log = log(&clock);
    let writer = KeyPair::generate(Profile::Default).unwrap();
    let log_key = KeyPair::generate(Profile::Default).unwrap();

    // An empty log closes at size 0 over the empty-tree root.
    let empty = log.close_batch(&log_key).unwrap().decode_record().unwrap();
    assert_eq!(empty.tree_size, 0);
    assert_eq!(empty.root_hash, ALG.digest(b""));

    for n in 0..3 {
        append(&mut log, &writer, n);
    }
    clock.set(2_000);
    let signed = log.close_batch(&log_key).unwrap();
    let cp = signed.decode_record().unwrap();
    assert_eq!(cp.log_id, b"repo");
    assert_eq!(cp.tree_size, 3);
    assert_eq!(cp.root_hash, log.root().unwrap());
    assert_eq!(cp.time, 2_000);
    assert_eq!(cp.log_key_id, log_key.key_id());
    signed.verify(Profile::Default, log_key.public()).unwrap();

    // Closing a batch adds no entry, and the next close sees later entries.
    assert_eq!(log.len(), 3);
    append(&mut log, &writer, 3);
    let later = log.close_batch(&log_key).unwrap().decode_record().unwrap();
    assert_eq!(later.tree_size, 4);
    assert_ne!(later.root_hash, cp.root_hash);
}

#[test]
fn a_strict_log_signs_with_a_strict_key() {
    let clock = Arc::new(FixedClock::new(1_000));
    let mut log = log_of(Profile::Strict, &clock);
    let log_key = KeyPair::generate(Profile::Strict).unwrap();
    let signed = log.close_batch(&log_key).unwrap();
    signed.verify(Profile::Strict, log_key.public()).unwrap();
    // The root that certifies it is a Default_Profile key; only the log key's profile is the log's.
    let root = TestRootSigner::new(false).unwrap();
    let cert = certificate(&root, &log_key, 0, u64::MAX);
    verify_checkpoint(&signed, &cert, root.public_key(), Profile::Default).unwrap();
}

#[test]
fn close_batch_refuses_a_log_key_of_another_profile() {
    let clock = Arc::new(FixedClock::new(1_000));
    let writer = KeyPair::generate(Profile::Default).unwrap();
    let strict_key = KeyPair::generate(Profile::Strict).unwrap();
    let composite_key = KeyPair::generate(Profile::Default).unwrap();
    for (profile, wrong_key) in [
        (Profile::Default, &strict_key),
        (Profile::Strict, &composite_key),
    ] {
        let mut log = log_of(profile, &clock);
        if profile == Profile::Default {
            append(&mut log, &writer, 0);
        }
        let (len, root) = (log.len(), log.root().unwrap());
        match log.close_batch(wrong_key) {
            Err(KernelError::ProfileMismatch { expected, found }) => {
                assert_eq!(expected, profile);
                assert_eq!(found, wrong_key.profile().id());
            }
            other => panic!("{profile:?} log: {other:?}"),
        }
        // Nothing was produced or changed, and a key of the log's profile still works.
        assert_eq!((log.len(), log.root().unwrap()), (len, root));
        let right_key = if profile == Profile::Default {
            &composite_key
        } else {
            &strict_key
        };
        log.close_batch(right_key).unwrap();
    }
}

#[test]
fn proofs_are_the_trees_and_verify() {
    let clock = Arc::new(FixedClock::new(1_000));
    let mut log = log(&clock);
    let writer = KeyPair::generate(Profile::Default).unwrap();
    for n in 0..5 {
        append(&mut log, &writer, n);
    }
    let size = log.len();
    let root = log.root().unwrap();
    for index in 0..size {
        let proof = log.inclusion_proof(index, size).unwrap();
        assert_eq!(proof, log.tree().inclusion_proof(index, size).unwrap());
        let leaf = leaf_hash(ALG, &log.get(index).unwrap().envelope);
        verify_inclusion(ALG, &leaf, index, size, &proof, &root).unwrap();
    }
    for old in 1..=size {
        let proof = log.consistency_proof(old, size).unwrap();
        let old_root = log.tree().root(old).unwrap();
        verify_consistency(ALG, old, size, &old_root, &root, &proof).unwrap();
    }
    assert!(log.inclusion_proof(size, size).is_err());
    assert!(log.inclusion_proof(0, size + 1).is_err());
    assert!(log.consistency_proof(size + 1, size).is_err());
}

#[test]
fn verifies_under_a_certificate_for_the_log_key() {
    let clock = Arc::new(FixedClock::new(1_500));
    let mut log = log(&clock);
    let root = TestRootSigner::new(false).unwrap();
    let log_key = KeyPair::generate(Profile::Default).unwrap();
    let cp = log.close_batch(&log_key).unwrap();
    let verify = |cert: &SignedLogKeyCertificate| {
        verify_checkpoint(&cp, cert, root.public_key(), Profile::Default)
    };
    // The window's ends are inside it.
    verify(&certificate(&root, &log_key, 1_500, 1_500)).unwrap();
    verify(&certificate(&root, &log_key, 0, u64::MAX)).unwrap();
    assert!(matches!(
        verify(&certificate(&root, &log_key, 1_501, 2_000)),
        Err(KernelError::Certificate(_))
    ));
    assert!(matches!(
        verify(&certificate(&root, &log_key, 0, 1_499)),
        Err(KernelError::Certificate(_))
    ));
}

#[test]
fn rejects_the_wrong_root_log_key_profile_or_signature() {
    let clock = Arc::new(FixedClock::new(1_500));
    let mut log = log(&clock);
    let root = TestRootSigner::new(false).unwrap();
    let other_root = TestRootSigner::new(false).unwrap();
    let log_key = KeyPair::generate(Profile::Default).unwrap();
    let other_key = KeyPair::generate(Profile::Default).unwrap();
    let cp = log.close_batch(&log_key).unwrap();
    let cert = certificate(&root, &log_key, 0, 2_000);

    // A different expected root.
    assert!(matches!(
        verify_checkpoint(&cp, &cert, other_root.public_key(), Profile::Default),
        Err(KernelError::Signature(_))
    ));
    // A different expected profile for the root.
    assert!(matches!(
        verify_checkpoint(&cp, &cert, root.public_key(), Profile::Strict),
        Err(KernelError::ProfileMismatch { .. })
    ));
    // A certificate for another log key, validly signed by the root.
    let for_other = certificate(&root, &other_key, 0, 2_000);
    assert!(matches!(
        verify_checkpoint(&cp, &for_other, root.public_key(), Profile::Default),
        Err(KernelError::Certificate(_))
    ));
    // A certificate that names another root but carries this root's
    // signature over its own digest can't be issued, so sign one by hand.
    let forged_cert = LogKeyCertificate {
        log_public_key: log_key.public().clone(),
        not_before: 0,
        not_after: 2_000,
        root_key_id: other_root.public_key().key_id(),
    }
    .encode()
    .unwrap();
    let digest = pqvcs_kernel::root::log_key_certificate_digest(&forged_cert).unwrap();
    let forged = SignedLogKeyCertificate {
        certificate: forged_cert,
        signature: root.sign(&digest).unwrap(),
    };
    assert!(matches!(
        verify_checkpoint(&cp, &forged, root.public_key(), Profile::Default),
        Err(KernelError::Certificate(_))
    ));
    // The checkpoint signed by a key other than the certificate's: the
    // Key_ID in the record is the certificate's, the signature isn't.
    let record = cp.decode_record().unwrap();
    let by_other = SignedRecord::<Checkpoint>::from_parts(
        cp.payload.clone(),
        other_key.sign(&cp.payload).unwrap(),
    );
    assert!(matches!(
        verify_checkpoint(&by_other, &cert, root.public_key(), Profile::Default),
        Err(KernelError::Signature(_))
    ));
    assert_eq!(record.log_key_id, log_key.key_id());
    // A checkpoint under the other profile's header.
    let strict_key = KeyPair::generate(Profile::Strict).unwrap();
    let strict_cp = log_of(Profile::Strict, &clock)
        .close_batch(&strict_key)
        .unwrap();
    let strict_cert = certificate(&root, &strict_key, 0, 2_000);
    verify_checkpoint(
        &strict_cp,
        &strict_cert,
        root.public_key(),
        Profile::Default,
    )
    .unwrap();
    assert!(matches!(
        verify_checkpoint(&strict_cp, &cert, root.public_key(), Profile::Default),
        Err(KernelError::Certificate(_))
    ));
}

#[test]
fn a_changed_byte_in_either_part_is_rejected() {
    let clock = Arc::new(FixedClock::new(1_500));
    let mut log = log_of(Profile::Strict, &clock);
    let root = TestRootSigner::new(false).unwrap();
    let log_key = KeyPair::generate(Profile::Strict).unwrap();
    let cp = log.close_batch(&log_key).unwrap();
    let cert = certificate(&root, &log_key, 0, 2_000);
    verify_checkpoint(&cp, &cert, root.public_key(), Profile::Default).unwrap();
    for i in 0..cp.payload.len() {
        let mut payload = cp.payload.clone();
        payload[i] ^= 1;
        let changed = SignedRecord::from_parts(payload, cp.signature.clone());
        assert!(
            verify_checkpoint(&changed, &cert, root.public_key(), Profile::Default).is_err(),
            "payload byte {i}"
        );
    }
    for i in (0..cp.signature.bytes().len()).step_by(97) {
        let mut bytes = cp.signature.bytes().to_vec();
        bytes[i] ^= 1;
        let changed = SignedRecord::from_parts(
            cp.payload.clone(),
            Signature::new(cp.signature.alg(), bytes),
        );
        assert!(
            verify_checkpoint(&changed, &cert, root.public_key(), Profile::Default).is_err(),
            "signature byte {i}"
        );
    }
    for i in 0..cert.certificate.len() {
        let mut changed = cert.clone();
        changed.certificate[i] ^= 1;
        assert!(
            verify_checkpoint(&cp, &changed, root.public_key(), Profile::Default).is_err(),
            "certificate byte {i}"
        );
    }
}

fn assert_same_result(a: &Result<(), KernelError>, b: &Result<(), KernelError>, ctx: &str) {
    assert_eq!(
        format!("{a:?}"),
        format!("{b:?}"),
        "mismatch for {ctx}: {a:?} vs {b:?}"
    );
}

fn check_all_verifiers_match(
    cp: &SignedRecord<Checkpoint>,
    cert: &SignedLogKeyCertificate,
    expected_root: &PublicKey,
    expected_root_profile: Profile,
    ctx: &str,
) {
    let stateless = verify_checkpoint(cp, cert, expected_root, expected_root_profile);
    let via_verified =
        VerifiedLogKeyCertificate::verify(cert, expected_root, expected_root_profile)
            .and_then(|v| v.verify_checkpoint(cp));
    let via_scratch = VerifiedLogKeyCertificate::verify(cert, expected_root, expected_root_profile)
        .and_then(|v| {
            let mut scratch = VerifyScratch::new()?;
            v.verify_checkpoint_with_scratch(&mut scratch, cp)
        });
    let via_verifier =
        CheckpointVerifier::from_certificate(cert, expected_root, expected_root_profile)
            .and_then(|mut v| v.verify(cp));

    assert_same_result(&stateless, &via_verified, &format!("{ctx} (verified)"));
    assert_same_result(&stateless, &via_scratch, &format!("{ctx} (scratch)"));
    assert_same_result(&stateless, &via_verifier, &format!("{ctx} (verifier)"));
}

#[test]
fn verified_certificate_exposes_accessors() {
    let root = TestRootSigner::new(false).unwrap();
    let log_key = KeyPair::generate(Profile::Default).unwrap();
    let cert = certificate(&root, &log_key, 1_000, 2_000);
    let verified =
        VerifiedLogKeyCertificate::verify(&cert, root.public_key(), Profile::Default).unwrap();

    assert_eq!(verified.log_key_id(), log_key.key_id());
    assert_eq!(verified.profile(), Profile::Default);
    assert_eq!(verified.not_before(), 1_000);
    assert_eq!(verified.not_after(), 2_000);
    assert_eq!(verified.root_key_id(), root.public_key().key_id());
    assert_eq!(verified.certificate().log_public_key, *log_key.public());

    let verifier = CheckpointVerifier::new(verified).unwrap();
    assert_eq!(
        verifier.verified_certificate().log_key_id(),
        log_key.key_id()
    );
    let recovered = verifier.into_verified_certificate();
    assert_eq!(recovered.root_key_id(), root.public_key().key_id());
}

#[test]
fn cached_verifiers_match_stateless_across_all_cases() {
    let clock = Arc::new(FixedClock::new(1_500));
    let mut default_log = log(&clock);
    let mut strict_log = log_of(Profile::Strict, &clock);
    let root = TestRootSigner::new(false).unwrap();
    let other_root = TestRootSigner::new(false).unwrap();
    let log_key = KeyPair::generate(Profile::Default).unwrap();
    let other_key = KeyPair::generate(Profile::Default).unwrap();
    let strict_key = KeyPair::generate(Profile::Strict).unwrap();

    let cp = default_log.close_batch(&log_key).unwrap();
    let strict_cp = strict_log.close_batch(&strict_key).unwrap();
    let cert = certificate(&root, &log_key, 1_000, 2_000);
    let strict_cert = certificate(&root, &strict_key, 1_000, 2_000);

    // Valid checkpoints (Default and Strict).
    check_all_verifiers_match(
        &cp,
        &cert,
        root.public_key(),
        Profile::Default,
        "valid default",
    );
    check_all_verifiers_match(
        &strict_cp,
        &strict_cert,
        root.public_key(),
        Profile::Default,
        "valid strict",
    );

    // Wrong root, wrong root profile.
    check_all_verifiers_match(
        &cp,
        &cert,
        other_root.public_key(),
        Profile::Default,
        "wrong root",
    );
    check_all_verifiers_match(
        &cp,
        &cert,
        root.public_key(),
        Profile::Strict,
        "wrong root profile",
    );

    // Expired and not-yet-valid times.
    let before_cert = certificate(&root, &log_key, 1_501, 2_000);
    let after_cert = certificate(&root, &log_key, 0, 1_499);
    check_all_verifiers_match(
        &cp,
        &before_cert,
        root.public_key(),
        Profile::Default,
        "not yet valid",
    );
    check_all_verifiers_match(
        &cp,
        &after_cert,
        root.public_key(),
        Profile::Default,
        "expired",
    );

    // Wrong log key in certificate.
    let other_key_cert = certificate(&root, &other_key, 1_000, 2_000);
    check_all_verifiers_match(
        &cp,
        &other_key_cert,
        root.public_key(),
        Profile::Default,
        "wrong log key",
    );

    // Forged certificate naming another root.
    let forged_bytes = LogKeyCertificate {
        log_public_key: log_key.public().clone(),
        not_before: 1_000,
        not_after: 2_000,
        root_key_id: other_root.public_key().key_id(),
    }
    .encode()
    .unwrap();
    let forged = SignedLogKeyCertificate {
        signature: root
            .sign(&pqvcs_kernel::root::log_key_certificate_digest(&forged_bytes).unwrap())
            .unwrap(),
        certificate: forged_bytes,
    };
    check_all_verifiers_match(
        &cp,
        &forged,
        root.public_key(),
        Profile::Default,
        "forged root key id",
    );

    // Checkpoint with mismatched header profile but matching log_key_id.
    let mismatched_header_cp = SignedRecord::<Checkpoint>::from_parts(
        Payload {
            header: SignedHeader::for_key(strict_key.public()),
            record: cp.decode_record().unwrap(),
        }
        .encode()
        .unwrap(),
        strict_key.sign(&cp.payload).unwrap(),
    );
    check_all_verifiers_match(
        &mismatched_header_cp,
        &cert,
        root.public_key(),
        Profile::Default,
        "mismatched header profile",
    );

    // Checkpoint with mismatched signature algorithm.
    let wrong_alg_cp = SignedRecord::<Checkpoint>::from_parts(
        cp.payload.clone(),
        Signature::new(
            pqvcs_kernel::crypto::SigAlgorithm::MlDsa87,
            cp.signature.bytes().to_vec(),
        ),
    );
    check_all_verifiers_match(
        &wrong_alg_cp,
        &cert,
        root.public_key(),
        Profile::Default,
        "wrong sig alg",
    );

    // Checkpoint with wrong component key IDs in header.
    let wrong_header_ids_cp = SignedRecord::<Checkpoint>::from_parts(
        Payload {
            header: SignedHeader::for_key(other_key.public()),
            record: cp.decode_record().unwrap(),
        }
        .encode()
        .unwrap(),
        cp.signature.clone(),
    );
    check_all_verifiers_match(
        &wrong_header_ids_cp,
        &cert,
        root.public_key(),
        Profile::Default,
        "wrong component key ids",
    );

    // Checkpoint signed by another key.
    let by_other = SignedRecord::<Checkpoint>::from_parts(
        cp.payload.clone(),
        other_key.sign(&cp.payload).unwrap(),
    );
    check_all_verifiers_match(
        &by_other,
        &cert,
        root.public_key(),
        Profile::Default,
        "signed by other key",
    );

    // Single-byte flips across payload, signature, and certificate.
    let mut verifier =
        CheckpointVerifier::from_certificate(&cert, root.public_key(), Profile::Default).unwrap();
    for i in (0..cp.payload.len()).step_by(7) {
        let mut payload = cp.payload.clone();
        payload[i] ^= 1;
        let changed = SignedRecord::from_parts(payload, cp.signature.clone());
        let expected = verify_checkpoint(&changed, &cert, root.public_key(), Profile::Default);
        assert!(expected.is_err(), "payload flip {i}");
        assert_same_result(
            &expected,
            &verifier.verify(&changed),
            &format!("payload flip {i}"),
        );
    }
    for i in (0..cp.signature.bytes().len()).step_by(257) {
        let mut bytes = cp.signature.bytes().to_vec();
        bytes[i] ^= 1;
        let changed = SignedRecord::from_parts(
            cp.payload.clone(),
            Signature::new(cp.signature.alg(), bytes),
        );
        let expected = verify_checkpoint(&changed, &cert, root.public_key(), Profile::Default);
        assert!(expected.is_err(), "signature flip {i}");
        assert_same_result(
            &expected,
            &verifier.verify(&changed),
            &format!("signature flip {i}"),
        );
    }
    for i in (0..cert.certificate.len()).step_by(193) {
        let mut changed = cert.clone();
        changed.certificate[i] ^= 1;
        check_all_verifiers_match(
            &cp,
            &changed,
            root.public_key(),
            Profile::Default,
            &format!("cert flip {i}"),
        );
    }
}

#[test]
fn shared_verified_certificate_verifies_concurrently_across_threads() {
    let clock = Arc::new(FixedClock::new(1_000));
    let mut log = log(&clock);
    let writer = KeyPair::generate(Profile::Default).unwrap();
    let log_key = KeyPair::generate(Profile::Default).unwrap();
    let root = TestRootSigner::new(false).unwrap();
    let cert = certificate(&root, &log_key, 1_000, 2_000);
    let verified =
        VerifiedLogKeyCertificate::verify(&cert, root.public_key(), Profile::Default).unwrap();

    let mut checkpoints = Vec::new();
    for n in 0..8u64 {
        append(&mut log, &writer, n);
        clock.set(1_000 + n * 10);
        checkpoints.push(log.close_batch(&log_key).unwrap());
    }

    // Single-thread stateful verifier across all checkpoints.
    let mut verifier =
        CheckpointVerifier::from_certificate(&cert, root.public_key(), Profile::Default).unwrap();
    for cp in &checkpoints {
        verifier.verify(cp).unwrap();
    }

    // Multi-thread concurrent verification sharing `&VerifiedLogKeyCertificate`.
    std::thread::scope(|s| {
        for chunk in checkpoints.chunks(2) {
            let verified_ref = &verified;
            s.spawn(move || {
                let mut scratch = VerifyScratch::new().unwrap();
                for cp in chunk {
                    verified_ref
                        .verify_checkpoint_with_scratch(&mut scratch, cp)
                        .unwrap();
                }
            });
        }
    });
}
