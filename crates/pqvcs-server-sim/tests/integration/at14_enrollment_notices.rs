//! AT-14/AT-15 enrollment notice client evidence.
//!
//! Public `TEST_ONLY_*` strict ML-DSA-87 key fixtures (zero security value)
//! sign the exact delivery and owner-release challenges for one pending
//! enrollment. The evidence composes the task-4.34 client constructor with real
//! `pqvcs-kernel` signature verification: a delivery acknowledgement never
//! releases the wait, only an explicit owner-release by the independently
//! enrolled notice key does, and cancellation, replacement and lost-all-factors
//! states have no fallback.

use pqvcs_kernel_primitives::crypto::{verify_signature, KeyPair, Signature};
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_governance::enrollment_notices::{
    build_enrollment_notice, evaluate_enrollment_wait, verify_enrollment_notice,
    EnrollmentControlEvent, EnrollmentControlKind, EnrollmentEvent, EnrollmentNoticeError,
    EnrollmentNoticeInput, EnrollmentNoticePins, EnrollmentWaitInput, EnrollmentWaitStatus,
    NoticeDecision, VerifiedNoticeSignature,
};
use pqvcs_server_identity::endorsement::{Package, Role};

const DOMAIN: [u8; 16] = [0x01; 16];
const JOURNAL: [u8; 16] = [0x02; 16];
const IDENTITY: [u8; 16] = [0x03; 16];
const ACCOUNT: [u8; 16] = [0x04; 16];
const LINEAGE: [u8; 16] = [0x05; 16];
const PARENT: [u8; 48] = [0x06; 48];
const PRIOR_POLICY: [u8; 48] = [0x07; 48];

use pqvcs_server_sim_test_support::encoding::typed_keypair as typed;
use pqvcs_server_sim_test_support::test_keys::{
    load_key_pair, TEST_ONLY_STRICT_RECOVERY_NOTICE_KEY, TEST_ONLY_STRICT_RECOVERY_OLD_KEY,
    TEST_ONLY_STRICT_RECOVERY_REPLACEMENT_DEVICE_KEY,
};

fn id(key: &KeyPair) -> [u8; 48] {
    *key.key_id().as_bytes()
}

fn event() -> EnrollmentEvent {
    EnrollmentEvent {
        domain: DOMAIN,
        identity_log: IDENTITY,
        account: ACCOUNT,
        lineage: LINEAGE,
        policy_epoch: 7,
        proposal: (b"sha384".to_vec(), vec![0x33; 48]),
        generation: 3,
    }
}

struct Fixture {
    notice: KeyPair,
    device: KeyPair,
    input: EnrollmentNoticeInput,
}

fn fixture(decision: NoticeDecision) -> Fixture {
    let notice = load_key_pair(TEST_ONLY_STRICT_RECOVERY_NOTICE_KEY);
    let device = load_key_pair(TEST_ONLY_STRICT_RECOVERY_REPLACEMENT_DEVICE_KEY);
    let recovery = load_key_pair(TEST_ONLY_STRICT_RECOVERY_OLD_KEY);
    let input = EnrollmentNoticeInput {
        pins: EnrollmentNoticePins {
            journal: JOURNAL,
            parent: PARENT,
            prior_policy: PRIOR_POLICY,
            wait_enabled: true,
            notice_typed_pk: typed(&notice),
        },
        event: event(),
        decision,
        independence_exclusions: vec![typed(&device), typed(&recovery)],
        lost_all_factors: false,
    };
    let _ = &recovery;
    Fixture {
        notice,
        device,
        input,
    }
}

fn signed_package(fixture: &Fixture, signing_input: &[u8], signer: [u8; 48]) -> Package {
    let signature = fixture.notice.sign(signing_input).unwrap();
    verify_signature(fixture.notice.public(), signing_input, &signature).unwrap();
    assert_eq!(id(&fixture.notice), signer);
    Package {
        role: Role::IndependentNotice,
        signer: Digest48::from_array(signer),
        sig_alg: fixture.notice.alg().id().to_vec(),
        sig: signature.bytes().to_vec(),
    }
}

fn verified_notice<'a>(
    fixture: &'a Fixture,
    challenge: &'a pqvcs_server_governance::enrollment_notices::EnrollmentNoticeChallenge,
    sequence: u64,
) -> pqvcs_server_governance::enrollment_notices::VerifiedEnrollmentNotice {
    let witness = VerifiedNoticeSignature {
        role: challenge.role,
        signer: challenge.signer,
        scope: &challenge.scope,
        subject_payload: &challenge.subject_payload,
    };
    verify_enrollment_notice(&fixture.input.pins, &event(), witness, sequence).unwrap()
}

#[test]
fn at14_positive_delivery_then_explicit_owner_release_releases_exact_wait() {
    let delivery_fixture = fixture(NoticeDecision::Delivered);
    let delivery = build_enrollment_notice(delivery_fixture.input.clone()).unwrap();
    let delivery_package =
        signed_package(&delivery_fixture, &delivery.signing_input, delivery.signer);
    let submission = delivery.bind_packages(&[delivery_package]).unwrap();
    assert_eq!(submission.package.role, Role::IndependentNotice);

    let delivered = verified_notice(&delivery_fixture, &delivery, 10);
    assert_eq!(delivered.signer, id(&delivery_fixture.notice));

    let wait = EnrollmentWaitInput {
        pins: delivery_fixture.input.pins.clone(),
        event: event(),
        notice_sent: true,
        notices: vec![delivered.clone()],
        controls: vec![],
        lost_all_factors: false,
    };
    let after_delivery = evaluate_enrollment_wait(wait.clone()).unwrap();
    assert_eq!(
        after_delivery.status,
        EnrollmentWaitStatus::AwaitingOwnerRelease,
        "delivery alone must never release the wait"
    );
    assert!(!after_delivery.releasable());

    let release_fixture = fixture(NoticeDecision::OwnerRelease);
    let release = build_enrollment_notice(EnrollmentNoticeInput {
        pins: delivery_fixture.input.pins.clone(),
        ..release_fixture.input
    })
    .unwrap();
    let release_signature = delivery_fixture
        .notice
        .sign(&release.signing_input)
        .unwrap();
    verify_signature(
        delivery_fixture.notice.public(),
        &release.signing_input,
        &release_signature,
    )
    .unwrap();
    let witness = VerifiedNoticeSignature {
        role: release.role,
        signer: release.signer,
        scope: &release.scope,
        subject_payload: &release.subject_payload,
    };
    let released_notice =
        verify_enrollment_notice(&delivery_fixture.input.pins, &event(), witness, 12).unwrap();

    let mut both = wait;
    both.notices.push(released_notice);
    let report = evaluate_enrollment_wait(both).unwrap();
    assert_eq!(report.status, EnrollmentWaitStatus::Released);
    assert!(report.releasable());
    assert_eq!(report.delivery_sequence, Some(10));
    assert_eq!(report.owner_release_sequence, Some(12));
}

#[test]
fn at15_mutant_wrong_key_or_tampered_input_never_counts_as_exact_notice() {
    let delivery_fixture = fixture(NoticeDecision::Delivered);
    let challenge = build_enrollment_notice(delivery_fixture.input.clone()).unwrap();

    // A cryptographically valid signature by the device key is not the
    // independently enrolled notice credential.
    let device_signature = Signature::new(
        delivery_fixture.device.alg(),
        delivery_fixture
            .device
            .sign(&challenge.signing_input)
            .unwrap()
            .bytes()
            .to_vec(),
    );
    verify_signature(
        delivery_fixture.device.public(),
        &challenge.signing_input,
        &device_signature,
    )
    .unwrap();
    let wrong_signer = VerifiedNoticeSignature {
        role: challenge.role,
        signer: id(&delivery_fixture.device),
        scope: &challenge.scope,
        subject_payload: &challenge.subject_payload,
    };
    assert_eq!(
        verify_enrollment_notice(&delivery_fixture.input.pins, &event(), wrong_signer, 10)
            .unwrap_err(),
        EnrollmentNoticeError::SignatureScopeMismatch
    );

    // The exact signing input is cryptographically bound: one flipped byte in
    // the domain scope invalidates the real notice key's signature.
    let signature = Signature::new(
        delivery_fixture.notice.alg(),
        delivery_fixture
            .notice
            .sign(&challenge.signing_input)
            .unwrap()
            .bytes()
            .to_vec(),
    );
    let mut tampered = challenge.signing_input.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(verify_signature(delivery_fixture.notice.public(), &tampered, &signature).is_err());

    // A notice for a different generation never verifies against this event.
    let mut wrong_event = event();
    wrong_event.generation = 4;
    let witness = VerifiedNoticeSignature {
        role: challenge.role,
        signer: challenge.signer,
        scope: &challenge.scope,
        subject_payload: &challenge.subject_payload,
    };
    assert!(
        verify_enrollment_notice(&delivery_fixture.input.pins, &wrong_event, witness, 10).is_err()
    );

    // The independent monitor key must not overlap any owner device/recovery factor.
    let mut overlapping = delivery_fixture.input.clone();
    overlapping.pins.notice_typed_pk = typed(&delivery_fixture.device);
    assert_eq!(
        build_enrollment_notice(overlapping).unwrap_err(),
        EnrollmentNoticeError::NoticeKeyNotIndependent
    );
}

#[test]
fn at15_mutant_cancellation_replacement_and_lost_factors_have_no_fallback() {
    let delivery_fixture = fixture(NoticeDecision::Delivered);
    let delivery = build_enrollment_notice(delivery_fixture.input.clone()).unwrap();
    let delivered = verified_notice(&delivery_fixture, &delivery, 10);

    let release_fixture = fixture(NoticeDecision::OwnerRelease);
    let release_input = EnrollmentNoticeInput {
        pins: delivery_fixture.input.pins.clone(),
        ..release_fixture.input
    };
    let release = build_enrollment_notice(release_input.clone()).unwrap();
    let witness = VerifiedNoticeSignature {
        role: release.role,
        signer: release.signer,
        scope: &release.scope,
        subject_payload: &release.subject_payload,
    };
    let released =
        verify_enrollment_notice(&delivery_fixture.input.pins, &event(), witness, 12).unwrap();

    // Even with delivery and release copies present, cancellation is terminal.
    let cancelled = evaluate_enrollment_wait(EnrollmentWaitInput {
        pins: delivery_fixture.input.pins.clone(),
        event: event(),
        notice_sent: true,
        notices: vec![delivered.clone(), released.clone()],
        controls: vec![EnrollmentControlEvent {
            sequence: 13,
            kind: EnrollmentControlKind::Cancelled,
        }],
        lost_all_factors: false,
    })
    .unwrap();
    assert_eq!(cancelled.status, EnrollmentWaitStatus::Cancelled);
    assert!(!cancelled.releasable());

    // Replacement by a different exact proposal is terminal as well.
    let replaced = evaluate_enrollment_wait(EnrollmentWaitInput {
        pins: delivery_fixture.input.pins.clone(),
        event: event(),
        notice_sent: true,
        notices: vec![delivered.clone(), released.clone()],
        controls: vec![EnrollmentControlEvent {
            sequence: 13,
            kind: EnrollmentControlKind::Replaced {
                replacement: (b"sha384".to_vec(), vec![0x44; 48]),
            },
        }],
        lost_all_factors: false,
    })
    .unwrap();
    assert_eq!(replaced.status, EnrollmentWaitStatus::Replaced);
    assert!(!replaced.releasable());

    // Lost all factors: building a new owner release fails closed and the wait
    // is read-only even when a delivery acknowledgement exists.
    let lost = evaluate_enrollment_wait(EnrollmentWaitInput {
        pins: delivery_fixture.input.pins.clone(),
        event: event(),
        notice_sent: true,
        notices: vec![delivered],
        controls: vec![],
        lost_all_factors: true,
    })
    .unwrap();
    assert_eq!(lost.status, EnrollmentWaitStatus::LostFactorsReadOnly);
    assert!(!lost.releasable());

    let mut lost_input = release_input;
    lost_input.lost_all_factors = true;
    assert_eq!(
        build_enrollment_notice(lost_input).unwrap_err(),
        EnrollmentNoticeError::LostFactorsReadOnly
    );
}
