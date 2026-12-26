//! AT-06/AT-C13 release monotonicity: scoped certified signing, exact
//! channel succession, release-root purpose separation, and rollback refusal.

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{put_b, HashAlg, RecordErrorKind, TypedId};
use pqvcs_server_hosted::release_monotonicity::{
    decode_release_root_package, promotion_signing_input, ReleaseEvidenceInput, ReleaseKeyFacts,
    ReleaseMonotonicity, ReleaseMonotonicityError,
};
use pqvcs_server_hosted::root_operation_recovery::RootOperationOutcome;
use pqvcs_server_identity::endorsement::Role;
use pqvcs_server_identity::lineage_stop::LineageStatus;
use pqvcs_server_identity::rootdigest_v2::{self, RootPurpose};
use pqvcs_server_identity::sign::{SignPurpose, VerifiedPackage, VerifiedPackageParts};
use pqvcs_server_ops::release_manifest::ReleaseManifest;

const ALG: &[u8] = b"ML-DSA-87";

use pqvcs_server_sim_test_support::encoding::native_digest as native;
use pqvcs_server_sim_test_support::release_closure::{
    fixture, manifest_bytes, proof, ReleaseFixture as Fixture, ReleaseKey as Key,
    ReleaseProof as Proof, ReleaseVerifier as Verifier,
};

fn evidence<'a>(f: &'a Fixture, manifest: &'a [u8], proof: &'a Proof) -> ReleaseEvidenceInput<'a> {
    ReleaseEvidenceInput {
        manifest_bytes: manifest,
        promotion_endorsement: Some(&proof.promotion),
        root_package: Some(&proof.root_package),
        root_operation: Some(&proof.root_operation),
        independent_approvals: 1,
        release_key: Some(&f.facts),
    }
}

fn admit(
    monotonicity: &mut ReleaseMonotonicity,
    f: &Fixture,
    manifest: &[u8],
    proof: &Proof,
) -> Result<pqvcs_server_hosted::release_monotonicity::ReleaseAcceptance, ReleaseMonotonicityError>
{
    monotonicity.admit(
        &evidence(f, manifest, proof),
        &f.prestate,
        &f.root,
        &ProfileSet::all(),
        &Verifier,
        &native,
    )
}

fn seq(monotonicity: &ReleaseMonotonicity, channel: &[u8]) -> Option<u64> {
    monotonicity.channel_seq([1; 16], [2; 16], Some([3; 16]), [4; 16], channel)
}

#[test]
fn at06_positive_first_and_exact_second_release_promote() {
    let f = fixture();
    let mut monotonicity = ReleaseMonotonicity::new();
    let first = admit(&mut monotonicity, &f, &f.manifest, &f.proof).unwrap();
    assert_eq!(first.channel_seq, 1);
    assert_eq!(first.previous, None);
    assert_eq!(first.manifest_id.alg, HashAlg::Sha384);
    let decoded_root =
        rootdigest_v2::decode(&first.rootdigest, Some(RootPurpose::ReleaseManifest)).unwrap();
    assert_eq!(decoded_root.payload, f.manifest);
    assert_eq!(seq(&monotonicity, b"stable"), Some(1));

    let second_bytes = manifest_bytes(&f.key, b"stable", 2, Some(&first.manifest_id));
    let second_proof = proof(&f.key, &f.prestate, &f.root, &second_bytes);
    let second = admit(&mut monotonicity, &f, &second_bytes, &second_proof).unwrap();
    assert_eq!(second.channel_seq, 2);
    assert_eq!(second.previous, Some(first.manifest_id));
    assert_eq!(seq(&monotonicity, b"stable"), Some(2));
}

#[test]
fn atc13_rollback_repeat_gap_missing_and_wrong_predecessor_refuse_without_mutation() {
    let f = fixture();
    let mut monotonicity = ReleaseMonotonicity::new();
    let first = admit(&mut monotonicity, &f, &f.manifest, &f.proof).unwrap();

    let duplicate = admit(&mut monotonicity, &f, &f.manifest, &f.proof).unwrap_err();
    assert!(matches!(
        duplicate,
        ReleaseMonotonicityError::Record(error)
            if error.kind == RecordErrorKind::MonotonicityViolation
    ));
    assert_eq!(seq(&monotonicity, b"stable"), Some(1));

    for (seq_no, previous, name) in [
        (2, Some(first.manifest_id.clone()), b"other".as_slice()),
        (3, Some(first.manifest_id.clone()), b"stable".as_slice()),
        (2, Some(TypedId::sha384_filled(0x77)), b"stable".as_slice()),
    ] {
        let bytes = manifest_bytes(&f.key, name, seq_no, previous.as_ref());
        let proof = proof(&f.key, &f.prestate, &f.root, &bytes);
        let err = admit(&mut monotonicity, &f, &bytes, &proof).unwrap_err();
        assert!(matches!(
            err,
            ReleaseMonotonicityError::Record(error)
                if matches!(error.kind, RecordErrorKind::MonotonicityViolation | RecordErrorKind::ScopeMismatch)
        ));
    }
    assert_eq!(seq(&monotonicity, b"stable"), Some(1));
    assert_eq!(seq(&monotonicity, b"other"), None);

    // A syntactically valid sequence-2 manifest naming a predecessor is still
    // refused when that predecessor is absent from the authenticated frontier.
    let mut empty = ReleaseMonotonicity::new();
    let missing_bytes = manifest_bytes(&f.key, b"stable", 2, Some(&first.manifest_id));
    let missing_proof = proof(&f.key, &f.prestate, &f.root, &missing_bytes);
    let err = admit(&mut empty, &f, &missing_bytes, &missing_proof).unwrap_err();
    assert!(matches!(
        err,
        ReleaseMonotonicityError::Record(error)
            if error.kind == RecordErrorKind::MonotonicityViolation
    ));
    assert_eq!(seq(&empty, b"stable"), None);
}

#[test]
fn atc13_missing_signatures_or_independent_approval_refuse_without_mutation() {
    let f = fixture();
    for mutate in [0, 1, 2] {
        let mut monotonicity = ReleaseMonotonicity::new();
        let mut input = evidence(&f, &f.manifest, &f.proof);
        match mutate {
            0 => input.promotion_endorsement = None,
            1 => input.root_package = None,
            _ => input.independent_approvals = 0,
        }
        let err = monotonicity
            .admit(
                &input,
                &f.prestate,
                &f.root,
                &ProfileSet::all(),
                &Verifier,
                &native,
            )
            .unwrap_err();
        assert!(matches!(err, ReleaseMonotonicityError::MissingEvidence(_)));
        assert_eq!(seq(&monotonicity, b"stable"), None);
    }
}

#[test]
fn at06_wrong_role_or_cross_scope_promotion_signature_refuses() {
    let f = fixture();
    for wrong_role in [true, false] {
        let mut monotonicity = ReleaseMonotonicity::new();
        let mut promotion = f.proof.promotion.clone();
        if wrong_role {
            promotion.role = Role::IndependentNotice;
        } else {
            let decoded = ReleaseManifest::decode(&f.manifest).unwrap();
            let wrong_input = promotion_signing_input(
                &decoded,
                &f.manifest,
                &[0xee; 48],
                &f.prestate.prior_policy,
            )
            .unwrap();
            promotion.sig = f.key.sign(&wrong_input);
        }
        let mut input = evidence(&f, &f.manifest, &f.proof);
        input.promotion_endorsement = Some(&promotion);
        let err = monotonicity
            .admit(
                &input,
                &f.prestate,
                &f.root,
                &ProfileSet::all(),
                &Verifier,
                &native,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            ReleaseMonotonicityError::ScopeMismatch(_)
                | ReleaseMonotonicityError::InvalidSignature(_)
        ));
        assert_eq!(seq(&monotonicity, b"stable"), None);
    }
}

#[test]
fn at06_unenrolled_inactive_wrong_purpose_expired_or_out_of_scope_key_refuses() {
    let f = fixture();
    let cases: Vec<(Option<ReleaseKeyFacts>, _)> = vec![
        (None, "enrolled"),
        (
            Some(ReleaseKeyFacts {
                status: LineageStatus::Revoked,
                ..f.facts.clone()
            }),
            "status",
        ),
        (
            Some(ReleaseKeyFacts {
                purposes: 0,
                ..f.facts.clone()
            }),
            "purpose",
        ),
        (
            Some(ReleaseKeyFacts {
                not_after_ms: 1_000,
                ..f.facts.clone()
            }),
            "expiry",
        ),
        (
            Some(ReleaseKeyFacts {
                account: [0xee; 16],
                ..f.facts.clone()
            }),
            "account",
        ),
        (
            Some(ReleaseKeyFacts {
                lineage: [0xee; 16],
                ..f.facts.clone()
            }),
            "lineage",
        ),
        (
            Some(ReleaseKeyFacts {
                typed_key_id: [0xee; 48],
                ..f.facts.clone()
            }),
            "binding",
        ),
    ];
    for (facts, _name) in cases {
        let mut monotonicity = ReleaseMonotonicity::new();
        let mut input = evidence(&f, &f.manifest, &f.proof);
        input.release_key = facts.as_ref();
        let err = monotonicity
            .admit(
                &input,
                &f.prestate,
                &f.root,
                &ProfileSet::all(),
                &Verifier,
                &native,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            ReleaseMonotonicityError::KeyNotEnrolled
                | ReleaseMonotonicityError::KeyNotActive
                | ReleaseMonotonicityError::PurposeNotAuthorized
                | ReleaseMonotonicityError::KeyExpired
                | ReleaseMonotonicityError::EnrollmentScopeMismatch
                | ReleaseMonotonicityError::KeyBindingMismatch(_)
        ));
        assert_eq!(seq(&monotonicity, b"stable"), None);
    }
}

#[test]
fn atc13_release_root_binding_and_root_operation_are_exact() {
    let f = fixture();
    let wrong_domain_root = pqvcs_server_identity::certificate_lifecycle::RootPin::new(
        [0xee; 16],
        f.root.profile,
        f.root.algorithm.clone(),
        f.root.public_key.clone(),
    )
    .unwrap();
    let proof = proof(&f.key, &f.prestate, &wrong_domain_root, &f.manifest);
    let mut monotonicity = ReleaseMonotonicity::new();
    let err = monotonicity
        .admit(
            &evidence(&f, &f.manifest, &proof),
            &f.prestate,
            &wrong_domain_root,
            &ProfileSet::all(),
            &Verifier,
            &native,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ReleaseMonotonicityError::ScopeMismatch("root.domain")
    ));

    // The same verifier key cannot be relabelled as a separate release root:
    // the pin's Key_ID is recomputed before the log-root separation check.
    let mut colliding = f.prestate.clone();
    colliding.log_issuance_root = f.root.root_key_id;
    let mut monotonicity = ReleaseMonotonicity::new();
    let err = monotonicity
        .admit(
            &evidence(&f, &f.manifest, &f.proof),
            &colliding,
            &f.root,
            &ProfileSet::all(),
            &Verifier,
            &native,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ReleaseMonotonicityError::ScopeMismatch("root.logSeparation")
    ));

    let mut wrong_payload = Vec::new();
    put_b(&mut wrong_payload, b"not the manifest").unwrap();
    put_b(&mut wrong_payload, &f.root.algorithm).unwrap();
    put_b(&mut wrong_payload, &[]).unwrap();
    put_b(&mut wrong_payload, b"sig").unwrap();
    let mut monotonicity = ReleaseMonotonicity::new();
    let mut input = evidence(&f, &f.manifest, &f.proof);
    input.root_package = Some(&wrong_payload);
    let err = monotonicity
        .admit(
            &input,
            &f.prestate,
            &f.root,
            &ProfileSet::all(),
            &Verifier,
            &native,
        )
        .unwrap_err();
    assert!(matches!(err, ReleaseMonotonicityError::ScopeMismatch(_)));

    let RootOperationOutcome::Success(success) = &f.proof.root_operation else {
        panic!()
    };
    for purpose in [
        SignPurpose::WitnessConfiguration,
        SignPurpose::LogKeyCertificate,
    ] {
        let wrong = VerifiedPackage::new(VerifiedPackageParts {
            request_id: success.request_id(),
            purpose,
            digest48: success.digest48(),
            key_type: success.key_type(),
            signature: success.signature().to_vec(),
            verification_key: success.verification_key().to_vec(),
            one_time_index: success.one_time_index(),
            remaining: success.remaining(),
        })
        .unwrap();
        let wrong = RootOperationOutcome::Success(Box::new(wrong));
        let mut monotonicity = ReleaseMonotonicity::new();
        let mut input = evidence(&f, &f.manifest, &f.proof);
        input.root_operation = Some(&wrong);
        let err = monotonicity
            .admit(
                &input,
                &f.prestate,
                &f.root,
                &ProfileSet::all(),
                &Verifier,
                &native,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            ReleaseMonotonicityError::RootOperationMismatch("purpose")
        ));
    }
}

#[test]
fn at06_invalid_release_root_signature_refuses() {
    let f = fixture();
    let mut proof_bytes = f.proof.root_package.clone();
    *proof_bytes.last_mut().unwrap() ^= 1;
    let mut monotonicity = ReleaseMonotonicity::new();
    let mut input = evidence(&f, &f.manifest, &f.proof);
    input.root_package = Some(&proof_bytes);
    let err = monotonicity
        .admit(
            &input,
            &f.prestate,
            &f.root,
            &ProfileSet::all(),
            &Verifier,
            &native,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ReleaseMonotonicityError::InvalidSignature("releaseRoot")
    ));
    assert_eq!(seq(&monotonicity, b"stable"), None);
}

#[test]
fn atc13_capability_inactive_profile_and_wrong_release_key_binding_refuse() {
    let f = fixture();
    let mut disabled = f.prestate.clone();
    disabled.capability_enabled = false;
    let mut monotonicity = ReleaseMonotonicity::new();
    let err = monotonicity
        .admit(
            &evidence(&f, &f.manifest, &f.proof),
            &disabled,
            &f.root,
            &ProfileSet::all(),
            &Verifier,
            &native,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ReleaseMonotonicityError::NotEnabled("capability")
    ));

    let strict_only = ProfileSet::singleton(Profile::Default);
    let mut monotonicity = ReleaseMonotonicity::new();
    let err = monotonicity
        .admit(
            &evidence(&f, &f.manifest, &f.proof),
            &f.prestate,
            &f.root,
            &strict_only,
            &Verifier,
            &native,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ReleaseMonotonicityError::Record(error) if error.kind == RecordErrorKind::NotEnabled
    ));

    let mut wrong_epoch = f.prestate.clone();
    wrong_epoch.ctx.policy_epoch = 8;
    let mut monotonicity = ReleaseMonotonicity::new();
    let err = monotonicity
        .admit(
            &evidence(&f, &f.manifest, &f.proof),
            &wrong_epoch,
            &f.root,
            &ProfileSet::all(),
            &Verifier,
            &native,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ReleaseMonotonicityError::ScopeMismatch("ctx")
    ));
    assert_eq!(seq(&monotonicity, b"stable"), None);

    let mut wrong_key = Key::new();
    *wrong_key.public.first_mut().unwrap() ^= 1;
    let facts = ReleaseKeyFacts {
        typed_key_id: wrong_key.typed_id,
        algorithm: ALG.to_vec(),
        public_key: wrong_key.public,
        ..f.facts.clone()
    };
    let mut input = evidence(&f, &f.manifest, &f.proof);
    input.release_key = Some(&facts);
    let mut monotonicity = ReleaseMonotonicity::new();
    let err = monotonicity
        .admit(
            &input,
            &f.prestate,
            &f.root,
            &ProfileSet::all(),
            &Verifier,
            &native,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ReleaseMonotonicityError::KeyBindingMismatch(_)
    ));
}

#[test]
fn atc13_distinct_channels_and_destinations_have_independent_frontiers() {
    let f = fixture();
    let mut monotonicity = ReleaseMonotonicity::new();
    admit(&mut monotonicity, &f, &f.manifest, &f.proof).unwrap();

    let beta = manifest_bytes(&f.key, b"beta", 1, None);
    let beta_proof = proof(&f.key, &f.prestate, &f.root, &beta);
    // Portable verification does not depend on the producer's local durable
    // root-operation ledger: the two required signatures are sufficient.
    let mut beta_input = evidence(&f, &beta, &beta_proof);
    beta_input.root_operation = None;
    monotonicity
        .admit(
            &beta_input,
            &f.prestate,
            &f.root,
            &ProfileSet::all(),
            &Verifier,
            &native,
        )
        .unwrap();
    assert_eq!(seq(&monotonicity, b"stable"), Some(1));
    assert_eq!(seq(&monotonicity, b"beta"), Some(1));

    let mut other = manifest_bytes(&f.key, b"stable", 1, None);
    // Rebuild rather than bit-flipping a length-delimited field: same channel,
    // different target log is a separate exact frontier.
    let decoded = ReleaseManifest::decode(&other).unwrap();
    let mut moved = decoded.clone();
    moved.ctx.target_log = [0x44; 16];
    other = moved.encode().unwrap();
    let other_proof = proof(&f.key, &f.prestate, &f.root, &other);
    let mut other_prestate = f.prestate.clone();
    other_prestate.ctx.target_log = [0x44; 16];
    monotonicity
        .admit(
            &evidence(&f, &other, &other_proof),
            &other_prestate,
            &f.root,
            &ProfileSet::all(),
            &Verifier,
            &native,
        )
        .unwrap();
    assert_eq!(
        monotonicity.channel_seq([1; 16], [2; 16], Some([3; 16]), [0x44; 16], b"stable"),
        Some(1)
    );
}

#[test]
fn atc13_detached_root_package_shape_is_exact() {
    let f = fixture();
    let decoded = decode_release_root_package(&f.proof.root_package, Profile::Default).unwrap();
    assert_eq!(decoded.payload, f.manifest);
    assert_eq!(decoded.q, None);

    let mut trailing = f.proof.root_package.clone();
    trailing.push(0);
    let err = decode_release_root_package(&trailing, Profile::Default).unwrap_err();
    assert_eq!(err.kind, RecordErrorKind::TrailingBytes);

    let mut nonempty_index = Vec::new();
    put_b(&mut nonempty_index, &f.manifest).unwrap();
    put_b(&mut nonempty_index, &f.root.algorithm).unwrap();
    put_b(&mut nonempty_index, &[0, 0, 0, 1]).unwrap();
    put_b(&mut nonempty_index, b"sig").unwrap();
    let err = decode_release_root_package(&nonempty_index, Profile::Default).unwrap_err();
    assert_eq!(err.kind, RecordErrorKind::InvalidValue);

    let mut strict = Vec::new();
    put_b(&mut strict, &f.manifest).unwrap();
    put_b(
        &mut strict,
        pqvcs_server_identity::logkeycert_v2::ROOT_ALG_HSS,
    )
    .unwrap();
    put_b(&mut strict, &7u32.to_be_bytes()).unwrap();
    put_b(&mut strict, b"hss signature").unwrap();
    let decoded = decode_release_root_package(&strict, Profile::Strict).unwrap();
    assert_eq!(decoded.q, Some(7));

    let mut bad_q = Vec::new();
    put_b(&mut bad_q, &f.manifest).unwrap();
    put_b(
        &mut bad_q,
        pqvcs_server_identity::logkeycert_v2::ROOT_ALG_HSS,
    )
    .unwrap();
    put_b(
        &mut bad_q,
        &pqvcs_server_identity::strict_hss_l1::HSS_L1_LEAVES.to_be_bytes(),
    )
    .unwrap();
    put_b(&mut bad_q, b"hss signature").unwrap();
    let err = decode_release_root_package(&bad_q, Profile::Strict).unwrap_err();
    assert_eq!(err.kind, RecordErrorKind::InvalidValue);
}
