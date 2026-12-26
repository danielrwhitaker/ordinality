//! Relocated `pqvcs-kernel`-dependent tests from `pqvcs-server-proofs` and `pqvcs-server-hosted`:
//! - `pqvcs_server_proofs::change_proof::tests::evaluate_verified_accepts_valid_signed_agent_proof_and_rejects_mutants`
//! - `pqvcs_server_hosted::hosted_review::tests::hosted_review_proof_dedup_exact_bytes_and_transport_digest`
//! - `pqvcs_server_hosted::hosted_review::tests::hosted_review_lane_superseding_include_superseded_and_pruning`
//! - `pqvcs_server_hosted::hosted_review::tests::hosted_review_event_capacity_failure_rolls_back_all_indexes`
//! - `pqvcs_server_hosted::hosted_archive::tests::positive_proof_with_empty_object_roots_is_refused_at_intake`

use std::collections::BTreeSet;
use std::sync::LazyLock;

use pqvcs_server_hosted::hosted_archive::{
    HostedArchiveError, HostedArchiveService, ProofSetInput,
};
use pqvcs_server_hosted::hosted_review::{
    FailureProjection, HostedReviewError, IngestOutcome, ProofIngest, QueueFilter,
    QueueIndexCounts, RefusalReportSubmission, ReviewPolicyPin, ReviewState, ServiceProjection,
    SharedExceptionQueue, MAX_REVIEW_EVENTS_PER_SUBJECT,
};
use pqvcs_server_hosted::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_proofs::change_proof::{
    self, authorization_digest, decode, encode, evaluate_verified, object_closure_roots,
    publication_digest, warrant_digest, PccValue, ProofRecord, ProofTrustAnchors, ProofVerdict,
    RecordKind, RefusalCode, TrustedProofKey,
};
use pqvcs_server_proofs::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};
use pqvcs_server_sim::SimArchiveStore;
use pqvcs_server_sim_test_support::test_keys::{load_key_pair, TEST_ONLY_STRICT_UNRELATED_KEY};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};

use pqvcs_server_sim_test_support::m6_signed_proof::{
    scope_from_proof, signed_agent_proof_for_scope, SignedM6Proof, POSITIVE_PROOF,
};

fn set_record_field(rec: &mut ProofRecord, id: u64, value: PccValue) {
    if let Some(field) = rec.fields.iter_mut().find(|f| f.id == id) {
        field.value = value;
    } else {
        panic!("missing field {id} in {:?}", rec.kind);
    }
}

fn signed_agent_proof_fixture() -> &'static SignedM6Proof {
    static FIXTURE: LazyLock<SignedM6Proof> = LazyLock::new(|| {
        let scope = scope_from_proof([0x01; 16], POSITIVE_PROOF);
        signed_agent_proof_for_scope(&scope, 100, 200)
    });
    &FIXTURE
}

fn other_scope() -> HostedScope {
    HostedScope::new(
        [1; 16],
        HostedRepositoryIdentity::new(
            [2; 16],
            1,
            b"sha384".to_vec(),
            b"pqvcs-profile-strict-v1".to_vec(),
        )
        .expect("repo identity"),
        [3; 16],
        [4; 16],
        b"refs/heads/main".to_vec(),
    )
    .expect("scope")
}

fn service() -> ServiceProjection {
    ServiceProjection::new(
        b"archived".to_vec(),
        b"witnessed".to_vec(),
        b"policy-current".to_vec(),
    )
    .expect("service")
}

fn policy() -> ReviewPolicyPin {
    ReviewPolicyPin::new([5; 48], 1, 1, [6; 48]).expect("policy")
}

fn proof_input(proof: &[u8], attempt: &str, time: u64) -> ProofIngest {
    ProofIngest::new(attempt.as_bytes().to_vec(), proof.to_vec(), service(), time)
        .expect("proof input")
}

fn report_at(bytes: &[u8], run_id: &[u8], time: u64) -> RefusalReportSubmission {
    RefusalReportSubmission::new(
        format!("attempt-{time}-{}", bytes.len()).into_bytes(),
        bytes.to_vec(),
        run_id.to_vec(),
        [7; 48].to_vec(),
        b"refs/heads/main".to_vec(),
        policy(),
        FailureProjection::new(
            b"ERR_ACW_SCOPE".to_vec(),
            b"demo/out-of-scope.txt".to_vec(),
            b"demo/allowed.txt".to_vec(),
            b"demo/out-of-scope.txt".to_vec(),
            b"narrow the delegation or remove the path".to_vec(),
            b"local verifier".to_vec(),
        )
        .expect("failure"),
        vec![b"demo/out-of-scope.txt".to_vec()],
        service(),
        time,
    )
    .expect("report")
}

fn proof_with_commit_seed(base: &[u8], seed: u8) -> Vec<u8> {
    let mut envelope = change_proof::decode(base).expect("positive proof decodes");
    let publication = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Publication)
        .expect("publication record");
    for field in &mut publication.fields {
        if field.id == 4 {
            field.value = PccValue::Bytes([seed; 32].to_vec());
        }
    }
    let digest = publication_digest(publication).expect("publication digest");
    for field in &mut publication.fields {
        if field.id == 14 {
            field.value = PccValue::Bytes(digest.to_vec());
        }
    }
    encode(&envelope).expect("encode proof")
}

fn incomplete_proof_with_commit_seed(base: &[u8], seed: u8) -> Vec<u8> {
    let mut envelope = change_proof::decode(base).expect("positive proof decodes");
    let publication = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Publication)
        .expect("publication record");
    for field in &mut publication.fields {
        if field.id == 4 {
            field.value = PccValue::Bytes([seed; 32].to_vec());
        }
        if field.id == 11 {
            field.value = PccValue::Bool(true);
        }
        if field.id == 13 {
            field.value = PccValue::BytesList(Vec::new());
        }
    }
    let digest = publication_digest(publication).expect("publication digest");
    for field in &mut publication.fields {
        if field.id == 14 {
            field.value = PccValue::Bytes(digest.to_vec());
        }
    }
    encode(&envelope).expect("encode incomplete proof")
}

fn proof_with_alternate_result_record(base: &[u8]) -> Vec<u8> {
    let mut envelope = change_proof::decode(base).expect("positive proof decodes");
    let result = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
        .expect("result record");
    for field in &mut result.fields {
        if field.id == 1 {
            field.value = PccValue::Bool(false);
        }
    }
    encode(&envelope).expect("encode alternate result proof")
}

#[test]
fn evaluate_verified_accepts_valid_signed_agent_proof_and_rejects_mutants() {
    let fixture = signed_agent_proof_fixture();
    let proof_bytes = &fixture.proof_bytes;
    let anchors = &fixture.trust_anchors;

    assert!(
        matches!(
            evaluate_verified(proof_bytes, 150, anchors),
            ProofVerdict::Accepted(_)
        ),
        "valid ML-DSA-87 signed agent proof must be accepted, got {:?}",
        evaluate_verified(proof_bytes, 150, anchors)
    );

    // Expired evaluation time must refuse with AcwExpired.
    assert!(matches!(
        evaluate_verified(proof_bytes, 250, anchors),
        ProofVerdict::Refused(ref r) if r.code == RefusalCode::AcwExpired
    ));

    // Empty trust anchors must be refused at construction time.
    assert!(ProofTrustAnchors::new(Vec::new()).is_err());

    // Untrusted key (different device keypair) must refuse.
    let other_kp = load_key_pair(TEST_ONLY_STRICT_UNRELATED_KEY);
    let other_anchors = ProofTrustAnchors::new(vec![TrustedProofKey::new(
        other_kp.public().alg().id().to_vec(),
        other_kp.public().encode(),
    )
    .expect("other trusted key")])
    .expect("other anchors");
    assert!(matches!(
        evaluate_verified(proof_bytes, 150, &other_anchors),
        ProofVerdict::Refused(ref r) if r.code == RefusalCode::AcwSignatureInvalid
    ));

    // Tampering with warrant signature (field 24) must refuse.
    {
        let mut env = decode(proof_bytes).unwrap();
        let w = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Warrant)
            .unwrap();
        set_record_field(w, 24, PccValue::Bytes(vec![0u8; 64]));
        let d = warrant_digest(w).unwrap().to_vec();
        set_record_field(w, 25, PccValue::Bytes(d));
        let mutated = encode(&env).unwrap();
        assert!(matches!(
            evaluate_verified(&mutated, 150, anchors),
            ProofVerdict::Refused(ref r) if r.code == RefusalCode::AcwSignatureInvalid
        ));
    }

    // Tampering with action signature (field 12) must refuse.
    {
        let mut env = decode(proof_bytes).unwrap();
        let a = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Authorization)
            .unwrap();
        set_record_field(a, 12, PccValue::Bytes(vec![0u8; 64]));
        let d = authorization_digest(a).unwrap().to_vec();
        set_record_field(a, 16, PccValue::Bytes(d));
        let mutated = encode(&env).unwrap();
        assert!(matches!(
            evaluate_verified(&mutated, 150, anchors),
            ProofVerdict::Refused(ref r) if r.code == RefusalCode::PccActionSignatureInvalid
        ));
    }

    // Tampering with delegation bytes (field 13) must refuse.
    {
        let mut env = decode(proof_bytes).unwrap();
        let a = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Authorization)
            .unwrap();
        set_record_field(a, 13, PccValue::Bytes(vec![0u8; 64]));
        let d = authorization_digest(a).unwrap().to_vec();
        set_record_field(a, 16, PccValue::Bytes(d));
        let mutated = encode(&env).unwrap();
        assert!(matches!(
            evaluate_verified(&mutated, 150, anchors),
            ProofVerdict::Refused(ref r) if r.code == RefusalCode::AcwDelegationRejected
        ));
    }

    // Incomplete witness with invalid signature MUST refuse, NEVER downgrade to Incomplete.
    {
        let mut env = decode(proof_bytes).unwrap();
        let pub_rec = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Publication)
            .unwrap();
        set_record_field(pub_rec, 11, PccValue::Bool(true));
        set_record_field(pub_rec, 13, PccValue::BytesList(Vec::new()));
        let pd = publication_digest(pub_rec).unwrap().to_vec();
        set_record_field(pub_rec, 14, PccValue::Bytes(pd));
        let a = env
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Authorization)
            .unwrap();
        set_record_field(a, 12, PccValue::Bytes(vec![0u8; 64]));
        let ad = authorization_digest(a).unwrap().to_vec();
        set_record_field(a, 16, PccValue::Bytes(ad));
        let mutated = encode(&env).unwrap();
        assert!(
            matches!(
                evaluate_verified(&mutated, 150, anchors),
                ProofVerdict::Refused(_)
            ),
            "invalid signature must never downgrade to Incomplete"
        );
    }
}

#[test]
fn hosted_review_proof_dedup_exact_bytes_and_transport_digest() {
    let fixture = signed_agent_proof_fixture();
    let proof = &fixture.proof_bytes;
    let anchors = fixture.trust_anchors.clone();
    let scope = fixture.scope.clone();
    let mut queue = SharedExceptionQueue::new();
    queue
        .set_trust_anchors(scope.clone(), anchors)
        .expect("trust anchors");
    let mismatched_scope = other_scope();

    let IngestOutcome::NewSubject { subject_id, .. } = queue
        .ingest_proof(&scope, &proof_input(proof, "attempt-1", 100))
        .expect("first ingest")
    else {
        panic!("expected new subject");
    };
    assert_eq!(queue.subject_count(), 1);

    // Exact-byte duplicate hits proof_bytes_groups without decoding.
    assert_eq!(
        queue
            .ingest_proof(&scope, &proof_input(proof, "attempt-2", 101))
            .expect("exact-byte duplicate"),
        IngestOutcome::Duplicate {
            subject_id,
            duplicate_count: 1,
        }
    );

    // Alternate non-authoritative Result record has different raw SHA-384
    // (misses proof_bytes_groups) but shares transport_digest (hits proof_groups).
    let alt_bytes = proof_with_alternate_result_record(proof);
    assert_ne!(
        change_proof::sha384(proof),
        change_proof::sha384(&alt_bytes)
    );
    assert_eq!(
        change_proof::decode(proof)
            .expect("decode original")
            .transport_digest,
        change_proof::decode(&alt_bytes)
            .expect("decode alternate")
            .transport_digest
    );
    assert_eq!(
        queue
            .ingest_proof(&scope, &proof_input(&alt_bytes, "attempt-3", 102))
            .expect("transport-digest duplicate"),
        IngestOutcome::Duplicate {
            subject_id,
            duplicate_count: 2,
        }
    );
    assert_eq!(
        queue
            .ingest_proof(&scope, &proof_input(&alt_bytes, "attempt-4", 103))
            .expect("cached alternate-byte duplicate"),
        IngestOutcome::Duplicate {
            subject_id,
            duplicate_count: 3,
        }
    );
    assert_eq!(queue.subject_count(), 1);

    // Corrupted bytes and mismatched scope still fail closed.
    assert!(matches!(
        queue.ingest_proof(&scope, &proof_input(b"corrupted", "attempt-5", 104)),
        Err(HostedReviewError::ProofEvidence(_))
    ));
    assert_eq!(
        queue.ingest_proof(&mismatched_scope, &proof_input(proof, "attempt-6", 105)),
        Err(HostedReviewError::ScopeMismatch)
    );
}

#[test]
fn hosted_review_lane_superseding_include_superseded_and_pruning() {
    let fixture = signed_agent_proof_fixture();
    let proof = &fixture.proof_bytes;
    let anchors = fixture.trust_anchors.clone();
    let scope = fixture.scope.clone();
    let mut queue = SharedExceptionQueue::new();
    queue
        .set_trust_anchors(scope.clone(), anchors)
        .expect("trust anchors");

    let IngestOutcome::NewSubject {
        subject_id: accepted_id,
        superseded: first_superseded,
    } = queue
        .ingest_proof(&scope, &proof_input(proof, "attempt-1", 100))
        .expect("accepted proof")
    else {
        panic!("expected new subject");
    };
    assert!(first_superseded.is_empty());

    let incomplete_bytes = incomplete_proof_with_commit_seed(proof, 0x42);
    let IngestOutcome::NewSubject {
        subject_id: incomplete_id,
        superseded: incomplete_superseded,
    } = queue
        .ingest_proof(&scope, &proof_input(&incomplete_bytes, "attempt-2", 110))
        .expect("incomplete proof")
    else {
        panic!("expected new subject");
    };
    assert!(incomplete_superseded.is_empty());

    let IngestOutcome::NewSubject {
        subject_id: report_id,
        ..
    } = queue
        .ingest_refusal_report(&scope, &report_at(b"report-in-lane", b"run-r", 115))
        .expect("refusal report")
    else {
        panic!("expected new report");
    };

    let replacement_bytes = proof_with_commit_seed(proof, 0x99);
    let IngestOutcome::NewSubject {
        subject_id: replacement_id,
        superseded,
    } = queue
        .ingest_proof(&scope, &proof_input(&replacement_bytes, "attempt-3", 120))
        .expect("replacement proof")
    else {
        panic!("expected replacement subject");
    };

    let mut expected_superseded = vec![accepted_id, incomplete_id];
    expected_superseded.sort();
    assert_eq!(superseded, expected_superseded);

    let active_ids: Vec<[u8; 16]> = queue
        .list(&scope, &QueueFilter::default())
        .into_iter()
        .map(|row| row.subject_id)
        .collect();
    assert_eq!(active_ids, vec![report_id, replacement_id]);

    let all_ids: Vec<[u8; 16]> = queue
        .list(
            &scope,
            &QueueFilter {
                include_superseded: true,
                ..QueueFilter::default()
            },
        )
        .into_iter()
        .map(|row| row.subject_id)
        .collect();
    assert_eq!(
        all_ids,
        vec![accepted_id, incomplete_id, report_id, replacement_id]
    );
}

#[test]
fn hosted_review_event_capacity_failure_rolls_back_all_indexes() {
    let fixture = signed_agent_proof_fixture();
    let proof = &fixture.proof_bytes;
    let anchors = fixture.trust_anchors.clone();
    let scope = fixture.scope.clone();
    let mut queue = SharedExceptionQueue::new();
    queue
        .set_trust_anchors(scope.clone(), anchors)
        .expect("trust anchors");

    let IngestOutcome::NewSubject {
        subject_id: first_id,
        ..
    } = queue
        .ingest_proof(&scope, &proof_input(proof, "attempt-1", 100))
        .expect("first proof")
    else {
        panic!("expected new subject");
    };
    queue
        .claim(&scope, first_id, b"reviewer-1", 0, 101)
        .expect("claim");
    for step in 1..MAX_REVIEW_EVENTS_PER_SUBJECT {
        let err = queue
            .mark_reviewed(&scope, first_id, b"reviewer-1", 0, 101 + step as u64, b"x")
            .expect_err("stale revision fills audit log");
        assert_eq!(err.code(), "host-conflict");
    }
    assert_eq!(
        queue.get(&scope, first_id).expect("subject").audit.len(),
        MAX_REVIEW_EVENTS_PER_SUBJECT
    );

    let replacement_bytes = proof_with_commit_seed(proof, 0x77);
    assert_eq!(
        queue.ingest_proof(&scope, &proof_input(&replacement_bytes, "attempt-2", 150)),
        Err(HostedReviewError::EventCapacity)
    );

    // No subject or secondary index should have been mutated.
    assert_eq!(
        queue.index_counts(&scope),
        QueueIndexCounts {
            subjects: 1,
            proof_groups: 1,
            proof_bytes_groups: 1,
            active_proof_lanes: 1,
            scope_subjects: 1,
            active_scope_subjects: 1,
        }
    );
    assert_eq!(
        queue
            .get(&scope, first_id)
            .expect("first subject")
            .summary
            .review_state,
        ReviewState::Claimed
    );
}

#[test]
fn positive_proof_with_empty_object_roots_is_refused_at_intake() {
    let fixture = signed_agent_proof_fixture();
    let proof_bytes = fixture.proof_bytes.clone();
    let anchors = fixture.trust_anchors.clone();
    let mut source = SliceBundleBytes::new(&proof_bytes);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).unwrap();
    assert!(
        !object_closure_roots(&bundle.envelope).is_empty(),
        "signed agent proof must declare closure roots for this regression test"
    );
    let scope = fixture.scope.clone();
    let preview = EnrollmentPreview::new(
        scope.clone(),
        [7; 48],
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::EvidenceWriter,
            HostedGrant::EvidenceReader,
            HostedGrant::Exporter,
        ]),
        TransferChoices::none().with(TransferKind::EvidenceRetention),
        BTreeSet::from([
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::DependencyObjects,
        ]),
        RetentionTerms {
            retention_ms: 100_000,
            cancellation_export_ms: 10_000,
        },
        [8; 48],
    )
    .unwrap();
    let caller = HostedCaller::enrolled(scope.team_id, [11; 16]);
    let mut scopes = HostedScopeService::new();
    assert!(matches!(
        scopes
            .enroll(
                &HostedRequestId::new(b"enroll-signed".to_vec()).unwrap(),
                preview,
                vec![(
                    caller.principal_id,
                    BTreeSet::from([
                        HostedGrant::EnrolledReader,
                        HostedGrant::EvidenceWriter,
                        HostedGrant::EvidenceReader,
                        HostedGrant::Exporter,
                    ])
                )],
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    scopes.set_proof_trust_anchors(&scope, anchors).unwrap();
    let input = ProofSetInput {
        scope: scope.clone(),
        target: scope.target.clone(),
        proof_name: "objects/positive.ocp".to_owned(),
        proof_bytes,
        objects: Vec::new(),
        evaluation_time_ms: None,
        object_roots: Vec::new(),
    };
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let req_id = HostedRequestId::new(b"intake-empty-roots".to_vec()).unwrap();
    assert!(
        matches!(
            archive.retain_proof_set(caller, &req_id, &input, 150, &scopes, &mut store),
            Err(HostedArchiveError::ProofIncomplete)
        ),
        "intake must refuse missing closure objects even when object_roots is empty"
    );
}

#[test]
fn verify_envelope_cryptography_preserves_exact_precedence_across_all_corruption_subsets() {
    let fixture = signed_agent_proof_fixture();
    let base_env = decode(&fixture.proof_bytes).unwrap();
    let anchors = &fixture.trust_anchors;

    // Exhaustively test all 7 non-empty subsets of (warrant, delegation, action).
    for mask in 1u8..8u8 {
        let mut env = base_env.clone();
        if mask & 0b001 != 0 {
            let w = env
                .records
                .iter_mut()
                .find(|r| r.kind == RecordKind::Warrant)
                .unwrap();
            let mut sig = w.bytes(24).unwrap().to_vec();
            let last = sig.len() - 1;
            sig[last] ^= 0xff;
            set_record_field(w, 24, PccValue::Bytes(sig));
            let d = warrant_digest(w).unwrap().to_vec();
            set_record_field(w, 25, PccValue::Bytes(d));
        }
        if mask & 0b010 != 0 {
            let a = env
                .records
                .iter_mut()
                .find(|r| r.kind == RecordKind::Authorization)
                .unwrap();
            let mut delegation = a.bytes(13).unwrap().to_vec();
            let last = delegation.len() - 1;
            delegation[last] ^= 0xff;
            set_record_field(a, 13, PccValue::Bytes(delegation));
            let d = authorization_digest(a).unwrap().to_vec();
            set_record_field(a, 16, PccValue::Bytes(d));
        }
        if mask & 0b100 != 0 {
            let a = env
                .records
                .iter_mut()
                .find(|r| r.kind == RecordKind::Authorization)
                .unwrap();
            let mut action_sig = a.bytes(12).unwrap().to_vec();
            let last = action_sig.len() - 1;
            action_sig[last] ^= 0xff;
            set_record_field(a, 12, PccValue::Bytes(action_sig));
            let d = authorization_digest(a).unwrap().to_vec();
            set_record_field(a, 16, PccValue::Bytes(d));
        }

        let (expected_code, expected_field) = if mask & 0b001 != 0 {
            (
                RefusalCode::AcwSignatureInvalid,
                "warrant.deviceSignatureBytes",
            )
        } else if mask & 0b010 != 0 {
            (
                RefusalCode::AcwDelegationRejected,
                "authorization.delegationBytes",
            )
        } else {
            (
                RefusalCode::PccActionSignatureInvalid,
                "authorization.signature",
            )
        };

        let err = change_proof::verify_envelope_cryptography(&env, 150, anchors).unwrap_err();
        assert_eq!(err.code, expected_code, "mask={mask:03b}");
        assert_eq!(err.field, expected_field, "mask={mask:03b}");

        let encoded = encode(&env).unwrap();
        match evaluate_verified(&encoded, 150, anchors) {
            ProofVerdict::Refused(r) => {
                assert_eq!(r.code, expected_code, "evaluate_verified mask={mask:03b}");
                assert_eq!(r.field, expected_field, "evaluate_verified mask={mask:03b}");
            }
            other => panic!("expected refusal for mask={mask:03b}, got {other:?}"),
        }
    }
}
