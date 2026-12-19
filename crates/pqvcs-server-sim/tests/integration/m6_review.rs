//! M6-3.2 shared exception queue integration tests.

use std::sync::OnceLock;

use crate::common::m6_signed_proof::{
    forge_zeroed_expired_proof, scope_from_proof, signed_agent_proof_for_scope, SignedM6Proof,
    POSITIVE_PROOF as RAW_POSITIVE_PROOF,
};
use pqvcs_evidence_gate_adapter::portable::{
    parse_review_contract, PortablePolicyPin, PortableReviewExpectation, PortableReviewSubjectKind,
    PortableScope, REVIEW_CONTRACT_SCHEMA,
};
use pqvcs_server_core::change_proof::{
    authorization_digest, decode, encode, evaluate, publication_digest, sha384, PccValue,
    ProofVerdict, RecordKind, RefusalCode,
};
use pqvcs_server_core::hosted_enrollment::HostedScope;
use pqvcs_server_core::hosted_review::{
    FailureProjection, HostedReviewError, IngestOutcome, ProofIngest, QueueFilter, QueueItem,
    QueueItemKind, QueueOutcome, RefusalReportSubmission, ReproducedFailure, ReviewAuditResult,
    ReviewOperation, ReviewPolicyPin, ReviewState, ServiceProjection, SharedExceptionQueue,
    VerificationBasis, MAX_REVIEW_INVENTORY_PAGE,
};
use serde_json::{json, Value};

fn signed_fixture() -> &'static SignedM6Proof {
    static FIXTURE: OnceLock<SignedM6Proof> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let scope = scope_from_proof([0x01; 16], RAW_POSITIVE_PROOF);
        signed_agent_proof_for_scope(&scope, 100, 10_000)
    })
}

fn positive_proof() -> &'static [u8] {
    &signed_fixture().proof_bytes
}

fn new_queue(scope: &HostedScope) -> SharedExceptionQueue {
    let mut queue = SharedExceptionQueue::new();
    queue
        .set_trust_anchors(scope.clone(), signed_fixture().trust_anchors.clone())
        .expect("register trust anchors");
    queue
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn arr48(bytes: &[u8]) -> [u8; 48] {
    bytes.try_into().expect("48-byte proof field")
}

fn hosted_scope() -> HostedScope {
    signed_fixture().scope.clone()
}

fn proof_fact(field: u64) -> Vec<u8> {
    let envelope = decode(positive_proof()).expect("positive fixture decodes");
    let publication = envelope
        .record(RecordKind::Publication)
        .expect("publication");
    publication
        .bytes(field)
        .expect("publication field")
        .to_vec()
}

fn run_id() -> Vec<u8> {
    let envelope = decode(positive_proof()).expect("positive fixture decodes");
    envelope
        .record(RecordKind::Proposal)
        .expect("proposal")
        .bytes(7)
        .expect("run id")
        .to_vec()
}

fn delegation_id() -> Vec<u8> {
    let envelope = decode(positive_proof()).expect("positive fixture decodes");
    envelope
        .record(RecordKind::Proposal)
        .expect("proposal")
        .bytes(8)
        .expect("delegation id")
        .to_vec()
}

fn proof_policy() -> ReviewPolicyPin {
    let envelope = decode(positive_proof()).expect("positive fixture decodes");
    let policy = envelope.record(RecordKind::Policy).expect("policy");
    ReviewPolicyPin::new(
        arr48(policy.bytes(1).expect("policy id")),
        policy.uint(2).expect("policy epoch"),
        policy.uint(3).expect("policy version"),
        arr48(policy.bytes(7).expect("policy digest")),
    )
    .expect("proof policy pin")
}

fn service() -> ServiceProjection {
    ServiceProjection::new(
        b"archived".to_vec(),
        b"witness-input-retained".to_vec(),
        b"policy-current".to_vec(),
    )
    .expect("service projection")
}

fn proof_input(proof: &[u8], attempt: &str, time: u64) -> ProofIngest {
    ProofIngest::new(attempt.as_bytes().to_vec(), proof.to_vec(), service(), time)
        .expect("proof input")
}

fn report_policy() -> ReviewPolicyPin {
    ReviewPolicyPin::new([0x76; 48], 8, 1, [0x77; 48]).expect("report policy")
}

fn report_submission(
    report_bytes: Vec<u8>,
    run_id: &[u8],
    target: &[u8],
    policy: ReviewPolicyPin,
    time: u64,
) -> RefusalReportSubmission {
    RefusalReportSubmission::new(
        format!("report-attempt-{}", hex(&sha384(&report_bytes))).into_bytes(),
        report_bytes,
        run_id.to_vec(),
        delegation_id(),
        target.to_vec(),
        policy,
        FailureProjection::new(
            b"ERR_ACW_SCOPE".to_vec(),
            b"demo/out-of-scope.txt".to_vec(),
            b"demo/allowed.txt".to_vec(),
            b"demo/out-of-scope.txt".to_vec(),
            b"narrow the delegation or remove the out-of-scope path".to_vec(),
            b"local verifier report".to_vec(),
        )
        .expect("failure"),
        vec![b"demo/out-of-scope.txt".to_vec()],
        service(),
        time,
    )
    .expect("report submission")
}

fn new_subject(outcome: IngestOutcome) -> [u8; 16] {
    match outcome {
        IngestOutcome::NewSubject { subject_id, .. } => subject_id,
        IngestOutcome::Duplicate { .. } => panic!("expected a new subject"),
    }
}

fn ingest_accepted(queue: &mut SharedExceptionQueue, scope: &HostedScope) -> [u8; 16] {
    new_subject(
        queue
            .ingest_proof(
                scope,
                &proof_input(positive_proof(), "proof-a-1-attempt-1", 100),
            )
            .expect("accepted proof ingests"),
    )
}

fn incomplete_witness_proof() -> Vec<u8> {
    let mut envelope = decode(positive_proof()).expect("positive fixture decodes");
    let publication = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Publication)
        .expect("publication record");
    for field in &mut publication.fields {
        if field.id == 11 {
            field.value = PccValue::Bool(true);
        }
        if field.id == 13 {
            field.value = PccValue::BytesList(Vec::new());
        }
    }
    let digest = publication_digest(publication).expect("recomputed publication digest");
    for field in &mut publication.fields {
        if field.id == 14 {
            field.value = PccValue::Bytes(digest.to_vec());
        }
    }
    let bytes = encode(&envelope).expect("incomplete fixture encodes");
    assert!(matches!(evaluate(&bytes), ProofVerdict::Incomplete(_)));
    bytes
}

fn replacement_proof() -> Vec<u8> {
    let mut envelope = decode(positive_proof()).expect("positive fixture decodes");
    let publication = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Publication)
        .expect("publication record");
    for field in &mut publication.fields {
        if field.id == 4 {
            field.value = PccValue::Bytes([0x99; 32].to_vec());
        }
    }
    let digest = publication_digest(publication).expect("recomputed publication digest");
    for field in &mut publication.fields {
        if field.id == 14 {
            field.value = PccValue::Bytes(digest.to_vec());
        }
    }
    let bytes = encode(&envelope).expect("replacement fixture encodes");
    assert!(matches!(evaluate(&bytes), ProofVerdict::Accepted(_)));
    bytes
}

fn report_target() -> Vec<u8> {
    b"refs/heads/review-report".to_vec()
}

fn portable_scope() -> PortableScope {
    let scope = hosted_scope();
    PortableScope {
        team_id: scope.team_id.to_vec(),
        repository_id: scope.repository.repository_id,
        authority_journal_id: scope.authority_journal_id,
        target_log_id: scope.target_log_id,
        target: proof_fact(2),
    }
}

fn portable_policy(policy: &ReviewPolicyPin) -> PortablePolicyPin {
    PortablePolicyPin {
        policy_id: policy.policy_id,
        epoch: policy.epoch,
        version: policy.version,
        digest: policy.digest,
    }
}

fn scope_json(scope: &HostedScope, target: &[u8]) -> Value {
    json!({
        "teamIdHex": hex(&scope.team_id),
        "repositoryIdHex": hex(&scope.repository.repository_id),
        "repositoryFormat": scope.repository.format,
        "hashAlgorithm": String::from_utf8(scope.repository.hash_algorithm.clone()).expect("hash name"),
        "signatureProfile": String::from_utf8(scope.repository.signature_profile.clone()).expect("profile name"),
        "authorityJournalIdHex": hex(&scope.authority_journal_id),
        "targetLogIdHex": hex(&scope.target_log_id),
        "targetHex": hex(target),
    })
}

fn policy_json(policy: &ReviewPolicyPin) -> Value {
    json!({
        "idHex": hex(&policy.policy_id),
        "epoch": policy.epoch,
        "version": policy.version,
        "digestHex": hex(&policy.digest),
    })
}

fn review_state_token(state: ReviewState) -> &'static str {
    match state {
        ReviewState::New => "unassigned",
        ReviewState::Claimed => "claimed",
        ReviewState::FollowUpRequested => "follow-up",
        ReviewState::Reviewed => "reviewed",
        ReviewState::Superseded => "superseded",
    }
}

fn review_action_token(operation: ReviewOperation) -> Option<&'static str> {
    match operation {
        ReviewOperation::Claim => Some("claim"),
        ReviewOperation::RequestFollowUp => Some("follow-up"),
        ReviewOperation::HandOff => Some("handoff"),
        ReviewOperation::MarkReviewed => Some("reviewed"),
        ReviewOperation::Supersede => Some("superseded"),
        ReviewOperation::RecordReproduction => None,
    }
}

fn portable_review_json(scope: &HostedScope, item: &QueueItem) -> Value {
    let trace = item.proof_trace.as_ref().expect("proof trace");
    let events = item
        .audit
        .iter()
        .filter(|event| event.result == ReviewAuditResult::Applied)
        .filter_map(|event| {
            review_action_token(event.operation).map(|action| {
                json!({
                    "action": action,
                    "actorHex": hex(&event.actor),
                    "assigneeHex": event.assignee.as_ref().map(|assignee| hex(assignee)),
                    "revision": event.revision,
                    "serviceTimeMs": event.logical_time_ms,
                })
            })
        })
        .collect::<Vec<_>>();
    json!({
        "schema": REVIEW_CONTRACT_SCHEMA,
        "scope": scope_json(scope, &item.summary.target_ref),
        "outcome": {
            "token": "host-accepted",
            "requestIdHex": "aabbcc",
            "missingCondition": "",
            "nextAction": ""
        },
        "subject": {
            "subjectIdHex": hex(&item.summary.subject_id),
            "kind": item.summary.kind.token(),
            "proofDigestHex": item.summary.proof_digest.map(|digest| hex(&digest)),
            "reportDigestHex": null,
            "publicationHeadHex": hex(&trace.git.ordinal_head),
            "policy": policy_json(&item.summary.policy),
            "gitMapping": {
                "refHex": hex(&trace.git.reference),
                "commitHex": hex(&trace.git.after_git_commit),
                "treeHex": hex(&trace.git.git_tree),
                "mappingDigestHex": hex(&trace.git.mapping_record),
            },
            "state": review_state_token(item.summary.review_state),
            "reviewRevision": item.summary.revision,
            "assigneeHex": item.summary.assignee.as_ref().map(|assignee| hex(assignee)),
            "firstException": null,
        },
        "events": events,
    })
}

#[test]
fn m6_review_groups_duplicates_and_filters_by_run_policy_target_and_outcome() {
    let scope = hosted_scope();
    let mut queue = new_queue(&scope);
    let accepted_id = ingest_accepted(&mut queue, &scope);
    let duplicate = queue
        .ingest_proof(
            &scope,
            &proof_input(positive_proof(), "proof-a-1-attempt-2", 110),
        )
        .expect("exact duplicate proof ingests");
    assert_eq!(
        duplicate,
        IngestOutcome::Duplicate {
            subject_id: accepted_id,
            duplicate_count: 1,
        }
    );

    let report_bytes = b"REPORT-A-SCOPE: ERR_ACW_SCOPE demo/out-of-scope.txt".to_vec();
    let report_input = report_submission(
        report_bytes.clone(),
        b"run-report-scope",
        &report_target(),
        report_policy(),
        120,
    );
    let report_id = new_subject(
        queue
            .ingest_refusal_report(&scope, &report_input)
            .expect("report ingests"),
    );
    assert!(matches!(
        queue
            .ingest_refusal_report(&scope, &report_input)
            .expect("exact duplicate report ingests"),
        IngestOutcome::Duplicate {
            subject_id,
            duplicate_count: 1,
        } if subject_id == report_id
    ));

    let incomplete = incomplete_witness_proof();
    let incomplete_id = new_subject(
        queue
            .ingest_proof(
                &scope,
                &proof_input(&incomplete, "incomplete-witness-attempt", 130),
            )
            .expect("incomplete proof ingests"),
    );
    assert_eq!(queue.subject_count(), 3);
    assert_eq!(
        queue
            .accepted_artifact(&scope, incomplete_id)
            .expect_err("incomplete evidence is not an accepted artifact"),
        HostedReviewError::NoAcceptedArtifact
    );

    let mut second_queue = new_queue(&scope);
    let deterministic_id = new_subject(
        second_queue
            .ingest_proof(
                &scope,
                &proof_input(positive_proof(), "different-delivery-attempt", 999),
            )
            .expect("deterministic proof ingests"),
    );
    assert_eq!(deterministic_id, accepted_id);
    assert_ne!(accepted_id, report_id);
    assert_ne!(accepted_id, incomplete_id);

    let accepted = queue.get(&scope, accepted_id).expect("accepted item");
    assert_eq!(accepted.summary.duplicate_count, 1);
    assert_eq!(accepted.summary.outcome, QueueOutcome::Accepted);
    assert_eq!(accepted.summary.review_state, ReviewState::New);
    let incomplete_item = queue.get(&scope, incomplete_id).expect("incomplete item");
    assert_eq!(incomplete_item.summary.outcome, QueueOutcome::Incomplete);
    let incomplete_exception = incomplete_item
        .summary
        .first_exception
        .as_ref()
        .expect("incomplete exception projection");
    assert_eq!(incomplete_exception.code, b"incomplete-evidence".to_vec());
    assert_eq!(incomplete_exception.field, b"witness-evidence".to_vec());
    assert!(!incomplete_exception.next_action.is_empty());

    let proof_run = run_id();
    let rows_for_proof_run = queue.list(
        &scope,
        &QueueFilter {
            run_id: Some(proof_run.clone()),
            include_superseded: true,
            ..QueueFilter::default()
        },
    );
    assert_eq!(rows_for_proof_run.len(), 2);
    assert!(rows_for_proof_run
        .iter()
        .any(|row| row.subject_id == accepted_id));
    assert!(rows_for_proof_run
        .iter()
        .any(|row| row.subject_id == incomplete_id));

    let report_rows = queue.list(
        &scope,
        &QueueFilter {
            run_id: Some(b"run-report-scope".to_vec()),
            ..QueueFilter::default()
        },
    );
    assert_eq!(
        report_rows
            .iter()
            .map(|row| row.subject_id)
            .collect::<Vec<_>>(),
        vec![report_id]
    );

    let target_rows = queue.list(
        &scope,
        &QueueFilter {
            target_ref: Some(proof_fact(2)),
            include_superseded: true,
            ..QueueFilter::default()
        },
    );
    assert_eq!(target_rows.len(), 2);
    let report_target_rows = queue.list(
        &scope,
        &QueueFilter {
            target_ref: Some(report_target()),
            ..QueueFilter::default()
        },
    );
    assert_eq!(report_target_rows.len(), 1);

    let proof_policy = proof_policy();
    let epoch_rows = queue.list(
        &scope,
        &QueueFilter {
            policy_epoch: Some(proof_policy.epoch),
            include_superseded: true,
            ..QueueFilter::default()
        },
    );
    assert_eq!(epoch_rows.len(), 2);
    let version_rows = queue.list(
        &scope,
        &QueueFilter {
            policy_version: Some(proof_policy.version),
            include_superseded: true,
            ..QueueFilter::default()
        },
    );
    assert_eq!(version_rows.len(), 2);
    let report_version_rows = queue.list(
        &scope,
        &QueueFilter {
            policy_version: Some(report_policy().version),
            ..QueueFilter::default()
        },
    );
    assert_eq!(
        report_version_rows
            .iter()
            .map(|row| row.subject_id)
            .collect::<Vec<_>>(),
        vec![report_id]
    );
    let digest_rows = queue.list(
        &scope,
        &QueueFilter {
            policy_digest: Some(report_policy().digest),
            ..QueueFilter::default()
        },
    );
    assert_eq!(
        digest_rows
            .iter()
            .map(|row| row.subject_id)
            .collect::<Vec<_>>(),
        vec![report_id]
    );

    for (outcome, expected) in [
        (QueueOutcome::Accepted, accepted_id),
        (QueueOutcome::Refused, report_id),
        (QueueOutcome::Incomplete, incomplete_id),
    ] {
        let rows = queue.list(
            &scope,
            &QueueFilter {
                outcome: Some(outcome),
                include_superseded: true,
                ..QueueFilter::default()
            },
        );
        assert_eq!(
            rows.iter().map(|row| row.subject_id).collect::<Vec<_>>(),
            vec![expected],
            "outcome {outcome:?} returns exactly one row"
        );
    }

    let mut other_scope = scope.clone();
    other_scope.team_id = [0x09; 16];
    assert!(queue.list(&other_scope, &QueueFilter::default()).is_empty());
    assert_eq!(
        queue
            .get(&other_scope, accepted_id)
            .expect_err("cross-scope read")
            .code(),
        "host-deny-scope"
    );
    assert_eq!(
        queue
            .claim(&other_scope, accepted_id, b"reviewer-a1", 0, 140)
            .expect_err("cross-scope mutation")
            .code(),
        "host-deny-scope"
    );

    let mut evidence_scope = scope.clone();
    evidence_scope.repository.repository_id = [0x42; 16];
    let before = queue.subject_count();
    assert_eq!(
        queue
            .ingest_proof(
                &evidence_scope,
                &proof_input(positive_proof(), "wrong-scope-proof", 150),
            )
            .expect_err("proof evidence must bind to the ingested repository scope")
            .code(),
        "host-deny-scope"
    );
    assert_eq!(queue.subject_count(), before);

    queue
        .set_trust_anchors(other_scope.clone(), signed_fixture().trust_anchors.clone())
        .expect("register trust anchors for other team scope");
    let beta_id = new_subject(
        queue
            .ingest_proof(
                &other_scope,
                &proof_input(positive_proof(), "beta-copy-attempt", 160),
            )
            .expect("same proof bytes may exist in an isolated team scope"),
    );
    assert_ne!(beta_id, accepted_id);
    assert_eq!(
        queue
            .get(&scope, beta_id)
            .expect_err("beta subject is not visible in alpha")
            .code(),
        "host-deny-scope"
    );
    assert_eq!(
        queue
            .get(&other_scope, accepted_id)
            .expect_err("alpha subject is not visible in beta")
            .code(),
        "host-deny-scope"
    );
    assert_eq!(
        queue
            .list(&other_scope, &QueueFilter::default())
            .iter()
            .map(|row| row.subject_id)
            .collect::<Vec<_>>(),
        vec![beta_id]
    );
}

#[test]
fn m6_review_shows_scope_next_action_trace_and_portable_review_contract() {
    let scope = hosted_scope();
    let mut queue = new_queue(&scope);
    let accepted_id = ingest_accepted(&mut queue, &scope);
    let item = queue.get(&scope, accepted_id).expect("accepted item");
    let trace = item.proof_trace.as_ref().expect("proof trace");

    assert_eq!(item.summary.kind, QueueItemKind::AcceptedProof);
    assert_eq!(item.summary.scope, scope);
    assert_eq!(trace.proof_id, sha384(positive_proof()));
    let ProofVerdict::Accepted(accepted) = evaluate(positive_proof()) else {
        panic!("positive fixture must be accepted")
    };
    assert_eq!(trace.proof_digest, accepted.digests.change_proof_envelope);
    assert_eq!(trace.capsule_digest, accepted.digests.capsule);
    assert_eq!(
        item.summary.verification_basis,
        VerificationBasis::VerifiedProof
    );
    assert_eq!(item.summary.first_exception, None);
    assert_eq!(
        item.summary.next_action,
        b"claim and review verified proof evidence".to_vec()
    );
    assert_eq!(hex(&trace.run_id), "34157657b091f2d3cc2d0e6f48a98aeb");
    assert_eq!(trace.delegation_id, delegation_id());
    assert_eq!(
        trace.changed_paths,
        vec![b"docs/agent-note.md".to_vec(), b"src/main.rs".to_vec()]
    );
    assert_eq!(trace.warrant.allowed_paths, trace.changed_paths);
    assert!(trace.warrant.present);
    assert_eq!(
        hex(&trace.warrant.warrant_id.expect("warrant id")),
        "43620120c7e685a4bb5a79183fdefd9cb352711037d6f594ab4a69082fceed8ca342610027c6e5849bba59781f3eddfc"
    );
    let expected_use_key = decode(positive_proof())
        .expect("signed proof decodes")
        .record(RecordKind::Warrant)
        .expect("warrant record")
        .bytes(22)
        .expect("warrant use key")
        .to_vec();
    assert_eq!(
        trace.warrant.use_key_id.expect("use key").as_slice(),
        expected_use_key.as_slice()
    );
    assert_eq!(trace.warrant.action, b"Land".to_vec());
    assert_eq!(trace.policy.pin.epoch, 7);
    assert_eq!(trace.policy.pin.version, 2);
    assert!(!trace.policy.rule_decisions.is_empty());
    assert_eq!(trace.integration.conflict_set, Vec::<Vec<u8>>::new());
    assert_eq!(
        hex(&trace.integration.integrated_result_id),
        "36177455b293f0d1ce2f0c6d4aab88e9c627046542a380e1de3f1c7d5abb98f9d637147552b390f1eecf2c0d6a4ba889"
    );
    assert_eq!(trace.durability.operation_position, 184);
    assert_eq!(trace.durability.append_status, b"durable".to_vec());
    assert!(trace.durability.data_sync);
    assert!(trace.durability.directory_sync);
    assert_eq!(trace.publication.publication_status, b"published".to_vec());
    assert!(trace.publication.publication_reread);
    assert_eq!(trace.git.reference, b"refs/heads/main".to_vec());
    assert_eq!(
        hex(&trace.git.after_git_commit),
        "52731031d6f794b5aa4b68092ecfec8da243600126c7e485ba5b78193edffc9d"
    );
    assert_eq!(
        hex(&trace.git.git_tree),
        "51701332d5f497b6a9486b0a2dccef8ea140630225c4e786b9587b1a3ddcff9e"
    );
    assert_eq!(
        hex(&trace.git.mapping_record),
        "22036041a687e4c5da3b18795ebf9cfdd233107156b794f5ca2b08694eaf8cedc223006146a784e5fadb38197e5fbc9d"
    );
    assert!(!trace.witness.required);
    assert!(!trace.witness.strict_required);
    assert_eq!(trace.witness.result_count, 1);
    assert_eq!(trace.witness.result_digests.len(), 1);
    assert_eq!(item.service.archive_status, b"archived".to_vec());

    let portable = portable_review_json(&scope, &item);
    let contract = parse_review_contract(
        serde_json::to_vec(&portable).expect("json").as_slice(),
        &PortableReviewExpectation {
            scope: &portable_scope(),
            subject_id: &accepted_id,
            policy: &portable_policy(&item.summary.policy),
        },
    )
    .expect("portable review contract");
    assert_eq!(
        contract.subject.kind,
        PortableReviewSubjectKind::AcceptedProof
    );
    assert_eq!(
        contract.subject.proof_digest.as_deref(),
        item.summary
            .proof_digest
            .as_ref()
            .map(|digest| digest.as_slice())
    );
    assert_eq!(
        contract.subject.git_mapping.commit,
        trace.git.after_git_commit
    );
    assert_eq!(contract.subject.git_mapping.tree, trace.git.git_tree);
}

#[test]
fn m6_review_two_reviewer_claim_handoff_and_stale_update_fail_closed() {
    let scope = hosted_scope();
    let mut queue = new_queue(&scope);
    let subject = ingest_accepted(&mut queue, &scope);

    assert_eq!(
        queue
            .claim(&scope, subject, b"reviewer-a1", 0, 200)
            .expect("claim"),
        1
    );
    assert_eq!(
        queue
            .hand_off(
                &scope,
                subject,
                b"reviewer-a1",
                1,
                210,
                b"reviewer-a2",
                b"handoff for independent review",
            )
            .expect("handoff"),
        2
    );
    let stale = queue
        .mark_reviewed(
            &scope,
            subject,
            b"reviewer-a1",
            1,
            220,
            b"stale reviewed update",
        )
        .expect_err("stale update fails closed");
    assert_eq!(stale.code(), "host-conflict");
    assert_eq!(
        stale,
        HostedReviewError::RevisionConflict {
            expected_revision: 1,
            current_revision: 2,
        }
    );
    assert_eq!(
        queue
            .hand_off(
                &scope,
                subject,
                b"reviewer-a1",
                2,
                221,
                b"reviewer-a1",
                b"repeat handoff",
            )
            .expect_err("prior owner cannot repeat handoff")
            .code(),
        "ERR_HOSTED_REVIEW_INVALID_TRANSITION"
    );

    let item = queue.get(&scope, subject).expect("item after conflict");
    assert_eq!(item.summary.revision, 2);
    assert_eq!(item.summary.review_state, ReviewState::Claimed);
    assert_eq!(item.summary.assignee, Some(b"reviewer-a2".to_vec()));
    assert_eq!(item.audit.len(), 3);
    assert_eq!(item.audit[0].operation, ReviewOperation::Claim);
    assert_eq!(item.audit[0].actor, b"reviewer-a1".to_vec());
    assert_eq!(item.audit[0].revision, 1);
    assert_eq!(item.audit[0].result, ReviewAuditResult::Applied);
    assert_eq!(item.audit[1].operation, ReviewOperation::HandOff);
    assert_eq!(item.audit[1].assignee, Some(b"reviewer-a2".to_vec()));
    assert_eq!(item.audit[1].revision, 2);
    assert_eq!(item.audit[2].operation, ReviewOperation::MarkReviewed);
    assert_eq!(item.audit[2].actor, b"reviewer-a1".to_vec());
    assert_eq!(item.audit[2].revision, 2);
    assert_eq!(item.audit[2].result, ReviewAuditResult::HostConflict);
    assert!(item.audit.iter().all(|event| event.subject_id == subject));

    assert_eq!(
        queue
            .request_follow_up(
                &scope,
                subject,
                b"reviewer-a2",
                2,
                230,
                b"check warrant path coverage",
            )
            .expect("follow-up"),
        3
    );
    assert_eq!(
        queue
            .mark_reviewed(&scope, subject, b"reviewer-a2", 3, 240, b"review complete")
            .expect("reviewed"),
        4
    );
    let reviewed = queue.get(&scope, subject).expect("reviewed item");
    assert_eq!(reviewed.summary.review_state, ReviewState::Reviewed);
    assert_eq!(reviewed.summary.outcome, QueueOutcome::Accepted);
    assert_eq!(
        reviewed.summary.verification_basis,
        VerificationBasis::VerifiedProof
    );
}

#[test]
fn m6_review_replacement_head_supersedes_without_inheriting_review_state() {
    let scope = hosted_scope();
    let mut queue = new_queue(&scope);
    let old_subject = ingest_accepted(&mut queue, &scope);
    queue
        .claim(&scope, old_subject, b"reviewer-a1", 0, 300)
        .expect("claim");
    queue
        .mark_reviewed(&scope, old_subject, b"reviewer-a1", 1, 310, b"reviewed")
        .expect("reviewed");
    let old_item = queue
        .get(&scope, old_subject)
        .expect("old before replacement");
    let old_proof_digest = old_item.summary.proof_digest.expect("old proof digest");
    let old_commit = old_item
        .proof_trace
        .as_ref()
        .expect("old trace")
        .git
        .after_git_commit
        .clone();

    let replacement = replacement_proof();
    let outcome = queue
        .ingest_proof(
            &scope,
            &proof_input(&replacement, "replacement-head-attempt", 320),
        )
        .expect("replacement ingests");
    let IngestOutcome::NewSubject {
        subject_id: new_subject_id,
        superseded,
    } = outcome
    else {
        panic!("replacement must create a new subject")
    };
    assert_eq!(superseded, vec![old_subject]);
    assert_ne!(new_subject_id, old_subject);

    let old_after = queue
        .get(&scope, old_subject)
        .expect("old after replacement");
    assert_eq!(old_after.summary.review_state, ReviewState::Superseded);
    assert_eq!(old_after.summary.superseded_by, Some(new_subject_id));
    assert_eq!(old_after.summary.assignee, None);
    assert_eq!(old_after.summary.revision, 3);
    assert!(old_after.audit.iter().any(|event| {
        event.operation == ReviewOperation::Supersede
            && event.result == ReviewAuditResult::Applied
            && event.revision == 3
    }));
    assert_eq!(old_after.summary.proof_digest, Some(old_proof_digest));
    assert_eq!(
        old_after
            .proof_trace
            .as_ref()
            .expect("old trace")
            .git
            .after_git_commit,
        old_commit
    );
    assert_eq!(
        queue
            .accepted_artifact(&scope, old_subject)
            .expect("old artifact remains available"),
        positive_proof()
    );

    let new_item = queue.get(&scope, new_subject_id).expect("replacement item");
    assert_eq!(new_item.summary.review_state, ReviewState::New);
    assert_eq!(new_item.summary.revision, 0);
    assert_eq!(new_item.summary.assignee, None);
    assert_eq!(new_item.supersedes, vec![old_subject]);
    assert_ne!(new_item.summary.proof_digest, Some(old_proof_digest));
    assert_eq!(
        new_item
            .proof_trace
            .as_ref()
            .expect("new trace")
            .git
            .after_git_commit,
        [0x99; 32].to_vec()
    );
    assert_eq!(
        queue
            .accepted_artifact(&scope, new_subject_id)
            .expect("replacement artifact"),
        replacement
    );
}

#[test]
fn m6_review_refusal_report_stays_report_only_even_when_reproduced_or_reviewed() {
    let scope = hosted_scope();
    let mut queue = SharedExceptionQueue::new();
    let report_bytes = b"REPORT-A-SCOPE canonical labeled report".to_vec();
    let input = report_submission(
        report_bytes.clone(),
        b"run-report-scope",
        &report_target(),
        report_policy(),
        400,
    );
    let subject = new_subject(
        queue
            .ingest_refusal_report(&scope, &input)
            .expect("report ingests"),
    );

    let item = queue.get(&scope, subject).expect("report item");
    assert_eq!(item.summary.kind, QueueItemKind::RefusalReport);
    assert_eq!(item.intake_attempt_id, input.attempt_id);
    assert_eq!(item.summary.outcome, QueueOutcome::Refused);
    assert_eq!(
        item.summary.verification_basis,
        VerificationBasis::ReportedFailure
    );
    assert_eq!(item.summary.proof_digest, None);
    assert_eq!(item.summary.report_digest, Some(sha384(&report_bytes)));
    let report_exception = item
        .summary
        .first_exception
        .as_ref()
        .expect("report exception projection");
    assert_eq!(report_exception.code, b"ERR_ACW_SCOPE".to_vec());
    assert_eq!(report_exception.field, b"demo/out-of-scope.txt".to_vec());
    assert_eq!(
        report_exception.next_action,
        b"narrow the delegation or remove the out-of-scope path".to_vec()
    );
    assert_eq!(item.proof_trace, None);
    assert_eq!(
        queue
            .accepted_artifact(&scope, subject)
            .expect_err("no proof artifact"),
        HostedReviewError::NoAcceptedArtifact
    );
    assert_eq!(
        queue
            .refusal_report_bytes(&scope, subject)
            .expect("report export bytes"),
        report_bytes
    );

    queue
        .record_reproduced_verdict(
            &scope,
            subject,
            b"local-reproducer",
            0,
            410,
            ReproducedFailure::new(
                b"ERR_ACW_SCOPE".to_vec(),
                b"warrant.paths".to_vec(),
                b"narrow the delegation and rerun".to_vec(),
                [0x81; 48],
            )
            .expect("reproduction"),
        )
        .expect("reproduction records");
    let reproduced = queue.get(&scope, subject).expect("reproduced report");
    assert_eq!(
        reproduced.summary.verification_basis,
        VerificationBasis::ReportedFailureReproduced
    );
    assert_eq!(reproduced.summary.outcome, QueueOutcome::Refused);
    assert_eq!(reproduced.summary.proof_digest, None);
    assert_eq!(
        reproduced.failure.as_ref().expect("reported failure").field,
        b"demo/out-of-scope.txt".to_vec()
    );
    assert_eq!(
        reproduced
            .reproduced_failure
            .as_ref()
            .expect("reproduced failure")
            .field,
        b"warrant.paths".to_vec()
    );
    assert_eq!(
        queue
            .accepted_artifact(&scope, subject)
            .expect_err("still no artifact"),
        HostedReviewError::NoAcceptedArtifact
    );
    assert_eq!(
        queue
            .record_reproduced_verdict(
                &scope,
                subject,
                b"local-reproducer",
                1,
                415,
                ReproducedFailure::new(
                    b"ERR_OTHER".to_vec(),
                    b"other".to_vec(),
                    b"overwrite attempt".to_vec(),
                    [0x82; 48],
                )
                .expect("second reproduction input"),
            )
            .expect_err("a reproduced verdict is immutable")
            .code(),
        "ERR_HOSTED_REVIEW_INVALID_TRANSITION"
    );
    assert_eq!(
        queue
            .get(&scope, subject)
            .expect("unchanged reproduction")
            .reproduced_failure
            .as_ref()
            .expect("original reproduction")
            .field,
        b"warrant.paths".to_vec()
    );

    queue
        .claim(&scope, subject, b"reviewer-a1", 1, 420)
        .expect("claim report");
    queue
        .mark_reviewed(&scope, subject, b"reviewer-a1", 2, 430, b"report reviewed")
        .expect("review report");
    let reviewed = queue.get(&scope, subject).expect("reviewed report");
    assert_eq!(reviewed.summary.review_state, ReviewState::Reviewed);
    assert_eq!(reviewed.summary.outcome, QueueOutcome::Refused);
    assert_eq!(
        reviewed.summary.verification_basis,
        VerificationBasis::ReportedFailureReproduced
    );
    assert_eq!(reviewed.summary.proof_digest, None);
}

#[test]
fn m6_review_enforces_inventory_page_and_per_subject_audit_capacity() {
    let scope = hosted_scope();
    let mut queue = SharedExceptionQueue::new();
    let mut first_subject = None;
    for index in 0..55u64 {
        let bytes = format!("unique refusal report {index}").into_bytes();
        let input = report_submission(
            bytes,
            format!("report-run-{index}").as_bytes(),
            &report_target(),
            report_policy(),
            500 + index,
        );
        let subject = new_subject(
            queue
                .ingest_refusal_report(&scope, &input)
                .expect("report ingests"),
        );
        if index == 0 {
            first_subject = Some(subject);
        }
    }
    assert_eq!(queue.subject_count(), 55);
    let first_page = queue.list(&scope, &QueueFilter::default());
    assert_eq!(first_page.len(), MAX_REVIEW_INVENTORY_PAGE);
    let second_page = queue.list(
        &scope,
        &QueueFilter {
            offset: MAX_REVIEW_INVENTORY_PAGE,
            ..QueueFilter::default()
        },
    );
    assert_eq!(second_page.len(), 5);
    assert!(first_page
        .windows(2)
        .all(|pair| pair[0].first_received_ms < pair[1].first_received_ms));

    let subject = first_subject.expect("first report subject");
    queue
        .claim(&scope, subject, b"reviewer-a1", 0, 600)
        .expect("claim");
    for index in 0..255u64 {
        let error = queue
            .mark_reviewed(
                &scope,
                subject,
                b"reviewer-a1",
                0,
                601 + index,
                b"stale update",
            )
            .expect_err("every stale update conflicts");
        assert_eq!(error.code(), "host-conflict");
    }
    let full = queue.get(&scope, subject).expect("full audit subject");
    assert_eq!(full.audit.len(), 256);
    assert_eq!(full.summary.revision, 1);
    let overflow = queue
        .mark_reviewed(&scope, subject, b"reviewer-a1", 0, 900, b"overflow")
        .expect_err("audit capacity fails closed");
    assert_eq!(overflow.code(), "ERR_HOSTED_REVIEW_EVENT_CAPACITY");
    assert_eq!(
        queue.get(&scope, subject).expect("unchanged").audit.len(),
        256
    );
}

#[test]
fn m6_review_refuses_forged_zeroed_expired_proof_and_preserves_active_proof() {
    let scope = hosted_scope();
    let mut queue = new_queue(&scope);
    let baseline_id = ingest_accepted(&mut queue, &scope);

    let forged = forge_zeroed_expired_proof(positive_proof());
    let err = queue
        .ingest_proof(
            &scope,
            &proof_input(&forged, "forged-zeroed-attempt", 10_000_000),
        )
        .expect_err("forged zeroed proof must be refused");
    assert!(
        matches!(err, HostedReviewError::ProofRefused(_)),
        "expected ProofRefused, got {err:?}"
    );

    let baseline = queue
        .get(&scope, baseline_id)
        .expect("baseline still exists");
    assert_ne!(baseline.summary.review_state, ReviewState::Superseded);
    assert!(
        baseline.summary.superseded_by.is_none(),
        "forged proof must never supersede an active verified proof"
    );
}

#[test]
fn m6_review_refuses_validly_signed_expired_proof_with_acw_expired_and_preserves_active_proof() {
    let scope = hosted_scope();
    let mut queue = new_queue(&scope);
    let baseline_id = ingest_accepted(&mut queue, &scope);

    let replacement = replacement_proof();
    let expired_time = signed_fixture().expiry + 1;
    let err = queue
        .ingest_proof(
            &scope,
            &proof_input(&replacement, "expired-replacement-attempt", expired_time),
        )
        .expect_err("expired validly signed proof must be refused");
    assert!(
        matches!(
            err,
            HostedReviewError::ProofRefused(ref refusal)
                if refusal.code == RefusalCode::AcwExpired
        ),
        "expected ProofRefused(AcwExpired), got {err:?}"
    );

    let baseline = queue
        .get(&scope, baseline_id)
        .expect("baseline still exists");
    assert_ne!(baseline.summary.review_state, ReviewState::Superseded);
    assert!(
        baseline.summary.superseded_by.is_none(),
        "expired proof must never supersede an active verified proof"
    );
}

#[test]
fn m6_review_never_downgrades_invalid_signature_on_incomplete_witness_to_incomplete_evidence() {
    let scope = hosted_scope();
    let mut queue = new_queue(&scope);
    let mut envelope = decode(&incomplete_witness_proof()).expect("incomplete proof decodes");
    let auth = envelope
        .records
        .iter_mut()
        .find(|r| r.kind == RecordKind::Authorization)
        .expect("authorization record");
    for field in &mut auth.fields {
        if field.id == 12 {
            field.value = PccValue::Bytes(vec![0u8; 64]);
        }
    }
    let digest = authorization_digest(auth).expect("recomputed authorization digest");
    for field in &mut auth.fields {
        if field.id == 16 {
            field.value = PccValue::Bytes(digest.to_vec());
        }
    }
    let tampered = encode(&envelope).expect("tampered incomplete proof encodes");

    let err = queue
        .ingest_proof(
            &scope,
            &proof_input(&tampered, "tampered-incomplete-attempt", 150),
        )
        .expect_err("invalid signature must refuse even when witness evidence is incomplete");
    assert!(
        matches!(err, HostedReviewError::ProofRefused(_)),
        "invalid signature must never downgrade to IncompleteEvidence, got {err:?}"
    );
    assert_eq!(queue.subject_count(), 0);
}
