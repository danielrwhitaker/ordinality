//! M6-1.1 hosted enrollment and tenant-isolation scenario checks.
//!
//! These tests instantiate the two-team fixture contract with controlled logical
//! identities. They test outcome ordering and scope checks in the sans-I/O
//! control-plane reducer; transport, availability and budget fault lanes remain
//! adapter responsibilities.

use std::collections::BTreeSet;

use pqvcs_server_hosted::hosted_scope::{
    ExportSelection, HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
    MutationReceipt, ScopedEvidence, ScopedPolicyRelease, ScopedReviewSubject,
};
use pqvcs_server_proofs::change_proof::canonical_policy_digest;
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedScope, LocalEnrollmentPin, RetentionTerms,
    TransferChoices, TransferKind,
};

const ADMIN_A: [u8; 16] = [10; 16];
const CLIENT_A1: [u8; 16] = [11; 16];
const CLIENT_A2: [u8; 16] = [12; 16];
const ADMIN_B: [u8; 16] = [20; 16];
const CLIENT_B1: [u8; 16] = [21; 16];
const CLIENT_B2: [u8; 16] = [22; 16];

fn digest(fill: u8) -> [u8; 48] {
    [fill; 48]
}

use pqvcs_server_sim_test_support::hosted::{admin_grants, scope};

fn preview(scope: &HostedScope) -> EnrollmentPreview {
    EnrollmentPreview::new(
        scope.clone(),
        digest(41),
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::PolicyPublisher,
            HostedGrant::WitnessSubmitter,
            HostedGrant::EvidenceWriter,
            HostedGrant::EvidenceReader,
            HostedGrant::Exporter,
            HostedGrant::Reviewer,
            HostedGrant::RetentionAdministrator,
            HostedGrant::AuditReader,
        ]),
        TransferChoices::none()
            .with(TransferKind::PolicyDistribution)
            .with(TransferKind::WitnessOperations)
            .with(TransferKind::EvidenceRetention)
            .with(TransferKind::ReviewSharing),
        BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::PolicyReleases,
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::WitnessEvidence,
            EvidenceClass::ReviewEvents,
            EvidenceClass::ServiceAuditMetadata,
        ]),
        RetentionTerms {
            retention_ms: 30_000,
            cancellation_export_ms: 5_000,
        },
        digest(42),
    )
    .unwrap()
}

fn request(text: &str) -> HostedRequestId {
    HostedRequestId::new(text.as_bytes().to_vec()).unwrap()
}

fn client_grants(publisher: bool) -> BTreeSet<HostedGrant> {
    let mut grants = BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::WitnessSubmitter,
        HostedGrant::EvidenceWriter,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
        HostedGrant::Reviewer,
    ]);
    if publisher {
        grants.insert(HostedGrant::PolicyPublisher);
    }
    grants
}

fn enroll(
    service: &mut HostedScopeService,
    scope: &HostedScope,
    request_id: &str,
    clients: [([u8; 16], bool); 2],
    admin: [u8; 16],
) {
    let initial = vec![
        (admin, admin_grants()),
        (clients[0].0, client_grants(clients[0].1)),
        (clients[1].0, client_grants(clients[1].1)),
    ];
    assert!(matches!(
        service
            .enroll(&request(request_id), preview(scope), initial)
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
}

struct Fixture {
    service: HostedScopeService,
    alpha: HostedScope,
    beta: HostedScope,
    admin_a: HostedCaller,
    a1: HostedCaller,
    a2: HostedCaller,
    admin_b: HostedCaller,
    b1: HostedCaller,
}

fn fixture() -> Fixture {
    let alpha = scope(1, 2);
    let beta = scope(3, 4);
    let mut service = HostedScopeService::new();
    enroll(
        &mut service,
        &alpha,
        "alpha-enroll",
        [(CLIENT_A1, true), (CLIENT_A2, false)],
        ADMIN_A,
    );
    enroll(
        &mut service,
        &beta,
        "beta-enroll",
        [(CLIENT_B1, true), (CLIENT_B2, false)],
        ADMIN_B,
    );
    Fixture {
        service,
        admin_a: HostedCaller::enrolled(alpha.team_id, ADMIN_A),
        a1: HostedCaller::enrolled(alpha.team_id, CLIENT_A1),
        a2: HostedCaller::enrolled(alpha.team_id, CLIENT_A2),
        admin_b: HostedCaller::enrolled(beta.team_id, ADMIN_B),
        b1: HostedCaller::enrolled(beta.team_id, CLIENT_B1),
        alpha,
        beta,
    }
}

fn policy(scope: &HostedScope, epoch: u64, fill: u8) -> ScopedPolicyRelease {
    let policy_bytes = vec![fill; 32];
    ScopedPolicyRelease {
        scope: scope.clone(),
        team_id: scope.team_id,
        repository: scope.repository.repository_id,
        branch_or_target: scope.target.clone(),
        policy_id: digest(40),
        epoch,
        version: epoch,
        digest: canonical_policy_digest(&policy_bytes),
        predecessor_policy_digest: (epoch != 0).then(|| digest(fill.wrapping_sub(1))),
        policy_bytes,
        signer_key_id: digest(41),
        bytes: vec![fill; 64],
    }
}

fn evidence(scope: &HostedScope, label: &str, fill: u8) -> ScopedEvidence {
    ScopedEvidence {
        scope: scope.clone(),
        class: EvidenceClass::AcceptedProofBytes,
        label: label.as_bytes().to_vec(),
        digest: digest(fill),
        bytes: vec![fill; 24],
    }
}

fn accepted_receipt(outcome: HostOutcome<MutationReceipt>) -> MutationReceipt {
    match outcome {
        HostOutcome::Accepted(receipt) => receipt,
        other => panic!("expected accepted mutation, got {}", other.token()),
    }
}

#[test]
fn m6_scope_enrollment_preview_pinning_and_idempotency() {
    let alpha = scope(1, 2);
    let alpha_preview = preview(&alpha);
    let mut service = HostedScopeService::new();

    let first_digest = HostedScopeService::preview_enrollment(&alpha_preview).unwrap();
    let second_digest = HostedScopeService::preview_enrollment(&alpha_preview).unwrap();
    assert_eq!(first_digest, alpha_preview.digest().unwrap());
    assert_eq!(first_digest, second_digest);
    assert_eq!(service.transfer_events(), 0);
    assert_eq!(service.mutation_count(&alpha), 0);
    assert!(!service.is_enrolled(&alpha));

    let initial = vec![
        (ADMIN_A, admin_grants()),
        (CLIENT_A1, client_grants(true)),
        (CLIENT_A2, client_grants(false)),
    ];
    let accepted = service
        .enroll(
            &request("alpha-enroll"),
            alpha_preview.clone(),
            initial.clone(),
        )
        .unwrap();
    let HostOutcome::Accepted(receipt) = accepted else {
        panic!("enrollment must be accepted");
    };
    assert_eq!(receipt.preview_digest, first_digest);
    assert_eq!(receipt.revision, 1);
    assert!(service.is_enrolled(&alpha));
    assert!(service.has_grant(&alpha, CLIENT_A1, HostedGrant::PolicyPublisher));
    assert!(!service.has_grant(&alpha, CLIENT_A2, HostedGrant::PolicyPublisher));
    assert!(!service.has_grant(&alpha, ADMIN_A, HostedGrant::PolicyPublisher));

    let count = service.mutation_count(&alpha);
    let retry = service
        .enroll(&request("alpha-enroll"), alpha_preview.clone(), initial)
        .unwrap();
    assert!(matches!(
        retry,
        HostOutcome::InertRetry(existing)
            if existing.preview_digest == first_digest && existing.revision == 1
    ));
    assert_eq!(service.mutation_count(&alpha), count);

    let mut altered_scope = alpha.clone();
    altered_scope.target_log_id = [99; 16];
    let altered = preview(&altered_scope);
    let conflict = service
        .enroll(
            &request("alpha-enroll"),
            altered,
            vec![(CLIENT_A2, alpha_preview.requested_grants.clone())],
        )
        .unwrap();
    assert_eq!(conflict, HostOutcome::Conflict);
    assert!(!service.has_grant(&alpha, CLIENT_A2, HostedGrant::PolicyPublisher));
    assert_eq!(service.mutation_count(&alpha), count);

    let mut different_request_scope = alpha.clone();
    different_request_scope.target_log_id = [98; 16];
    assert_eq!(
        service
            .enroll(
                &request("alpha-enroll-different-request"),
                preview(&different_request_scope),
                vec![(CLIENT_A2, alpha_preview.requested_grants.clone())],
            )
            .unwrap(),
        HostOutcome::Conflict
    );
    assert!(!service.has_grant(&alpha, CLIENT_A2, HostedGrant::PolicyPublisher));
    assert_eq!(service.mutation_count(&alpha), count);
}

#[test]
fn m6_scope_cross_team_reads_and_writes_are_denied_without_existence() {
    let mut fx = fixture();
    accepted_receipt(
        fx.service
            .publish_policy(
                fx.a1,
                &fx.alpha,
                &request("alpha-policy-1"),
                policy(&fx.alpha, 0, 50),
            )
            .unwrap(),
    );
    assert_eq!(
        fx.service.read_policy(fx.b1, &fx.alpha),
        HostOutcome::DenyScope
    );
    assert!(matches!(
        fx.service.read_policy(fx.a1, &fx.alpha),
        HostOutcome::Accepted(_)
    ));

    let alpha_item = evidence(&fx.alpha, "shared-proof", 70);
    accepted_receipt(
        fx.service
            .write_evidence(
                fx.a1,
                &fx.alpha,
                &request("alpha-evidence-1"),
                alpha_item.clone(),
            )
            .unwrap(),
    );
    assert_eq!(
        fx.service
            .write_evidence(
                fx.b1,
                &fx.alpha,
                &request("beta-cross-write"),
                evidence(&fx.beta, "shared-proof", 70),
            )
            .unwrap(),
        HostOutcome::DenyScope
    );

    let beta_count = fx.service.mutation_count(&fx.beta);
    assert_eq!(
        fx.service
            .write_evidence(fx.b1, &fx.beta, &request("beta-copy-alpha"), alpha_item,)
            .unwrap(),
        HostOutcome::DenyScope
    );
    assert_eq!(fx.service.mutation_count(&fx.beta), beta_count);
    assert!(matches!(
        fx.service
            .read_evidence(fx.b1, &fx.beta, b"shared-proof")
            .unwrap(),
        HostOutcome::Incomplete
    ));
    assert_eq!(
        fx.service
            .read_evidence(fx.b1, &fx.alpha, b"shared-proof")
            .unwrap(),
        HostOutcome::DenyScope
    );

    let HostOutcome::Accepted(beta_audit) = fx.service.read_audit(fx.admin_b, &fx.beta) else {
        panic!("beta admin must read beta audit");
    };
    assert!(
        beta_audit.is_empty(),
        "cross-team denial wrote beta audit metadata"
    );
}

#[test]
fn m6_scope_wrong_repository_ids_do_not_resolve_or_copy_across_repositories() {
    let alpha = scope(1, 2);
    let alpha_other = scope(1, 9);
    let mut service = HostedScopeService::new();
    enroll(
        &mut service,
        &alpha,
        "alpha-main-enroll",
        [(CLIENT_A1, true), (CLIENT_A2, false)],
        ADMIN_A,
    );
    enroll(
        &mut service,
        &alpha_other,
        "alpha-other-enroll",
        [(CLIENT_A1, true), (CLIENT_A2, false)],
        ADMIN_A,
    );
    let a1 = HostedCaller::enrolled(alpha.team_id, CLIENT_A1);
    accepted_receipt(
        service
            .write_evidence(
                a1,
                &alpha,
                &request("main-proof"),
                evidence(&alpha, "same-proof-id", 77),
            )
            .unwrap(),
    );

    assert!(matches!(
        service
            .read_evidence(a1, &alpha_other, b"same-proof-id")
            .unwrap(),
        HostOutcome::Incomplete
    ));
    let count = service.mutation_count(&alpha_other);
    assert_eq!(
        service
            .write_evidence(
                a1,
                &alpha_other,
                &request("wrong-repository-copy"),
                evidence(&alpha, "same-proof-id", 77),
            )
            .unwrap(),
        HostOutcome::DenyScope
    );
    assert_eq!(service.mutation_count(&alpha_other), count);
    assert!(matches!(
        service
            .read_evidence(a1, &alpha_other, b"same-proof-id")
            .unwrap(),
        HostOutcome::Incomplete
    ));
}

#[test]
fn m6_scope_exports_with_identical_labels_remain_team_scoped() {
    let mut fx = fixture();
    for (caller, scope, request_id, fill) in [
        (fx.a1, fx.alpha.clone(), "alpha-evidence", 80),
        (fx.b1, fx.beta.clone(), "beta-evidence", 90),
    ] {
        accepted_receipt(
            fx.service
                .write_evidence(
                    caller,
                    &scope,
                    &request(request_id),
                    evidence(&scope, "same-label", fill),
                )
                .unwrap(),
        );
    }

    let selection_alpha = ExportSelection {
        scope: fx.alpha.clone(),
        labels: BTreeSet::from([b"same-label".to_vec()]),
    };
    let beta_count = fx.service.mutation_count(&fx.beta);
    assert_eq!(
        fx.service
            .create_export(
                fx.b1,
                &fx.beta,
                &request("beta-cross-export"),
                selection_alpha.clone(),
            )
            .unwrap(),
        HostOutcome::DenyScope
    );
    assert_eq!(
        fx.service
            .create_export(
                fx.b1,
                &fx.alpha,
                &request("beta-cross-export-2"),
                selection_alpha,
            )
            .unwrap(),
        HostOutcome::DenyScope
    );
    assert_eq!(fx.service.mutation_count(&fx.beta), beta_count);

    let beta_selection = ExportSelection {
        scope: fx.beta.clone(),
        labels: BTreeSet::from([b"same-label".to_vec()]),
    };
    let receipt = accepted_receipt(
        fx.service
            .create_export(fx.b1, &fx.beta, &request("beta-export"), beta_selection)
            .unwrap(),
    );
    let job_id = receipt.object_id.unwrap();
    let HostOutcome::Accepted(artifact) = fx.service.download_export(fx.b1, &fx.beta, job_id)
    else {
        panic!("beta exporter must download beta artifact");
    };
    assert!(artifact.windows(24).any(|window| window == vec![90; 24]));
    assert!(!artifact.windows(24).any(|window| window == vec![80; 24]));
    assert_eq!(
        fx.service.download_export(fx.b1, &fx.alpha, job_id),
        HostOutcome::DenyScope
    );
}

#[test]
fn m6_scope_role_boundaries_and_mutation_retries() {
    let mut fx = fixture();
    let first = policy(&fx.alpha, 0, 100);
    accepted_receipt(
        fx.service
            .publish_policy(fx.a1, &fx.alpha, &request("policy-a1"), first.clone())
            .unwrap(),
    );

    for caller in [fx.admin_a, fx.a2] {
        let count = fx.service.mutation_count(&fx.alpha);
        assert_eq!(
            fx.service
                .publish_policy(
                    caller,
                    &fx.alpha,
                    &request("unauthorized-policy"),
                    policy(&fx.alpha, 2, 101),
                )
                .unwrap(),
            HostOutcome::DenyScope
        );
        assert_eq!(fx.service.mutation_count(&fx.alpha), count);
    }
    let HostOutcome::Accepted(active) = fx.service.read_policy(fx.a1, &fx.alpha) else {
        panic!("client must read active policy");
    };
    assert_eq!(active.digest, first.digest);

    let witness_count = fx.service.mutation_count(&fx.alpha);
    let accepted = accepted_receipt(
        fx.service
            .submit_witness_request(fx.a1, &fx.alpha, &request("witness-1"), b"witness request")
            .unwrap(),
    );
    let retry = fx
        .service
        .submit_witness_request(fx.a1, &fx.alpha, &request("witness-1"), b"witness request")
        .unwrap();
    assert!(matches!(
        retry,
        HostOutcome::InertRetry(receipt) if receipt == accepted
    ));
    assert_eq!(
        fx.service
            .submit_witness_request(fx.a1, &fx.alpha, &request("witness-1"), b"altered")
            .unwrap(),
        HostOutcome::Conflict
    );
    assert_eq!(
        fx.service.mutation_count(&fx.alpha),
        witness_count.saturating_add(1)
    );
}

#[test]
fn m6_scope_revoked_exporter_rechecks_retry_and_download() {
    let mut fx = fixture();
    accepted_receipt(
        fx.service
            .write_evidence(
                fx.a2,
                &fx.alpha,
                &request("a2-evidence"),
                evidence(&fx.alpha, "a2-proof", 120),
            )
            .unwrap(),
    );
    let selection = ExportSelection {
        scope: fx.alpha.clone(),
        labels: BTreeSet::from([b"a2-proof".to_vec()]),
    };
    let created = accepted_receipt(
        fx.service
            .create_export(fx.a2, &fx.alpha, &request("a2-export"), selection.clone())
            .unwrap(),
    );
    let job_id = created.object_id.unwrap();
    let exact_retry = fx
        .service
        .create_export(fx.a2, &fx.alpha, &request("a2-export"), selection)
        .unwrap();
    assert!(matches!(
        exact_retry,
        HostOutcome::InertRetry(receipt) if receipt == created
    ));
    assert!(matches!(
        fx.service.retry_export(fx.a2, &fx.alpha, job_id),
        HostOutcome::InertRetry(_)
    ));

    accepted_receipt(
        fx.service
            .revoke_grant(
                fx.admin_a,
                &fx.alpha,
                &request("revoke-a2-export"),
                CLIENT_A2,
                HostedGrant::Exporter,
            )
            .unwrap(),
    );
    assert_eq!(
        fx.service.retry_export(fx.a2, &fx.alpha, job_id),
        HostOutcome::DenyScope
    );
    assert_eq!(
        fx.service.download_export(fx.a2, &fx.alpha, job_id),
        HostOutcome::DenyScope
    );
    assert_eq!(
        fx.service.retry_export(fx.b1, &fx.alpha, job_id),
        HostOutcome::DenyScope
    );
}

#[test]
fn m6_scope_review_subjects_are_team_scoped() {
    let mut fx = fixture();
    let subject = ScopedReviewSubject {
        scope: fx.alpha.clone(),
        subject_id: [55; 16],
        digest: digest(55),
        bytes: b"alpha review projection".to_vec(),
    };
    fx.service.install_review_subject(subject.clone()).unwrap();
    assert_eq!(
        fx.service.read_review_subject(fx.a1, &fx.alpha, [55; 16]),
        HostOutcome::Accepted(subject)
    );
    assert_eq!(
        fx.service.read_review_subject(fx.b1, &fx.alpha, [55; 16]),
        HostOutcome::DenyScope
    );
    assert_eq!(
        fx.service
            .read_review_subject(fx.admin_a, &fx.alpha, [55; 16]),
        HostOutcome::DenyScope
    );
    assert!(matches!(
        fx.service.read_review_subject(fx.b1, &fx.beta, [55; 16]),
        HostOutcome::Incomplete
    ));
}

#[test]
fn m6_scope_unselected_transfer_choices_are_denied_despite_grants() {
    let alpha = scope(7, 8);
    let mut narrow = preview(&alpha);
    narrow.transfer_choices = TransferChoices::none().with(TransferKind::PolicyDistribution);
    narrow.selected_evidence = BTreeSet::from([
        EvidenceClass::EnrollmentMetadata,
        EvidenceClass::PolicyReleases,
    ]);
    let mut service = HostedScopeService::new();
    let a1 = HostedCaller::enrolled(alpha.team_id, CLIENT_A1);
    assert!(matches!(
        service
            .enroll(
                &request("narrow-enroll"),
                narrow,
                vec![(ADMIN_A, admin_grants()), (CLIENT_A1, client_grants(true)),],
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));

    accepted_receipt(
        service
            .publish_policy(
                a1,
                &alpha,
                &request("narrow-policy"),
                policy(&alpha, 0, 140),
            )
            .unwrap(),
    );
    let count = service.mutation_count(&alpha);
    assert_eq!(
        service
            .submit_witness_request(a1, &alpha, &request("narrow-witness"), b"witness")
            .unwrap(),
        HostOutcome::DenyScope
    );
    assert_eq!(
        service
            .write_evidence(
                a1,
                &alpha,
                &request("narrow-evidence"),
                evidence(&alpha, "not-selected", 141),
            )
            .unwrap(),
        HostOutcome::DenyScope
    );
    assert_eq!(
        service.read_review_subject(a1, &alpha, [77; 16]),
        HostOutcome::DenyScope
    );
    assert_eq!(service.mutation_count(&alpha), count);
}

#[test]
fn m6_scope_sync_disable_preserves_policy_pin_and_stops_client_transfers() {
    let mut fx = fixture();
    let preview = preview(&fx.alpha);
    let pin_digest = preview.digest().unwrap();
    let mut local = LocalEnrollmentPin::approve(preview, pin_digest).unwrap();
    let active_policy = pqvcs_wire::hosted_enrollment::HostedPolicyPin {
        policy_id: digest(40),
        epoch: 3,
        digest: digest(131),
    };
    local.activate_policy(active_policy).unwrap();
    local.record_sync_health(pqvcs_wire::hosted_enrollment::SyncHealth::Synced);
    local.disable_sync();

    assert_eq!(local.active_policy, Some(active_policy));
    assert_eq!(
        local.last_sync,
        pqvcs_wire::hosted_enrollment::SyncHealth::Synced
    );
    assert!(!local.transfer_permitted(TransferKind::EvidenceRetention));
    let transfers = fx.service.transfer_events();
    if local.transfer_permitted(TransferKind::EvidenceRetention) {
        let _ = fx.service.submit_witness_request(
            fx.a1,
            &fx.alpha,
            &request("must-not-transfer"),
            b"witness request",
        );
    }
    assert_eq!(fx.service.transfer_events(), transfers);

    local.enable_sync();
    assert!(local.transfer_permitted(TransferKind::EvidenceRetention));
    assert_eq!(local.active_policy, Some(active_policy));

    let unenrolled = HostedCaller::unenrolled([99; 16]);
    assert_eq!(
        fx.service.read_policy(unenrolled, &fx.alpha),
        HostOutcome::DenyScope
    );
}
