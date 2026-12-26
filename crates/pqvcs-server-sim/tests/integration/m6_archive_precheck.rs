//! Pre-validation regression tests for hosted archive proof-set intake.

use std::collections::BTreeSet;

use pqvcs_server_hosted::hosted_archive::{
    ArchiveObjectInput, ArchiveObjectKind, HostedArchiveError, HostedArchiveService,
    MAX_ARCHIVE_REQUEST_BYTES,
};
use pqvcs_server_hosted::hosted_scope::{HostOutcome, HostedScopeService};
use pqvcs_server_sim::SimArchiveStore;
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, RetentionTerms, TransferChoices, TransferKind,
};

use crate::m6_archive::{
    archive_receipt, client_grants, digest, m6_fixture, request, FIXTURE_CANCELLATION_EXPORT_MS,
    FIXTURE_RETENTION_MS, SVC_T6_ARCHIVE_INTAKE_MS,
};

#[test]
fn m6_archive_precheck_rejects_unselected_and_malformed_before_idempotency_while_preserving_conflict(
) {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let valid_input = fixture.proof_input(Vec::new());
    let _receipt = archive_receipt(
        &mut archive,
        &fixture,
        &mut store,
        "archive-precheck",
        &valid_input,
        SVC_T6_ARCHIVE_INTAKE_MS,
    );

    // Exact valid retry still returns InertRetry.
    let retry = archive
        .retain_proof_set(
            fixture.a1,
            &request("archive-precheck"),
            &valid_input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(retry, HostOutcome::InertRetry(_)));

    // Valid conflicting payload on the same request_id and on a fresh request_id
    // with the same proof_id still returns HostOutcome::Conflict.
    let mut conflicting = valid_input.clone();
    conflicting.proof_name = "objects/valid-conflict.ocp".to_owned();
    assert!(matches!(
        archive
            .retain_proof_set(
                fixture.a1,
                &request("archive-precheck"),
                &conflicting,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut store,
            )
            .unwrap(),
        HostOutcome::Conflict
    ));
    assert!(matches!(
        archive
            .retain_proof_set(
                fixture.a1,
                &request("archive-precheck-other-id"),
                &conflicting,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut store,
            )
            .unwrap(),
        HostOutcome::Conflict
    ));

    // Reusing the accepted request_id with an exact-budget 16 MiB unselected closure
    // object must fail closed with MalformedInput("unselected closure object") before
    // intake_input_digest and idempotency lookup (not HostOutcome::Conflict).
    let filler_len = usize::try_from(MAX_ARCHIVE_REQUEST_BYTES)
        .unwrap()
        .checked_sub(fixture.signed.proof_bytes.len())
        .unwrap();
    let mut unselected_16m = valid_input.clone();
    unselected_16m.objects = vec![ArchiveObjectInput {
        name: "objects/z-unselected-16m.bin".to_owned(),
        kind: ArchiveObjectKind::Dependency,
        class: EvidenceClass::DependencyObjects,
        object_id: [0x55; 48],
        bytes: vec![0x55; filler_len],
        in_declared_closure: true,
    }];
    let err = archive
        .retain_proof_set(
            fixture.a1,
            &request("archive-precheck"),
            &unselected_16m,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap_err();
    assert_eq!(
        err,
        HostedArchiveError::MalformedInput("unselected closure object")
    );

    // Duplicate proof object, invalid object name, and forbidden evidence class
    // must also fail closed before idempotency lookup.
    let mut dup_proof = valid_input.clone();
    dup_proof.objects.push(ArchiveObjectInput {
        name: "objects/z-dup-proof.ocp".to_owned(),
        kind: ArchiveObjectKind::Proof,
        class: EvidenceClass::AcceptedProofBytes,
        object_id: fixture.proof_id(),
        bytes: fixture.signed.proof_bytes.clone(),
        in_declared_closure: false,
    });
    assert_eq!(
        archive
            .retain_proof_set(
                fixture.a1,
                &request("archive-precheck"),
                &dup_proof,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut store,
            )
            .unwrap_err(),
        HostedArchiveError::MalformedInput("duplicate proof object")
    );

    let mut invalid_name = valid_input.clone();
    invalid_name.proof_name = "../escape.ocp".to_owned();
    assert_eq!(
        archive
            .retain_proof_set(
                fixture.a1,
                &request("archive-precheck"),
                &invalid_name,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut store,
            )
            .unwrap_err(),
        HostedArchiveError::MalformedInput("object name")
    );

    // Forbidden evidence class must also fail closed before idempotency lookup.
    let mut restricted_scopes = HostedScopeService::new();
    let restricted_preview = EnrollmentPreview::new(
        fixture.alpha.clone(),
        digest(99),
        client_grants(),
        TransferChoices::none().with(TransferKind::EvidenceRetention),
        BTreeSet::from([
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::DependencyObjects,
        ]),
        RetentionTerms {
            retention_ms: FIXTURE_RETENTION_MS,
            cancellation_export_ms: FIXTURE_CANCELLATION_EXPORT_MS,
        },
        digest(100),
    )
    .unwrap();
    assert!(matches!(
        restricted_scopes
            .enroll(
                &request("enroll-restricted-precheck"),
                restricted_preview,
                vec![(fixture.a1.principal_id, client_grants())],
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    restricted_scopes
        .set_proof_trust_anchors(&fixture.alpha, fixture.signed.trust_anchors.clone())
        .unwrap();
    let mut forbidden_class = valid_input.clone();
    forbidden_class.objects.push(ArchiveObjectInput {
        name: "objects/z-forbidden-class.bin".to_owned(),
        kind: ArchiveObjectKind::WitnessEvidence,
        class: EvidenceClass::WitnessEvidence,
        object_id: [0x66; 48],
        bytes: b"witness-bytes".to_vec(),
        in_declared_closure: false,
    });
    assert_eq!(
        archive
            .retain_proof_set(
                fixture.a1,
                &request("archive-precheck"),
                &forbidden_class,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &restricted_scopes,
                &mut store,
            )
            .unwrap_err(),
        HostedArchiveError::MalformedInput("object evidence disclosure")
    );
}
