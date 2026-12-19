//! M6-2.3 selected proof-set retention, export, expiry and restore scenarios.
//!
//! Every timestamp below is fixture-only synthetic service time. Tests jump the
//! explicit logical clock; they never sleep or consult the host wall clock.

use std::collections::BTreeSet;

use crate::common::m6_signed_proof::{
    forge_zeroed_expired_proof, signed_agent_proof_for_scope, SignedM6Proof, POSITIVE_PROOF,
};
use pqvcs_server_core::change_proof::{decode, evaluate, sha384, ProofVerdict, RecordKind};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_archive::{
    decode_export_package, preview_proof_set, ArchiveObjectInput, ArchiveObjectKind,
    ArchiveReceipt, HostedArchiveError, HostedArchiveService, HostedArchiveStore, ProofSetInput,
    EXPORT_PACKAGE_TAG, MAX_ARCHIVE_OBJECTS_PER_PROOF, MAX_ARCHIVE_REQUEST_BYTES,
};
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_server_core::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_sim::{SimArchiveOperation, SimArchiveStore};

const ADMIN_A: [u8; 16] = [10; 16];
const CLIENT_A1: [u8; 16] = [11; 16];
const CLIENT_A2: [u8; 16] = [12; 16];
const CLIENT_B1: [u8; 16] = [21; 16];

// Fixture-only service-clock values. They are synthetic logical milliseconds,
// never wall-clock waits and never proof evidence inputs.
const FIXTURE_RETENTION_MS: u64 = 1_209_600_000; // fourteen days in the fixture contract
const FIXTURE_CANCELLATION_EXPORT_MS: u64 = 300_000;
const SVC_T6_ARCHIVE_INTAKE_MS: u64 = 10_000;
const SVC_T7_CANCEL_MS: u64 = 20_000;
const SVC_DELETE_AFTER_EXPIRY_MS: u64 = 60_000;

fn digest(fill: u8) -> [u8; 48] {
    [fill; 48]
}

fn proof_scope(team_id: [u8; 16]) -> HostedScope {
    let envelope = decode(POSITIVE_PROOF).expect("positive fixture decodes");
    let header = envelope.record(RecordKind::Header).expect("header");
    let repository = envelope.record(RecordKind::Repository).expect("repository");
    let publication = envelope
        .record(RecordKind::Publication)
        .expect("publication");
    HostedScope::new(
        team_id,
        HostedRepositoryIdentity::new(
            repository
                .bytes(2)
                .expect("repository id")
                .try_into()
                .expect("repository id width"),
            header.uint(4).expect("format"),
            header.bytes(5).expect("hash algorithm").to_vec(),
            header.bytes(6).expect("signature profile").to_vec(),
        )
        .expect("repository identity"),
        repository
            .bytes(3)
            .expect("journal")
            .try_into()
            .expect("journal width"),
        repository
            .bytes(4)
            .expect("target log")
            .try_into()
            .expect("target log width"),
        publication.bytes(2).expect("publication target").to_vec(),
    )
    .expect("hosted scope")
}

fn flip_id(mut id: [u8; 16]) -> [u8; 16] {
    id[0] ^= 0x80;
    id
}

fn alpha_scope() -> HostedScope {
    proof_scope([1; 16])
}

fn beta_scope() -> HostedScope {
    let mut scope = proof_scope([3; 16]);
    scope.repository.repository_id = flip_id(scope.repository.repository_id);
    scope.authority_journal_id = flip_id(scope.authority_journal_id);
    scope.target_log_id = flip_id(scope.target_log_id);
    scope.target = b"refs/heads/beta".to_vec();
    scope
}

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
            EvidenceClass::AcwEvidence,
            EvidenceClass::WitnessEvidence,
            EvidenceClass::DependencyObjects,
            EvidenceClass::RefusalReports,
            EvidenceClass::ReviewEvents,
            EvidenceClass::ServiceAuditMetadata,
        ]),
        RetentionTerms {
            retention_ms: FIXTURE_RETENTION_MS,
            cancellation_export_ms: FIXTURE_CANCELLATION_EXPORT_MS,
        },
        digest(42),
    )
    .unwrap()
}

fn request(text: &str) -> HostedRequestId {
    HostedRequestId::new(text.as_bytes().to_vec()).unwrap()
}

fn client_grants() -> BTreeSet<HostedGrant> {
    BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::EvidenceWriter,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
    ])
}

fn admin_grants() -> BTreeSet<HostedGrant> {
    BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::RetentionAdministrator,
        HostedGrant::AuditReader,
    ])
}

struct Fixture {
    scopes: HostedScopeService,
    alpha: HostedScope,
    beta: HostedScope,
    admin_a: HostedCaller,
    a1: HostedCaller,
    b1: HostedCaller,
    signed: SignedM6Proof,
}

impl Fixture {
    fn proof_id(&self) -> [u8; 48] {
        sha384(&self.signed.proof_bytes)
    }

    fn proof_input(&self, extra_objects: Vec<ArchiveObjectInput>) -> ProofSetInput {
        let mut objects = self.signed.closure_objects.clone();
        objects.extend(extra_objects);
        objects.sort_by(|a, b| a.name.cmp(&b.name));
        ProofSetInput {
            scope: self.alpha.clone(),
            target: self.alpha.target.clone(),
            proof_name: "objects/positive.ocp".to_owned(),
            proof_bytes: self.signed.proof_bytes.clone(),
            objects,
            evaluation_time_ms: None,
            object_roots: Vec::new(),
        }
    }

    fn proof_input_raw_objects(&self, objects: Vec<ArchiveObjectInput>) -> ProofSetInput {
        ProofSetInput {
            scope: self.alpha.clone(),
            target: self.alpha.target.clone(),
            proof_name: "objects/positive.ocp".to_owned(),
            proof_bytes: self.signed.proof_bytes.clone(),
            objects,
            evaluation_time_ms: None,
            object_roots: Vec::new(),
        }
    }
}

fn m6_fixture() -> Fixture {
    let alpha = alpha_scope();
    let beta = beta_scope();
    let signed = signed_agent_proof_for_scope(&alpha, 1_000, FIXTURE_RETENTION_MS + 10_000_000);
    let mut scopes = HostedScopeService::new();
    for (scope, request_id, admin, clients) in [
        (&alpha, "alpha-enroll", ADMIN_A, [CLIENT_A1, CLIENT_A2]),
        (&beta, "beta-enroll", [20; 16], [CLIENT_B1, [22; 16]]),
    ] {
        let initial = vec![
            (admin, admin_grants()),
            (clients[0], client_grants()),
            (clients[1], client_grants()),
        ];
        assert!(matches!(
            scopes
                .enroll(&request(request_id), preview(scope), initial)
                .unwrap(),
            HostOutcome::Accepted(_)
        ));
    }
    scopes
        .set_proof_trust_anchors(&alpha, signed.trust_anchors.clone())
        .unwrap();
    Fixture {
        admin_a: HostedCaller::enrolled(alpha.team_id, ADMIN_A),
        a1: HostedCaller::enrolled(alpha.team_id, CLIENT_A1),
        b1: HostedCaller::enrolled(beta.team_id, CLIENT_B1),
        alpha,
        beta,
        scopes,
        signed,
    }
}

fn dependency(name: &str, bytes: Vec<u8>) -> ArchiveObjectInput {
    ArchiveObjectInput {
        name: name.to_owned(),
        kind: ArchiveObjectKind::Dependency,
        class: EvidenceClass::DependencyObjects,
        object_id: sha384(&bytes),
        bytes,
        in_declared_closure: true,
    }
}

fn archive_receipt(
    archive: &mut HostedArchiveService,
    fixture: &Fixture,
    store: &mut SimArchiveStore,
    request_id: &str,
    input: &ProofSetInput,
    now_ms: u64,
) -> ArchiveReceipt {
    match archive
        .retain_proof_set(
            fixture.a1,
            &request(request_id),
            input,
            now_ms,
            &fixture.scopes,
            store,
        )
        .unwrap()
    {
        HostOutcome::Accepted(receipt) => receipt,
        other => panic!("expected archive acceptance, got {other:?}"),
    }
}

fn pending_parent_sync_archive(
    fixture: &Fixture,
    request_id: &str,
) -> (HostedArchiveService, SimArchiveStore, ProofSetInput) {
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    store.inject_failure(SimArchiveOperation::SyncParent, StorageFailure::Corrupted);
    let input = fixture.proof_input(Vec::new());
    let outcome = archive
        .retain_proof_set(
            fixture.a1,
            &request(request_id),
            &input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::Indeterminate));
    (archive, store, input)
}

fn exported_proof_bytes(artifact: &pqvcs_server_core::hosted_archive::ExportArtifact) -> Vec<u8> {
    let decoded = decode_export_package(&artifact.bytes).unwrap();
    decoded
        .proof_sets
        .first()
        .unwrap()
        .objects
        .iter()
        .find(|object| object.kind == ArchiveObjectKind::Proof)
        .unwrap()
        .bytes
        .clone()
}

#[test]
fn m6_archive_positive_stage_verify_reread_export_and_local_verify() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let input = fixture.proof_input(Vec::new());
    let disclosed = preview_proof_set(&input).unwrap();
    assert_eq!(
        disclosed.items.len(),
        1 + fixture.signed.closure_objects.len()
    );
    assert!(disclosed
        .items
        .iter()
        .any(|item| item.class == EvidenceClass::AcceptedProofBytes));
    assert!(disclosed.items.iter().all(|item| item.in_declared_closure));

    let receipt = archive_receipt(
        &mut archive,
        &fixture,
        &mut store,
        "archive-1",
        &input,
        SVC_T6_ARCHIVE_INTAKE_MS,
    );
    let counts = store.counts();
    assert_eq!(counts.stage, 1);
    assert_eq!(counts.sync_staged, 1);
    assert_eq!(counts.read_staged, 1);
    assert_eq!(counts.publish, 1);
    assert_eq!(counts.sync_parent, 1);
    assert_eq!(counts.read_published, 1);
    assert!(store.is_published(&fixture.alpha, receipt.proof_id));
    assert_eq!(
        receipt.expires_at_ms,
        SVC_T6_ARCHIVE_INTAKE_MS + FIXTURE_RETENTION_MS
    );
    assert!(archive
        .archived_package_len(&fixture.alpha, receipt.proof_id)
        .is_some());

    let read = archive.read_proof_set(
        fixture.a1,
        &fixture.alpha,
        receipt.proof_id,
        SVC_T6_ARCHIVE_INTAKE_MS,
        &fixture.scopes,
    );
    let HostOutcome::Accepted(retained) = read else {
        panic!("expected retained proof read, got {read:?}");
    };
    assert_eq!(retained.target, fixture.alpha.target);
    assert!(retained
        .objects
        .iter()
        .any(|object| object.bytes == fixture.signed.proof_bytes));

    let selected = BTreeSet::from([receipt.proof_id]);
    let created = archive
        .create_export(
            fixture.a1,
            &request("export-1"),
            &fixture.alpha,
            &selected,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(artifact) = created else {
        panic!("expected export acceptance, got {created:?}");
    };
    let retry = archive
        .create_export(
            fixture.a1,
            &request("export-1"),
            &fixture.alpha,
            &selected,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(retry, HostOutcome::InertRetry(_)));
    let download = archive.download_export(
        fixture.a1,
        &fixture.alpha,
        &request("export-1"),
        SVC_T6_ARCHIVE_INTAKE_MS,
        &fixture.scopes,
    );
    assert!(matches!(download, HostOutcome::InertRetry(_)));
    assert_eq!(archive.mutation_count(&fixture.alpha), 2);

    let decoded = decode_export_package(&artifact.bytes).unwrap();
    assert_eq!(decoded.export_revision, artifact.receipt.export_revision);
    assert_eq!(decoded.proof_ids, vec![receipt.proof_id]);
    assert_eq!(decoded.proof_sets[0].target, fixture.alpha.target);
    assert_eq!(decoded.proof_sets[0].object_roots, Vec::<String>::new());
    assert!(matches!(
        evaluate(&exported_proof_bytes(&artifact)),
        ProofVerdict::Accepted(_)
    ));
}

#[test]
fn m6_archive_negative_scope_closure_digest_proof_and_budget_fail_closed() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let input = fixture.proof_input(Vec::new());

    let cross_team = archive
        .retain_proof_set(
            fixture.b1,
            &request("cross-team"),
            &input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(cross_team, HostOutcome::DenyScope));
    assert_eq!(store.counts().stage, 0);

    let mut unselected = fixture.proof_input_raw_objects(vec![dependency(
        "objects/z-unselected.bin",
        b"not selected".to_vec(),
    )]);
    // The caller claims this extra object is selected; the parsed proof bundle
    // remains authoritative and rejects it before storage is touched.
    unselected.objects[0].in_declared_closure = true;
    let error = archive
        .retain_proof_set(
            fixture.a1,
            &request("unselected"),
            &unselected,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap_err();
    assert!(matches!(error, HostedArchiveError::MalformedInput(_)));
    assert_eq!(store.counts().stage, 0);

    let mut wrong_digest = fixture.proof_input_raw_objects(vec![dependency(
        "objects/z-wrong.bin",
        b"wrong digest".to_vec(),
    )]);
    wrong_digest.objects[0].object_id = [9; 48];
    let error = archive
        .retain_proof_set(
            fixture.a1,
            &request("wrong-digest"),
            &wrong_digest,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap_err();
    assert!(matches!(error, HostedArchiveError::MalformedInput(_)));

    let mut refused = fixture.proof_input(Vec::new());
    let last = refused.proof_bytes.len() - 1;
    refused.proof_bytes[last] ^= 1;
    let error = archive
        .retain_proof_set(
            fixture.a1,
            &request("refused-proof"),
            &refused,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap_err();
    assert!(matches!(error, HostedArchiveError::ProofRefused(_)));
    assert_eq!(store.counts().stage, 0);

    let retained = archive_receipt(
        &mut archive,
        &fixture,
        &mut store,
        "archive-access-matrix",
        &input,
        SVC_T6_ARCHIVE_INTAKE_MS,
    );
    assert!(matches!(
        archive.read_proof_set(
            fixture.admin_a,
            &fixture.alpha,
            retained.proof_id,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
        ),
        HostOutcome::DenyScope
    ));
    let too_many_exports = (0_u8..33).map(|fill| [fill; 48]).collect::<BTreeSet<_>>();
    let error = archive
        .create_export(
            fixture.a1,
            &request("export-too-many"),
            &fixture.alpha,
            &too_many_exports,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
        )
        .unwrap_err();
    assert_eq!(
        error,
        HostedArchiveError::ResourceLimit("selected proofs per export")
    );

    let boundary_fixture = m6_fixture();
    let mut boundary_archive = HostedArchiveService::new();
    let mut boundary_store = SimArchiveStore::new();
    let deps = (0..(MAX_ARCHIVE_OBJECTS_PER_PROOF - 1))
        .map(|index| {
            dependency(
                &format!("objects/d{index:03}.bin"),
                vec![(index % 251) as u8],
            )
        })
        .collect::<Vec<_>>();
    let exact_count = boundary_fixture.proof_input_raw_objects(deps);
    assert!(matches!(
        boundary_archive
            .retain_proof_set(
                boundary_fixture.a1,
                &request("object-count-exact"),
                &exact_count,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &boundary_fixture.scopes,
                &mut boundary_store,
            )
            .unwrap_err(),
        HostedArchiveError::MalformedInput("unselected closure object")
    ));

    let over_deps = (0..MAX_ARCHIVE_OBJECTS_PER_PROOF)
        .map(|index| {
            dependency(
                &format!("objects/d{index:03}.bin"),
                vec![(index % 251) as u8],
            )
        })
        .collect::<Vec<_>>();
    let over_count = boundary_fixture.proof_input_raw_objects(over_deps);
    let mut over_count_archive = HostedArchiveService::new();
    let mut over_count_store = SimArchiveStore::new();
    let error = over_count_archive
        .retain_proof_set(
            boundary_fixture.a1,
            &request("object-count-over"),
            &over_count,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &boundary_fixture.scopes,
            &mut over_count_store,
        )
        .unwrap_err();
    assert_eq!(
        error,
        HostedArchiveError::ResourceLimit("archive object count")
    );

    let filler_len = usize::try_from(MAX_ARCHIVE_REQUEST_BYTES)
        .unwrap()
        .checked_sub(boundary_fixture.signed.proof_bytes.len())
        .unwrap();
    let exact_bytes = boundary_fixture.proof_input_raw_objects(vec![dependency(
        "objects/z-filler.bin",
        vec![7; filler_len],
    )]);
    let mut byte_archive = HostedArchiveService::new();
    let mut byte_store = SimArchiveStore::new();
    assert!(matches!(
        byte_archive
            .retain_proof_set(
                boundary_fixture.a1,
                &request("bytes-exact"),
                &exact_bytes,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &boundary_fixture.scopes,
                &mut byte_store,
            )
            .unwrap_err(),
        HostedArchiveError::MalformedInput("unselected closure object")
    ));
    let over_bytes = boundary_fixture.proof_input_raw_objects(vec![dependency(
        "objects/z-filler.bin",
        vec![7; filler_len + 1],
    )]);
    let mut over_byte_archive = HostedArchiveService::new();
    let mut over_byte_store = SimArchiveStore::new();
    let error = over_byte_archive
        .retain_proof_set(
            boundary_fixture.a1,
            &request("bytes-over"),
            &over_bytes,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &boundary_fixture.scopes,
            &mut over_byte_store,
        )
        .unwrap_err();
    assert_eq!(
        error,
        HostedArchiveError::ResourceLimit("archive request bytes")
    );
}

#[test]
fn m6_archive_retry_conflicting_payload_and_no_replace_race_are_not_merged() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let input = fixture.proof_input(Vec::new());
    let _receipt = archive_receipt(
        &mut archive,
        &fixture,
        &mut store,
        "archive-race",
        &input,
        SVC_T6_ARCHIVE_INTAKE_MS,
    );
    let before = store.counts();
    let exact = archive
        .retain_proof_set(
            fixture.a1,
            &request("archive-race"),
            &input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(exact, HostOutcome::InertRetry(_)));
    assert_eq!(store.counts().stage, before.stage);

    let mut conflicting = input.clone();
    conflicting.proof_name = "objects/conflicting-positive.ocp".to_owned();
    let outcome = archive
        .retain_proof_set(
            fixture.a1,
            &request("archive-race"),
            &conflicting,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::Conflict));
    let stale_writer = archive
        .retain_proof_set(
            fixture.a1,
            &request("archive-race-2"),
            &conflicting,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(stale_writer, HostOutcome::Conflict));
    assert_eq!(archive.mutation_count(&fixture.alpha), 1);

    let race_fixture = m6_fixture();
    let mut race_archive = HostedArchiveService::new();
    let mut race_store = SimArchiveStore::new();
    let race_input = race_fixture.proof_input(Vec::new());
    assert!(race_store
        .publish_package_no_replace(&race_fixture.alpha, &race_fixture.proof_id(), b"winner")
        .unwrap());
    let outcome = race_archive
        .retain_proof_set(
            race_fixture.a1,
            &request("archive-no-replace"),
            &race_input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &race_fixture.scopes,
            &mut race_store,
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::Conflict));
    assert_eq!(race_archive.mutation_count(&race_fixture.alpha), 0);
    assert_eq!(
        race_store.published_bytes(&race_fixture.alpha, race_fixture.proof_id()),
        Some(&b"winner"[..])
    );
}

#[test]
fn m6_archive_pre_publish_retry_and_post_publish_reconcile_are_distinct() {
    let fixture = m6_fixture();
    let input = fixture.proof_input(Vec::new());

    let mut pre_archive = HostedArchiveService::new();
    let mut pre_store = SimArchiveStore::new();
    pre_store.inject_failure(SimArchiveOperation::Stage, StorageFailure::Timeout);
    let outcome = pre_archive
        .retain_proof_set(
            fixture.a1,
            &request("pre-publish"),
            &input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut pre_store,
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::Unavailable));
    assert_eq!(pre_archive.mutation_count(&fixture.alpha), 0);
    pre_store.clear_failure(SimArchiveOperation::Stage);
    assert!(matches!(
        pre_archive
            .retain_proof_set(
                fixture.a1,
                &request("pre-publish"),
                &input,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut pre_store,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));

    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    store.inject_failure(SimArchiveOperation::SyncParent, StorageFailure::Corrupted);
    let outcome = archive
        .retain_proof_set(
            fixture.a1,
            &request("post-publish"),
            &input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::Indeterminate));
    assert_eq!(store.counts().publish, 1);
    assert_eq!(store.counts().read_published, 0);
    assert_eq!(archive.mutation_count(&fixture.alpha), 0);

    let before_retry = store.counts();
    let retry = archive
        .retain_proof_set(
            fixture.a1,
            &request("post-publish"),
            &input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(retry, HostOutcome::Indeterminate));
    assert_eq!(store.counts().stage, before_retry.stage);
    assert_eq!(store.counts().publish, before_retry.publish);

    store.clear_failure(SimArchiveOperation::SyncParent);
    let proof_id = fixture.proof_id();
    let reconciled = archive
        .reconcile_archive(
            fixture.a1,
            &fixture.alpha,
            proof_id,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(reconciled, HostOutcome::Accepted(_)));
    assert_eq!(store.counts().sync_parent, 1);
    assert_eq!(store.counts().read_published, 1);
    let retry = archive
        .retain_proof_set(
            fixture.a1,
            &request("post-publish"),
            &input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(retry, HostOutcome::InertRetry(_)));
    assert_eq!(store.counts().stage, before_retry.stage);
}

#[test]
fn m6_archive_pending_same_bytes_new_request_id_is_not_inert_retry() {
    let fixture = m6_fixture();
    let (mut archive, mut store, input) =
        pending_parent_sync_archive(&fixture, "pending-original-request");
    let before = store.counts();

    let retry = archive
        .retain_proof_set(
            fixture.a1,
            &request("pending-different-request"),
            &input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();

    assert!(matches!(retry, HostOutcome::Indeterminate));
    assert_eq!(store.counts(), before);
}

#[test]
fn m6_archive_pending_new_request_id_inert_retries_after_reconcile() {
    let fixture = m6_fixture();
    let (mut archive, mut store, input) =
        pending_parent_sync_archive(&fixture, "pending-reconcile-original");
    store.clear_failure(SimArchiveOperation::SyncParent);
    let reconciled = archive
        .reconcile_archive(
            fixture.a1,
            &fixture.alpha,
            fixture.proof_id(),
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    let HostOutcome::Accepted(receipt) = reconciled else {
        panic!("expected reconciliation acceptance, got {reconciled:?}");
    };

    let retry = archive
        .retain_proof_set(
            fixture.a1,
            &request("pending-reconcile-different"),
            &input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();

    let HostOutcome::InertRetry(retried) = retry else {
        panic!("expected inert retry after reconciliation, got {retry:?}");
    };
    assert_eq!(retried, receipt);
}

#[test]
fn m6_archive_reconcile_parent_sync_failure_keeps_entry_pending() {
    let fixture = m6_fixture();
    let (mut archive, mut store, _) =
        pending_parent_sync_archive(&fixture, "pending-sync-still-failing");

    let outcome = archive
        .reconcile_archive(
            fixture.a1,
            &fixture.alpha,
            fixture.proof_id(),
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();

    assert!(matches!(outcome, HostOutcome::Indeterminate));
    assert_eq!(archive.mutation_count(&fixture.alpha), 0);
    assert!(matches!(
        archive.read_proof_set(
            fixture.a1,
            &fixture.alpha,
            fixture.proof_id(),
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
        ),
        HostOutcome::Indeterminate
    ));
}

#[test]
fn m6_archive_reconcile_retries_parent_sync_before_acceptance() {
    let fixture = m6_fixture();
    let (mut archive, mut store, _) =
        pending_parent_sync_archive(&fixture, "pending-sync-recovery");
    store.clear_failure(SimArchiveOperation::SyncParent);
    let before = store.counts();

    let outcome = archive
        .reconcile_archive(
            fixture.a1,
            &fixture.alpha,
            fixture.proof_id(),
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();

    assert!(matches!(outcome, HostOutcome::Accepted(_)));
    assert_eq!(store.counts().sync_parent, before.sync_parent + 1);
    assert_eq!(store.counts().read_published, before.read_published + 1);
    assert_eq!(archive.mutation_count(&fixture.alpha), 1);
}

#[test]
fn m6_archive_reconcile_after_cancellation_cutoff_denies_without_reading_metadata() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    store.inject_failure(SimArchiveOperation::SyncParent, StorageFailure::Corrupted);
    let input = fixture.proof_input(Vec::new());
    assert!(matches!(
        archive
            .retain_proof_set(
                fixture.a1,
                &request("cutoff-pending"),
                &input,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut store,
            )
            .unwrap(),
        HostOutcome::Indeterminate
    ));
    store.clear_failure(SimArchiveOperation::SyncParent);
    let cancellation = archive
        .cancel_service(
            fixture.admin_a,
            &fixture.alpha,
            SVC_T7_CANCEL_MS,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancellation) = cancellation else {
        panic!("expected cancellation acceptance, got {cancellation:?}");
    };
    let reads_before = store.counts().read_published;
    let outcome = archive
        .reconcile_archive(
            fixture.a1,
            &fixture.alpha,
            fixture.proof_id(),
            cancellation.export_cutoff_ms + 1,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::DenyScope));
    assert_eq!(store.counts().read_published, reads_before);
}

#[test]
fn m6_archive_expired_existing_entry_retry_returns_retention_expired() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let input = fixture.proof_input(Vec::new());
    let receipt = archive_receipt(
        &mut archive,
        &fixture,
        &mut store,
        "archive-before-expiry-retry",
        &input,
        SVC_T6_ARCHIVE_INTAKE_MS,
    );
    let exact_retry = archive
        .retain_proof_set(
            fixture.a1,
            &request("archive-before-expiry-retry"),
            &input,
            receipt.expires_at_ms + 1,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(exact_retry, HostOutcome::RetentionExpired));
    let retry = archive
        .retain_proof_set(
            fixture.a1,
            &request("different-intake-after-expiry"),
            &input,
            receipt.expires_at_ms + 1,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(retry, HostOutcome::RetentionExpired));
}

#[test]
fn m6_archive_reconcile_stored_entry_after_expiry_returns_retention_expired() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let input = fixture.proof_input(Vec::new());
    let receipt = archive_receipt(
        &mut archive,
        &fixture,
        &mut store,
        "reconcile-stored-expiry",
        &input,
        SVC_T6_ARCHIVE_INTAKE_MS,
    );
    let reads_before = store.counts().read_published;

    let outcome = archive
        .reconcile_archive(
            fixture.a1,
            &fixture.alpha,
            receipt.proof_id,
            receipt.expires_at_ms + 1,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();

    assert!(matches!(outcome, HostOutcome::RetentionExpired));
    assert_eq!(store.counts().read_published, reads_before);
}

#[test]
fn m6_archive_rejects_case_insensitive_export_name_collisions() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let mut input = fixture.proof_input_raw_objects(vec![dependency(
        "objects/a.ocp",
        b"case collision".to_vec(),
    )]);
    input.proof_name = "objects/A.ocp".to_owned();
    let result = archive.retain_proof_set(
        fixture.a1,
        &request("case-collision"),
        &input,
        SVC_T6_ARCHIVE_INTAKE_MS,
        &fixture.scopes,
        &mut store,
    );
    assert!(matches!(
        result,
        Err(HostedArchiveError::MalformedInput("duplicate object name"))
    ));
    assert_eq!(store.counts().stage, 0);
}

#[test]
fn m6_archive_decode_export_rejects_case_only_collisions_across_proof_sets() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let receipt = archive_receipt(
        &mut archive,
        &fixture,
        &mut store,
        "multi-set-case-collision",
        &fixture.proof_input(Vec::new()),
        SVC_T6_ARCHIVE_INTAKE_MS,
    );
    let artifact = match archive
        .create_export(
            fixture.a1,
            &request("multi-set-case-collision-export"),
            &fixture.alpha,
            &BTreeSet::from([receipt.proof_id]),
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
        )
        .unwrap()
    {
        HostOutcome::Accepted(artifact) => artifact,
        other => panic!("expected export acceptance, got {other:?}"),
    };

    let count_offset = EXPORT_PACKAGE_TAG.len() + 8;
    assert_eq!(
        &artifact.bytes[count_offset..count_offset + 4],
        &[0, 0, 0, 1]
    );
    let set_offset = count_offset + 4;
    let mut second_set = artifact.bytes[set_offset..].to_vec();
    let original_name = b"objects/positive.ocp";
    let changed_name = b"objects/positive.ocP";
    let name_offset = second_set
        .windows(original_name.len())
        .position(|window| window == original_name)
        .expect("proof object name in encoded set");
    second_set[name_offset..name_offset + changed_name.len()].copy_from_slice(changed_name);

    let mut collision = artifact.bytes[..count_offset].to_vec();
    collision.extend_from_slice(&[0, 0, 0, 2]);
    collision.extend_from_slice(&artifact.bytes[set_offset..]);
    collision.extend_from_slice(&second_set);

    assert!(matches!(
        decode_export_package(&collision),
        Err(HostedArchiveError::MalformedInput("duplicate object name"))
    ));
}

#[test]
fn m6_archive_expiry_deletion_restore_and_tombstones_fail_closed() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let input = fixture.proof_input(Vec::new());
    let receipt = archive_receipt(
        &mut archive,
        &fixture,
        &mut store,
        "archive-expiry",
        &input,
        SVC_T6_ARCHIVE_INTAKE_MS,
    );
    let selected = BTreeSet::from([receipt.proof_id]);
    assert!(matches!(
        archive
            .create_export(
                fixture.a1,
                &request("export-expiry"),
                &fixture.alpha,
                &selected,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    let backup_service = archive.clone();
    let backup_store = store.clone();
    let expires = receipt.expires_at_ms;

    assert!(matches!(
        archive.read_proof_set(
            fixture.a1,
            &fixture.alpha,
            receipt.proof_id,
            expires,
            &fixture.scopes,
        ),
        HostOutcome::Accepted(_)
    ));
    let after_expiry = expires + 1;
    assert!(matches!(
        archive.read_proof_set(
            fixture.a1,
            &fixture.alpha,
            receipt.proof_id,
            after_expiry,
            &fixture.scopes,
        ),
        HostOutcome::RetentionExpired
    ));
    assert!(matches!(
        archive.download_export(
            fixture.a1,
            &fixture.alpha,
            &request("export-expiry"),
            after_expiry,
            &fixture.scopes,
        ),
        HostOutcome::RetentionExpired
    ));

    let report = archive
        .run_deletion_job(
            &fixture.alpha,
            after_expiry + SVC_DELETE_AFTER_EXPIRY_MS,
            &mut store,
        )
        .unwrap();
    assert_eq!(report.purged_proof_ids, vec![receipt.proof_id]);
    assert_eq!(report.purged_exports, 1);
    assert!(!store.is_published(&fixture.alpha, receipt.proof_id));
    assert!(archive
        .deletion_marker_times(&fixture.alpha, receipt.proof_id)
        .is_some());
    let retry_after_delete = archive
        .retain_proof_set(
            fixture.a1,
            &request("archive-expiry"),
            &input,
            after_expiry + SVC_DELETE_AFTER_EXPIRY_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(retry_after_delete, HostOutcome::RetentionExpired));

    let restore_now = after_expiry + SVC_DELETE_AFTER_EXPIRY_MS + 1;
    let report = archive
        .restore_from_snapshot(backup_service, restore_now)
        .unwrap();
    assert_eq!(report.restored_entries, 1);
    assert_eq!(report.expired_entries, 1);
    assert_eq!(report.deletion_markers_preserved, 1);
    store.restore_snapshot(backup_store);
    assert!(store.is_published(&fixture.alpha, receipt.proof_id));
    assert!(matches!(
        archive.read_proof_set(
            fixture.a1,
            &fixture.alpha,
            receipt.proof_id,
            restore_now,
            &fixture.scopes,
        ),
        HostOutcome::RetentionExpired
    ));
    assert!(matches!(
        archive
            .retain_proof_set(
                fixture.a1,
                &request("archive-expiry"),
                &input,
                restore_now,
                &fixture.scopes,
                &mut store,
            )
            .unwrap(),
        HostOutcome::RetentionExpired
    ));
    let second_delete = archive
        .run_deletion_job(&fixture.alpha, restore_now, &mut store)
        .unwrap();
    assert_eq!(second_delete.purged_proof_ids, vec![receipt.proof_id]);
    assert!(!store.is_published(&fixture.alpha, receipt.proof_id));
}

#[test]
fn m6_archive_cancellation_window_denies_hosted_access_but_not_offline_verify() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let input = fixture.proof_input(Vec::new());
    let receipt = archive_receipt(
        &mut archive,
        &fixture,
        &mut store,
        "archive-cancel",
        &input,
        SVC_T6_ARCHIVE_INTAKE_MS,
    );
    let selected = BTreeSet::from([receipt.proof_id]);
    let created_before_cancel = archive
        .create_export(
            fixture.a1,
            &request("export-cancel"),
            &fixture.alpha,
            &selected,
            SVC_T7_CANCEL_MS - 1,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(artifact) = created_before_cancel else {
        panic!("expected export before cancellation, got {created_before_cancel:?}");
    };

    let cancelled = archive
        .cancel_service(
            fixture.admin_a,
            &fixture.alpha,
            SVC_T7_CANCEL_MS,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancel_receipt) = cancelled else {
        panic!("expected cancellation acceptance, got {cancelled:?}");
    };
    let cutoff = cancel_receipt.export_cutoff_ms;
    assert_eq!(cutoff, SVC_T7_CANCEL_MS + FIXTURE_CANCELLATION_EXPORT_MS);

    let new_paid_write = archive
        .retain_proof_set(
            fixture.a1,
            &request("archive-after-cancel"),
            &input,
            SVC_T7_CANCEL_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(new_paid_write, HostOutcome::DenyScope));

    let queued_create = archive
        .create_export(
            fixture.a1,
            &request("export-queued-after-cancel"),
            &fixture.alpha,
            &selected,
            cutoff,
            &fixture.scopes,
        )
        .unwrap();
    assert!(
        matches!(queued_create, HostOutcome::DenyScope),
        "new export work after cancellation must be denied, got {queued_create:?}"
    );
    assert!(matches!(
        archive.download_export(
            fixture.a1,
            &fixture.alpha,
            &request("export-cancel"),
            cutoff,
            &fixture.scopes,
        ),
        HostOutcome::InertRetry(_)
    ));
    assert!(matches!(
        archive.download_export(
            fixture.a1,
            &fixture.alpha,
            &request("export-cancel"),
            cutoff + 1,
            &fixture.scopes,
        ),
        HostOutcome::DenyScope
    ));
    assert!(matches!(
        archive.read_proof_set(
            fixture.a1,
            &fixture.alpha,
            receipt.proof_id,
            cutoff + 1,
            &fixture.scopes,
        ),
        HostOutcome::DenyScope
    ));
    assert!(matches!(
        archive
            .cancel_service(fixture.admin_a, &fixture.alpha, cutoff + 1, &fixture.scopes,)
            .unwrap(),
        HostOutcome::InertRetry(_)
    ));
    assert!(matches!(
        evaluate(&exported_proof_bytes(&artifact)),
        ProofVerdict::Accepted(_)
    ));
}

#[test]
fn m6_archive_refuses_forged_zeroed_expired_proof_with_empty_objects_and_roots() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let forged_bytes = forge_zeroed_expired_proof(&fixture.signed.proof_bytes);
    let forged_input = ProofSetInput {
        scope: fixture.alpha.clone(),
        target: b"refs/strict/main".to_vec(),
        proof_name: "objects/forged.ocp".to_owned(),
        proof_bytes: forged_bytes,
        objects: Vec::new(),
        evaluation_time_ms: None,
        object_roots: Vec::new(),
    };

    let result = archive.retain_proof_set(
        fixture.a1,
        &request("forged-zeroed-proof"),
        &forged_input,
        10_000_000,
        &fixture.scopes,
        &mut store,
    );
    assert!(
        matches!(result, Err(HostedArchiveError::ProofRefused(_))),
        "forged proof with zeroed signatures and expired window must be refused, got {result:?}"
    );
    assert_eq!(store.counts().stage, 0);
}

#[test]
fn m6_archive_rejects_missing_closure_objects_even_when_object_roots_is_empty() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();

    // Validly signed proof with empty objects and empty object_roots must fail as ProofIncomplete.
    let empty_closure = fixture.proof_input_raw_objects(Vec::new());
    let err = archive
        .retain_proof_set(
            fixture.a1,
            &request("missing-all-closure"),
            &empty_closure,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap_err();
    assert_eq!(err, HostedArchiveError::ProofIncomplete);
    assert_eq!(store.counts().stage, 0);

    // Validly signed proof missing one dependency object must also fail as ProofIncomplete.
    let partial_closure =
        fixture.proof_input_raw_objects(fixture.signed.closure_objects[..2].to_vec());
    let err = archive
        .retain_proof_set(
            fixture.a1,
            &request("missing-one-closure"),
            &partial_closure,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap_err();
    assert_eq!(err, HostedArchiveError::ProofIncomplete);
    assert_eq!(store.counts().stage, 0);
}

#[test]
fn m6_archive_rejects_backdated_evaluation_time_and_scope_mismatch() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();

    // Backdated evaluation_time_ms < now_ms must be refused.
    let mut backdated = fixture.proof_input(Vec::new());
    backdated.evaluation_time_ms = Some(SVC_T6_ARCHIVE_INTAKE_MS - 1);
    let err = archive
        .retain_proof_set(
            fixture.a1,
            &request("backdated-eval-time"),
            &backdated,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap_err();
    assert!(matches!(err, HostedArchiveError::MalformedInput(_)));
    assert_eq!(store.counts().stage, 0);

    // Proof bound to beta repository submitted under alpha scope must be denied.
    let beta_signed =
        signed_agent_proof_for_scope(&fixture.beta, 1_000, FIXTURE_RETENTION_MS + 10_000_000);
    let mismatched = ProofSetInput {
        scope: fixture.alpha.clone(),
        target: fixture.alpha.target.clone(),
        proof_name: "objects/beta.ocp".to_owned(),
        proof_bytes: beta_signed.proof_bytes,
        objects: beta_signed.closure_objects,
        evaluation_time_ms: None,
        object_roots: Vec::new(),
    };
    let outcome = archive
        .retain_proof_set(
            fixture.a1,
            &request("mismatched-scope-proof"),
            &mismatched,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::DenyScope));
    assert_eq!(store.counts().stage, 0);
}
