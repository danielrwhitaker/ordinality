//! M6-2.3 selected proof-set retention, export, expiry and restore scenarios.
//!
//! Every timestamp below is fixture-only synthetic service time. Tests jump the
//! explicit logical clock; they never sleep or consult the host wall clock.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_hosted::hosted_archive::{
    decode_export_package, preview_proof_set, ArchiveObjectInput, ArchiveObjectKind,
    ArchiveReceipt, HostedArchiveError, HostedArchiveService, HostedArchiveStore, ProofSetInput,
    EXPORT_PACKAGE_TAG, MAX_ARCHIVE_OBJECTS_PER_PROOF, MAX_ARCHIVE_REQUEST_BYTES,
    MAX_OUTSTANDING_ARCHIVE_JOBS,
};
use pqvcs_server_hosted::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_proofs::change_proof::{
    decode, encode, evaluate, publication_digest, sha384, PccValue, ProofVerdict, RecordKind,
};
use pqvcs_server_sim::{SimArchiveOperation, SimArchiveStore};
use pqvcs_server_sim_test_support::m6_signed_proof::{
    forge_zeroed_expired_proof, signed_agent_proof_for_scope, SignedM6Proof, POSITIVE_PROOF,
};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};

const ADMIN_A: [u8; 16] = [10; 16];
const CLIENT_A1: [u8; 16] = [11; 16];
const CLIENT_A2: [u8; 16] = [12; 16];
const CLIENT_B1: [u8; 16] = [21; 16];

// Fixture-only service-clock values. They are synthetic logical milliseconds,
// never wall-clock waits and never proof evidence inputs.
pub(crate) const FIXTURE_RETENTION_MS: u64 = 1_209_600_000; // fourteen days in the fixture contract
pub(crate) const FIXTURE_CANCELLATION_EXPORT_MS: u64 = 300_000;
pub(crate) const SVC_T6_ARCHIVE_INTAKE_MS: u64 = 10_000;
const SVC_T7_CANCEL_MS: u64 = 20_000;
const SVC_DELETE_AFTER_EXPIRY_MS: u64 = 60_000;

pub(crate) fn digest(fill: u8) -> [u8; 48] {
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

fn alpha_scope() -> HostedScope {
    proof_scope([1; 16])
}

fn beta_scope() -> HostedScope {
    pqvcs_server_sim_test_support::hosted::beta_scope(POSITIVE_PROOF)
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

pub(crate) fn request(text: &str) -> HostedRequestId {
    HostedRequestId::new(text.as_bytes().to_vec()).unwrap()
}

pub(crate) fn client_grants() -> BTreeSet<HostedGrant> {
    BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::EvidenceWriter,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
    ])
}

use pqvcs_server_sim_test_support::hosted::admin_grants;

pub(crate) struct Fixture {
    pub(crate) scopes: HostedScopeService,
    pub(crate) alpha: HostedScope,
    beta: HostedScope,
    admin_a: HostedCaller,
    pub(crate) a1: HostedCaller,
    b1: HostedCaller,
    pub(crate) signed: &'static SignedM6Proof,
}

impl Fixture {
    pub(crate) fn proof_id(&self) -> [u8; 48] {
        sha384(&self.signed.proof_bytes)
    }

    pub(crate) fn proof_input(&self, extra_objects: Vec<ArchiveObjectInput>) -> ProofSetInput {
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

fn cached_signed_proof() -> &'static SignedM6Proof {
    static SIGNED: LazyLock<SignedM6Proof> = LazyLock::new(|| {
        let alpha = alpha_scope();
        signed_agent_proof_for_scope(&alpha, 1_000, FIXTURE_RETENTION_MS + 10_000_000)
    });
    &SIGNED
}

pub(crate) fn m6_fixture() -> Fixture {
    let alpha = alpha_scope();
    let beta = beta_scope();
    let signed = cached_signed_proof();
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

pub(crate) fn archive_receipt(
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

fn exported_proof_bytes(artifact: &pqvcs_server_hosted::hosted_archive::ExportArtifact) -> Vec<u8> {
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
        &mut store,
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
            &mut store,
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
            &mut store,
        )
        .unwrap();
    assert!(matches!(retry, HostOutcome::InertRetry(_)));
    let download = archive.download_export(
        fixture.a1,
        &fixture.alpha,
        &request("export-1"),
        SVC_T6_ARCHIVE_INTAKE_MS,
        &fixture.scopes,
        &mut store,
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
            &mut store,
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
            &mut store,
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
    let mut filler = Vec::with_capacity(filler_len + 1);
    filler.resize(filler_len, 7);
    let mut budget_input = boundary_fixture.proof_input_raw_objects(vec![ArchiveObjectInput {
        name: "objects/z-filler.bin".to_owned(),
        kind: ArchiveObjectKind::Dependency,
        class: EvidenceClass::DependencyObjects,
        object_id: [7; 48],
        bytes: filler,
        in_declared_closure: true,
    }]);
    let mut byte_archive = HostedArchiveService::new();
    let mut byte_store = SimArchiveStore::new();
    assert!(matches!(
        byte_archive
            .retain_proof_set(
                boundary_fixture.a1,
                &request("bytes-exact"),
                &budget_input,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &boundary_fixture.scopes,
                &mut byte_store,
            )
            .unwrap_err(),
        HostedArchiveError::MalformedInput("unselected closure object")
    ));
    budget_input.objects[0].bytes.push(7);
    let mut over_byte_archive = HostedArchiveService::new();
    let mut over_byte_store = SimArchiveStore::new();
    let error = over_byte_archive
        .retain_proof_set(
            boundary_fixture.a1,
            &request("bytes-over"),
            &budget_input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &boundary_fixture.scopes,
            &mut over_byte_store,
        )
        .unwrap_err();
    assert_eq!(
        error,
        HostedArchiveError::ResourceLimit("archive request bytes")
    );
    let reused_id_error = archive
        .retain_proof_set(
            fixture.a1,
            &request("archive-access-matrix"),
            &budget_input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap_err();
    assert_eq!(
        reused_id_error,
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
            &mut store,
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
            &mut store,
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
                &mut store,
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
            &mut store,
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
            &mut store,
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
            &mut store,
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
            &mut store,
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
            &mut store,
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
            &mut store,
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
            &mut store,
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
            &mut store,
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
            &mut store,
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

fn distinct_proof_bytes(base: &[u8], seed: u32) -> Vec<u8> {
    let mut envelope = decode(base).expect("signed fixture decodes");
    let publication = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Publication)
        .expect("publication record");
    let mut marker = [0x42u8; 32];
    marker[..4].copy_from_slice(&seed.to_be_bytes());
    for field in &mut publication.fields {
        if field.id == 4 {
            field.value = PccValue::Bytes(marker.to_vec());
        }
    }
    let digest = publication_digest(publication).expect("recomputed publication digest");
    for field in &mut publication.fields {
        if field.id == 14 {
            field.value = PccValue::Bytes(digest.to_vec());
        }
    }
    let provisional = encode(&envelope).expect("provisional fixture encodes");
    let transport_digest = decode(&provisional)
        .expect("provisional fixture decodes")
        .transport_digest;
    let result = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
        .expect("result record");
    for field in &mut result.fields {
        if field.id == 6 {
            field.value = PccValue::Bytes(transport_digest.to_vec());
        }
    }
    let bytes = encode(&envelope).expect("distinct fixture encodes");
    assert!(matches!(evaluate(&bytes), ProofVerdict::Accepted(_)));
    bytes
}

fn distinct_proof_input(base: &SignedM6Proof, scope: &HostedScope, seed: u32) -> ProofSetInput {
    let mut objects = base.closure_objects.clone();
    for object in &mut objects {
        let suffix = object.name.strip_prefix("objects/").unwrap_or(&object.name);
        object.name = format!("objects/seed-{seed}/{suffix}");
    }
    objects.sort_by(|left, right| left.name.cmp(&right.name));
    ProofSetInput {
        scope: scope.clone(),
        target: scope.target.clone(),
        proof_name: format!("objects/seed-{seed}/proof.ocp"),
        proof_bytes: distinct_proof_bytes(&base.proof_bytes, seed),
        objects,
        evaluation_time_ms: None,
        object_roots: Vec::new(),
    }
}

fn enroll_peer_proof_scope(
    scopes: &mut HostedScopeService,
    team_id: [u8; 16],
    request_id: &str,
    admin_id: [u8; 16],
    client_id: [u8; 16],
    trust_anchors: pqvcs_server_proofs::change_proof::ProofTrustAnchors,
) -> (HostedScope, HostedCaller) {
    let scope = proof_scope(team_id);
    let initial = vec![(admin_id, admin_grants()), (client_id, client_grants())];
    assert!(matches!(
        scopes
            .enroll(&request(request_id), preview(&scope), initial)
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    scopes
        .set_proof_trust_anchors(&scope, trust_anchors)
        .unwrap();
    let caller = HostedCaller::enrolled(scope.team_id, client_id);
    (scope, caller)
}

#[test]
fn m6_archive_pending_quota_enforced_per_scope_and_released_after_reconcile() {
    let mut fixture = m6_fixture();
    let (peer_scope, peer_caller) = enroll_peer_proof_scope(
        &mut fixture.scopes,
        [4; 16],
        "peer-enroll",
        [40; 16],
        [41; 16],
        fixture.signed.trust_anchors.clone(),
    );
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    store.inject_failure(SimArchiveOperation::SyncParent, StorageFailure::Corrupted);

    let mut inputs = Vec::new();
    for i in 0..MAX_OUTSTANDING_ARCHIVE_JOBS {
        let input = distinct_proof_input(fixture.signed, &fixture.alpha, i as u32 + 1);
        let outcome = archive
            .retain_proof_set(
                fixture.a1,
                &request(&format!("alpha-pending-{i}")),
                &input,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut store,
            )
            .unwrap();
        assert!(matches!(outcome, HostOutcome::Indeterminate));
        inputs.push(input);
    }

    let overflow_input = distinct_proof_input(fixture.signed, &fixture.alpha, 100);
    let overflow = archive
        .retain_proof_set(
            fixture.a1,
            &request("alpha-pending-overflow"),
            &overflow_input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap_err();
    assert_eq!(
        overflow,
        HostedArchiveError::ResourceLimit("outstanding archive jobs")
    );

    // Pending quota is scoped: a peer scope is unaffected by alpha reaching the limit.
    let peer_input = distinct_proof_input(fixture.signed, &peer_scope, 200);
    let peer_outcome = archive
        .retain_proof_set(
            peer_caller,
            &request("peer-pending-0"),
            &peer_input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(peer_outcome, HostOutcome::Indeterminate));

    // Reconcile one pending entry in alpha and verify quota is freed and intake promoted.
    store.clear_failure(SimArchiveOperation::SyncParent);
    let first_proof_id = sha384(&inputs[0].proof_bytes);
    let reconciled = archive
        .reconcile_archive(
            fixture.a1,
            &fixture.alpha,
            first_proof_id,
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
            &request("alpha-pending-0"),
            &inputs[0],
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert_eq!(retry, HostOutcome::InertRetry(receipt));

    // A new pending job is now permitted in alpha, and the next one hits the limit again.
    store.inject_failure(SimArchiveOperation::SyncParent, StorageFailure::Corrupted);
    let allowed = archive
        .retain_proof_set(
            fixture.a1,
            &request("alpha-pending-replacement"),
            &overflow_input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(allowed, HostOutcome::Indeterminate));

    let second_overflow = archive
        .retain_proof_set(
            fixture.a1,
            &request("alpha-pending-overflow-2"),
            &distinct_proof_input(fixture.signed, &fixture.alpha, 101),
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap_err();
    assert_eq!(
        second_overflow,
        HostedArchiveError::ResourceLimit("outstanding archive jobs")
    );
}

#[test]
fn m6_archive_expiry_deletion_of_pending_entries_releases_quota_and_leaves_tombstones() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    store.inject_failure(SimArchiveOperation::SyncParent, StorageFailure::Corrupted);

    let mut pending_inputs = Vec::new();
    let mut expected_ids = Vec::new();
    for i in 0..MAX_OUTSTANDING_ARCHIVE_JOBS {
        let input = distinct_proof_input(fixture.signed, &fixture.alpha, i as u32 + 10);
        expected_ids.push(sha384(&input.proof_bytes));
        let outcome = archive
            .retain_proof_set(
                fixture.a1,
                &request(&format!("pending-expiry-{i}")),
                &input,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut store,
            )
            .unwrap();
        assert!(matches!(outcome, HostOutcome::Indeterminate));
        pending_inputs.push(input);
    }
    expected_ids.sort();

    let blocked = archive
        .retain_proof_set(
            fixture.a1,
            &request("pending-expiry-blocked"),
            &distinct_proof_input(fixture.signed, &fixture.alpha, 99),
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap_err();
    assert_eq!(
        blocked,
        HostedArchiveError::ResourceLimit("outstanding archive jobs")
    );

    let after_expiry = SVC_T6_ARCHIVE_INTAKE_MS + FIXTURE_RETENTION_MS + 1;
    let report = archive
        .run_deletion_job(&fixture.alpha, after_expiry, &mut store)
        .unwrap();
    assert_eq!(report.purged_proof_ids, expected_ids);
    assert_eq!(report.purged_exports, 0);
    for proof_id in &expected_ids {
        assert!(!store.is_published(&fixture.alpha, *proof_id));
        assert!(archive
            .deletion_marker_times(&fixture.alpha, *proof_id)
            .is_some());
    }

    let retry_deleted = archive
        .retain_proof_set(
            fixture.a1,
            &request("pending-expiry-0"),
            &pending_inputs[0],
            after_expiry,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(retry_deleted, HostOutcome::RetentionExpired));

    // Pending quota was released when expired pending entries were deleted.
    store.clear_failure(SimArchiveOperation::SyncParent);
    let fresh_input = distinct_proof_input(fixture.signed, &fixture.alpha, 100);
    let fresh_outcome = archive
        .retain_proof_set(
            fixture.a1,
            &request("fresh-after-pending-expiry"),
            &fresh_input,
            after_expiry,
            &fixture.scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(fresh_outcome, HostOutcome::Accepted(_)));
}

#[test]
fn m6_archive_multi_scope_deletion_isolation_preserves_other_scopes() {
    let mut fixture = m6_fixture();
    let (peer_scope, peer_caller) = enroll_peer_proof_scope(
        &mut fixture.scopes,
        [4; 16],
        "peer-enroll",
        [40; 16],
        [41; 16],
        fixture.signed.trust_anchors.clone(),
    );
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();

    let alpha_input = distinct_proof_input(fixture.signed, &fixture.alpha, 1);
    let alpha_receipt = archive_receipt(
        &mut archive,
        &fixture,
        &mut store,
        "alpha-iso",
        &alpha_input,
        SVC_T6_ARCHIVE_INTAKE_MS,
    );
    assert!(matches!(
        archive
            .create_export(
                fixture.a1,
                &request("alpha-export"),
                &fixture.alpha,
                &BTreeSet::from([alpha_receipt.proof_id]),
                SVC_T6_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut store,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));

    let peer_input = distinct_proof_input(fixture.signed, &peer_scope, 2);
    let peer_receipt = match archive
        .retain_proof_set(
            peer_caller,
            &request("peer-iso"),
            &peer_input,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        )
        .unwrap()
    {
        HostOutcome::Accepted(receipt) => receipt,
        other => panic!("expected peer acceptance, got {other:?}"),
    };
    assert!(matches!(
        archive
            .create_export(
                peer_caller,
                &request("peer-export"),
                &peer_scope,
                &BTreeSet::from([peer_receipt.proof_id]),
                SVC_T6_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut store,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));

    store.inject_failure(SimArchiveOperation::SyncParent, StorageFailure::Corrupted);
    let peer_pending = distinct_proof_input(fixture.signed, &peer_scope, 3);
    let peer_pending_id = sha384(&peer_pending.proof_bytes);
    assert!(matches!(
        archive
            .retain_proof_set(
                peer_caller,
                &request("peer-pending"),
                &peer_pending,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut store,
            )
            .unwrap(),
        HostOutcome::Indeterminate
    ));
    store.clear_failure(SimArchiveOperation::SyncParent);

    let after_expiry = SVC_T6_ARCHIVE_INTAKE_MS + FIXTURE_RETENTION_MS + 1;
    let report = archive
        .run_deletion_job(&fixture.alpha, after_expiry, &mut store)
        .unwrap();
    assert_eq!(report.purged_proof_ids, vec![alpha_receipt.proof_id]);
    assert_eq!(report.purged_exports, 1);
    assert!(!store.is_published(&fixture.alpha, alpha_receipt.proof_id));
    assert!(archive
        .archived_package_len(&fixture.alpha, alpha_receipt.proof_id)
        .is_none());

    // Peer scope entries, exports, and pending state remain intact.
    assert!(store.is_published(&peer_scope, peer_receipt.proof_id));
    assert!(archive
        .archived_package_len(&peer_scope, peer_receipt.proof_id)
        .is_some());
    assert!(archive
        .deletion_marker_times(&peer_scope, peer_receipt.proof_id)
        .is_none());
    assert!(matches!(
        archive.read_proof_set(
            peer_caller,
            &peer_scope,
            peer_receipt.proof_id,
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        ),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        archive.download_export(
            peer_caller,
            &peer_scope,
            &request("peer-export"),
            SVC_T6_ARCHIVE_INTAKE_MS,
            &fixture.scopes,
            &mut store,
        ),
        HostOutcome::InertRetry(_)
    ));
    assert!(matches!(
        archive
            .reconcile_archive(
                peer_caller,
                &peer_scope,
                peer_pending_id,
                SVC_T6_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut store,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
}

#[test]
fn m6_archive_deletion_report_ordering_is_deterministic_and_purges_only_affected_exports() {
    let fixture = m6_fixture();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();

    let mut expiring_ids = Vec::new();
    for seed in [50_u32, 12, 99, 3, 77] {
        let input = distinct_proof_input(fixture.signed, &fixture.alpha, seed);
        let receipt = archive_receipt(
            &mut archive,
            &fixture,
            &mut store,
            &format!("expire-{seed}"),
            &input,
            SVC_T6_ARCHIVE_INTAKE_MS,
        );
        expiring_ids.push(receipt.proof_id);
    }
    let fresh_intake_ms = SVC_T6_ARCHIVE_INTAKE_MS + 10_000;
    let fresh_input = distinct_proof_input(fixture.signed, &fixture.alpha, 500);
    let fresh_receipt = archive_receipt(
        &mut archive,
        &fixture,
        &mut store,
        "fresh-500",
        &fresh_input,
        fresh_intake_ms,
    );

    assert!(matches!(
        archive
            .create_export(
                fixture.a1,
                &request("export-expired"),
                &fixture.alpha,
                &BTreeSet::from([expiring_ids[0], expiring_ids[2]]),
                SVC_T6_ARCHIVE_INTAKE_MS,
                &fixture.scopes,
                &mut store,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        archive
            .create_export(
                fixture.a1,
                &request("export-fresh"),
                &fixture.alpha,
                &BTreeSet::from([fresh_receipt.proof_id]),
                fresh_intake_ms,
                &fixture.scopes,
                &mut store,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));

    let delete_now = SVC_T6_ARCHIVE_INTAKE_MS + FIXTURE_RETENTION_MS + 1;
    let report = archive
        .run_deletion_job(&fixture.alpha, delete_now, &mut store)
        .unwrap();

    expiring_ids.sort();
    assert_eq!(report.purged_proof_ids, expiring_ids);
    assert_eq!(report.purged_exports, 1);

    assert!(matches!(
        archive.download_export(
            fixture.a1,
            &fixture.alpha,
            &request("export-expired"),
            delete_now,
            &fixture.scopes,
            &mut store,
        ),
        HostOutcome::Incomplete
    ));
    assert!(matches!(
        archive.download_export(
            fixture.a1,
            &fixture.alpha,
            &request("export-fresh"),
            delete_now,
            &fixture.scopes,
            &mut store,
        ),
        HostOutcome::InertRetry(_)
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
