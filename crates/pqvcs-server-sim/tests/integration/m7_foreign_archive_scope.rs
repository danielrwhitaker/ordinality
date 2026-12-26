//! M7-0.1 foreign-proof archive intake rejection tests.
//!
//! The positive proof fixture is treated as alpha evidence. Beta scopes and
//! independently mutated pins must therefore be denied before archive intake
//! creates retry, inventory, storage, audit or quota-visible effects.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use pqvcs_server_hosted::hosted_archive::{
    ArchiveObjectInput, ArchiveReceipt, HostedArchiveService, ProofSetInput,
};
use pqvcs_server_hosted::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_proofs::change_proof::{decode, sha384, RecordKind};
use pqvcs_server_sim::{SimArchiveCounts, SimArchiveStore};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};

use pqvcs_server_sim_test_support::m6_signed_proof::{
    scope_from_proof, signed_agent_proof_for_scope, SignedM6Proof, POSITIVE_PROOF,
};

const FIXTURE_RETENTION_MS: u64 = 1_209_600_000;

fn signed_proof() -> &'static SignedM6Proof {
    static PROOF: LazyLock<SignedM6Proof> = LazyLock::new(|| {
        let alpha = scope_from_proof([1; 16], POSITIVE_PROOF);
        signed_agent_proof_for_scope(&alpha, 1_000, FIXTURE_RETENTION_MS + 10_000_000)
    });
    &PROOF
}

fn positive_proof_bytes() -> &'static [u8] {
    &signed_proof().proof_bytes
}

fn closure_objects() -> Vec<ArchiveObjectInput> {
    signed_proof().closure_objects.clone()
}

const CLIENT_A1: [u8; 16] = [11; 16];
const CLIENT_B1: [u8; 16] = [21; 16];
const NOW_MS: u64 = 10_000;

fn digest(fill: u8) -> [u8; 48] {
    [fill; 48]
}

fn proof_scope(team_id: [u8; 16]) -> HostedScope {
    let envelope = decode(positive_proof_bytes()).expect("positive fixture decodes");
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

fn beta_scope() -> HostedScope {
    pqvcs_server_sim_test_support::hosted::beta_scope(
        pqvcs_server_sim_test_support::m6_signed_proof::POSITIVE_PROOF,
    )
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
            retention_ms: 1_209_600_000,
            cancellation_export_ms: 300_000,
        },
        digest(42),
    )
    .expect("enrollment preview")
}

fn request(text: &str) -> HostedRequestId {
    HostedRequestId::new(text.as_bytes().to_vec()).expect("request id")
}

fn enroll_scope(
    scopes: &mut HostedScopeService,
    scope: &HostedScope,
    request_id: &str,
    principal: [u8; 16],
) -> HostedCaller {
    let grants = BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::EvidenceWriter,
        HostedGrant::EvidenceReader,
    ]);
    assert!(matches!(
        scopes
            .enroll(
                &request(request_id),
                preview(scope),
                vec![(principal, grants)]
            )
            .expect("enrollment succeeds"),
        HostOutcome::Accepted(_)
    ));
    HostedCaller::enrolled(scope.team_id, principal)
}

fn service_with_scope(
    scope: &HostedScope,
    principal: [u8; 16],
) -> (HostedScopeService, HostedCaller) {
    let mut scopes = HostedScopeService::new();
    let caller = enroll_scope(&mut scopes, scope, "scope-enroll", principal);
    scopes
        .set_proof_trust_anchors(scope, signed_proof().trust_anchors.clone())
        .expect("enroll proof trust anchors");
    (scopes, caller)
}

fn proof_input(scope: &HostedScope) -> ProofSetInput {
    ProofSetInput {
        scope: scope.clone(),
        target: scope.target.clone(),
        proof_name: "objects/proof-a-1-copy.ocp".to_owned(),
        proof_bytes: positive_proof_bytes().to_vec(),
        objects: closure_objects(),
        object_roots: vec!["objects".to_owned()],
        evaluation_time_ms: None,
    }
}

fn assert_no_intake_effects(
    archive: &HostedArchiveService,
    store: &SimArchiveStore,
    scope: &HostedScope,
) {
    assert_eq!(store.counts(), SimArchiveCounts::default());
    assert_eq!(archive.mutation_count(scope), 0);
    assert!(archive.audit_operations().is_empty());
    assert!(archive
        .archived_package_len(scope, sha384(positive_proof_bytes()))
        .is_none());
}

#[test]
fn m7_foreign_archive_beta_copy_denies_before_intake_effects() {
    let beta = beta_scope();
    let (scopes, b1) = service_with_scope(&beta, CLIENT_B1);
    let input = proof_input(&beta);
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();

    let outcome = archive
        .retain_proof_set(
            b1,
            &request("hf-acc-02-beta-copy"),
            &input,
            NOW_MS,
            &scopes,
            &mut store,
        )
        .expect("foreign proof is a host outcome");

    assert_eq!(outcome.token(), "host-deny-scope");
    assert_no_intake_effects(&archive, &store, &beta);
    assert_eq!(
        archive.read_proof_set(
            b1,
            &beta,
            sha384(positive_proof_bytes()),
            NOW_MS,
            &scopes,
            &mut store
        ),
        HostOutcome::Incomplete
    );
}

#[test]
fn m7_foreign_archive_denial_is_repeated_instead_of_becoming_inert() {
    let beta = beta_scope();
    let (scopes, b1) = service_with_scope(&beta, CLIENT_B1);
    let input = proof_input(&beta);
    let request_id = request("foreign-retry");
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();

    for _ in 0..2 {
        let outcome = archive
            .retain_proof_set(b1, &request_id, &input, NOW_MS, &scopes, &mut store)
            .expect("foreign proof is a host outcome");
        assert_eq!(outcome.token(), "host-deny-scope");
    }
    assert_no_intake_effects(&archive, &store, &beta);
}

#[test]
fn m7_foreign_archive_each_scope_pin_mutation_denies_independently() {
    let base = proof_scope([1; 16]);
    let mut cases: Vec<(&'static str, HostedScope)> = Vec::new();

    let mut scope = base.clone();
    scope.repository.repository_id = flip_id(scope.repository.repository_id);
    cases.push(("repository id", scope));

    let mut scope = base.clone();
    scope.authority_journal_id = flip_id(scope.authority_journal_id);
    cases.push(("authority journal id", scope));

    let mut scope = base.clone();
    scope.target_log_id = flip_id(scope.target_log_id);
    cases.push(("target log id", scope));

    let mut scope = base.clone();
    scope.repository.format = scope.repository.format.saturating_add(1);
    cases.push(("repository format", scope));

    let mut scope = base.clone();
    scope.repository.hash_algorithm = b"sha512".to_vec();
    cases.push(("hash algorithm", scope));

    let mut scope = base.clone();
    scope.repository.signature_profile = b"pqvcs-profile-other".to_vec();
    cases.push(("signature profile", scope));

    let mut scope = base.clone();
    scope.target = b"refs/heads/other".to_vec();
    cases.push(("publication target", scope));

    for (name, scope) in cases {
        let (scopes, caller) = service_with_scope(&scope, CLIENT_A1);
        let input = proof_input(&scope);
        let mut archive = HostedArchiveService::new();
        let mut store = SimArchiveStore::new();
        let outcome = archive
            .retain_proof_set(
                caller,
                &request("pin-mutation"),
                &input,
                NOW_MS,
                &scopes,
                &mut store,
            )
            .expect("foreign proof is a host outcome");
        assert_eq!(outcome.token(), "host-deny-scope", "{name}");
        assert_no_intake_effects(&archive, &store, &scope);
    }

    let (scopes, caller) = service_with_scope(&base, CLIENT_A1);
    let mut input = proof_input(&base);
    input.target = b"refs/heads/request-target".to_vec();
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();
    let outcome = archive
        .retain_proof_set(
            caller,
            &request("input-target-mismatch"),
            &input,
            NOW_MS,
            &scopes,
            &mut store,
        )
        .expect("foreign target is a host outcome");
    assert_eq!(outcome.token(), "host-deny-scope");
    assert_no_intake_effects(&archive, &store, &base);
}

#[test]
fn m7_foreign_archive_matching_intake_and_inert_retry_still_work() {
    let alpha = proof_scope([1; 16]);
    let (scopes, a1) = service_with_scope(&alpha, CLIENT_A1);
    let input = proof_input(&alpha);
    let request_id = request("matching-intake");
    let mut archive = HostedArchiveService::new();
    let mut store = SimArchiveStore::new();

    let first = archive
        .retain_proof_set(a1, &request_id, &input, NOW_MS, &scopes, &mut store)
        .expect("matching proof intake succeeds");
    let HostOutcome::Accepted(receipt) = first else {
        panic!("expected matching proof acceptance, got {first:?}");
    };
    let after_accept = store.counts();
    let retry = archive
        .retain_proof_set(a1, &request_id, &input, NOW_MS, &scopes, &mut store)
        .expect("exact retry resolves");
    assert_eq!(retry, HostOutcome::<ArchiveReceipt>::InertRetry(receipt));
    assert_eq!(store.counts(), after_accept);
    assert_eq!(archive.mutation_count(&alpha), 1);
    assert_eq!(archive.audit_operations().len(), 1);
}
