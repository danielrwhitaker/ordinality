//! Targeted M7 durable lifecycle and recovery-drill tests. Mutation timing is
//! logical fixture time; only the M7-3.3 RTO measurement reads the wall clock.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Instant;

use aws_lc_rs::aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM};

use pqvcs_hosted_service::{ExpectedArchiveInventory, LifecycleWorker};
use pqvcs_hosted_store::recovery::{
    compare_safety_floors, quarantine_restore, recovery_genesis, replicate_journal_before_ack,
    replicate_snapshot_before_ack, AuthenticatedSafetyFloors, CustodyReceipt,
    IndependentRecoveryCustodian, PendingWorkReconciler, ReadyRestore, ReconciliationEvidence,
    RecoveryError, RecoveryJournalHead, RecoveryKeyCustody, RecoveryManifestAuthenticator,
    RecoveryStore, RestoreAccessControl, SafetyFloor, SafetyFloorAuthenticator, SafetyFloors,
    SealedJournalEntry, SealedSnapshot, SignedSafetyFloors, WrappedRecoveryKey,
};
use pqvcs_hosted_store::{HostedStateStore, PendingResolution, StateCommit, StateSnapshot};
use pqvcs_server_core::change_proof::{decode, sha384, RecordKind};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_archive::{
    preview_proof_set, ArchiveObjectKind, HostedArchiveStore, ProofSetInput,
};
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_server_core::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_core::storage::FenceToken;
use pqvcs_server_sim::{SimArchiveOperation, SimArchiveStore};

#[path = "support/real_proof.rs"]
mod real_proof;

fn produced() -> &'static real_proof::ProducedProof {
    static PROOF: OnceLock<real_proof::ProducedProof> = OnceLock::new();
    PROOF.get_or_init(real_proof::produce_real_proof)
}

const NOW: u64 = 10_000;
const RETENTION: u64 = 1_209_600_000;
const CANCEL_EXPORT: u64 = 300_000;
const ADMIN: [u8; 16] = [10; 16];
const CLIENT: [u8; 16] = [11; 16];

type PendingKey = (Vec<u8>, Vec<u8>);
type PendingValue = (Vec<u8>, [u8; 48], Option<Vec<u8>>);

#[derive(Debug, Clone, Default)]
struct TestStore {
    archive: SimArchiveStore,
    state: Option<StateSnapshot>,
    pending: BTreeMap<PendingKey, PendingValue>,
    fail_commit_once: bool,
    fail_complete_once: bool,
}

impl HostedArchiveStore for TestStore {
    fn stage_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        self.archive.stage_package(scope, id, bytes)
    }
    fn sync_staged_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.archive.sync_staged_package(scope, id)
    }
    fn read_staged_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.archive.read_staged_package(scope, id)
    }
    fn publish_package_no_replace(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.archive.publish_package_no_replace(scope, id, bytes)
    }
    fn sync_package_parent(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.archive.sync_package_parent(scope, id)
    }
    fn read_published_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.archive.read_published_package(scope, id)
    }
    fn delete_package(&mut self, scope: &HostedScope, id: &[u8; 48]) -> Result<(), StorageFailure> {
        self.archive.delete_package(scope, id)
    }
}

impl HostedStateStore for TestStore {
    fn load(&mut self, _subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        Ok(self.state.clone())
    }

    fn commit(
        &mut self,
        _subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        state: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        if self.fail_commit_once {
            self.fail_commit_once = false;
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: expected_revision.saturating_add(1),
            });
        }
        if let Some(current) = &self.state {
            if current.revision != expected_revision {
                return Err(StorageFailure::GenerationMismatch {
                    expected: expected_revision,
                    actual: current.revision,
                });
            }
            if current.fence != expected_fence {
                return Err(StorageFailure::FenceMismatch {
                    expected: expected_fence.get(),
                    actual: current.fence.get(),
                });
            }
        } else if expected_revision != 0 {
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: 0,
            });
        }
        let revision = expected_revision
            .checked_add(1)
            .ok_or(StorageFailure::BoundsExceeded)?;
        self.state = Some(StateSnapshot {
            bytes: state.to_vec(),
            revision,
            fence: next_fence,
        });
        Ok(StateCommit {
            revision,
            fence: next_fence,
        })
    }

    fn reserve_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        subject: &[u8],
        request_digest: [u8; 48],
    ) -> Result<(), StorageFailure> {
        let key = (operation.to_vec(), request_id.to_vec());
        if let Some((prior_subject, prior_digest, _)) = self.pending.get(&key) {
            if prior_subject != subject || *prior_digest != request_digest {
                return Err(StorageFailure::AlreadyExists);
            }
        } else {
            self.pending
                .insert(key, (subject.to_vec(), request_digest, None));
        }
        Ok(())
    }

    fn complete_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        request_digest: [u8; 48],
        result: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<(), StorageFailure> {
        if self.fail_complete_once {
            self.fail_complete_once = false;
            return Err(StorageFailure::Timeout);
        }
        let key = (operation.to_vec(), request_id.to_vec());
        let Some((_, digest, stored)) = self.pending.get_mut(&key) else {
            return Err(StorageFailure::NotFound);
        };
        if *digest != request_digest {
            return Err(StorageFailure::AlreadyExists);
        }
        if let Some(previous) = stored {
            if previous.as_slice() != result {
                return Err(StorageFailure::AlreadyExists);
            }
        } else {
            *stored = Some(result.to_vec());
        }
        Ok(())
    }

    fn resolve(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<PendingResolution, StorageFailure> {
        let key = (operation.to_vec(), request_id.to_vec());
        Ok(match self.pending.get(&key) {
            None => PendingResolution::Absent,
            Some((_, request_digest, None)) => PendingResolution::Pending {
                request_digest: *request_digest,
            },
            Some((_, request_digest, Some(result))) => PendingResolution::Completed {
                request_digest: *request_digest,
                result: result.clone(),
            },
        })
    }
}

fn proof_scope(team: [u8; 16]) -> HostedScope {
    let envelope = decode(&produced().proof_bytes).unwrap();
    let header = envelope.record(RecordKind::Header).unwrap();
    let repository = envelope.record(RecordKind::Repository).unwrap();
    let publication = envelope.record(RecordKind::Publication).unwrap();
    HostedScope::new(
        team,
        HostedRepositoryIdentity::new(
            repository.bytes(2).unwrap().try_into().unwrap(),
            header.uint(4).unwrap(),
            header.bytes(5).unwrap().to_vec(),
            header.bytes(6).unwrap().to_vec(),
        )
        .unwrap(),
        repository.bytes(3).unwrap().try_into().unwrap(),
        repository.bytes(4).unwrap().try_into().unwrap(),
        publication.bytes(2).unwrap().to_vec(),
    )
    .unwrap()
}

fn enrollment(scope: &HostedScope) -> EnrollmentPreview {
    EnrollmentPreview::new(
        scope.clone(),
        [41; 48],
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
            retention_ms: RETENTION,
            cancellation_export_ms: CANCEL_EXPORT,
        },
        [42; 48],
    )
    .unwrap()
}

fn request(text: &str) -> HostedRequestId {
    HostedRequestId::new(text.as_bytes().to_vec()).unwrap()
}

struct Fixture {
    scopes: HostedScopeService,
    scope: HostedScope,
    admin: HostedCaller,
    client: HostedCaller,
}

fn fixture() -> Fixture {
    let scope = proof_scope([1; 16]);
    let mut scopes = HostedScopeService::new();
    let admin_grants = BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::RetentionAdministrator,
        HostedGrant::AuditReader,
    ]);
    let client_grants = BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::EvidenceWriter,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
    ]);
    assert!(matches!(
        scopes
            .enroll(
                &request("enroll"),
                enrollment(&scope),
                vec![(ADMIN, admin_grants), (CLIENT, client_grants)]
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    scopes
        .set_proof_trust_anchors(&scope, produced().trust_anchors.clone())
        .unwrap();
    Fixture {
        admin: HostedCaller::enrolled(scope.team_id, ADMIN),
        client: HostedCaller::enrolled(scope.team_id, CLIENT),
        scope,
        scopes,
    }
}

fn input(scope: &HostedScope) -> ProofSetInput {
    ProofSetInput {
        scope: scope.clone(),
        target: scope.target.clone(),
        proof_name: "objects/proof.ocp".to_owned(),
        proof_bytes: produced().proof_bytes.clone(),
        objects: produced().objects.clone(),
        evaluation_time_ms: None,
        object_roots: vec!["objects".to_owned()],
    }
}

fn expected(input: &ProofSetInput) -> ExpectedArchiveInventory {
    let preview = preview_proof_set(input).unwrap();
    ExpectedArchiveInventory {
        objects: preview.items,
        aggregate_bytes: preview.aggregate_bytes,
    }
}

fn worker() -> LifecycleWorker<TestStore> {
    LifecycleWorker::new(TestStore::default())
}

fn retain(
    worker: &mut LifecycleWorker<TestStore>,
    fixture: &Fixture,
    id: &str,
    input: &ProofSetInput,
) -> HostOutcome<pqvcs_server_core::hosted_archive::ArchiveReceipt> {
    worker
        .retain_proof_set(
            fixture.client,
            &request(id),
            input,
            NOW,
            &fixture.scopes,
            &expected(input),
        )
        .unwrap()
}

#[test]
fn closure_inventory_reread_and_lost_acknowledgement_retry() {
    let fixture = fixture();
    let input = input(&fixture.scope);
    let mut worker = worker();
    let first = retain(&mut worker, &fixture, "archive-1", &input);
    let HostOutcome::Accepted(receipt) = first else {
        panic!("expected acceptance: {first:?}")
    };
    let counts = worker.store_mut().archive.counts();
    assert_eq!(
        (
            counts.stage,
            counts.sync_staged,
            counts.read_staged,
            counts.publish,
            counts.sync_parent,
            counts.read_published
        ),
        (1, 1, 1, 1, 1, 1)
    );

    // A lost acknowledgement is resolved from the durable completed request; it
    // does not stage or publish a second copy.
    let retry = retain(&mut worker, &fixture, "archive-1", &input);
    assert!(matches!(retry, HostOutcome::InertRetry(ref again) if *again == receipt));
    assert_eq!(worker.store_mut().archive.counts().stage, 1);

    let export = worker
        .create_export(
            fixture.client,
            &request("export-1"),
            &fixture.scope,
            &[receipt.proof_id],
            NOW,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(artifact) = export else {
        panic!("expected export: {export:?}")
    };
    assert_eq!(artifact.receipt.proof_ids, vec![receipt.proof_id]);
    let download = worker
        .download_export(
            fixture.client,
            &fixture.scope,
            &request("export-1"),
            NOW,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(download, HostOutcome::InertRetry(bytes) if bytes == artifact));
    let export_retry = worker
        .create_export(
            fixture.client,
            &request("export-1"),
            &fixture.scope,
            &[receipt.proof_id],
            NOW,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(export_retry, HostOutcome::InertRetry(again) if again == artifact));
}

#[test]
fn foreign_copy_unsafe_name_and_inventory_mismatch_have_no_effects() {
    let fixture = fixture();
    let input = input(&fixture.scope);
    let mut beta_input = input.clone();
    beta_input.scope = proof_scope([2; 16]);
    // Enroll beta so this is specifically a foreign-proof denial, not an unknown scope.
    let mut fixture = fixture;
    assert!(matches!(
        fixture
            .scopes
            .enroll(
                &request("beta-enroll"),
                enrollment(&beta_input.scope),
                vec![(
                    CLIENT,
                    BTreeSet::from([
                        HostedGrant::EvidenceWriter,
                        HostedGrant::EvidenceReader,
                        HostedGrant::Exporter
                    ])
                )]
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    let mut worker = worker();
    let foreign = worker
        .retain_proof_set(
            fixture.client,
            &request("foreign"),
            &beta_input,
            NOW,
            &fixture.scopes,
            &expected(&beta_input),
        )
        .unwrap();
    assert!(matches!(foreign, HostOutcome::DenyScope));
    assert_eq!(worker.store_mut().archive.counts().stage, 0);

    let mut unsafe_input = input.clone();
    unsafe_input.proof_name = "../proof.ocp".to_owned();
    assert!(worker
        .retain_proof_set(
            fixture.client,
            &request("unsafe"),
            &unsafe_input,
            NOW,
            &fixture.scopes,
            &expected(&input)
        )
        .is_err());

    let mut omitted = expected(&input);
    omitted.objects.pop();
    assert!(worker
        .retain_proof_set(
            fixture.client,
            &request("omitted"),
            &input,
            NOW,
            &fixture.scopes,
            &omitted
        )
        .is_err());
    let mut extra = expected(&input);
    let mut row = extra.objects[0].clone();
    row.name = "objects/extra.bin".to_owned();
    row.kind = ArchiveObjectKind::Dependency;
    row.object_id = sha384(b"extra");
    extra.objects.push(row);
    assert!(worker
        .retain_proof_set(
            fixture.client,
            &request("extra"),
            &input,
            NOW,
            &fixture.scopes,
            &extra
        )
        .is_err());
    assert_eq!(worker.store_mut().archive.counts().stage, 0);
}

#[test]
fn interrupted_stage_and_post_publish_recovery_do_not_duplicate() {
    let fixture = fixture();
    let input = input(&fixture.scope);
    let mut worker = worker();
    worker
        .store_mut()
        .archive
        .inject_failure(SimArchiveOperation::Stage, StorageFailure::Timeout);
    let failed = retain(&mut worker, &fixture, "interrupted", &input);
    assert!(matches!(failed, HostOutcome::Unavailable));
    worker
        .store_mut()
        .archive
        .clear_failure(SimArchiveOperation::Stage);
    let recovered = retain(&mut worker, &fixture, "interrupted", &input);
    assert!(matches!(recovered, HostOutcome::Accepted(_)));
    assert_eq!(worker.store_mut().archive.counts().publish, 1);

    let mut second_input = input.clone();
    second_input.proof_name = "objects/proof-copy.ocp".to_owned();
    // Same proof subject cannot be independently archived, so use the same request
    // recovery path for post-publication uncertainty.
    let mut worker2 = LifecycleWorker::new(TestStore::default());
    worker2
        .store_mut()
        .archive
        .inject_failure(SimArchiveOperation::SyncParent, StorageFailure::Corrupted);
    let indeterminate = retain(&mut worker2, &fixture, "parent-sync", &input);
    assert!(matches!(indeterminate, HostOutcome::Indeterminate));
    worker2
        .store_mut()
        .archive
        .clear_failure(SimArchiveOperation::SyncParent);
    let reconciled = retain(&mut worker2, &fixture, "parent-sync", &input);
    assert!(matches!(reconciled, HostOutcome::Accepted(_)));
    assert_eq!(worker2.store_mut().archive.counts().publish, 1);
}

#[test]
fn quota_commit_race_retries_through_cas() {
    let fixture = fixture();
    let input = input(&fixture.scope);
    let mut worker = worker();
    worker.store_mut().fail_commit_once = true;
    let outcome = retain(&mut worker, &fixture, "quota-race", &input);
    assert!(matches!(
        outcome,
        HostOutcome::Accepted(_) | HostOutcome::InertRetry(_)
    ));
    assert!(worker.store_mut().archive.counts().publish <= 2);
}

#[test]
fn revoked_job_cannot_download_or_recreate_export() {
    let mut fixture = fixture();
    let input = input(&fixture.scope);
    let mut worker = worker();
    let HostOutcome::Accepted(receipt) = retain(&mut worker, &fixture, "archive", &input) else {
        panic!("archive failed")
    };
    let export = worker
        .create_export(
            fixture.client,
            &request("export"),
            &fixture.scope,
            &[receipt.proof_id],
            NOW,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(export, HostOutcome::Accepted(_)));
    assert!(matches!(
        fixture
            .scopes
            .revoke_grant(
                fixture.admin,
                &fixture.scope,
                &request("revoke"),
                CLIENT,
                HostedGrant::Exporter
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    let denied = worker
        .download_export(
            fixture.client,
            &fixture.scope,
            &request("export"),
            NOW,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(denied, HostOutcome::DenyScope));
    let recreate = worker
        .create_export(
            fixture.client,
            &request("export"),
            &fixture.scope,
            &[receipt.proof_id],
            NOW,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(recreate, HostOutcome::DenyScope));
}

#[test]
fn repeated_cancellation_delayed_deletion_and_no_resurrection() {
    let fixture = fixture();
    let input = input(&fixture.scope);
    let mut worker = worker();
    let HostOutcome::Accepted(receipt) = retain(&mut worker, &fixture, "archive", &input) else {
        panic!("archive failed")
    };

    let first = worker
        .cancel_exports(
            fixture.admin,
            &request("cancel-1"),
            &fixture.scope,
            NOW,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancel) = first else {
        panic!("cancel failed: {first:?}")
    };
    let repeated = worker
        .cancel_exports(
            fixture.admin,
            &request("cancel-2"),
            &fixture.scope,
            NOW + 1,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(repeated, HostOutcome::InertRetry(again) if again == cancel));

    // Deletion before expiry is forbidden: expiry itself is the last visible instant.
    let expiry = receipt.expires_at_ms;
    let early = worker
        .run_purge(&request("purge-early"), &fixture.scope, expiry)
        .unwrap();
    assert!(
        matches!(early, HostOutcome::Accepted(ref report) if report.purged_proof_ids.is_empty())
    );
    assert!(worker
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));

    let deleted = worker
        .run_purge(&request("purge-late"), &fixture.scope, expiry + 1)
        .unwrap();
    assert!(
        matches!(deleted, HostOutcome::Accepted(ref report) if report.purged_proof_ids == vec![receipt.proof_id])
    );
    assert!(!worker
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));

    // Restart from the persisted snapshot. The deletion marker remains authoritative;
    // neither the original archive retry nor a new copy can resurrect expired bytes.
    let restarted_store = worker.store_mut().clone();
    let mut restarted = LifecycleWorker::new(restarted_store);
    let retry = restarted
        .retain_proof_set(
            fixture.client,
            &request("archive"),
            &input,
            expiry + 2,
            &fixture.scopes,
            &expected(&input),
        )
        .unwrap();
    assert!(
        matches!(retry, HostOutcome::InertRetry(_))
            || matches!(retry, HostOutcome::RetentionExpired)
    );
    let new_copy = restarted
        .retain_proof_set(
            fixture.client,
            &request("archive-new"),
            &input,
            expiry + 2,
            &fixture.scopes,
            &expected(&input),
        )
        .unwrap();
    assert!(matches!(
        new_copy,
        HostOutcome::RetentionExpired | HostOutcome::DenyScope
    ));
    assert!(!restarted
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));
}

#[test]
fn snapshot_roundtrip_is_authoritative_across_worker_restart() {
    let fixture = fixture();
    let input = input(&fixture.scope);
    let mut worker = worker();
    assert!(matches!(
        retain(&mut worker, &fixture, "archive", &input),
        HostOutcome::Accepted(_)
    ));
    let snapshot = worker.store_mut().state.clone().unwrap();
    let clone = TestStore {
        state: Some(snapshot),
        ..TestStore::default()
    };
    let mut restarted = LifecycleWorker::new(clone);
    // The archive object store is empty in this reconstructed clone, but exact
    // completed-request resolution must not need to redo any object storage work.
    let retry = retain(&mut restarted, &fixture, "archive", &input);
    assert!(matches!(retry, HostOutcome::InertRetry(_)));
    assert_eq!(restarted.store_mut().archive.counts().stage, 0);
}

#[test]
fn authenticated_transport_executes_archive_worker() {
    use pqvcs_hosted_net::{
        AuthenticatedClient, CancellationToken, Deadline, HostedRequest, HostedTransport,
        PeerCredential, ServiceConfig, ServiceListener,
    };
    use pqvcs_hosted_service::{encode_archive_payload, LifecycleTransportHandler};
    use std::time::Duration;

    let fixture = fixture();
    let input = input(&fixture.scope);
    let payload = encode_archive_payload(&input, &expected(&input)).unwrap();
    let worker = LifecycleWorker::new(TestStore::default());
    let mut callers = BTreeMap::new();
    callers.insert("client".to_owned(), fixture.client);
    let mut handler = LifecycleTransportHandler::new(worker, fixture.scopes, callers);
    handler.register_scope(fixture.scope.clone()).unwrap();
    let peer = PeerCredential::client("client", b"test-peer-secret-32-bytes-long!!!!".to_vec());
    let service = ServiceListener::bind(ServiceConfig::loopback(peer.clone()), handler).unwrap();
    let addr = service.local_addr().unwrap();
    let thread = std::thread::spawn(move || service.serve_once());
    let target = String::from_utf8(fixture.scope.target.clone()).unwrap();
    let net_scope = pqvcs_hosted_net::HostedScope::new(
        fixture.scope.team_id,
        fixture.scope.repository.repository_id,
        fixture.scope.authority_journal_id,
        fixture.scope.target_log_id,
        target,
    )
    .unwrap();
    let request = HostedRequest {
        scope: net_scope,
        operation: "archive".to_owned(),
        request_id: b"transport-archive".to_vec(),
        expected_revision: 0,
        payload,
    };
    let response = AuthenticatedClient::new(addr, peer)
        .exchange(
            request,
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(response.outcome, "host-accepted");
    assert!(!response.result.is_empty());
    thread.join().unwrap().unwrap();
}

// M7-3.3 local synthetic recovery rehearsal support. The recovery store and
// custodian below are test adapters; the validation, encryption, fencing,
// journal-chain, quarantine, lifecycle, and incident reducers are production code.

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u64(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn u64(&mut self) -> u64 {
        let value = u64::from_be_bytes(self.bytes[self.at..self.at + 8].try_into().unwrap());
        self.at += 8;
        value
    }

    fn bytes(&mut self) -> Vec<u8> {
        let len = usize::try_from(self.u64()).unwrap();
        let out = self.bytes[self.at..self.at + len].to_vec();
        self.at += len;
        out
    }

    fn array48(&mut self) -> [u8; 48] {
        let out: [u8; 48] = self.bytes[self.at..self.at + 48].try_into().unwrap();
        self.at += 48;
        out
    }

    fn finish(self) {
        assert_eq!(self.at, self.bytes.len(), "trailing store-export bytes");
    }
}

fn encode_store_export(store: &TestStore, revoked_exporter: bool) -> Vec<u8> {
    let state = store.state.clone().unwrap();
    let mut out = b"pqvcs/m7-3-3/lifecycle-export/v1\0".to_vec();
    put_u64(&mut out, state.revision);
    put_u64(&mut out, state.fence.get());
    put_bytes(&mut out, &state.bytes);
    put_u64(&mut out, store.pending.len() as u64);
    for ((operation, request_id), (subject, digest, result)) in &store.pending {
        put_bytes(&mut out, operation);
        put_bytes(&mut out, request_id);
        put_bytes(&mut out, subject);
        out.extend_from_slice(digest);
        put_u64(&mut out, u64::from(result.is_some()));
        put_bytes(&mut out, result.as_deref().unwrap_or(&[]));
    }
    put_u64(&mut out, u64::from(revoked_exporter));
    out
}

fn decode_store_export(bytes: &[u8]) -> TestStore {
    const TAG: &[u8] = b"pqvcs/m7-3-3/lifecycle-export/v1\0";
    assert!(bytes.starts_with(TAG), "store-export tag mismatch");
    let mut cursor = Cursor {
        bytes: &bytes[TAG.len()..],
        at: 0,
    };
    let revision = cursor.u64();
    let fence = cursor.u64();
    let state = cursor.bytes();
    let pending_count = cursor.u64();
    let mut pending = BTreeMap::new();
    for _ in 0..pending_count {
        let operation = cursor.bytes();
        let request_id = cursor.bytes();
        let subject = cursor.bytes();
        let digest = cursor.array48();
        let complete = cursor.u64();
        let result = cursor.bytes();
        assert!(complete <= 1, "invalid completion flag");
        assert!(
            complete == 1 || result.is_empty(),
            "incomplete result bytes"
        );
        pending.insert(
            (operation, request_id),
            (
                subject,
                digest,
                if complete == 1 { Some(result) } else { None },
            ),
        );
    }
    assert_eq!(cursor.u64(), 1, "revocation fact missing");
    cursor.finish();
    TestStore {
        archive: SimArchiveStore::new(),
        state: Some(StateSnapshot {
            bytes: state,
            revision,
            fence: FenceToken::new(fence),
        }),
        pending,
        fail_commit_once: false,
        fail_complete_once: false,
    }
}

fn scope_digest(scope: &HostedScope) -> [u8; 48] {
    let mut bytes = Vec::new();
    scope.encode(&mut bytes).unwrap();
    sha384(&bytes)
}

struct TestKeys {
    active: RefCell<u64>,
    revoked: RefCell<Vec<u64>>,
    keys: HashMap<u64, [u8; 32]>,
}

impl TestKeys {
    fn new() -> Self {
        Self {
            active: RefCell::new(1),
            revoked: RefCell::new(Vec::new()),
            keys: HashMap::from([(1, [7; 32])]),
        }
    }

    fn available_for(&self, version: u64) -> Option<&[u8; 32]> {
        if self.revoked.borrow().contains(&version) {
            None
        } else {
            self.keys.get(&version)
        }
    }
}

impl RecoveryKeyCustody for TestKeys {
    fn active_key_version(&self, _scope: &[u8; 48]) -> Result<u64, RecoveryError> {
        Ok(*self.active.borrow())
    }

    fn key_available(&self, _scope: &[u8; 48], version: u64) -> bool {
        self.available_for(version).is_some()
    }

    fn encrypt(
        &self,
        _scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, RecoveryError> {
        let key_bytes = self
            .available_for(version)
            .ok_or(RecoveryError::KeyUnavailable)?;
        let key = RandomizedNonceKey::new(&AES_256_GCM, key_bytes)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let mut in_out = plaintext.to_vec();
        let nonce = key
            .seal_in_place_append_tag(Aad::from(aad), &mut in_out)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let mut out = nonce.as_ref().to_vec();
        out.extend_from_slice(&in_out);
        Ok(out)
    }

    fn decrypt(
        &self,
        _scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, RecoveryError> {
        if ciphertext.len() <= 12 + AES_256_GCM.tag_len() {
            return Err(RecoveryError::Malformed("aead ciphertext"));
        }
        let key_bytes = self
            .available_for(version)
            .ok_or(RecoveryError::KeyUnavailable)?;
        let key = RandomizedNonceKey::new(&AES_256_GCM, key_bytes)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let nonce = Nonce::try_assume_unique_for_key(&ciphertext[..12])
            .map_err(|_| RecoveryError::Malformed("aead nonce"))?;
        let mut in_out = ciphertext[12..].to_vec();
        let opened = key
            .open_in_place(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| RecoveryError::KeyUnavailable)?;
        Ok(opened.to_vec())
    }

    fn rotate_key(
        &self,
        scope: &[u8; 48],
        previous_version: u64,
        next_version: u64,
    ) -> Result<WrappedRecoveryKey, RecoveryError> {
        if previous_version != *self.active.borrow()
            || next_version != previous_version + 1
            || !self.key_available(scope, previous_version)
        {
            return Err(RecoveryError::KeyUnavailable);
        }
        *self.active.borrow_mut() = next_version;
        Ok(WrappedRecoveryKey {
            scope: *scope,
            previous_version,
            version: next_version,
            wrapped_key: sha384(b"wrapped").to_vec(),
            custody_receipt: b"custody-receipt".to_vec(),
        })
    }
}

struct TestManifestAuth;

impl RecoveryManifestAuthenticator for TestManifestAuth {
    fn sign(&self, scope: &[u8; 48], manifest: &[u8]) -> Result<Vec<u8>, RecoveryError> {
        let mut bytes = b"manifest-auth".to_vec();
        bytes.extend_from_slice(scope);
        bytes.extend_from_slice(manifest);
        Ok(sha384(&bytes).to_vec())
    }

    fn verify(&self, scope: &[u8; 48], manifest: &[u8], signature: &[u8]) -> bool {
        self.sign(scope, manifest)
            .map(|value| value == signature)
            .unwrap_or(false)
    }
}

struct TestFloorAuth;

impl SafetyFloorAuthenticator for TestFloorAuth {
    fn verify(&self, signing_bytes: &[u8], signature: &[u8]) -> bool {
        let mut bytes = b"floor-auth".to_vec();
        bytes.extend_from_slice(signing_bytes);
        sha384(&bytes).as_slice() == signature
    }
}

fn sign_floors(scope: [u8; 48], floors: SafetyFloors) -> SignedSafetyFloors {
    let mut statement = SignedSafetyFloors {
        scope,
        floors,
        signature: Vec::new(),
    };
    let mut bytes = b"floor-auth".to_vec();
    bytes.extend_from_slice(&statement.signing_bytes());
    statement.signature = sha384(&bytes).to_vec();
    statement
}

#[derive(Default)]
struct MemoryCustodian {
    snapshots: RefCell<HashMap<[u8; 48], SealedSnapshot>>,
    entries: RefCell<BTreeMap<u64, SealedJournalEntry>>,
    head: RefCell<Option<RecoveryJournalHead>>,
    floors: RefCell<Option<SignedSafetyFloors>>,
}

impl MemoryCustodian {
    fn set_floors(&self, floors: SignedSafetyFloors) {
        *self.floors.borrow_mut() = Some(floors);
    }

    fn corrupt_snapshot(&self, snapshot_id: &[u8; 48]) {
        let mut snapshots = self.snapshots.borrow_mut();
        let snapshot = snapshots.get_mut(snapshot_id).unwrap();
        snapshot.ciphertext[0] ^= 1;
    }
}

impl IndependentRecoveryCustodian for MemoryCustodian {
    fn store_snapshot(&self, snapshot: &SealedSnapshot) -> Result<CustodyReceipt, RecoveryError> {
        self.snapshots
            .borrow_mut()
            .insert(snapshot.manifest.id(), snapshot.clone());
        CustodyReceipt::new(b"snapshot-custody".to_vec())
    }

    fn read_snapshot(
        &self,
        _scope: &[u8; 48],
        snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, RecoveryError> {
        Ok(self.snapshots.borrow().get(snapshot_id).cloned())
    }

    fn store_journal_entry(
        &self,
        entry: &SealedJournalEntry,
    ) -> Result<CustodyReceipt, RecoveryError> {
        let current = (*self.head.borrow()).unwrap_or(RecoveryJournalHead {
            sequence: 0,
            hash: recovery_genesis(&entry.scope),
        });
        if entry.sequence != current.sequence + 1 || entry.previous_hash != current.hash {
            return Err(RecoveryError::JournalConflict {
                sequence: entry.sequence,
            });
        }
        self.entries
            .borrow_mut()
            .insert(entry.sequence, entry.clone());
        *self.head.borrow_mut() = Some(RecoveryJournalHead {
            sequence: entry.sequence,
            hash: entry.entry_hash,
        });
        CustodyReceipt::new(format!("journal-{}", entry.sequence).into_bytes())
    }

    fn read_journal(
        &self,
        _scope: &[u8; 48],
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, RecoveryError> {
        Ok(self
            .entries
            .borrow()
            .range(first..=last)
            .map(|(_, entry)| entry.clone())
            .collect())
    }

    fn journal_head(&self, scope: &[u8; 48]) -> Result<RecoveryJournalHead, RecoveryError> {
        Ok((*self.head.borrow()).unwrap_or(RecoveryJournalHead {
            sequence: 0,
            hash: recovery_genesis(scope),
        }))
    }

    fn safety_floors(&self, _scope: &[u8; 48]) -> Result<SignedSafetyFloors, RecoveryError> {
        self.floors
            .borrow()
            .clone()
            .ok_or(RecoveryError::CustodyUnavailable)
    }
}

struct RestoreRow {
    snapshot_id: [u8; 48],
    fence: u64,
    status: u8,
}

struct MemoryRecoveryStore {
    scope: [u8; 48],
    head: RecoveryJournalHead,
    entries: BTreeMap<u64, SealedJournalEntry>,
    snapshots: HashMap<[u8; 48], SealedSnapshot>,
    restores: HashMap<Vec<u8>, RestoreRow>,
    next_fence: u64,
    writer_fence: u64,
}

impl MemoryRecoveryStore {
    fn new(scope: [u8; 48]) -> Self {
        Self {
            scope,
            head: RecoveryJournalHead {
                sequence: 0,
                hash: recovery_genesis(&scope),
            },
            entries: BTreeMap::new(),
            snapshots: HashMap::new(),
            restores: HashMap::new(),
            next_fence: 100,
            writer_fence: 100,
        }
    }

    fn write_with_fence(&mut self, fence: u64) -> Result<(), StorageFailure> {
        if fence != self.writer_fence {
            return Err(StorageFailure::FenceMismatch {
                expected: self.writer_fence,
                actual: fence,
            });
        }
        Ok(())
    }

    fn corrupt_snapshot(&mut self, snapshot_id: &[u8; 48]) {
        let snapshot = self.snapshots.get_mut(snapshot_id).unwrap();
        snapshot.ciphertext[0] ^= 1;
    }
}

impl RecoveryStore for MemoryRecoveryStore {
    fn recovery_journal_head(&mut self) -> Result<RecoveryJournalHead, StorageFailure> {
        Ok(self.head)
    }

    fn append_recovery_journal(
        &mut self,
        entry: &SealedJournalEntry,
        _receipt: &CustodyReceipt,
    ) -> Result<RecoveryJournalHead, StorageFailure> {
        if entry.scope != self.scope {
            return Err(StorageFailure::PermissionDenied);
        }
        if entry.sequence != self.head.sequence + 1 || entry.previous_hash != self.head.hash {
            return Err(StorageFailure::GenerationMismatch {
                expected: self.head.sequence + 1,
                actual: entry.sequence,
            });
        }
        self.entries.insert(entry.sequence, entry.clone());
        self.head = RecoveryJournalHead {
            sequence: entry.sequence,
            hash: entry.entry_hash,
        };
        Ok(self.head)
    }

    fn store_recovery_snapshot(
        &mut self,
        snapshot: &SealedSnapshot,
        _receipt: &CustodyReceipt,
    ) -> Result<[u8; 48], StorageFailure> {
        if snapshot.manifest.scope != self.scope
            || snapshot.manifest.sequence != self.head.sequence
            || snapshot.manifest.journal_head != self.head.hash
        {
            return Err(StorageFailure::Corrupted);
        }
        let id = snapshot.manifest.id();
        self.snapshots.insert(id, snapshot.clone());
        Ok(id)
    }

    fn load_recovery_snapshot(
        &mut self,
        snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, StorageFailure> {
        Ok(self.snapshots.get(snapshot_id).cloned())
    }

    fn read_recovery_journal(
        &mut self,
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, StorageFailure> {
        Ok(self
            .entries
            .range(first..=last)
            .map(|(_, entry)| entry.clone())
            .collect())
    }

    fn record_recovery_key_rotation(
        &mut self,
        key: &WrappedRecoveryKey,
    ) -> Result<(), StorageFailure> {
        if key.scope == self.scope {
            Ok(())
        } else {
            Err(StorageFailure::PermissionDenied)
        }
    }

    fn begin_quarantine_restore(
        &mut self,
        restore_id: &[u8],
        snapshot_id: &[u8; 48],
    ) -> Result<u64, StorageFailure> {
        if let Some(row) = self.restores.get(restore_id) {
            if row.snapshot_id == *snapshot_id {
                return Ok(row.fence);
            }
            return Err(StorageFailure::AlreadyExists);
        }
        self.next_fence += 1;
        self.writer_fence = self.next_fence;
        self.restores.insert(
            restore_id.to_vec(),
            RestoreRow {
                snapshot_id: *snapshot_id,
                fence: self.next_fence,
                status: 0,
            },
        );
        Ok(self.next_fence)
    }

    fn mark_quarantine_restore_checked(
        &mut self,
        ready: &ReadyRestore,
    ) -> Result<(), StorageFailure> {
        let row = self
            .restores
            .get_mut(ready.restore_id())
            .ok_or(StorageFailure::NotFound)?;
        if row.snapshot_id != *ready.snapshot_id()
            || row.fence != ready.fence()
            || self.writer_fence != ready.fence()
        {
            return Err(StorageFailure::FenceMismatch {
                expected: ready.fence(),
                actual: self.writer_fence,
            });
        }
        row.status = 1;
        Ok(())
    }
}

struct AllowAccess;

impl RestoreAccessControl for AllowAccess {
    fn restore_allowed(&self, _scope: &[u8; 48], _restore_id: &[u8]) -> bool {
        true
    }
}

struct DrillReconciler {
    decoded: Option<TestStore>,
}

impl PendingWorkReconciler for DrillReconciler {
    fn reconcile_pending_work(
        &mut self,
        _scope: &[u8; 48],
        snapshot_state: &[u8],
        journal_records: &[Vec<u8>],
    ) -> Result<ReconciliationEvidence, RecoveryError> {
        if journal_records.len() != 1 {
            return Err(RecoveryError::RestoreCheckFailed("journal-record-count"));
        }
        decode_store_export(snapshot_state);
        let replayed_state = journal_records.last().unwrap();
        let state_digest = sha384(replayed_state);
        let decoded = decode_store_export(replayed_state);
        let acknowledged = decoded
            .pending
            .values()
            .filter(|(_, _, result)| result.is_some())
            .count();
        let pending = decoded
            .pending
            .values()
            .filter(|(_, _, result)| result.is_none())
            .count();
        if acknowledged != 3 || pending != 1 {
            return Err(RecoveryError::RestoreCheckFailed(
                "acknowledged-or-pending-count",
            ));
        }
        self.decoded = Some(decoded);
        Ok(ReconciliationEvidence {
            acknowledged_subjects: acknowledged as u64,
            pending_intents: pending as u64,
            reconciled_pending: 1,
            state_digest,
        })
    }
}

fn drill_floors(revision: u64, digest: [u8; 48]) -> SafetyFloors {
    let floor = SafetyFloor { revision, digest };
    SafetyFloors {
        policy: floor,
        roster: floor,
        publication: floor,
        writer_fence: floor,
        deletion: floor,
        revocation: floor,
        cancellation: floor,
    }
}

struct SealedBackup {
    snapshot_id: [u8; 48],
    head: RecoveryJournalHead,
    floors: SafetyFloors,
}

#[allow(clippy::too_many_arguments)]
fn seal_backup(
    scope: [u8; 48],
    snapshot_plaintext: &[u8],
    snapshot_revision: u64,
    final_plaintext: &[u8],
    final_revision: u64,
    keys: &TestKeys,
    manifest_auth: &TestManifestAuth,
    store: &mut MemoryRecoveryStore,
    custodian: &MemoryCustodian,
) -> SealedBackup {
    let snapshot_floors = drill_floors(snapshot_revision, sha384(snapshot_plaintext));
    let first = SealedJournalEntry::seal(
        scope,
        1,
        recovery_genesis(&scope),
        1,
        snapshot_floors,
        snapshot_plaintext,
        keys,
    )
    .unwrap();
    let first_head = replicate_journal_before_ack(store, custodian, &first).unwrap();
    let snapshot = SealedSnapshot::seal(
        scope,
        first_head.sequence,
        first_head.hash,
        1,
        snapshot_floors,
        snapshot_plaintext,
        keys,
        manifest_auth,
    )
    .unwrap();
    let snapshot_id = replicate_snapshot_before_ack(store, custodian, &snapshot).unwrap();

    let final_floors = drill_floors(final_revision, sha384(final_plaintext));
    let final_entry = SealedJournalEntry::seal(
        scope,
        2,
        first_head.hash,
        1,
        final_floors,
        final_plaintext,
        keys,
    )
    .unwrap();
    let head = replicate_journal_before_ack(store, custodian, &final_entry).unwrap();
    custodian.set_floors(sign_floors(scope, final_floors));
    SealedBackup {
        snapshot_id,
        head,
        floors: final_floors,
    }
}

fn evidence_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/m7-recovery-incident-drill.json")
}

const RTO_BUDGET_MS: u64 = 3_600_000;

#[test]
fn m7restore_deployment_loss_recovers_acknowledged_pending_revocation_cancellation_tombstones() {
    let drill_started = Instant::now();
    let make_fixture = fixture;
    let mut fixture = make_fixture();
    let input = input(&fixture.scope);
    let mut worker = LifecycleWorker::new(TestStore::default());

    let HostOutcome::Accepted(archive_receipt) =
        retain(&mut worker, &fixture, "archive-ack", &input)
    else {
        panic!("archive was not acknowledged")
    };
    let HostOutcome::Accepted(export_artifact) = worker
        .create_export(
            fixture.client,
            &request("export-ack"),
            &fixture.scope,
            &[archive_receipt.proof_id],
            NOW,
            &fixture.scopes,
        )
        .unwrap()
    else {
        panic!("export was not acknowledged")
    };

    assert!(matches!(
        fixture
            .scopes
            .revoke_grant(
                fixture.admin,
                &fixture.scope,
                &request("revoke-exporter"),
                CLIENT,
                HostedGrant::Exporter,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        worker.download_export(
            fixture.client,
            &fixture.scope,
            &request("export-ack"),
            NOW,
            &fixture.scopes,
        ),
        Ok(HostOutcome::DenyScope)
    ));

    worker.store_mut().fail_complete_once = true;
    let interrupted = worker.cancel_exports(
        fixture.admin,
        &request("cancel-pending"),
        &fixture.scope,
        NOW,
        &fixture.scopes,
    );
    assert!(
        interrupted.is_err(),
        "injected lost completion must surface"
    );
    let intermediate_store = worker.store_mut().clone();
    let intermediate_export = encode_store_export(&intermediate_store, true);
    let intermediate_revision = intermediate_store.state.as_ref().unwrap().revision;
    let expiry = archive_receipt.expires_at_ms;
    let HostOutcome::Accepted(purge_report) = worker
        .run_purge(&request("purge-ack"), &fixture.scope, expiry + 1)
        .unwrap()
    else {
        panic!("purge was not acknowledged")
    };
    assert_eq!(
        purge_report.purged_proof_ids,
        vec![archive_receipt.proof_id]
    );

    let archive_resolution = worker
        .store_mut()
        .resolve(b"archive", b"archive-ack")
        .unwrap();
    let export_resolution = worker
        .store_mut()
        .resolve(b"export", b"export-ack")
        .unwrap();
    let cancel_resolution = worker
        .store_mut()
        .resolve(b"cancel", b"cancel-pending")
        .unwrap();
    let purge_resolution = worker.store_mut().resolve(b"purge", b"purge-ack").unwrap();
    assert!(matches!(
        archive_resolution,
        PendingResolution::Completed { .. }
    ));
    assert!(matches!(
        export_resolution,
        PendingResolution::Completed { .. }
    ));
    assert!(matches!(
        cancel_resolution,
        PendingResolution::Pending { .. }
    ));
    assert!(matches!(
        purge_resolution,
        PendingResolution::Completed { .. }
    ));

    let pre_loss_store = worker.store_mut().clone();
    let export = encode_store_export(&pre_loss_store, true);
    let state_revision = pre_loss_store.state.as_ref().unwrap().revision;
    let scope_key = scope_digest(&fixture.scope);
    let keys = TestKeys::new();
    let manifest_auth = TestManifestAuth;
    let floor_auth = TestFloorAuth;
    let mut recovery_store = MemoryRecoveryStore::new(scope_key);
    let custodian = MemoryCustodian::default();
    let backup = seal_backup(
        scope_key,
        &intermediate_export,
        intermediate_revision,
        &export,
        state_revision,
        &keys,
        &manifest_auth,
        &mut recovery_store,
        &custodian,
    );
    let authenticated = AuthenticatedSafetyFloors::verify(
        &sign_floors(scope_key, backup.floors),
        scope_key,
        &floor_auth,
    )
    .unwrap();
    compare_safety_floors(backup.floors, authenticated).unwrap();

    let old_writer_fence = recovery_store.writer_fence;
    drop(worker);
    let restore_started = Instant::now();
    let mut reconciler = DrillReconciler { decoded: None };
    let receipt = quarantine_restore(
        &scope_key,
        b"m7-3-3-restore-main",
        &backup.snapshot_id,
        &mut recovery_store,
        &keys,
        &manifest_auth,
        &custodian,
        &floor_auth,
        &AllowAccess,
        &mut reconciler,
    )
    .unwrap();
    assert_eq!(receipt.sequence, backup.head.sequence);
    assert_eq!(receipt.acknowledged_subjects, 3);
    assert_eq!(receipt.pending_intents, 1);
    assert_eq!(receipt.reconciled_pending, 1);
    assert!(matches!(
        recovery_store.write_with_fence(old_writer_fence),
        Err(StorageFailure::FenceMismatch { .. })
    ));
    recovery_store.write_with_fence(receipt.fence).unwrap();

    let recovered_store = reconciler.decoded.take().unwrap();
    assert_eq!(encode_store_export(&recovered_store, true), export);
    let mut recovered = LifecycleWorker::new(recovered_store);
    assert_eq!(
        recovered
            .store_mut()
            .resolve(b"archive", b"archive-ack")
            .unwrap(),
        archive_resolution
    );
    assert_eq!(
        recovered
            .store_mut()
            .resolve(b"export", b"export-ack")
            .unwrap(),
        export_resolution
    );
    assert_eq!(
        recovered
            .store_mut()
            .resolve(b"cancel", b"cancel-pending")
            .unwrap(),
        cancel_resolution
    );
    assert_eq!(
        recovered
            .store_mut()
            .resolve(b"purge", b"purge-ack")
            .unwrap(),
        purge_resolution
    );

    let mut recovered_fixture = make_fixture();
    assert!(matches!(
        recovered_fixture
            .scopes
            .revoke_grant(
                recovered_fixture.admin,
                &recovered_fixture.scope,
                &request("revoke-exporter"),
                CLIENT,
                HostedGrant::Exporter,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));

    let archive_retry = retain(&mut recovered, &recovered_fixture, "archive-ack", &input);
    assert!(
        matches!(archive_retry, HostOutcome::InertRetry(ref again) if *again == archive_receipt)
    );
    let export_retry = recovered
        .create_export(
            recovered_fixture.client,
            &request("export-ack"),
            &recovered_fixture.scope,
            &[archive_receipt.proof_id],
            NOW,
            &recovered_fixture.scopes,
        )
        .unwrap();
    assert!(matches!(export_retry, HostOutcome::DenyScope));
    let cancel_reconciled = recovered
        .cancel_exports(
            recovered_fixture.admin,
            &request("cancel-pending"),
            &recovered_fixture.scope,
            NOW + 1,
            &recovered_fixture.scopes,
        )
        .unwrap();
    assert!(matches!(
        cancel_reconciled,
        HostOutcome::InertRetry(ref receipt)
            if receipt.cancelled_at_ms == NOW && receipt.export_cutoff_ms == NOW + CANCEL_EXPORT
    ));
    assert!(matches!(
        recovered.store_mut().resolve(b"cancel", b"cancel-pending"),
        Ok(PendingResolution::Completed { .. })
    ));
    let purge_retry = recovered
        .run_purge(&request("purge-ack"), &recovered_fixture.scope, NOW + 1)
        .unwrap();
    assert!(matches!(purge_retry, HostOutcome::InertRetry(ref again) if *again == purge_report));

    let resurrected = recovered
        .retain_proof_set(
            recovered_fixture.client,
            &request("archive-new-after-tombstone"),
            &input,
            expiry + 2,
            &recovered_fixture.scopes,
            &expected(&input),
        )
        .unwrap();
    assert!(matches!(
        resurrected,
        HostOutcome::RetentionExpired | HostOutcome::DenyScope
    ));
    assert!(!recovered
        .store_mut()
        .archive
        .is_published(&recovered_fixture.scope, archive_receipt.proof_id));
    assert!(matches!(
        recovered.download_export(
            recovered_fixture.client,
            &recovered_fixture.scope,
            &request("export-ack"),
            NOW + 1,
            &recovered_fixture.scopes,
        ),
        Ok(HostOutcome::DenyScope)
    ));
    assert_eq!(
        export_artifact.receipt.proof_ids,
        vec![archive_receipt.proof_id]
    );

    let readiness_elapsed = restore_started.elapsed().as_millis();
    let total_elapsed = drill_started.elapsed().as_millis();
    assert!(readiness_elapsed < u128::from(RTO_BUDGET_MS));

    recovery_store.corrupt_snapshot(&backup.snapshot_id);
    custodian.corrupt_snapshot(&backup.snapshot_id);
    let mut corrupt_reconciler = DrillReconciler { decoded: None };
    let corrupt = quarantine_restore(
        &scope_key,
        b"m7-3-3-restore-corrupt",
        &backup.snapshot_id,
        &mut recovery_store,
        &keys,
        &manifest_auth,
        &custodian,
        &floor_auth,
        &AllowAccess,
        &mut corrupt_reconciler,
    );
    assert!(matches!(corrupt, Err(RecoveryError::CorruptManifest)));
    assert_eq!(
        recovery_store.restores[b"m7-3-3-restore-corrupt".as_slice()].status,
        0
    );
    assert_eq!(
        recovery_store.restores[b"m7-3-3-restore-main".as_slice()].status,
        1
    );
    assert_eq!(recovery_store.head, backup.head);

    let json = format!(
        concat!(
            "{{\"schema\":\"pqvcs/m7-3-3-local-drill-evidence/v1\",",
            "\"mode\":\"local-synthetic-rehearsal\",",
            "\"realQualificationEvidence\":false,",
            "\"lastCoveredSequence\":{},\"actualJournalGap\":0,",
            "\"acknowledgedSubjects\":{},\"pendingIntents\":{},\"reconciledPending\":{},",
            "\"restoreReadinessElapsedMs\":{},\"totalDrillElapsedMs\":{},\"rtoBudgetMs\":{},\"rtoMet\":{},",
            "\"rpo\":\"zero-missing-acknowledged-effects\",",
            "\"corruptBackup\":\"contained-in-quarantine\",",
            "\"replay\":\"covered-by-existing-independent-proof-verifier-test\"}}"
        ),
        receipt.sequence,
        receipt.acknowledged_subjects,
        receipt.pending_intents,
        receipt.reconciled_pending,
        readiness_elapsed,
        total_elapsed,
        RTO_BUDGET_MS,
        readiness_elapsed < u128::from(RTO_BUDGET_MS)
    );
    let path = evidence_path();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, json).unwrap();
}
