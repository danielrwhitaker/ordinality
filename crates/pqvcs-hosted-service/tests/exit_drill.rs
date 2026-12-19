//! Targeted M7-2.2 durable lifecycle tests. All timestamps are logical fixture
//! time; no test sleeps or reads a wall clock.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use pqvcs_hosted_service::{ExpectedArchiveInventory, LifecycleWorker};
use pqvcs_hosted_store::{HostedStateStore, PendingResolution, StateCommit, StateSnapshot};
use pqvcs_server_core::change_proof::{decode, RecordKind};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_archive::{preview_proof_set, HostedArchiveStore, ProofSetInput};
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_server_core::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_core::storage::FenceToken;
use pqvcs_server_sim::SimArchiveStore;

#[path = "support/real_proof.rs"]
mod real_proof;

fn produced() -> &'static real_proof::ProducedProof {
    static PROOF: OnceLock<real_proof::ProducedProof> = OnceLock::new();
    PROOF.get_or_init(real_proof::produce_real_proof)
}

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

fn request(text: &str) -> HostedRequestId {
    HostedRequestId::new(text.as_bytes().to_vec()).unwrap()
}

struct Fixture {
    scopes: HostedScopeService,
    scope: HostedScope,
    admin: HostedCaller,
    client: HostedCaller,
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

use pqvcs_server_core::hosted_archive::decode_export_package;
use pqvcs_server_core::hosted_exit::{
    evaluate_exit_access, exit_deadlines, verify_export_portable, BackupKeyErasure,
    CustodyCopyLedger, ExitAccess, HostedCopyClass, TrustedServiceTime,
};
use pqvcs_server_core::hosted_terms::{
    evaluate_external_admission, ExternalAdmissionContext, ExternalApprovalV1, ExternalTermsV1,
    G1Signature, G2Disposition, RolloutAuthority, TenantConsent,
};
use pqvcs_server_core::time::TimeIntervalMs;

const EXIT_NOW: u64 = 1_000;
const EXIT_RETENTION: u64 = 500;
const EXIT_CANCEL_EXPORT_SHORT: u64 = 100;
const EXIT_CANCEL_EXPORT_LONG: u64 = 1_000;
const EXIT_EXPORTER: [u8; 16] = [12; 16];

fn exit_enrollment(
    scope: &HostedScope,
    retention_ms: u64,
    cancellation_export_ms: u64,
) -> EnrollmentPreview {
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
            retention_ms,
            cancellation_export_ms,
        },
        [42; 48],
    )
    .unwrap()
}

fn exit_fixture(team: u8, cancellation_export_ms: u64) -> Fixture {
    let scope = proof_scope([team; 16]);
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
    let second_exporter_grants = BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
    ]);
    assert!(matches!(
        scopes
            .enroll(
                &request("exit-enroll"),
                exit_enrollment(&scope, EXIT_RETENTION, cancellation_export_ms),
                vec![
                    (ADMIN, admin_grants),
                    (CLIENT, client_grants),
                    (EXIT_EXPORTER, second_exporter_grants),
                ]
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

fn exit_terms(scope: &HostedScope, cancellation_export_ms: u64) -> ExternalTermsV1 {
    ExternalTermsV1 {
        tenant_id: [9; 16],
        environment: b"production".to_vec(),
        cohort: b"m7-drill-tenant".to_vec(),
        scope: scope.clone(),
        revision: 1,
        predecessor_digest: [0; 48],
        effective_start_ms: 900,
        effective_end_ms: 2_000,
        allowed_data_classes: BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::DependencyObjects,
        ]),
        excluded_data_classes: BTreeSet::new(),
        locations: vec![b"local-custody".to_vec()],
        custodians: vec![b"backup-custodian".to_vec(), b"data-custodian".to_vec()],
        key_policy: b"separate scoped data and wrapping keys".to_vec(),
        backup_policy: b"independent backup custody with approved retirement".to_vec(),
        operator_independence: b"verified distinct failure domains".to_vec(),
        limits: b"bounded drill inventory".to_vec(),
        abuse_rules: b"stop on abuse".to_vec(),
        retention_ms: EXIT_RETENTION,
        cancellation_export_ms,
        purge_lag_ms: 10,
        backup_deadline_ms: 20,
        permitted_residual_markers: vec![b"deletion-marker".to_vec(), b"retry-marker".to_vec()],
        recovery_targets: vec![b"rpo-zero-drill".to_vec()],
        incident_owner: b"lifecycle-owner".to_vec(),
        incident_contact: b"lifecycle-contact".to_vec(),
        notification_deadline_ms: 10,
        escalation_deadline_ms: 20,
        legal_review: b"legal-review-record".to_vec(),
        permitted_claims: b"no external admission claim".to_vec(),
        continue_criteria: b"continue".to_vec(),
        revise_criteria: b"revise".to_vec(),
        stop_criteria: b"stop".to_vec(),
    }
}

fn exit_signature(terms: &ExternalTermsV1, seed: u8) -> G1Signature {
    G1Signature {
        signer_identity: vec![seed],
        signer_key_id: [seed; 48],
        signed_terms_digest: terms.digest().unwrap(),
        signature: vec![seed; 4],
        signature_valid: true,
        human_verified: true,
        independent: true,
        exact_scope: true,
    }
}

fn exit_approval(terms: &ExternalTermsV1) -> ExternalApprovalV1 {
    ExternalApprovalV1 {
        tenant_id: terms.tenant_id,
        revision: terms.revision,
        terms_digest: terms.digest().unwrap(),
        founder: exit_signature(terms, 1),
        operations: exit_signature(terms, 2),
        legal: exit_signature(terms, 3),
        tenant_consent: TenantConsent {
            tenant_id: terms.tenant_id,
            revision: terms.revision,
            accepted_at_ms: 950,
            accepted_terms_digest: terms.digest().unwrap(),
            accepted: true,
            signature_valid: true,
            exact_scope: true,
            signature: vec![4],
        },
        g2: G2Disposition::Continue,
        rollout: RolloutAuthority {
            cohort: terms.cohort.clone(),
            terms_digest: terms.digest().unwrap(),
            build_digest: [5; 48],
            authorized: true,
            exact_scope: true,
        },
        issued_at_ms: 950,
        expires_at_ms: 1_900,
        revoked_at_ms: None,
    }
}

fn admitted_exit_terms(scope: &HostedScope, cancellation_export_ms: u64) -> ExternalTermsV1 {
    let terms = exit_terms(scope, cancellation_export_ms);
    assert_eq!(terms.custodians.len(), 2);
    assert_ne!(terms.custodians[0], terms.custodians[1]);
    let approval = exit_approval(&terms);
    let revoked = BTreeSet::new();
    let context = ExternalAdmissionContext {
        tenant_id: terms.tenant_id,
        scope: &terms.scope,
        revision: terms.revision,
        terms_digest: Some(terms.digest().unwrap()),
        build_digest: Some([5; 48]),
        trusted_time: TimeIntervalMs::new(EXIT_NOW, EXIT_NOW).unwrap(),
        revoked_signer_keys: &revoked,
    };
    evaluate_external_admission(&terms, &approval, context).unwrap();
    terms
}

fn retain_at(
    worker: &mut LifecycleWorker<TestStore>,
    fixture: &Fixture,
    input: &ProofSetInput,
    now_ms: u64,
) -> pqvcs_server_core::hosted_archive::ArchiveReceipt {
    let outcome = worker
        .retain_proof_set(
            fixture.client,
            &request("exit-archive"),
            input,
            now_ms,
            &fixture.scopes,
            &expected(input),
        )
        .unwrap();
    let HostOutcome::Accepted(receipt) = outcome else {
        panic!("archive failed: {outcome:?}")
    };
    receipt
}

fn artifact_from(
    outcome: HostOutcome<pqvcs_server_core::hosted_archive::ExportArtifact>,
) -> pqvcs_server_core::hosted_archive::ExportArtifact {
    match outcome {
        HostOutcome::Accepted(artifact) | HostOutcome::InertRetry(artifact) => artifact,
        other => panic!("export unavailable: {other:?}"),
    }
}

#[test]
fn m7exit_cutoff_before_expiry_exit_drill() {
    let mut fixture = exit_fixture(1, EXIT_CANCEL_EXPORT_SHORT);
    let terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_SHORT);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;
    assert_eq!(expiry, EXIT_NOW + EXIT_RETENTION);

    let export = artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("exit-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_010,
                &fixture.scopes,
            )
            .unwrap(),
    );
    let decoded = decode_export_package(&export.bytes).unwrap();
    assert_eq!(decoded.proof_ids, vec![receipt.proof_id]);
    assert_eq!(decoded.proof_sets.len(), 1);
    assert_eq!(decoded.proof_sets[0].objects.len(), input.objects.len() + 1);

    let initial = artifact_from(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("exit-export"),
                1_020,
                &fixture.scopes,
            )
            .unwrap(),
    );
    assert_eq!(initial.bytes, export.bytes);
    let mut chunks = initial.bytes.chunks(97);
    let mut portable_bytes = chunks.next().unwrap().to_vec();

    assert!(matches!(
        fixture
            .scopes
            .revoke_grant(
                fixture.admin,
                &fixture.scope,
                &request("exit-revoke-exporter"),
                CLIENT,
                HostedGrant::Exporter
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("exit-export"),
                1_030,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));

    let cancel = worker
        .cancel_exports(
            fixture.admin,
            &request("exit-cancel"),
            &fixture.scope,
            1_100,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancel) = cancel else {
        panic!("cancel failed: {cancel:?}")
    };
    assert_eq!(cancel.export_cutoff_ms, 1_200);
    let second_exporter = HostedCaller::enrolled(fixture.scope.team_id, EXIT_EXPORTER);

    // A queued creation request after cancellation is new paid work, even when
    // the surviving exit window still permits download of the frozen artifact.
    assert!(matches!(
        worker
            .create_export(
                second_exporter,
                &request("exit-queued-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_101,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));

    // Simulate service shutdown and restart before the resumed chunk. Only the
    // previously frozen artifact is downloaded; no replacement export is made.
    let restarted_store = worker.store_mut().clone();
    let mut restarted = LifecycleWorker::new(restarted_store);
    let resumed_artifact = artifact_from(
        restarted
            .download_export(
                second_exporter,
                &fixture.scope,
                &request("exit-export"),
                cancel.export_cutoff_ms,
                &fixture.scopes,
            )
            .unwrap(),
    );
    assert_eq!(resumed_artifact.bytes, export.bytes);
    for chunk in resumed_artifact.bytes.chunks(97).skip(1) {
        portable_bytes.extend_from_slice(chunk);
    }
    assert_eq!(portable_bytes, export.bytes);
    assert_eq!(
        evaluate_exit_access(
            TrustedServiceTime::at(cancel.export_cutoff_ms),
            expiry,
            Some(cancel.export_cutoff_ms),
        ),
        ExitAccess::Permitted
    );
    assert!(matches!(
        restarted
            .download_export(
                second_exporter,
                &fixture.scope,
                &request("exit-export"),
                cancel.export_cutoff_ms + 1,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));
    assert_eq!(
        evaluate_exit_access(
            TrustedServiceTime::Unknown,
            expiry,
            Some(cancel.export_cutoff_ms),
        ),
        ExitAccess::TimeUnavailable
    );

    let replay = verify_export_portable(&portable_bytes).unwrap();
    assert_eq!(replay.proof_count, 1);
    assert_eq!(replay.proof_ids, vec![receipt.proof_id]);
    let mut altered = portable_bytes.clone();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    assert!(verify_export_portable(&altered).is_err());
    let truncated = &portable_bytes[..portable_bytes.len() - 1];
    assert!(verify_export_portable(truncated).is_err());

    let deadlines = exit_deadlines(EXIT_NOW, EXIT_RETENTION, Some(1_100), 100, 10, 20).unwrap();
    assert_eq!(deadlines.expires_at_ms, expiry);
    assert_eq!(deadlines.cancellation_cutoff_ms, Some(1_200));
    assert_eq!(deadlines.backup_deadline_ms, expiry + 20);
    let mut ledger = CustodyCopyLedger::default();
    for (index, class) in HostedCopyClass::ALL.iter().copied().enumerate() {
        let custodian: &[u8] = if class == HostedCopyClass::Backup {
            b"backup-custodian"
        } else {
            b"data-custodian"
        };
        ledger
            .record_copy(class, custodian, format!("copy-{index}").as_bytes())
            .unwrap();
    }

    let early = restarted
        .run_purge(&request("exit-purge-equality"), &fixture.scope, expiry)
        .unwrap();
    assert!(
        matches!(early, HostOutcome::Accepted(ref report) if report.purged_proof_ids.is_empty())
    );
    assert!(restarted
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));

    let markers = terms.permitted_residual_markers.clone();
    assert!(ledger
        .purge_after_expiry(TrustedServiceTime::at(expiry), expiry, &markers)
        .is_err());
    let purge_report = ledger
        .purge_after_expiry(TrustedServiceTime::at(expiry + 1), expiry, &markers)
        .unwrap();
    assert_eq!(
        purge_report.class_outcomes.len(),
        HostedCopyClass::ALL.len()
    );
    assert!(!ledger.residuals_only());
    let backup_evidence = ledger
        .retire_backups(
            TrustedServiceTime::at(deadlines.backup_deadline_ms),
            deadlines.backup_deadline_ms,
            BackupKeyErasure::VerifiablePerItem,
            true,
        )
        .unwrap();
    assert_eq!(
        backup_evidence.custodians,
        vec![b"backup-custodian".to_vec()]
    );
    assert!(ledger.residuals_only());

    let purged = restarted
        .run_purge(&request("exit-purge-late"), &fixture.scope, expiry + 1)
        .unwrap();
    assert!(matches!(purged, HostOutcome::Accepted(ref report)
        if report.purged_proof_ids == vec![receipt.proof_id] && report.purged_exports == 1));
    assert!(!restarted
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));
    assert!(!matches!(
        restarted
            .download_export(
                second_exporter,
                &fixture.scope,
                &request("exit-export"),
                expiry + 2,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::Accepted(_) | HostOutcome::InertRetry(_)
    ));
}

#[test]
fn m7exit_expiry_before_cutoff_exact_and_plus_one_millisecond() {
    let fixture = exit_fixture(2, EXIT_CANCEL_EXPORT_LONG);
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;
    artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("long-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_010,
                &fixture.scopes,
            )
            .unwrap(),
    );
    let cancel = worker
        .cancel_exports(
            fixture.admin,
            &request("long-cancel"),
            &fixture.scope,
            1_100,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancel) = cancel else {
        panic!("cancel failed: {cancel:?}")
    };
    assert_eq!(cancel.export_cutoff_ms, 2_100);
    assert!(expiry < cancel.export_cutoff_ms);
    assert_eq!(
        evaluate_exit_access(
            TrustedServiceTime::at(expiry),
            expiry,
            Some(cancel.export_cutoff_ms)
        ),
        ExitAccess::Permitted
    );
    assert!(matches!(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("long-export"),
                expiry,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::InertRetry(_)
    ));
    assert_eq!(
        evaluate_exit_access(
            TrustedServiceTime::at(expiry + 1),
            expiry,
            Some(cancel.export_cutoff_ms)
        ),
        ExitAccess::RetentionExpired
    );
    assert!(matches!(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("long-export"),
                expiry + 1,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::RetentionExpired
    ));
}
