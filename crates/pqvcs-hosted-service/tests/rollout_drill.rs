//! M7-3.4 local rollout qualification drill. Control-plane timestamps are logical
//! fixture time; latency measurements use the local wall clock only to measure reducer
//! execution and never imply network, production-service or external-tenant evidence.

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

const EXIT_NOW: u64 = 1_000;
const EXIT_RETENTION: u64 = 500;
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
        HostedGrant::PolicyPublisher,
        HostedGrant::WitnessSubmitter,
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

use std::hint::black_box;
use std::time::{Duration, Instant};

use pqvcs_server_core::change_proof::canonical_policy_digest;
use pqvcs_server_core::config::ProfileSet;
use pqvcs_server_core::hosted_exit::{
    evaluate_exit_access, exit_deadlines, verify_export_portable, CustodyCopyLedger, ExitAccess,
    HostedCopyClass, TrustedServiceTime,
};
use pqvcs_server_core::hosted_incident::{
    evaluate_promotion_control, select_recovery_strategy, ChecklistItemStatus,
    DeploymentCutoverState, EvidenceState, ForwardRecoveryFacts, HostedIncidentError,
    PromotionDecision, PromotionHaltReason, PromotionStage, RecoveryApproval,
    RecoveryChecklistInput, RecoveryChecklistItem, RecoveryChecklistStep, RecoveryStrategy,
    RecoveryStrategyDecision, RolloutControlFacts,
};
use pqvcs_server_core::hosted_operations::{
    evaluate_saturation, summarize_availability, AlarmDetector, AlarmKind, AlarmTransition,
    CanaryKind, CanaryObservation, CanaryResult, Deployment, DetectorConfig, FairProgress,
    MetricPhase, OperationLatencyMeasurement, OperationOutcome, SampleWindow, SaturationLimits,
    SaturationMeasurement, ServiceOperation, ServiceReadiness,
};
use pqvcs_server_core::hosted_review::{
    ProofIngest, QueueFilter, ServiceProjection, SharedExceptionQueue,
};
use pqvcs_server_core::hosted_scope::ScopedPolicyRelease;
use pqvcs_server_core::hosted_witness::WitnessRosterPin;
use pqvcs_server_core::rec_codec::{HashAlg, SignedHeader, TypedId};
use pqvcs_server_core::roster_transition::{
    verify_witness_roster_pin, PolicyCommitFacts, PriorAuthorityFacts, RosterEpochScope,
    RosterPolicyPin, RosterScopePins, RosterTransition, RosterTransitionCut,
    RosterTransitionVerifier, VerifiedRosterEpoch,
};
use serde_json::json;

const WORKLOAD_DEADLINE_MS: u64 = 60_000;
const WORKLOAD_TOTAL: usize = 1_000;
const EXPECTED_NEGATIVES: usize = 36;

fn ceil_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos().div_ceil(1_000_000))
        .unwrap_or(u64::MAX)
        .max(1)
}

fn timed<T>(work: impl FnOnce() -> T) -> (u64, T) {
    let start = Instant::now();
    let out = work();
    (ceil_ms(start.elapsed()), out)
}

fn correlation(index: usize, negative: bool) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&(index as u64).to_be_bytes());
    out[8] = if negative { 0xee } else { 0x51 };
    out[15] = 1;
    out
}

fn outcome_of<T>(outcome: &HostOutcome<T>) -> OperationOutcome {
    match outcome {
        HostOutcome::Accepted(_) => OperationOutcome::HostAccepted,
        HostOutcome::InertRetry(_) => OperationOutcome::HostInertRetry,
        HostOutcome::Conflict => OperationOutcome::HostConflict,
        HostOutcome::DenyScope => OperationOutcome::HostDenyScope,
        HostOutcome::Incomplete => OperationOutcome::HostIncomplete,
        HostOutcome::Indeterminate => OperationOutcome::HostIndeterminate,
        HostOutcome::Unavailable => OperationOutcome::HostUnavailable,
        HostOutcome::RetentionExpired => OperationOutcome::HostRetentionExpired,
    }
}

fn measure_operation(
    operation: ServiceOperation,
    deployment: Deployment,
    index: usize,
    expected_negative: bool,
    scope: &HostedScope,
    work: impl FnOnce() -> OperationOutcome,
) -> OperationLatencyMeasurement {
    let outer = Instant::now();
    let (local_ms, result) = timed(work);
    // The adapter is in-memory and local-only. Canonical serialization, scoped-state
    // hashing and witness-pin hashing are measured separately as the local adapter's
    // transport, storage and witness cost centers; there is no network or external tenant IO.
    let (transport_ms, _) = timed(|| {
        black_box(scope.encode_vec().unwrap());
    });
    let (storage_ms, _) = timed(|| {
        black_box(pqvcs_server_core::change_proof::sha384(
            &produced().proof_bytes,
        ));
    });
    let (witness_ms, _) = timed(|| {
        black_box(pqvcs_server_core::change_proof::sha384(
            b"m7-rollout-witness-pin",
        ));
    });
    let independent_ms = ceil_ms(outer.elapsed());
    let mut phases = BTreeMap::new();
    phases.insert(MetricPhase::Local, local_ms);
    phases.insert(MetricPhase::Transport, transport_ms);
    phases.insert(MetricPhase::Storage, storage_ms);
    phases.insert(MetricPhase::Witness, witness_ms);
    let phase_sum = local_ms + transport_ms + storage_ms + witness_ms;
    let measurement = OperationLatencyMeasurement {
        operation,
        deployment,
        result,
        expected_negative,
        phase_durations_ms: phases,
        end_to_end_ms: independent_ms.max(phase_sum),
        deadline_ms: WORKLOAD_DEADLINE_MS,
        correlation_id: correlation(index, expected_negative),
    };
    measurement.validate().unwrap();
    measurement
}

fn policy_release(
    fixture: &Fixture,
    epoch: u64,
    version: u64,
    predecessor: Option<[u8; 48]>,
) -> ScopedPolicyRelease {
    let policy_bytes = format!("m7-rollout-policy-e{epoch}-v{version}").into_bytes();
    let digest = canonical_policy_digest(&policy_bytes);
    ScopedPolicyRelease {
        scope: fixture.scope.clone(),
        team_id: fixture.scope.team_id,
        repository: fixture.scope.repository.repository_id,
        branch_or_target: fixture.scope.target.clone(),
        policy_id: [61; 48],
        epoch,
        version,
        digest,
        predecessor_policy_digest: predecessor,
        policy_bytes,
        signer_key_id: [41; 48],
        bytes: format!("signed-release-e{epoch}-v{version}").into_bytes(),
    }
}

fn canary_observation(result: CanaryResult, seed: u8) -> CanaryObservation {
    CanaryObservation {
        kind: CanaryKind::Archive,
        result,
        correlation_id: [seed; 16],
        proof_digest: if result == CanaryResult::Pass {
            pqvcs_server_core::change_proof::sha384(&produced().proof_bytes)
        } else {
            [0; 48]
        },
        audit_event_digest: if result == CanaryResult::Pass {
            [seed.wrapping_add(1); 48]
        } else {
            [0; 48]
        },
        latency_ms: 20,
        deadline_ms: 60,
        time_ms: 1_040,
    }
}

fn all_present_rollout() -> RolloutControlFacts {
    RolloutControlFacts {
        readers_first: EvidenceState::Present,
        negotiated_capabilities: EvidenceState::Present,
        schema_floor: EvidenceState::Present,
        verified_backup: EvidenceState::Present,
        backup_digest: [31; 48],
        shadow_reads: EvidenceState::Present,
        synthetic_canary: EvidenceState::Present,
        canary_evidence_digest: [32; 48],
        control_comparison: EvidenceState::Present,
        exit_rehearsal: EvidenceState::Present,
        exit_rehearsal_digest: [33; 48],
        qualification_window: EvidenceState::Present,
        target_met: EvidenceState::Present,
        integrity_failure: false,
        active_alert: None,
    }
}

fn forward_facts() -> ForwardRecoveryFacts {
    ForwardRecoveryFacts {
        legacy_writers_fenced: true,
        compatible_reader_writer: true,
        data_and_fences_retained: true,
        new_authorized_pin_digest: [35; 48],
        writer_fence_digest: [36; 48],
    }
}

struct VectorVerifier {
    transition: RosterTransition,
    prior_policy: RosterPolicyPin,
    successor_policy: RosterPolicyPin,
    genesis_roster: [u8; 48],
}

impl VectorVerifier {
    fn scope() -> RosterEpochScope {
        RosterEpochScope {
            authority_domain: [1; 16],
            journal: [2; 16],
            repository: [3; 16],
            team: [9; 16],
            target: b"target-alpha".to_vec(),
            publication_log: [7; 16],
            origin: b"log.example/roster".to_vec(),
        }
    }

    fn cut() -> RosterTransitionCut {
        RosterTransitionCut {
            last_old_size: 11,
            last_old_root: TypedId {
                alg: HashAlg::Sha384,
                digest: vec![0x5a; 48],
            },
            last_old_receipt: [0x50; 48],
        }
    }
}

impl RosterTransitionVerifier for VectorVerifier {
    fn verify_transition_signature(
        &self,
        header: &SignedHeader,
        _payload: &[u8],
        signature_algorithm: &[u8],
        signature: &[u8],
    ) -> bool {
        signature_algorithm == header.algorithm && signature == b"valid signature"
    }

    fn authority_facts(
        &self,
        _transition: &RosterTransition,
        evidence: &[u8],
    ) -> Option<PriorAuthorityFacts> {
        (evidence == b"authority").then(|| PriorAuthorityFacts {
            scope: Self::scope(),
            policy: self.prior_policy,
            from_epoch: self.transition.from_epoch,
            from_roster: self.genesis_roster,
            previous_transition: self.transition.previous_transition,
            cut: Self::cut(),
            signer_key_ids: vec![[0x4d; 48]],
        })
    }

    fn policy_commit_facts(
        &self,
        _transition: &RosterTransition,
        transition_id: &[u8; 48],
        evidence: &[u8],
    ) -> Option<PolicyCommitFacts> {
        (evidence == b"policy").then(|| PolicyCommitFacts {
            scope: Self::scope(),
            prior_policy: self.prior_policy,
            successor_policy: self.successor_policy,
            transition_id: *transition_id,
            to_roster: self.transition.to_roster,
            cut: Self::cut(),
        })
    }
}

fn verify_roster_rotation() -> (VerifiedRosterEpoch, WitnessRosterPin) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/m7/roster-transition-vectors");
    let genesis_bytes = std::fs::read(root.join("genesis-roster.bin")).unwrap();
    let package_bytes = std::fs::read(root.join("accept-epoch-1.bin")).unwrap();
    let target = b"target-alpha".to_vec();
    let origin = b"log.example/roster".to_vec();
    let publisher = b"pub+zzzz".to_vec();
    let signer_key_ids = vec![[0x4d; 48]];
    let prior_policy = RosterPolicyPin {
        policy_id: [0x1f; 48],
        digest: [0x28; 48],
        epoch: 7,
    };
    let pins = RosterScopePins {
        profiles: ProfileSet::all(),
        authority_domain: [1; 16],
        journal: [2; 16],
        repository: [3; 16],
        team: [9; 16],
        target: &target,
        publication_log: [7; 16],
        origin: &origin,
        policy: prior_policy,
        policy_signer_key_ids: &signer_key_ids,
        witness_publisher_note_key: &publisher,
    };
    let genesis = VerifiedRosterEpoch::genesis(&genesis_bytes, &pins).unwrap();
    let package =
        pqvcs_server_core::roster_transition::SignedTransitionPackage::decode(&package_bytes)
            .unwrap();
    let verifier = VectorVerifier {
        transition: package.transition.clone(),
        prior_policy,
        successor_policy: RosterPolicyPin {
            policy_id: [0x1f; 48],
            digest: [0x29; 48],
            epoch: 8,
        },
        genesis_roster: genesis.roster_digest(),
    };
    let rotated = genesis
        .verify_transition(&package_bytes, &pins, &verifier)
        .unwrap();
    assert_eq!(rotated.roster().epoch, 1);
    assert_eq!(rotated.continuity_floor(), 11);
    assert_eq!(
        rotated.roster_digest(),
        [
            0x99, 0xa4, 0xd1, 0x47, 0x35, 0x9c, 0x96, 0xea, 0x54, 0x03, 0x29, 0x24, 0x2f, 0x5d,
            0xfa, 0x43, 0x19, 0xdd, 0xf2, 0x5b, 0xbb, 0x74, 0xb6, 0x38, 0x5e, 0x66, 0x56, 0x7e,
            0x43, 0x7e, 0xc2, 0x60, 0x80, 0x2a, 0x2c, 0xcb, 0xcb, 0x23, 0x74, 0xa2, 0x7d, 0x73,
            0x07, 0x32, 0xa4, 0xbf, 0x0b, 0x09
        ]
    );
    let pin = WitnessRosterPin {
        digest: rotated.roster_digest(),
        epoch: rotated.roster().epoch,
        q: rotated.roster().q,
        f: rotated.roster().f,
        operators: rotated
            .roster()
            .operators
            .iter()
            .map(|operator| operator.id)
            .collect(),
    };
    verify_witness_roster_pin(&pin, &rotated).unwrap();
    (rotated, pin)
}

fn sample(
    sequence: u64,
    integrity_violation: bool,
    missing: bool,
    capacity_millipercent: u32,
) -> SampleWindow {
    let start = 1 + (sequence - 1) * 15_000;
    SampleWindow {
        sequence,
        start_ms: start,
        end_ms: start + 15_000,
        sample_received: !missing,
        samples_in_window: if missing { 0 } else { 25 },
        readiness: if missing {
            ServiceReadiness::NotReady
        } else {
            ServiceReadiness::Ready
        },
        unexpected_failure_bps: 0,
        capacity_millipercent: if missing { 0 } else { capacity_millipercent },
        oldest_request_age_ms: if missing { 0 } else { 5 },
        oldest_retry_age_ms: if missing { 0 } else { 5 },
        queue_depth: if missing { 0 } else { 2 },
        oldest_job_age_ms: if missing { 0 } else { 5 },
        witness_lag_ms: if missing { 0 } else { 5 },
        export_time_remaining_ms: if missing { 0 } else { 1_000 },
        backup_lag_ms: if missing { 0 } else { 5 },
        fair_progress: if missing {
            FairProgress::Unknown
        } else {
            FairProgress::Preserved
        },
        telemetry_sink_available: !missing,
        integrity_violation,
        cross_scope_access: false,
        fork_evidence: false,
        purge_deadline_missed: false,
        purge_safety_floor_violation: false,
    }
}

type AlertTimeline = Vec<(String, u64)>;

fn alert_evidence() -> (AlertTimeline, AlertTimeline) {
    let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
    let mut alerted = Vec::new();
    let mut owner_review_required = Vec::new();
    for (sequence, integrity, missing, capacity) in [
        (1, false, false, 40_000),
        (2, true, false, 40_000),
        (3, false, false, 80_000),
        (4, false, false, 40_000),
        (5, false, false, 40_000),
        (6, false, true, 0),
        (7, false, true, 0),
        (8, false, true, 0),
    ] {
        let update = detector
            .observe(sample(sequence, integrity, missing, capacity))
            .unwrap();
        for transition in update.transitions {
            match transition {
                AlarmTransition::Alerted(alarm) => {
                    alerted.push((alarm.kind.as_str().to_owned(), alarm.since_ms));
                }
                AlarmTransition::OwnerReviewRequired(alarm) => {
                    owner_review_required.push((alarm.kind.as_str().to_owned(), alarm.since_ms));
                }
                AlarmTransition::Cleared { .. } => {}
            }
        }
    }
    (alerted, owner_review_required)
}

fn checklist_items() -> Vec<RecoveryChecklistItem> {
    RecoveryChecklistStep::all()
        .iter()
        .enumerate()
        .map(|(index, step)| RecoveryChecklistItem {
            step: *step,
            status: ChecklistItemStatus::Complete,
            completed_ms: 1_000 + index as u64,
            evidence_digest: [50 + index as u8; 48],
        })
        .collect()
}

fn approval(role: pqvcs_server_core::hosted_incident::IncidentRole, seed: u8) -> RecoveryApproval {
    RecoveryApproval {
        incident_digest: [71; 48],
        scope_digest: [72; 48],
        recovery_plan_digest: [73; 48],
        actor_alias: [seed; 16],
        role,
        approval_digest: [seed + 20; 48],
        not_before_ms: 500,
        approved_at_ms: 1_000,
        expires_at_ms: 10_000,
        revoked: false,
    }
}

fn retain_once(
    worker: &mut LifecycleWorker<TestStore>,
    fixture: &Fixture,
    input: &ProofSetInput,
    request_text: &str,
) -> pqvcs_server_core::hosted_archive::ArchiveReceipt {
    let outcome = worker
        .retain_proof_set(
            fixture.client,
            &request(request_text),
            input,
            EXIT_NOW,
            &fixture.scopes,
            &expected(input),
        )
        .unwrap();
    let (HostOutcome::Accepted(receipt) | HostOutcome::InertRetry(receipt)) = outcome else {
        panic!("archive setup failed: {outcome:?}")
    };
    receipt
}

fn export_once(
    worker: &mut LifecycleWorker<TestStore>,
    fixture: &Fixture,
    proof_id: [u8; 48],
    request_text: &str,
) -> pqvcs_server_core::hosted_archive::ExportArtifact {
    let outcome = worker
        .create_export(
            fixture.client,
            &request(request_text),
            &fixture.scope,
            &[proof_id],
            1_010,
            &fixture.scopes,
        )
        .unwrap();
    let (HostOutcome::Accepted(artifact) | HostOutcome::InertRetry(artifact)) = outcome else {
        panic!("export setup failed: {outcome:?}")
    };
    artifact
}

#[test]
fn m7rollout_design6_load_abort_rotation_forward_recovery_and_exit() {
    let mut alpha = exit_fixture(7, EXIT_CANCEL_EXPORT_LONG);
    let mut beta = exit_fixture(8, EXIT_CANCEL_EXPORT_LONG);
    let mut worker = worker();
    let alpha_input = input(&alpha.scope);
    let beta_input = input(&beta.scope);
    let alpha_receipt = retain_once(&mut worker, &alpha, &alpha_input, "rollout-alpha-archive");
    let beta_receipt = retain_once(&mut worker, &beta, &beta_input, "rollout-beta-archive");
    let alpha_export = export_once(
        &mut worker,
        &alpha,
        alpha_receipt.proof_id,
        "rollout-alpha-export",
    );
    let _beta_export = export_once(
        &mut worker,
        &beta,
        beta_receipt.proof_id,
        "rollout-beta-export",
    );

    // Readers-first, side-effect-free shadow reads and a passing synthetic canary are
    // explicit manual gates; the reducer never performs automatic promotion.
    let passing_canary = canary_observation(CanaryResult::Pass, 81);
    let failed_canary = canary_observation(CanaryResult::Fail, 82);
    passing_canary.validate().unwrap();
    failed_canary.validate().unwrap();
    assert_eq!(passing_canary.kind, CanaryKind::Archive);
    assert!(passing_canary.latency_ms <= passing_canary.deadline_ms);
    let mut rollout = all_present_rollout();
    rollout.canary_evidence_digest = passing_canary.proof_digest;
    let readers_decision = evaluate_promotion_control(PromotionStage::Readers, &rollout).unwrap();
    assert_eq!(
        readers_decision.decision,
        PromotionDecision::ManualApprovalRequired
    );
    assert!(!readers_decision.automatic_promotion);

    // Initial policy/witness/review/lifecycle state used by the measured retry/read mix.
    let alpha_policy = policy_release(&alpha, 0, 1, None);
    let beta_policy = policy_release(&beta, 0, 1, None);
    assert!(matches!(
        alpha
            .scopes
            .publish_policy(
                alpha.client,
                &alpha.scope,
                &request("alpha-policy"),
                alpha_policy.clone()
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        beta.scopes
            .publish_policy(
                beta.client,
                &beta.scope,
                &request("beta-policy"),
                beta_policy.clone()
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        alpha
            .scopes
            .submit_witness_request(
                alpha.client,
                &alpha.scope,
                &request("alpha-witness"),
                b"witness-request-alpha"
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        beta.scopes
            .submit_witness_request(
                beta.client,
                &beta.scope,
                &request("beta-witness"),
                b"witness-request-beta"
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        worker
            .run_purge(&request("alpha-purge"), &alpha.scope, 1_020)
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        worker
            .run_purge(&request("beta-purge"), &beta.scope, 1_020)
            .unwrap(),
        HostOutcome::Accepted(_)
    ));

    let service_projection = ServiceProjection::new(
        b"archive-ready".to_vec(),
        b"witness-ready".to_vec(),
        b"policy-ready".to_vec(),
    )
    .unwrap();
    let mut alpha_review = SharedExceptionQueue::new();
    let mut beta_review = SharedExceptionQueue::new();
    for (queue, fixture) in [(&mut alpha_review, &alpha), (&mut beta_review, &beta)] {
        queue
            .set_trust_anchors(fixture.scope.clone(), produced().trust_anchors.clone())
            .unwrap();
        let ingest = ProofIngest::new(
            format!("review-setup-{}", fixture.scope.team_id[0]).into_bytes(),
            produced().proof_bytes.clone(),
            service_projection.clone(),
            1_030,
        )
        .unwrap();
        queue.ingest_proof(&fixture.scope, &ingest).unwrap();
    }

    // Shadow reads are executed, not merely asserted as a control fact. They read
    // policy, audit metadata and a frozen export while both the control-plane mutation
    // count and lifecycle state/fence snapshot remain byte-for-byte unchanged.
    let alpha_mutations_before = alpha.scopes.mutation_count(&alpha.scope);
    let beta_mutations_before = beta.scopes.mutation_count(&beta.scope);
    let lifecycle_before = worker.store_mut().state.clone();
    assert!(matches!(
        alpha.scopes.read_policy(alpha.client, &alpha.scope),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        beta.scopes.read_policy(beta.client, &beta.scope),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        alpha.scopes.read_audit(alpha.admin, &alpha.scope),
        HostOutcome::Accepted(_)
    ));
    let shadow_download = worker
        .download_export(
            alpha.client,
            &alpha.scope,
            &request("rollout-alpha-export"),
            1_100,
            &alpha.scopes,
        )
        .unwrap();
    let (HostOutcome::Accepted(shadow_artifact) | HostOutcome::InertRetry(shadow_artifact)) =
        shadow_download
    else {
        panic!("shadow download failed: {shadow_download:?}")
    };
    assert_eq!(shadow_artifact.bytes, alpha_export.bytes);
    assert_eq!(
        alpha.scopes.mutation_count(&alpha.scope),
        alpha_mutations_before
    );
    assert_eq!(
        beta.scopes.mutation_count(&beta.scope),
        beta_mutations_before
    );
    assert_eq!(worker.store_mut().state, lifecycle_before);
    for stage in [
        PromotionStage::ShadowReads,
        PromotionStage::Canary,
        PromotionStage::Activation,
    ] {
        let decision = evaluate_promotion_control(stage, &rollout).unwrap();
        assert_eq!(decision.decision, PromotionDecision::ManualApprovalRequired);
        assert!(!decision.automatic_promotion);
    }

    // The frozen design-6 mix sums to exactly 1,000 eligible operations. Every loop
    // alternates tenants and the two enrolled client identities. Mutations are exact
    // retries after one unmeasured setup write, which exercises idempotent hot-path load
    // without unbounded fixture growth.
    let mut measurements = Vec::new();
    let mut push = |measurement: OperationLatencyMeasurement| measurements.push(measurement);
    let mut index = 0usize;
    let workload_started = Instant::now();

    for i in 0..40 {
        let fixture = if i % 2 == 0 { &mut alpha } else { &mut beta };
        let scope = fixture.scope.clone();
        let scopes = &mut fixture.scopes;
        let client_grants = BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::PolicyPublisher,
            HostedGrant::WitnessSubmitter,
            HostedGrant::EvidenceWriter,
            HostedGrant::EvidenceReader,
            HostedGrant::Exporter,
        ]);
        let exporter_grants = BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::EvidenceReader,
            HostedGrant::Exporter,
        ]);
        let measurement = measure_operation(
            ServiceOperation::Enroll,
            Deployment::Active,
            index,
            false,
            &scope,
            || {
                outcome_of(
                    &scopes
                        .enroll(
                            &request("exit-enroll"),
                            exit_enrollment(&scope, EXIT_RETENTION, EXIT_CANCEL_EXPORT_LONG),
                            vec![
                                (
                                    ADMIN,
                                    BTreeSet::from([
                                        HostedGrant::EnrolledReader,
                                        HostedGrant::RetentionAdministrator,
                                        HostedGrant::AuditReader,
                                    ]),
                                ),
                                (CLIENT, client_grants.clone()),
                                (EXIT_EXPORTER, exporter_grants),
                            ],
                        )
                        .unwrap(),
                )
            },
        );
        push(measurement);
        index += 1;
    }

    for i in 0..160 {
        let fixture = if i % 2 == 0 { &mut alpha } else { &mut beta };
        let scope = fixture.scope.clone();
        let client = fixture.client;
        let scopes = &mut fixture.scopes;
        let release = if i % 2 == 0 {
            alpha_policy.clone()
        } else {
            beta_policy.clone()
        };
        let measurement = measure_operation(
            ServiceOperation::PolicyPublish,
            Deployment::Active,
            index,
            false,
            &scope,
            || {
                outcome_of(
                    &scopes
                        .publish_policy(
                            client,
                            &scope,
                            &request(if i % 2 == 0 {
                                "alpha-policy"
                            } else {
                                "beta-policy"
                            }),
                            release,
                        )
                        .unwrap(),
                )
            },
        );
        push(measurement);
        index += 1;
    }

    for i in 0..200 {
        let fixture = if i % 2 == 0 { &mut alpha } else { &mut beta };
        let scope = fixture.scope.clone();
        let client = fixture.client;
        let scopes = &mut fixture.scopes;
        let measurement = measure_operation(
            ServiceOperation::WitnessSubmit,
            Deployment::Active,
            index,
            false,
            &scope,
            || {
                outcome_of(
                    &scopes
                        .submit_witness_request(
                            client,
                            &scope,
                            &request(if i % 2 == 0 {
                                "alpha-witness"
                            } else {
                                "beta-witness"
                            }),
                            if i % 2 == 0 {
                                b"witness-request-alpha"
                            } else {
                                b"witness-request-beta"
                            },
                        )
                        .unwrap(),
                )
            },
        );
        push(measurement);
        index += 1;
    }

    for i in 0..160 {
        let fixture = if i % 2 == 0 { &mut alpha } else { &mut beta };
        let proof_input = if i % 2 == 0 {
            &alpha_input
        } else {
            &beta_input
        };
        let measurement = measure_operation(
            ServiceOperation::Archive,
            Deployment::Active,
            index,
            false,
            &fixture.scope,
            || {
                outcome_of(
                    &worker
                        .retain_proof_set(
                            fixture.client,
                            &request(if i % 2 == 0 {
                                "rollout-alpha-archive"
                            } else {
                                "rollout-beta-archive"
                            }),
                            proof_input,
                            EXIT_NOW,
                            &fixture.scopes,
                            &expected(proof_input),
                        )
                        .unwrap(),
                )
            },
        );
        push(measurement);
        index += 1;
    }

    for i in 0..160 {
        let fixture = if i % 2 == 0 { &mut alpha } else { &mut beta };
        let queue = if i % 2 == 0 {
            &mut alpha_review
        } else {
            &mut beta_review
        };
        let measurement = measure_operation(
            ServiceOperation::Read,
            Deployment::Readers,
            index,
            false,
            &fixture.scope,
            || {
                let rows = queue.list(&fixture.scope, &QueueFilter::default());
                if rows.is_empty() {
                    OperationOutcome::HostIncomplete
                } else {
                    OperationOutcome::HostAccepted
                }
            },
        );
        push(measurement);
        index += 1;
    }

    for i in 0..80 {
        let fixture = if i % 2 == 0 { &mut alpha } else { &mut beta };
        let proof_id = if i % 2 == 0 {
            alpha_receipt.proof_id
        } else {
            beta_receipt.proof_id
        };
        let caller = if (i / 2) % 2 == 0 {
            fixture.client
        } else {
            HostedCaller::enrolled(fixture.scope.team_id, EXIT_EXPORTER)
        };
        let measurement = measure_operation(
            ServiceOperation::Export,
            Deployment::Active,
            index,
            false,
            &fixture.scope,
            || {
                outcome_of(
                    &worker
                        .create_export(
                            caller,
                            &request(if i % 2 == 0 {
                                "rollout-alpha-export"
                            } else {
                                "rollout-beta-export"
                            }),
                            &fixture.scope,
                            &[proof_id],
                            1_010,
                            &fixture.scopes,
                        )
                        .unwrap(),
                )
            },
        );
        push(measurement);
        index += 1;
    }

    for i in 0..80 {
        let fixture = if i % 2 == 0 { &mut alpha } else { &mut beta };
        let caller = if (i / 2) % 2 == 0 {
            fixture.client
        } else {
            HostedCaller::enrolled(fixture.scope.team_id, EXIT_EXPORTER)
        };
        let measurement = measure_operation(
            ServiceOperation::Download,
            Deployment::Active,
            index,
            false,
            &fixture.scope,
            || {
                outcome_of(
                    &worker
                        .download_export(
                            caller,
                            &fixture.scope,
                            &request(if i % 2 == 0 {
                                "rollout-alpha-export"
                            } else {
                                "rollout-beta-export"
                            }),
                            1_100,
                            &fixture.scopes,
                        )
                        .unwrap(),
                )
            },
        );
        push(measurement);
        index += 1;
    }

    for i in 0..60 {
        let fixture = if i % 2 == 0 { &mut alpha } else { &mut beta };
        let measurement = measure_operation(
            ServiceOperation::Lifecycle,
            Deployment::Active,
            index,
            false,
            &fixture.scope,
            || {
                outcome_of(
                    &worker
                        .run_purge(
                            &request(if i % 2 == 0 {
                                "alpha-purge"
                            } else {
                                "beta-purge"
                            }),
                            &fixture.scope,
                            1_020,
                        )
                        .unwrap(),
                )
            },
        );
        push(measurement);
        index += 1;
    }

    for i in 0..60 {
        let fixture = if i % 2 == 0 { &mut alpha } else { &mut beta };
        let measurement = measure_operation(
            ServiceOperation::AuditRead,
            Deployment::Readers,
            index,
            false,
            &fixture.scope,
            || {
                let outcome = fixture.scopes.read_audit(fixture.admin, &fixture.scope);
                outcome_of(&outcome)
            },
        );
        push(measurement);
        index += 1;
    }
    drop(push);
    let workload_duration_ms = ceil_ms(workload_started.elapsed());
    assert_eq!(measurements.len(), WORKLOAD_TOTAL);

    // Planned negatives are additional to the 1,000 eligible operations and therefore
    // excluded from the denominator rather than silently lowering it.
    for negative in 0..EXPECTED_NEGATIVES {
        let fixture = if negative % 2 == 0 {
            &mut alpha
        } else {
            &mut beta
        };
        let measurement = measure_operation(
            ServiceOperation::Read,
            Deployment::Readers,
            WORKLOAD_TOTAL + negative,
            true,
            &fixture.scope,
            || {
                let missing = HostedCaller::enrolled([99; 16], [99; 16]);
                outcome_of(&fixture.scopes.read_audit(missing, &fixture.scope))
            },
        );
        assert_eq!(measurement.result, OperationOutcome::HostDenyScope);
        measurements.push(measurement);
    }

    let summary = summarize_availability(&measurements).unwrap();
    assert_eq!(summary.eligible_operations, 1_000);
    assert_eq!(summary.unexpected_failures, 0);
    assert_eq!(summary.completed_within_deadline, 1_000);
    assert!(summary.meets_99_percent_target());
    for phase in [
        MetricPhase::Local,
        MetricPhase::Transport,
        MetricPhase::Storage,
        MetricPhase::Witness,
    ] {
        assert!(summary.phase_percentiles_ms.contains_key(&phase));
    }

    let measured_retry_age_ms = measurements
        .iter()
        .filter(|measurement| measurement.result == OperationOutcome::HostInertRetry)
        .map(|measurement| measurement.end_to_end_ms)
        .max()
        .unwrap_or(1);
    let export_time_remaining_ms = alpha_receipt.expires_at_ms.saturating_sub(1_100).max(1);
    let local_queue_depth =
        u32::try_from(alpha_review.subject_count() + beta_review.subject_count()).unwrap();
    let saturation = SaturationMeasurement {
        request_age_ms: measurements.iter().map(|m| m.end_to_end_ms).max().unwrap(),
        retry_age_ms: measured_retry_age_ms,
        queue_depth: local_queue_depth,
        // The local adapter is synchronous and has no external witness or backup service.
        // One millisecond is the measurement floor for those absent asynchronous ages.
        oldest_job_age_ms: 1,
        witness_lag_ms: 1,
        export_time_remaining_ms,
        backup_lag_ms: 1,
    };
    let saturation_limits = SaturationLimits {
        max_request_age_ms: 60_000,
        max_retry_age_ms: 60_000,
        max_queue_depth: 128,
        max_oldest_job_age_ms: 60_000,
        max_witness_lag_ms: 60_000,
        max_export_time_remaining_ms: 86_400_000,
        max_backup_lag_ms: 60_000,
    };
    assert!(evaluate_saturation(&saturation, &saturation_limits)
        .unwrap()
        .is_empty());
    let (alerts, owner_review) = alert_evidence();
    assert!(alerts
        .iter()
        .any(|(kind, _)| kind == AlarmKind::IntegrityViolation.as_str()));
    assert!(alerts
        .iter()
        .any(|(kind, _)| kind == AlarmKind::MissingSamples.as_str()));
    assert!(alerts
        .iter()
        .any(|(kind, _)| kind == AlarmKind::CapacitySaturation.as_str()));
    assert!(owner_review
        .iter()
        .any(|(kind, _)| kind == AlarmKind::IntegrityViolation.as_str()));

    // A failed canary before successor commit halts and permits only compatible-binary
    // rollback with data/fences retained. Re-reading the retained archive as an exact
    // retry proves the rollback did not roll back data.
    let mut failed = rollout;
    failed.synthetic_canary = EvidenceState::Failed;
    let halted_before = evaluate_promotion_control(PromotionStage::Canary, &failed).unwrap();
    assert_eq!(
        halted_before.decision,
        PromotionDecision::Halt(PromotionHaltReason::FailedEvidence("synthetic-canary"))
    );
    assert_eq!(
        select_recovery_strategy(
            DeploymentCutoverState::BeforeSuccessorCommit,
            RecoveryStrategy::CompatibleBinaryRollback,
            &forward_facts(),
        )
        .unwrap(),
        RecoveryStrategyDecision::CompatibleRollbackPermitted
    );
    assert_eq!(
        select_recovery_strategy(
            DeploymentCutoverState::BeforeSuccessorCommit,
            RecoveryStrategy::HistoryRollback,
            &forward_facts(),
        )
        .unwrap_err(),
        HostedIncidentError::DestructiveRollback
    );
    let retained_after_rollback = worker
        .retain_proof_set(
            alpha.client,
            &request("rollout-alpha-archive"),
            &alpha_input,
            EXIT_NOW,
            &alpha.scopes,
            &expected(&alpha_input),
        )
        .unwrap();
    assert!(matches!(
        retained_after_rollback,
        HostOutcome::InertRetry(_)
    ));
    let export_after_rollback = worker
        .download_export(
            alpha.client,
            &alpha.scope,
            &request("rollout-alpha-export"),
            1_100,
            &alpha.scopes,
        )
        .unwrap();
    let (HostOutcome::Accepted(rollback_artifact) | HostOutcome::InertRetry(rollback_artifact)) =
        export_after_rollback
    else {
        panic!("post-rollback export read failed: {export_after_rollback:?}")
    };
    assert_eq!(rollback_artifact.bytes, alpha_export.bytes);

    // Rotate the witness roster through the frozen authorized epoch-1 transition vector.
    let (rotated, roster_pin) = verify_roster_rotation();

    // After the successor commit, the same failed canary is forward-recovery-only.
    // Compatible rollback and history rollback are both prohibited.
    let halted_after = evaluate_promotion_control(PromotionStage::Canary, &failed).unwrap();
    assert_eq!(
        halted_after.decision,
        PromotionDecision::Halt(PromotionHaltReason::FailedEvidence("synthetic-canary"))
    );
    assert_eq!(
        select_recovery_strategy(
            DeploymentCutoverState::AfterSuccessorCommit,
            RecoveryStrategy::CompatibleBinaryRollback,
            &forward_facts(),
        )
        .unwrap_err(),
        HostedIncidentError::RollbackAfterSuccessorCommit
    );
    assert_eq!(
        select_recovery_strategy(
            DeploymentCutoverState::AfterSuccessorCommit,
            RecoveryStrategy::HistoryRollback,
            &forward_facts(),
        )
        .unwrap_err(),
        HostedIncidentError::DestructiveRollback
    );
    assert_eq!(
        select_recovery_strategy(
            DeploymentCutoverState::AfterSuccessorCommit,
            RecoveryStrategy::ForwardRecovery,
            &forward_facts(),
        )
        .unwrap(),
        RecoveryStrategyDecision::ForwardRecoveryPermitted
    );

    // Complete the ordered recovery checklist and dual approval before a manual routing switch.
    let permit =
        pqvcs_server_core::hosted_incident::evaluate_recovery_checklist(RecoveryChecklistInput {
            items: &checklist_items(),
            scope_digest: [72; 48],
            incident_digest: [71; 48],
            recovery_plan_digest: [73; 48],
            dual_approvals: &[
                approval(
                    pqvcs_server_core::hosted_incident::IncidentRole::RecoveryOwner,
                    21,
                ),
                approval(
                    pqvcs_server_core::hosted_incident::IncidentRole::SecurityCustodyOwner,
                    22,
                ),
            ],
            old_writers_fenced: true,
            client_traffic_disabled: true,
            evaluation_time_ms: 2_000,
        })
        .unwrap();
    assert!(!permit.automatic_switch);

    // Perform a forward write on recovered state, then prove a stale pre-write fence
    // cannot commit over it. This is the durable writer-fence check, not a process kill.
    let fence_before = worker.store_mut().state.clone().unwrap();
    let recovered_export = export_once(
        &mut worker,
        &alpha,
        alpha_receipt.proof_id,
        "rollout-forward-export",
    );
    let fence_after = worker.store_mut().state.clone().unwrap();
    assert!(fence_after.revision > fence_before.revision);
    assert!(fence_after.fence.get() > fence_before.fence.get());
    let stale_write = worker.store_mut().commit(
        b"pqvcs/hosted/archive-state/v1",
        fence_before.revision,
        fence_before.fence,
        FenceToken::new(fence_before.fence.get() + 1),
        b"stale-legacy-writer",
        b"stale-audit",
        &[],
    );
    assert!(matches!(
        stale_write,
        Err(StorageFailure::GenerationMismatch { .. }) | Err(StorageFailure::FenceMismatch { .. })
    ));

    // Repeat portable exit on recovered post-canary state and replay the exact bytes offline.
    let downloaded = worker
        .download_export(
            alpha.client,
            &alpha.scope,
            &request("rollout-forward-export"),
            1_100,
            &alpha.scopes,
        )
        .unwrap();
    let (HostOutcome::Accepted(portable) | HostOutcome::InertRetry(portable)) = downloaded else {
        panic!("recovered download failed: {downloaded:?}")
    };
    assert_eq!(portable.bytes, recovered_export.bytes);
    assert_ne!(portable.bytes, alpha_export.bytes);
    let replay = verify_export_portable(&portable.bytes).unwrap();
    assert_eq!(replay.proof_count, 1);
    assert_eq!(replay.proof_ids, vec![alpha_receipt.proof_id]);
    assert_eq!(
        evaluate_exit_access(
            TrustedServiceTime::at(1_100),
            alpha_receipt.expires_at_ms,
            None,
        ),
        ExitAccess::Permitted
    );
    let deadlines = exit_deadlines(EXIT_NOW, EXIT_RETENTION, None, 100, 10, 20).unwrap();
    assert_eq!(deadlines.expires_at_ms, alpha_receipt.expires_at_ms);
    let mut ledger = CustodyCopyLedger::default();
    for class in HostedCopyClass::ALL {
        ledger
            .record_copy(class, b"local-drill-custodian", b"copy")
            .unwrap();
    }

    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let digest = |bytes: &[u8]| hex(&pqvcs_server_core::change_proof::sha384(bytes));
    let family_counts = json!({
        "enrollment": 40,
        "policy-publish": 160,
        "witness": 200,
        "archive": 160,
        "review": 160,
        "export": 80,
        "download": 80,
        "lifecycle": 60,
        "audit": 60
    });
    let phase_json = summary
        .phase_percentiles_ms
        .iter()
        .map(|(phase, values)| {
            (
                phase.as_str().to_owned(),
                json!({"p50": values[0], "p95": values[1], "p99": values[2]}),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let evidence = json!({
        "schema": "pqvcs-m7-rollout-drill-evidence/v1",
        "task": "M7-3.4",
        "realQualificationEvidence": false,
        "syntheticOnly": true,
        "externalTenantData": false,
        "g2ApprovalClaimed": false,
        "durationMs": workload_duration_ms,
        "targetDurationMs": 1_800_000,
        "sampleIntervalMs": 15_000,
        "latencyMeasurement": {
            "clock": "local wall clock around reducer invocations",
            "resolution": "milliseconds rounded up with a one-millisecond minimum",
            "localAdapterCostCenters": ["local reducer execution", "canonical serialization", "scoped-state hashing", "witness-pin hashing"],
            "networkOrProductionService": false
        },
        "tenants": 2,
        "clientsPerTenant": 2,
        "operationMix": family_counts,
        "availability": {
            "eligibleOperations": summary.eligible_operations,
            "excludedExpectedNegativeOperations": EXPECTED_NEGATIVES,
            "completedWithinDeadline": summary.completed_within_deadline,
            "unexpectedFailures": summary.unexpected_failures,
            "availabilityPercent": 100.0,
            "endToEnd": {
                "p50": summary.end_to_end_p50_ms,
                "p95": summary.end_to_end_p95_ms,
                "p99": summary.end_to_end_p99_ms
            },
            "phases": phase_json,
        },
        "resourceCeilings": {
            "oldestRequestAgeMs": saturation.request_age_ms,
            "oldestRetryAgeMs": saturation.retry_age_ms,
            "queueDepth": saturation.queue_depth,
            "oldestJobAgeMs": saturation.oldest_job_age_ms,
            "witnessLagMs": saturation.witness_lag_ms,
            "exportTimeRemainingMs": saturation.export_time_remaining_ms,
            "backupLagMs": saturation.backup_lag_ms,
            "limitsBreached": [],
            "measurementBoundary": "synchronous local adapter; absent asynchronous queue witness and backup ages use the one-millisecond measurement floor"
        },
        "alerts": {
            "alerted": alerts,
            "ownerReviewRequired": owner_review
        },
        "rollout": {
            "readersFirst": true,
            "shadowReads": "executed-with-zero-mutations",
            "syntheticCanary": true,
            "automaticPromotion": false,
            "failedCanaryBeforeRotation": "compatible-rollback-permitted",
            "failedCanaryAfterRotation": "forward-recovery-only"
        },
        "rotation": {
            "vector": "docs/m7/roster-transition-vectors/accept-epoch-1.bin",
            "rosterEpoch": rotated.roster().epoch,
            "continuityFloor": rotated.continuity_floor(),
            "rosterDigest": hex(&rotated.roster_digest()),
            "witnessPinDigest": hex(&roster_pin.digest)
        },
        "recovery": {
            "historyRollback": "prohibited",
            "compatibleRollbackAfterSuccessorCommit": "prohibited",
            "legacyStaleWriterCommit": "refused-by-generation-or-fence",
            "manualSwitchOnly": true
        },
        "exit": {
            "portableProofCount": replay.proof_count,
            "offlineReplay": "pass",
            "exportDigest": digest(&portable.bytes)
        }
    });
    let target = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(
        target.join("m7-rollout-qualification.json"),
        serde_json::to_string_pretty(&evidence).unwrap() + "\n",
    )
    .unwrap();
}
