#![cfg(test)]

//! Shared in-memory concurrency test harness (barrier/delay `TransactionCoverage`,
//! thread-safe `ConcurrencyStore`, and fixture builders) for `concurrency_tests`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use super::super::*;
use pqvcs_hosted_net::{
    HostedRequest, HostedResponse, HostedScope as WireScope, PeerRole, ServiceHandler,
    TransportError,
};
use pqvcs_hosted_service::payload;
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedCommitReceipt, FencedResolution, FencedTransactionStore, ImmutableObject,
    ImmutableWriteReceipt, OperationIntent, TransactionCoverage,
};
use pqvcs_hosted_store::{
    HostedAuditReplay, HostedStateStore, JournalEntry, JournalSnapshot, PendingResolution,
    StateCommit, StateSnapshot,
};
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::{
    HostedPolicyRelease, PublicKeyFile, SignedRecord, StoredRecord,
};
use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::{FenceToken, StoragePath};
use pqvcs_server_hosted::hosted_archive::HostedArchiveStore;
use pqvcs_server_ops::hosted_operations::{
    AuditAtomicCommitter, AuditCommitReceipt, AuditEvent, HostedOperationsError,
    OperationsObservation, OperationsSink, OperationsSinkError, ScopedMutationFact,
};
use pqvcs_server_proofs::change_proof::{canonical_policy_digest, sha384};
use pqvcs_server_sim::SimArchiveStore;
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity,
    HostedScope as CoreScope, RetentionTerms, TransferChoices, TransferKind,
};

type IntentKey = (Vec<u8>, Vec<u8>);
type IntentRow = (OperationIntent, Option<FencedCommitReceipt>);

#[derive(Default)]
struct ConcurrencyStoreInner {
    states: BTreeMap<Vec<u8>, StateSnapshot>,
    journals: BTreeMap<Vec<u8>, Vec<JournalEntry>>,
    intents: BTreeMap<IntentKey, IntentRow>,
    audits: BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    archive: SimArchiveStore,
    next_fence: u64,
}

#[derive(Clone, Default)]
pub(super) struct ConcurrencyStore {
    inner: Arc<Mutex<ConcurrencyStoreInner>>,
}

impl std::fmt::Debug for ConcurrencyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConcurrencyStore").finish()
    }
}

impl HostedStateStore for ConcurrencyStore {
    fn load(&mut self, subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        Ok(self.inner.lock().unwrap().states.get(subject).cloned())
    }

    fn commit(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        bytes: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        let mut inner = self.inner.lock().unwrap();
        let (rev, fence) = inner
            .states
            .get(subject)
            .map_or((0, FenceToken::new(0)), |s| (s.revision, s.fence));
        if rev != expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: rev,
            });
        }
        if fence != expected_fence {
            return Err(StorageFailure::FenceMismatch {
                expected: expected_fence.get(),
                actual: fence.get(),
            });
        }
        let next_rev = rev + 1;
        inner.states.insert(
            subject.to_vec(),
            StateSnapshot {
                bytes: bytes.to_vec(),
                revision: next_rev,
                fence: next_fence,
            },
        );
        Ok(StateCommit {
            revision: next_rev,
            fence: next_fence,
        })
    }

    fn load_journal(&mut self, subject: &[u8]) -> Result<Option<JournalSnapshot>, StorageFailure> {
        let inner = self.inner.lock().unwrap();
        let Some(head) = inner.states.get(subject).cloned() else {
            return Ok(None);
        };
        let entries = inner.journals.get(subject).cloned().unwrap_or_default();
        Ok(Some(JournalSnapshot { head, entries }))
    }

    fn append_journal(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        head_bytes: &[u8],
        entry_payload: &[u8],
        audit: &[u8],
        outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        let committed = self.commit(
            subject,
            expected_revision,
            expected_fence,
            next_fence,
            head_bytes,
            audit,
            outbox,
        )?;
        let mut inner = self.inner.lock().unwrap();
        let list = inner.journals.entry(subject.to_vec()).or_default();
        let seq = list.last().map_or(1, |e| e.sequence + 1);
        list.push(JournalEntry {
            sequence: seq,
            payload: entry_payload.to_vec(),
        });
        Ok(committed)
    }

    fn reserve_pending(
        &mut self,
        _operation: &[u8],
        _request_id: &[u8],
        _subject: &[u8],
        _request_digest: [u8; 48],
    ) -> Result<(), StorageFailure> {
        Ok(())
    }

    fn resolve(
        &mut self,
        _operation: &[u8],
        _request_id: &[u8],
    ) -> Result<PendingResolution, StorageFailure> {
        Ok(PendingResolution::Absent)
    }

    fn complete_pending(
        &mut self,
        _operation: &[u8],
        _request_id: &[u8],
        _request_digest: [u8; 48],
        _result: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<(), StorageFailure> {
        Ok(())
    }
}

impl HostedArchiveStore for ConcurrencyStore {
    fn stage_package(
        &mut self,
        scope: &CoreScope,
        id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .stage_package(scope, id, bytes)
    }

    fn sync_staged_package(
        &mut self,
        scope: &CoreScope,
        id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .sync_staged_package(scope, id)
    }

    fn read_staged_package(
        &mut self,
        scope: &CoreScope,
        id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .read_staged_package(scope, id)
    }

    fn publish_package_no_replace(
        &mut self,
        scope: &CoreScope,
        id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .publish_package_no_replace(scope, id, bytes)
    }

    fn sync_package_parent(
        &mut self,
        scope: &CoreScope,
        id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .sync_package_parent(scope, id)
    }

    fn read_published_package(
        &mut self,
        scope: &CoreScope,
        id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .read_published_package(scope, id)
    }

    fn delete_package(&mut self, scope: &CoreScope, id: &[u8; 48]) -> Result<(), StorageFailure> {
        self.inner.lock().unwrap().archive.delete_package(scope, id)
    }

    fn publish_export_no_replace(
        &mut self,
        scope: &CoreScope,
        export_digest: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .publish_export_no_replace(scope, export_digest, bytes)
    }

    fn read_export_package(
        &mut self,
        scope: &CoreScope,
        export_digest: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .read_export_package(scope, export_digest)
    }

    fn delete_export_package(
        &mut self,
        scope: &CoreScope,
        export_digest: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.inner
            .lock()
            .unwrap()
            .archive
            .delete_export_package(scope, export_digest)
    }
}

impl FencedTransactionStore for ConcurrencyStore {
    fn resolve_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<FencedResolution, StorageFailure> {
        let inner = self.inner.lock().unwrap();
        let key = (operation.to_vec(), request_id.to_vec());
        match inner.intents.get(&key) {
            None => Ok(FencedResolution::Absent),
            Some((intent, None)) => Ok(FencedResolution::Pending {
                intent: intent.clone(),
                reservation_fence: inner.next_fence.max(1),
            }),
            Some((intent, Some(receipt))) => Ok(FencedResolution::Committed {
                intent: intent.clone(),
                receipt: Box::new(receipt.clone()),
            }),
        }
    }

    fn reserve_operation(
        &mut self,
        intent: &OperationIntent,
        _commit: &CommitInput,
    ) -> Result<(), StorageFailure> {
        let mut inner = self.inner.lock().unwrap();
        inner.next_fence += 1;
        let key = (intent.operation.clone(), intent.request_id.clone());
        if let Some((stored, _)) = inner.intents.get(&key) {
            if stored != intent {
                return Err(StorageFailure::AlreadyExists);
            }
            return Ok(());
        }
        inner.intents.insert(key, (intent.clone(), None));
        Ok(())
    }

    fn write_no_replace(
        &mut self,
        _path: &StoragePath,
        bytes: &[u8],
    ) -> Result<ImmutableWriteReceipt, StorageFailure> {
        Ok(ImmutableWriteReceipt {
            digest: sha384(bytes),
            generation: 1,
            fence: FenceToken::new(1),
            existed: false,
        })
    }

    fn delete_no_replace(
        &mut self,
        _path: &StoragePath,
        _generation: u64,
        _fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        Ok(())
    }

    fn commit_operation(
        &mut self,
        intent: &OperationIntent,
        _objects: &[ImmutableObject],
        input: &CommitInput,
    ) -> Result<FencedCommitReceipt, StorageFailure> {
        let mut inner = self.inner.lock().unwrap();
        let (rev, fence) = inner
            .states
            .get(&intent.subject)
            .map_or((0, FenceToken::new(0)), |s| (s.revision, s.fence));
        if rev != input.expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: input.expected_revision,
                actual: rev,
            });
        }
        if fence != input.expected_fence {
            return Err(StorageFailure::FenceMismatch {
                expected: input.expected_fence.get(),
                actual: fence.get(),
            });
        }
        inner.next_fence += 1;
        let next_fence = FenceToken::new(inner.next_fence);
        let next_rev = rev + 1;
        inner.states.insert(
            intent.subject.clone(),
            StateSnapshot {
                bytes: input.state.clone(),
                revision: next_rev,
                fence: next_fence,
            },
        );
        if let Some(entry) = &input.journal_entry {
            let list = inner.journals.entry(intent.subject.clone()).or_default();
            let seq = list.last().map_or(1, |e| e.sequence + 1);
            list.push(JournalEntry {
                sequence: seq,
                payload: entry.clone(),
            });
        }
        inner
            .audits
            .entry(intent.subject.clone())
            .or_default()
            .push(input.audit.clone());
        let receipt = FencedCommitReceipt {
            revision: next_rev,
            fence: next_fence,
            state_digest: sha384(&input.state),
            audit_digest: sha384(&input.audit),
            outbox_digest: sha384(&[]),
            quota_digest: sha384(&[]),
            effect_digest: sha384(&input.result),
            result: input.result.clone(),
        };
        inner.intents.insert(
            (intent.operation.clone(), intent.request_id.clone()),
            (intent.clone(), Some(receipt.clone())),
        );
        Ok(receipt)
    }

    fn abort_pending_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        _reservation_fence: u64,
    ) -> Result<(), StorageFailure> {
        let mut inner = self.inner.lock().unwrap();
        let key = (operation.to_vec(), request_id.to_vec());
        if matches!(inner.intents.get(&key), Some((_, None))) {
            inner.intents.remove(&key);
        }
        Ok(())
    }
}

impl HostedAuditReplay for ConcurrencyStore {
    fn read_audit_payloads(&mut self, subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .audits
            .get(subject)
            .cloned()
            .unwrap_or_default())
    }
}

type BarrierGate = Arc<Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>>;

#[derive(Clone)]
pub(super) struct HookedCoverage {
    gate: BarrierGate,
    delay: Arc<Mutex<Duration>>,
}

impl HookedCoverage {
    pub(super) fn new() -> Self {
        Self {
            gate: Arc::new(Mutex::new(None)),
            delay: Arc::new(Mutex::new(Duration::ZERO)),
        }
    }

    pub(super) fn arm_barrier(&self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *self.gate.lock().unwrap() = Some((entered_tx, release_rx));
        (entered_rx, release_tx)
    }

    pub(super) fn set_delay(&self, delay: Duration) {
        *self.delay.lock().unwrap() = delay;
    }
}

impl TransactionCoverage for HookedCoverage {
    fn covers_commit(&mut self, _commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
        let gate = self.gate.lock().unwrap().take();
        if let Some((entered_tx, release_rx)) = gate {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        }
        let delay = *self.delay.lock().unwrap();
        if !delay.is_zero() {
            thread::sleep(delay);
        }
        Ok(true)
    }
}

pub(super) struct NoopAuditCommitter;

impl AuditAtomicCommitter for NoopAuditCommitter {
    fn commit_mutation_with_audit(
        &mut self,
        mutation: &ScopedMutationFact,
        _audit_event: &AuditEvent,
    ) -> Result<AuditCommitReceipt, HostedOperationsError> {
        Ok(AuditCommitReceipt {
            commit_sequence: mutation.revision,
        })
    }
}

pub(super) struct NoopOpsSink;

impl OperationsSink for NoopOpsSink {
    fn emit(&mut self, _obs: &OperationsObservation) -> Result<(), OperationsSinkError> {
        Ok(())
    }
}

pub(super) struct NoopHandler;

impl ServiceHandler for NoopHandler {
    fn handle(
        &self,
        _role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        HostedResponse::new(request.request_id, "host-accepted", Vec::new())
    }

    fn handle_authenticated(
        &self,
        _role: PeerRole,
        _identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        HostedResponse::new(request.request_id, "host-accepted", Vec::new())
    }
}

pub(super) fn test_ops_adapter() -> ServiceOperationsAdapter<NoopAuditCommitter, NoopOpsSink> {
    let slots = IncidentRole::all()
        .into_iter()
        .enumerate()
        .map(|(i, role)| OnCallSlot {
            role,
            primary_alias: [1u8.wrapping_add(i as u8); 16],
            backup_alias: [2u8.wrapping_add(i as u8); 16],
            start_minute: 0,
            end_minute: 10_080,
        })
        .collect();
    let schedule = OnCallSchedule::new(slots).expect("schedule");
    ServiceOperationsAdapter::new(
        NoopAuditCommitter,
        Some(NoopOpsSink),
        Default::default(),
        schedule,
    )
    .expect("ops")
}

pub(super) fn test_operator_bindings() -> IndependentOperatorBindings {
    IndependentOperatorBindings::new(vec![
        IndependentOperatorBinding {
            operator: [1; 16],
            process_identity: b"op-a".to_vec(),
            key_custody: [11; 16],
            failure_domain: [21; 16],
        },
        IndependentOperatorBinding {
            operator: [2; 16],
            process_identity: b"op-b".to_vec(),
            key_custody: [12; 16],
            failure_domain: [22; 16],
        },
    ])
    .expect("bindings")
}

pub(super) fn fixture_scope() -> (CoreScope, WireScope, [u8; 48], KeyPair, Vec<u8>) {
    let core_scope = CoreScope {
        team_id: [1; 16],
        repository: HostedRepositoryIdentity {
            repository_id: [2; 16],
            format: 1,
            hash_algorithm: b"sha384".to_vec(),
            signature_profile: Profile::Strict.id().to_vec(),
        },
        authority_journal_id: [3; 16],
        target_log_id: [4; 16],
        target: b"refs/heads/main".to_vec(),
    };
    let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").unwrap();
    let scope_digest = hosted_scope_digest(&core_scope).unwrap();
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let transfers = TransferChoices::none()
        .with(TransferKind::PolicyDistribution)
        .with(TransferKind::ReviewSharing)
        .with(TransferKind::EvidenceRetention);
    let preview = EnrollmentPreview::new(
        core_scope.clone(),
        *key.key_id().as_bytes(),
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::PolicyPublisher,
            HostedGrant::Reviewer,
            HostedGrant::EvidenceWriter,
            HostedGrant::Exporter,
            HostedGrant::RetentionAdministrator,
        ]),
        transfers,
        BTreeSet::from([
            EvidenceClass::PolicyReleases,
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::RefusalReports,
            EvidenceClass::ReviewEvents,
        ]),
        RetentionTerms {
            retention_ms: 100_000,
            cancellation_export_ms: 5_000,
        },
        [5; 48],
    )
    .unwrap()
    .encode_vec()
    .unwrap();
    (core_scope, wire, scope_digest, key, preview)
}

pub(super) fn signed_policy_request(
    core_scope: &CoreScope,
    wire: &WireScope,
    key: &KeyPair,
    req_id: &[u8],
    version: u64,
    predecessor_digest: Option<[u8; 48]>,
) -> (HostedRequest, [u8; 48]) {
    let policy_bytes = format!("policy-v{version}").into_bytes();
    let policy_digest = canonical_policy_digest(&policy_bytes);
    let policy_record = HostedPolicyRelease {
        team_id: core_scope.team_id.to_vec(),
        repository: core_scope.repository.repository_id.to_vec(),
        branch_or_target: core_scope.target.clone(),
        policy_id: vec![8; 48],
        epoch: version,
        version: 0,
        policy_digest: policy_digest.to_vec(),
        predecessor_policy_digest: predecessor_digest.map_or_else(Vec::new, |d| d.to_vec()),
        policy_bytes,
    };
    let signed_policy = SignedRecord::sign(&policy_record, key, Profile::Strict).unwrap();
    let policy_release = StoredRecord::from_signed(&signed_policy).encode().unwrap();
    let key_file = PublicKeyFile {
        key: key.public().clone(),
    }
    .encode()
    .unwrap();
    let req = HostedRequest {
        scope: wire.clone(),
        operation: "policy-publish".to_owned(),
        request_id: req_id.to_vec(),
        expected_revision: 0,
        payload: payload::policy(wire, &key_file, &policy_release),
    };
    (req, policy_digest)
}

pub(super) fn run_with_timeout<T: Send + 'static>(
    timeout: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, &'static str> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(timeout)
        .map_err(|_| "operation timed out waiting on lock")
}
