//! Focused M8 regression tests for transaction-coordinated control-plane commits.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use pqvcs_hosted_net::{
    HostedRequest, HostedResponse, HostedScope as WireScope, PeerRole, ServiceHandler,
    TransportError,
};
use pqvcs_hosted_service::{
    hosted_scope_digest, payload, ControlPlaneOperationsAudit, ControlPlaneService,
};
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedCommitReceipt, FencedResolution, FencedTransactionStore, ImmutableObject,
    ImmutableWriteReceipt, OperationIntent, TransactionCoverage,
};
use pqvcs_hosted_store::{
    HostedAuditReplay, HostedStateStore, PendingResolution, StateCommit, StateSnapshot,
};
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::{
    HostedPolicyRelease, PublicKeyFile, SignedRecord, StoredRecord,
};
use pqvcs_server_error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::storage::{FenceToken, StoragePath};
use pqvcs_server_ops::hosted_operations::{AuditAction, AuditEvent, AuditOutcome};
use pqvcs_server_proofs::change_proof::{canonical_policy_digest, sha384};
use pqvcs_wire::hosted_enrollment::{HostedRepositoryIdentity, HostedScope};

use crate::support::control_plane_harness::{preview, wire};
use crate::support::test_store;

fn unavailable() -> StorageFailure {
    StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable))
}

type IntentKey = (Vec<u8>, Vec<u8>);
type IntentRow = (OperationIntent, Option<FencedCommitReceipt>);
type StateRecord = (u64, u64, Vec<u8>);
type StoreObservation = (usize, usize, Option<StateRecord>);

const AUDIT_SCOPE_DIGEST: [u8; 48] = [7; 48];
const AUDIT_COMMIT_TIME_MS: u64 = 1_000;

fn audit_binding() -> ControlPlaneOperationsAudit {
    ControlPlaneOperationsAudit::new(AUDIT_SCOPE_DIGEST, AUDIT_COMMIT_TIME_MS).unwrap()
}

#[derive(Default)]
struct StoreInner {
    state: Option<StateRecord>,
    journal: BTreeMap<u64, Vec<u8>>,
    intents: BTreeMap<IntentKey, IntentRow>,
    audits: Vec<Vec<u8>>,
    written_state_lens: Vec<usize>,
    written_journal_lens: Vec<usize>,
    load_journal_calls: usize,
    commit_calls: usize,
    fail_commits: bool,
    fail_next_commit_before_write: bool,
}

#[derive(Clone, Default)]
struct SharedTxStore {
    inner: Arc<Mutex<StoreInner>>,
}

impl SharedTxStore {
    fn snapshot(&self) -> StoreObservation {
        let inner = self.inner.lock().unwrap();
        (inner.commit_calls, inner.audits.len(), inner.state.clone())
    }

    fn audit_payloads(&self) -> Vec<Vec<u8>> {
        self.inner.lock().unwrap().audits.clone()
    }

    fn fail_commits(&self, fail: bool) {
        self.inner.lock().unwrap().fail_commits = fail;
    }

    fn fail_next_commit_before_write(&self) {
        self.inner.lock().unwrap().fail_next_commit_before_write = true;
    }

    fn replace_audit_payloads(&self, payloads: Vec<Vec<u8>>) {
        self.inner.lock().unwrap().audits = payloads;
    }

    fn resolution(&self, operation: &[u8], request_id: &[u8]) -> FencedResolution {
        let mut store = self.clone();
        store.resolve_operation(operation, request_id).unwrap()
    }

    fn seed_pending_intent(&self, intent: OperationIntent) {
        let mut inner = self.inner.lock().unwrap();
        let key = (intent.operation.clone(), intent.request_id.clone());
        inner.intents.insert(key, (intent, None));
    }

    fn journal_entries(&self) -> Vec<(u64, Vec<u8>)> {
        self.inner
            .lock()
            .unwrap()
            .journal
            .iter()
            .map(|(seq, payload)| (*seq, payload.clone()))
            .collect()
    }

    fn written_state_lens(&self) -> Vec<usize> {
        self.inner.lock().unwrap().written_state_lens.clone()
    }

    fn written_journal_lens(&self) -> Vec<usize> {
        self.inner.lock().unwrap().written_journal_lens.clone()
    }

    fn load_journal_calls(&self) -> usize {
        self.inner.lock().unwrap().load_journal_calls
    }

    fn seed_legacy_snapshot(&self, revision: u64, fence: u64, snapshot_bytes: Vec<u8>) {
        let mut inner = self.inner.lock().unwrap();
        inner.state = Some((revision, fence, snapshot_bytes));
        inner.journal.clear();
    }
}

impl HostedAuditReplay for SharedTxStore {
    fn read_audit_payloads(&mut self, _subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure> {
        Ok(self.inner.lock().map_err(|_| unavailable())?.audits.clone())
    }
}

impl HostedStateStore for SharedTxStore {
    fn load(&mut self, _subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        let inner = self.inner.lock().map_err(|_| unavailable())?;
        Ok(inner
            .state
            .as_ref()
            .map(|(revision, fence, bytes)| StateSnapshot {
                revision: *revision,
                fence: FenceToken::new(*fence),
                bytes: bytes.clone(),
            }))
    }

    fn commit(
        &mut self,
        _subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        state: &[u8],
        audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        let mut inner = self.inner.lock().map_err(|_| unavailable())?;
        let (actual_revision, actual_fence) = inner
            .state
            .as_ref()
            .map_or((0, 0), |(revision, fence, _)| (*revision, *fence));
        if actual_revision != expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: actual_revision,
            });
        }
        if actual_fence != expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: expected_fence.get(),
                actual: actual_fence,
            });
        }
        let revision = expected_revision + 1;
        inner.state = Some((revision, next_fence.get(), state.to_vec()));
        inner.audits.push(audit.to_vec());
        Ok(StateCommit {
            revision,
            fence: next_fence,
        })
    }

    fn load_journal(
        &mut self,
        subject: &[u8],
    ) -> Result<Option<pqvcs_hosted_store::JournalSnapshot>, StorageFailure> {
        let entries = {
            let mut inner = self.inner.lock().map_err(|_| unavailable())?;
            inner.load_journal_calls += 1;
            inner
                .journal
                .iter()
                .map(|(sequence, payload)| pqvcs_hosted_store::JournalEntry {
                    sequence: *sequence,
                    payload: payload.clone(),
                })
                .collect()
        };
        Ok(self
            .load(subject)?
            .map(|head| pqvcs_hosted_store::JournalSnapshot { head, entries }))
    }

    fn append_journal(
        &mut self,
        _subject: &[u8],
        _expected_revision: u64,
        _expected_fence: FenceToken,
        _next_fence: FenceToken,
        _head: &[u8],
        _event: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        Err(unavailable())
    }

    fn reserve_pending(
        &mut self,
        _operation: &[u8],
        _request_id: &[u8],
        _subject: &[u8],
        _request_digest: [u8; 48],
    ) -> Result<(), StorageFailure> {
        Err(unavailable())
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
        Err(unavailable())
    }

    fn resolve(
        &mut self,
        _operation: &[u8],
        _request_id: &[u8],
    ) -> Result<PendingResolution, StorageFailure> {
        Ok(PendingResolution::Absent)
    }
}

impl FencedTransactionStore for SharedTxStore {
    fn resolve_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<FencedResolution, StorageFailure> {
        let inner = self.inner.lock().map_err(|_| unavailable())?;
        let Some((intent, receipt)) = inner
            .intents
            .get(&(operation.to_vec(), request_id.to_vec()))
        else {
            return Ok(FencedResolution::Absent);
        };
        Ok(match receipt {
            Some(receipt) => FencedResolution::Committed {
                intent: intent.clone(),
                receipt: Box::new(receipt.clone()),
            },
            None => FencedResolution::Pending {
                intent: intent.clone(),
                reservation_fence: 1,
            },
        })
    }

    fn reserve_operation(
        &mut self,
        intent: &OperationIntent,
        commit: &CommitInput,
    ) -> Result<(), StorageFailure> {
        let mut inner = self.inner.lock().map_err(|_| unavailable())?;
        let key = (intent.operation.clone(), intent.request_id.clone());
        if let Some((existing, _)) = inner.intents.get(&key) {
            if existing != intent {
                return Err(StorageFailure::AlreadyExists);
            }
            return Ok(());
        }
        let (actual_revision, actual_fence) = inner
            .state
            .as_ref()
            .map_or((0, 0), |(revision, fence, _)| (*revision, *fence));
        if actual_revision != commit.expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: commit.expected_revision,
                actual: actual_revision,
            });
        }
        if actual_fence != commit.expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: commit.expected_fence.get(),
                actual: actual_fence,
            });
        }
        inner.intents.insert(key, (intent.clone(), None));
        Ok(())
    }

    fn write_no_replace(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<ImmutableWriteReceipt, StorageFailure> {
        test_store::stub_write_no_replace(path, bytes)
    }

    fn delete_no_replace(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        test_store::stub_delete_no_replace(path, generation, fence)
    }

    fn commit_operation(
        &mut self,
        intent: &OperationIntent,
        _objects: &[ImmutableObject],
        commit: &CommitInput,
    ) -> Result<FencedCommitReceipt, StorageFailure> {
        let mut inner = self.inner.lock().map_err(|_| unavailable())?;
        let key = (intent.operation.clone(), intent.request_id.clone());
        match inner.intents.get(&key) {
            Some((existing, None)) if existing == intent => {}
            _ => return Err(StorageFailure::AlreadyExists),
        }
        let (actual_revision, actual_fence) = inner
            .state
            .as_ref()
            .map_or((0, 0), |(revision, fence, _)| (*revision, *fence));
        if actual_revision != commit.expected_revision {
            return Err(StorageFailure::GenerationMismatch {
                expected: commit.expected_revision,
                actual: actual_revision,
            });
        }
        if actual_fence != commit.expected_fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: commit.expected_fence.get(),
                actual: actual_fence,
            });
        }
        if inner.fail_commits {
            return Err(unavailable());
        }
        if inner.fail_next_commit_before_write {
            inner.fail_next_commit_before_write = false;
            return Err(unavailable());
        }
        let revision = commit.expected_revision + 1;
        let fence = actual_fence + 1;
        // This test double mutates state, journal, the intent result and audit
        // only as one committed unit under the same mutex, mirroring the atomic contract.
        inner.state = Some((revision, fence, commit.state.clone()));
        inner.written_state_lens.push(commit.state.len());
        for (idx, legacy_entry) in commit.journal_backfill.iter().enumerate() {
            inner.journal.insert((idx as u64) + 1, legacy_entry.clone());
        }
        if let Some(entry) = &commit.journal_entry {
            inner.written_journal_lens.push(entry.len());
            inner.journal.insert(revision, entry.clone());
        }
        inner.audits.push(commit.audit.clone());
        inner.commit_calls += 1;
        let receipt = FencedCommitReceipt {
            revision,
            fence: FenceToken::new(fence),
            result: commit.result.clone(),
            state_digest: sha384(&commit.state),
            audit_digest: sha384(&commit.audit),
            outbox_digest: sha384(b"outbox"),
            quota_digest: sha384(b"quota"),
            effect_digest: sha384(
                &[&commit.state[..], &commit.result[..], &commit.audit[..]].concat(),
            ),
        };
        inner
            .intents
            .insert(key, (intent.clone(), Some(receipt.clone())));
        Ok(receipt)
    }

    fn abort_pending_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        reservation_fence: u64,
    ) -> Result<(), StorageFailure> {
        let mut inner = self.inner.lock().map_err(|_| unavailable())?;
        let key = (operation.to_vec(), request_id.to_vec());
        if reservation_fence == 1 && matches!(inner.intents.get(&key), Some((_, None))) {
            inner.intents.remove(&key);
        }
        Ok(())
    }
}

#[derive(Clone)]
struct CountingCoverage {
    calls: Arc<AtomicUsize>,
    covered: Arc<AtomicBool>,
}

impl Default for CountingCoverage {
    fn default() -> Self {
        Self {
            calls: Arc::new(AtomicUsize::new(0)),
            covered: Arc::new(AtomicBool::new(true)),
        }
    }
}

impl CountingCoverage {
    fn set_covered(&self, covered: bool) {
        self.covered.store(covered, Ordering::SeqCst);
    }
}

impl TransactionCoverage for CountingCoverage {
    fn covers_commit(&mut self, _commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.covered.load(Ordering::SeqCst))
    }
}

fn scope() -> HostedScope {
    scope_with_team(1)
}

fn scope_with_team(team: u8) -> HostedScope {
    HostedScope::new(
        [team; 16],
        HostedRepositoryIdentity::new(
            [2; 16],
            1,
            b"sha384".to_vec(),
            Profile::Strict.id().to_vec(),
        )
        .unwrap(),
        [3; 16],
        [4; 16],
        b"refs/heads/main".to_vec(),
    )
    .unwrap()
}

fn enroll_request(scope: &HostedScope, request_id: &[u8]) -> HostedRequest {
    let key = KeyPair::generate(Profile::Strict).unwrap();
    enroll_request_with_key(&key, scope, request_id)
}

fn enroll_request_with_key(key: &KeyPair, scope: &HostedScope, request_id: &[u8]) -> HostedRequest {
    let preview = preview(key, scope).encode_vec().unwrap();
    HostedRequest {
        scope: wire(scope),
        operation: "enroll".to_owned(),
        request_id: request_id.to_vec(),
        expected_revision: 0,
        payload: payload::enroll(&preview, &["alice", "bob"]),
    }
}

fn release(
    key: &KeyPair,
    scope: &HostedScope,
    epoch: u64,
    predecessor: Option<[u8; 48]>,
) -> (Vec<u8>, Vec<u8>) {
    let policy_bytes = format!("m8-test-policy-{epoch}").into_bytes();
    let digest = canonical_policy_digest(&policy_bytes);
    let record = HostedPolicyRelease {
        team_id: scope.team_id.to_vec(),
        repository: scope.repository.repository_id.to_vec(),
        branch_or_target: scope.target.clone(),
        policy_id: vec![8; 48],
        epoch,
        version: epoch,
        policy_digest: digest.to_vec(),
        predecessor_policy_digest: predecessor.map_or_else(Vec::new, |digest| digest.to_vec()),
        policy_bytes,
    };
    let signed = SignedRecord::sign(&record, key, Profile::Strict).unwrap();
    let release = StoredRecord::from_signed(&signed).encode().unwrap();
    let key_file = PublicKeyFile {
        key: key.public().clone(),
    }
    .encode()
    .unwrap();
    (key_file, release)
}

fn policy_request(scope: &HostedScope, key: &KeyPair, request_id: &[u8]) -> HostedRequest {
    let (key_file, release) = release(key, scope, 0, None);
    HostedRequest {
        scope: wire(scope),
        operation: "policy-publish".to_owned(),
        request_id: request_id.to_vec(),
        expected_revision: 0,
        payload: payload::policy(&wire(scope), &key_file, &release),
    }
}

fn policy_fetch_request(scope: &HostedScope, request_id: &[u8]) -> HostedRequest {
    HostedRequest {
        scope: wire(scope),
        operation: "policy-fetch".to_owned(),
        request_id: request_id.to_vec(),
        expected_revision: 0,
        payload: Vec::new(),
    }
}

fn review_trust_anchors_request(
    scope: &HostedScope,
    key: &KeyPair,
    request_id: &[u8],
) -> HostedRequest {
    let algorithm = key.public().alg().id().to_vec();
    let public_key = key.public().encode();
    let keys = [(algorithm.as_slice(), public_key.as_slice())];
    HostedRequest {
        scope: wire(scope),
        operation: "review".to_owned(),
        request_id: request_id.to_vec(),
        expected_revision: 0,
        payload: payload::trust_anchors(&wire(scope), &keys),
    }
}

fn open_transactional() -> (
    ControlPlaneService<SharedTxStore>,
    SharedTxStore,
    CountingCoverage,
) {
    let main_store = SharedTxStore::default();
    let tx_store = main_store.clone();
    let coverage = CountingCoverage::default();
    let service = ControlPlaneService::open(main_store.clone()).unwrap();
    service
        .install_transaction_coordinator(tx_store, coverage.clone(), audit_binding())
        .unwrap();
    (service, main_store, coverage)
}

fn call(
    service: &ControlPlaneService<SharedTxStore>,
    request: HostedRequest,
) -> Result<HostedResponse, TransportError> {
    service.handle_authenticated(PeerRole::Client, "alice", request)
}

fn call_enroll_bootstrap(
    service: &ControlPlaneService<SharedTxStore>,
    request: &HostedRequest,
) -> Result<HostedResponse, TransportError> {
    assert_eq!(request.operation, "enroll");
    let mut reader = pqvcs_server_foundation::rec_codec::Reader::new(&request.payload);
    let preview_bytes = reader.b().unwrap().bytes;
    let count = reader.n().unwrap() as usize;
    let mut identities = Vec::with_capacity(count);
    for _ in 0..count {
        let id = std::str::from_utf8(reader.b().unwrap().bytes).unwrap();
        identities.push(id);
    }
    service.enroll_bootstrap(
        "alice",
        request.request_id.clone(),
        preview_bytes,
        &identities,
    )
}

fn control_plane_request_digest(request: &HostedRequest) -> [u8; 48] {
    let mut preimage = b"pqvcs/hosted-control-plane-request/v1\0".to_vec();
    for bytes in [
        request.operation.as_bytes(),
        request.request_id.as_slice(),
        request.payload.as_slice(),
    ] {
        preimage.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        preimage.extend_from_slice(bytes);
    }
    sha384(&preimage)
}

fn operations_actor_alias(scope_digest: &[u8; 48], actor: &str) -> [u8; 16] {
    let mut preimage = b"pqvcs/hosted-control-plane-operations-actor/v1\0".to_vec();
    preimage.extend_from_slice(scope_digest);
    preimage.extend_from_slice(&(actor.len() as u64).to_be_bytes());
    preimage.extend_from_slice(actor.as_bytes());
    let digest = sha384(&preimage);
    let mut alias = [0u8; 16];
    alias.copy_from_slice(&digest[..16]);
    alias
}

fn decoded_audit_events(store: &SharedTxStore) -> Vec<AuditEvent> {
    store
        .audit_payloads()
        .iter()
        .map(|payload| AuditEvent::decode(payload).expect("canonical audit event"))
        .collect()
}

fn assert_control_plane_event(
    event: &AuditEvent,
    scope: &HostedScope,
    request: &HostedRequest,
    action: AuditAction,
    revision: u64,
    prior_digest: [u8; 48],
) {
    let expected_scope_digest = hosted_scope_digest(scope).expect("scope digest");
    let fact = event.fact();
    assert_eq!(fact.scope_digest, expected_scope_digest);
    assert_eq!(
        fact.actor_alias,
        operations_actor_alias(&expected_scope_digest, "alice")
    );
    assert_eq!(fact.request_digest, control_plane_request_digest(request));
    assert_eq!(fact.action, action);
    assert_eq!(fact.subject_digest, sha384(b"hosted-control-plane"));
    assert_eq!(fact.revision, revision);
    assert_eq!(fact.outcome, AuditOutcome::Accepted);
    assert_eq!(fact.time_ms, AUDIT_COMMIT_TIME_MS);
    assert_eq!(event.prior_event_digest(), &prior_digest);
    assert_eq!(event.digest(), &sha384(event.payload()));
}

#[test]
fn approved_mutation_commits_state_result_and_audit_once_and_exact_retry_is_inert() {
    let (service, store, coverage) = open_transactional();
    let scope = scope();
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let request = enroll_request_with_key(&key, &scope, b"enroll-tx-1");

    let first = call_enroll_bootstrap(&service, &request).unwrap();
    assert_eq!(first.outcome, "host-accepted");
    let (commits, audits, state) = store.snapshot();
    assert_eq!(commits, 1);
    assert_eq!(audits, 1);
    let (revision, _, state_bytes) = state.expect("business state committed");
    assert_eq!(revision, 1);
    assert!(!state_bytes.is_empty());
    let events = decoded_audit_events(&store);
    assert_eq!(events.len(), 1);
    assert_control_plane_event(
        &events[0],
        &scope,
        &request,
        AuditAction::Enroll,
        1,
        [0; 48],
    );

    drop(service);

    // Reopen through the durable state before retrying. The exact retry must
    // resolve the original committed receipt rather than relying on process-local
    // reducer memory.
    let service = ControlPlaneService::open(store.clone()).unwrap();
    let retry_coverage = CountingCoverage::default();
    service
        .install_transaction_coordinator(store.clone(), retry_coverage.clone(), audit_binding())
        .unwrap();
    let retry = call_enroll_bootstrap(&service, &request).unwrap();
    assert_eq!(retry.outcome, "host-inert-retry");
    let (commits_after, audits_after, state_after) = store.snapshot();
    assert_eq!(commits_after, 1, "exact retry must not commit twice");
    assert_eq!(
        audits_after, 1,
        "exact retry must not duplicate mandatory audit"
    );
    assert_eq!(state_after, Some((1, 1, state_bytes)));
    assert_eq!(coverage.calls.load(Ordering::SeqCst), 1);
    assert_eq!(retry_coverage.calls.load(Ordering::SeqCst), 1);

    // A new mutation on the same scope after reopen must continue its replayed
    // chain rather than forking it back at the genesis prior digest.
    let second_request = policy_request(&scope, &key, b"policy-tx-2");
    let second = call(&service, second_request.clone()).unwrap();
    assert_eq!(second.outcome, "host-accepted");
    let events = decoded_audit_events(&store);
    assert_eq!(events.len(), 2);
    assert_control_plane_event(
        &events[1],
        &scope,
        &second_request,
        AuditAction::PolicyPublish,
        2,
        *events[0].digest(),
    );
    let (commits_after_second, audits_after_second, state_after_second) = store.snapshot();
    assert_eq!(commits_after_second, 2);
    assert_eq!(audits_after_second, 2);
    assert_eq!(state_after_second.map(|(revision, _, _)| revision), Some(2));
}

#[test]
fn storage_failure_before_commit_preserves_prior_effects_and_retry_saves_once() {
    let (service, store, coverage) = open_transactional();
    let first_request = enroll_request(&scope(), b"enroll-tx-base");
    let first = call_enroll_bootstrap(&service, &first_request).unwrap();
    assert_eq!(first.outcome, "host-accepted");
    let baseline = store.snapshot();
    assert_eq!(baseline.0, 1);
    assert_eq!(baseline.1, 1);
    let baseline_bytes = baseline
        .2
        .as_ref()
        .expect("baseline business state")
        .2
        .clone();

    store.fail_next_commit_before_write();
    let failed_request = enroll_request(&scope_with_team(6), b"enroll-tx-fail-before-commit");
    let failed = call_enroll_bootstrap(&service, &failed_request).unwrap();
    assert_eq!(failed.outcome, "host-indeterminate");
    assert_eq!(
        store.snapshot(),
        baseline,
        "failed save changed business state, audit or successful commit count"
    );
    assert!(
        matches!(
            store.resolution(b"enroll", b"enroll-tx-fail-before-commit"),
            FencedResolution::Pending { .. }
        ),
        "failed save must not become a committed receipt"
    );
    assert_eq!(coverage.calls.load(Ordering::SeqCst), 1);

    let retry = call_enroll_bootstrap(&service, &failed_request).unwrap();
    assert_eq!(retry.outcome, "host-accepted");
    let (commits, audits, state) = store.snapshot();
    assert_eq!(commits, 2, "retry must save exactly one new effect");
    assert_eq!(audits, 2, "retry must write exactly one new audit");
    let (revision, _, state_bytes) = state.expect("retry committed business state");
    assert_eq!(revision, 2);
    assert_ne!(state_bytes, baseline_bytes);
    assert!(
        matches!(
            store.resolution(b"enroll", b"enroll-tx-fail-before-commit"),
            FencedResolution::Committed { .. }
        ),
        "successful retry must resolve as committed"
    );
    assert_eq!(coverage.calls.load(Ordering::SeqCst), 2);
}

fn request_digest_for_test(request: &HostedRequest) -> [u8; 48] {
    let mut preimage = b"pqvcs/hosted-control-plane-request/v1\0".to_vec();
    for bytes in [
        request.operation.as_bytes(),
        request.request_id.as_slice(),
        request.payload.as_slice(),
    ] {
        preimage.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        preimage.extend_from_slice(bytes);
    }
    sha384(&preimage)
}

fn actor_digest_for_test(actor: &str) -> Vec<u8> {
    let mut preimage = b"pqvcs/hosted-control-plane-actor/v1\0".to_vec();
    preimage.extend_from_slice(actor.as_bytes());
    sha384(&preimage).to_vec()
}

fn pending_intent_for_request(actor: &str, request: &HostedRequest) -> OperationIntent {
    OperationIntent {
        operation: request.operation.clone().into_bytes(),
        request_id: request.request_id.clone(),
        subject: b"hosted-control-plane".to_vec(),
        actor: actor_digest_for_test(actor),
        request_digest: request_digest_for_test(request),
    }
}

#[test]
fn rejected_mutation_leaves_business_state_absent() {
    let (service, store, coverage) = open_transactional();
    let scope = scope();
    let mut request = enroll_request(&scope, b"enroll-denied-1");
    request.scope = WireScope::new(
        [9; 16],
        scope.repository.repository_id,
        scope.authority_journal_id,
        scope.target_log_id,
        "refs/heads/main",
    )
    .unwrap();

    let response = call(&service, request).unwrap();
    assert_eq!(response.outcome, "host-deny-scope");
    let (commits, audits, state) = store.snapshot();
    assert_eq!(commits, 0);
    assert_eq!(audits, 0);
    assert_eq!(
        state, None,
        "rejected operation changed durable business state"
    );
    assert_eq!(coverage.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn enroll_policy_publish_and_mutating_review_events_are_bound_and_chained() {
    let (service, store, _coverage) = open_transactional();
    let scope = scope();
    let key = KeyPair::generate(Profile::Strict).unwrap();

    let enroll = enroll_request_with_key(&key, &scope, b"audit-enroll-1");
    let policy = policy_request(&scope, &key, b"audit-policy-1");
    let review = review_trust_anchors_request(&scope, &key, b"audit-review-1");

    assert_eq!(
        call_enroll_bootstrap(&service, &enroll).unwrap().outcome,
        "host-accepted"
    );
    assert_eq!(
        call(&service, policy.clone()).unwrap().outcome,
        "host-accepted"
    );
    assert_eq!(
        call(&service, review.clone()).unwrap().outcome,
        "host-accepted"
    );

    let events = decoded_audit_events(&store);
    assert_eq!(events.len(), 3);
    assert_control_plane_event(&events[0], &scope, &enroll, AuditAction::Enroll, 1, [0; 48]);
    assert_control_plane_event(
        &events[1],
        &scope,
        &policy,
        AuditAction::PolicyPublish,
        2,
        *events[0].digest(),
    );
    assert_control_plane_event(
        &events[2],
        &scope,
        &review,
        AuditAction::EvidenceWrite,
        3,
        *events[1].digest(),
    );

    let (commits, audits, state) = store.snapshot();
    assert_eq!(commits, 3);
    assert_eq!(audits, 3);
    assert_eq!(state.map(|(revision, _, _)| revision), Some(3));
}

#[test]
fn mandatory_atomic_commit_failure_leaves_no_business_or_audit_partial_change() {
    let (service, store, coverage) = open_transactional();
    let scope = scope();
    let request = enroll_request(&scope, b"enroll-fails-1");
    store.fail_commits(true);

    let response = call_enroll_bootstrap(&service, &request).unwrap();
    // The service cannot prove whether the atomic commit response was lost,
    // so it truthfully reports indeterminate even though this controlled store
    // rolls the whole unit back before commit.
    assert_eq!(response.outcome, "host-indeterminate");
    let (commits, audits, state) = store.snapshot();
    assert_eq!(commits, 0, "failed atomic commit counted as durable");
    assert_eq!(audits, 0, "failed mandatory audit left a partial audit row");
    assert_eq!(state, None, "mandatory audit loss left business state");
    assert_eq!(coverage.calls.load(Ordering::SeqCst), 0);

    // The pending reservation can resume the same deterministic intent after
    // durability returns; it does not create a second effect or audit event.
    store.fail_commits(false);
    let retry = call_enroll_bootstrap(&service, &request).unwrap();
    assert_eq!(retry.outcome, "host-accepted");
    let (commits, audits, state) = store.snapshot();
    assert_eq!(commits, 1);
    assert_eq!(audits, 1);
    assert_eq!(state.map(|(revision, _, _)| revision), Some(1));
}

#[test]
fn restart_replay_refuses_a_wrongly_linked_audit_chain() {
    let (service, store, _coverage) = open_transactional();
    let scope = scope();
    let request = enroll_request(&scope, b"enroll-corrupt-chain-1");
    assert_eq!(
        call_enroll_bootstrap(&service, &request).unwrap().outcome,
        "host-accepted"
    );
    drop(service);

    let mut corrupted = store.audit_payloads();
    let first = corrupted[0].last_mut().expect("audit prior digest bytes");
    *first ^= 1;
    store.replace_audit_payloads(corrupted);
    let reopened = ControlPlaneService::open(store.clone()).unwrap();
    let error = reopened
        .install_transaction_coordinator(
            store.clone(),
            CountingCoverage::default(),
            audit_binding(),
        )
        .expect_err("wrongly linked audit chain must fail closed");
    assert!(error.to_string().contains("audit replay"));
}

#[test]
fn control_plane_operations_audit_rejects_zero_commit_time_and_zero_scope() {
    let zero_time = ControlPlaneOperationsAudit::new(AUDIT_SCOPE_DIGEST, 0)
        .expect_err("zero commit_time_ms must fail closed");
    assert!(zero_time.to_string().contains("commit_time_ms"));

    let zero_scope = ControlPlaneOperationsAudit::new([0; 48], AUDIT_COMMIT_TIME_MS)
        .expect_err("zero scope digest must fail closed");
    assert!(zero_scope.to_string().contains("scope"));
}

#[test]
fn restart_replay_refuses_corrupted_audit_event_tag() {
    let (service, store, _coverage) = open_transactional();
    let scope = scope();
    let request = enroll_request(&scope, b"enroll-corrupt-tag-1");
    assert_eq!(
        call_enroll_bootstrap(&service, &request).unwrap().outcome,
        "host-accepted"
    );
    drop(service);

    let mut corrupted = store.audit_payloads();
    corrupted[0][0] ^= 1;
    store.replace_audit_payloads(corrupted);
    let reopened = ControlPlaneService::open(store.clone()).unwrap();
    let error = reopened
        .install_transaction_coordinator(
            store.clone(),
            CountingCoverage::default(),
            audit_binding(),
        )
        .expect_err("corrupted audit event tag must fail closed");
    assert!(error.to_string().contains("audit replay"));
}

#[test]
fn restart_replay_refuses_missing_audit_rows_for_committed_revision() {
    let (service, store, _coverage) = open_transactional();
    let scope = scope();
    let request = enroll_request(&scope, b"enroll-missing-audit-1");
    assert_eq!(
        call_enroll_bootstrap(&service, &request).unwrap().outcome,
        "host-accepted"
    );
    drop(service);

    store.replace_audit_payloads(Vec::new());
    let reopened = ControlPlaneService::open(store.clone()).unwrap();
    let error = reopened
        .install_transaction_coordinator(
            store.clone(),
            CountingCoverage::default(),
            audit_binding(),
        )
        .expect_err("missing audit rows for committed revision must fail closed");
    assert!(error.to_string().contains("audit replay"));
}

#[test]
fn lost_commit_acknowledgement_is_indeterminate_and_exact_retry_is_inert() {
    let (service, store, coverage) = open_transactional();
    let scope = scope();
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let request = enroll_request_with_key(&key, &scope, b"enroll-lost-1");
    coverage.set_covered(false);

    let first = call_enroll_bootstrap(&service, &request).unwrap();
    assert_eq!(first.outcome, "host-indeterminate");
    assert!(first.result.is_empty());
    let (commits, audits, state) = store.snapshot();
    assert_eq!(commits, 1);
    assert_eq!(audits, 1);
    assert_eq!(state.map(|(revision, _, _)| revision), Some(1));

    coverage.set_covered(true);
    let retry = call_enroll_bootstrap(&service, &request).unwrap();
    assert_eq!(retry.outcome, "host-inert-retry");
    let (commits_after, audits_after, _) = store.snapshot();
    assert_eq!(
        commits_after, 1,
        "uncertain acknowledgement repeated the effect"
    );
    assert_eq!(
        audits_after, 1,
        "uncertain acknowledgement repeated the audit"
    );
    assert_eq!(coverage.calls.load(Ordering::SeqCst), 2);

    // Same-process reads and subsequent mutations must succeed without restart
    // because the inert retry reloaded durable state and replayed the audit chain.
    let pre_policy_fetch = call(
        &service,
        policy_fetch_request(&scope, b"fetch-after-retry-1"),
    )
    .unwrap();
    assert_ne!(
        pre_policy_fetch.outcome, "host-deny-scope",
        "reloaded control plane must recognize enrolled scope"
    );

    let publish = policy_request(&scope, &key, b"policy-after-retry-1");
    let second = call(&service, publish.clone()).unwrap();
    assert_eq!(second.outcome, "host-accepted");

    let post_policy_fetch = call(
        &service,
        policy_fetch_request(&scope, b"fetch-after-policy-1"),
    )
    .unwrap();
    assert_eq!(post_policy_fetch.outcome, "host-accepted");

    let (commits_after_second, audits_after_second, state_after_second) = store.snapshot();
    assert_eq!(commits_after_second, 2);
    assert_eq!(audits_after_second, 2);
    assert_eq!(state_after_second.map(|(revision, _, _)| revision), Some(2));

    let events = decoded_audit_events(&store);
    assert_eq!(events.len(), 2);
    assert_control_plane_event(
        &events[0],
        &scope,
        &request,
        AuditAction::Enroll,
        1,
        [0; 48],
    );
    assert_control_plane_event(
        &events[1],
        &scope,
        &publish,
        AuditAction::PolicyPublish,
        2,
        *events[0].digest(),
    );
}

#[test]
fn pending_resume_race_committed_by_peer_returns_inert_retry_and_resyncs() {
    struct RaceOnFirstResolve {
        inner: SharedTxStore,
        raced: Arc<AtomicBool>,
        peer: Arc<ControlPlaneService<SharedTxStore>>,
        raced_request: HostedRequest,
    }

    impl HostedAuditReplay for RaceOnFirstResolve {
        fn read_audit_payloads(&mut self, subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure> {
            self.inner.read_audit_payloads(subject)
        }
    }

    impl FencedTransactionStore for RaceOnFirstResolve {
        fn resolve_operation(
            &mut self,
            operation: &[u8],
            request_id: &[u8],
        ) -> Result<FencedResolution, StorageFailure> {
            if !self.raced.swap(true, Ordering::SeqCst) {
                let first_resolution = self.inner.resolve_operation(operation, request_id)?;
                assert!(matches!(first_resolution, FencedResolution::Pending { .. }));
                // Simulate a peer committing the exact same intent with a
                // different commit timestamp before our execute() runs.
                let peer_response = call_enroll_bootstrap(&self.peer, &self.raced_request)
                    .expect("peer commit succeeds");
                assert_eq!(peer_response.outcome, "host-accepted");
                return Ok(first_resolution);
            }
            self.inner.resolve_operation(operation, request_id)
        }

        fn reserve_operation(
            &mut self,
            intent: &OperationIntent,
            commit: &CommitInput,
        ) -> Result<(), StorageFailure> {
            self.inner.reserve_operation(intent, commit)
        }

        fn write_no_replace(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
        ) -> Result<ImmutableWriteReceipt, StorageFailure> {
            self.inner.write_no_replace(path, bytes)
        }

        fn delete_no_replace(
            &mut self,
            path: &StoragePath,
            generation: u64,
            fence: FenceToken,
        ) -> Result<(), StorageFailure> {
            self.inner.delete_no_replace(path, generation, fence)
        }

        fn commit_operation(
            &mut self,
            intent: &OperationIntent,
            objects: &[ImmutableObject],
            commit: &CommitInput,
        ) -> Result<FencedCommitReceipt, StorageFailure> {
            self.inner.commit_operation(intent, objects, commit)
        }
    }

    let store = SharedTxStore::default();
    let scope = scope();
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let enroll = enroll_request_with_key(&key, &scope, b"enroll-race-1");

    // Leave a Pending reservation in the shared store via a failed commit.
    let peer = Arc::new(ControlPlaneService::open(store.clone()).unwrap());
    peer.install_transaction_coordinator(
        store.clone(),
        CountingCoverage::default(),
        ControlPlaneOperationsAudit::new(AUDIT_SCOPE_DIGEST, 1_000).unwrap(),
    )
    .unwrap();
    store.fail_commits(true);
    assert_eq!(
        call_enroll_bootstrap(&peer, &enroll).unwrap().outcome,
        "host-indeterminate"
    );
    store.fail_commits(false);

    // `service` sees the Pending intent at commit_time_ms=2_000 while `peer`
    // commits it at commit_time_ms=1_000 before `service` executes.
    let service = ControlPlaneService::open(store.clone()).unwrap();
    service
        .install_transaction_coordinator(
            RaceOnFirstResolve {
                inner: store.clone(),
                raced: Arc::new(AtomicBool::new(false)),
                peer: Arc::clone(&peer),
                raced_request: enroll.clone(),
            },
            CountingCoverage::default(),
            ControlPlaneOperationsAudit::new(AUDIT_SCOPE_DIGEST, 2_000).unwrap(),
        )
        .unwrap();

    let raced = call_enroll_bootstrap(&service, &enroll).unwrap();
    assert_eq!(raced.outcome, "host-inert-retry");

    // `service` must now be resynchronized with durable state and the peer's
    // committed audit event so a follow-up mutation succeeds at revision 2.
    let publish = policy_request(&scope, &key, b"policy-after-race-1");
    let follow_up = call(&service, publish.clone()).unwrap();
    assert_eq!(follow_up.outcome, "host-accepted");

    let events = decoded_audit_events(&store);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].fact().revision, 1);
    assert_eq!(events[0].fact().time_ms, 1_000);
    assert_eq!(events[1].fact().revision, 2);
    assert_eq!(events[1].fact().time_ms, 2_000);
    assert_eq!(events[1].prior_event_digest(), events[0].digest());
}

#[test]
fn multi_team_enrollments_bind_distinct_scope_digests_and_independent_chains() {
    let (service, store, _coverage) = open_transactional();
    let team1_scope = scope_with_team(1);
    let team2_scope = scope_with_team(2);
    let team1_digest = hosted_scope_digest(&team1_scope).unwrap();
    let team2_digest = hosted_scope_digest(&team2_scope).unwrap();
    assert_ne!(team1_digest, team2_digest);

    let key1 = KeyPair::generate(Profile::Strict).unwrap();
    let key2 = KeyPair::generate(Profile::Strict).unwrap();
    let enroll1 = enroll_request_with_key(&key1, &team1_scope, b"team1-enroll-1");
    let enroll2 = enroll_request_with_key(&key2, &team2_scope, b"team2-enroll-1");

    assert_eq!(
        call_enroll_bootstrap(&service, &enroll1).unwrap().outcome,
        "host-accepted"
    );
    assert_eq!(
        call_enroll_bootstrap(&service, &enroll2).unwrap().outcome,
        "host-accepted"
    );

    let events = decoded_audit_events(&store);
    assert_eq!(events.len(), 2);
    assert_control_plane_event(
        &events[0],
        &team1_scope,
        &enroll1,
        AuditAction::Enroll,
        1,
        [0; 48],
    );
    assert_control_plane_event(
        &events[1],
        &team2_scope,
        &enroll2,
        AuditAction::Enroll,
        2,
        [0; 48],
    );
    assert_ne!(events[0].fact().scope_digest, events[1].fact().scope_digest);
    assert_ne!(events[0].fact().actor_alias, events[1].fact().actor_alias);

    let cp1 = service
        .audit_checkpoint(team1_digest, AUDIT_COMMIT_TIME_MS + 100)
        .unwrap();
    let cp2 = service
        .audit_checkpoint(team2_digest, AUDIT_COMMIT_TIME_MS + 100)
        .unwrap();
    assert_eq!(cp1.event_count(), 1);
    assert_eq!(cp2.event_count(), 1);
    drop(service);

    // Reopen and verify each team's replayed chain remains independent and
    // advances only on its own mutations.
    let reopened = ControlPlaneService::open(store.clone()).unwrap();
    reopened
        .install_transaction_coordinator(
            store.clone(),
            CountingCoverage::default(),
            audit_binding(),
        )
        .unwrap();
    reopened.verify_audit_checkpoint(&cp1).unwrap();
    reopened.verify_audit_checkpoint(&cp2).unwrap();

    let policy2 = policy_request(&team2_scope, &key2, b"team2-policy-1");
    let policy1 = policy_request(&team1_scope, &key1, b"team1-policy-1");
    assert_eq!(
        call(&reopened, policy2.clone()).unwrap().outcome,
        "host-accepted"
    );
    assert_eq!(
        call(&reopened, policy1.clone()).unwrap().outcome,
        "host-accepted"
    );

    let events = decoded_audit_events(&store);
    assert_eq!(events.len(), 4);
    assert_control_plane_event(
        &events[2],
        &team2_scope,
        &policy2,
        AuditAction::PolicyPublish,
        3,
        *events[1].digest(),
    );
    assert_control_plane_event(
        &events[3],
        &team1_scope,
        &policy1,
        AuditAction::PolicyPublish,
        4,
        *events[0].digest(),
    );
}

#[test]
fn resumed_pending_direct_denial_does_not_commit_or_increment_audit() {
    let (service, store, coverage) = open_transactional();
    let scope = scope();
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let mut denied_request = policy_request(&scope, &key, b"policy-pending-denied-1");
    denied_request.scope = WireScope::new(
        [9; 16],
        scope.repository.repository_id,
        scope.authority_journal_id,
        scope.target_log_id,
        "refs/heads/main",
    )
    .unwrap();
    store.seed_pending_intent(pending_intent_for_request("alice", &denied_request));

    let response = call(&service, denied_request).unwrap();
    assert_eq!(response.outcome, "host-deny-scope");
    let (commits, audits, state) = store.snapshot();
    assert_eq!(commits, 0, "resumed pending denial must not commit");
    assert_eq!(audits, 0, "resumed pending denial must not write audit");
    assert_eq!(
        state, None,
        "resumed pending denial must not advance state revision"
    );
    assert_eq!(coverage.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        store.resolution(b"policy-publish", b"policy-pending-denied-1"),
        FencedResolution::Absent,
        "resumed pending denial must release pending reservation"
    );
}

#[test]
fn resumed_pending_no_journal_rejection_does_not_commit_or_increment_audit() {
    let (service, store, coverage) = open_transactional();
    let scope = scope();
    let first_req = enroll_request(&scope, b"enroll-base-1");
    let first = call_enroll_bootstrap(&service, &first_req).unwrap();
    assert_eq!(first.outcome, "host-accepted");
    let baseline = store.snapshot();
    assert_eq!(baseline.0, 1);
    assert_eq!(baseline.1, 1);

    // A second enroll on the already-enrolled scope with a new request_id
    // evaluates to Evaluation::Mutation with applied.journal == false.
    let conflicting = enroll_request(&scope, b"enroll-pending-conflict-2");
    store.seed_pending_intent(pending_intent_for_request("alice", &conflicting));

    let response = call_enroll_bootstrap(&service, &conflicting).unwrap();
    assert_ne!(response.outcome, "host-accepted");
    assert_eq!(
        store.snapshot(),
        baseline,
        "resumed pending no-journal rejection must not increment revision or audit"
    );
    assert_eq!(coverage.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.resolution(b"enroll", b"enroll-pending-conflict-2"),
        FencedResolution::Absent,
        "resumed pending rejection must release pending reservation"
    );

    let follow_up_req = enroll_request(&scope_with_team(7), b"enroll-next-3");
    let follow_up = call_enroll_bootstrap(&service, &follow_up_req).unwrap();
    assert_eq!(follow_up.outcome, "host-accepted");
    let (commits, audits, state) = store.snapshot();
    assert_eq!(commits, 2);
    assert_eq!(audits, 2);
    assert_eq!(state.unwrap().0, 2);
}

fn review_report_request(scope: &HostedScope, index: usize) -> HostedRequest {
    let w = wire(scope);
    let req_id = format!("report-tx-{index:05}").into_bytes();
    let attempt_id = format!("attempt-tx-{index:05}").into_bytes();
    let run_id = format!("run-tx-{index:05}").into_bytes();
    HostedRequest {
        scope: w.clone(),
        operation: "review".to_owned(),
        request_id: req_id,
        expected_revision: 0,
        payload: payload::report(
            &w,
            &attempt_id,
            b"ERR_ACW_SCOPE demo/out-of-scope.txt",
            &run_id,
            b"refs/heads/main",
            ([0x76; 48], 8, 1, [0x77; 48]),
            b"ERR_ACW_SCOPE",
            b"demo/out-of-scope.txt",
            b"narrow the delegation and rerun",
            100 + index as u64,
        ),
    }
}

fn encode_legacy_v1_snapshot(events: &[Vec<u8>]) -> Vec<u8> {
    const LEGACY_TAG: &[u8] = b"pqvcs/hosted-control-plane/v1\0";
    let mut out = LEGACY_TAG.to_vec();
    out.extend_from_slice(&(events.len() as u32).to_be_bytes());
    for event in events {
        out.extend_from_slice(&(event.len() as u32).to_be_bytes());
        out.extend_from_slice(event);
    }
    out
}

#[test]
fn committed_retry_returns_inert_retry_in_constant_time_without_scanning_history() {
    let (service, store, coverage) = open_transactional();
    let scope = scope();
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let enroll = enroll_request_with_key(&key, &scope, b"retry-o1-enroll");
    assert_eq!(
        call_enroll_bootstrap(&service, &enroll).unwrap().outcome,
        "host-accepted"
    );

    let mut first_report_req = None;
    let mut first_report_result = Vec::new();
    for i in 0..30 {
        let req = review_report_request(&scope, i);
        let resp = call(&service, req.clone()).unwrap();
        assert_eq!(resp.outcome, "host-accepted");
        if i == 0 {
            first_report_req = Some(req);
            first_report_result = resp.result;
        }
    }

    let load_calls_before = store.load_journal_calls();
    let commits_before = store.snapshot().0;
    let audits_before = store.snapshot().1;
    let coverage_before = coverage.calls.load(Ordering::SeqCst);

    let retry = call(&service, first_report_req.unwrap()).unwrap();
    assert_eq!(retry.outcome, "host-inert-retry");
    assert_eq!(
        retry.result, first_report_result,
        "committed retry must return the exact original result bytes"
    );
    assert_eq!(
        store.load_journal_calls(),
        load_calls_before,
        "committed retry must not scan historical journal rows"
    );
    assert_eq!(store.snapshot().0, commits_before);
    assert_eq!(store.snapshot().1, audits_before);
    assert_eq!(
        coverage.calls.load(Ordering::SeqCst),
        coverage_before + 1,
        "committed retry must still verify custody coverage"
    );
}

#[test]
fn failed_and_conflicted_commits_restore_in_memory_reducer_state_from_durable_storage() {
    let (service, store, _coverage) = open_transactional();
    let scope1 = scope_with_team(1);
    let scope2 = scope_with_team(2);
    let key1 = KeyPair::generate(Profile::Strict).unwrap();
    let key2 = KeyPair::generate(Profile::Strict).unwrap();

    assert_eq!(
        call_enroll_bootstrap(&service, &enroll_request_with_key(&key1, &scope1, b"s1-e1"))
            .unwrap()
            .outcome,
        "host-accepted"
    );
    let (kf0, rel0) = release(&key1, &scope1, 0, None);
    let publish0 = HostedRequest {
        scope: wire(&scope1),
        operation: "policy-publish".to_owned(),
        request_id: b"s1-p0".to_vec(),
        expected_revision: 0,
        payload: payload::policy(&wire(&scope1), &kf0, &rel0),
    };
    assert_eq!(call(&service, publish0).unwrap().outcome, "host-accepted");
    let baseline_fetch = call(&service, policy_fetch_request(&scope1, b"f0")).unwrap();
    assert_eq!(baseline_fetch.outcome, "host-accepted");

    // 1) Inject commit failure on a speculative enroll for scope2.
    store.fail_commits(true);
    let failed_enroll = call_enroll_bootstrap(
        &service,
        &enroll_request_with_key(&key2, &scope2, b"s2-e1-fail"),
    )
    .unwrap();
    assert_eq!(failed_enroll.outcome, "host-indeterminate");
    store.fail_commits(false);

    // Speculative enroll for scope2 must have been rolled back via reload.
    let scope2_fetch = call(&service, policy_fetch_request(&scope2, b"f-s2")).unwrap();
    assert_eq!(
        scope2_fetch.outcome, "host-incomplete",
        "failed enroll must not leave scope2 in memory"
    );

    // 2) Inject commit failure on a speculative policy-publish (epoch 1) for scope1.
    let pred_digest = canonical_policy_digest(b"m8-test-policy-0");
    let (kf1, rel1) = release(&key1, &scope1, 1, Some(pred_digest));
    let publish1 = HostedRequest {
        scope: wire(&scope1),
        operation: "policy-publish".to_owned(),
        request_id: b"s1-p1-fail".to_vec(),
        expected_revision: 0,
        payload: payload::policy(&wire(&scope1), &kf1, &rel1),
    };
    store.fail_commits(true);
    let failed_policy = call(&service, publish1.clone()).unwrap();
    assert_eq!(failed_policy.outcome, "host-indeterminate");
    store.fail_commits(false);

    // Policy fetch on scope1 must still serve epoch 0, not speculative epoch 1.
    let after_fail_fetch = call(&service, policy_fetch_request(&scope1, b"f-s1-after")).unwrap();
    assert_eq!(after_fail_fetch.outcome, "host-accepted");
    assert_eq!(
        after_fail_fetch.result, baseline_fetch.result,
        "failed policy publish must not leave speculative policy epoch in memory"
    );

    // Retrying the same policy publish now succeeds cleanly.
    let retry_policy = call(&service, publish1).unwrap();
    assert_eq!(retry_policy.outcome, "host-accepted");
    let after_retry_fetch = call(&service, policy_fetch_request(&scope1, b"f-s1-final")).unwrap();
    assert_eq!(after_retry_fetch.outcome, "host-accepted");
    assert_ne!(after_retry_fetch.result, baseline_fetch.result);
}

#[test]
fn legacy_v1_snapshot_replays_cleanly_and_migrates_to_append_only_journal_on_next_write() {
    let (initial_service, store, _coverage) = open_transactional();
    let scope = scope();
    let key = KeyPair::generate(Profile::Strict).unwrap();

    let enroll = enroll_request_with_key(&key, &scope, b"legacy-enroll-1");
    assert_eq!(
        call_enroll_bootstrap(&initial_service, &enroll)
            .unwrap()
            .outcome,
        "host-accepted"
    );
    let policy0 = policy_request(&scope, &key, b"legacy-policy-0");
    assert_eq!(
        call(&initial_service, policy0).unwrap().outcome,
        "host-accepted"
    );
    let expected_policy0 = call(&initial_service, policy_fetch_request(&scope, b"pf0"))
        .unwrap()
        .result;
    drop(initial_service);

    // Convert durable storage to a legacy v1 monolithic TAG snapshot with 0 journal rows.
    let legacy_events: Vec<Vec<u8>> = store
        .journal_entries()
        .into_iter()
        .map(|(_, payload)| payload)
        .collect();
    assert_eq!(legacy_events.len(), 2);
    let (rev, fence, _) = store.snapshot().2.expect("baseline state");
    let legacy_blob = encode_legacy_v1_snapshot(&legacy_events);
    store.seed_legacy_snapshot(rev, fence, legacy_blob);
    assert!(store.journal_entries().is_empty());

    // Reopen on the legacy v1 snapshot; replay must succeed seamlessly.
    let migrated_service = ControlPlaneService::open(store.clone()).unwrap();
    migrated_service
        .install_transaction_coordinator(
            store.clone(),
            CountingCoverage::default(),
            audit_binding(),
        )
        .unwrap();
    let fetched = call(
        &migrated_service,
        policy_fetch_request(&scope, b"pf-legacy"),
    )
    .unwrap();
    assert_eq!(fetched.outcome, "host-accepted");
    assert_eq!(fetched.result, expected_policy0);

    // First transactional write migrates legacy events + appends the new event atomically.
    let report = review_report_request(&scope, 1);
    assert_eq!(
        call(&migrated_service, report).unwrap().outcome,
        "host-accepted"
    );
    let entries = store.journal_entries();
    assert_eq!(
        entries.len(),
        3,
        "legacy events (1..=2) and new event (3) must all be present in journal"
    );
    assert_eq!(entries[0], (1, legacy_events[0].clone()));
    assert_eq!(entries[1], (2, legacy_events[1].clone()));
    assert_eq!(entries[2].0, 3);
    let (_, _, head_bytes) = store.snapshot().2.expect("migrated head");
    assert!(
        head_bytes.starts_with(b"pqvcs/hosted-control-plane/v2\0"),
        "state row must transition to fixed-size v2 journal head"
    );
    assert!(head_bytes.len() < 128);
    drop(migrated_service);

    // Reopen again from the migrated append-only journal and write a 4th event.
    let post_migration = ControlPlaneService::open(store.clone()).unwrap();
    post_migration
        .install_transaction_coordinator(
            store.clone(),
            CountingCoverage::default(),
            audit_binding(),
        )
        .unwrap();
    let fetched2 = call(&post_migration, policy_fetch_request(&scope, b"pf-post")).unwrap();
    assert_eq!(fetched2.outcome, "host-accepted");
    assert_eq!(fetched2.result, expected_policy0);

    assert_eq!(
        call(&post_migration, review_report_request(&scope, 2))
            .unwrap()
            .outcome,
        "host-accepted"
    );
    assert_eq!(store.journal_entries().len(), 4);
    assert_eq!(store.snapshot().2.unwrap().2.len(), head_bytes.len());
}

#[test]
fn transactional_state_head_stays_fixed_size_across_50_consecutive_mutations() {
    let (service, store, _coverage) = open_transactional();
    let scope = scope();
    let key = KeyPair::generate(Profile::Strict).unwrap();
    assert_eq!(
        call_enroll_bootstrap(
            &service,
            &enroll_request_with_key(&key, &scope, b"fixed-e0")
        )
        .unwrap()
        .outcome,
        "host-accepted"
    );

    for i in 1..50 {
        let resp = call(&service, review_report_request(&scope, i)).unwrap();
        assert_eq!(resp.outcome, "host-accepted");
    }

    let state_lens = store.written_state_lens();
    assert_eq!(state_lens.len(), 50);
    let expected_head_len = b"pqvcs/hosted-control-plane/v2\0".len() + 8 + 48;
    assert!(
        expected_head_len < 128,
        "journal head must remain under 128 bytes"
    );
    for (idx, len) in state_lens.iter().enumerate() {
        assert_eq!(
            *len,
            expected_head_len,
            "commit {} wrote {} bytes to pqvcs_hosted_store.state instead of fixed {} bytes",
            idx + 1,
            len,
            expected_head_len
        );
    }
    assert_eq!(store.journal_entries().len(), 50);
}

#[test]
fn transactional_journal_commits_scale_constant_time_across_100_1000_and_5000_events() {
    let (service, store, _coverage) = open_transactional();
    let scope = scope();
    let key = KeyPair::generate(Profile::Strict).unwrap();
    assert_eq!(
        call_enroll_bootstrap(
            &service,
            &enroll_request_with_key(&key, &scope, b"scale-e0")
        )
        .unwrap()
        .outcome,
        "host-accepted"
    );

    let mut total_events = 1usize;
    let checkpoints = [100usize, 1_000usize, 5_000usize];
    let sample_window = 25usize;
    let mut measurements = Vec::new();

    for target in checkpoints {
        while total_events < target {
            let resp = call(&service, review_report_request(&scope, total_events)).unwrap();
            assert_eq!(resp.outcome, "host-accepted");
            total_events += 1;
        }
        let start = Instant::now();
        for _ in 0..sample_window {
            let resp = call(&service, review_report_request(&scope, total_events)).unwrap();
            assert_eq!(resp.outcome, "host-accepted");
            total_events += 1;
        }
        let elapsed = start.elapsed();
        let avg_us = elapsed.as_secs_f64() * 1_000_000.0 / (sample_window as f64);
        let state_len = *store.written_state_lens().last().unwrap();
        let journal_len = *store.written_journal_lens().last().unwrap();
        eprintln!(
            "[transactional-scale] N={target}: avg_write_us={avg_us:.1}, state_bytes={state_len}, journal_entry_bytes={journal_len}"
        );
        measurements.push((target, avg_us, state_len, journal_len));
    }

    let (_, lat_100, state_100, journal_100) = measurements[0];
    let (_, _, state_1000, journal_1000) = measurements[1];
    let (_, lat_5000, state_5000, journal_5000) = measurements[2];

    assert!(state_100 < 128);
    assert_eq!(state_100, state_1000);
    assert_eq!(state_100, state_5000);
    assert_eq!(journal_100, journal_1000);
    assert_eq!(journal_100, journal_5000);
    // At 50x event history (N=5000 vs N=100), O(1) commits must grow far slower than linear.
    assert!(
        lat_5000 < lat_100 * 10.0 + 5_000.0,
        "expected sub-linear steady-state latency at N=5000 ({lat_5000:.1}us) vs N=100 ({lat_100:.1}us)"
    );
}
