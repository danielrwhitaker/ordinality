//! M7-2.1 control-plane persistence and transport integration tests.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::{
    AuthenticatedClient, CancellationToken, Deadline, HostedRequest, HostedScope as WireScope,
    HostedTransport, PeerCredential, ServiceConfig, ServiceListener,
};
use pqvcs_hosted_service::{payload, ControlPlaneService};
use pqvcs_hosted_store::{HostedStateStore, PendingResolution, StateCommit, StateSnapshot};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{HostedPolicyRelease, PublicKeyFile, SignedRecord, StoredRecord};
use pqvcs_server_core::change_proof::{
    canonical_policy_digest, decode as proof_decode, encode as proof_encode, evaluate, sha384,
    PccValue, ProofVerdict, RecordKind,
};
use pqvcs_server_core::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_server_core::rec_codec::Reader;
use pqvcs_server_core::storage::FenceToken;

#[path = "support/real_proof.rs"]
mod real_proof;

const PROOF: &[u8] = include_bytes!("../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");

fn unavailable() -> StorageFailure {
    StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable))
}

type PendingFile = ([u8; 48], u8, Vec<u8>);

struct FileStore {
    path: PathBuf,
}
impl FileStore {
    fn new(path: PathBuf) -> Self {
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
    fn state(&self) -> PathBuf {
        self.path.join("state")
    }
    fn load_file(&self) -> Option<(u64, u64, Vec<u8>)> {
        let bytes = fs::read(self.state()).ok()?;
        let mut r = Reader::new(&bytes);
        let revision = r.u64().unwrap();
        let fence = r.u64().unwrap();
        let state = r.b().unwrap().bytes.to_vec();
        Some((revision, fence, state))
    }
    fn pending_path(&self, operation: &[u8], request_id: &[u8]) -> PathBuf {
        let mut preimage = operation.len().to_be_bytes().to_vec();
        preimage.extend_from_slice(operation);
        preimage.extend_from_slice(&request_id.len().to_be_bytes());
        preimage.extend_from_slice(request_id);
        let digest = sha384(&preimage);
        let hex = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        self.path.join(format!("pending-{hex}"))
    }
    fn write_pending(
        &self,
        path: &Path,
        digest: &[u8; 48],
        status: u8,
        result: &[u8],
    ) -> Result<(), StorageFailure> {
        let mut bytes = digest.to_vec();
        bytes.push(status);
        bytes.extend_from_slice(&(result.len() as u64).to_be_bytes());
        bytes.extend_from_slice(result);
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, bytes).map_err(|_| unavailable())?;
        fs::rename(&tmp, path).map_err(|_| unavailable())
    }
    fn read_pending(&self, path: &Path) -> Result<Option<PendingFile>, StorageFailure> {
        let Ok(bytes) = fs::read(path) else {
            return Ok(None);
        };
        if bytes.len() < 57 {
            return Err(StorageFailure::Corrupted);
        }
        let digest: [u8; 48] = bytes[..48]
            .try_into()
            .map_err(|_| StorageFailure::Corrupted)?;
        let status = bytes[48];
        let len = u64::from_be_bytes(
            bytes[49..57]
                .try_into()
                .map_err(|_| StorageFailure::Corrupted)?,
        ) as usize;
        if bytes.len() != 57 + len {
            return Err(StorageFailure::Corrupted);
        }
        Ok(Some((digest, status, bytes[57..].to_vec())))
    }
}
impl HostedStateStore for FileStore {
    fn load(&mut self, _subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        Ok(self
            .load_file()
            .map(|(revision, fence, bytes)| StateSnapshot {
                bytes,
                revision,
                fence: FenceToken::new(fence),
            }))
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
        let current = self.load_file();
        let actual_revision = current.as_ref().map_or(0, |x| x.0);
        let actual_fence = current.as_ref().map_or(0, |x| x.1);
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
        let revision = expected_revision
            .checked_add(1)
            .ok_or(StorageFailure::BoundsExceeded)?;
        let mut bytes = revision.to_be_bytes().to_vec();
        bytes.extend_from_slice(&next_fence.get().to_be_bytes());
        bytes.extend_from_slice(&(state.len() as u32).to_be_bytes());
        bytes.extend_from_slice(state);
        let tmp = self.path.join("state.tmp");
        fs::write(&tmp, &bytes).map_err(|_| unavailable())?;
        fs::rename(&tmp, self.state()).map_err(|_| unavailable())?;
        Ok(StateCommit {
            revision,
            fence: next_fence,
        })
    }
    fn reserve_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        _subject: &[u8],
        digest: [u8; 48],
    ) -> Result<(), StorageFailure> {
        let path = self.pending_path(operation, request_id);
        if let Some((existing, _, _)) = self.read_pending(&path)? {
            return if existing == digest {
                Ok(())
            } else {
                Err(StorageFailure::AlreadyExists)
            };
        }
        self.write_pending(&path, &digest, 0, &[])
    }
    fn complete_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        digest: [u8; 48],
        result: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<(), StorageFailure> {
        let path = self.pending_path(operation, request_id);
        let Some((existing, _, _)) = self.read_pending(&path)? else {
            return Err(StorageFailure::NotFound);
        };
        if existing != digest {
            return Err(StorageFailure::Corrupted);
        }
        self.write_pending(&path, &digest, 1, result)
    }
    fn resolve(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<PendingResolution, StorageFailure> {
        let Some((request_digest, status, result)) =
            self.read_pending(&self.pending_path(operation, request_id))?
        else {
            return Ok(PendingResolution::Absent);
        };
        Ok(if status == 1 {
            PendingResolution::Completed {
                request_digest,
                result,
            }
        } else {
            PendingResolution::Pending { request_digest }
        })
    }
}

fn scope() -> HostedScope {
    scope_for_proof(PROOF)
}

fn scope_for_proof(proof_bytes: &[u8]) -> HostedScope {
    let envelope = proof_decode(proof_bytes).unwrap();
    let header = envelope.record(RecordKind::Header).unwrap();
    let repository = envelope.record(RecordKind::Repository).unwrap();
    HostedScope::new(
        [1; 16],
        HostedRepositoryIdentity::new(
            repository.bytes(2).unwrap().try_into().unwrap(),
            header.uint(4).unwrap(),
            header.bytes(5).unwrap().to_vec(),
            header.bytes(6).unwrap().to_vec(),
        )
        .unwrap(),
        repository.bytes(3).unwrap().try_into().unwrap(),
        repository.bytes(4).unwrap().try_into().unwrap(),
        b"refs/heads/main".to_vec(),
    )
    .unwrap()
}
fn wire(scope: &HostedScope) -> WireScope {
    WireScope::new(
        scope.team_id,
        scope.repository.repository_id,
        scope.authority_journal_id,
        scope.target_log_id,
        "refs/heads/main",
    )
    .unwrap()
}
fn preview(key: &KeyPair, scope: &HostedScope) -> EnrollmentPreview {
    let transfers = TransferChoices::none()
        .with(TransferKind::PolicyDistribution)
        .with(TransferKind::ReviewSharing);
    EnrollmentPreview::new(
        scope.clone(),
        *key.key_id().as_bytes(),
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::PolicyPublisher,
            HostedGrant::Reviewer,
        ]),
        transfers,
        BTreeSet::from([
            EvidenceClass::PolicyReleases,
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::RefusalReports,
            EvidenceClass::ReviewEvents,
        ]),
        RetentionTerms {
            retention_ms: 30_000,
            cancellation_export_ms: 5_000,
        },
        [5; 48],
    )
    .unwrap()
}

struct Server {
    addr: std::net::SocketAddr,
    cancel: CancellationToken,
    thread: Option<std::thread::JoinHandle<Result<(), pqvcs_hosted_net::TransportError>>>,
}
impl Server {
    fn stop(mut self) {
        self.cancel.cancel();
        let _ = self.thread.take().unwrap().join();
    }
}
fn tempdir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("m7-control-{name}-{}-{nanos}", std::process::id()))
}
fn start(dir: &Path) -> Server {
    let peers = vec![
        PeerCredential::client("alice", vec![b'a'; 32]),
        PeerCredential::client("bob", vec![b'b'; 32]),
    ];
    let config = ServiceConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        challenge_lifetime: Duration::from_secs(30),
        service_identity: "service".to_owned(),
        peers,
    };
    let service = ControlPlaneService::open(FileStore::new(dir.to_path_buf())).unwrap();
    let listener = ServiceListener::bind(config, service).unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let thread_cancel = cancel.clone();
    let thread = std::thread::spawn(move || listener.serve_until(&thread_cancel));
    Server {
        addr,
        cancel,
        thread: Some(thread),
    }
}
fn client(server: &Server, identity: &str) -> AuthenticatedClient {
    let secret = if identity == "alice" {
        vec![b'a'; 32]
    } else {
        vec![b'b'; 32]
    };
    AuthenticatedClient::new(server.addr, PeerCredential::client(identity, secret))
}
fn exchange(
    client: &AuthenticatedClient,
    scope: WireScope,
    operation: &str,
    id: &str,
    payload: Vec<u8>,
) -> pqvcs_hosted_net::HostedResponse {
    client
        .exchange(
            HostedRequest {
                scope,
                operation: operation.to_owned(),
                request_id: id.as_bytes().to_vec(),
                expected_revision: 0,
                payload,
            },
            Deadline::after(Duration::from_secs(5)),
            &CancellationToken::new(),
        )
        .unwrap()
}
fn enroll(server: &Server, scope: &HostedScope, key: &KeyPair) {
    let wire = wire(scope);
    let preview = preview(key, scope).encode_vec().unwrap();
    let alice = client(server, "alice");
    let response = exchange(
        &alice,
        wire,
        "enroll",
        "enroll-1",
        payload::enroll(&preview, &["alice", "bob"]),
    );
    assert_eq!(response.outcome, "host-accepted");
}
fn release(
    key: &KeyPair,
    scope: &HostedScope,
    epoch: u64,
    fill: u8,
    predecessor: Option<[u8; 48]>,
) -> (Vec<u8>, Vec<u8>, [u8; 48]) {
    let policy_bytes = format!("m7-test-policy-{fill}").into_bytes();
    let digest = canonical_policy_digest(&policy_bytes);
    let record = HostedPolicyRelease {
        team_id: scope.team_id.to_vec(),
        repository: scope.repository.repository_id.to_vec(),
        branch_or_target: scope.target.clone(),
        policy_id: vec![8; 48],
        epoch,
        version: epoch,
        policy_digest: digest.to_vec(),
        predecessor_policy_digest: predecessor.map_or_else(Vec::new, |x| x.to_vec()),
        policy_bytes,
    };
    let signed = SignedRecord::sign(&record, key, Profile::Strict).unwrap();
    let bytes = StoredRecord::from_signed(&signed).encode().unwrap();
    let key_file = PublicKeyFile {
        key: key.public().clone(),
    }
    .encode()
    .unwrap();
    (key_file, bytes, digest)
}
fn ingest_subject(bytes: &[u8]) -> ([u8; 16], u64, Vec<[u8; 16]>) {
    let (_, subject, duplicates, superseded) = payload::ingest_result(bytes).unwrap();
    (subject, duplicates, superseded)
}
type AuditRow = (u64, Vec<u8>, Option<Vec<u8>>, String, String);

struct Item {
    kind: String,
    basis: String,
    state: String,
    assignee: Option<Vec<u8>>,
    revision: u64,
    duplicates: u64,
    superseded_by: Option<Vec<u8>>,
    audit: Vec<AuditRow>,
}
fn rbtest(r: &mut Reader<'_>) -> Vec<u8> {
    r.b().unwrap().bytes.to_vec()
}
fn opttest(r: &mut Reader<'_>) -> Option<Vec<u8>> {
    match r.u64().unwrap() {
        0 => None,
        1 => Some(rbtest(r)),
        _ => panic!("bad option"),
    }
}
fn parse_item(bytes: &[u8]) -> Item {
    let mut r = Reader::new(bytes);
    let _subject = rbtest(&mut r);
    let kind = String::from_utf8(rbtest(&mut r)).unwrap();
    let _outcome = rbtest(&mut r);
    let basis = String::from_utf8(rbtest(&mut r)).unwrap();
    let state = String::from_utf8(rbtest(&mut r)).unwrap();
    let _run = rbtest(&mut r);
    let _target = rbtest(&mut r);
    let _policy = rbtest(&mut r);
    let assignee = opttest(&mut r);
    let revision = r.u64().unwrap();
    let duplicates = r.u64().unwrap();
    let _first = r.u64().unwrap();
    let superseded_by = opttest(&mut r);
    let count = r.n().unwrap();
    let mut audit = Vec::new();
    for _ in 0..count {
        let rev = r.u64().unwrap();
        let actor = rbtest(&mut r);
        let assignee = opttest(&mut r);
        let op = String::from_utf8(rbtest(&mut r)).unwrap();
        let result = String::from_utf8(rbtest(&mut r)).unwrap();
        let _time = r.u64().unwrap();
        audit.push((rev, actor, assignee, op, result));
    }
    Item {
        kind,
        basis,
        state,
        assignee,
        revision,
        duplicates,
        superseded_by,
        audit,
    }
}

fn stale_acw_proof() -> Vec<u8> {
    let mut envelope = proof_decode(PROOF).unwrap();
    let policy = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Policy)
        .unwrap();
    let epoch = policy
        .fields
        .iter_mut()
        .find(|field| field.id == 2)
        .unwrap();
    let PccValue::Uint(original) = epoch.value else {
        panic!("policy epoch must be an integer");
    };
    epoch.value = PccValue::Uint(original + 1);
    let bytes = proof_encode(&envelope).unwrap();
    assert!(matches!(evaluate(&bytes), ProofVerdict::Refused(_)));
    bytes
}

#[test]
fn m7_policy_two_clients_converge_and_wrong_signer_fork_rollback_stale_acw_lose() {
    let dir = tempdir("policy");
    let server = start(&dir);
    let scope = scope();
    let wire = wire(&scope);
    let key = KeyPair::generate(Profile::Strict).unwrap();
    let wrong = KeyPair::generate(Profile::Strict).unwrap();
    enroll(&server, &scope, &key);
    let alice = client(&server, "alice");
    let bob = client(&server, "bob");

    let (key_file, p0, d0) = release(&key, &scope, 0, 0, None);
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-p0",
        payload::policy(&wire, &key_file, &p0),
    );
    assert_eq!(r.outcome, "host-accepted");
    let (_, p1, d1) = release(&key, &scope, 1, 1, Some(d0));
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-p1",
        payload::policy(&wire, &key_file, &p1),
    );
    assert_eq!(r.outcome, "host-accepted");
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-p1",
        payload::policy(&wire, &key_file, &p1),
    );
    assert_eq!(r.outcome, "host-inert-retry");
    let sync = exchange(&bob, wire.clone(), "policy-sync", "sync-1", Vec::new());
    assert_eq!(sync.outcome, "host-accepted");
    assert_eq!(sync.result, p1);

    let (wrong_file, wrong_release, _) = release(&wrong, &scope, 2, 2, Some(d1));
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-wrong",
        payload::policy(&wire, &wrong_file, &wrong_release),
    );
    assert_eq!(r.outcome, "host-deny-scope");
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-rollback",
        payload::policy(&wire, &key_file, &p0),
    );
    assert_eq!(r.outcome, "host-conflict");
    let (_, fork, _) = release(&key, &scope, 2, 3, Some(d0));
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-fork",
        payload::policy(&wire, &key_file, &fork),
    );
    assert_eq!(r.outcome, "host-conflict");
    let (_, gap, _) = release(&key, &scope, 3, 4, Some(d1));
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-gap",
        payload::policy(&wire, &key_file, &gap),
    );
    assert_eq!(r.outcome, "host-conflict");

    let stale = exchange(
        &alice,
        wire.clone(),
        "review",
        "stale-acw",
        payload::proof(&wire, b"stale-acw", &stale_acw_proof(), 90),
    );
    assert_eq!(stale.outcome, "host-conflict");

    server.stop();
    let server = start(&dir);
    let alice = client(&server, "alice");
    let bob = client(&server, "bob");
    let r = exchange(
        &alice,
        wire.clone(),
        "policy-publish",
        "pub-p1",
        payload::policy(&wire, &key_file, &p1),
    );
    assert_eq!(r.outcome, "host-inert-retry");
    let sync = exchange(&bob, wire, "policy-fetch", "sync-2", Vec::new());
    assert_eq!(sync.outcome, "host-accepted");
    assert_eq!(sync.result, p1);
    server.stop();
}

#[test]
fn m7_review_restart_preserves_dedup_report_filter_actor_history_and_lifecycle() {
    let dir = tempdir("review");
    let server = start(&dir);
    let produced = real_proof::produce_real_proof();
    let scope = scope_for_proof(&produced.proof_bytes);
    let wire = wire(&scope);
    let key = KeyPair::generate(Profile::Strict).unwrap();
    enroll(&server, &scope, &key);
    let alice = client(&server, "alice");
    let _bob = client(&server, "bob");
    let trust_refs: Vec<(&[u8], &[u8])> = produced
        .trust_keys
        .iter()
        .map(|(alg, pk)| (alg.as_slice(), pk.as_slice()))
        .collect();
    let anchors = exchange(
        &alice,
        wire.clone(),
        "review",
        "anchors-1",
        payload::trust_anchors(&wire, &trust_refs),
    );
    assert_eq!(anchors.outcome, "host-accepted");

    let ingested = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-1",
        payload::proof(&wire, b"proof-attempt", &produced.proof_bytes, 100),
    );
    assert_eq!(ingested.outcome, "host-accepted");
    let (subject, _, _) = ingest_subject(&ingested.result);
    let duplicate = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-2",
        payload::proof(&wire, b"proof-attempt-2", &produced.proof_bytes, 101),
    );
    assert_eq!(ingest_subject(&duplicate.result).1, 1);
    let report = exchange(
        &alice,
        wire.clone(),
        "review",
        "report-1",
        payload::report(
            &wire,
            b"report-attempt",
            b"ERR_ACW_SCOPE demo/out-of-scope.txt",
            b"run-report",
            b"refs/heads/review-report",
            ([0x76; 48], 8, 1, [0x77; 48]),
            b"ERR_ACW_SCOPE",
            b"demo/out-of-scope.txt",
            b"narrow the delegation and rerun",
            110,
        ),
    );
    assert_eq!(report.outcome, "host-accepted");
    let (report_subject, _, _) = ingest_subject(&report.result);

    let claim = exchange(
        &alice,
        wire.clone(),
        "review",
        "claim-1",
        payload::claim(&wire, subject, 0, 130),
    );
    assert_eq!(claim.outcome, "host-accepted");
    let handoff = exchange(
        &alice,
        wire.clone(),
        "review",
        "handoff-1",
        payload::handoff(&wire, subject, 1, 140, b"bob", b"please review"),
    );
    assert_eq!(handoff.outcome, "host-accepted");

    server.stop();
    let server = start(&dir);
    let alice = client(&server, "alice");
    let bob = client(&server, "bob");
    let exact_retry = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-2",
        payload::proof(&wire, b"proof-attempt-2", &produced.proof_bytes, 101),
    );
    assert_eq!(exact_retry.outcome, "host-inert-retry");
    assert_eq!(ingest_subject(&exact_retry.result).1, 1);
    let duplicate = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-3",
        payload::proof(&wire, b"proof-attempt-3", &produced.proof_bytes, 120),
    );
    assert_eq!(ingest_subject(&duplicate.result).1, 2);

    let stale = exchange(
        &bob,
        wire.clone(),
        "review",
        "stale-1",
        payload::reviewed(&wire, subject, 1, 150, b"stale"),
    );
    assert_eq!(stale.outcome, "host-conflict");
    let reviewed = exchange(
        &bob,
        wire.clone(),
        "review",
        "reviewed-1",
        payload::reviewed(&wire, subject, 2, 160, b"reviewed"),
    );
    assert_eq!(reviewed.outcome, "host-accepted");

    let detail = exchange(
        &bob,
        wire.clone(),
        "review",
        "get-1",
        payload::get(&wire, subject),
    );
    assert_eq!(detail.outcome, "host-accepted");
    let item = parse_item(&detail.result);
    assert_eq!(item.state, "reviewed");
    assert_eq!(item.revision, 3);
    assert_eq!(item.duplicates, 2);
    assert_eq!(item.assignee.as_deref(), Some(b"bob".as_slice()));
    let history = item
        .audit
        .iter()
        .map(|(_, actor, assignee, op, result)| {
            (
                String::from_utf8(actor.clone()).unwrap(),
                assignee.clone().map(|x| String::from_utf8(x).unwrap()),
                op.clone(),
                result.clone(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        history,
        vec![
            (
                "alice".to_owned(),
                Some("alice".to_owned()),
                "claim".to_owned(),
                "applied".to_owned()
            ),
            (
                "alice".to_owned(),
                Some("bob".to_owned()),
                "hand-off".to_owned(),
                "applied".to_owned()
            ),
            (
                "bob".to_owned(),
                None,
                "mark-reviewed".to_owned(),
                "host-conflict".to_owned()
            ),
            (
                "bob".to_owned(),
                None,
                "mark-reviewed".to_owned(),
                "applied".to_owned()
            ),
        ]
    );

    let replacement = exchange(
        &alice,
        wire.clone(),
        "review",
        "proof-replacement",
        payload::proof(
            &wire,
            b"replacement-attempt",
            &produced.replacement_proof_bytes,
            170,
        ),
    );
    assert_eq!(replacement.outcome, "host-accepted");
    let (new_subject, _, superseded) = ingest_subject(&replacement.result);
    assert_eq!(superseded, vec![subject]);
    let old = parse_item(
        &exchange(
            &bob,
            wire.clone(),
            "review",
            "get-old",
            payload::get(&wire, subject),
        )
        .result,
    );
    assert_eq!(old.state, "superseded");
    assert_eq!(old.superseded_by, Some(new_subject.to_vec()));
    let new = parse_item(
        &exchange(
            &bob,
            wire.clone(),
            "review",
            "get-new",
            payload::get(&wire, new_subject),
        )
        .result,
    );
    assert_eq!(new.state, "new");
    assert_eq!(new.revision, 0);
    assert!(new.audit.is_empty());

    let list = exchange(
        &bob,
        wire.clone(),
        "review",
        "list-reports",
        payload::list_filtered(
            &wire,
            Some(b"run-report"),
            None,
            None,
            None,
            None,
            2,
            2,
            false,
            0,
            50,
        ),
    );
    assert_eq!(list.outcome, "host-accepted");
    let mut lr = Reader::new(&list.result);
    assert_eq!(lr.n().unwrap(), 1);
    let encoded_report = lr.b().unwrap().bytes.to_vec();
    let report_item = parse_item(&encoded_report);
    assert_eq!(report_item.kind, "refusal-report");
    assert_eq!(report_item.basis, "reported-failure");
    let proof_list = exchange(
        &bob,
        wire.clone(),
        "review",
        "list-proofs",
        payload::list_filtered(
            &wire,
            None,
            Some(b"refs/heads/main"),
            None,
            None,
            None,
            1,
            1,
            false,
            0,
            50,
        ),
    );
    let mut proof_reader = Reader::new(&proof_list.result);
    assert_eq!(proof_reader.n().unwrap(), 1);
    let report_detail_response = exchange(
        &bob,
        wire.clone(),
        "review",
        "get-report",
        payload::get(&wire, report_subject),
    );
    let report_detail = parse_item(&report_detail_response.result);
    assert_eq!(report_detail.basis, "reported-failure");
    server.stop();
}
