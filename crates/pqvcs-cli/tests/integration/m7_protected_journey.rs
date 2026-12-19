//! M7-3.1 protected agent journey across two roster rotation cuts.
//!
//! The outer test owns independent network services.  Each phase runs the real
//! `ord agent` command, which itself invokes the real `ord` binary for proof
//! creation.  The outer test then binds the resulting Git publication evidence
//! to portable protected PCCs and verifies them in fresh read-only processes.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use aws_lc_rs::digest;
use pqvcs_hosted_net::{
    AuthenticatedClient, CancellationToken, Deadline, HostedRequest, HostedResponse,
    HostedScope as WireScope, HostedTransport, PeerCredential, PeerRole, ServiceConfig,
    ServiceHandler, ServiceListener, TransportError,
};
use pqvcs_hosted_service::{
    payload, ControlPlaneService, ExpectedArchiveInventory, LifecycleWorker,
};
use pqvcs_hosted_store::{HostedStateStore, PendingResolution, StateCommit, StateSnapshot};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{HostedPolicyRelease, PublicKeyFile, SignedRecord, StoredRecord};
use pqvcs_server_core::change_proof::{
    self, canonical_policy_digest, object_closure_roots, ProofTrustAnchors, RecordKind,
    TrustedProofKey,
};
use pqvcs_server_core::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_core::hosted_archive::{
    preview_proof_set, ArchiveObjectInput, ArchiveObjectKind, HostedArchiveStore, ProofSetInput,
};
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_server_core::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_core::hosted_witness::{HostedWitnessReceipt, HostedWitnessRequest};
use pqvcs_server_core::protected_proof::{EvidenceKind, WitnessEvidenceDescriptor};
use pqvcs_server_core::rec_codec::{put_b, Reader};
use pqvcs_server_core::storage::FenceToken;

use crate::common::{binary, git as git_test, Sor};

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = digest::digest(&digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn unavailable() -> StorageFailure {
    StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable))
}

type PendingFile = ([u8; 48], u8, Vec<u8>);

/// File-backed control-plane state store.  This is deliberately small but has
/// the same generation/fence and pending-request semantics as the production
/// store port, so service restarts reread authoritative state.
#[derive(Debug)]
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
        let mut reader = Reader::new(&bytes);
        let revision = reader.u64().unwrap();
        let fence = reader.u64().unwrap();
        let state = reader.b().unwrap().bytes.to_vec();
        Some((revision, fence, state))
    }

    fn pending_path(&self, operation: &[u8], request_id: &[u8]) -> PathBuf {
        let mut preimage = operation.len().to_be_bytes().to_vec();
        preimage.extend_from_slice(operation);
        preimage.extend_from_slice(&request_id.len().to_be_bytes());
        preimage.extend_from_slice(request_id);
        self.path
            .join(format!("pending-{}", hex(&sha384(&preimage))))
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

impl HostedArchiveStore for FileStore {
    fn stage_package(
        &mut self,
        _scope: &HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        let path = self.path.join(format!("archive-staged-{}", hex(proof_id)));
        let temp = path.with_extension("tmp");
        fs::write(&temp, bytes).map_err(|_| unavailable())?;
        fs::rename(&temp, path).map_err(|_| unavailable())
    }

    fn sync_staged_package(
        &mut self,
        _scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.path.join(format!("archive-staged-{}", hex(proof_id))))
            .and_then(|file| file.sync_all())
            .map_err(|_| unavailable())
    }

    fn read_staged_package(
        &mut self,
        _scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        fs::read(self.path.join(format!("archive-staged-{}", hex(proof_id))))
            .map_err(|_| unavailable())
    }

    fn publish_package_no_replace(
        &mut self,
        _scope: &HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        let staged = self.path.join(format!("archive-staged-{}", hex(proof_id)));
        let published = self
            .path
            .join(format!("archive-published-{}", hex(proof_id)));
        if published.exists() {
            return Ok(false);
        }
        if staged.exists() {
            fs::rename(&staged, &published).map_err(|_| unavailable())?;
        } else {
            let temp = published.with_extension("tmp");
            fs::write(&temp, bytes).map_err(|_| unavailable())?;
            fs::rename(&temp, &published).map_err(|_| unavailable())?;
        }
        Ok(true)
    }

    fn sync_package_parent(
        &mut self,
        _scope: &HostedScope,
        _proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        #[cfg(unix)]
        {
            fs::File::open(&self.path)
                .and_then(|dir| dir.sync_all())
                .map_err(|_| unavailable())
        }
        #[cfg(not(unix))]
        {
            let _ = &self.path;
            Ok(())
        }
    }

    fn read_published_package(
        &mut self,
        _scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        fs::read(
            self.path
                .join(format!("archive-published-{}", hex(proof_id))),
        )
        .map_err(|_| unavailable())
    }

    fn delete_package(
        &mut self,
        _scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        for prefix in ["archive-staged", "archive-published"] {
            let path = self.path.join(format!("{prefix}-{}", hex(proof_id)));
            if path.exists() {
                fs::remove_file(path).map_err(|_| unavailable())?;
            }
        }
        Ok(())
    }
}

struct Server {
    addr: SocketAddr,
    cancel: CancellationToken,
    thread: Option<std::thread::JoinHandle<Result<(), TransportError>>>,
}

impl Server {
    fn stop(self) {
        let mut this = self;
        this.cancel.cancel();
        let _ = this.thread.take().unwrap().join();
    }
}

fn client(addr: SocketAddr, identity: &str, secret: u8) -> AuthenticatedClient {
    AuthenticatedClient::new(addr, PeerCredential::client(identity, vec![secret; 32]))
}

fn exchange_result(
    client: &AuthenticatedClient,
    scope: WireScope,
    operation: &str,
    id: &str,
    payload: Vec<u8>,
) -> Result<HostedResponse, TransportError> {
    client.exchange(
        HostedRequest {
            scope,
            operation: operation.to_owned(),
            request_id: id.as_bytes().to_vec(),
            expected_revision: 0,
            payload,
        },
        Deadline::after(Duration::from_secs(8)),
        &CancellationToken::new(),
    )
}

fn exchange(
    client: &AuthenticatedClient,
    scope: WireScope,
    operation: &str,
    id: &str,
    payload: Vec<u8>,
) -> HostedResponse {
    exchange_result(client, scope, operation, id, payload).unwrap()
}

fn start_control(dir: &Path) -> Server {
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

#[derive(Debug, Default)]
struct WitnessState {
    epoch: u64,
    floor_size: u64,
    final_receipts: BTreeMap<u64, Vec<u8>>,
    last_sizes: BTreeMap<u64, u64>,
}

#[derive(Debug)]
struct WitnessHandler {
    state: Mutex<WitnessState>,
}

impl WitnessHandler {
    fn receipt_for(
        &self,
        request: &HostedWitnessRequest,
        git_evidence: &[u8],
        prior: Option<Vec<u8>>,
    ) -> Vec<u8> {
        let operators: BTreeSet<[u8; 16]> =
            request.roster.operators.iter().copied().take(3).collect();
        let receipt = HostedWitnessReceipt {
            request_digest: request.digest().unwrap(),
            policy: request.policy.clone(),
            roster: request.roster.clone(),
            publication: request.publication.clone(),
            operators,
            signed_note: [b"journey note ".as_slice(), git_evidence].concat(),
            strict_items: vec![[b"journey strict item ".as_slice(), git_evidence].concat()],
            chain_link_evidence: prior.into_iter().collect(),
            receipt_digest: [0; 48],
        }
        .seal()
        .unwrap();
        receipt.encode_vec().unwrap()
    }
}

impl ServiceHandler for WitnessHandler {
    fn handle(
        &self,
        _role: PeerRole,
        _request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        Err(TransportError::Rejected(
            "authenticated identity required".into(),
        ))
    }

    fn handle_authenticated(
        &self,
        _role: PeerRole,
        _identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        let reject = |text: &str| Err(TransportError::Rejected(text.to_owned()));
        match request.operation.as_str() {
            "witness-submit" => {
                let mut reader = Reader::new(&request.payload);
                let request_bytes = reader
                    .b()
                    .map_err(|_| TransportError::MalformedFrame("witness request"))?
                    .bytes
                    .to_vec();
                let git_evidence = reader
                    .b()
                    .map_err(|_| TransportError::MalformedFrame("git evidence"))?
                    .bytes
                    .to_vec();
                reader
                    .finish()
                    .map_err(|_| TransportError::MalformedFrame("witness submit"))?;
                let witness_request = HostedWitnessRequest::decode_vec(&request_bytes)
                    .map_err(|_| TransportError::MalformedFrame("witness request"))?;
                let mut state = self.state.lock().unwrap();
                if witness_request.roster.epoch != state.epoch {
                    return reject("stale-witness-epoch");
                }
                if witness_request.publication.tree_root != sha256(&git_evidence) {
                    return reject("witness-git-publication-mismatch");
                }
                let strict_head = change_proof::sha384(
                    &[b"strict-head-".as_slice(), git_evidence.as_slice()].concat(),
                );
                if witness_request
                    .publication
                    .strict_heads
                    .iter()
                    .any(|head| head.digest != strict_head)
                {
                    return reject("witness-strict-head-mismatch");
                }
                let previous_size = state
                    .last_sizes
                    .get(&state.epoch)
                    .copied()
                    .unwrap_or(state.floor_size);
                if witness_request.publication.tree_size <= previous_size {
                    return reject("witness-publication-not-monotonic");
                }
                let prior = if state.epoch == 0 {
                    None
                } else {
                    Some(
                        state
                            .final_receipts
                            .get(&(state.epoch - 1))
                            .cloned()
                            .ok_or_else(|| {
                                TransportError::Rejected("missing-cut-receipt".into())
                            })?,
                    )
                };
                let receipt = self.receipt_for(&witness_request, &git_evidence, prior);
                let active_epoch = state.epoch;
                state
                    .last_sizes
                    .insert(active_epoch, witness_request.publication.tree_size);
                Ok(HostedResponse::accepted(request.request_id, receipt)?)
            }
            "witness-status" => {
                let receipt_bytes = request.payload;
                let receipt = HostedWitnessReceipt::decode_vec(&receipt_bytes)
                    .map_err(|_| TransportError::MalformedFrame("rotation receipt"))?;
                let mut state = self.state.lock().unwrap();
                if receipt.roster.epoch != state.epoch {
                    return reject("rotation-receipt-epoch-mismatch");
                }
                if state.epoch >= 2 {
                    return reject("rotation-epoch-bound");
                }
                let active_epoch = state.epoch;
                state
                    .final_receipts
                    .insert(active_epoch, receipt_bytes.clone());
                state.floor_size = receipt.publication.tree_size;
                state.epoch += 1;
                Ok(HostedResponse::accepted(request.request_id, Vec::new())?)
            }
            _ => Err(TransportError::UnknownFrame),
        }
    }
}

fn start_witness() -> Server {
    let peers = vec![PeerCredential::client("witness-client", vec![b'w'; 32])];
    let config = ServiceConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        challenge_lifetime: Duration::from_secs(30),
        service_identity: "service".to_owned(),
        peers,
    };
    let handler = WitnessHandler {
        state: Mutex::new(WitnessState::default()),
    };
    let listener = ServiceListener::bind(config, handler).unwrap();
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

fn json_string_field(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle).unwrap() + needle.len();
    let rest = &json[start..];
    let end = rest.find('"').unwrap();
    rest[..end].to_owned()
}

fn run_ord(work: &Path, args: &[&str]) -> Output {
    Command::new(binary())
        .args(args)
        .current_dir(work)
        .output()
        .unwrap()
}

fn create_proof(work: &Path) -> (String, String) {
    let out = run_ord(work, &["proof", "create", "--json"]);
    assert!(
        out.status.success(),
        "proof create stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json = String::from_utf8(out.stdout).unwrap();
    (
        json_string_field(&json, "proof_path"),
        json_string_field(&json, "warrant_path"),
    )
}

fn git_stdout(work: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(work)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn proof_scope_negative(work: &Path, first_warrant: &str, artifacts: &Path) {
    let proofs = work.join(".sor/proofs");
    let before_oplog = fs::read(work.join(".sor/oplog")).unwrap();
    let before_proofs: BTreeSet<_> = fs::read_dir(&proofs)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    let before_head = git_stdout(work, &["rev-parse", "--verify", "HEAD"]);
    fs::write(work.join("demo/out-of-scope.txt"), b"out of scope\n").unwrap();
    let negative = run_ord(
        work,
        &["proof", "create", "--json", "--warrant", first_warrant],
    );
    fs::remove_file(work.join("demo/out-of-scope.txt")).unwrap();
    assert!(!negative.status.success());
    let refusal = String::from_utf8(negative.stdout).unwrap();
    for needle in [
        "\"code\":\"ERR_ACW_SCOPE\"",
        "\"field\":\"warrant.paths\"",
        "\"path\":\"demo/out-of-scope.txt\"",
    ] {
        assert!(refusal.contains(needle), "missing {needle}: {refusal}");
    }
    assert!(!refusal.contains("\"proof_path\""));
    fs::write(artifacts.join("epoch0-acw-refusal.json"), &refusal).unwrap();
    assert_eq!(fs::read(work.join(".sor/oplog")).unwrap(), before_oplog);
    let after_proofs: BTreeSet<_> = fs::read_dir(&proofs)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(after_proofs, before_proofs);
    assert_eq!(
        git_stdout(work, &["rev-parse", "--verify", "HEAD"]),
        before_head
    );
}

/// Child phase run inside the real `ord agent` environment.
#[test]
#[ignore]
fn child_helper() {
    let Ok(phase) = std::env::var("M7_PHASE") else {
        return;
    };
    let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
    let artifacts = PathBuf::from(std::env::var("M7_ARTIFACTS").unwrap());
    fs::create_dir_all(work.join("demo")).unwrap();
    let mut proofs = Vec::new();
    match phase.as_str() {
        "epoch0" => {
            fs::write(work.join("demo/allowed.txt"), b"epoch zero first\n").unwrap();
            let (first, first_warrant) = create_proof(&work);
            proofs.push(first);
            proof_scope_negative(&work, &first_warrant, &artifacts);
            fs::write(
                work.join("demo/allowed.txt"),
                b"epoch zero first\nepoch zero subsequent\n",
            )
            .unwrap();
            let (second, _) = create_proof(&work);
            proofs.push(second);
        }
        "epoch1" => {
            fs::write(
                work.join("demo/allowed.txt"),
                b"epoch zero first\nepoch zero subsequent\nepoch one\n",
            )
            .unwrap();
            let (proof, _) = create_proof(&work);
            proofs.push(proof);
        }
        "epoch2" => {
            fs::write(
                work.join("demo/allowed.txt"),
                b"epoch zero first\nepoch zero subsequent\nepoch one\nepoch two\n",
            )
            .unwrap();
            let (proof, _) = create_proof(&work);
            proofs.push(proof);
        }
        other => panic!("unknown M7 phase {other}"),
    }
    fs::write(
        artifacts.join(format!("{phase}-proofs.txt")),
        proofs.join("\n") + "\n",
    )
    .unwrap();
}

fn agent_command(sor: &Sor, phase: &str, artifacts: &Path) -> Command {
    let helper = std::env::current_exe().unwrap();
    let mut args: Vec<OsString> = [
        "agent",
        "--name",
        "m7-protected-journey",
        "--hours",
        "1",
        "--",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    args.push(helper.into_os_string());
    for arg in [
        "m7_protected_journey::child_helper",
        "--exact",
        "--ignored",
        "--nocapture",
    ] {
        args.push(OsString::from(arg));
    }
    let mut command = sor.command(args);
    git_test::isolate_git(&mut command, sor);
    command
        .env("M7_PHASE", phase)
        .env("ORD_AGENT_CHILD_WORK", sor.work())
        .env("M7_ARTIFACTS", artifacts);
    command
}

fn run_agent_phase(sor: &Sor, artifacts: &Path, phase: &str) -> Vec<String> {
    let out = agent_command(sor, phase, artifacts).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "agent phase {phase}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = fs::read_to_string(artifacts.join(format!("{phase}-proofs.txt"))).unwrap();
    text.lines().map(str::to_owned).collect()
}

fn copy_dir(source: &Path, target: &Path) {
    fs::create_dir(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let child = target.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &child);
        } else {
            fs::copy(entry.path(), child).unwrap();
        }
    }
}

fn snapshot_tree(path: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    fn walk(path: &Path, root: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let child = entry.path();
            if entry.file_type().unwrap().is_dir() {
                walk(&child, root, out);
            } else {
                out.push((
                    child.strip_prefix(root).unwrap().to_path_buf(),
                    fs::read(child).unwrap(),
                ));
            }
        }
    }
    walk(path, path, &mut out);
    out.sort();
    out
}

struct PublicationFacts {
    before: Vec<u8>,
    after: Vec<u8>,
    tree: Vec<u8>,
    ordinal: Vec<u8>,
    mapping: Vec<u8>,
    receipt: Vec<u8>,
}

fn publication_facts(proof_bytes: &[u8]) -> PublicationFacts {
    let envelope = change_proof::decode(proof_bytes).unwrap();
    let publication = envelope.record(RecordKind::Publication).unwrap();
    let bytes = |id: u64| publication.bytes(id).unwrap().to_vec();
    PublicationFacts {
        before: bytes(3),
        after: bytes(4),
        tree: bytes(5),
        ordinal: bytes(6),
        mapping: bytes(7),
        receipt: bytes(8),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_evidence_helper(
    root: &Path,
    v1_proof: &Path,
    git_evidence: &Path,
    object_source: &Path,
    output: &Path,
    epoch: u64,
    tree_size: u64,
    cut_sizes: &[u64],
    prior_receipts: &[PathBuf],
) {
    let mut command = Command::new("python3");
    command
        .arg(root.join("docs/m7/protected_journey_evidence.py"))
        .arg("--v1-proof")
        .arg(v1_proof)
        .arg("--git-evidence")
        .arg(git_evidence)
        .arg("--object-source")
        .arg(object_source)
        .arg("--output-dir")
        .arg(output)
        .arg("--epoch")
        .arg(epoch.to_string())
        .arg("--tree-size")
        .arg(tree_size.to_string());
    for cut in cut_sizes {
        command.arg("--cut-size").arg(cut.to_string());
    }
    for receipt in prior_receipts {
        command.arg("--prior-receipt").arg(receipt);
    }
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "evidence helper: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

static VERIFY_COUNTER: AtomicU64 = AtomicU64::new(0);

fn verify_protected(artifact: &Path) -> Vec<u8> {
    let proof = artifact.join("proof.ocp");
    let objects = artifact.join("objects");
    let verifier = artifact.join(format!(
        "verifier-{}",
        VERIFY_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&verifier).unwrap();
    let copied_proof = verifier.join("proof.ocp");
    let copied_objects = verifier.join("objects");
    fs::copy(&proof, &copied_proof).unwrap();
    copy_dir(&objects, &copied_objects);
    let before = snapshot_tree(&verifier);
    let run = || {
        Command::new(binary())
            .args(["proof", "verify"])
            .arg(&copied_proof)
            .arg("--object-root")
            .arg(&copied_objects)
            .arg("--json")
            .current_dir(&verifier)
            .output()
            .unwrap()
    };
    let first = run();
    assert!(
        first.status.success(),
        "protected verify stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let second = run();
    assert!(second.status.success());
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(snapshot_tree(&verifier), before);
    let text = String::from_utf8(first.stdout.clone()).unwrap();
    assert!(text.contains("\"accepted\":true"), "{text}");
    assert!(
        text.contains("\"witness_quorum\":\"not_required\""),
        "{text}"
    );
    first.stdout
}

fn assert_missing_receipt_incomplete(artifact: &Path) {
    let metadata = fs::read_to_string(artifact.join("metadata.json")).unwrap();
    let receipt_key = "\"receiptDigest\": \"";
    let start = metadata.find(receipt_key).unwrap() + receipt_key.len();
    let receipt_digest = &metadata[start..start + 96];
    let incomplete_dir = artifact.join("missing-receipt");
    fs::create_dir(&incomplete_dir).unwrap();
    fs::copy(artifact.join("proof.ocp"), incomplete_dir.join("proof.ocp")).unwrap();
    copy_dir(&artifact.join("objects"), &incomplete_dir.join("objects"));
    fs::remove_file(incomplete_dir.join("objects").join(receipt_digest)).unwrap();
    let out = Command::new(binary())
        .args(["proof", "verify"])
        .arg(incomplete_dir.join("proof.ocp"))
        .arg("--object-root")
        .arg(incomplete_dir.join("objects"))
        .arg("--json")
        .current_dir(&incomplete_dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("\"status\":\"incomplete\""), "{text}");
    assert!(text.contains("publication.evidenceDescriptor"), "{text}");
}

fn hosted_scope_from_proof(proof_bytes: &[u8]) -> HostedScope {
    let envelope = change_proof::decode(proof_bytes).unwrap();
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

fn control_wire(scope: &HostedScope) -> WireScope {
    WireScope::new(
        scope.team_id,
        scope.repository.repository_id,
        scope.authority_journal_id,
        scope.target_log_id,
        "refs/heads/main",
    )
    .unwrap()
}

fn enrollment_preview(key: &KeyPair, scope: &HostedScope) -> EnrollmentPreview {
    EnrollmentPreview::new(
        scope.clone(),
        *key.key_id().as_bytes(),
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::PolicyPublisher,
            HostedGrant::Reviewer,
        ]),
        TransferChoices::none()
            .with(TransferKind::PolicyDistribution)
            .with(TransferKind::ReviewSharing),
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

fn control_enroll(addr: SocketAddr, scope: &HostedScope, key: &KeyPair) {
    let alice = client(addr, "alice", b'a');
    let preview = enrollment_preview(key, scope).encode_vec().unwrap();
    let response = exchange(
        &alice,
        control_wire(scope),
        "enroll",
        "enroll-1",
        payload::enroll(&preview, &["alice", "bob"]),
    );
    assert_eq!(response.outcome, "host-accepted");
}

fn policy_release(
    key: &KeyPair,
    scope: &HostedScope,
    epoch: u64,
    predecessor: Option<[u8; 48]>,
) -> (Vec<u8>, Vec<u8>, [u8; 48]) {
    let policy_bytes = format!("m7-journey-policy-{epoch}").into_bytes();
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

fn publish_policy(
    addr: SocketAddr,
    scope: &HostedScope,
    key_file: &[u8],
    release_bytes: &[u8],
    epoch: u64,
) {
    let alice = client(addr, "alice", b'a');
    let response = exchange(
        &alice,
        control_wire(scope),
        "policy-publish",
        &format!("policy-publish-{epoch}"),
        payload::policy(&control_wire(scope), key_file, release_bytes),
    );
    assert_eq!(response.outcome, "host-accepted");
    let bob = client(addr, "bob", b'b');
    let sync = exchange(
        &bob,
        control_wire(scope),
        "policy-sync",
        &format!("policy-sync-{epoch}"),
        Vec::new(),
    );
    assert_eq!(sync.outcome, "host-accepted");
    assert_eq!(sync.result, release_bytes);
}

type RawTrustKey = (Vec<u8>, Vec<u8>);

fn load_repo_trust_anchors(work: &Path) -> (ProofTrustAnchors, Vec<RawTrustKey>) {
    let signers_dir = work.join(".sor/signers");
    let mut keys = Vec::new();
    let mut raw_keys = Vec::new();
    for entry in fs::read_dir(&signers_dir).expect("read .sor/signers") {
        let entry = entry.expect("signer entry");
        if !entry.file_type().expect("file type").is_file() {
            continue;
        }
        let bytes = fs::read(entry.path()).expect("read signer public key file");
        let pk_file = PublicKeyFile::decode(&bytes).expect("decode PublicKeyFile");
        let alg = pk_file.key.alg().id().to_vec();
        let pk = pk_file.key.encode();
        keys.push(TrustedProofKey::new(alg.clone(), pk.clone()).expect("trusted proof key"));
        raw_keys.push((alg, pk));
    }
    assert!(
        !keys.is_empty(),
        "expected at least one enrolled signer key"
    );
    let anchors = ProofTrustAnchors::new(keys)
        .expect("trust anchors")
        .with_verifier(pqvcs_hosted_service::kernel_proof_verifier());
    (anchors, raw_keys)
}

fn control_trust_anchors(addr: SocketAddr, scope: &HostedScope, trust_keys: &[(Vec<u8>, Vec<u8>)]) {
    let alice = client(addr, "alice", b'a');
    let refs: Vec<(&[u8], &[u8])> = trust_keys
        .iter()
        .map(|(alg, pk)| (alg.as_slice(), pk.as_slice()))
        .collect();
    let response = exchange(
        &alice,
        control_wire(scope),
        "review",
        "trust-anchors-1",
        payload::trust_anchors(&control_wire(scope), &refs),
    );
    assert_eq!(response.outcome, "host-accepted");
}

fn proof_eval_time(proof_bytes: &[u8], fallback_ms: u64) -> u64 {
    change_proof::decode(proof_bytes)
        .ok()
        .and_then(|env| {
            env.record(RecordKind::Warrant)
                .and_then(|record| record.uint(19))
        })
        .map_or(fallback_ms, |not_before| not_before.max(fallback_ms))
}

fn ingest_review(addr: SocketAddr, scope: &HostedScope, proof_bytes: &[u8]) -> ([u8; 16], u64) {
    let alice = client(addr, "alice", b'a');
    let eval_time = proof_eval_time(proof_bytes, 100);
    let response = exchange(
        &alice,
        control_wire(scope),
        "review",
        "journey-proof-ingest",
        payload::proof(
            &control_wire(scope),
            b"journey-proof",
            proof_bytes,
            eval_time,
        ),
    );
    assert_eq!(response.outcome, "host-accepted");
    let (_, subject, duplicates, _) = payload::ingest_result(&response.result).unwrap();
    assert_eq!(duplicates, 0);
    let wire = control_wire(scope);
    let claim = exchange(
        &alice,
        wire.clone(),
        "review",
        "journey-claim",
        payload::claim(&wire, subject, 0, eval_time + 30),
    );
    assert_eq!(claim.outcome, "host-accepted");
    let handoff = exchange(
        &alice,
        wire.clone(),
        "review",
        "journey-handoff",
        payload::handoff(
            &wire,
            subject,
            1,
            eval_time + 40,
            b"bob",
            b"cross-restart review",
        ),
    );
    assert_eq!(handoff.outcome, "host-accepted");
    (subject, 2)
}

fn ingest_acw_refusal_report(addr: SocketAddr, scope: &HostedScope, report_bytes: &[u8]) {
    let alice = client(addr, "alice", b'a');
    let wire = control_wire(scope);
    let response = exchange(
        &alice,
        wire.clone(),
        "review",
        "journey-acw-report",
        payload::report(
            &wire,
            b"journey-acw-report-attempt",
            report_bytes,
            b"m7-protected-journey-run",
            b"refs/heads/main",
            ([0x76; 48], 0, 0, [0x77; 48]),
            b"ERR_ACW_SCOPE",
            b"demo/out-of-scope.txt",
            b"narrow the delegation and rerun",
            110,
        ),
    );
    assert_eq!(response.outcome, "host-accepted");
}

fn assert_review_survived_restart(
    addr: SocketAddr,
    scope: &HostedScope,
    subject: [u8; 16],
    claim_revision: u64,
) {
    let bob = client(addr, "bob", b'b');
    let wire = control_wire(scope);
    let reviewed = exchange(
        &bob,
        wire.clone(),
        "review",
        "journey-reviewed",
        payload::reviewed(&wire, subject, claim_revision, 160, b"reviewed"),
    );
    assert_eq!(reviewed.outcome, "host-accepted");
    let get = exchange(
        &bob,
        wire.clone(),
        "review",
        "journey-get",
        payload::get(&wire, subject),
    );
    assert_eq!(get.outcome, "host-accepted");
    assert!(
        !get.result.is_empty(),
        "review item reread after restart must carry durable state"
    );
}

fn witness_scope() -> WireScope {
    WireScope::new([9; 16], [8; 16], [7; 16], [6; 16], "refs/heads/main").unwrap()
}

fn witness_submission_payload(artifact: &Path, git_evidence: &[u8]) -> Vec<u8> {
    let request = fs::read(artifact.join("request.bin")).unwrap();
    let mut payload = Vec::new();
    put_b(&mut payload, &request).unwrap();
    put_b(&mut payload, git_evidence).unwrap();
    payload
}

fn submit_witness(
    addr: SocketAddr,
    artifact: &Path,
    git_evidence: &[u8],
    request_id: &str,
) -> Vec<u8> {
    let client = client(addr, "witness-client", b'w');
    let response = exchange(
        &client,
        witness_scope(),
        "witness-submit",
        request_id,
        witness_submission_payload(artifact, git_evidence),
    );
    assert_eq!(response.outcome, "host-accepted");
    assert_eq!(
        response.result,
        fs::read(artifact.join("receipt.bin")).unwrap()
    );
    response.result
}

fn assert_stale_witness_denied(addr: SocketAddr, artifact: &Path, git_evidence: &[u8], id: &str) {
    let client = client(addr, "witness-client", b'w');
    let result = exchange_result(
        &client,
        witness_scope(),
        "witness-submit",
        id,
        witness_submission_payload(artifact, git_evidence),
    );
    assert!(
        matches!(result, Err(TransportError::Rejected(_))),
        "stale witness submission must be denied: {result:?}"
    );
}

fn rotate_witness(addr: SocketAddr, receipt: &[u8], request_id: &str) {
    let client = client(addr, "witness-client", b'w');
    let response = exchange(
        &client,
        witness_scope(),
        "witness-status",
        request_id,
        receipt.to_vec(),
    );
    assert_eq!(response.outcome, "host-accepted");
}

const ARCHIVE_ADMIN: [u8; 16] = [21; 16];
const ARCHIVE_CLIENT: [u8; 16] = [22; 16];

fn archive_enrollment(scope: &HostedScope) -> EnrollmentPreview {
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
            EvidenceClass::GitMappingObservations,
            EvidenceClass::RefusalReports,
            EvidenceClass::ReviewEvents,
            EvidenceClass::ServiceAuditMetadata,
        ]),
        RetentionTerms {
            retention_ms: 60_000,
            cancellation_export_ms: 5_000,
        },
        [42; 48],
    )
    .unwrap()
}

fn archive_scope_service(
    scope: &HostedScope,
    trust_anchors: &ProofTrustAnchors,
) -> HostedScopeService {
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
    let outcome = scopes
        .enroll(
            &HostedRequestId::new(b"archive-enroll".to_vec()).unwrap(),
            archive_enrollment(scope),
            vec![
                (ARCHIVE_ADMIN, admin_grants),
                (ARCHIVE_CLIENT, client_grants),
            ],
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::Accepted(_)));
    scopes
        .set_proof_trust_anchors(scope, trust_anchors.clone())
        .unwrap();
    scopes
}

struct ArchiveJourney {
    worker: LifecycleWorker<FileStore>,
    scopes: HostedScopeService,
    scope: HostedScope,
    caller: HostedCaller,
    proof_ids: Vec<[u8; 48]>,
    last_now_ms: u64,
}

impl ArchiveJourney {
    fn new(scope: &HostedScope, dir: &Path, trust_anchors: &ProofTrustAnchors) -> Self {
        Self {
            worker: LifecycleWorker::new(FileStore::new(dir.to_path_buf())),
            scopes: archive_scope_service(scope, trust_anchors),
            scope: scope.clone(),
            caller: HostedCaller::enrolled(scope.team_id, ARCHIVE_CLIENT),
            proof_ids: Vec::new(),
            last_now_ms: 1_000,
        }
    }

    fn retain(&mut self, artifact: &Path, index: usize) {
        let protected_bytes = fs::read(artifact.join("proof.ocp")).unwrap();
        let envelope = change_proof::decode(&protected_bytes).unwrap();
        let closure = object_closure_roots(&envelope);
        let descriptor =
            WitnessEvidenceDescriptor::decode(&fs::read(artifact.join("descriptor.bin")).unwrap())
                .unwrap();
        let mut objects = Vec::new();
        for object_id in closure {
            let object_hex = hex(&object_id);
            let bytes = fs::read(artifact.join("objects").join(&object_hex))
                .unwrap_or_else(|_| panic!("missing archive closure object {object_hex}"));
            let evidence_kind = descriptor
                .entries
                .iter()
                .find(|entry| entry.content_id == object_id)
                .map(|entry| entry.kind);
            let (kind, class) = match evidence_kind {
                Some(EvidenceKind::PolicyChain) => {
                    (ArchiveObjectKind::Policy, EvidenceClass::PolicyReleases)
                }
                Some(EvidenceKind::GitMapping) => (
                    ArchiveObjectKind::GitMapping,
                    EvidenceClass::GitMappingObservations,
                ),
                Some(_) => (
                    ArchiveObjectKind::WitnessEvidence,
                    EvidenceClass::WitnessEvidence,
                ),
                None => (
                    ArchiveObjectKind::Dependency,
                    EvidenceClass::DependencyObjects,
                ),
            };
            objects.push(ArchiveObjectInput {
                name: format!("objects/closure-{index}-{object_hex}.bin"),
                kind,
                class,
                object_id,
                bytes,
                in_declared_closure: true,
            });
        }
        objects.sort_by(|left, right| left.name.cmp(&right.name));
        let input = ProofSetInput {
            scope: self.scope.clone(),
            target: self.scope.target.clone(),
            proof_name: format!("objects/protected-proof-{index}.ocp"),
            proof_bytes: protected_bytes,
            objects,
            evaluation_time_ms: None,
            object_roots: vec!["objects".to_owned()],
        };
        let preview = preview_proof_set(&input).unwrap();
        let expected = ExpectedArchiveInventory {
            objects: preview.items,
            aggregate_bytes: preview.aggregate_bytes,
        };
        let request = HostedRequestId::new(format!("archive-{index}").into_bytes()).unwrap();
        let now_ms = proof_eval_time(&input.proof_bytes, 1_000) + index as u64;
        self.last_now_ms = self.last_now_ms.max(now_ms);
        let outcome = self
            .worker
            .retain_proof_set(
                self.caller,
                &request,
                &input,
                now_ms,
                &self.scopes,
                &expected,
            )
            .unwrap();
        let HostOutcome::Accepted(receipt) = outcome else {
            panic!("archive retention rejected: {outcome:?}");
        };
        self.proof_ids.push(receipt.proof_id);
    }

    fn assert_export(&mut self) {
        let request = HostedRequestId::new(b"archive-export".to_vec()).unwrap();
        let outcome = self
            .worker
            .create_export(
                self.caller,
                &request,
                &self.scope,
                &self.proof_ids,
                self.last_now_ms + 1_000,
                &self.scopes,
            )
            .unwrap();
        let HostOutcome::Accepted(artifact) = outcome else {
            panic!("archive export rejected: {outcome:?}");
        };
        assert_eq!(artifact.receipt.proof_ids.len(), self.proof_ids.len());
        assert!(!artifact.bytes.is_empty());
    }
}

struct ProcessedProof {
    artifact: PathBuf,
    receipt: PathBuf,
    tree_size: u64,
    after: Vec<u8>,
    verify_stdout: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn process_proof(
    sor: &Sor,
    root: &Path,
    artifacts: &Path,
    witness_addr: SocketAddr,
    relative_proof: &str,
    epoch: u64,
    tree_size: u64,
    cut_sizes: &[u64],
    prior_receipts: &[PathBuf],
    expected_before: &[u8],
    missing_negative: bool,
) -> ProcessedProof {
    let proof_path = sor.work().join(relative_proof);
    let v1_bytes = fs::read(&proof_path).unwrap();
    let facts = publication_facts(&v1_bytes);
    assert_eq!(facts.before, expected_before, "before Git head chain");
    assert_eq!(facts.after.len(), 20);
    assert_eq!(facts.tree.len(), 20);
    assert_eq!(facts.ordinal.len(), 48);
    assert_eq!(facts.mapping, change_proof::sha384(&facts.receipt).to_vec());
    let after_hex = hex(&facts.after);
    let tree_output = git_stdout(
        &sor.work(),
        &["rev-parse", &format!("{after_hex}^{{tree}}")],
    );
    assert_eq!(tree_output, hex(&facts.tree));
    let mapping = run_ord(&sor.work(), &["git", "mapping"]);
    assert!(mapping.status.success(), "{mapping:?}");
    let mapping_text = String::from_utf8(mapping.stdout).unwrap();
    assert!(
        mapping_text.contains(&format!("{after_hex} sha384:{}", hex(&facts.ordinal))),
        "mapping lacks {after_hex}: {mapping_text}"
    );

    let artifact = artifacts.join(format!("epoch{epoch}-proof{tree_size}"));
    fs::create_dir_all(&artifact).unwrap();
    let git_evidence = artifact.join("git-publication-receipt.bin");
    fs::write(&git_evidence, &facts.receipt).unwrap();
    run_evidence_helper(
        root,
        &proof_path,
        &git_evidence,
        &sor.work().join(".sor/objects/sha384"),
        &artifact,
        epoch,
        tree_size,
        cut_sizes,
        prior_receipts,
    );
    let remote_receipt = submit_witness(
        witness_addr,
        &artifact,
        &facts.receipt,
        &format!("witness-e{epoch}-s{tree_size}"),
    );
    let receipt = artifact.join("receipt.bin");
    assert_eq!(remote_receipt, fs::read(&receipt).unwrap());
    let verify_stdout = verify_protected(&artifact);
    if missing_negative {
        assert_missing_receipt_incomplete(&artifact);
    }
    ProcessedProof {
        artifact,
        receipt,
        tree_size,
        after: facts.after,
        verify_stdout,
    }
}

fn build_substituted(
    root: &Path,
    base_v1_proof: &Path,
    base: &ProcessedProof,
    donor: &ProcessedProof,
    output: &Path,
) {
    let mut command = Command::new("python3");
    command
        .arg(root.join("docs/m7/protected_journey_evidence.py"))
        .arg("--substitute")
        .arg("--v1-proof")
        .arg(base_v1_proof)
        .arg("--base-descriptor")
        .arg(base.artifact.join("descriptor.bin"))
        .arg("--donor-request")
        .arg(donor.artifact.join("request.bin"))
        .arg("--donor-receipt")
        .arg(donor.artifact.join("receipt.bin"))
        .arg("--source-objects")
        .arg(base.artifact.join("objects"))
        .arg("--output-dir")
        .arg(output)
        // These are unused in substitute mode but required by the shared CLI.
        .arg("--git-evidence")
        .arg(base.artifact.join("git-publication-receipt.bin"))
        .arg("--epoch")
        .arg("0")
        .arg("--tree-size")
        .arg("1");
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "substitution helper: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let verify = Command::new(binary())
        .args(["proof", "verify"])
        .arg(output.join("proof.ocp"))
        .arg("--object-root")
        .arg(output.join("objects"))
        .arg("--json")
        .current_dir(output)
        .output()
        .unwrap();
    assert_eq!(verify.status.code(), Some(1), "{verify:?}");
    let text = String::from_utf8(verify.stdout).unwrap();
    assert!(
        text.contains("\"code\":\"ERR_PCC_WITNESS_MISMATCH\""),
        "{text}"
    );
    assert!(
        text.contains("publication.evidenceDescriptor.witness"),
        "{text}"
    );
}

fn init_colocated_repository(sor: &Sor) {
    git_test::init_git(sor, "true");
    let mut init = sor.command(["init", "--git"]);
    git_test::isolate_git(&mut init, sor);
    let init = init.output().unwrap();
    assert!(
        init.status.success(),
        "ord init --git: {}",
        String::from_utf8_lossy(&init.stderr)
    );
}

#[test]
fn protected_agent_journey_across_two_roster_rotation_cuts() {
    let sor = Sor::new("m7-protected-journey");
    init_colocated_repository(&sor);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let artifacts = sor.dir().join("m7-artifacts");
    fs::create_dir_all(&artifacts).unwrap();
    let control_dir = sor.dir().join("control-plane-state");
    let witness = start_witness();
    let mut control = start_control(&control_dir);

    let epoch0_proofs = run_agent_phase(&sor, &artifacts, "epoch0");
    assert_eq!(epoch0_proofs.len(), 2);
    let first_v1 = fs::read(sor.work().join(&epoch0_proofs[0])).unwrap();
    let hosted_scope = hosted_scope_from_proof(&first_v1);
    let (trust_anchors, trust_keys) = load_repo_trust_anchors(&sor.work());
    let policy_key = KeyPair::generate(Profile::Strict).unwrap();
    control_enroll(control.addr, &hosted_scope, &policy_key);
    control_trust_anchors(control.addr, &hosted_scope, &trust_keys);
    let (key_file, policy0, digest0) = policy_release(&policy_key, &hosted_scope, 0, None);
    publish_policy(control.addr, &hosted_scope, &key_file, &policy0, 0);
    let (_, policy1, digest1) = policy_release(&policy_key, &hosted_scope, 1, Some(digest0));
    let (_, policy2, _) = policy_release(&policy_key, &hosted_scope, 2, Some(digest1));
    let (review_subject, review_revision) = ingest_review(control.addr, &hosted_scope, &first_v1);
    let refusal_report = fs::read(artifacts.join("epoch0-acw-refusal.json")).unwrap();
    ingest_acw_refusal_report(control.addr, &hosted_scope, &refusal_report);
    let mut archive = ArchiveJourney::new(
        &hosted_scope,
        &sor.dir().join("archive-state"),
        &trust_anchors,
    );
    let mut processed = Vec::new();
    let mut expected_before = Vec::new();
    for (index, proof) in epoch0_proofs.iter().enumerate() {
        let item = process_proof(
            &sor,
            &root,
            &artifacts,
            witness.addr,
            proof,
            0,
            (index + 1) as u64,
            &[],
            &[],
            &expected_before,
            index == 0,
        );
        archive.retain(&item.artifact, item.tree_size as usize);
        expected_before = item.after.clone();
        processed.push(item);
    }
    let final_epoch0 = processed.last().unwrap().receipt.clone();
    rotate_witness(
        witness.addr,
        &fs::read(&final_epoch0).unwrap(),
        "rotate-epoch-1",
    );
    let epoch0_git_evidence =
        fs::read(processed[0].artifact.join("git-publication-receipt.bin")).unwrap();
    assert_stale_witness_denied(
        witness.addr,
        &processed[0].artifact,
        &epoch0_git_evidence,
        "stale-epoch0-after-cut1",
    );
    control.stop();
    control = start_control(&control_dir);
    assert_review_survived_restart(control.addr, &hosted_scope, review_subject, review_revision);
    publish_policy(control.addr, &hosted_scope, &key_file, &policy1, 1);

    let epoch1_proofs = run_agent_phase(&sor, &artifacts, "epoch1");
    assert_eq!(epoch1_proofs.len(), 1);
    let epoch1 = process_proof(
        &sor,
        &root,
        &artifacts,
        witness.addr,
        &epoch1_proofs[0],
        1,
        3,
        &[2],
        std::slice::from_ref(&final_epoch0),
        &expected_before,
        false,
    );
    archive.retain(&epoch1.artifact, epoch1.tree_size as usize);
    expected_before = epoch1.after.clone();
    let substituted = artifacts.join("substituted-witness-evidence");
    build_substituted(
        &root,
        &sor.work().join(&epoch0_proofs[0]),
        &processed[0],
        &epoch1,
        &substituted,
    );
    let final_epoch1 = epoch1.receipt.clone();
    rotate_witness(
        witness.addr,
        &fs::read(&final_epoch1).unwrap(),
        "rotate-epoch-2",
    );
    let epoch1_git_evidence =
        fs::read(epoch1.artifact.join("git-publication-receipt.bin")).unwrap();
    assert_stale_witness_denied(
        witness.addr,
        &epoch1.artifact,
        &epoch1_git_evidence,
        "stale-epoch1-after-cut2",
    );
    control.stop();
    control = start_control(&control_dir);
    publish_policy(control.addr, &hosted_scope, &key_file, &policy2, 2);

    let epoch2_proofs = run_agent_phase(&sor, &artifacts, "epoch2");
    assert_eq!(epoch2_proofs.len(), 1);
    let epoch2 = process_proof(
        &sor,
        &root,
        &artifacts,
        witness.addr,
        &epoch2_proofs[0],
        2,
        4,
        &[2, 3],
        &[final_epoch0, final_epoch1],
        &expected_before,
        false,
    );
    archive.retain(&epoch2.artifact, epoch2.tree_size as usize);
    assert_eq!(
        git_stdout(&sor.work(), &["rev-parse", "--verify", "HEAD"]),
        hex(&epoch2.after)
    );
    archive.assert_export();

    // Replay the first epoch-zero proof after both cuts.  Its bytes and verifier
    // output are immutable; the later rotations did not rewrite history.
    let replay = verify_protected(&processed[0].artifact);
    assert_eq!(replay, processed[0].verify_stdout);

    control.stop();
    witness.stop();
}
