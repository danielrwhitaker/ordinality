//! Shared file-backed control-plane store, server, and wire-scope helpers
//! for hosted-service integration tests.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pqvcs_hosted_net::{
    AuthenticatedClient, CancellationToken, Deadline, HostedRequest, HostedResponse,
    HostedScope as WireScope, HostedTransport, PeerCredential, PeerRole, ServiceConfig,
    ServiceHandler, ServiceListener, TransportError,
};
use pqvcs_hosted_service::ControlPlaneService;
use pqvcs_hosted_store::{
    HostedStateStore, JournalEntry, JournalSnapshot, PendingResolution, StateCommit, StateSnapshot,
};
use pqvcs_kernel_primitives::crypto::KeyPair;
use pqvcs_server_error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::rec_codec::Reader;
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_hosted::hosted_archive::HostedArchiveStore;
use pqvcs_server_proofs::change_proof::{decode as proof_decode, sha384, RecordKind};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};

fn unavailable() -> StorageFailure {
    StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable))
}

type PendingFile = ([u8; 48], u8, Vec<u8>);

/// File-backed control-plane state and archive store with generation/fence and
/// pending-request semantics matching the production store port.
#[derive(Debug)]
pub(crate) struct FileStore {
    path: PathBuf,
}

impl FileStore {
    pub(crate) fn new(path: PathBuf) -> Self {
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn state(&self) -> PathBuf {
        self.path.join("state")
    }

    fn journal_dir(&self) -> PathBuf {
        self.path.join("journal")
    }

    fn load_journal_files(&self) -> Result<Vec<JournalEntry>, StorageFailure> {
        let dir = self.journal_dir();
        let Ok(read_dir) = fs::read_dir(&dir) else {
            return Ok(Vec::new());
        };
        let mut entries = Vec::new();
        for entry in read_dir {
            let entry = entry.map_err(|_| unavailable())?;
            let name = entry.file_name();
            let Some(text) = name.to_str() else {
                continue;
            };
            if text.ends_with(".tmp") {
                continue;
            }
            let sequence = text.parse::<u64>().map_err(|_| StorageFailure::Corrupted)?;
            let payload = fs::read(entry.path()).map_err(|_| unavailable())?;
            entries.push(JournalEntry { sequence, payload });
        }
        entries.sort_by_key(|entry| entry.sequence);
        Ok(entries)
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
        self.path.join(format!("pending-{}", hex::encode(digest)))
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

    fn load_journal(&mut self, subject: &[u8]) -> Result<Option<JournalSnapshot>, StorageFailure> {
        let head = self.load(subject)?;
        let entries = self.load_journal_files()?;
        let Some(head) = head else {
            return if entries.is_empty() {
                Ok(None)
            } else {
                Err(StorageFailure::Corrupted)
            };
        };
        Ok(Some(JournalSnapshot { head, entries }))
    }

    fn append_journal(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        head: &[u8],
        event: &[u8],
        audit: &[u8],
        outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        let commit = self.commit(
            subject,
            expected_revision,
            expected_fence,
            next_fence,
            head,
            audit,
            outbox,
        )?;
        let dir = self.journal_dir();
        fs::create_dir_all(&dir).map_err(|_| unavailable())?;
        let target = dir.join(format!("{:020}", commit.revision));
        let tmp = dir.join(format!("{:020}.tmp", commit.revision));
        fs::write(&tmp, event).map_err(|_| unavailable())?;
        fs::rename(&tmp, &target).map_err(|_| unavailable())?;
        Ok(commit)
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
        let path = self
            .path
            .join(format!("archive-staged-{}", hex::encode(proof_id)));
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
            .open(
                self.path
                    .join(format!("archive-staged-{}", hex::encode(proof_id))),
            )
            .and_then(|file| file.sync_all())
            .map_err(|_| unavailable())
    }

    fn read_staged_package(
        &mut self,
        _scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        fs::read(
            self.path
                .join(format!("archive-staged-{}", hex::encode(proof_id))),
        )
        .map_err(|_| unavailable())
    }

    fn publish_package_no_replace(
        &mut self,
        _scope: &HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        let staged = self
            .path
            .join(format!("archive-staged-{}", hex::encode(proof_id)));
        let published = self
            .path
            .join(format!("archive-published-{}", hex::encode(proof_id)));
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
                .join(format!("archive-published-{}", hex::encode(proof_id))),
        )
        .map_err(|_| unavailable())
    }

    fn delete_package(
        &mut self,
        _scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        for prefix in ["archive-staged", "archive-published"] {
            let path = self
                .path
                .join(format!("{prefix}-{}", hex::encode(proof_id)));
            if path.exists() {
                fs::remove_file(path).map_err(|_| unavailable())?;
            }
        }
        Ok(())
    }

    fn publish_export_no_replace(
        &mut self,
        _scope: &HostedScope,
        export_digest: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        let path = self
            .path
            .join(format!("archive-export-{}", hex::encode(export_digest)));
        if path.exists() {
            let existing = fs::read(&path).map_err(|_| unavailable())?;
            return Ok(existing == bytes);
        }
        let temp = path.with_extension("tmp");
        fs::write(&temp, bytes).map_err(|_| unavailable())?;
        fs::rename(&temp, &path).map_err(|_| unavailable())?;
        Ok(true)
    }

    fn read_export_package(
        &mut self,
        _scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        let path = self
            .path
            .join(format!("archive-export-{}", hex::encode(export_digest)));
        if !path.exists() {
            return Err(StorageFailure::NotFound);
        }
        fs::read(path).map_err(|_| unavailable())
    }

    fn delete_export_package(
        &mut self,
        _scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        let path = self
            .path
            .join(format!("archive-export-{}", hex::encode(export_digest)));
        if path.exists() {
            fs::remove_file(path).map_err(|_| unavailable())?;
        }
        Ok(())
    }
}

pub(crate) struct SharedControlPlane(pub(crate) Arc<ControlPlaneService<FileStore>>);

impl ServiceHandler for SharedControlPlane {
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.0.handle(role, request)
    }

    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.0.handle_authenticated(role, identity, request)
    }
}

pub(crate) struct Server {
    pub(crate) addr: SocketAddr,
    pub(crate) service: Arc<ControlPlaneService<FileStore>>,
    cancel: CancellationToken,
    thread: Option<std::thread::JoinHandle<Result<(), TransportError>>>,
}

impl Server {
    pub(crate) fn stop(mut self) {
        self.cancel.cancel();
        let _ = self.thread.take().unwrap().join();
    }
}

pub(crate) fn start_with_service(service: Arc<ControlPlaneService<FileStore>>) -> Server {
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
    let listener = ServiceListener::bind(config, SharedControlPlane(Arc::clone(&service))).unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let thread_cancel = cancel.clone();
    let thread = std::thread::spawn(move || listener.serve_until(&thread_cancel));
    Server {
        addr,
        service,
        cancel,
        thread: Some(thread),
    }
}

pub(crate) fn start(dir: &Path) -> Server {
    let service = Arc::new(ControlPlaneService::open(FileStore::new(dir.to_path_buf())).unwrap());
    start_with_service(service)
}

pub(crate) fn client(server: &Server, identity: &str) -> AuthenticatedClient {
    let secret = if identity == "alice" {
        vec![b'a'; 32]
    } else {
        vec![b'b'; 32]
    };
    AuthenticatedClient::new(server.addr, PeerCredential::client(identity, secret))
}

pub(crate) fn exchange_with_timeout(
    client: &AuthenticatedClient,
    scope: WireScope,
    operation: &str,
    id: &str,
    payload: Vec<u8>,
    timeout: Duration,
) -> Result<HostedResponse, TransportError> {
    client.exchange(
        HostedRequest {
            scope,
            operation: operation.to_owned(),
            request_id: id.as_bytes().to_vec(),
            expected_revision: 0,
            payload,
        },
        Deadline::after(timeout),
        &CancellationToken::new(),
    )
}

pub(crate) fn exchange(
    client: &AuthenticatedClient,
    scope: WireScope,
    operation: &str,
    id: &str,
    payload: Vec<u8>,
) -> HostedResponse {
    exchange_with_timeout(
        client,
        scope,
        operation,
        id,
        payload,
        Duration::from_secs(5),
    )
    .unwrap()
}

pub(crate) fn scope_for_proof(proof_bytes: &[u8]) -> HostedScope {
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

pub(crate) fn wire(scope: &HostedScope) -> WireScope {
    WireScope::new(
        scope.team_id,
        scope.repository.repository_id,
        scope.authority_journal_id,
        scope.target_log_id,
        "refs/heads/main",
    )
    .unwrap()
}

pub(crate) fn preview(key: &KeyPair, scope: &HostedScope) -> EnrollmentPreview {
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

pub(crate) fn enroll(server: &Server, scope: &HostedScope, key: &KeyPair) {
    let preview = preview(key, scope).encode_vec().unwrap();
    let response = server
        .service
        .enroll_bootstrap("alice", b"enroll-1".to_vec(), &preview, &["alice", "bob"])
        .unwrap();
    assert_eq!(response.outcome, "host-accepted");
}
