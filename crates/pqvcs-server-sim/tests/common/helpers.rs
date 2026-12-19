//! Shared mock and fixture helpers for `pqvcs-server-sim` integration tests.

use aws_lc_rs::digest;
use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::group_install::{JournalRootVerifier, Rfc9162FrontierVerifier};
use pqvcs_server_core::object_role_closure::MarkerSignatureVerifier;
use pqvcs_server_core::proof_preimage::NativeHasher;
use pqvcs_server_core::rec_codec::HashAlg;
use pqvcs_server_core::redacted::Redacted;
use pqvcs_server_core::{
    Digest48, FenceToken, FloorStorageFs, ObjectHasher, PublishMode, PublishReceipt, RequestScope,
    StorageFailure, StorageFs, StorageObjectMetadata, StoragePath, WorkCharge,
};
use pqvcs_server_sim::{SimFs, SimStorageCounts, SimStorageFs, SimStorageOperation};
use std::cell::RefCell;
use std::rc::Rc;

use super::closure_backup::{MARKER_SIG, MARKER_SIG_ALG};

/// TEST-ONLY non-cryptographic fold hasher. It is deterministic for boundary
/// tests, not collision resistant, and must never be production evidence.
#[derive(Debug, Clone, Copy, Default)]
pub struct FoldHasher;

impl ObjectHasher for FoldHasher {
    fn digest(&self, bytes: &[u8]) -> Digest48 {
        let mut out = [0u8; 48];
        for (index, byte) in bytes.iter().enumerate() {
            let lane = index % 48;
            let mixer = u8::try_from(index % 251)
                .unwrap_or(0)
                .rotate_left((index % 8) as u32);
            if let Some(cell) = out.get_mut(lane) {
                *cell = cell.wrapping_add(byte.wrapping_add(mixer));
            }
        }
        for (index, byte) in (bytes.len() as u64).to_be_bytes().iter().enumerate() {
            if let Some(cell) = out.get_mut(index) {
                *cell = cell.wrapping_add(*byte);
            }
        }
        Digest48::from_array(out)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AcceptMarkers;

impl MarkerSignatureVerifier for AcceptMarkers {
    fn verify_marker_signature(
        &self,
        marker: &Redacted,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        Some(
            algorithm == MARKER_SIG_ALG
                && signature == MARKER_SIG
                && payload == marker.encode().expect("marker encode"),
        )
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RingNativeHasher;

impl NativeHasher for RingNativeHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        let algorithm = match alg {
            HashAlg::Sha384 => &digest::SHA384,
            HashAlg::Sha512 => &digest::SHA512,
        };
        Some(digest::digest(algorithm, bytes).as_ref().to_vec())
    }
}

#[derive(Debug, Default)]
pub struct SharedStorage<F> {
    pub inner: Rc<RefCell<F>>,
}

impl<F> Clone for SharedStorage<F> {
    fn clone(&self) -> Self {
        Self {
            inner: Rc::clone(&self.inner),
        }
    }
}

impl<F: Default> SharedStorage<F> {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SharedStorage<SimFs> {
    pub fn counts(&self) -> SimStorageCounts {
        self.inner.borrow().counts()
    }

    pub fn inject_failure(&self, operation: SimStorageOperation, failure: StorageFailure) {
        self.inner.borrow_mut().inject_failure(operation, failure);
    }

    pub fn inject_failure_after(
        &self,
        operation: SimStorageOperation,
        successful_calls: u64,
        failure: StorageFailure,
    ) {
        self.inner
            .borrow_mut()
            .inject_failure_after(operation, successful_calls, failure);
    }

    pub fn clear_failure(&self, operation: SimStorageOperation) {
        self.inner.borrow_mut().clear_failure(operation);
    }

    pub fn crash(&self) {
        self.inner.borrow_mut().crash();
    }
}

impl<F: StorageFs> StorageFs for SharedStorage<F> {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.inner.borrow_mut().read_at(path, offset, buf)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let mut storage = self.inner.borrow_mut();
        StorageFs::stat(&mut *storage, path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.inner.borrow_mut().create_exclusive(path, bytes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.inner.borrow_mut().publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.borrow_mut().sync_dir(path)
    }
}

impl FloorStorageFs for SharedStorage<SimStorageFs> {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        self.inner
            .borrow()
            .metadata(path)
            .ok_or(StorageFailure::NotFound)
    }
}

pub fn root_of(payloads: &[&[u8]]) -> Vec<u8> {
    let mut verifier = Rfc9162FrontierVerifier::new(NativeHash::Sha384);
    verifier.reset();
    for (position, payload) in payloads.iter().enumerate() {
        verifier.add_frame(position as u64, payload);
    }
    verifier.root().expect("test root")
}

pub fn scope(fill: u8) -> RequestScope {
    RequestScope::new(
        [fill; 16],
        [fill.wrapping_add(1); 16],
        [fill.wrapping_add(2); 16],
    )
}

pub fn charge(frames: u64, event: u64, referenced: u64, proof: u64, history: u64) -> WorkCharge {
    WorkCharge {
        journal_frames: frames,
        event_bytes: event,
        referenced_bytes: referenced,
        proof_replay_bytes: proof,
        history_bytes: history,
    }
}
