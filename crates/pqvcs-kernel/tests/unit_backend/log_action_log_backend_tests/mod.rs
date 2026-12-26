use pqvcs_kernel::clock::{Clock, FixedClock};
use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, Signature};
use pqvcs_kernel::encoding::{Canonical, DomainTag};
use pqvcs_kernel::error::{DecodeError, DelegationError, KernelError, SigError};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::identity::{KeyState, KeyStateModel, RecoveryPolicy, MAX_DELEGATION_MS};
use pqvcs_kernel::log::authorize::DelegationCache;
use pqvcs_kernel::log::{
    ActionLog, ConcurrentActionLog, FileLogStorage, KeyResolver, LogConfig, LogKind, LogStorage,
    MemoryLogStorage, ServerEnvelope, StoredEntry,
};
use pqvcs_kernel::merkle::MerkleTree;
use pqvcs_kernel::record::SignedRecord;
use std::io;
use std::sync::{mpsc, Arc};

use pqvcs_kernel::record::{
    ActionRecord, ActionScope, ActionType, ApproverRole, DelegationRecord, DelegationScope,
    IdentityChange, IdentityRecord, Signable,
};
use pqvcs_kernel_test_support::unit_test_dir::TestDir;

const P: Profile = Profile::Default;

const ALG: HashAlgorithm = HashAlgorithm::Sha384;

const T0: u64 = 1_000_000;

fn config(kind: LogKind) -> LogConfig {
    LogConfig {
        log_id: b"test-log".to_vec(),
        kind,
        profile: P,
        alg: ALG,
    }
}

fn clock() -> (Arc<FixedClock>, Box<dyn Clock>) {
    let c = Arc::new(FixedClock::new(T0));
    (c.clone(), Box::new(c))
}

fn key() -> KeyPair {
    KeyPair::generate(P).unwrap()
}

use pqvcs_kernel_test_support::unit_test_helpers::{approval, identity_rec};

fn signed<T: Signable>(rec: &T, k: &KeyPair) -> SignedRecord<T> {
    SignedRecord::sign(rec, k, P).unwrap()
}

fn enrollment(k: &KeyPair) -> IdentityRecord {
    identity_rec(
        b"alice",
        k,
        IdentityChange::FirstDeviceEnrollment {
            public_key: k.public().clone(),
        },
    )
}

fn addition(account: &[u8], k: &KeyPair) -> IdentityRecord {
    identity_rec(
        account,
        k,
        IdentityChange::DeviceAddition {
            public_key: k.public().clone(),
        },
    )
}

/// An identity log with two admins (threshold 2) and alice enrolled at
/// index 0 with `alice`.
struct World {
    identity: ActionLog<MemoryLogStorage>,
    alice: KeyPair,
    admins: [KeyPair; 2],
}

fn world() -> World {
    let admins = [key(), key()];
    let policy = RecoveryPolicy::new(
        &[admins[0].public().clone(), admins[1].public().clone()],
        2,
        false,
    )
    .unwrap();
    let mut identity = ActionLog::open(
        MemoryLogStorage::new(),
        config(LogKind::Identity { policy }),
        clock().1,
    )
    .unwrap();
    let alice = key();
    let s = signed(&enrollment(&alice), &alice);
    identity
        .append(&s.payload, &s.signature, &KeyStateModel::new(), 99)
        .unwrap();
    World {
        identity,
        alice,
        admins,
    }
}

impl World {
    fn keys(&self) -> &KeyStateModel {
        self.identity.key_state_model().unwrap()
    }

    fn position(&self) -> u64 {
        self.identity.len()
    }
}

fn repo() -> (ActionLog<MemoryLogStorage>, Arc<FixedClock>) {
    let (c, boxed) = clock();
    let log = ActionLog::open(MemoryLogStorage::new(), config(LogKind::Repo), boxed).unwrap();
    (log, c)
}

fn action(actor: KeyId, delegation: Option<Vec<u8>>, paths: &[&[u8]]) -> ActionRecord {
    ActionRecord {
        action_type: ActionType::Land,
        actor,
        // An agent acts for the delegation's workload (Requirement 11.18).
        device: if delegation.is_some() {
            b"ci".to_vec()
        } else {
            b"laptop".to_vec()
        },
        agent_run: delegation.as_ref().map(|_| b"run-1".to_vec()),
        delegation,
        scope: ActionScope {
            repository: b"acme/widgets".to_vec(),
            paths: paths.iter().map(|p| p.to_vec()).collect(),
        },
        base: None,
        inputs: vec![],
        outputs: vec![],
        intent: None,
        client_time: 5,
    }
}

fn delegation(delegator: &KeyPair, agent: &KeyPair, length: u64) -> DelegationRecord {
    DelegationRecord {
        delegator: delegator.key_id(),
        agent_public_key: agent.public().clone(),
        workload: b"ci".to_vec(),
        agent_run: b"run-1".to_vec(),
        scopes: vec![DelegationScope {
            repository: b"acme/widgets".to_vec(),
            patterns: vec![b"src/**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: T0,
        expiry: T0 + length,
    }
}

/// Length, root and every envelope, to show a rejected append changed nothing.
fn snapshot<S: LogStorage>(log: &ActionLog<S>) -> (u64, Vec<u8>, Vec<StoredEntry>) {
    let entries = (0..log.len()).map(|i| log.get(i).unwrap()).collect();
    (log.len(), log.root().unwrap(), entries)
}

fn append<S: LogStorage, T>(
    log: &mut ActionLog<S>,
    s: &SignedRecord<T>,
    w: &World,
) -> Result<ServerEnvelope, KernelError> {
    log.append(&s.payload, &s.signature, w.keys(), w.position())
}

struct BatchBlock {
    batch: usize,
    started: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}

struct ReleaseOnDrop(mpsc::Sender<()>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

/// A counting storage spy that slows `append_batch` briefly so concurrent
/// writers coalesce into shared batches, and counts batch/single/get calls.
struct CountingStorage {
    inner: MemoryLogStorage,
    append_calls: Arc<std::sync::atomic::AtomicUsize>,
    batch_calls: Arc<std::sync::atomic::AtomicUsize>,
    get_calls: Arc<std::sync::atomic::AtomicUsize>,
    max_batch_seen: Arc<std::sync::atomic::AtomicUsize>,
    delay: std::time::Duration,
    fail_on_append: Option<usize>,
    fail_on_batch: Option<usize>,
    panic_on_batch: Option<usize>,
    block_batch: Option<BatchBlock>,
}

impl CountingStorage {
    fn new(delay: std::time::Duration) -> Self {
        Self {
            inner: MemoryLogStorage::new(),
            append_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            batch_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            get_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            max_batch_seen: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            delay,
            fail_on_append: None,
            fail_on_batch: None,
            panic_on_batch: None,
            block_batch: None,
        }
    }
}

impl LogStorage for CountingStorage {
    fn append(&mut self, stored: &StoredEntry) -> Result<(), KernelError> {
        let call_num = self
            .append_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        if self.fail_on_append == Some(call_num) {
            return Err(KernelError::Io(io::Error::other("single append failed")));
        }
        self.inner.append(stored)
    }

    fn append_batch(&mut self, entries: &[StoredEntry]) -> Result<(), KernelError> {
        let call_num = self
            .batch_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        self.max_batch_seen
            .fetch_max(entries.len(), std::sync::atomic::Ordering::SeqCst);
        if let Some(block) = &self.block_batch
            && block.batch == call_num
        {
            let _ = block.started.send(());
            let _ = block.release.recv();
        }
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        if self.panic_on_batch == Some(call_num) {
            panic!("simulated storage panic on batch {call_num}");
        }
        if self.fail_on_batch == Some(call_num) {
            return Err(KernelError::AppendRollbackUncertain {
                source: io::Error::other("disk write failed"),
                rollback: io::Error::other("truncate failed"),
            });
        }
        self.inner.append_batch(entries)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
        self.get_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.get(index)
    }

    fn iter(&self) -> Box<dyn Iterator<Item = Result<StoredEntry, KernelError>> + '_> {
        self.inner.iter()
    }
}

mod backend_group_commit_tests;
mod concurrency_tests;
mod part_1;
mod part_2;
mod part_3;
