//! The action log: append checks, server envelopes, the Merkle tree and
//! reopening (Requirements 9.1 to 9.6, 9.11 to 9.14, 11.12).
//!
//! **Log kinds** (Requirement 9.11). A [`LogKind::Repo`] log accepts action
//! and delegation records. A [`LogKind::Identity`] log accepts identity and
//! approval records and owns a [`KeyStateModel`] and a [`RecoveryPolicy`].
//! Any other record type is rejected with [`DecodeError::UnknownRecord`].
//!
//! **Append steps**, in order. A rejected append changes nothing: not the
//! storage, the Entry_ID map, the key-state model or the tree.
//!
//! 1. The payload's tag must be allowed for the log kind, and its declared
//!    profile must be the log's ([`KernelError::ProfileMismatch`]).
//! 2. An Entry_ID already in the log is [`KernelError::DuplicateEntry`],
//!    carrying the existing entry's envelope.
//! 3. The server time is read from the clock once, for both the checks and the envelope.
//! 4. The signer is resolved and authorized:
//!    - *action, no delegation*: the actor key from the [`KeyResolver`]; the
//!      signature must verify, then the key must be `Valid` at the
//!      Identity_Position ([`KernelError::KeyState`]);
//!    - *action naming a delegation*: the delegation must be an earlier
//!      delegation entry of this log ([`DelegationError::Missing`]); its own
//!      signature must verify under the delegator key; the delegator key must
//!      be `Valid` at the Identity_Position; the actor Key_ID must be the
//!      Key_ID of the delegation's agent key; the action's signature must
//!      verify under that key; and the delegation must cover the action at
//!      the server time;
//!    - *delegation*: the delegator key from the [`KeyResolver`]; the
//!      signature must verify, the key must be `Valid` at the
//!      Identity_Position, and the delegation must last at most 7 days;
//!    - *identity record*: the signer is the key the signed header names
//!      (see below); the signature must verify, then
//!      [`KeyStateModel::authorize`] applies the authorization rules
//!      (Requirements 11.2, 11.12 to 11.14) with the record's Entry_ID and
//!      the approvals of that Entry_ID logged before it;
//!    - *approval*: the signer is the key the signed header names; the
//!      signature must verify; an org-admin approval must be signed by a
//!      policy admin key, and an account-device approval by a key `Valid` at
//!      the approval's index.
//! 5. The envelope is built, the [`StoredEntry`] persisted, and only then are
//!    the Merkle leaf, the Entry_ID map and the key-state model updated.
//!
//! **Signers of identity and approval records.** These records don't carry
//! their signer's Key_ID; the signed header names the signer by algorithm
//! and component Key_IDs. The signer is the key with exactly that header
//! among: the key the record itself carries (enrollment, addition,
//! rotation), the keys added by earlier accepted identity records, and the
//! policy's admin keys. No such key is [`SigError::KeyIdMismatch`]. For an
//! identity log, the `keys` and `identity_position` arguments of
//! [`ActionLog::append`] are not used: the log is its own key source, and an
//! entry's Identity_Position is the log's own length.
//!
//! **Reopening** (Requirement 9.14). [`ActionLog::open`] replays every stored
//! entry before accepting appends. It checks each envelope's index, previous
//! entry hash, Entry_ID and signature hash, and rebuilds the Entry_ID map, the
//! tree and, for identity logs, the key-state model. Signatures are not
//! re-verified; that is the Verifier's job. A stored entry that fails any of
//! these checks is [`KernelError::Corrupt`] with its index.
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io;
use std::sync::{Condvar, Mutex, MutexGuard};

use super::authorize::{
    authorize_repo_entry, check_profile, record_type, IdentityChangeToApply, IdentityState,
    RecordType,
};
use super::checkpoint::Checkpoint;
use super::{LogStorage, ServerEnvelope, StoredEntry};
use crate::clock::Clock;
use crate::crypto::{KeyId, KeyPair, Profile, PublicKey, Signature};
use crate::encoding::Canonical;
use crate::error::KernelError;
use crate::hash::HashAlgorithm;
use crate::identity::{KeyState, KeyStateModel, RecoveryPolicy};
use crate::merkle::MerkleTree;
use crate::record::{ActionRecord, Payload, SignedRecord};

/// Where an action log finds signing keys and their state.
pub trait KeyResolver {
    /// The public key with this Key_ID, if known.
    fn public_key(&self, key_id: &KeyId) -> Option<PublicKey>;
    /// The key's state at an Identity_Position (Requirement 11.9).
    fn key_state(&self, key_id: &KeyId, identity_position: u64) -> KeyState;
}

/// An identity log's key-state model resolves the keys its records added.
impl KeyResolver for KeyStateModel {
    fn public_key(&self, key_id: &KeyId) -> Option<PublicKey> {
        KeyStateModel::public_key(self, key_id).cloned()
    }

    fn key_state(&self, key_id: &KeyId, identity_position: u64) -> KeyState {
        self.state(key_id, identity_position)
    }
}

/// What a log accepts (Requirement 9.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogKind {
    /// A repository log: action and delegation records.
    Repo,
    /// An Identity_Log: identity and approval records, authorized under `policy`.
    Identity {
        /// The organization recovery policy.
        policy: RecoveryPolicy,
    },
}

/// A log's fixed parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    /// The log's ID, named in its checkpoints.
    pub log_id: Vec<u8>,
    /// What the log accepts.
    pub kind: LogKind,
    /// The profile every entry must declare (Requirement 9.5).
    pub profile: Profile,
    /// The hash for Entry_IDs, envelope hashes and the Merkle tree.
    pub alg: HashAlgorithm,
}

/// An append-only, hash-linked log of signed entries (Requirement 9).
pub struct ActionLog<S: LogStorage> {
    log_id: Vec<u8>,
    storage: S,
    clock: Box<dyn Clock>,
    state: LogState,
}

/// Everything a log derives from its stored entries.
#[derive(Debug, Clone)]
struct LogState {
    profile: Profile,
    alg: HashAlgorithm,
    entry_ids: HashMap<Vec<u8>, u64>,
    merkle: MerkleTree,
    /// The hash of the last encoded envelope, or the zero hash when empty.
    prev_entry_hash: Vec<u8>,
    /// Present exactly for identity logs.
    identity: Option<IdentityState>,
}

impl LogState {
    /// Updates the state for an entry that is now in storage.
    fn record_accepted(
        &mut self,
        index: u64,
        entry_id: Vec<u8>,
        envelope: &[u8],
        change: Option<IdentityChangeToApply>,
    ) {
        self.merkle.push(envelope);
        self.prev_entry_hash = self.alg.digest(envelope);
        self.entry_ids.insert(entry_id, index);
        if let (Some(state), Some(change)) = (self.identity.as_mut(), change) {
            state.apply(index, change);
        }
    }

    /// Replays the stored entry at `index` (see [`ActionLog::open`]).
    fn replay(&mut self, index: u64, stored: &StoredEntry) -> Result<(), KernelError> {
        let corrupt = KernelError::Corrupt { index };
        let env =
            ServerEnvelope::decode(&stored.envelope).map_err(|_| KernelError::Corrupt { index })?;
        let entry_id = self.alg.digest(&stored.payload);
        if env.index != index
            || env.prev_entry_hash != self.prev_entry_hash
            || env.entry_id != entry_id
            || env.sig_hash != self.alg.digest(stored.signature.bytes())
            || self.entry_ids.contains_key(&entry_id)
        {
            return Err(corrupt);
        }
        let Ok((kind, tag)) = record_type(self.identity.is_some(), &stored.payload) else {
            return Err(corrupt);
        };
        if check_profile(&stored.payload, tag, self.profile).is_err() {
            return Err(corrupt);
        }
        let change = match &self.identity {
            Some(state) => Some(
                state
                    .check(
                        kind,
                        index,
                        &entry_id,
                        self.profile,
                        &stored.payload,
                        &stored.signature,
                        false,
                    )
                    .map_err(|_| KernelError::Corrupt { index })?,
            ),
            None => None,
        };
        self.record_accepted(index, entry_id, &stored.envelope, change);
        Ok(())
    }
}

impl<S: LogStorage> fmt::Debug for ActionLog<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionLog")
            .field("log_id", &self.log_id.escape_ascii().to_string())
            .field("identity", &self.state.identity.is_some())
            .field("profile", &self.state.profile)
            .field("alg", &self.state.alg)
            .field("len", &self.storage.len())
            .finish()
    }
}

impl<S: LogStorage> ActionLog<S> {
    /// Opens a log over `storage`, replaying any stored entries first
    /// (Requirement 9.14). An empty storage gives an empty log.
    ///
    /// [`KernelError::Corrupt`] with the index of the first stored entry that
    /// doesn't fit the log: a wrong index, previous entry hash, Entry_ID or
    /// signature hash, a repeated Entry_ID, a record type or profile the log
    /// doesn't accept, or (identity logs) a record the key-state rules reject.
    /// Storage errors are returned as they are.
    pub fn open(storage: S, config: LogConfig, clock: Box<dyn Clock>) -> Result<Self, KernelError> {
        let identity = match config.kind {
            LogKind::Repo => None,
            LogKind::Identity { policy } => Some(IdentityState::new(policy)),
        };
        let mut state = LogState {
            profile: config.profile,
            alg: config.alg,
            entry_ids: HashMap::new(),
            merkle: MerkleTree::new(config.alg),
            prev_entry_hash: config.alg.zero(),
            identity,
        };
        let mut index = 0u64;
        for stored in storage.iter() {
            state.replay(index, &stored?)?;
            index = index.checked_add(1).ok_or(KernelError::Corrupt { index })?;
        }
        if index != storage.len() {
            // The storage ended its iteration early without an error.
            return Err(KernelError::Corrupt { index });
        }
        Ok(Self {
            log_id: config.log_id,
            storage,
            clock,
            state,
        })
    }

    /// Appends a signed entry and returns its envelope (Requirements 9.1 to
    /// 9.5, 9.11 to 9.13, 11.12). See the module documentation for the checks
    /// and their order.
    ///
    /// `keys` resolves signing keys and `identity_position` is the
    /// Identity_Log size key state is evaluated at. An identity log uses
    /// neither: it resolves keys from its own records and policy, and its
    /// entries' Identity_Position is its own length.
    pub fn append(
        &mut self,
        payload: &[u8],
        sig: &Signature,
        keys: &dyn KeyResolver,
        identity_position: u64,
    ) -> Result<ServerEnvelope, KernelError> {
        // 1. Record type and profile.
        let (kind, tag) = record_type(self.state.identity.is_some(), payload)?;
        check_profile(payload, tag, self.state.profile)?;
        // 2. Duplicates.
        let entry_id = self.state.alg.digest(payload);
        if let Some(&existing) = self.state.entry_ids.get(&entry_id) {
            return Err(KernelError::DuplicateEntry {
                entry_id: hex::encode(&entry_id),
                existing: Box::new(self.envelope(existing)?),
            });
        }
        // 3. One server time for the checks and the envelope.
        let server_time = self.clock.now();
        let index = self.storage.len();
        // 4. Signer and authorization.
        let profile = self.state.profile;
        let (identity_position, change) = match &self.state.identity {
            Some(state) => (
                index,
                Some(state.check(kind, index, &entry_id, profile, payload, sig, true)?),
            ),
            None => {
                let delegation = |id: &[u8]| match self.state.entry_ids.get(id) {
                    Some(&i) => {
                        let stored = self.storage.get(i)?;
                        Ok(Some(SignedRecord::from_parts(
                            stored.payload,
                            stored.signature,
                        )))
                    }
                    None => Ok(None),
                };
                authorize_repo_entry(
                    kind,
                    profile,
                    payload,
                    sig,
                    keys,
                    identity_position,
                    server_time,
                    &delegation,
                )?;
                (identity_position, None)
            }
        };
        // 5. Envelope, persist, then the in-memory state.
        let envelope = ServerEnvelope {
            index,
            prev_entry_hash: self.state.prev_entry_hash.clone(),
            entry_id: entry_id.clone(),
            sig_hash: self.state.alg.digest(sig.bytes()),
            server_time,
            identity_position,
            merge_record: None,
        };
        let envelope_bytes = envelope.encode()?;
        self.storage.append(&StoredEntry {
            envelope: envelope_bytes.clone(),
            payload: payload.to_vec(),
            signature: sig.clone(),
        })?;
        self.state
            .record_accepted(index, entry_id, &envelope_bytes, change);
        Ok(envelope)
    }

    /// The number of entries.
    pub fn len(&self) -> u64 {
        self.storage.len()
    }

    /// Whether the log has no entries.
    pub fn is_empty(&self) -> bool {
        self.storage.is_empty()
    }

    /// The stored entry at `index`.
    pub fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
        self.storage.get(index)
    }

    /// The envelope of the entry at `index`.
    pub fn envelope(&self, index: u64) -> Result<ServerEnvelope, KernelError> {
        Ok(ServerEnvelope::decode(&self.storage.get(index)?.envelope)?)
    }

    /// The log index of the entry with this Entry_ID, if it is in the log.
    pub fn index_of(&self, entry_id: &[u8]) -> Option<u64> {
        self.state.entry_ids.get(entry_id).copied()
    }

    /// The Merkle tree over the encoded envelopes (Requirement 10.1).
    pub fn tree(&self) -> &MerkleTree {
        &self.state.merkle
    }

    /// The Merkle root over every entry.
    pub fn root(&self) -> Result<Vec<u8>, KernelError> {
        Ok(self.state.merkle.root(self.state.merkle.len())?)
    }

    /// The log's ID.
    pub fn log_id(&self) -> &[u8] {
        &self.log_id
    }

    /// The profile every entry declares.
    pub fn profile(&self) -> Profile {
        self.state.profile
    }

    /// The log's hash algorithm.
    pub fn alg(&self) -> HashAlgorithm {
        self.state.alg
    }

    /// For an identity log, the key-state model built from its records. It is
    /// a [`KeyResolver`] for repository logs.
    pub fn key_state_model(&self) -> Option<&KeyStateModel> {
        self.state.identity.as_ref().map(|s| &s.model)
    }

    /// For an identity log, its recovery policy.
    pub fn policy(&self) -> Option<&RecoveryPolicy> {
        self.state.identity.as_ref().map(|s| &s.policy)
    }

    /// The underlying storage.
    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// The injected clock's current time.
    pub(crate) fn clock_now(&self) -> u64 {
        self.clock.now()
    }
}

/// Default maximum number of pre-verified entries coalesced into one group-commit batch.
const DEFAULT_MAX_BATCH_SIZE: usize = 64;

fn lock_poisoned() -> KernelError {
    KernelError::InvalidParams("concurrent action log lock poisoned")
}

fn clone_io_error(err: &io::Error) -> io::Error {
    io::Error::new(err.kind(), err.to_string())
}

/// Duplicates a `KernelError` for fanning out a batch storage error to every
/// caller in a failed group-commit batch.
fn clone_kernel_error(err: &KernelError) -> KernelError {
    match err {
        KernelError::Decode(e) => KernelError::Decode(e.clone()),
        KernelError::UnsupportedAlgorithm(s) => KernelError::UnsupportedAlgorithm(s.clone()),
        KernelError::NotFound(id) => KernelError::NotFound(id.clone()),
        KernelError::Integrity(id) => KernelError::Integrity(id.clone()),
        KernelError::InvalidParams(msg) => KernelError::InvalidParams(msg),
        KernelError::Signature(e) => KernelError::Signature(e.clone()),
        KernelError::ProfileMismatch { expected, found } => KernelError::ProfileMismatch {
            expected: *expected,
            found: found.clone(),
        },
        KernelError::DuplicateEntry { entry_id, existing } => KernelError::DuplicateEntry {
            entry_id: entry_id.clone(),
            existing: existing.clone(),
        },
        KernelError::KeyState { key, state } => KernelError::KeyState {
            key: *key,
            state: *state,
        },
        KernelError::Delegation(e) => KernelError::Delegation(e.clone()),
        KernelError::Proof(e) => KernelError::Proof(e.clone()),
        KernelError::Certificate(msg) => KernelError::Certificate(msg),
        KernelError::Policy(msg) => KernelError::Policy(msg),
        KernelError::BrokenChain { position } => KernelError::BrokenChain {
            position: *position,
        },
        KernelError::Corrupt { index } => KernelError::Corrupt { index: *index },
        KernelError::AppendRollbackUncertain { source, rollback } => {
            KernelError::AppendRollbackUncertain {
                source: clone_io_error(source),
                rollback: clone_io_error(rollback),
            }
        }
        KernelError::AppendStateUncertain => KernelError::AppendStateUncertain,
        KernelError::ProductionProfile => KernelError::ProductionProfile,
        KernelError::SecretKey(msg) => KernelError::SecretKey(msg),
        KernelError::Artifact(e) => KernelError::Io(io::Error::other(e.to_string())),
        KernelError::ContextUnavailable => KernelError::ContextUnavailable,
        KernelError::Io(e) => KernelError::Io(clone_io_error(e)),
    }
}

struct VerifiedAppend {
    payload: Vec<u8>,
    signature: Signature,
    entry_id: Vec<u8>,
    sig_hash: Vec<u8>,
    identity_position: u64,
}

type CompletedAppend = (Option<u64>, Result<ServerEnvelope, KernelError>);

#[derive(Default)]
struct QueueState {
    leader_active: bool,
    poisoned: bool,
    next_id: u64,
    pending: VecDeque<(u64, VerifiedAppend)>,
    results: HashMap<u64, Result<ServerEnvelope, KernelError>>,
}

struct LeaderGuard<'a> {
    queue: &'a Mutex<QueueState>,
    cv: &'a Condvar,
    active: bool,
}

impl<'a> LeaderGuard<'a> {
    fn new(queue: &'a Mutex<QueueState>, cv: &'a Condvar) -> Self {
        Self {
            queue,
            cv,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut q = match self.queue.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            q.leader_active = false;
            q.poisoned = true;
            self.cv.notify_all();
        }
    }
}

enum BatchItemOutcome {
    AlreadyCommittedError(KernelError),
    IntraBatchDuplicate {
        entry_id: String,
        existing: Box<ServerEnvelope>,
    },
    Accepted {
        envelope: ServerEnvelope,
        envelope_bytes: Vec<u8>,
        entry_id: Vec<u8>,
    },
}

/// Thread-safe leader-follower group-commit wrapper around [`ActionLog`].
///
/// For [`LogKind::Repo`] entries without a delegation reference (direct
/// actions and delegation records), record-type checking, profile checking,
/// `entry_id` hashing, and signature verification run outside the commit lock
/// so multiple threads verify in parallel across CPU cores. Waiting writers
/// coalesce into one [`LogStorage::append_batch`] flush led by one caller
/// thread, with no background OS threads.
///
/// Delegation-referencing actions, [`LogKind::Identity`] entries, and
/// [`close_batch`](Self::close_batch) serialize cleanly with committed batches
/// so they always observe an exact durable prefix.
pub struct ConcurrentActionLog<S: LogStorage> {
    log_id: Vec<u8>,
    is_identity: bool,
    profile: Profile,
    alg: HashAlgorithm,
    max_batch_size: usize,
    log: Mutex<ActionLog<S>>,
    queue: Mutex<QueueState>,
    queue_cv: Condvar,
}

impl<S: LogStorage> fmt::Debug for ConcurrentActionLog<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConcurrentActionLog")
            .field("log_id", &self.log_id.escape_ascii().to_string())
            .field("identity", &self.is_identity)
            .field("profile", &self.profile)
            .field("alg", &self.alg)
            .field("max_batch_size", &self.max_batch_size)
            .finish()
    }
}

impl<S: LogStorage> ConcurrentActionLog<S> {
    /// Wraps `log` with the default group-commit batch limit.
    pub fn new(log: ActionLog<S>) -> Self {
        Self {
            log_id: log.log_id.clone(),
            is_identity: log.state.identity.is_some(),
            profile: log.state.profile,
            alg: log.state.alg,
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
            log: Mutex::new(log),
            queue: Mutex::new(QueueState::default()),
            queue_cv: Condvar::new(),
        }
    }

    /// Appends a signed entry and returns its durable [`ServerEnvelope`].
    ///
    /// Never returns `Ok` until the entry's batch has been durably persisted
    /// by [`LogStorage::append_batch`] (or [`LogStorage::append`] on the
    /// sequential path) and applied to in-memory log state.
    pub fn append(
        &self,
        payload: &[u8],
        sig: &Signature,
        keys: &dyn KeyResolver,
        identity_position: u64,
    ) -> Result<ServerEnvelope, KernelError> {
        if self.is_identity {
            return self
                .with_exclusive_log(|log| log.append(payload, sig, keys, identity_position));
        }

        // 1. Record type and profile outside the commit lock.
        let (kind, tag) = record_type(false, payload)?;
        check_profile(payload, tag, self.profile)?;

        // 2. Delegation-referencing actions must observe exact prior log state
        //    and server time, so they run in the sequential commit phase.
        if kind == RecordType::Action {
            let action = Payload::<ActionRecord>::decode(payload)?.record;
            if action.delegation.is_some() {
                return self
                    .with_exclusive_log(|log| log.append(payload, sig, keys, identity_position));
            }
        }

        // 3. Entry_ID hashing, signature hashing, and repo authorization outside
        //    the commit lock.
        let entry_id = self.alg.digest(payload);
        let no_delegation = |_: &[u8]| Ok(None);
        authorize_repo_entry(
            kind,
            self.profile,
            payload,
            sig,
            keys,
            identity_position,
            0,
            &no_delegation,
        )?;
        let sig_hash = self.alg.digest(sig.bytes());

        self.submit_verified(VerifiedAppend {
            payload: payload.to_vec(),
            signature: sig.clone(),
            entry_id,
            sig_hash,
            identity_position,
        })
    }

    /// Closes a batch over the current durable prefix, serialized cleanly with
    /// in-flight group commits.
    pub fn close_batch(&self, log_key: &KeyPair) -> Result<SignedRecord<Checkpoint>, KernelError> {
        self.with_exclusive_log(|log| log.close_batch(log_key))
    }

    /// Unwraps and returns the inner [`ActionLog`].
    pub fn into_inner(self) -> Result<ActionLog<S>, KernelError> {
        self.log.into_inner().map_err(|_| lock_poisoned())
    }

    /// The number of committed entries.
    pub fn len(&self) -> Result<u64, KernelError> {
        Ok(self.lock_log()?.len())
    }

    /// Whether the log has no committed entries.
    pub fn is_empty(&self) -> Result<bool, KernelError> {
        Ok(self.lock_log()?.is_empty())
    }

    /// The stored entry at `index`.
    pub fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
        self.lock_log()?.get(index)
    }

    /// The envelope of the entry at `index`.
    pub fn envelope(&self, index: u64) -> Result<ServerEnvelope, KernelError> {
        self.lock_log()?.envelope(index)
    }

    /// The log index of the entry with this Entry_ID, if it is in the log.
    pub fn index_of(&self, entry_id: &[u8]) -> Result<Option<u64>, KernelError> {
        Ok(self.lock_log()?.index_of(entry_id))
    }

    /// The Merkle root over every committed entry.
    pub fn root(&self) -> Result<Vec<u8>, KernelError> {
        self.lock_log()?.root()
    }

    /// The log's ID.
    pub fn log_id(&self) -> &[u8] {
        &self.log_id
    }

    /// The profile every entry declares.
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// The log's hash algorithm.
    pub fn alg(&self) -> HashAlgorithm {
        self.alg
    }

    /// The configured maximum batch size for group commits.
    pub fn max_batch_size(&self) -> usize {
        self.max_batch_size
    }

    fn lock_queue(&self) -> Result<MutexGuard<'_, QueueState>, KernelError> {
        self.queue.lock().map_err(|_| lock_poisoned())
    }

    fn lock_log(&self) -> Result<MutexGuard<'_, ActionLog<S>>, KernelError> {
        self.log.lock().map_err(|_| lock_poisoned())
    }

    fn with_exclusive_log<R>(
        &self,
        f: impl FnOnce(&mut ActionLog<S>) -> Result<R, KernelError>,
    ) -> Result<R, KernelError> {
        let mut q = self.lock_queue()?;
        while q.leader_active {
            if q.poisoned {
                return Err(lock_poisoned());
            }
            q = self.queue_cv.wait(q).map_err(|_| lock_poisoned())?;
        }
        if q.poisoned {
            return Err(lock_poisoned());
        }
        q.leader_active = true;
        drop(q);

        let mut guard = LeaderGuard::new(&self.queue, &self.queue_cv);
        let result = {
            let mut log = self.lock_log()?;
            f(&mut log)
        };

        let mut q = self.lock_queue()?;
        q.leader_active = false;
        guard.disarm();
        self.queue_cv.notify_all();
        drop(q);
        result
    }

    fn submit_verified(&self, item: VerifiedAppend) -> Result<ServerEnvelope, KernelError> {
        let mut q = self.lock_queue()?;
        if q.poisoned {
            return Err(lock_poisoned());
        }

        // Fast path: uncontended caller becomes leader immediately without
        // waiting on a condvar or waking another thread.
        if !q.leader_active && q.pending.is_empty() {
            q.leader_active = true;
            drop(q);

            let mut guard = LeaderGuard::new(&self.queue, &self.queue_cv);
            let completed = self.commit_batch(vec![(None, item)])?;

            let mut q = self.lock_queue()?;
            q.leader_active = false;
            guard.disarm();
            self.queue_cv.notify_all();
            drop(q);

            return completed.into_iter().next().map_or_else(
                || Err(KernelError::InvalidParams("missing leader commit result")),
                |(_, res)| res,
            );
        }

        let my_id = q.next_id;
        q.next_id = q.next_id.wrapping_add(1);
        q.pending.push_back((my_id, item));

        loop {
            if let Some(res) = q.results.remove(&my_id) {
                return res;
            }
            if q.poisoned {
                return Err(lock_poisoned());
            }
            if !q.leader_active {
                q.leader_active = true;
                let count = q.pending.len().min(self.max_batch_size);
                let mut batch = Vec::with_capacity(count);
                for _ in 0..count {
                    if let Some((id, pending)) = q.pending.pop_front() {
                        batch.push((Some(id), pending));
                    }
                }
                drop(q);

                let mut guard = LeaderGuard::new(&self.queue, &self.queue_cv);
                let completed = self.commit_batch(batch)?;

                q = self.lock_queue()?;
                let mut my_result = None;
                for (id, res) in completed {
                    if id == Some(my_id) {
                        my_result = Some(res);
                    } else if let Some(follower_id) = id {
                        q.results.insert(follower_id, res);
                    }
                }
                q.leader_active = false;
                guard.disarm();
                self.queue_cv.notify_all();

                if let Some(res) = my_result {
                    return res;
                }
                continue;
            }
            q = self.queue_cv.wait(q).map_err(|_| lock_poisoned())?;
        }
    }

    fn commit_batch(
        &self,
        batch: Vec<(Option<u64>, VerifiedAppend)>,
    ) -> Result<Vec<CompletedAppend>, KernelError> {
        let mut log = self.lock_log()?;
        let mut next_index = log.storage.len();
        let mut prev_entry_hash = log.state.prev_entry_hash.clone();
        let mut batch_envelopes: HashMap<Vec<u8>, ServerEnvelope> =
            HashMap::with_capacity(batch.len());
        let mut to_persist: Vec<StoredEntry> = Vec::with_capacity(batch.len());
        let mut outcomes: Vec<(Option<u64>, BatchItemOutcome)> = Vec::with_capacity(batch.len());

        for (id, item) in batch {
            if let Some(&existing_index) = log.state.entry_ids.get(&item.entry_id) {
                let err = match log.envelope(existing_index) {
                    Ok(existing) => KernelError::DuplicateEntry {
                        entry_id: hex::encode(&item.entry_id),
                        existing: Box::new(existing),
                    },
                    Err(e) => e,
                };
                outcomes.push((id, BatchItemOutcome::AlreadyCommittedError(err)));
                continue;
            }
            if let Some(existing) = batch_envelopes.get(&item.entry_id) {
                outcomes.push((
                    id,
                    BatchItemOutcome::IntraBatchDuplicate {
                        entry_id: hex::encode(&item.entry_id),
                        existing: Box::new(existing.clone()),
                    },
                ));
                continue;
            }

            let Some(incremented) = next_index.checked_add(1) else {
                outcomes.push((
                    id,
                    BatchItemOutcome::AlreadyCommittedError(KernelError::InvalidParams(
                        "log index overflow",
                    )),
                ));
                continue;
            };

            let server_time = log.clock.now();
            let envelope = ServerEnvelope {
                index: next_index,
                prev_entry_hash: prev_entry_hash.clone(),
                entry_id: item.entry_id.clone(),
                sig_hash: item.sig_hash,
                server_time,
                identity_position: item.identity_position,
                merge_record: None,
            };
            let envelope_bytes = match envelope.encode() {
                Ok(bytes) => bytes,
                Err(e) => {
                    outcomes.push((id, BatchItemOutcome::AlreadyCommittedError(e)));
                    continue;
                }
            };

            prev_entry_hash = log.state.alg.digest(&envelope_bytes);
            next_index = incremented;
            batch_envelopes.insert(item.entry_id.clone(), envelope.clone());
            to_persist.push(StoredEntry {
                envelope: envelope_bytes.clone(),
                payload: item.payload,
                signature: item.signature,
            });
            outcomes.push((
                id,
                BatchItemOutcome::Accepted {
                    envelope,
                    envelope_bytes,
                    entry_id: item.entry_id,
                },
            ));
        }

        let persist_result = if to_persist.is_empty() {
            Ok(())
        } else {
            log.storage.append_batch(&to_persist)
        };

        let mut completed = Vec::with_capacity(outcomes.len());
        match persist_result {
            Ok(()) => {
                for (id, outcome) in outcomes {
                    let res = match outcome {
                        BatchItemOutcome::Accepted {
                            envelope,
                            envelope_bytes,
                            entry_id,
                        } => {
                            log.state.record_accepted(
                                envelope.index,
                                entry_id,
                                &envelope_bytes,
                                None,
                            );
                            Ok(envelope)
                        }
                        BatchItemOutcome::IntraBatchDuplicate { entry_id, existing } => {
                            Err(KernelError::DuplicateEntry { entry_id, existing })
                        }
                        BatchItemOutcome::AlreadyCommittedError(err) => Err(err),
                    };
                    completed.push((id, res));
                }
            }
            Err(storage_err) => {
                for (id, outcome) in outcomes {
                    let res = match outcome {
                        BatchItemOutcome::Accepted { .. }
                        | BatchItemOutcome::IntraBatchDuplicate { .. } => {
                            Err(clone_kernel_error(&storage_err))
                        }
                        BatchItemOutcome::AlreadyCommittedError(err) => Err(err),
                    };
                    completed.push((id, res));
                }
            }
        }
        Ok(completed)
    }
}

#[cfg(test)]
mod backend_tests {
    use std::sync::{mpsc, Arc};

    use super::*;
    use crate::clock::FixedClock;
    use crate::crypto::KeyPair;
    use crate::encoding::DomainTag;
    use crate::error::{DecodeError, DelegationError, SigError};
    use crate::identity::MAX_DELEGATION_MS;
    use crate::log::{FileLogStorage, MemoryLogStorage};
    use crate::record::{
        ActionRecord, ActionScope, ActionType, ApprovalRecord, ApproverRole, DelegationRecord,
        DelegationScope, IdentityChange, IdentityRecord, Signable,
    };
    use crate::store::test_dir::TestDir;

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

    fn signed<T: Signable>(rec: &T, k: &KeyPair) -> SignedRecord<T> {
        SignedRecord::sign(rec, k, P).unwrap()
    }

    fn identity_rec(account: &[u8], subject: &KeyPair, change: IdentityChange) -> IdentityRecord {
        IdentityRecord {
            account: account.to_vec(),
            subject: subject.key_id(),
            change,
            client_time: 0,
        }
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

    fn approval(entry_id: &[u8], role: ApproverRole) -> ApprovalRecord {
        ApprovalRecord {
            approved: entry_id.to_vec(),
            role,
            client_time: 0,
        }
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

    #[test]
    fn envelopes_link_and_the_first_previous_hash_is_zero() {
        let w = world();
        let (mut log, c) = repo();
        let a = signed(&action(w.alice.key_id(), None, &[b"src/a"]), &w.alice);
        let e0 = append(&mut log, &a, &w).unwrap();
        assert_eq!(e0.index, 0);
        assert_eq!(e0.prev_entry_hash, vec![0; 48]);
        assert_eq!(e0.entry_id, ALG.digest(&a.payload));
        assert_eq!(e0.sig_hash, ALG.digest(a.signature.bytes()));
        assert_eq!(e0.server_time, T0);
        assert_eq!(e0.identity_position, 1);
        assert_eq!(e0.merge_record, None);

        c.advance(7);
        let mut second = action(w.alice.key_id(), None, &[b"src/b"]);
        second.client_time = 6;
        let b = signed(&second, &w.alice);
        let e1 = append(&mut log, &b, &w).unwrap();
        assert_eq!(e1.index, 1);
        assert_eq!(e1.prev_entry_hash, ALG.digest(&e0.encode().unwrap()));
        assert_eq!(e1.server_time, T0 + 7);

        // Storage holds the envelope, payload and signature; the tree has the envelopes.
        let stored = log.get(1).unwrap();
        assert_eq!(stored.envelope, e1.encode().unwrap());
        assert_eq!(stored.payload, b.payload);
        assert_eq!(stored.signature, b.signature);
        let mut tree = MerkleTree::new(ALG);
        tree.push(&e0.encode().unwrap());
        tree.push(&e1.encode().unwrap());
        assert_eq!(log.root().unwrap(), tree.root(2).unwrap());
        assert_eq!(log.index_of(&e1.entry_id), Some(1));
        assert_eq!(log.envelope(0).unwrap(), e0);
    }

    #[test]
    fn sha512_logs_use_sha512_throughout() {
        let w = world();
        let mut cfg = config(LogKind::Repo);
        cfg.alg = HashAlgorithm::Sha512;
        let mut log = ActionLog::open(MemoryLogStorage::new(), cfg, clock().1).unwrap();
        let a = signed(&action(w.alice.key_id(), None, &[]), &w.alice);
        let e = append(&mut log, &a, &w).unwrap();
        assert_eq!(e.prev_entry_hash, vec![0; 64]);
        assert_eq!(e.entry_id, HashAlgorithm::Sha512.digest(&a.payload));
        assert_eq!(e.sig_hash.len(), 64);
    }

    #[test]
    fn each_log_kind_rejects_the_other_kinds_records() {
        let mut w = world();
        let (mut log, _) = repo();
        fn unknown(tag: &'static str) -> impl Fn(Result<ServerEnvelope, KernelError>) -> bool {
            move |r| matches!(r, Err(KernelError::Decode(DecodeError::UnknownRecord { tag: t })) if t == tag.as_bytes())
        }
        let bob = key();
        let id_rec = signed(&addition(b"alice", &bob), &w.alice);
        let appr = signed(&approval(&[1; 48], ApproverRole::OrgAdmin), &w.admins[0]);
        assert!(unknown("pqvcs/identity/v1")(append(&mut log, &id_rec, &w)));
        assert!(unknown("pqvcs/approval/v1")(append(&mut log, &appr, &w)));
        assert!(log.is_empty());

        let act = signed(&action(w.alice.key_id(), None, &[]), &w.alice);
        let del = signed(&delegation(&w.alice, &bob, 10), &w.alice);
        let before = snapshot(&w.identity);
        let keys = KeyStateModel::new();
        let r = w.identity.append(&act.payload, &act.signature, &keys, 0);
        assert!(unknown("pqvcs/action/v1")(r));
        let r = w.identity.append(&del.payload, &del.signature, &keys, 0);
        assert!(unknown("pqvcs/delegation/v1")(r));
        assert_eq!(snapshot(&w.identity), before);

        // Record types neither kind accepts.
        let mut blob = crate::encoding::Encoder::new(DomainTag::BLOB);
        blob.bytes(b"x");
        let blob = blob.finish().unwrap();
        assert!(unknown("pqvcs/blob/v1")(log.append(
            &blob,
            &act.signature,
            &keys,
            0
        )));
        assert!(unknown("pqvcs/blob/v1")(w.identity.append(
            &blob,
            &act.signature,
            &keys,
            0
        )));
    }

    #[test]
    fn a_first_device_enrollment_signed_by_its_new_key_is_accepted() {
        let w = world();
        let e = w.identity.envelope(0).unwrap();
        assert_eq!(e.identity_position, 0, "an identity log's own length");
        let m = w.keys();
        assert_eq!(m.state(&w.alice.key_id(), 0), KeyState::NotYetAdded);
        assert_eq!(m.state(&w.alice.key_id(), 1), KeyState::Valid);
        assert_eq!(
            KeyResolver::public_key(m, &w.alice.key_id()).as_ref(),
            Some(w.alice.public())
        );
    }

    #[test]
    fn identity_records_are_authorized_by_the_key_state_rules() {
        let mut w = world();
        let keys = KeyStateModel::new();
        // A second enrollment into alice's account, self-signed: rejected (11.14).
        let mallory = key();
        let s = signed(&enrollment(&mallory), &mallory);
        let before = snapshot(&w.identity);
        assert!(matches!(
            w.identity.append(&s.payload, &s.signature, &keys, 0),
            Err(KernelError::Policy(_))
        ));
        assert_eq!(snapshot(&w.identity), before);
        let model_before = w.keys().clone();

        // A device addition signed by alice's valid key: accepted.
        let phone = key();
        let s = signed(&addition(b"alice", &phone), &w.alice);
        let e = w
            .identity
            .append(&s.payload, &s.signature, &keys, 0)
            .unwrap();
        assert_eq!(e.identity_position, 1);
        assert_ne!(w.keys(), &model_before);
        assert_eq!(w.keys().state(&phone.key_id(), 2), KeyState::Valid);

        // Self-signed by the new key: needs two admin approvals of its Entry_ID.
        let laptop = key();
        let s = signed(&addition(b"alice", &laptop), &laptop);
        let id = ALG.digest(&s.payload);
        assert!(matches!(
            w.identity.append(&s.payload, &s.signature, &keys, 0),
            Err(KernelError::Policy(_))
        ));
        let a0 = signed(&approval(&id, ApproverRole::OrgAdmin), &w.admins[0]);
        w.identity
            .append(&a0.payload, &a0.signature, &keys, 0)
            .unwrap();
        assert!(matches!(
            w.identity.append(&s.payload, &s.signature, &keys, 0),
            Err(KernelError::Policy(_))
        ));
        let a1 = signed(&approval(&id, ApproverRole::OrgAdmin), &w.admins[1]);
        w.identity
            .append(&a1.payload, &a1.signature, &keys, 0)
            .unwrap();
        w.identity
            .append(&s.payload, &s.signature, &keys, 0)
            .unwrap();

        // A record signed by a key the log can't name.
        let stranger = key();
        let s = signed(&addition(b"alice", &key()), &stranger);
        assert!(matches!(
            w.identity.append(&s.payload, &s.signature, &keys, 0),
            Err(KernelError::Signature(SigError::KeyIdMismatch))
        ));
        // A forged signature: alice's header, another key's signature.
        let target = key();
        let honest = signed(&addition(b"alice", &target), &w.alice);
        let forged = stranger.sign(&honest.payload).unwrap();
        assert!(matches!(
            w.identity.append(&honest.payload, &forged, &keys, 0),
            Err(KernelError::Signature(_))
        ));
    }

    #[test]
    fn approvals_must_come_from_the_role_they_claim() {
        let mut w = world();
        let keys = KeyStateModel::new();
        let before = snapshot(&w.identity);
        // An org-admin approval by a non-admin device.
        let s = signed(&approval(&[9; 48], ApproverRole::OrgAdmin), &w.alice);
        assert!(matches!(
            w.identity.append(&s.payload, &s.signature, &keys, 0),
            Err(KernelError::Policy(_))
        ));
        // An account-device approval by an admin key that isn't a device.
        let s = signed(
            &approval(&[9; 48], ApproverRole::AccountDevice),
            &w.admins[0],
        );
        assert!(matches!(
            w.identity.append(&s.payload, &s.signature, &keys, 0),
            Err(KernelError::KeyState {
                state: KeyState::NotYetAdded,
                ..
            })
        ));
        // An approval by an unknown key.
        let s = signed(&approval(&[9; 48], ApproverRole::OrgAdmin), &key());
        assert!(matches!(
            w.identity.append(&s.payload, &s.signature, &keys, 0),
            Err(KernelError::Signature(SigError::KeyIdMismatch))
        ));
        assert_eq!(snapshot(&w.identity), before);
        // Each role from a key that holds it.
        let s = signed(&approval(&[9; 48], ApproverRole::AccountDevice), &w.alice);
        w.identity
            .append(&s.payload, &s.signature, &keys, 0)
            .unwrap();
        let s = signed(&approval(&[9; 48], ApproverRole::OrgAdmin), &w.admins[1]);
        w.identity
            .append(&s.payload, &s.signature, &keys, 0)
            .unwrap();
    }

    #[test]
    fn duplicates_carry_the_existing_envelope() {
        let w = world();
        let (mut log, c) = repo();
        let rec = action(w.alice.key_id(), None, &[]);
        let first = signed(&rec, &w.alice);
        let env = append(&mut log, &first, &w).unwrap();
        c.advance(1);
        // A fresh signature of the same payload has the same Entry_ID.
        let again = signed(&rec, &w.alice);
        assert_ne!(again.signature, first.signature);
        let before = snapshot(&log);
        match append(&mut log, &again, &w) {
            Err(KernelError::DuplicateEntry { entry_id, existing }) => {
                assert_eq!(entry_id, hex::encode(&env.entry_id));
                assert_eq!(*existing, env);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(snapshot(&log), before);
    }

    #[test]
    fn profile_signature_and_key_state_are_checked() {
        let w = world();
        let (mut log, _) = repo();
        let before = snapshot(&log);
        // A Strict_Profile entry in a Default_Profile log.
        let strict = KeyPair::generate(Profile::Strict).unwrap();
        let s = SignedRecord::sign(
            &action(strict.key_id(), None, &[]),
            &strict,
            Profile::Strict,
        )
        .unwrap();
        assert!(matches!(
            append(&mut log, &s, &w),
            Err(KernelError::ProfileMismatch { expected: P, .. })
        ));
        // A changed signature byte.
        let mut s = signed(&action(w.alice.key_id(), None, &[]), &w.alice);
        let mut bytes = s.signature.bytes().to_vec();
        bytes[10] ^= 1;
        s.signature = Signature::new(s.signature.alg(), bytes);
        assert!(matches!(
            append(&mut log, &s, &w),
            Err(KernelError::Signature(_))
        ));
        // A key that isn't valid yet at the Identity_Position.
        let s = signed(&action(w.alice.key_id(), None, &[]), &w.alice);
        assert!(matches!(
            log.append(&s.payload, &s.signature, w.keys(), 0),
            Err(KernelError::KeyState {
                state: KeyState::NotYetAdded,
                ..
            })
        ));
        // A key nobody added.
        let stranger = key();
        let s = signed(&action(stranger.key_id(), None, &[]), &stranger);
        assert!(matches!(
            append(&mut log, &s, &w),
            Err(KernelError::KeyState { .. })
        ));
        // An actor Key_ID that isn't the signer's.
        let s = signed(&action(stranger.key_id(), None, &[]), &w.alice);
        assert!(matches!(
            append(&mut log, &s, &w),
            Err(KernelError::KeyState { .. })
        ));
        let s = signed(&action(w.alice.key_id(), None, &[]), &stranger);
        assert!(matches!(
            append(&mut log, &s, &w),
            Err(KernelError::Signature(SigError::KeyIdMismatch))
        ));
        assert_eq!(snapshot(&log), before);
    }

    #[test]
    fn agent_actions_need_a_covering_earlier_delegation() {
        let mut w = world();
        let (mut log, c) = repo();
        let agent = key();
        let d = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
        let d_env = append(&mut log, &d, &w).unwrap();
        let did = d_env.entry_id.clone();
        let act = |paths: &[&[u8]], delegation: &[u8]| {
            action(agent.key_id(), Some(delegation.to_vec()), paths)
        };

        // Covered: accepted.
        append(&mut log, &signed(&act(&[b"src/a.rs"], &did), &agent), &w).unwrap();
        let before = snapshot(&log);
        fn err(
            log: &mut ActionLog<MemoryLogStorage>,
            s: SignedRecord<ActionRecord>,
            w: &World,
        ) -> KernelError {
            append(log, &s, w).unwrap_err()
        }
        // Missing delegation.
        assert!(matches!(
            err(&mut log, signed(&act(&[b"src/b"], &[7; 48]), &agent), &w),
            KernelError::Delegation(DelegationError::Missing)
        ));
        // An earlier entry that isn't a delegation.
        let not_a_delegation = log.envelope(1).unwrap().entry_id;
        assert!(matches!(
            err(
                &mut log,
                signed(&act(&[b"src/b"], &not_a_delegation), &agent),
                &w
            ),
            KernelError::Delegation(DelegationError::Missing)
        ));
        // Paths outside the scope.
        assert!(matches!(
            err(&mut log, signed(&act(&[b"docs/x"], &did), &agent), &w),
            KernelError::Delegation(DelegationError::NotCovered { reason: "paths" })
        ));
        // Another agent run, or another workload, under the same delegation.
        let mut other_run = act(&[b"src/b"], &did);
        other_run.agent_run = Some(b"run-2".to_vec());
        assert!(matches!(
            err(&mut log, signed(&other_run, &agent), &w),
            KernelError::Delegation(DelegationError::NotCovered {
                reason: "agent run"
            })
        ));
        let mut other_workload = act(&[b"src/b"], &did);
        other_workload.device = b"laptop".to_vec();
        assert!(matches!(
            err(&mut log, signed(&other_workload, &agent), &w),
            KernelError::Delegation(DelegationError::NotCovered { reason: "workload" })
        ));
        // Another agent key, signing for itself.
        let other = key();
        let s = signed(
            &action(other.key_id(), Some(did.clone()), &[b"src/c"]),
            &other,
        );
        assert!(matches!(
            err(&mut log, s, &w),
            KernelError::Delegation(DelegationError::NotCovered {
                reason: "agent key"
            })
        ));
        // The delegated agent's Key_ID, signed by another key.
        assert!(matches!(
            err(&mut log, signed(&act(&[b"src/d"], &did), &other), &w),
            KernelError::Signature(SigError::KeyIdMismatch)
        ));
        // After the window.
        c.advance(1_001);
        assert!(matches!(
            err(&mut log, signed(&act(&[b"src/e"], &did), &agent), &w),
            KernelError::Delegation(DelegationError::OutsideWindow)
        ));
        c.set(T0 + 500);
        assert_eq!(snapshot(&log), before);

        // The delegator's key revoked before the Identity_Position.
        let revoke = identity_rec(
            b"alice",
            &w.alice,
            IdentityChange::Revocation {
                suspected_compromise: None,
            },
        );
        let s = signed(&revoke, &w.alice);
        w.identity
            .append(&s.payload, &s.signature, &KeyStateModel::new(), 0)
            .unwrap();
        assert!(matches!(
            err(&mut log, signed(&act(&[b"src/f"], &did), &agent), &w),
            KernelError::KeyState {
                state: KeyState::Revoked,
                ..
            }
        ));
        // At an Identity_Position before the revocation it is still covered.
        let s = signed(&act(&[b"src/f"], &did), &agent);
        log.append(&s.payload, &s.signature, w.keys(), 1).unwrap();
    }

    #[test]
    fn delegations_need_a_valid_delegator_and_at_most_seven_days() {
        let w = world();
        let (mut log, _) = repo();
        let agent = key();
        let stranger = key();
        let s = signed(&delegation(&stranger, &agent, 10), &stranger);
        assert!(matches!(
            append(&mut log, &s, &w),
            Err(KernelError::KeyState { .. })
        ));
        let s = signed(
            &delegation(&w.alice, &agent, MAX_DELEGATION_MS + 1),
            &w.alice,
        );
        assert!(matches!(
            append(&mut log, &s, &w),
            Err(KernelError::Delegation(DelegationError::TooLong))
        ));
        assert!(log.is_empty());
        let s = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
        append(&mut log, &s, &w).unwrap();
    }

    #[test]
    fn reopening_a_file_log_rebuilds_its_state() {
        let dir = TestDir::new("action-log");
        let path = dir.path().join("repo.log");
        let w = world();
        let agent = key();
        let (envelopes, root, dup) = {
            let (storage, _) = FileLogStorage::open(&path).unwrap();
            let mut log = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
            let d = signed(&delegation(&w.alice, &agent, 100), &w.alice);
            let d_env = append(&mut log, &d, &w).unwrap();
            let a = signed(
                &action(agent.key_id(), Some(d_env.entry_id.clone()), &[b"src/x"]),
                &agent,
            );
            let a_env = append(&mut log, &a, &w).unwrap();
            (vec![d_env, a_env], log.root().unwrap(), a)
        };
        let (storage, _) = FileLogStorage::open(&path).unwrap();
        let mut log = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log.root().unwrap(), root);
        for (i, e) in envelopes.iter().enumerate() {
            assert_eq!(&log.envelope(i as u64).unwrap(), e);
            assert_eq!(log.index_of(&e.entry_id), Some(i as u64));
        }
        // The duplicate index survived the reopen.
        assert!(matches!(
            append(&mut log, &dup, &w),
            Err(KernelError::DuplicateEntry { existing, .. }) if *existing == envelopes[1]
        ));
        // So did the delegation lookup and the hash chain.
        let a = signed(
            &action(
                agent.key_id(),
                Some(envelopes[0].entry_id.clone()),
                &[b"src/y"],
            ),
            &agent,
        );
        let e = append(&mut log, &a, &w).unwrap();
        assert_eq!(e.index, 2);
        assert_eq!(
            e.prev_entry_hash,
            ALG.digest(&envelopes[1].encode().unwrap())
        );
    }

    #[test]
    fn reopening_an_identity_log_rebuilds_the_key_state() {
        let mut w = world();
        let keys = KeyStateModel::new();
        let phone = key();
        let s = signed(&addition(b"alice", &phone), &w.alice);
        w.identity
            .append(&s.payload, &s.signature, &keys, 0)
            .unwrap();
        let a = signed(&approval(&[3; 48], ApproverRole::OrgAdmin), &w.admins[0]);
        w.identity
            .append(&a.payload, &a.signature, &keys, 0)
            .unwrap();

        let mut copy = MemoryLogStorage::new();
        for i in 0..w.identity.len() {
            copy.append(&w.identity.get(i).unwrap()).unwrap();
        }
        let policy = w.identity.policy().unwrap().clone();
        let mut reopened = ActionLog::open(
            copy,
            config(LogKind::Identity {
                policy: policy.clone(),
            }),
            clock().1,
        )
        .unwrap();
        assert_eq!(reopened.key_state_model(), w.identity.key_state_model());
        assert_eq!(reopened.root().unwrap(), w.identity.root().unwrap());
        // The rebuilt state authorizes the next record the same way.
        let tablet = key();
        let s = signed(&addition(b"alice", &tablet), &phone);
        let e1 = w
            .identity
            .append(&s.payload, &s.signature, &keys, 0)
            .unwrap();
        let e2 = reopened.append(&s.payload, &s.signature, &keys, 0).unwrap();
        assert_eq!(e1, e2);
    }

    #[test]
    fn opening_rejects_stored_entries_that_do_not_fit() {
        let w = world();
        let (mut log, _) = repo();
        for t in 0..3 {
            let mut rec = action(w.alice.key_id(), None, &[]);
            rec.client_time = t;
            append(&mut log, &signed(&rec, &w.alice), &w).unwrap();
        }
        let entries: Vec<StoredEntry> = (0..3).map(|i| log.get(i).unwrap()).collect();
        let open_with = |change: &dyn Fn(&mut Vec<StoredEntry>)| {
            let mut e = entries.clone();
            change(&mut e);
            let mut s = MemoryLogStorage::new();
            for x in &e {
                s.append(x).unwrap();
            }
            ActionLog::open(s, config(LogKind::Repo), clock().1).map(|_| ())
        };
        assert!(open_with(&|_| {}).is_ok());
        let corrupt_at = |i: u64| move |r: Result<(), KernelError>| matches!(r, Err(KernelError::Corrupt { index }) if index == i);
        // Swapped entries: index and chain break at 0.
        assert!(corrupt_at(0)(open_with(&|e| e.swap(0, 1))));
        // A changed payload: its Entry_ID no longer matches.
        assert!(corrupt_at(1)(open_with(&|e| {
            let last = e[1].payload.len() - 1;
            e[1].payload[last] ^= 1;
        })));
        // A replaced signature: the signature hash no longer matches.
        assert!(corrupt_at(2)(open_with(&|e| {
            e[2].signature = e[1].signature.clone();
        })));
        // A changed server time in an envelope: that envelope still decodes and
        // nothing checks the time on open, but the next previous hash breaks.
        // The time's last byte follows the tag, the index and three 48-byte hashes.
        let time_last_byte = b"pqvcs/envelope/v1\0".len() + 8 + 3 * (4 + 48) + 7;
        assert!(corrupt_at(2)(open_with(&|e| {
            e[1].envelope[time_last_byte] ^= 1;
        })));
        // A damaged envelope encoding is reported at its own index.
        assert!(corrupt_at(1)(open_with(&|e| {
            e[1].envelope.push(0);
        })));
        // Opened as the other log kind.
        let mut s = MemoryLogStorage::new();
        for x in &entries {
            s.append(x).unwrap();
        }
        let policy = w.identity.policy().unwrap().clone();
        assert!(matches!(
            ActionLog::open(s, config(LogKind::Identity { policy }), clock().1),
            Err(KernelError::Corrupt { index: 0 })
        ));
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
    /// writers coalesce into shared batches, and counts batch/single calls.
    struct CountingStorage {
        inner: MemoryLogStorage,
        append_calls: Arc<std::sync::atomic::AtomicUsize>,
        batch_calls: Arc<std::sync::atomic::AtomicUsize>,
        max_batch_seen: Arc<std::sync::atomic::AtomicUsize>,
        delay: std::time::Duration,
        fail_on_batch: Option<usize>,
        block_batch: Option<BatchBlock>,
    }

    impl CountingStorage {
        fn new(delay: std::time::Duration) -> Self {
            Self {
                inner: MemoryLogStorage::new(),
                append_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                batch_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                max_batch_seen: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                delay,
                fail_on_batch: None,
                block_batch: None,
            }
        }
    }

    impl LogStorage for CountingStorage {
        fn append(&mut self, stored: &StoredEntry) -> Result<(), KernelError> {
            self.append_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.append(stored)
        }

        fn append_batch(&mut self, entries: &[StoredEntry]) -> Result<(), KernelError> {
            let call_num = self
                .batch_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            self.max_batch_seen
                .fetch_max(entries.len(), std::sync::atomic::Ordering::SeqCst);
            if let Some(block) = &self.block_batch {
                if block.batch == call_num {
                    let _ = block.started.send(());
                    let _ = block.release.recv();
                }
            }
            if !self.delay.is_zero() {
                std::thread::sleep(self.delay);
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
            self.inner.get(index)
        }

        fn iter(&self) -> Box<dyn Iterator<Item = Result<StoredEntry, KernelError>> + '_> {
            self.inner.iter()
        }
    }

    #[test]
    fn concurrent_appends_coalesce_batches_and_replay_cleanly() {
        let w = world();
        let dir = TestDir::new("concurrent-replay");
        let path = dir.path().join("repo.log");
        let (storage, _) = FileLogStorage::open(&path).unwrap();
        let inner = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
        let log = ConcurrentActionLog::new(inner);

        let threads = 8usize;
        let per_thread = 6usize;
        let total = threads * per_thread;
        let barrier = std::sync::Barrier::new(threads);

        let envelopes: Vec<ServerEnvelope> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for t in 0..threads {
                let b = &barrier;
                let log = &log;
                let w = &w;
                handles.push(scope.spawn(move || {
                    let records: Vec<_> = (0..per_thread)
                        .map(|i| {
                            let mut rec = action(w.alice.key_id(), None, &[b"src/a"]);
                            rec.client_time = (t * 100 + i) as u64;
                            signed(&rec, &w.alice)
                        })
                        .collect();
                    b.wait();
                    records
                        .iter()
                        .map(|s| {
                            log.append(&s.payload, &s.signature, w.keys(), w.position())
                                .unwrap()
                        })
                        .collect::<Vec<_>>()
                }));
            }
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap())
                .collect()
        });

        assert_eq!(envelopes.len(), total);
        let mut by_index = envelopes;
        by_index.sort_by_key(|e| e.index);
        let mut expected_prev = ALG.zero();
        for (i, env) in by_index.iter().enumerate() {
            assert_eq!(env.index, i as u64);
            assert_eq!(env.prev_entry_hash, expected_prev);
            expected_prev = ALG.digest(&env.encode().unwrap());
        }

        let inner = log.into_inner().unwrap();
        let root = inner.root().unwrap();
        assert_eq!(inner.len(), total as u64);
        drop(inner);

        // Reopen from disk and verify exact replay.
        let (reopened_storage, report) = FileLogStorage::open(&path).unwrap();
        assert_eq!(report.discarded_tail_bytes, 0);
        let reopened = ActionLog::open(reopened_storage, config(LogKind::Repo), clock().1).unwrap();
        assert_eq!(reopened.len(), total as u64);
        assert_eq!(reopened.root().unwrap(), root);
        for env in &by_index {
            assert_eq!(&reopened.envelope(env.index).unwrap(), env);
        }
    }

    #[test]
    fn concurrent_writers_coalesce_fewer_syncs_than_entries() {
        let w = world();
        let spy = CountingStorage::new(std::time::Duration::from_millis(5));
        let batch_calls = spy.batch_calls.clone();
        let append_calls = spy.append_calls.clone();
        let max_batch_seen = spy.max_batch_seen.clone();
        let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
        let log = ConcurrentActionLog::new(inner);

        let threads = 12usize;
        let per_thread = 3usize;
        let total = threads * per_thread;
        let barrier = std::sync::Barrier::new(threads);

        std::thread::scope(|scope| {
            for t in 0..threads {
                let b = &barrier;
                let log = &log;
                let w = &w;
                scope.spawn(move || {
                    let records: Vec<_> = (0..per_thread)
                        .map(|i| {
                            let mut rec = action(w.alice.key_id(), None, &[b"src/x"]);
                            rec.client_time = (t * 100 + i) as u64;
                            signed(&rec, &w.alice)
                        })
                        .collect();
                    b.wait();
                    for s in &records {
                        log.append(&s.payload, &s.signature, w.keys(), w.position())
                            .unwrap();
                    }
                });
            }
        });

        assert_eq!(log.len().unwrap(), total as u64);
        assert_eq!(
            append_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "group commit must use append_batch, not single append"
        );
        let batches = batch_calls.load(std::sync::atomic::Ordering::SeqCst);
        let max_batch = max_batch_seen.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            batches < total / 2,
            "expected group commit coalescing, got {batches} batches for {total} entries"
        );
        assert!(
            max_batch >= 2,
            "expected multi-entry batch, max seen was {max_batch}"
        );
    }

    #[test]
    fn intra_batch_duplicate_returns_first_entry_envelope() {
        let w = world();
        let spy = CountingStorage::new(std::time::Duration::from_millis(20));
        let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
        let log = ConcurrentActionLog::new(inner);

        // One distinct entry to hold the leader busy while duplicates queue up.
        let mut lead_rec = action(w.alice.key_id(), None, &[b"src/lead"]);
        lead_rec.client_time = 1;
        let lead_signed = signed(&lead_rec, &w.alice);

        // Identical signed payload submitted concurrently by 4 threads.
        let mut dup_rec = action(w.alice.key_id(), None, &[b"src/dup"]);
        dup_rec.client_time = 2;
        let dup_signed = signed(&dup_rec, &w.alice);
        let dup_id_hex = hex::encode(ALG.digest(&dup_signed.payload));

        let results: Vec<Result<ServerEnvelope, KernelError>> = std::thread::scope(|scope| {
            let log = &log;
            let w = &w;
            let lead = &lead_signed;
            let dup = &dup_signed;

            let lead_handle = scope
                .spawn(move || log.append(&lead.payload, &lead.signature, w.keys(), w.position()));
            // Let the leader enter append_batch so the duplicate threads land in
            // the same pending batch.
            std::thread::sleep(std::time::Duration::from_millis(5));
            let dup_handles: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(move || {
                        log.append(&dup.payload, &dup.signature, w.keys(), w.position())
                    })
                })
                .collect();

            lead_handle.join().unwrap().unwrap();
            dup_handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let mut accepted = Vec::new();
        let mut duplicates = Vec::new();
        for res in results {
            match res {
                Ok(env) => accepted.push(env),
                Err(KernelError::DuplicateEntry { entry_id, existing }) => {
                    assert_eq!(entry_id, dup_id_hex);
                    duplicates.push(*existing);
                }
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert_eq!(accepted.len(), 1, "exactly one duplicate must be accepted");
        assert_eq!(duplicates.len(), 3, "other three must be DuplicateEntry");
        for existing in &duplicates {
            assert_eq!(existing, &accepted[0]);
        }
        assert_eq!(log.len().unwrap(), 2);
    }

    #[test]
    fn failed_batch_returns_error_to_all_waiters_and_preserves_state() {
        let w = world();
        let mut spy = CountingStorage::new(std::time::Duration::from_millis(0));
        spy.fail_on_batch = Some(2);
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        spy.block_batch = Some(BatchBlock {
            batch: 1,
            started: started_tx,
            release: release_rx,
        });
        let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
        let log = ConcurrentActionLog::new(inner);

        // First entry succeeds and holds the leader busy so the next batch
        // coalesces multiple writers.
        let mut first_rec = action(w.alice.key_id(), None, &[b"src/0"]);
        first_rec.client_time = 1;
        let first_signed = signed(&first_rec, &w.alice);

        let batch_records: Vec<_> = (0..4)
            .map(|i| {
                let mut rec = action(w.alice.key_id(), None, &[b"src/fail"]);
                rec.client_time = 10 + i;
                signed(&rec, &w.alice)
            })
            .collect();

        let results: Vec<Result<ServerEnvelope, KernelError>> = std::thread::scope(|scope| {
            let log = &log;
            let w = &w;
            let first = &first_signed;
            let release_guard = ReleaseOnDrop(release_tx.clone());
            let lead = scope.spawn(move || {
                log.append(&first.payload, &first.signature, w.keys(), w.position())
            });
            started_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("first batch did not reach storage");
            let handles: Vec<_> = batch_records
                .iter()
                .map(|s| {
                    scope
                        .spawn(move || log.append(&s.payload, &s.signature, w.keys(), w.position()))
                })
                .collect();
            let start = std::time::Instant::now();
            loop {
                let pending = log.queue.lock().unwrap().pending.len();
                if pending == batch_records.len() {
                    break;
                }
                assert!(
                    start.elapsed() < std::time::Duration::from_secs(5),
                    "timed out waiting for coalesced writers: pending={pending}"
                );
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            drop(release_guard);
            lead.join().unwrap().unwrap();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        // Batch 2 failed with AppendRollbackUncertain; every entry in that
        // batch must get AppendRollbackUncertain and none of them may mutate
        // LogState.
        assert!(
            results
                .iter()
                .all(|r| matches!(r, Err(KernelError::AppendRollbackUncertain { .. }))),
            "expected every coalesced waiter to receive AppendRollbackUncertain, got {results:?}"
        );
        assert_eq!(log.len().unwrap(), 1);
    }

    #[test]
    fn concurrent_log_supports_delegation_identity_and_close_batch() {
        let w = world();
        let (repo_log, _) = repo();
        let concurrent = ConcurrentActionLog::new(repo_log);
        let agent = key();
        let del = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
        let del_env = concurrent
            .append(&del.payload, &del.signature, w.keys(), w.position())
            .unwrap();

        let act = signed(
            &action(agent.key_id(), Some(del_env.entry_id.clone()), &[b"src/a"]),
            &agent,
        );
        let act_env = concurrent
            .append(&act.payload, &act.signature, w.keys(), w.position())
            .unwrap();
        assert_eq!(act_env.index, 1);

        let log_key = key();
        let cp = concurrent.close_batch(&log_key).unwrap();
        let decoded = cp.decode_record().unwrap();
        assert_eq!(decoded.tree_size, 2);
        assert_eq!(decoded.root_hash, concurrent.root().unwrap());

        // Identity log through ConcurrentActionLog.
        let id_concurrent = ConcurrentActionLog::new(w.identity);
        let phone = key();
        let add = signed(&addition(b"alice", &phone), &w.alice);
        let env = id_concurrent
            .append(&add.payload, &add.signature, &KeyStateModel::new(), 0)
            .unwrap();
        assert_eq!(env.index, 1);
        assert_eq!(id_concurrent.len().unwrap(), 2);
    }
}
