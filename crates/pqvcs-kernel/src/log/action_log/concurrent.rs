//! Thread-safe leader-follower group-commit wrapper around [`ActionLog`].

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::waiter::{
    notify_next_leader, CompletedAppend, DelegationLoadFlight, ExclusiveOutcome, ExclusiveWaiter,
    FollowerHandle, LeaderGuard, NextLeader, PendingAppend, QueueState, VerifiedAppend, Waiter,
    WaiterOutcome,
};
use super::{ActionLog, CachedDelegation, KeyResolver, LogState};
use crate::clock::Clock;
use crate::crypto::sign::ParsedVerifyKey;
use crate::crypto::{KeyPair, Profile, PublicKey, Signature};
use crate::encoding::Canonical;
use crate::error::{DelegationError, KernelError};
use crate::hash::HashAlgorithm;
use crate::identity::{delegation_covers, Approval};
use crate::log::authorize::{
    authorize_decoded_delegation, authorize_decoded_direct_action, check_profile,
    decode_repo_entry, preverify_cached_delegated_action, record_type, verify_stored_delegation,
    DecodedRepoEntry, DelegationCache, IdentityChangeToApply, IdentityState, IdentityUndo,
    PreverifiedIdentityEntry, VerifiedDelegation,
};
use crate::log::checkpoint::Checkpoint;
use crate::log::{LogStorage, ServerEnvelope, StoredEntry};
use crate::record::{SignedHeader, SignedRecord};

/// Default maximum number of pre-verified entries coalesced into one group-commit batch.
const DEFAULT_MAX_BATCH_SIZE: usize = 64;

/// Read-mostly mirror of pre-parsed verification keys for identity and approval
/// records, keyed by `SignedHeader`.
pub(super) type IdentitySignerMap = HashMap<SignedHeader, Arc<ParsedVerifyKey>>;

/// In-flight single-flight delegation loads keyed by delegation `Entry_ID`.
pub(super) type DelegationLoadMap = HashMap<Vec<u8>, Arc<DelegationLoadFlight>>;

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

enum BatchItemOutcome {
    AlreadyCommittedError(KernelError),
    IntraBatchDuplicate {
        entry_id: String,
        existing: Box<ServerEnvelope>,
    },
    Accepted {
        envelope: ServerEnvelope,
        envelope_bytes: Vec<u8>,
        envelope_hash: Vec<u8>,
        entry_id: Vec<u8>,
        verified_delegation: Option<Arc<VerifiedDelegation>>,
    },
}

/// Thread-safe leader-follower group-commit wrapper around [`ActionLog`].
///
/// For both [`LogKind::Repo`](super::LogKind::Repo) entries (direct actions,
/// delegation records, and delegated actions — including cold delegation cache
/// misses coordinated via per-`delegation_id` single-flight loading) and
/// [`LogKind::Identity`](super::LogKind::Identity) entries whose signer is
/// carried or present in the read-mostly signer mirror, record decoding,
/// profile checking, `entry_id` hashing, and signature verification run outside
/// the commit lock so multiple threads verify in parallel across CPU cores.
/// Waiting writers coalesce into one [`LogStorage::append_batch`] flush led by
/// one caller thread, with no background OS threads.
///
/// Uncached in-flight delegation misses and unknown-signer identity mirror
/// misses serialize cleanly with committed batches so they always observe an
/// exact durable prefix.
pub struct ConcurrentActionLog<S: LogStorage> {
    log_id: Vec<u8>,
    pub(super) is_identity: bool,
    pub(super) profile: Profile,
    pub(super) alg: HashAlgorithm,
    #[doc(hidden)]
    pub max_batch_size: usize,
    #[doc(hidden)]
    pub state: RwLock<LogState>,
    #[doc(hidden)]
    pub storage: Mutex<S>,
    #[doc(hidden)]
    pub clock: Mutex<Box<dyn Clock>>,
    pub(super) delegation_cache: RwLock<DelegationCache>,
    pub(super) delegation_loads: Mutex<DelegationLoadMap>,
    pub(super) identity_signers: RwLock<IdentitySignerMap>,
    #[doc(hidden)]
    pub queue: Mutex<QueueState>,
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
        let ActionLog {
            log_id,
            storage,
            clock,
            state,
        } = log;
        let is_identity = state.identity.is_some();
        let profile = state.profile;
        let alg = state.alg;
        let delegation_cache = RwLock::new(state.delegations.clone());
        let identity_signers = RwLock::new(
            state
                .identity
                .as_ref()
                .map_or_else(HashMap::new, IdentityState::parsed_signers),
        );
        Self {
            log_id,
            is_identity,
            profile,
            alg,
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
            state: RwLock::new(state),
            storage: Mutex::new(storage),
            clock: Mutex::new(clock),
            delegation_cache,
            delegation_loads: Mutex::new(HashMap::new()),
            identity_signers,
            queue: Mutex::new(QueueState::default()),
        }
    }

    /// Closes a batch over the current durable prefix, snapshotting from the
    /// durable read state without acquiring the storage lock and signing the
    /// checkpoint outside all locks so concurrent writers are not stalled.
    pub fn close_batch(&self, log_key: &KeyPair) -> Result<SignedRecord<Checkpoint>, KernelError> {
        if log_key.profile() != self.profile {
            return Err(KernelError::ProfileMismatch {
                expected: self.profile,
                found: log_key.profile().id().to_vec(),
            });
        }
        let checkpoint = {
            let state = self.read_state()?;
            let tree_size = state.merkle.len();
            let root_hash = state.merkle.root(tree_size)?;
            let time = self.clock_now()?;
            Checkpoint {
                log_id: self.log_id.clone(),
                tree_size,
                root_hash,
                time,
                log_key_id: log_key.key_id(),
            }
        };
        Ok(SignedRecord::sign(&checkpoint, log_key, self.profile)?)
    }

    /// Unwraps and returns the inner [`ActionLog`].
    pub fn into_inner(self) -> Result<ActionLog<S>, KernelError> {
        let state = self.state.into_inner().map_err(|_| lock_poisoned())?;
        let storage = self.storage.into_inner().map_err(|_| lock_poisoned())?;
        let clock = self.clock.into_inner().map_err(|_| lock_poisoned())?;
        Ok(ActionLog {
            log_id: self.log_id,
            storage,
            clock,
            state,
        })
    }

    /// The number of committed entries.
    pub fn len(&self) -> Result<u64, KernelError> {
        Ok(self.read_state()?.merkle.len())
    }

    /// Whether the log has no committed entries.
    pub fn is_empty(&self) -> Result<bool, KernelError> {
        Ok(self.read_state()?.merkle.len() == 0)
    }

    /// The stored entry at `index`.
    pub fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
        self.lock_storage()?.get(index)
    }

    /// The envelope of the entry at `index`.
    pub fn envelope(&self, index: u64) -> Result<ServerEnvelope, KernelError> {
        Ok(ServerEnvelope::decode(
            &self.lock_storage()?.get(index)?.envelope,
        )?)
    }

    /// The log index of the entry with this Entry_ID, if it is in the log.
    pub fn index_of(&self, entry_id: &[u8]) -> Result<Option<u64>, KernelError> {
        Ok(self.read_state()?.entry_ids.get(entry_id).copied())
    }

    /// The Merkle root over every committed entry.
    pub fn root(&self) -> Result<Vec<u8>, KernelError> {
        let state = self.read_state()?;
        Ok(state.merkle.root(state.merkle.len())?)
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

    pub(super) fn lock_queue(&self) -> Result<MutexGuard<'_, QueueState>, KernelError> {
        self.queue.lock().map_err(|_| lock_poisoned())
    }

    #[doc(hidden)]
    pub fn read_state(&self) -> Result<RwLockReadGuard<'_, LogState>, KernelError> {
        self.state.read().map_err(|_| lock_poisoned())
    }

    pub(super) fn write_state(&self) -> Result<RwLockWriteGuard<'_, LogState>, KernelError> {
        self.state.write().map_err(|_| lock_poisoned())
    }

    pub(super) fn lock_storage(&self) -> Result<MutexGuard<'_, S>, KernelError> {
        self.storage.lock().map_err(|_| lock_poisoned())
    }

    fn clock_now(&self) -> Result<u64, KernelError> {
        Ok(self.clock.lock().map_err(|_| lock_poisoned())?.now())
    }

    fn finish_leadership(
        &self,
        guard: &mut LeaderGuard<'_>,
        prefer_exclusive: bool,
    ) -> Result<NextLeader, KernelError> {
        let mut q = self.lock_queue()?;
        let next = q.select_next_leader(prefer_exclusive);
        guard.disarm();
        drop(q);
        Ok(next)
    }

    #[doc(hidden)]
    pub fn read_delegation_cache(
        &self,
    ) -> Result<RwLockReadGuard<'_, DelegationCache>, KernelError> {
        self.delegation_cache.read().map_err(|_| lock_poisoned())
    }

    pub(super) fn write_delegation_cache(
        &self,
    ) -> Result<RwLockWriteGuard<'_, DelegationCache>, KernelError> {
        self.delegation_cache.write().map_err(|_| lock_poisoned())
    }

    #[doc(hidden)]
    pub fn read_identity_signers(
        &self,
    ) -> Result<RwLockReadGuard<'_, IdentitySignerMap>, KernelError> {
        self.identity_signers.read().map_err(|_| lock_poisoned())
    }

    pub(super) fn write_identity_signers(
        &self,
    ) -> Result<RwLockWriteGuard<'_, IdentitySignerMap>, KernelError> {
        self.identity_signers.write().map_err(|_| lock_poisoned())
    }

    pub(super) fn lock_delegation_loads(
        &self,
    ) -> Result<MutexGuard<'_, DelegationLoadMap>, KernelError> {
        self.delegation_loads.lock().map_err(|_| lock_poisoned())
    }

    #[doc(hidden)]
    pub fn with_exclusive_log<R>(
        &self,
        f: impl FnOnce() -> Result<R, KernelError>,
    ) -> Result<R, KernelError> {
        let waiter = {
            let mut q = self.lock_queue()?;
            if q.poisoned {
                return Err(lock_poisoned());
            }
            if !q.leader_active && q.pending.is_empty() && q.exclusive_waiters.is_empty() {
                q.leader_active = true;
                None
            } else {
                let w = Arc::new(ExclusiveWaiter::new());
                q.exclusive_waiters.push_back(Arc::clone(&w));
                Some(w)
            }
        };

        if let Some(w) = waiter {
            match w.wait() {
                ExclusiveOutcome::Granted => {}
                ExclusiveOutcome::Poisoned => return Err(lock_poisoned()),
            }
        }

        let mut guard = LeaderGuard::new(&self.queue);
        let result = f();

        let next = self.finish_leadership(&mut guard, false)?;
        notify_next_leader(next);
        result
    }

    /// Runs a single sequential append while holding exclusive leadership from
    /// `self.queue`. Releases `state` before calling `storage.append` and
    /// publishes in-memory state updates only after `storage.append` returns
    /// `Ok(())`.
    pub(super) fn append_exclusive(
        &self,
        payload: &[u8],
        sig: &Signature,
        keys: &dyn KeyResolver,
        identity_position: u64,
    ) -> Result<ServerEnvelope, KernelError> {
        // 1. Record type and profile.
        let (kind, tag) = record_type(self.is_identity, payload)?;
        check_profile(payload, tag, self.profile)?;

        // 2. Duplicates and durable prefix metadata under a brief read lock.
        let entry_id = self.alg.digest(payload);
        let (existing_index, index, prev_entry_hash) = {
            let state = self.read_state()?;
            (
                state.entry_ids.get(&entry_id).copied(),
                state.merkle.len(),
                state.prev_entry_hash.clone(),
            )
        };
        if let Some(existing) = existing_index {
            let env = self.envelope(existing)?;
            return Err(KernelError::DuplicateEntry {
                entry_id: hex::encode(&entry_id),
                existing: Box::new(env),
            });
        }

        // 3. One server time for the checks and the envelope.
        let server_time = self.clock_now()?;

        // 4. Signer and authorization.
        let mut pending_delegation: Option<Arc<VerifiedDelegation>> = None;
        let (identity_position, change) = if self.is_identity {
            let change = {
                let state = self.read_state()?;
                let id_state = state
                    .identity
                    .as_ref()
                    .ok_or(KernelError::InvalidParams("missing identity state"))?;
                id_state.check(kind, index, &entry_id, self.profile, payload, sig, true)?
            };
            (index, Some(change))
        } else {
            let decoded = decode_repo_entry(self.profile, payload)?;
            match decoded {
                DecodedRepoEntry::Action { header, record } => match &record.delegation {
                    None => {
                        authorize_decoded_direct_action(
                            &header,
                            &record,
                            self.profile,
                            payload,
                            sig,
                            keys,
                            identity_position,
                        )?;
                    }
                    Some(delegation_id) => {
                        let cached = self.read_state()?.delegations.get(delegation_id);
                        let del = match cached {
                            Some(del) => del,
                            None => {
                                let i = self
                                    .read_state()?
                                    .entry_ids
                                    .get(delegation_id)
                                    .copied()
                                    .ok_or(DelegationError::Missing)?;
                                let stored = self.get(i)?;
                                let signed =
                                    SignedRecord::from_parts(stored.payload, stored.signature);
                                let verified = verify_stored_delegation(
                                    &signed,
                                    self.profile,
                                    keys,
                                    identity_position,
                                )?;
                                self.write_state()?
                                    .delegations
                                    .insert(delegation_id.clone(), Arc::clone(&verified));
                                self.write_delegation_cache()?
                                    .insert(delegation_id.clone(), Arc::clone(&verified));
                                verified
                            }
                        };
                        preverify_cached_delegated_action(
                            &header,
                            &record,
                            &del,
                            payload,
                            sig,
                            keys,
                            identity_position,
                        )?;
                        delegation_covers(del.record(), &record, server_time)?;
                    }
                },
                DecodedRepoEntry::Delegation { header, record } => {
                    let verified = authorize_decoded_delegation(
                        &header,
                        record,
                        self.profile,
                        payload,
                        sig,
                        keys,
                        identity_position,
                    )?;
                    pending_delegation = Some(Arc::new(verified));
                }
            }
            (identity_position, None)
        };

        // 5. Envelope, durable persistence (without holding `state`), then in-memory state.
        let envelope = ServerEnvelope {
            index,
            prev_entry_hash,
            entry_id: entry_id.clone(),
            sig_hash: self.alg.digest(sig.bytes()),
            server_time,
            identity_position,
            merge_record: None,
        };
        let envelope_bytes = envelope.encode()?;
        {
            let mut storage = self.lock_storage()?;
            storage.append(&StoredEntry {
                envelope: envelope_bytes.clone(),
                payload: payload.to_vec(),
                signature: sig.clone(),
            })?;
        }
        {
            let mut state = self.write_state()?;
            state.record_accepted(index, entry_id.clone(), &envelope_bytes, change);
            if let Some(ref del) = pending_delegation {
                state.delegation_indices.push((entry_id.clone(), index));
                state.delegations.insert(entry_id.clone(), Arc::clone(del));
            }
        }
        if let Some(del) = pending_delegation {
            self.write_delegation_cache()?.insert(entry_id, del);
        }
        Ok(envelope)
    }

    pub(super) fn submit_verified(
        &self,
        item: VerifiedAppend,
    ) -> Result<ServerEnvelope, KernelError> {
        let queued = {
            let mut q = self.lock_queue()?;
            if q.poisoned {
                return Err(lock_poisoned());
            }

            // Fast path: uncontended caller becomes leader immediately without
            // allocating a waiter or waking another thread.
            if !q.leader_active && q.pending.is_empty() && q.exclusive_waiters.is_empty() {
                q.leader_active = true;
                Err(item)
            } else {
                let w = Arc::new(Waiter::new());
                q.pending.push_back(PendingAppend {
                    waiter: Arc::clone(&w),
                    item,
                });
                Ok(w)
            }
        };

        let item = match queued {
            Ok(w) => return self.await_queued_append(w),
            Err(item) => item,
        };

        let mut guard = LeaderGuard::new(&self.queue);
        let completed = self.commit_batch(vec![(None, item)])?;

        let next = self.finish_leadership(&mut guard, true)?;
        notify_next_leader(next);

        completed.into_iter().next().map_or_else(
            || Err(KernelError::InvalidParams("missing leader commit result")),
            |(_, res)| res,
        )
    }

    fn await_queued_append(&self, my_waiter: Arc<Waiter>) -> Result<ServerEnvelope, KernelError> {
        match my_waiter.wait() {
            WaiterOutcome::Completed(res) => res,
            WaiterOutcome::Poisoned => Err(lock_poisoned()),
            WaiterOutcome::PromoteToLeader => {
                let mut guard = LeaderGuard::new(&self.queue);
                let batch = {
                    let mut q = self.lock_queue()?;
                    if q.poisoned {
                        return Err(lock_poisoned());
                    }
                    let count = q.pending.len().min(self.max_batch_size);
                    let mut batch = Vec::with_capacity(count);
                    for _ in 0..count {
                        if let Some(entry) = q.pending.pop_front() {
                            if Arc::ptr_eq(&entry.waiter, &my_waiter) {
                                batch.push((None, entry.item));
                            } else {
                                batch.push((Some(FollowerHandle::new(entry.waiter)), entry.item));
                            }
                        }
                    }
                    batch
                };

                let completed = self.commit_batch(batch)?;

                let mut my_result = None;
                for (follower, res) in completed {
                    match follower {
                        None => my_result = Some(res),
                        Some(handle) => handle.complete(res),
                    }
                }

                let next = self.finish_leadership(&mut guard, true)?;
                notify_next_leader(next);

                my_result.unwrap_or(Err(KernelError::InvalidParams(
                    "missing leader commit result",
                )))
            }
        }
    }

    fn commit_batch(
        &self,
        batch: Vec<(Option<FollowerHandle>, VerifiedAppend)>,
    ) -> Result<Vec<CompletedAppend>, KernelError> {
        let (mut next_index, mut prev_entry_hash, existing_dups) = {
            let state = self.read_state()?;
            let next_index = state.merkle.len();
            let prev_entry_hash = state.prev_entry_hash.clone();
            let mut existing_dups: Vec<Option<u64>> = Vec::with_capacity(batch.len());
            for (_, item) in &batch {
                existing_dups.push(state.entry_ids.get(&item.entry_id).copied());
            }
            (next_index, prev_entry_hash, existing_dups)
        };
        let mut batch_envelopes: HashMap<Vec<u8>, ServerEnvelope> =
            HashMap::with_capacity(batch.len());
        let mut to_persist: Vec<StoredEntry> = Vec::with_capacity(batch.len());
        let mut outcomes: Vec<(Option<FollowerHandle>, BatchItemOutcome)> =
            Vec::with_capacity(batch.len());
        let mut identity_undos: Vec<IdentityUndo> = Vec::new();
        let mut added_identity_keys: Vec<(SignedHeader, PublicKey)> = Vec::new();

        for ((id, item), existing_index) in batch.into_iter().zip(existing_dups) {
            if let Some(existing_index) = existing_index {
                let err = match self.envelope(existing_index) {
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

            let server_time = self.clock_now()?;
            if let Some((ref action, ref del)) = item.delegated_action
                && let Err(err) = delegation_covers(del.record(), action, server_time)
            {
                outcomes.push((id, BatchItemOutcome::AlreadyCommittedError(err.into())));
                continue;
            }

            let (envelope, envelope_bytes) = if let Some(entry) = item.identity_entry {
                let mut state = self.write_state()?;
                let Some(id_state) = state.identity.as_mut() else {
                    outcomes.push((
                        id,
                        BatchItemOutcome::AlreadyCommittedError(KernelError::InvalidParams(
                            "not an identity log",
                        )),
                    ));
                    continue;
                };
                let (tentative_change, added_key) = match entry {
                    PreverifiedIdentityEntry::Identity { record, signer } => {
                        if let Err(err) = id_state.authorize_identity(
                            next_index,
                            &item.entry_id,
                            &record,
                            &signer,
                        ) {
                            outcomes.push((id, BatchItemOutcome::AlreadyCommittedError(err)));
                            continue;
                        }
                        let added_key = record
                            .change
                            .public_key()
                            .map(|pk| (SignedHeader::for_key(pk), pk.clone()));
                        (IdentityChangeToApply::Record(record), added_key)
                    }
                    PreverifiedIdentityEntry::Approval { record, approver } => {
                        if let Err(err) =
                            id_state.authorize_approval(next_index, &record, &approver)
                        {
                            outcomes.push((id, BatchItemOutcome::AlreadyCommittedError(err)));
                            continue;
                        }
                        let approved = record.approved.clone();
                        (
                            IdentityChangeToApply::Approval(
                                approved,
                                Approval { approver, record },
                            ),
                            None,
                        )
                    }
                };
                let envelope = ServerEnvelope {
                    index: next_index,
                    prev_entry_hash: prev_entry_hash.clone(),
                    entry_id: item.entry_id.clone(),
                    sig_hash: item.sig_hash,
                    server_time,
                    identity_position: next_index,
                    merge_record: None,
                };
                let envelope_bytes = match envelope.encode() {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        outcomes.push((id, BatchItemOutcome::AlreadyCommittedError(e.into())));
                        continue;
                    }
                };
                let undo = id_state.apply_tentative(next_index, tentative_change);
                identity_undos.push(undo);
                if let Some(added) = added_key {
                    added_identity_keys.push(added);
                }
                (envelope, envelope_bytes)
            } else {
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
                        outcomes.push((id, BatchItemOutcome::AlreadyCommittedError(e.into())));
                        continue;
                    }
                };
                (envelope, envelope_bytes)
            };

            let envelope_hash = self.alg.digest(&envelope_bytes);
            prev_entry_hash = envelope_hash.clone();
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
                    envelope_hash,
                    entry_id: item.entry_id,
                    verified_delegation: item.verified_delegation,
                },
            ));
        }

        let persist_result = if to_persist.is_empty() {
            Ok(())
        } else {
            let mut storage = self.lock_storage()?;
            storage.append_batch(&to_persist)
        };

        let mut completed = Vec::with_capacity(outcomes.len());
        match persist_result {
            Ok(()) => {
                let mut newly_cached: Vec<CachedDelegation> = Vec::new();
                {
                    let mut state = self.write_state()?;
                    for (id, outcome) in outcomes {
                        let res = match outcome {
                            BatchItemOutcome::Accepted {
                                envelope,
                                envelope_bytes,
                                envelope_hash,
                                entry_id,
                                verified_delegation,
                            } => {
                                if let Some(del) = verified_delegation {
                                    state
                                        .delegation_indices
                                        .push((entry_id.clone(), envelope.index));
                                    state.delegations.insert(entry_id.clone(), Arc::clone(&del));
                                    newly_cached.push((entry_id.clone(), del));
                                }
                                state.record_accepted_with_hash(
                                    envelope.index,
                                    entry_id,
                                    &envelope_bytes,
                                    envelope_hash,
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
                if !newly_cached.is_empty() {
                    let mut cache = self.write_delegation_cache()?;
                    for (entry_id, del) in newly_cached {
                        cache.insert(entry_id, del);
                    }
                }
                if !added_identity_keys.is_empty() {
                    let mut signers = self.write_identity_signers()?;
                    for (header, pk) in added_identity_keys {
                        signers.insert(header, Arc::new(ParsedVerifyKey::from_public_key(&pk)));
                    }
                }
            }
            Err(storage_err) => {
                if !identity_undos.is_empty() {
                    let mut state = self.write_state()?;
                    if let Some(id_state) = state.identity.as_mut() {
                        for undo in identity_undos.into_iter().rev() {
                            id_state.rollback(undo);
                        }
                    }
                }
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
