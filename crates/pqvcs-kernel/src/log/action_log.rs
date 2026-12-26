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
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

mod concurrent;
mod concurrent_append;
#[doc(hidden)]
pub mod waiter;
pub use concurrent::ConcurrentActionLog;

use super::authorize::{
    authorize_decoded_delegation, authorize_decoded_direct_action, check_profile,
    decode_repo_entry, preverify_cached_delegated_action, record_type, verify_stored_delegation,
    DecodedRepoEntry, DelegationCache, IdentityChangeToApply, IdentityState, RecordType,
    VerifiedDelegation,
};
use super::{FileLogStorage, LogStorage, OpenReport, ServerEnvelope, StoredEntry};
use crate::clock::Clock;
use crate::crypto::{KeyId, Profile, PublicKey, Signature};
use crate::encoding::Canonical;
use crate::error::{DelegationError, KernelError};
use crate::hash::HashAlgorithm;
use crate::identity::{delegation_covers, KeyState, KeyStateModel, RecoveryPolicy};
use crate::merkle::MerkleTree;
use crate::record::SignedRecord;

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

/// A newly verified delegation `(entry_id, Arc<VerifiedDelegation>)` ready to
/// sync into [`ConcurrentActionLog`]'s read-mostly cache mirror.
type CachedDelegation = (Vec<u8>, Arc<VerifiedDelegation>);

/// An append-only, hash-linked log of signed entries (Requirement 9).
pub struct ActionLog<S: LogStorage> {
    log_id: Vec<u8>,
    storage: S,
    clock: Box<dyn Clock>,
    #[doc(hidden)]
    pub state: LogState,
}

/// Everything a log derives from its stored entries.
#[derive(Debug, Clone)]
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct LogState {
    profile: Profile,
    alg: HashAlgorithm,
    #[doc(hidden)]
    pub entry_ids: HashMap<Vec<u8>, u64>,
    merkle: MerkleTree,
    /// The hash of the last encoded envelope, or the zero hash when empty.
    prev_entry_hash: Vec<u8>,
    /// Present exactly for identity logs.
    #[doc(hidden)]
    pub identity: Option<IdentityState>,
    /// Bounded cache of verified delegations keyed by Entry_ID (repo logs).
    #[doc(hidden)]
    pub delegations: DelegationCache,
    /// `(entry_id, index)` of stored delegation entries (repo logs), recorded
    /// during replay and on commit without re-verifying signatures on open.
    delegation_indices: Vec<(Vec<u8>, u64)>,
}

impl LogState {
    fn new(kind: LogKind, profile: Profile, alg: HashAlgorithm) -> Self {
        let identity = match kind {
            LogKind::Repo => None,
            LogKind::Identity { policy } => Some(IdentityState::new(policy)),
        };
        Self {
            profile,
            alg,
            entry_ids: HashMap::new(),
            merkle: MerkleTree::new(alg),
            prev_entry_hash: alg.zero(),
            identity,
            delegations: DelegationCache::new(),
            delegation_indices: Vec::new(),
        }
    }

    /// Updates the state for an entry that is now in storage.
    fn record_accepted(
        &mut self,
        index: u64,
        entry_id: Vec<u8>,
        envelope: &[u8],
        change: Option<IdentityChangeToApply>,
    ) {
        let envelope_hash = self.alg.digest(envelope);
        self.record_accepted_with_hash(index, entry_id, envelope, envelope_hash, change);
    }

    /// Updates the state for an entry that is now in storage using a
    /// precomputed `envelope_hash = self.alg.digest(envelope)`.
    fn record_accepted_with_hash(
        &mut self,
        index: u64,
        entry_id: Vec<u8>,
        envelope: &[u8],
        envelope_hash: Vec<u8>,
        change: Option<IdentityChangeToApply>,
    ) {
        self.merkle.push(envelope);
        self.prev_entry_hash = envelope_hash;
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
        if kind == RecordType::Delegation {
            self.delegation_indices.push((entry_id.clone(), index));
        }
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

impl ActionLog<FileLogStorage> {
    /// Opens a file-backed log at `path` in a single disk, CRC32C, and decode
    /// pass, replaying every accepted entry before returning.
    ///
    /// Recovery and corruption behavior is identical to calling
    /// [`FileLogStorage::open`] followed by [`ActionLog::open`]: an
    /// unacknowledged tail is copied to a sidecar, synced, truncated, and
    /// reported in [`OpenReport`], while a damaged non-tail frame returns
    /// [`KernelError::Corrupt`] without modifying the log.
    pub fn open_file(
        path: impl AsRef<Path>,
        config: LogConfig,
        clock: Box<dyn Clock>,
    ) -> Result<(Self, OpenReport), KernelError> {
        let (storage, report, entries) = FileLogStorage::open_with_entries(path)?;
        let mut state = LogState::new(config.kind, config.profile, config.alg);
        let mut index = 0u64;
        for stored in entries {
            state.replay(index, &stored)?;
            index = index.checked_add(1).ok_or(KernelError::Corrupt { index })?;
        }
        if index != storage.len() {
            return Err(KernelError::Corrupt { index });
        }
        Ok((
            Self {
                log_id: config.log_id,
                storage,
                clock,
                state,
            },
            report,
        ))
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
        let mut state = LogState::new(config.kind, config.profile, config.alg);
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
        self.append_inner(payload, sig, keys, identity_position).0
    }

    /// Core append implementation that also returns any newly verified
    /// delegation entry `(entry_id, Arc<VerifiedDelegation>)` cached during
    /// this call (either from a newly persisted delegation or lazy verification
    /// of a replayed delegation), so [`ConcurrentActionLog`] can sync its
    /// read-mostly mirror.
    fn append_inner(
        &mut self,
        payload: &[u8],
        sig: &Signature,
        keys: &dyn KeyResolver,
        identity_position: u64,
    ) -> (
        Result<ServerEnvelope, KernelError>,
        Option<CachedDelegation>,
    ) {
        // 1. Record type and profile.
        let (kind, tag) = match record_type(self.state.identity.is_some(), payload) {
            Ok(v) => v,
            Err(e) => return (Err(e.into()), None),
        };
        if let Err(e) = check_profile(payload, tag, self.state.profile) {
            return (Err(e), None);
        }
        // 2. Duplicates.
        let entry_id = self.state.alg.digest(payload);
        if let Some(&existing) = self.state.entry_ids.get(&entry_id) {
            let err = match self.envelope(existing) {
                Ok(env) => KernelError::DuplicateEntry {
                    entry_id: hex::encode(&entry_id),
                    existing: Box::new(env),
                },
                Err(e) => e,
            };
            return (Err(err), None);
        }
        // 3. One server time for the checks and the envelope.
        let server_time = self.clock.now();
        let index = self.storage.len();
        // 4. Signer and authorization.
        let profile = self.state.profile;
        let mut replayed_cached: Option<CachedDelegation> = None;
        let mut pending_delegation: Option<Arc<VerifiedDelegation>> = None;
        let (identity_position, change) = match &self.state.identity {
            Some(state) => match state.check(kind, index, &entry_id, profile, payload, sig, true) {
                Ok(c) => (index, Some(c)),
                Err(e) => return (Err(e), None),
            },
            None => {
                let decoded = match decode_repo_entry(profile, payload) {
                    Ok(d) => d,
                    Err(e) => return (Err(e), None),
                };
                match decoded {
                    DecodedRepoEntry::Action { header, record } => match &record.delegation {
                        None => {
                            if let Err(e) = authorize_decoded_direct_action(
                                &header,
                                &record,
                                profile,
                                payload,
                                sig,
                                keys,
                                identity_position,
                            ) {
                                return (Err(e), None);
                            }
                        }
                        Some(delegation_id) => {
                            let del = match self.state.delegations.get(delegation_id) {
                                Some(cached) => cached,
                                None => {
                                    let Some(&i) = self.state.entry_ids.get(delegation_id) else {
                                        return (Err(DelegationError::Missing.into()), None);
                                    };
                                    let stored = match self.storage.get(i) {
                                        Ok(s) => s,
                                        Err(e) => return (Err(e), None),
                                    };
                                    let signed =
                                        SignedRecord::from_parts(stored.payload, stored.signature);
                                    let verified = match verify_stored_delegation(
                                        &signed,
                                        profile,
                                        keys,
                                        identity_position,
                                    ) {
                                        Ok(v) => v,
                                        Err(e) => return (Err(e), None),
                                    };
                                    self.state
                                        .delegations
                                        .insert(delegation_id.clone(), Arc::clone(&verified));
                                    replayed_cached =
                                        Some((delegation_id.clone(), Arc::clone(&verified)));
                                    verified
                                }
                            };
                            if let Err(e) = preverify_cached_delegated_action(
                                &header,
                                &record,
                                &del,
                                payload,
                                sig,
                                keys,
                                identity_position,
                            ) {
                                return (Err(e), replayed_cached);
                            }
                            if let Err(e) = delegation_covers(del.record(), &record, server_time) {
                                return (Err(e.into()), replayed_cached);
                            }
                        }
                    },
                    DecodedRepoEntry::Delegation { header, record } => {
                        match authorize_decoded_delegation(
                            &header,
                            record,
                            profile,
                            payload,
                            sig,
                            keys,
                            identity_position,
                        ) {
                            Ok(verified) => pending_delegation = Some(Arc::new(verified)),
                            Err(e) => return (Err(e), None),
                        }
                    }
                }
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
        let envelope_bytes = match envelope.encode() {
            Ok(b) => b,
            Err(e) => return (Err(e.into()), replayed_cached),
        };
        if let Err(e) = self.storage.append(&StoredEntry {
            envelope: envelope_bytes.clone(),
            payload: payload.to_vec(),
            signature: sig.clone(),
        }) {
            return (Err(e), replayed_cached);
        }
        self.state
            .record_accepted(index, entry_id.clone(), &envelope_bytes, change);
        let newly_cached = if let Some(del) = pending_delegation {
            self.state
                .delegation_indices
                .push((entry_id.clone(), index));
            self.state
                .delegations
                .insert(entry_id.clone(), Arc::clone(&del));
            Some((entry_id, del))
        } else {
            replayed_cached
        };
        (Ok(envelope), newly_cached)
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
