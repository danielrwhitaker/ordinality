//! Sans-I/O identity pre-state replay for authority journal prefixes.
//!
//! The caller supplies exact journal payloads, exact identity projection
//! preimages, a native digest implementation and Key_ID derivation. Replay
//! counts identity entries, recomputes RFC 9162 native roots, applies the
//! identity/approval records in journal order, and authorizes actors only at
//! the requested prefix. Missing evidence is `Incomplete`, never success.
//!
//! [`DomainError`] has no positional payload in this crate. [`ReplayFailure`]
//! therefore pairs the broad canonical error with the existing [`RecordError`]
//! kind/offset and a logical journal or publication position; it is a wrapper,
//! not a parallel error enum.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::approval_v2::{self, ApprovalCarrier, ApprovalPin, ApprovalV2, Decision};
use crate::authority_event::{self, Body, EventType, ProjectionBody};
use crate::checkpoint_v2::{self, CheckpointKind, CheckpointPin, CheckpointV2};
use crate::identity_v2::{self, IdentityKind, IdentityPin, IdentityV2, Phase};
use crate::lineage_stop::{
    InstalledStop, LineageStatus as KeyStatus, LineageStops, StopEdgeId, StopLineage, StopRequest,
};
use crate::recovery_claim::{self, ClaimEdge, ClaimError, LineageInfo};
use crate::rootdigest_v2::{self, RootPurpose};
use pqvcs_server_error::error::{DomainError, StorageFailure};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::id::AuthorityDomainId;
use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind};
use pqvcs_server_foundation::wire::{Reader, WireError, WireErrorKind};

/// Purpose bit for repository landing.
pub const PURPOSE_LAND: u64 = 1;
/// Purpose bit for identity administration.
pub const PURPOSE_IDENTITY: u64 = 2;

mod native_digest;

pub use self::native_digest::NativeDigest;

pub use crate::recovery_authorization::{KeyIdDerivation, ReplayedRecoveryState};

/// Exact failure: canonical class, record variant/offset, and logical position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayFailure {
    /// Broad canonical core error.
    pub domain: DomainError,
    /// Exact existing record-error kind and byte/state offset.
    pub detail: RecordError,
    /// Journal sequence or publication position where the failure was found.
    pub position: u64,
}

impl ReplayFailure {
    fn new(kind: RecordErrorKind, offset: usize, position: u64) -> Self {
        let detail = RecordError::new(kind, offset);
        let domain = if kind == RecordErrorKind::Incomplete {
            DomainError::Storage(StorageFailure::NotFound)
        } else {
            DomainError::refused(detail.reason())
        };
        Self {
            domain,
            detail,
            position,
        }
    }

    fn wire(error: WireError, position: u64) -> Self {
        let kind = match error.kind {
            WireErrorKind::UnknownRecord => RecordErrorKind::UnknownRecord,
            WireErrorKind::NotEnabled => RecordErrorKind::NotEnabled,
            WireErrorKind::Truncated => RecordErrorKind::Truncated,
            WireErrorKind::TrailingBytes => RecordErrorKind::TrailingBytes,
            WireErrorKind::Malformed => RecordErrorKind::Malformed,
            WireErrorKind::InvalidValue => RecordErrorKind::InvalidValue,
            WireErrorKind::ScopeMismatch => RecordErrorKind::ScopeMismatch,
            WireErrorKind::MonotonicityViolation | WireErrorKind::NonAdjacentSeal => {
                RecordErrorKind::MonotonicityViolation
            }
        };
        Self::new(kind, error.offset, position)
    }
}

impl fmt::Display for ReplayFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at logical position {}", self.detail, self.position)
    }
}

impl std::error::Error for ReplayFailure {}

/// Fixed authority-domain and log pins for journal replay.
#[derive(Debug, Clone, Copy)]
pub struct ReplayConfig<'a> {
    /// Authority domain.
    pub domain: AuthorityDomainId,
    /// Authority journal log.
    pub journal_log: [u8; 16],
    /// Identity projection log.
    pub identity_log: [u8; 16],
    /// Enabled signature profiles.
    pub enabled: &'a ProfileSet,
    /// Optional exact rootdigest/v2 record authenticating genesis.
    pub genesis_rootdigest: Option<&'a [u8]>,
}

/// Exact evidence for one identity projection delta.
#[derive(Debug, Clone, Copy)]
pub struct IdentityDelta<'a> {
    /// Exact identity-tree leaf bytes (the projected envelope in the canonical store).
    pub leaf: Option<&'a [u8]>,
    /// Exact identity/v2 or approval/v2 subject payload.
    pub subject: Option<&'a [u8]>,
    /// Pin required when `subject` is an approval.
    pub approval_pin: Option<ApprovalPin<'a>>,
    /// Result of recovery authorization over this exact subject and pre-state.
    pub recovery_authorization: Option<&'a crate::recovery_authorization::RecoveryAuthorization>,
}

/// Evidence needed to authorize one non-generated accepted repo action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionEvidence {
    /// Delegator key when the actor exercises a delegation.
    pub delegator: Option<[u8; 48]>,
    /// Acceptance interval lower bound in milliseconds.
    pub lower_ms: u64,
    /// Acceptance interval upper bound in milliseconds.
    pub upper_ms: u64,
    /// Required purpose bits, normally [`PURPOSE_LAND`].
    pub purpose_mask: u64,
}

/// One exact journal payload plus evidence not embedded in that payload.
#[derive(Debug, Clone, Copy)]
pub struct JournalEventInput<'a> {
    /// Journal payload bytes, without frame or CRC.
    pub payload: &'a [u8],
    /// Projection delta for `IdentityCommitted`.
    pub identity_delta: Option<IdentityDelta<'a>>,
    /// Acceptance evidence for `RepoAccepted`.
    pub action: Option<ActionEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Lineage {
    account: [u8; 16],
    key: [u8; 48],
    generation: u64,
    status: KeyStatus,
    principal_kind: u64,
    purposes: u64,
    not_after_ms: u64,
    stop_generation: u64,
    signer_binding: Option<(Vec<u8>, Vec<[u8; 48]>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StopRequestRecord {
    issuer: [u8; 16],
    account: [u8; 16],
    target: [u8; 16],
    generation: u64,
    target_key: [u8; 48],
    position: u64,
    header_digest: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct IdentityState {
    lineages: BTreeMap<[u8; 16], Lineage>,
    by_key: BTreeMap<[u8; 48], [u8; 16]>,
    used_keys: BTreeSet<[u8; 48]>,
    #[doc(hidden)]
    pub approvals: Vec<ApprovalV2>,
    #[doc(hidden)]
    pub pending: BTreeMap<[u8; 16], (IdentityKind, Vec<u8>, [u8; 16])>,
    stops: LineageStops,
    stop_requests: BTreeMap<Vec<u8>, StopRequestRecord>,
    retired_stop_requests: BTreeSet<Vec<u8>>,
    recovery_counters: BTreeMap<[u8; 16], u64>,
    recovery_credentials: BTreeMap<[u8; 16], Vec<u8>>,
    notice_keys: BTreeMap<[u8; 16], Vec<u8>>,
}

impl IdentityState {
    fn key_state(&self, key: &[u8; 48]) -> Option<&Lineage> {
        self.by_key.get(key).and_then(|id| self.lineages.get(id))
    }

    fn install(&mut self, id: [u8; 16], lineage: Lineage) {
        if let Some(old) = self.lineages.get(&id) {
            self.by_key.remove(&old.key);
        }
        self.used_keys.insert(lineage.key);
        self.by_key.insert(lineage.key, id);
        self.lineages.insert(id, lineage);
    }

    fn authorize(
        &self,
        actor: &[u8; 48],
        evidence: &ActionEvidence,
        position: u64,
    ) -> Result<(), ReplayFailure> {
        if evidence.lower_ms > evidence.upper_ms {
            return fail(RecordErrorKind::InvalidValue, position);
        }
        self.authorize_one(actor, evidence, position)?;
        if let Some(delegator) = evidence.delegator.as_ref() {
            self.authorize_one(delegator, evidence, position)?;
        }
        Ok(())
    }

    fn authorize_one(
        &self,
        key: &[u8; 48],
        evidence: &ActionEvidence,
        position: u64,
    ) -> Result<(), ReplayFailure> {
        let lineage = self
            .key_state(key)
            .ok_or_else(|| ReplayFailure::new(RecordErrorKind::ScopeMismatch, 0, position))?;
        if lineage.status != KeyStatus::Active
            || evidence.upper_ms >= lineage.not_after_ms
            || self.stops.is_frozen(&lineage.account)
        {
            return fail(RecordErrorKind::InvalidValue, position);
        }
        if lineage.purposes & evidence.purpose_mask != evidence.purpose_mask {
            return fail(RecordErrorKind::ScopeMismatch, position);
        }
        Ok(())
    }
}

fn project_recovery_state(
    state: &IdentityState,
    owner: &[u8; 16],
    at_ms: u64,
) -> ReplayedRecoveryState {
    let mut lineages = BTreeMap::new();
    for (id, lineage) in &state.lineages {
        if lineage.account == *owner {
            lineages.insert(
                *id,
                LineageInfo {
                    current_key: lineage.key,
                    stop_gen: lineage.stop_generation,
                    expired: lineage.status == KeyStatus::Expired || at_ms >= lineage.not_after_ms,
                    removed: lineage.status == KeyStatus::Revoked,
                    activated: lineage.status != KeyStatus::Pending,
                },
            );
        }
    }
    let mut stop_edges = BTreeMap::new();
    for edge in state.stops.account_edges(owner) {
        stop_edges.insert(
            ClaimEdge {
                issuer: edge.edge.issuer,
                target: edge.edge.target,
            },
            edge.generation,
        );
    }
    ReplayedRecoveryState {
        counter: state.recovery_counters.get(owner).copied().unwrap_or(0),
        lineages,
        stop_edges,
        used_lineages: state.lineages.keys().copied().collect(),
        used_keys: state.used_keys.clone(),
        personal_credential: state.recovery_credentials.get(owner).cloned(),
        notice_key: state.notice_keys.get(owner).cloned(),
    }
}

fn fail<T>(kind: RecordErrorKind, position: u64) -> Result<T, ReplayFailure> {
    Err(ReplayFailure::new(kind, 0, position))
}

fn digest<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: &[u8],
    bytes: &[u8],
    position: u64,
) -> Result<Vec<u8>, ReplayFailure> {
    digester
        .digest(algorithm, bytes)
        .ok_or_else(|| ReplayFailure::new(RecordErrorKind::Incomplete, 0, position))
}

fn split_point(len: usize) -> Option<usize> {
    let mut split = 1usize;
    while split < len {
        let next = split.checked_mul(2)?;
        if next >= len {
            return Some(split);
        }
        split = next;
    }
    None
}

#[doc(hidden)]
pub fn merkle_root<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: &[u8],
    leaves: &[&[u8]],
    position: u64,
) -> Result<Vec<u8>, ReplayFailure> {
    match leaves.len() {
        0 => digest(digester, algorithm, b"", position),
        1 => {
            let leaf = leaves
                .first()
                .copied()
                .ok_or_else(|| ReplayFailure::new(RecordErrorKind::Malformed, 0, position))?;
            let mut input = Vec::with_capacity(leaf.len().saturating_add(1));
            input.push(0);
            input.extend_from_slice(leaf);
            digest(digester, algorithm, &input, position)
        }
        len => {
            let split = split_point(len)
                .ok_or_else(|| ReplayFailure::new(RecordErrorKind::Malformed, 0, position))?;
            let (left, right) = leaves.split_at(split);
            let left = merkle_root(digester, algorithm, left, position)?;
            let right = merkle_root(digester, algorithm, right, position)?;
            let mut input =
                Vec::with_capacity(left.len().saturating_add(right.len()).saturating_add(1));
            input.push(1);
            input.extend_from_slice(&left);
            input.extend_from_slice(&right);
            digest(digester, algorithm, &input, position)
        }
    }
}

#[derive(Default, Debug)]
#[doc(hidden)]
pub struct IdentityMerkleFrontier {
    slots: Vec<Option<Vec<u8>>>,
    scratch: Vec<u8>,
}

impl IdentityMerkleFrontier {
    #[doc(hidden)]
    pub fn push<D: NativeDigest + ?Sized>(
        &mut self,
        digester: &D,
        algorithm: &[u8],
        leaf: &[u8],
        position: u64,
    ) -> Result<(), ReplayFailure> {
        self.scratch.clear();
        self.scratch.push(0);
        self.scratch.extend_from_slice(leaf);
        let mut current = digest(digester, algorithm, &self.scratch, position)?;
        let mut level = 0usize;
        loop {
            match self.slots.get_mut(level) {
                Some(slot) => {
                    if let Some(left) = slot.take() {
                        self.scratch.clear();
                        self.scratch.push(1);
                        self.scratch.extend_from_slice(&left);
                        self.scratch.extend_from_slice(&current);
                        current = digest(digester, algorithm, &self.scratch, position)?;
                        level = level.checked_add(1).ok_or_else(|| {
                            ReplayFailure::new(RecordErrorKind::InvalidValue, 0, position)
                        })?;
                    } else {
                        *slot = Some(current);
                        return Ok(());
                    }
                }
                None => {
                    self.slots.push(Some(current));
                    return Ok(());
                }
            }
        }
    }

    #[doc(hidden)]
    pub fn root<D: NativeDigest + ?Sized>(
        &mut self,
        digester: &D,
        algorithm: &[u8],
        position: u64,
    ) -> Result<Vec<u8>, ReplayFailure> {
        let mut iter = self.slots.iter().flatten();
        let Some(first) = iter.next() else {
            return digest(digester, algorithm, b"", position);
        };
        let mut acc = first.clone();
        for left in iter {
            self.scratch.clear();
            self.scratch.push(1);
            self.scratch.extend_from_slice(left);
            self.scratch.extend_from_slice(&acc);
            acc = digest(digester, algorithm, &self.scratch, position)?;
        }
        Ok(acc)
    }
}

fn key_id<K: KeyIdDerivation + ?Sized>(
    keys: &K,
    typed: &(Vec<u8>, Vec<u8>),
    position: u64,
) -> Result<[u8; 48], ReplayFailure> {
    keys.key_id(&typed.0, &typed.1)
        .ok_or_else(|| ReplayFailure::new(RecordErrorKind::InvalidValue, 0, position))
}

// Keep the exact algorithm and ordered components only when canonical key
// derivation agrees with the replayed typed Key_ID. Synthetic/incomplete keys
// do not acquire a composite signer binding.
fn signer_binding(typed: &(Vec<u8>, Vec<u8>), key: [u8; 48]) -> Option<(Vec<u8>, Vec<[u8; 48]>)> {
    let (derived, components) =
        crate::certificate_lifecycle::typed_key_ids(&typed.0, &typed.1).ok()?;
    (derived == key).then(|| (typed.0.clone(), components))
}

fn next_generation(generation: u64, position: u64) -> Result<u64, ReplayFailure> {
    generation
        .checked_add(1)
        .ok_or_else(|| ReplayFailure::new(RecordErrorKind::InvalidValue, 0, position))
}

fn new_key<K: KeyIdDerivation + ?Sized>(
    tx: &IdentityV2,
    keys: &K,
    position: u64,
) -> Result<[u8; 48], ReplayFailure> {
    let typed = tx
        .new_typed_pk
        .as_ref()
        .ok_or_else(|| ReplayFailure::new(RecordErrorKind::InvalidValue, 0, position))?;
    key_id(keys, typed, position)
}

fn lineage_from_new<K: KeyIdDerivation + ?Sized>(
    tx: &IdentityV2,
    keys: &K,
    status: KeyStatus,
    generation: u64,
    position: u64,
) -> Result<Lineage, ReplayFailure> {
    let key = new_key(tx, keys, position)?;
    if key != tx.target_key_id {
        return fail(RecordErrorKind::ScopeMismatch, position);
    }
    Ok(Lineage {
        account: tx.account,
        key,
        generation,
        status,
        principal_kind: tx.principal_kind,
        purposes: tx.purposes,
        not_after_ms: tx.not_after_ms,
        stop_generation: 0,
        signer_binding: tx
            .new_typed_pk
            .as_ref()
            .and_then(|typed| signer_binding(typed, key)),
    })
}

fn current<'a>(
    state: &'a IdentityState,
    tx: &IdentityV2,
    position: u64,
) -> Result<&'a Lineage, ReplayFailure> {
    let lineage = state
        .lineages
        .get(&tx.lineage)
        .ok_or_else(|| ReplayFailure::new(RecordErrorKind::InvalidValue, 0, position))?;
    if lineage.key != tx.target_key_id || lineage.generation != tx.generation {
        return fail(RecordErrorKind::InvalidValue, position);
    }
    Ok(lineage)
}

fn set_status(
    state: &mut IdentityState,
    tx: &IdentityV2,
    status: KeyStatus,
    position: u64,
) -> Result<(), ReplayFailure> {
    let generation = next_generation(tx.generation, position)?;
    let lineage = state
        .lineages
        .get_mut(&tx.lineage)
        .ok_or_else(|| ReplayFailure::new(RecordErrorKind::InvalidValue, 0, position))?;
    lineage.status = status;
    lineage.generation = generation;
    Ok(())
}

fn require_approval(
    state: &IdentityState,
    tx: &IdentityV2,
    position: u64,
) -> Result<(), ReplayFailure> {
    let Some((kind, request, _proposer)) = state.pending.get(&tx.lineage) else {
        return fail(RecordErrorKind::InvalidValue, position);
    };
    if *kind != tx.kind || tx.request_id != *request {
        return fail(RecordErrorKind::ScopeMismatch, position);
    }
    let approved = state.approvals.iter().any(|approval| {
        approval.account == tx.account
            && approval.proposal.1 == *request
            && approval.generation == tx.generation
            && approval.decision == Decision::Approve
    });
    if !approved {
        return fail(RecordErrorKind::Incomplete, position);
    }
    Ok(())
}

fn stop_facts(id: [u8; 16], lineage: &Lineage) -> StopLineage {
    StopLineage {
        lineage: id,
        account: lineage.account,
        key: lineage.key,
        generation: lineage.generation,
        status: lineage.status,
        not_after_ms: lineage.not_after_ms,
    }
}

fn signer_lineage(
    state: &IdentityState,
    tx: &IdentityV2,
    position: u64,
) -> Result<([u8; 16], Lineage), ReplayFailure> {
    let mut signer: Option<([u8; 16], Lineage)> = None;
    for key in &tx.header.key_ids {
        if let Some(lineage) = state.key_state(key) {
            let id =
                state.by_key.get(&lineage.key).copied().ok_or_else(|| {
                    ReplayFailure::new(RecordErrorKind::ScopeMismatch, 0, position)
                })?;
            if let Some((old_id, _)) = &signer {
                if *old_id != id {
                    return fail(RecordErrorKind::ScopeMismatch, position);
                }
            } else {
                signer = Some((id, lineage.clone()));
            }
        }
    }
    signer.ok_or_else(|| ReplayFailure::new(RecordErrorKind::ScopeMismatch, 0, position))
}

fn require_active_identity_signer(
    state: &IdentityState,
    tx: &IdentityV2,
    at_ms: u64,
    position: u64,
) -> Result<([u8; 16], Lineage), ReplayFailure> {
    let signer = signer_lineage(state, tx, position)?;
    let (_, lineage) = &signer;
    if lineage.account != tx.account {
        return fail(RecordErrorKind::ScopeMismatch, position);
    }
    if lineage.status != KeyStatus::Active
        || at_ms >= lineage.not_after_ms
        || state.stops.is_frozen(&lineage.account)
    {
        return fail(RecordErrorKind::InvalidValue, position);
    }
    Ok(signer)
}

fn ensure_no_stop_displacement(tx: &IdentityV2, position: u64) -> Result<(), ReplayFailure> {
    if tx.new_typed_pk.is_some()
        || tx.principal_kind != 0
        || tx.purposes != 0
        || tx.not_after_ms != 0
        || !tx.recovery_new_pk.is_empty()
        || !tx.request_id.is_empty()
    {
        return fail(RecordErrorKind::InvalidValue, position);
    }
    Ok(())
}

fn install_stop(
    state: &mut IdentityState,
    request_record: &StopRequestRecord,
    payload_id: &[u8],
    position: u64,
) -> Result<(), ReplayFailure> {
    let target = state
        .lineages
        .get(&request_record.target)
        .cloned()
        .ok_or_else(|| ReplayFailure::new(RecordErrorKind::InvalidValue, 0, position))?;
    let issuer = state
        .lineages
        .get(&request_record.issuer)
        .cloned()
        .ok_or_else(|| ReplayFailure::new(RecordErrorKind::ScopeMismatch, 0, position))?;
    let request = StopRequest {
        issuer: stop_facts(request_record.issuer, &issuer),
        target: stop_facts(request_record.target, &target),
        expected_generation: request_record.generation,
        target_key: request_record.target_key,
        payload_id,
        at_ms: 0,
    };
    let active_lineages = state
        .lineages
        .values()
        .filter(|lineage| lineage.account == target.account && lineage.status == KeyStatus::Active)
        .count();
    let plan = state
        .stops
        .plan_install(&request, active_lineages)
        .map_err(|error| {
            let kind = match error {
                crate::lineage_stop::StopError::CrossAccount { .. }
                | crate::lineage_stop::StopError::StaleKey { .. } => RecordErrorKind::ScopeMismatch,
                _ => RecordErrorKind::InvalidValue,
            };
            ReplayFailure::new(kind, 0, position)
        })?;

    if !plan.duplicate {
        let stopped_key = target.key;
        state
            .pending
            .retain(|_, (_, _, proposer)| *proposer != request_record.target);
        state
            .approvals
            .retain(|approval| approval.approver != stopped_key);
        if let Some(lineage) = state.lineages.get_mut(&request_record.target) {
            lineage.status = KeyStatus::Suspended;
            lineage.generation = plan.installed_generation;
            lineage.stop_generation = plan.installed_generation;
        }
    }
    state.stops.apply(&plan);
    Ok(())
}

fn remember_stop_request(
    state: &mut IdentityState,
    tx: &IdentityV2,
    subject_id: &[u8],
    event_header: &[u8],
    position: u64,
) -> Result<(), ReplayFailure> {
    ensure_no_stop_displacement(tx, position)?;
    let (issuer, _) = signer_lineage(state, tx, position)?;
    state
        .stop_requests
        .entry(subject_id.to_vec())
        .or_insert(StopRequestRecord {
            issuer,
            account: tx.account,
            target: tx.lineage,
            generation: tx.generation,
            target_key: tx.target_key_id,
            position,
            header_digest: event_header.to_vec(),
        });
    Ok(())
}

fn apply_stop_disposition(
    state: &mut IdentityState,
    disposition: &authority_event::StopDisposition,
    journal_log: [u8; 16],
    hash_algorithm: &[u8],
    position: u64,
) -> Result<(), ReplayFailure> {
    if disposition.journal != journal_log {
        return fail(RecordErrorKind::ScopeMismatch, position);
    }
    if disposition.outcome != 1 {
        // Outcomes 2 and 3 require the exact causal supersession/disqualification
        // proof carried by the intake evidence chain. Until that proof surface is
        // replayed, they cannot retire a ticket or mutate power here.
        return fail(RecordErrorKind::Incomplete, position);
    }
    let payload_id = disposition.stop_payload.1.as_slice();
    if disposition.stop_payload.0 != hash_algorithm {
        return fail(RecordErrorKind::ScopeMismatch, position);
    }
    let record = state
        .stop_requests
        .get(payload_id)
        .cloned()
        .ok_or_else(|| {
            let kind = if state.retired_stop_requests.contains(payload_id) {
                RecordErrorKind::InvalidValue
            } else {
                RecordErrorKind::Incomplete
            };
            ReplayFailure::new(kind, 0, position)
        })?;
    if disposition.account != record.account
        || disposition.lineage != record.target
        || disposition.expected != record.generation
        || disposition.cause_seq != record.position
    {
        return fail(RecordErrorKind::InvalidValue, position);
    }
    if disposition.cause_header.0 != hash_algorithm
        || disposition.cause_header.1 != record.header_digest
    {
        return fail(RecordErrorKind::ScopeMismatch, position);
    }
    install_stop(state, &record, payload_id, position)
}

fn consume_restored_stop(state: &mut IdentityState, tx: &IdentityV2) {
    state
        .stops
        .consume_inbound_through(&tx.lineage, tx.generation);
    if state.stops.inbound(&tx.lineage).is_none()
        && let Some(lineage) = state.lineages.get_mut(&tx.lineage)
    {
        lineage.stop_generation = 0;
    }
}

fn recovery_claim_failure(error: ClaimError, position: u64) -> ReplayFailure {
    let kind = match error {
        ClaimError::CounterMismatch { .. } | ClaimError::CounterOverflow => {
            RecordErrorKind::MonotonicityViolation
        }
        ClaimError::UnknownLineage
        | ClaimError::StaleKey
        | ClaimError::StaleStopGeneration
        | ClaimError::RestoreExpired
        | ClaimError::RestorePending
        | ClaimError::ReplacementLineageUsed
        | ClaimError::ReplacementOnRemovedLineage
        | ClaimError::ClearStale { .. }
        | ClaimError::ClearUnknownEdge
        | ClaimError::ClearIncomplete { .. }
        | ClaimError::ClearForeign { .. } => RecordErrorKind::InvalidValue,
    };
    ReplayFailure::new(kind, 0, position)
}

fn replacement_typed(bytes: &[u8], position: u64) -> Result<(Vec<u8>, Vec<u8>), ReplayFailure> {
    let invalid = || ReplayFailure::new(RecordErrorKind::InvalidValue, 0, position);
    let mut reader = Reader::new(bytes);
    let algorithm = reader.b("replacement.typedPK.alg").map_err(|_| invalid())?;
    let public = reader
        .b("replacement.typedPK.public")
        .map_err(|_| invalid())?;
    if algorithm.is_empty() || public.is_empty() {
        return Err(invalid());
    }
    let typed = (algorithm.to_vec(), public.to_vec());
    reader.finish().map_err(|_| invalid())?;
    Ok(typed)
}

fn cancel_recovery_requests(
    state: &mut IdentityState,
    affected: &BTreeSet<[u8; 16]>,
    affected_keys: &BTreeSet<[u8; 48]>,
) {
    let stale_subjects: Vec<[u8; 16]> = state
        .pending
        .iter()
        .filter_map(|(subject, (_, _, proposer))| {
            (affected.contains(subject) || affected.contains(proposer)).then_some(*subject)
        })
        .collect();
    let mut canceled_requests = BTreeSet::new();
    for subject in stale_subjects {
        if let Some((_, request, _)) = state.pending.remove(&subject) {
            canceled_requests.insert(request);
        }
    }
    state.approvals.retain(|approval| {
        !affected_keys.contains(&approval.approver)
            && !canceled_requests.contains(&approval.proposal.1)
    });
}

/// Applies a kind-8 recovery transition after validating its complete effect.
///
/// Validation deliberately finishes before the first mutation: the replayed
/// counter, rows, replacement freshness, exact stop-edge clears and generation
/// increments are all decided up front. Only then are revocations/restorations,
/// the replacement, edge burns, stale-request cancellation, counter consumption
/// and freeze recomputation installed as one logical transition.
#[doc(hidden)]
pub fn apply_recovery<K: KeyIdDerivation + ?Sized>(
    state: &mut IdentityState,
    tx: &IdentityV2,
    keys: &K,
    at_ms: u64,
    position: u64,
) -> Result<(), ReplayFailure> {
    let suffix = tx
        .recovery
        .as_ref()
        .ok_or_else(|| ReplayFailure::new(RecordErrorKind::InvalidValue, 0, position))?;
    let owner = suffix.credential_owner;
    if owner != tx.account {
        return fail(RecordErrorKind::ScopeMismatch, position);
    }
    for row in &suffix.rows {
        if let Some(lineage) = state.lineages.get(&row.lineage)
            && lineage.account != owner
        {
            return fail(RecordErrorKind::ScopeMismatch, position);
        }
    }

    let projection = project_recovery_state(state, &owner, at_ms);
    let plan = recovery_claim::plan_redeem(&projection.as_installed(), suffix)
        .map_err(|error| recovery_claim_failure(error, position))?;

    let mut next_generations = BTreeMap::new();
    for row in &suffix.rows {
        let lineage = state
            .lineages
            .get(&row.lineage)
            .ok_or_else(|| ReplayFailure::new(RecordErrorKind::InvalidValue, 0, position))?;
        next_generations.insert(row.lineage, next_generation(lineage.generation, position)?);
    }

    let replacement = if let Some(replacement) = suffix.replacement.as_ref() {
        let typed = replacement_typed(&replacement.typed_pk, position)?;
        let key = key_id(keys, &typed, position)?;
        if state.used_keys.contains(&key)
            || replacement.not_before_ms > at_ms
            || at_ms >= replacement.not_after_ms
        {
            return fail(RecordErrorKind::InvalidValue, position);
        }
        Some((replacement.clone(), key, signer_binding(&typed, key)))
    } else {
        None
    };

    let mut edges_to_clear = Vec::new();
    for edge in &plan.edges_to_delete {
        let generation = projection
            .stop_edges
            .get(edge)
            .copied()
            .ok_or_else(|| ReplayFailure::new(RecordErrorKind::InvalidValue, 0, position))?;
        edges_to_clear.push((*edge, generation));
    }

    let mut affected = BTreeSet::new();
    affected.extend(plan.revoked_lineages.iter().copied());
    affected.extend(plan.restored_lineages.iter().copied());
    let affected_keys: BTreeSet<[u8; 48]> = affected
        .iter()
        .filter_map(|id| state.lineages.get(id).map(|lineage| lineage.key))
        .collect();
    let stale_stop_requests: Vec<Vec<u8>> = state
        .stop_requests
        .iter()
        .filter_map(|(subject, request)| {
            (affected.contains(&request.issuer) || affected.contains(&request.target))
                .then_some(subject.clone())
        })
        .collect();

    state.recovery_counters.insert(owner, plan.new_counter);
    for (edge, generation) in edges_to_clear {
        let _ = state.stops.remove_for_recovery(
            &StopEdgeId {
                issuer: edge.issuer,
                target: edge.target,
            },
            generation,
        );
    }
    for id in &plan.revoked_lineages {
        if let (Some(lineage), Some(generation)) = (
            state.lineages.get_mut(id),
            next_generations.get(id).copied(),
        ) {
            lineage.status = KeyStatus::Revoked;
            lineage.generation = generation;
            lineage.stop_generation = 0;
        }
    }
    for id in &plan.restored_lineages {
        if let (Some(lineage), Some(generation)) = (
            state.lineages.get_mut(id),
            next_generations.get(id).copied(),
        ) {
            lineage.status = KeyStatus::Active;
            lineage.generation = generation;
            lineage.stop_generation = 0;
        }
    }
    if let Some((replacement, key, signer_binding)) = replacement {
        state.install(
            replacement.fresh_lineage,
            Lineage {
                account: owner,
                key,
                generation: 1,
                status: KeyStatus::Active,
                principal_kind: replacement.principal,
                purposes: replacement.purpose_mask,
                not_after_ms: replacement.not_after_ms,
                stop_generation: 0,
                signer_binding,
            },
        );
    }
    cancel_recovery_requests(state, &affected, &affected_keys);
    for subject in stale_stop_requests {
        state.stop_requests.remove(&subject);
        state.retired_stop_requests.insert(subject);
    }
    if !tx.recovery_new_pk.is_empty() {
        state
            .recovery_credentials
            .insert(owner, tx.recovery_new_pk.clone());
    }
    if !suffix.next_notice_pk.is_empty() {
        state
            .notice_keys
            .insert(owner, suffix.next_notice_pk.clone());
    }
    let safe_active = state.lineages.values().any(|lineage| {
        lineage.account == owner
            && lineage.status == KeyStatus::Active
            && at_ms < lineage.not_after_ms
    });
    let _ = state.stops.recompute_after_recovery(owner, safe_active);
    Ok(())
}

// Task 2.2 derives the ordering/state facts needed by the append/verify
// predicate. Task 2.14 adds the stop-only edge/freeze transition here, and
// task 2.19 applies already authorized kind-8 recovery transitions atomically.
// The reducer still binds exact lineage/key/generation and never invents a
// missing key.
fn apply_identity<K: KeyIdDerivation + ?Sized>(
    state: &mut IdentityState,
    tx: &IdentityV2,
    subject_id: &[u8],
    keys: &K,
    at_ms: u64,
    event_header: &[u8],
    position: u64,
) -> Result<(), ReplayFailure> {
    match (tx.kind, tx.phase) {
        (IdentityKind::Enroll, Phase::Apply) => {
            if tx.generation != 0 || state.lineages.contains_key(&tx.lineage) {
                return fail(RecordErrorKind::InvalidValue, position);
            }
            let lineage = lineage_from_new(tx, keys, KeyStatus::Active, 1, position)?;
            state.install(tx.lineage, lineage);
        }
        (IdentityKind::Add, Phase::Propose) => {
            let (proposer, _) = require_active_identity_signer(state, tx, at_ms, position)?;
            if tx.generation != 0 || state.lineages.contains_key(&tx.lineage) {
                return fail(RecordErrorKind::InvalidValue, position);
            }
            let lineage = lineage_from_new(tx, keys, KeyStatus::Pending, 0, position)?;
            state.install(tx.lineage, lineage);
            state.pending.insert(
                tx.lineage,
                (IdentityKind::Add, subject_id.to_vec(), proposer),
            );
        }
        (IdentityKind::Add, Phase::Apply) => {
            require_active_identity_signer(state, tx, at_ms, position)?;
            let prior = current(state, tx, position)?;
            if prior.status != KeyStatus::Pending {
                return fail(RecordErrorKind::InvalidValue, position);
            }
            require_approval(state, tx, position)?;
            state.pending.remove(&tx.lineage);
            let lineage = lineage_from_new(tx, keys, KeyStatus::Active, 1, position)?;
            state.install(tx.lineage, lineage);
        }
        (IdentityKind::Rotate, Phase::Apply) => {
            let (signer_id, _) = require_active_identity_signer(state, tx, at_ms, position)?;
            if signer_id != tx.lineage {
                return fail(RecordErrorKind::ScopeMismatch, position);
            }
            let prior = current(state, tx, position)?.clone();
            if prior.status != KeyStatus::Active || prior.purposes != tx.purposes {
                return fail(RecordErrorKind::ScopeMismatch, position);
            }
            let key = new_key(tx, keys, position)?;
            let generation = next_generation(prior.generation, position)?;
            state.install(
                tx.lineage,
                Lineage {
                    account: prior.account,
                    key,
                    generation,
                    status: KeyStatus::Active,
                    principal_kind: tx.principal_kind,
                    purposes: tx.purposes,
                    not_after_ms: tx.not_after_ms,
                    stop_generation: prior.stop_generation,
                    signer_binding: tx
                        .new_typed_pk
                        .as_ref()
                        .and_then(|typed| signer_binding(typed, key)),
                },
            );
        }
        (IdentityKind::Suspend, Phase::Apply) => {
            remember_stop_request(state, tx, subject_id, event_header, position)?;
        }
        (IdentityKind::Expire, Phase::Apply) => {
            require_active_identity_signer(state, tx, at_ms, position)?;
            current(state, tx, position)?;
            set_status(state, tx, KeyStatus::Expired, position)?;
        }
        (kind @ (IdentityKind::Restore | IdentityKind::Revoke), Phase::Apply) => {
            require_active_identity_signer(state, tx, at_ms, position)?;
            current(state, tx, position)?;
            require_approval(state, tx, position)?;
            state.pending.remove(&tx.lineage);
            if kind == IdentityKind::Restore {
                consume_restored_stop(state, tx);
            }
            set_status(
                state,
                tx,
                if kind == IdentityKind::Restore {
                    KeyStatus::Active
                } else {
                    KeyStatus::Revoked
                },
                position,
            )?;
        }
        (kind @ (IdentityKind::Restore | IdentityKind::Revoke), Phase::Propose) => {
            let (proposer, _) = require_active_identity_signer(state, tx, at_ms, position)?;
            current(state, tx, position)?;
            state
                .pending
                .insert(tx.lineage, (kind, subject_id.to_vec(), proposer));
            if kind == IdentityKind::Revoke
                && let Some(lineage) = state.lineages.get_mut(&tx.lineage)
                && lineage.status == KeyStatus::Active
            {
                lineage.status = KeyStatus::Suspended;
            }
        }
        (IdentityKind::Add | IdentityKind::Restore | IdentityKind::Revoke, Phase::Withdraw) => {
            require_active_identity_signer(state, tx, at_ms, position)?;
            current(state, tx, position)?;
            state.pending.remove(&tx.lineage);
        }
        (IdentityKind::Recover, Phase::Apply) => {
            apply_recovery(state, tx, keys, at_ms, position)?;
        }
        _ => return fail(RecordErrorKind::InvalidValue, position),
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_subject<K: KeyIdDerivation + ?Sized>(
    state: &mut IdentityState,
    subject: &[u8],
    subject_id: &[u8],
    delta: &IdentityDelta<'_>,
    config: &ReplayConfig<'_>,
    keys: &K,
    at_ms: u64,
    event_header: &[u8],
    prior_header_hash: &[u8],
    position: u64,
) -> Result<(), ReplayFailure> {
    if subject.starts_with(identity_v2::TAG) {
        let pin = IdentityPin {
            domain: config.domain.to_array(),
            identity_log: config.identity_log,
            expected_generation: None,
        };
        let tx = identity_v2::decode(subject, config.enabled, &pin)
            .map_err(|error| ReplayFailure::wire(error, position))?;
        if tx.kind == IdentityKind::Recover && tx.phase == Phase::Apply {
            let suffix = tx
                .recovery
                .as_ref()
                .ok_or_else(|| ReplayFailure::new(RecordErrorKind::InvalidValue, 0, position))?;
            let authorization = delta
                .recovery_authorization
                .ok_or_else(|| ReplayFailure::new(RecordErrorKind::Incomplete, 0, position))?;
            if !authorization.matches_replay(
                subject,
                &suffix.credential_owner,
                config.domain.to_array(),
                config.journal_log,
                config.identity_log,
                tx.epoch,
                prior_header_hash,
                &suffix.current_recovery_policy,
                at_ms,
                &project_recovery_state(state, &suffix.credential_owner, at_ms),
            ) {
                return fail(RecordErrorKind::ScopeMismatch, position);
            }
        }
        apply_identity(state, &tx, subject_id, keys, at_ms, event_header, position)
    } else if subject.starts_with(approval_v2::TAG) {
        let pin = delta
            .approval_pin
            .as_ref()
            .ok_or_else(|| ReplayFailure::new(RecordErrorKind::Incomplete, 0, position))?;
        let approval =
            approval_v2::decode(subject, ApprovalCarrier::IdentityLog, config.enabled, pin)
                .map_err(|error| ReplayFailure::wire(error, position))?;
        let approver = state
            .key_state(&approval.approver)
            .ok_or_else(|| ReplayFailure::new(RecordErrorKind::ScopeMismatch, 0, position))?;
        if approver.status != KeyStatus::Active
            || at_ms >= approver.not_after_ms
            || state.stops.is_frozen(&approver.account)
        {
            return fail(RecordErrorKind::InvalidValue, position);
        }
        state.approvals.push(approval);
        Ok(())
    } else {
        fail(RecordErrorKind::UnknownRecord, position)
    }
}

fn projection(body: &Body) -> Option<&ProjectionBody> {
    match body {
        Body::Projection(pb) => Some(pb),
        Body::Policy(authority_event::PolicyBody::Repo(pb)) => Some(pb),
        _ => None,
    }
}

fn check_prestate(
    pb: &ProjectionBody,
    config: &ReplayConfig<'_>,
    size: u64,
    root: &[u8],
    position: u64,
) -> Result<(), ReplayFailure> {
    if pb.journal_log != config.journal_log || pb.identity_root != root {
        return fail(RecordErrorKind::ScopeMismatch, position);
    }
    if pb.identity_size != size {
        return fail(RecordErrorKind::MonotonicityViolation, position);
    }
    Ok(())
}

fn header_prefix(
    payload: &[u8],
    digest_width: usize,
    position: u64,
) -> Result<&[u8], ReplayFailure> {
    let len = 65usize
        .checked_add(digest_width)
        .ok_or_else(|| ReplayFailure::new(RecordErrorKind::Malformed, 0, position))?;
    payload
        .get(..len)
        .ok_or_else(|| ReplayFailure::new(RecordErrorKind::Malformed, 0, position))
}

/// Independently recomputed facts for one journal cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutWitness {
    /// Journal cut size.
    pub cut_size: u64,
    /// Native hash algorithm.
    pub hash_algorithm: Vec<u8>,
    /// Recomputed journal root.
    pub journal_root: Vec<u8>,
    /// Identity entry count `p` at the cut.
    pub identity_size: u64,
    /// Recomputed identity root at the cut.
    pub identity_root: Vec<u8>,
}

/// Roster facts for one key at an exact replayed pre-state.
///
/// The facts are projected, never supplied by the candidate: they include the
/// account, principal kind, generation, purpose bits and expiry exactly as
/// replayed. `active` is false for pending, suspended, expired and revoked
/// lineages alike; callers that need the distinction must inspect the exact
/// identity transaction history rather than infer it here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayedKey {
    /// Account that owns the lineage.
    pub account: [u8; 16],
    /// Current Key_ID.
    pub key: [u8; 48],
    /// Current lineage generation.
    pub generation: u64,
    /// Principal kind: 1 human, 2 service, 3 artifact signer.
    pub principal_kind: u64,
    /// Purpose bitset.
    pub purposes: u64,
    /// Exclusive expiry time in milliseconds.
    pub not_after_ms: u64,
    /// Whether the lineage is active at this pre-state.
    pub active: bool,
}

/// Read-only facts for one replayed lineage at an exact pre-state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayedLineage {
    /// Immutable lineage identifier.
    pub lineage: [u8; 16],
    /// Owning account.
    pub account: [u8; 16],
    /// Current successor Key_ID.
    pub key: [u8; 48],
    /// Current lineage generation.
    pub generation: u64,
    /// Lifecycle state.
    pub status: crate::lineage_stop::LineageStatus,
    /// Installed inbound stop generation, or zero when no inbound stop is live.
    pub stop_generation: u64,
    /// Signed purpose bits.
    pub purposes: u64,
    /// Exclusive expiry in milliseconds.
    pub not_after_ms: u64,
    /// Whether the account freeze latch is set.
    pub account_frozen: bool,
}

/// Exact replayed journal pre-state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prestate {
    /// Journal prefix size.
    pub journal_size: u64,
    /// Native hash algorithm.
    pub hash_algorithm: Vec<u8>,
    /// Recomputed journal root.
    pub journal_root: Vec<u8>,
    /// Identity projection size `p`.
    pub identity_size: u64,
    /// Recomputed native identity root.
    pub identity_root: Vec<u8>,
    #[doc(hidden)]
    pub identity: IdentityState,
}

impl Prestate {
    /// Returns the checkpoint witness for this cut.
    pub fn cut_witness(&self) -> CutWitness {
        CutWitness {
            cut_size: self.journal_size,
            hash_algorithm: self.hash_algorithm.clone(),
            journal_root: self.journal_root.clone(),
            identity_size: self.identity_size,
            identity_root: self.identity_root.clone(),
        }
    }

    /// Returns replayed roster facts for `key`, if the key is enrolled at
    /// this exact prefix. Pending and stopped keys are returned with
    /// `active == false`; an unknown key returns `None`.
    pub fn replayed_key(&self, key: &[u8; 48]) -> Option<ReplayedKey> {
        self.identity.key_state(key).map(|lineage| ReplayedKey {
            account: lineage.account,
            key: lineage.key,
            generation: lineage.generation,
            principal_kind: lineage.principal_kind,
            purposes: lineage.purposes,
            not_after_ms: lineage.not_after_ms,
            active: lineage.status == KeyStatus::Active,
        })
    }

    /// Resolves an exact authenticated composite header to an enrolled typed
    /// key. Algorithm and component order must both match; ambiguous bindings
    /// fail closed. Retired keys are absent from the current lineage map.
    pub fn replayed_signer_key(
        &self,
        header: &crate::http_request::SignedHeader,
    ) -> Option<[u8; 48]> {
        if !crate::http_request::valid_signed_header_shape(header) {
            return None;
        }
        if header.profile == pqvcs_server_foundation::config::Profile::Strict {
            return header.key_ids.first().copied();
        }
        let mut matches = self.identity.lineages.values().filter(|lineage| {
            lineage
                .signer_binding
                .as_ref()
                .is_some_and(|(algorithm, components)| {
                    algorithm == header.algorithm.id() && components == &header.key_ids
                })
        });
        let key = matches.next()?.key;
        matches.next().is_none().then_some(key)
    }

    /// Authorizes actor and optional delegator at this exact prefix.
    pub fn authorize_action(
        &self,
        actor: &[u8; 48],
        evidence: &ActionEvidence,
    ) -> Result<(), ReplayFailure> {
        self.identity.authorize(actor, evidence, self.journal_size)
    }

    /// Returns replayed facts for `lineage`, including stop/freeze state.
    pub fn replayed_lineage(&self, lineage: &[u8; 16]) -> Option<ReplayedLineage> {
        self.identity
            .lineages
            .get(lineage)
            .map(|facts| ReplayedLineage {
                lineage: *lineage,
                account: facts.account,
                key: facts.key,
                generation: facts.generation,
                status: facts.status,
                stop_generation: facts.stop_generation,
                purposes: facts.purposes,
                not_after_ms: facts.not_after_ms,
                account_frozen: self.identity.stops.is_frozen(&facts.account),
            })
    }

    /// Returns replayed lineage facts for the lineage currently using `key`.
    pub fn replayed_lineage_by_key(&self, key: &[u8; 48]) -> Option<ReplayedLineage> {
        let lineage = self.identity.key_state(key)?;
        let id = self.identity.by_key.get(&lineage.key)?;
        self.replayed_lineage(id)
    }

    /// Returns the live stop edge, if present.
    pub fn stop_edge(&self, issuer: &[u8; 16], target: &[u8; 16]) -> Option<InstalledStop> {
        self.identity.stops.edge(issuer, target).cloned()
    }

    /// Whether the replayed account freeze latch is set.
    pub fn account_frozen(&self, account: &[u8; 16]) -> bool {
        self.identity.stops.is_frozen(account)
    }

    /// Returns the next unconsumed kind-8 recovery counter for `account`.
    pub fn recovery_counter(&self, account: &[u8; 16]) -> u64 {
        self.identity
            .recovery_counters
            .get(account)
            .copied()
            .unwrap_or(0)
    }

    /// Returns an owned recovery-planning projection for `account` at `at_ms`.
    ///
    /// `at_ms` is the exact acceptance time whose expiry boundary the caller is
    /// checking; it is not a wall-clock lookup. The returned value includes the
    /// account-scoped lineages and live stop edges plus the domain-wide used
    /// lineage set needed to prove replacement freshness.
    pub fn recovery_state(&self, account: &[u8; 16], at_ms: u64) -> ReplayedRecoveryState {
        project_recovery_state(&self.identity, account, at_ms)
    }

    /// Number of replayed identity lineages.
    pub fn lineage_count(&self) -> usize {
        self.identity.lineages.len()
    }
}

/// Replays the exact prefix `J[0:cut]` from genesis.
pub fn replay_prefix<D: NativeDigest + ?Sized, K: KeyIdDerivation + ?Sized>(
    config: &ReplayConfig<'_>,
    events: &[JournalEventInput<'_>],
    cut: u64,
    digester: &D,
    keys: &K,
) -> Result<Prestate, ReplayFailure> {
    let cut_len = usize::try_from(cut)
        .map_err(|_| ReplayFailure::new(RecordErrorKind::Incomplete, 0, cut))?;
    if cut_len > events.len() {
        return fail(RecordErrorKind::Incomplete, cut);
    }

    let mut identity = IdentityState::default();
    let mut identity_frontier = IdentityMerkleFrontier::default();
    let mut journal_leaves: Vec<&[u8]> = Vec::new();
    let mut identity_root = Vec::new();
    let mut identity_size = 0u64;
    let mut native_hash: Option<Vec<u8>> = None;
    let mut previous_payload: Option<&[u8]> = None;

    for (index, input) in events.iter().take(cut_len).enumerate() {
        let position = u64::try_from(index)
            .map_err(|_| ReplayFailure::new(RecordErrorKind::Malformed, 0, cut))?;
        let event = authority_event::decode(input.payload, config.enabled)
            .map_err(|error| ReplayFailure::wire(error, position))?;
        if event.seq != position || event.domain != config.domain.to_array() {
            return fail(RecordErrorKind::ScopeMismatch, position);
        }

        if let Body::Genesis(genesis) = &event.body {
            if genesis.journal_log != config.journal_log
                || genesis.identity_log != config.identity_log
            {
                return fail(RecordErrorKind::ScopeMismatch, position);
            }
            if let Some(record) = config.genesis_rootdigest {
                let decoded = rootdigest_v2::decode(record, Some(RootPurpose::AuthorityGenesis))
                    .map_err(|error| ReplayFailure::wire(error, position))?;
                if decoded.payload != input.payload {
                    return fail(RecordErrorKind::ScopeMismatch, position);
                }
            }
            native_hash = Some(genesis.native_hash.clone());
            identity_root = digest(digester, &genesis.native_hash, b"", position)?;
        }

        let algorithm = native_hash
            .as_ref()
            .ok_or_else(|| ReplayFailure::new(RecordErrorKind::Incomplete, 0, position))?;
        let width = if algorithm.as_slice() == b"sha384" {
            48
        } else {
            64
        };
        let event_header = digest(
            digester,
            algorithm,
            header_prefix(input.payload, width, position)?,
            position,
        )?;
        if position != 0 {
            let prior = previous_payload
                .ok_or_else(|| ReplayFailure::new(RecordErrorKind::Incomplete, 0, position))?;
            let prior_header = header_prefix(prior, width, position)?;
            if digest(digester, algorithm, prior_header, position)? != event.prev_header_hash {
                return fail(RecordErrorKind::ScopeMismatch, position);
            }
        }

        if let Some(pb) = projection(&event.body) {
            check_prestate(pb, config, identity_size, &identity_root, position)?;
        }

        if event.event_type == EventType::RepoAccepted
            && let Body::Projection(pb) = &event.body
            && pb.actor != [0; 48]
        {
            let evidence = input
                .action
                .ok_or_else(|| ReplayFailure::new(RecordErrorKind::Incomplete, 0, position))?;
            identity.authorize(&pb.actor, &evidence, position)?;
        }

        if event.event_type == EventType::IdentityCommitted {
            let delta = input
                .identity_delta
                .ok_or_else(|| ReplayFailure::new(RecordErrorKind::Incomplete, 0, position))?;
            let leaf = delta
                .leaf
                .ok_or_else(|| ReplayFailure::new(RecordErrorKind::Incomplete, 0, position))?;
            let subject = delta
                .subject
                .ok_or_else(|| ReplayFailure::new(RecordErrorKind::Incomplete, 0, position))?;
            let subject_id = digest(digester, algorithm, subject, position)?;
            if let Body::Projection(pb) = &event.body
                && (subject_id != pb.candidate
                    || digest(digester, algorithm, leaf, position)? != pb.envelope_digest
                    || pb.repo_index != identity_size
                    || pb.repo != [0; 16])
            {
                return fail(RecordErrorKind::ScopeMismatch, position);
            }
            let at_ms = if let Body::Projection(pb) = &event.body {
                pb.stamp
            } else {
                0
            };
            apply_subject(
                &mut identity,
                subject,
                &subject_id,
                &delta,
                config,
                keys,
                at_ms,
                &event_header,
                &event.prev_header_hash,
                position,
            )?;
            identity_frontier.push(digester, algorithm, leaf, position)?;
            identity_size = identity_size
                .checked_add(1)
                .ok_or_else(|| ReplayFailure::new(RecordErrorKind::InvalidValue, 0, position))?;
            identity_root = identity_frontier.root(digester, algorithm, position)?;
        }

        if event.event_type == EventType::StopDisposition
            && let Body::StopDisposition(disposition) = &event.body
        {
            apply_stop_disposition(
                &mut identity,
                disposition,
                config.journal_log,
                algorithm,
                position,
            )?;
        }

        journal_leaves.push(input.payload);
        previous_payload = Some(input.payload);
    }

    let hash_algorithm = native_hash.unwrap_or_default();
    let journal_root = if hash_algorithm.is_empty() {
        Vec::new()
    } else {
        merkle_root(digester, &hash_algorithm, &journal_leaves, cut)?
    };
    Ok(Prestate {
        journal_size: cut,
        hash_algorithm,
        journal_root,
        identity_size,
        identity_root,
        identity,
    })
}

/// One positioned publication leaf.
#[derive(Debug, Clone, Copy)]
pub struct PublicationLeaf<'a> {
    /// Zero-based publication position.
    pub position: u64,
    /// Exact leaf payload.
    pub payload: &'a [u8],
}

/// Summary of one validated suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSuffix {
    /// Number of adjacent dependent/identity-anchor pairs.
    pub dependent_pairs: u64,
    /// Largest journal cut observed.
    pub max_cut: Option<u64>,
}

fn checkpoint_leaf(
    payload: &[u8],
    enabled: &ProfileSet,
    pins: &[CheckpointPin],
    position: u64,
) -> Result<Option<CheckpointV2>, ReplayFailure> {
    if !payload.starts_with(checkpoint_v2::TAG) {
        return Ok(None);
    }
    let mut first_error = None;
    for pin in pins {
        match checkpoint_v2::decode(payload, enabled, pin) {
            Ok(checkpoint) => return Ok(Some(checkpoint)),
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    first_error.map_or_else(
        || fail(RecordErrorKind::Incomplete, position),
        |error| Err(ReplayFailure::wire(error, position)),
    )
}

fn compare_cut(
    checkpoint: &CheckpointV2,
    witness: &CutWitness,
    position: u64,
) -> Result<(), ReplayFailure> {
    if checkpoint.cut_size != witness.cut_size
        || checkpoint.cut_root.0 != witness.hash_algorithm
        || checkpoint.cut_root.1 != witness.journal_root
        || checkpoint.identity_size != witness.identity_size
        || checkpoint.identity_root.0 != witness.hash_algorithm
        || checkpoint.identity_root.1 != witness.identity_root
    {
        return fail(RecordErrorKind::ScopeMismatch, position);
    }
    Ok(())
}

/// Validates contiguous publication positions and adjacent checkpoint pairs.
pub fn validate_publication_suffix<D: NativeDigest + ?Sized>(
    enabled: &ProfileSet,
    pins: &[CheckpointPin],
    cuts: &[CutWitness],
    leaves: &[PublicationLeaf<'_>],
    digester: &D,
) -> Result<ValidatedSuffix, ReplayFailure> {
    let mut previous: Option<(PublicationLeaf<'_>, Option<CheckpointV2>)> = None;
    let mut dependent_pairs = 0u64;
    let mut max_cut: Option<u64> = None;
    let mut positions: BTreeMap<[u8; 16], (u64, u64)> = BTreeMap::new();
    let mut successors: BTreeMap<[u8; 16], CheckpointV2> = BTreeMap::new();
    let mut last_anchor: Option<CheckpointV2> = None;

    for leaf in leaves {
        let position = leaf.position;
        if let Some((prior, _)) = previous.as_ref() {
            let expected = prior.position.checked_add(1).ok_or_else(|| {
                ReplayFailure::new(RecordErrorKind::MonotonicityViolation, 0, position)
            })?;
            if position != expected {
                return fail(RecordErrorKind::MonotonicityViolation, position);
            }
        }

        let decoded = checkpoint_leaf(leaf.payload, enabled, pins, position)?;
        if let Some(checkpoint) = decoded.clone() {
            if checkpoint.publication_position != position {
                return fail(RecordErrorKind::InvalidValue, position);
            }
            if let Some(prior) = successors.get(&checkpoint.log) {
                checkpoint_v2::check_successor(prior, &checkpoint)
                    .map_err(|error| ReplayFailure::wire(error, position))?;
            }
            successors.insert(checkpoint.log, checkpoint.clone());
            max_cut = Some(max_cut.map_or(checkpoint.cut_size, |old| old.max(checkpoint.cut_size)));

            if checkpoint.kind == CheckpointKind::Identity {
                if let Some(anchor) = last_anchor.as_ref() {
                    if checkpoint.size < anchor.size || checkpoint.cut_size < anchor.cut_size {
                        return fail(RecordErrorKind::MonotonicityViolation, position);
                    }
                    if (checkpoint.size == anchor.size
                        && checkpoint.native_root != anchor.native_root)
                        || (checkpoint.cut_size == anchor.cut_size
                            && checkpoint.cut_root != anchor.cut_root)
                    {
                        return fail(RecordErrorKind::ScopeMismatch, position);
                    }
                }
                last_anchor = Some(checkpoint.clone());
            } else {
                let Some((prior_leaf, Some(anchor))) = previous.as_ref() else {
                    return fail(RecordErrorKind::Incomplete, position);
                };
                if anchor.kind != CheckpointKind::Identity
                    || prior_leaf.position.checked_add(1) != Some(position)
                    || checkpoint.anchor_index != prior_leaf.position
                {
                    return fail(RecordErrorKind::InvalidValue, position);
                }
                if digest(
                    digester,
                    &checkpoint.native_hash,
                    prior_leaf.payload,
                    position,
                )? != checkpoint.anchor_payload_hash
                    || anchor.cut_size != checkpoint.cut_size
                    || anchor.size != checkpoint.identity_size
                    || anchor.native_root != checkpoint.identity_root
                    || anchor.origin != checkpoint.origin
                    || anchor.native_hash != checkpoint.native_hash
                {
                    return fail(RecordErrorKind::ScopeMismatch, position);
                }
                let witness = cuts
                    .iter()
                    .find(|cut| cut.cut_size == checkpoint.cut_size)
                    .ok_or_else(|| ReplayFailure::new(RecordErrorKind::Incomplete, 0, position))?;
                compare_cut(&checkpoint, witness, position)?;
                compare_cut(anchor, witness, position)?;

                let p = witness.identity_size;
                if p != checkpoint.identity_size {
                    return fail(RecordErrorKind::ScopeMismatch, position);
                }
                if let Some((prior_p, prior_cut)) = positions.get(&checkpoint.log)
                    && (*prior_p > p || *prior_cut > checkpoint.cut_size)
                {
                    return fail(RecordErrorKind::MonotonicityViolation, position);
                }
                positions.insert(checkpoint.log, (p, checkpoint.cut_size));
                dependent_pairs = dependent_pairs.checked_add(1).ok_or_else(|| {
                    ReplayFailure::new(RecordErrorKind::InvalidValue, 0, position)
                })?;
            }
        }
        previous = Some((*leaf, decoded));
    }

    Ok(ValidatedSuffix {
        dependent_pairs,
        max_cut,
    })
}
