//! Durable witness/intake reconciliation for a monitor client (M4 task 4.33).
//!
//! The client consumes only facts whose signatures, inclusion proofs,
//! consistency proofs, contiguous publication suffixes and monitor-response
//! pins have already been verified by their owning modules.  Its own security
//! invariant is reconciliation: the obligation clock, complete-pair clock and
//! live-check clock are independent inputs and one can never refresh another.
//!
//! Witness gossip is accumulated by distinct roster operator and immutable
//! evidence object.  Replaying the same object is inert, while independently
//! gossiped objects for the same exact head combine into one quorum.  The
//! client explicitly checks both the chain link between successive witness
//! quorums and the intersection between the newest witness quorum and the
//! live intake-check quorum.  Both intersections must contain at least
//! `fault_f + 1` operators before a protected write can be affirmative.
//!
//! Historical verification is intentionally separate from write freshness.
//! A retained historical head can be verified whenever its own quorum and
//! chain link are sufficient, even when no current check quorum exists or the
//! current clocks are stale.  Protected writes use the opposite rule: every
//! relevant dimension must be affirmative, and `Unknown` refuses the write.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::error::StorageFailure;
use crate::publication_pair::PublicationClockPins;
use crate::rec_codec::{
    check_record_size, put_b, put_id, put_n, put_u64, HashAlg, Reader, RecordError,
    RecordErrorKind, TypedId, MAX_RECORD_BYTES,
};
use crate::roster_transition::VerifiedRosterEpoch;
use crate::storage::{
    read_bounded_object, BoundedReadError, BoundedReadOptions, PublishMode, PublishReceipt,
    StorageFs, StoragePath,
};
use crate::time::TimeIntervalMs;

/// Exact local state tag, including its terminal NUL.
pub const TAG: &[u8] = b"pqvcs/witness-intake-reconciliation/v1\0";
/// Maximum encoded reconciliation state bytes.
pub const MAX_STATE_BYTES: usize = MAX_RECORD_BYTES;
/// Maximum pinned roster operators carried by one monitor client.
pub const MAX_ROSTER_OPERATORS: usize = 64;
/// Maximum retained witnessed publication heads.
pub const MAX_TRACKED_HEADS: usize = 32;
/// Maximum immutable gossip object references retained for one head.
pub const MAX_GOSSIP_EVIDENCE_PER_HEAD: usize = 128;
/// Maximum retained intake obligations, active or covered.
pub const MAX_TRACKED_OBLIGATIONS: usize = 128;
/// Maximum bytes in a pinned C2SP origin.
pub const MAX_ORIGIN_BYTES: usize = 1_024;

const SHA256_ROOT_BYTES: usize = 32;

fn invalid(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, at)
}

fn malformed(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::Malformed, at)
}

fn monotone(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::MonotonicityViolation, at)
}

fn inc_u64(value: u64) -> Result<u64, ReconciliationError> {
    value
        .checked_add(1)
        .ok_or(ReconciliationError::Malformed("positionOverflow"))
}

fn quorum_intersection_size(left: &BTreeSet<[u8; 16]>, right: &BTreeSet<[u8; 16]>) -> u64 {
    u64::try_from(left.intersection(right).count()).unwrap_or(u64::MAX)
}

fn put_interval(out: &mut Vec<u8>, interval: TimeIntervalMs) {
    put_u64(out, interval.start_ms());
    put_u64(out, interval.end_ms());
}

fn read_interval(r: &mut Reader<'_>) -> Result<TimeIntervalMs, RecordError> {
    let start = r.u64()?;
    let end_at = r.pos().saturating_add(7);
    let end = r.u64()?;
    if start > end {
        Err(monotone(end_at))
    } else {
        TimeIntervalMs::new(start, end).map_err(|_| monotone(end_at))
    }
}

fn checked_age_interval(now: TimeIntervalMs, observed: TimeIntervalMs) -> Option<TimeIntervalMs> {
    let max_age = now.end_ms().checked_sub(observed.start_ms())?;
    let min_age = now.start_ms().saturating_sub(observed.end_ms());
    TimeIntervalMs::new(min_age, max_age).ok()
}

fn classify_age(age: TimeIntervalMs, max_age_ms: u64) -> ReconciliationClockStatus {
    if age.end_ms() <= max_age_ms {
        ReconciliationClockStatus::Affirmative
    } else if age.start_ms() > max_age_ms {
        ReconciliationClockStatus::Stale
    } else {
        ReconciliationClockStatus::Unknown
    }
}

fn classify_point_age(
    now: TimeIntervalMs,
    point_ms: u64,
    max_age_ms: u64,
) -> ReconciliationClockStatus {
    if point_ms > now.end_ms() {
        return ReconciliationClockStatus::Unknown;
    }
    let Some(max_age) = now.end_ms().checked_sub(point_ms) else {
        return ReconciliationClockStatus::Unknown;
    };
    let min_age = now.start_ms().saturating_sub(point_ms);
    if max_age <= max_age_ms {
        ReconciliationClockStatus::Affirmative
    } else if min_age > max_age_ms {
        ReconciliationClockStatus::Stale
    } else {
        ReconciliationClockStatus::Unknown
    }
}

/// Independent monitor-client reconciliation configuration.
///
/// The operator list is an exact independent pin in canonical ascending order;
/// gossip merely naming an operator is never enough.  The quorum shape mirrors
/// the signer-roster invariant `1 <= q <= n`, `f < q` and `2q > n + f`, so any
/// two well-formed quorums share at least `f + 1` operators.  The client still
/// measures each intersection explicitly rather than relying on the algebra as
/// an unexamined assumption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessIntakeReconciliationPin {
    /// Private authority domain.
    pub domain: [u8; 16],
    /// Account whose independent intake tree is reconciled.
    pub account: [u8; 16],
    /// Exact isolated publication origin.
    pub origin: Vec<u8>,
    /// 48-byte digest of the independently pinned roster bytes.
    pub roster_hash: [u8; 48],
    /// Exact roster epoch.
    pub roster_epoch: u64,
    /// Roster operator IDs in ascending order.
    pub roster_operators: Vec<[u8; 16]>,
    /// Required distinct-operator quorum.
    pub quorum_q: u64,
    /// Maximum faulty operators tolerated by the roster shape.
    pub fault_f: u64,
    /// Native hash used by typed object IDs.
    pub native_hash: HashAlg,
    /// Maximum affirmative age of the complete-pair checkpoint clock.
    pub pair_max_age_ms: u64,
    /// Maximum affirmative age of the live monitor-check clock.
    pub check_max_age_ms: u64,
}

impl WitnessIntakeReconciliationPin {
    /// Validates the independent pin and its quorum shape.
    pub fn validate(&self) -> Result<(), ReconciliationError> {
        if self.origin.is_empty() || self.origin.len() > MAX_ORIGIN_BYTES {
            return Err(ReconciliationError::InvalidConfig("origin"));
        }
        if self.roster_operators.is_empty()
            || self.roster_operators.len() > MAX_ROSTER_OPERATORS
            || self
                .roster_operators
                .windows(2)
                .any(|pair| pair.first() >= pair.get(1))
        {
            return Err(ReconciliationError::InvalidConfig("rosterOperators"));
        }
        let n = u64::try_from(self.roster_operators.len())
            .map_err(|_| ReconciliationError::InvalidConfig("rosterOperators"))?;
        if self.quorum_q == 0 || self.quorum_q > n {
            return Err(ReconciliationError::InvalidConfig("quorum"));
        }
        if self.fault_f >= self.quorum_q {
            return Err(ReconciliationError::InvalidConfig("faults"));
        }
        let two_q = self
            .quorum_q
            .checked_mul(2)
            .ok_or(ReconciliationError::InvalidConfig("quorum"))?;
        let n_plus_f = n
            .checked_add(self.fault_f)
            .ok_or(ReconciliationError::InvalidConfig("faults"))?;
        if two_q <= n_plus_f {
            return Err(ReconciliationError::InvalidConfig("quorumIntersection"));
        }
        if self.pair_max_age_ms == 0 {
            return Err(ReconciliationError::InvalidConfig("pairMaxAge"));
        }
        if self.check_max_age_ms == 0 {
            return Err(ReconciliationError::InvalidConfig("checkMaxAge"));
        }
        Ok(())
    }

    fn has_operator(&self, operator: &[u8; 16]) -> bool {
        self.roster_operators.binary_search(operator).is_ok()
    }

    fn quorum_size(&self, operators: &BTreeSet<[u8; 16]>) -> bool {
        u64::try_from(operators.len()).unwrap_or(u64::MAX) >= self.quorum_q
    }

    fn required_intersection(&self) -> u64 {
        self.fault_f.saturating_add(1)
    }
}

/// Storage object layout for one reconciliation client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationPaths {
    state: StoragePath,
}

impl ReconciliationPaths {
    /// Creates a non-root state path configuration.
    pub fn new(state: StoragePath) -> Result<Self, ReconciliationError> {
        if state.is_root() {
            return Err(ReconciliationError::InvalidConfig("paths"));
        }
        Ok(Self { state })
    }

    /// Mutable compare-and-published state object.
    pub const fn state(&self) -> &StoragePath {
        &self.state
    }
}

/// Exact witnessed complete adjacent publication pair head.
///
/// Constructing this value is the caller's attestation that the exact head,
/// adjacent positions, complete pair and witness signature were verified.
/// Incomplete reservations, lone anchors and replayed old heads must never be
/// represented as a new `WitnessedPairHead`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessedPairHead {
    /// Exact authenticated canonical publication head ID.
    pub head: TypedId,
    /// Heartbeat serial carried by the complete pair.
    pub heartbeat_serial: u64,
    /// Publication tree size after the complete pair.
    pub publication_size: u64,
    /// RFC 9162 SHA-256 publication root.
    pub publication_root: [u8; SHA256_ROOT_BYTES],
    /// SHA-256 digest of the exact unsigned covering publication note text.
    pub publication_note_digest32: [u8; 32],
    /// Native journal log size bound by the dependent checkpoint.
    pub native_size: u64,
    /// Native journal log root bound by the dependent checkpoint.
    pub native_root: TypedId,
    /// Adjacent identity anchor position.
    pub anchor_position: u64,
    /// Native payload ID at the anchor position.
    pub anchor_payload: TypedId,
    /// Dependent checkpoint position, exactly `anchor_position + 1`.
    pub dependent_position: u64,
    /// Native payload ID at the dependent position.
    pub dependent_payload: TypedId,
    /// Checkpoint time committed by the complete pair.
    pub checkpoint_ms: u64,
    /// Durable coverage watermark committed by the complete pair.
    pub covered_through_ms: u64,
}

impl WitnessedPairHead {
    fn validate_shape(
        &self,
        pin: &WitnessIntakeReconciliationPin,
    ) -> Result<(), ReconciliationError> {
        validate_native_id(pin, &self.head)?;
        validate_native_id(pin, &self.native_root)?;
        validate_native_id(pin, &self.anchor_payload)?;
        validate_native_id(pin, &self.dependent_payload)?;
        if self.heartbeat_serial == 0 {
            return Err(ReconciliationError::Malformed("heartbeatSerial"));
        }
        if self.dependent_position != inc_u64(self.anchor_position)? {
            return Err(ReconciliationError::Malformed("pairPositions"));
        }
        if self.publication_size != inc_u64(self.dependent_position)? {
            return Err(ReconciliationError::Malformed("publicationSize"));
        }
        if self.covered_through_ms > self.checkpoint_ms {
            return Err(ReconciliationError::Malformed("coverage"));
        }
        Ok(())
    }
}

/// One independently gossiped witness object for an exact pair head.
///
/// `evidence_id` is the native object ID of the exact gossip/evidence bytes.
/// The caller must have verified that `operator` signed or otherwise
/// authenticated those bytes for `head` in the pinned domain, origin, roster
/// and epoch.  This module uses the ID only for exact replay/conflict
/// reconciliation; it does not treat the ID itself as a signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessGossip {
    /// Authority domain carried by the evidence.
    pub domain: [u8; 16],
    /// Exact publication origin carried by the evidence.
    pub origin: Vec<u8>,
    /// Exact roster digest carried by the evidence.
    pub roster_hash: [u8; 48],
    /// Exact roster epoch carried by the evidence.
    pub roster_epoch: u64,
    /// Distinct roster operator that produced this evidence.
    pub operator: [u8; 16],
    /// Immutable native object ID of the exact evidence bytes.
    pub evidence_id: TypedId,
    /// Exact witnessed complete-pair head.
    pub head: WitnessedPairHead,
}

/// Outcome of one witness gossip object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WitnessGossipOutcome {
    /// New independent evidence was retained.
    Stored,
    /// The same immutable evidence object and binding replayed; nothing refreshed.
    Replayed,
}

/// Result of one witness gossip observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessGossipReport {
    /// Mutation outcome.
    pub outcome: WitnessGossipOutcome,
    /// Distinct operators now accumulated for the exact head.
    pub operator_count: u64,
    /// Whether the exact head now has quorum.
    pub quorum_met: bool,
    /// Chain-link status after the observation.
    pub link_status: QuorumLinkStatus,
}

/// Caller-verified complete-pair clock observation.
///
/// `clocks` must come from publication recovery inspection of a complete
/// adjacent pair.  A reserved pair, lone anchor leaf, missing dependent leaf
/// or replayed old advertised head is not eligible input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairClockObservation {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Exact publication origin.
    pub origin: Vec<u8>,
    /// Exact roster digest.
    pub roster_hash: [u8; 48],
    /// Exact roster epoch.
    pub roster_epoch: u64,
    /// Witnessed head whose complete pair supplied the clocks.
    pub head: TypedId,
    /// Complete-pair clock pins.
    pub clocks: PublicationClockPins,
}

/// Durable complete-pair clock. It is advanced only by [`PairClockObservation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairClock {
    /// Witnessed head whose complete pair supplied the clocks.
    pub head: TypedId,
    /// Tree size after the complete pair.
    pub complete_tree_size: u64,
    /// RFC 9162 root after the complete pair.
    pub complete_tree_root: [u8; SHA256_ROOT_BYTES],
    /// Coverage watermark committed by the complete pair.
    pub covered_through_ms: u64,
    /// Checkpoint time committed by the complete pair.
    pub checkpoint_ms: u64,
    /// Heartbeat serial committed by the complete pair.
    pub heartbeat_serial: u64,
    /// Next fixed idle tick after completion.
    pub next_idle_tick_ms: u64,
}

/// A caller-verified stop/monitor-ticket obligation in the pinned intake account.
///
/// The serial is the intake-tree leaf serial and is unique within the account.
/// `first_observation` is the earliest independent interval at which the exact
/// ticketed obligation was observed.  `coverage_deadline_ms` is policy metadata
/// retained for callers; reconciliation itself fails closed simply while an
/// obligation remains uncovered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeObligation {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Intake account.
    pub account: [u8; 16],
    /// Exact stopped lineage.
    pub lineage: [u8; 16],
    /// Intake-tree leaf serial.
    pub serial: u64,
    /// Exact native object ID of the unsigned stop payload.
    pub stop_payload: TypedId,
    /// Exact historical issue journal head committed in the intake leaf.
    pub issue_j_head: TypedId,
    /// Exact policy governing the stop request at issue.
    pub policy: TypedId,
    /// Earliest independent observation interval.
    pub first_observation: TimeIntervalMs,
    /// Policy coverage deadline.
    pub coverage_deadline_ms: u64,
}

/// Caller-verified coverage of one intake obligation.
///
/// Construction attests that the exact obligation and publication coverage
/// evidence were verified.  The reconciler additionally requires the coverage
/// watermark to be backed by the durable complete-pair clock; gossip alone
/// cannot retire an obligation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObligationCoverage {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Intake account.
    pub account: [u8; 16],
    /// Intake-tree leaf serial.
    pub serial: u64,
    /// Witnessed pair head carrying the coverage watermark.
    pub covering_head: TypedId,
    /// Coverage watermark proven for the exact obligation.
    pub covered_through_ms: u64,
}

/// A write-enabling monitor-check quorum for one exact freshness challenge.
///
/// The caller constructs this only after independently validating every intake
/// response, including nonce, exact cut, policy, stop evidence, inclusion and
/// consistency proofs.  Operators are distinct roster operator IDs whose valid
/// responses were obtained independently; transport bundling is irrelevant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorCheckQuorum {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Intake account.
    pub account: [u8; 16],
    /// Exact publication origin.
    pub origin: Vec<u8>,
    /// Exact roster digest.
    pub roster_hash: [u8; 48],
    /// Exact roster epoch.
    pub roster_epoch: u64,
    /// Exact digest of the challenged publication note.
    pub note_digest32: [u8; 32],
    /// Exact journal head ID.
    pub j_head: TypedId,
    /// Exact journal cut size.
    pub cut_size: u64,
    /// Exact journal cut root.
    pub cut_root: TypedId,
    /// Exact governing policy ID.
    pub policy: TypedId,
    /// Independent check observation interval.
    pub interval: TimeIntervalMs,
    /// Distinct operators whose valid replies formed the quorum.
    pub operators: BTreeSet<[u8; 16]>,
}

/// Generic outcome for idempotent pair/obligation/check mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReconciliationMutationOutcome {
    /// New or newly combined evidence advanced the independent clock/state.
    Recorded,
    /// Byte-identical replay was inert.
    Replayed,
    /// Older evidence was already superseded and was ignored.
    Superseded,
}

pub use pqvcs_wire::witness_intake_reconciliation::{
    ProtectedWriteDecision, ProtectedWriteEvaluation, ProtectedWriteRefusal,
    ReconciliationClockStatus,
};

/// Chain-link status of one witnessed head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QuorumLinkStatus {
    /// The head does not yet have a distinct-operator quorum.
    QuorumNotMet,
    /// This is the first quorum-established head retained by the client.
    ChainRoot,
    /// Its quorum intersects the previous quorum-established head in at least `f + 1`.
    Linked,
    /// Its quorum intersection with the previous quorum is presently insufficient.
    InsufficientIntersection,
}

/// Why historical verification remains unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HistoricalUnknownReason {
    /// The exact head is not retained.
    UnknownHead,
    /// Independent gossip has not reached quorum.
    QuorumNotMet,
    /// The link to the preceding witness quorum is not yet sufficient.
    InsufficientIntersection,
}

/// Historical verification result for one exact publication head.
///
/// This result deliberately has no freshness or live-check dimension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalVerification {
    /// Whether the exact historical head is verified.
    pub verified: bool,
    /// Exact head, when retained.
    pub head: Option<WitnessedPairHead>,
    /// Distinct operators accumulated for the head.
    pub operator_count: u64,
    /// Intersection with the preceding quorum-established head, when applicable.
    pub chain_intersection_size: Option<u64>,
    /// Why verification is unknown, when it is unknown.
    pub unknown_reason: Option<HistoricalUnknownReason>,
}

/// Stable reconciliation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconciliationError {
    /// Static configuration is invalid.
    InvalidConfig(&'static str),
    /// Canonical record decoding or persistent cross-field validation failed.
    Codec(RecordError),
    /// Input shape is malformed.
    Malformed(&'static str),
    /// Durable bytes, pins or exact evidence conflict.
    Conflict(&'static str),
    /// Evidence domain, account, origin, roster or epoch differs from the pin.
    ScopeMismatch,
    /// Evidence names an operator absent from the pinned roster.
    UnknownOperator,
    /// Evidence typed IDs do not use the pinned native hash and width.
    NativeIdMismatch,
    /// A different head or shape claims an existing heartbeat serial.
    ConflictingHead,
    /// Head ordering would violate publication or time monotonicity.
    NonMonotonicHead,
    /// The retained-head or gossip-evidence bound is full.
    WitnessCapacity,
    /// The pair clock did not come from a complete adjacent pair.
    IncompletePairClock,
    /// Pair-clock input names no retained witnessed head.
    UnknownWitnessedHead,
    /// Pair-clock input does not exact-match its witnessed head.
    PairClockMismatch,
    /// Obligation capacity is full.
    ObligationCapacity,
    /// No obligation exists for the supplied account/serial key.
    UnknownObligation,
    /// An obligation key already exists with different content.
    ObligationConflict,
    /// Coverage is absent or does not reach the obligation's first observation.
    InsufficientCoverage,
    /// Check evidence has fewer than q distinct roster operators.
    CheckQuorumNotMet,
    /// Check evidence conflicts at the same time interval.
    ConflictingCheck,
    /// Storage failed.
    Storage(StorageFailure),
}

impl ReconciliationError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "ERR_RECONCILIATION_CONFIG",
            Self::Codec(error) => error.kind.code(),
            Self::Malformed(_) => "ERR_RECONCILIATION_MALFORMED",
            Self::Conflict(_) => "ERR_RECONCILIATION_CONFLICT",
            Self::ScopeMismatch => "ERR_RECONCILIATION_SCOPE_MISMATCH",
            Self::UnknownOperator => "ERR_RECONCILIATION_UNKNOWN_OPERATOR",
            Self::NativeIdMismatch => "ERR_RECONCILIATION_NATIVE_ID",
            Self::ConflictingHead => "ERR_RECONCILIATION_CONFLICTING_HEAD",
            Self::NonMonotonicHead => "ERR_RECONCILIATION_NONMONOTONIC_HEAD",
            Self::WitnessCapacity => "ERR_RECONCILIATION_WITNESS_CAPACITY",
            Self::IncompletePairClock => "ERR_RECONCILIATION_INCOMPLETE_PAIR_CLOCK",
            Self::UnknownWitnessedHead => "ERR_RECONCILIATION_UNKNOWN_WITNESSED_HEAD",
            Self::PairClockMismatch => "ERR_RECONCILIATION_PAIR_CLOCK_MISMATCH",
            Self::ObligationCapacity => "ERR_RECONCILIATION_OBLIGATION_CAPACITY",
            Self::UnknownObligation => "ERR_RECONCILIATION_UNKNOWN_OBLIGATION",
            Self::ObligationConflict => "ERR_RECONCILIATION_OBLIGATION_CONFLICT",
            Self::InsufficientCoverage => "ERR_RECONCILIATION_INSUFFICIENT_COVERAGE",
            Self::CheckQuorumNotMet => "ERR_RECONCILIATION_CHECK_QUORUM",
            Self::ConflictingCheck => "ERR_RECONCILIATION_CONFLICTING_CHECK",
            Self::Storage(error) => error.code(),
        }
    }
}

impl fmt::Display for ReconciliationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ReconciliationError {}

impl From<RecordError> for ReconciliationError {
    fn from(error: RecordError) -> Self {
        Self::Codec(error)
    }
}

impl From<StorageFailure> for ReconciliationError {
    fn from(error: StorageFailure) -> Self {
        Self::Storage(error)
    }
}

fn validate_native_id(
    pin: &WitnessIntakeReconciliationPin,
    id: &TypedId,
) -> Result<(), ReconciliationError> {
    if id.alg == pin.native_hash && id.digest.len() == pin.native_hash.width() {
        Ok(())
    } else {
        Err(ReconciliationError::NativeIdMismatch)
    }
}

fn validate_native_id_codec(
    pin: &WitnessIntakeReconciliationPin,
    id: &TypedId,
    at: usize,
) -> Result<(), ReconciliationError> {
    if id.alg == pin.native_hash && id.digest.len() == pin.native_hash.width() {
        Ok(())
    } else {
        Err(ReconciliationError::Codec(invalid(at)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HeadEvidence {
    head: WitnessedPairHead,
    operators: BTreeSet<[u8; 16]>,
    evidence: BTreeMap<TypedId, [u8; 16]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ObligationKey {
    account: [u8; 16],
    serial: u64,
}

impl ObligationKey {
    const fn of(obligation: &IntakeObligation) -> Self {
        Self {
            account: obligation.account,
            serial: obligation.serial,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObligationRecord {
    obligation: IntakeObligation,
    coverage: Option<ObligationCoverage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObligationClock {
    covered_through_ms: u64,
    covering_head: TypedId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckClock {
    quorum: MonitorCheckQuorum,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DurableState {
    pin: WitnessIntakeReconciliationPin,
    heads: Vec<HeadEvidence>,
    pair_clock: Option<PairClock>,
    obligations: BTreeMap<ObligationKey, ObligationRecord>,
    obligation_clock: Option<ObligationClock>,
    check_clock: Option<CheckClock>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingState {
    receipt: PublishReceipt,
    candidate: DurableState,
}

fn put_fixed_32(out: &mut Vec<u8>, bytes: &[u8; 32]) -> Result<(), ReconciliationError> {
    put_b(out, bytes)?;
    Ok(())
}

fn read_fixed_32(r: &mut Reader<'_>) -> Result<[u8; 32], ReconciliationError> {
    let span = r.b()?;
    if span.bytes.len() != 32 {
        return Err(malformed(span.prefix()).into());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(span.bytes);
    Ok(out)
}

fn put_operator_set(
    out: &mut Vec<u8>,
    operators: &BTreeSet<[u8; 16]>,
) -> Result<(), ReconciliationError> {
    put_n(out, operators.len())?;
    for operator in operators {
        put_b(out, operator)?;
    }
    Ok(())
}

fn read_operator_set(
    r: &mut Reader<'_>,
    pin: &WitnessIntakeReconciliationPin,
) -> Result<BTreeSet<[u8; 16]>, ReconciliationError> {
    let count = r.count(20)?;
    if count > MAX_ROSTER_OPERATORS {
        return Err(malformed(r.pos()).into());
    }
    let mut operators = BTreeSet::new();
    for _ in 0..count {
        let at = r.pos().saturating_add(4);
        let operator = r.d()?;
        if !pin.has_operator(&operator) || !operators.insert(operator) {
            return Err(invalid(at).into());
        }
    }
    Ok(operators)
}

fn put_head(out: &mut Vec<u8>, head: &WitnessedPairHead) -> Result<(), ReconciliationError> {
    put_id(out, &head.head)?;
    put_u64(out, head.heartbeat_serial);
    put_u64(out, head.publication_size);
    put_fixed_32(out, &head.publication_root)?;
    put_fixed_32(out, &head.publication_note_digest32)?;
    put_u64(out, head.native_size);
    put_id(out, &head.native_root)?;
    put_u64(out, head.anchor_position);
    put_id(out, &head.anchor_payload)?;
    put_u64(out, head.dependent_position);
    put_id(out, &head.dependent_payload)?;
    put_u64(out, head.checkpoint_ms);
    put_u64(out, head.covered_through_ms);
    Ok(())
}

fn read_head(
    r: &mut Reader<'_>,
    pin: &WitnessIntakeReconciliationPin,
) -> Result<WitnessedPairHead, ReconciliationError> {
    let head_id_at = r.pos().saturating_add(4);
    let head = r.id()?;
    validate_native_id_codec(pin, &head, head_id_at)?;
    let head = WitnessedPairHead {
        head,
        heartbeat_serial: r.u64()?,
        publication_size: r.u64()?,
        publication_root: read_fixed_32(r)?,
        publication_note_digest32: read_fixed_32(r)?,
        native_size: r.u64()?,
        native_root: r.id()?,
        anchor_position: r.u64()?,
        anchor_payload: r.id()?,
        dependent_position: r.u64()?,
        dependent_payload: r.id()?,
        checkpoint_ms: r.u64()?,
        covered_through_ms: r.u64()?,
    };
    head.validate_shape(pin).map_err(|error| match error {
        ReconciliationError::Malformed(_) => ReconciliationError::Codec(invalid(0)),
        other => other,
    })?;
    Ok(head)
}

fn put_pair_clock(out: &mut Vec<u8>, clock: &PairClock) -> Result<(), ReconciliationError> {
    put_id(out, &clock.head)?;
    put_u64(out, clock.complete_tree_size);
    put_fixed_32(out, &clock.complete_tree_root)?;
    put_u64(out, clock.covered_through_ms);
    put_u64(out, clock.checkpoint_ms);
    put_u64(out, clock.heartbeat_serial);
    put_u64(out, clock.next_idle_tick_ms);
    Ok(())
}

fn read_pair_clock(
    r: &mut Reader<'_>,
    pin: &WitnessIntakeReconciliationPin,
) -> Result<PairClock, ReconciliationError> {
    let head_at = r.pos().saturating_add(4);
    let head = r.id()?;
    validate_native_id_codec(pin, &head, head_at)?;
    Ok(PairClock {
        head,
        complete_tree_size: r.u64()?,
        complete_tree_root: read_fixed_32(r)?,
        covered_through_ms: r.u64()?,
        checkpoint_ms: r.u64()?,
        heartbeat_serial: r.u64()?,
        next_idle_tick_ms: r.u64()?,
    })
}

fn put_obligation(out: &mut Vec<u8>, record: &ObligationRecord) -> Result<(), ReconciliationError> {
    let obligation = &record.obligation;
    put_b(out, &obligation.account)?;
    put_b(out, &obligation.lineage)?;
    put_u64(out, obligation.serial);
    put_id(out, &obligation.stop_payload)?;
    put_id(out, &obligation.issue_j_head)?;
    put_id(out, &obligation.policy)?;
    put_interval(out, obligation.first_observation);
    put_u64(out, obligation.coverage_deadline_ms);
    match &record.coverage {
        Some(coverage) => {
            put_u64(out, 1);
            put_b(out, &coverage.account)?;
            put_u64(out, coverage.serial);
            put_id(out, &coverage.covering_head)?;
            put_u64(out, coverage.covered_through_ms);
        }
        None => put_u64(out, 0),
    }
    Ok(())
}

fn read_obligation(
    r: &mut Reader<'_>,
    pin: &WitnessIntakeReconciliationPin,
) -> Result<ObligationRecord, ReconciliationError> {
    let account = r.d()?;
    let lineage = r.d()?;
    let serial = r.u64()?;
    let stop_at = r.pos().saturating_add(4);
    let stop_payload = r.id()?;
    validate_native_id_codec(pin, &stop_payload, stop_at)?;
    let issue_at = r.pos().saturating_add(4);
    let issue_j_head = r.id()?;
    validate_native_id_codec(pin, &issue_j_head, issue_at)?;
    let policy_at = r.pos().saturating_add(4);
    let policy = r.id()?;
    validate_native_id_codec(pin, &policy, policy_at)?;
    let first_observation = read_interval(r)?;
    let coverage_deadline_ms = r.u64()?;
    let obligation = IntakeObligation {
        domain: pin.domain,
        account,
        lineage,
        serial,
        stop_payload,
        issue_j_head,
        policy,
        first_observation,
        coverage_deadline_ms,
    };
    validate_obligation(pin, &obligation).map_err(|error| match error {
        ReconciliationError::Malformed(_) | ReconciliationError::NativeIdMismatch => {
            ReconciliationError::Codec(invalid(0))
        }
        other => other,
    })?;
    let coverage = match r.u64_in(&[0, 1])? {
        0 => None,
        _ => {
            let coverage_account = r.d()?;
            let coverage_serial = r.u64()?;
            let covering_at = r.pos().saturating_add(4);
            let covering_head = r.id()?;
            validate_native_id_codec(pin, &covering_head, covering_at)?;
            let covered_through_ms = r.u64()?;
            Some(ObligationCoverage {
                domain: pin.domain,
                account: coverage_account,
                serial: coverage_serial,
                covering_head,
                covered_through_ms,
            })
        }
    };
    Ok(ObligationRecord {
        obligation,
        coverage,
    })
}

fn put_check(out: &mut Vec<u8>, quorum: &MonitorCheckQuorum) -> Result<(), ReconciliationError> {
    put_fixed_32(out, &quorum.note_digest32)?;
    put_id(out, &quorum.j_head)?;
    put_u64(out, quorum.cut_size);
    put_id(out, &quorum.cut_root)?;
    put_id(out, &quorum.policy)?;
    put_interval(out, quorum.interval);
    put_operator_set(out, &quorum.operators)?;
    Ok(())
}

fn read_check(
    r: &mut Reader<'_>,
    pin: &WitnessIntakeReconciliationPin,
) -> Result<MonitorCheckQuorum, ReconciliationError> {
    let note_digest32 = read_fixed_32(r)?;
    let j_at = r.pos().saturating_add(4);
    let j_head = r.id()?;
    validate_native_id_codec(pin, &j_head, j_at)?;
    let cut_size = r.u64()?;
    let cut_at = r.pos().saturating_add(4);
    let cut_root = r.id()?;
    validate_native_id_codec(pin, &cut_root, cut_at)?;
    let policy_at = r.pos().saturating_add(4);
    let policy = r.id()?;
    validate_native_id_codec(pin, &policy, policy_at)?;
    let interval = read_interval(r)?;
    let operators = read_operator_set(r, pin)?;
    let quorum = MonitorCheckQuorum {
        domain: pin.domain,
        account: pin.account,
        origin: pin.origin.clone(),
        roster_hash: pin.roster_hash,
        roster_epoch: pin.roster_epoch,
        note_digest32,
        j_head,
        cut_size,
        cut_root,
        policy,
        interval,
        operators,
    };
    validate_check(pin, &quorum).map_err(|error| match error {
        ReconciliationError::CheckQuorumNotMet
        | ReconciliationError::UnknownOperator
        | ReconciliationError::NativeIdMismatch => ReconciliationError::Codec(invalid(0)),
        other => other,
    })?;
    Ok(quorum)
}

fn validate_obligation(
    pin: &WitnessIntakeReconciliationPin,
    obligation: &IntakeObligation,
) -> Result<(), ReconciliationError> {
    if obligation.domain != pin.domain || obligation.account != pin.account {
        return Err(ReconciliationError::ScopeMismatch);
    }
    validate_native_id(pin, &obligation.stop_payload)?;
    validate_native_id(pin, &obligation.issue_j_head)?;
    validate_native_id(pin, &obligation.policy)?;
    if obligation.coverage_deadline_ms < obligation.first_observation.end_ms() {
        return Err(ReconciliationError::Malformed("coverageDeadline"));
    }
    Ok(())
}

fn validate_check(
    pin: &WitnessIntakeReconciliationPin,
    quorum: &MonitorCheckQuorum,
) -> Result<(), ReconciliationError> {
    if quorum.domain != pin.domain
        || quorum.account != pin.account
        || quorum.origin != pin.origin
        || quorum.roster_hash != pin.roster_hash
        || quorum.roster_epoch != pin.roster_epoch
    {
        return Err(ReconciliationError::ScopeMismatch);
    }
    validate_native_id(pin, &quorum.j_head)?;
    validate_native_id(pin, &quorum.cut_root)?;
    validate_native_id(pin, &quorum.policy)?;
    if quorum
        .operators
        .iter()
        .any(|operator| !pin.has_operator(operator))
    {
        return Err(ReconciliationError::UnknownOperator);
    }
    if !pin.quorum_size(&quorum.operators) {
        return Err(ReconciliationError::CheckQuorumNotMet);
    }
    Ok(())
}

fn validate_clock_matches_head(head: &WitnessedPairHead, clock: &PairClock) -> bool {
    clock.head == head.head
        && clock.complete_tree_size == head.publication_size
        && clock.complete_tree_root == head.publication_root
        && clock.covered_through_ms == head.covered_through_ms
        && clock.checkpoint_ms == head.checkpoint_ms
        && clock.heartbeat_serial == head.heartbeat_serial
}

fn validate_persistent_relationships(state: &DurableState) -> Result<(), ReconciliationError> {
    let cross_field = || ReconciliationError::Codec(invalid(0));
    let mut previous: Option<&WitnessedPairHead> = None;
    let mut all_gossip_evidence = BTreeSet::new();
    for evidence in &state.heads {
        evidence
            .head
            .validate_shape(&state.pin)
            .map_err(|error| match error {
                ReconciliationError::Malformed(_) | ReconciliationError::NativeIdMismatch => {
                    cross_field()
                }
                other => other,
            })?;
        if evidence
            .operators
            .iter()
            .any(|operator| !state.pin.has_operator(operator))
        {
            return Err(cross_field());
        }
        if evidence.operators.iter().any(|operator| {
            !evidence
                .evidence
                .values()
                .any(|evidence_operator| evidence_operator == operator)
        }) {
            return Err(cross_field());
        }
        if evidence.evidence.len() > MAX_GOSSIP_EVIDENCE_PER_HEAD {
            return Err(cross_field());
        }
        for (evidence_id, operator) in &evidence.evidence {
            validate_native_id_codec(&state.pin, evidence_id, 0)?;
            if !all_gossip_evidence.insert(evidence_id) {
                return Err(cross_field());
            }
            if !evidence.operators.contains(operator) || !state.pin.has_operator(operator) {
                return Err(cross_field());
            }
        }
        if let Some(prior) = previous {
            if evidence.head.heartbeat_serial <= prior.heartbeat_serial
                || evidence.head.anchor_position <= prior.anchor_position
                || evidence.head.dependent_position <= prior.dependent_position
                || evidence.head.publication_size <= prior.publication_size
                || evidence.head.native_size < prior.native_size
                || (evidence.head.native_size == prior.native_size
                    && evidence.head.native_root != prior.native_root)
                || evidence.head.checkpoint_ms < prior.checkpoint_ms
                || evidence.head.covered_through_ms < prior.covered_through_ms
            {
                return Err(ReconciliationError::Codec(monotone(0)));
            }
        }
        previous = Some(&evidence.head);
    }
    if state.heads.len() > MAX_TRACKED_HEADS {
        return Err(cross_field());
    }

    if let Some(clock) = &state.pair_clock {
        let Some(head) = state
            .heads
            .iter()
            .find(|evidence| evidence.head.head == clock.head)
        else {
            return Err(cross_field());
        };
        if !validate_clock_matches_head(&head.head, clock) {
            return Err(cross_field());
        }
    }

    let mut maximum_coverage: Option<(u64, TypedId)> = None;
    let mut previous_key: Option<ObligationKey> = None;
    for (key, record) in &state.obligations {
        if Some(*key) == previous_key {
            return Err(cross_field());
        }
        previous_key = Some(*key);
        if *key != ObligationKey::of(&record.obligation) {
            return Err(cross_field());
        }
        validate_obligation(&state.pin, &record.obligation).map_err(|error| match error {
            ReconciliationError::Malformed(_)
            | ReconciliationError::NativeIdMismatch
            | ReconciliationError::ScopeMismatch => cross_field(),
            other => other,
        })?;
        if let Some(coverage) = &record.coverage {
            validate_native_id_codec(&state.pin, &coverage.covering_head, 0)?;
            if coverage.domain != record.obligation.domain
                || coverage.account != record.obligation.account
                || coverage.serial != record.obligation.serial
                || coverage.covered_through_ms < record.obligation.first_observation.end_ms()
                || !state
                    .heads
                    .iter()
                    .any(|evidence| evidence.head.head == coverage.covering_head)
            {
                return Err(cross_field());
            }
            let replace = maximum_coverage
                .as_ref()
                .is_none_or(|(watermark, _)| coverage.covered_through_ms > *watermark);
            if replace {
                maximum_coverage =
                    Some((coverage.covered_through_ms, coverage.covering_head.clone()));
            }
        }
    }
    if state.obligations.len() > MAX_TRACKED_OBLIGATIONS {
        return Err(cross_field());
    }
    if let Some(clock) = &state.obligation_clock {
        let backed = state.pair_clock.as_ref().is_some_and(|pair| {
            state
                .heads
                .iter()
                .find(|evidence| evidence.head.head == clock.covering_head)
                .is_some_and(|covering| {
                    pair.heartbeat_serial >= covering.head.heartbeat_serial
                        && pair.covered_through_ms >= clock.covered_through_ms
                })
        });
        if !backed {
            return Err(cross_field());
        }
    }
    match (&state.obligation_clock, maximum_coverage) {
        (None, None) => {}
        (Some(clock), Some((covered_through_ms, _)))
            if clock.covered_through_ms == covered_through_ms
                && state.obligations.values().any(|record| {
                    record.coverage.as_ref().is_some_and(|coverage| {
                        coverage.covered_through_ms == covered_through_ms
                            && coverage.covering_head == clock.covering_head
                    })
                }) => {}
        _ => return Err(cross_field()),
    }

    if let Some(check) = &state.check_clock {
        validate_check(&state.pin, &check.quorum).map_err(|error| match error {
            ReconciliationError::CheckQuorumNotMet
            | ReconciliationError::UnknownOperator
            | ReconciliationError::NativeIdMismatch
            | ReconciliationError::ScopeMismatch => cross_field(),
            other => other,
        })?;
    }
    Ok(())
}

impl DurableState {
    fn encode(&self) -> Result<Vec<u8>, ReconciliationError> {
        validate_persistent_relationships(self)?;
        let mut out = Vec::from(TAG);
        put_b(&mut out, &self.pin.domain)?;
        put_b(&mut out, &self.pin.account)?;
        put_b(&mut out, &self.pin.origin)?;
        put_b(&mut out, &self.pin.roster_hash)?;
        put_u64(&mut out, self.pin.roster_epoch);
        put_n(&mut out, self.pin.roster_operators.len())?;
        for operator in &self.pin.roster_operators {
            put_b(&mut out, operator)?;
        }
        put_u64(&mut out, self.pin.quorum_q);
        put_u64(&mut out, self.pin.fault_f);
        put_b(&mut out, self.pin.native_hash.name())?;
        put_u64(&mut out, self.pin.pair_max_age_ms);
        put_u64(&mut out, self.pin.check_max_age_ms);

        put_n(&mut out, self.heads.len())?;
        for evidence in &self.heads {
            put_head(&mut out, &evidence.head)?;
            put_operator_set(&mut out, &evidence.operators)?;
            put_n(&mut out, evidence.evidence.len())?;
            for (evidence_id, operator) in &evidence.evidence {
                put_id(&mut out, evidence_id)?;
                put_b(&mut out, operator)?;
            }
        }

        match &self.pair_clock {
            Some(clock) => {
                put_u64(&mut out, 1);
                put_pair_clock(&mut out, clock)?;
            }
            None => put_u64(&mut out, 0),
        }

        put_n(&mut out, self.obligations.len())?;
        for record in self.obligations.values() {
            put_obligation(&mut out, record)?;
        }
        match &self.obligation_clock {
            Some(clock) => {
                put_u64(&mut out, 1);
                put_u64(&mut out, clock.covered_through_ms);
                put_id(&mut out, &clock.covering_head)?;
            }
            None => put_u64(&mut out, 0),
        }

        match &self.check_clock {
            Some(clock) => {
                put_u64(&mut out, 1);
                put_check(&mut out, &clock.quorum)?;
            }
            None => put_u64(&mut out, 0),
        }
        if out.len() > MAX_STATE_BYTES {
            return Err(ReconciliationError::Malformed("stateBytes"));
        }
        if Self::decode(&out)? != *self {
            return Err(ReconciliationError::Codec(invalid(0)));
        }
        Ok(out)
    }

    fn decode(input: &[u8]) -> Result<Self, ReconciliationError> {
        check_record_size(input)?;
        if input.len() > MAX_STATE_BYTES {
            return Err(malformed(0).into());
        }
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let domain = r.d()?;
        let account = r.d()?;
        let origin_span = r.b()?;
        let origin = origin_span.bytes.to_vec();
        let roster_hash = r.k()?;
        let roster_epoch = r.u64()?;
        let operator_count = r.count(20)?;
        if operator_count > MAX_ROSTER_OPERATORS {
            return Err(malformed(r.pos()).into());
        }
        let mut roster_operators = Vec::with_capacity(operator_count);
        for _ in 0..operator_count {
            roster_operators.push(r.d()?);
        }
        let quorum_q = r.u64()?;
        let fault_f = r.u64()?;
        let native_span = r.b()?;
        let native_hash =
            HashAlg::from_name(native_span.bytes).ok_or(invalid(native_span.start))?;
        let pair_max_age_ms = r.u64()?;
        let check_max_age_ms = r.u64()?;
        let pin = WitnessIntakeReconciliationPin {
            domain,
            account,
            origin,
            roster_hash,
            roster_epoch,
            roster_operators,
            quorum_q,
            fault_f,
            native_hash,
            pair_max_age_ms,
            check_max_age_ms,
        };
        pin.validate().map_err(|error| match error {
            ReconciliationError::InvalidConfig(_) => ReconciliationError::Codec(invalid(0)),
            other => other,
        })?;

        let head_count = r.count(16)?;
        if head_count > MAX_TRACKED_HEADS {
            return Err(malformed(r.pos()).into());
        }
        let mut heads = Vec::with_capacity(head_count);
        for _ in 0..head_count {
            let head = read_head(&mut r, &pin)?;
            let operators = read_operator_set(&mut r, &pin)?;
            let evidence_count = r.count(16)?;
            if evidence_count > MAX_GOSSIP_EVIDENCE_PER_HEAD {
                return Err(malformed(r.pos()).into());
            }
            let mut evidence = BTreeMap::new();
            for _ in 0..evidence_count {
                let evidence_at = r.pos().saturating_add(4);
                let evidence_id = r.id()?;
                validate_native_id_codec(&pin, &evidence_id, evidence_at)?;
                let operator = r.d()?;
                if !pin.has_operator(&operator) || evidence.insert(evidence_id, operator).is_some()
                {
                    return Err(invalid(evidence_at).into());
                }
            }
            heads.push(HeadEvidence {
                head,
                operators,
                evidence,
            });
        }

        let pair_clock = match r.u64_in(&[0, 1])? {
            0 => None,
            _ => Some(read_pair_clock(&mut r, &pin)?),
        };

        let obligation_count = r.count(16)?;
        if obligation_count > MAX_TRACKED_OBLIGATIONS {
            return Err(malformed(r.pos()).into());
        }
        let mut obligations = BTreeMap::new();
        for _ in 0..obligation_count {
            let record = read_obligation(&mut r, &pin)?;
            let key = ObligationKey::of(&record.obligation);
            if obligations.insert(key, record).is_some() {
                return Err(invalid(0).into());
            }
        }
        let obligation_clock = match r.u64_in(&[0, 1])? {
            0 => None,
            _ => {
                let covered_through_ms = r.u64()?;
                let covering_at = r.pos().saturating_add(4);
                let covering_head = r.id()?;
                validate_native_id_codec(&pin, &covering_head, covering_at)?;
                Some(ObligationClock {
                    covered_through_ms,
                    covering_head,
                })
            }
        };

        let check_clock = match r.u64_in(&[0, 1])? {
            0 => None,
            _ => Some(CheckClock {
                quorum: read_check(&mut r, &pin)?,
            }),
        };
        r.finish()?;
        let state = Self {
            pin,
            heads,
            pair_clock,
            obligations,
            obligation_clock,
            check_clock,
        };
        validate_persistent_relationships(&state)?;
        Ok(state)
    }
}

fn read_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
) -> Result<Vec<u8>, ReconciliationError> {
    let mut options = BoundedReadOptions::new(8192, Some(MAX_STATE_BYTES));
    options.clamp_to_adapter_max = true;
    match read_bounded_object(storage, path, options) {
        Ok(output) => Ok(output.bytes),
        Err(BoundedReadError::NotFoundAtStart | BoundedReadError::NotFoundMidRead) => {
            Err(StorageFailure::NotFound.into())
        }
        Err(
            BoundedReadError::ZeroReadBound
            | BoundedReadError::SizeLimitExceeded { .. }
            | BoundedReadError::OffsetOverflow { .. }
            | BoundedReadError::ProtocolCountViolation { .. },
        ) => Err(ReconciliationError::Malformed("stateRead")),
        Err(BoundedReadError::Storage(error)) => Err(error.into()),
    }
}

/// Durable witness/intake reconciliation client.
#[derive(Debug)]
pub struct WitnessIntakeReconciliation<S> {
    storage: S,
    paths: ReconciliationPaths,
    pin: WitnessIntakeReconciliationPin,
    state_head: Option<PublishReceipt>,
    pending_state: Option<PendingState>,
    heads: Vec<HeadEvidence>,
    pair_clock: Option<PairClock>,
    obligations: BTreeMap<ObligationKey, ObligationRecord>,
    obligation_clock: Option<ObligationClock>,
    check_clock: Option<CheckClock>,
}

impl<S: StorageFs> WitnessIntakeReconciliation<S> {
    /// Bootstraps a cold client. No clock or quorum is invented, so protected writes start refused.
    pub fn bootstrap(
        mut storage: S,
        paths: ReconciliationPaths,
        pin: WitnessIntakeReconciliationPin,
    ) -> Result<Self, ReconciliationError> {
        pin.validate()?;
        let state = DurableState {
            pin: pin.clone(),
            heads: Vec::new(),
            pair_clock: None,
            obligations: BTreeMap::new(),
            obligation_clock: None,
            check_clock: None,
        };
        let receipt = storage.publish(paths.state(), &state.encode()?, PublishMode::NoReplace)?;
        storage.sync_dir(&paths.state().parent())?;
        Ok(Self {
            storage,
            paths,
            pin,
            state_head: Some(receipt),
            pending_state: None,
            heads: Vec::new(),
            pair_clock: None,
            obligations: BTreeMap::new(),
            obligation_clock: None,
            check_clock: None,
        })
    }

    /// Opens and validates the complete durable reconciliation state.
    pub fn open(
        mut storage: S,
        paths: ReconciliationPaths,
        pin: WitnessIntakeReconciliationPin,
    ) -> Result<Self, ReconciliationError> {
        pin.validate()?;
        let metadata = storage.stat(paths.state())?;
        let bytes = read_object(&mut storage, paths.state())?;
        let after_read = storage.stat(paths.state())?;
        if after_read.generation != metadata.generation || after_read.fence != metadata.fence {
            return Err(ReconciliationError::Conflict("stateGeneration"));
        }
        let state = DurableState::decode(&bytes)?;
        if state.pin != pin {
            return Err(ReconciliationError::Conflict("pin"));
        }
        storage.sync_dir(&paths.state().parent())?;
        Ok(Self {
            storage,
            paths,
            pin,
            state_head: Some(PublishReceipt {
                generation: metadata.generation,
                fence: metadata.fence,
            }),
            pending_state: None,
            heads: state.heads,
            pair_clock: state.pair_clock,
            obligations: state.obligations,
            obligation_clock: state.obligation_clock,
            check_clock: state.check_clock,
        })
    }

    /// Borrows storage mutably for deterministic fault injection.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes the client and returns its storage adapter.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Current complete-pair clock, independently tracked from witness and check evidence.
    pub const fn pair_clock(&self) -> Option<&PairClock> {
        self.pair_clock.as_ref()
    }

    /// Current obligation coverage watermark, independently tracked from pair and check evidence.
    pub const fn obligation_clock(&self) -> Option<(&u64, &TypedId)> {
        match &self.obligation_clock {
            Some(clock) => Some((&clock.covered_through_ms, &clock.covering_head)),
            None => None,
        }
    }

    /// Current live monitor-check quorum clock.
    pub fn check_clock(&self) -> Option<&MonitorCheckQuorum> {
        self.check_clock.as_ref().map(|clock| &clock.quorum)
    }

    /// Number of unresolved intake obligations.
    pub fn uncovered_obligation_count(&self) -> usize {
        self.obligations
            .values()
            .filter(|record| record.coverage.is_none())
            .count()
    }

    /// Rotates the witness roster pin to a verified successor epoch.
    ///
    /// Operator identities and quorum shape must be unchanged, as enforced for
    /// the roster lineage by `VerifiedRosterEpoch`. Retained historical head
    /// evidence, obligation records, obligation coverage and the complete-pair
    /// clock carry forward because they are facts about exact native heads. The
    /// live monitor-check clock does not carry forward: it names the old roster
    /// digest and epoch, so a fresh successor-epoch check quorum is required
    /// before any protected write can become affirmative. Repeating the same
    /// verified rotation is inert; a gap, rollback, changed shape or changed
    /// operator set is refused without mutation.
    pub fn rotate_witness_roster(
        &mut self,
        verified: &VerifiedRosterEpoch,
    ) -> Result<ReconciliationMutationOutcome, ReconciliationError> {
        self.finish_pending_state()?;
        let roster = verified.roster();
        if self.pin.roster_epoch == roster.epoch && self.pin.roster_hash == verified.roster_digest()
        {
            return Ok(ReconciliationMutationOutcome::Replayed);
        }
        let expected_epoch = self
            .pin
            .roster_epoch
            .checked_add(1)
            .ok_or(ReconciliationError::Malformed("rosterEpochOverflow"))?;
        let operators: Vec<[u8; 16]> = roster
            .operators
            .iter()
            .map(|operator| operator.id)
            .collect();
        if roster.epoch != expected_epoch
            || roster.origin != self.pin.origin
            || roster.q != self.pin.quorum_q
            || roster.f != self.pin.fault_f
            || operators != self.pin.roster_operators
        {
            return Err(ReconciliationError::ScopeMismatch);
        }
        let mut next_pin = self.pin.clone();
        next_pin.roster_hash = verified.roster_digest();
        next_pin.roster_epoch = roster.epoch;
        let mut candidate = self.current_state();
        candidate.pin = next_pin.clone();
        candidate.check_clock = None;
        validate_persistent_relationships(&candidate)?;
        self.publish_candidate(candidate)?;
        self.pin = next_pin;
        Ok(ReconciliationMutationOutcome::Recorded)
    }

    /// Records one independently gossiped witness evidence object.
    ///
    /// The same immutable evidence ID replays inertly.  Independent objects for
    /// the same exact head combine by distinct roster operator, including when
    /// they arrive out of order or through different gossip paths.  A different
    /// head shape at an existing heartbeat serial is a conflict and leaves the
    /// durable state unchanged.
    pub fn observe_witness_gossip(
        &mut self,
        gossip: &WitnessGossip,
    ) -> Result<WitnessGossipReport, ReconciliationError> {
        self.finish_pending_state()?;
        self.validate_gossip_scope(gossip)?;
        gossip.head.validate_shape(&self.pin)?;
        validate_native_id(&self.pin, &gossip.evidence_id)?;
        if !self.pin.has_operator(&gossip.operator) {
            return Err(ReconciliationError::UnknownOperator);
        }

        if let Some((other_head, other_operator)) = self.find_evidence(&gossip.evidence_id) {
            if other_head == gossip.head.head && other_operator == gossip.operator {
                let index = self
                    .head_index_by_id(&gossip.head.head)
                    .ok_or(ReconciliationError::Conflict("evidenceIndex"))?;
                let operators = &self
                    .heads
                    .get(index)
                    .ok_or(ReconciliationError::Conflict("evidenceIndex"))?
                    .operators;
                return Ok(WitnessGossipReport {
                    outcome: WitnessGossipOutcome::Replayed,
                    operator_count: u64::try_from(operators.len()).unwrap_or(u64::MAX),
                    quorum_met: self.pin.quorum_size(operators),
                    link_status: self.link_status_for_index(index),
                });
            }
            return Err(ReconciliationError::Conflict("gossipEvidence"));
        }

        let mut candidate = self.current_state();
        let index = match candidate.heads.binary_search_by(|evidence| {
            evidence
                .head
                .heartbeat_serial
                .cmp(&gossip.head.heartbeat_serial)
        }) {
            Ok(index) => index,
            Err(index) => {
                if candidate.heads.len() >= MAX_TRACKED_HEADS {
                    return Err(ReconciliationError::WitnessCapacity);
                }
                let evidence = HeadEvidence {
                    head: gossip.head.clone(),
                    operators: BTreeSet::new(),
                    evidence: BTreeMap::new(),
                };
                candidate.heads.insert(index, evidence);
                index
            }
        };
        let Some(evidence) = candidate.heads.get_mut(index) else {
            return Err(ReconciliationError::Conflict("headIndex"));
        };
        if evidence.head != gossip.head {
            return Err(ReconciliationError::ConflictingHead);
        }
        if evidence.evidence.len() >= MAX_GOSSIP_EVIDENCE_PER_HEAD {
            return Err(ReconciliationError::WitnessCapacity);
        }
        evidence.operators.insert(gossip.operator);
        evidence
            .evidence
            .insert(gossip.evidence_id.clone(), gossip.operator);
        validate_head_sequence(&candidate.heads)?;
        validate_persistent_relationships(&candidate)?;
        self.publish_candidate(candidate)?;

        let index = self
            .head_index_by_id(&gossip.head.head)
            .ok_or(ReconciliationError::Conflict("headIndex"))?;
        let operators = &self
            .heads
            .get(index)
            .ok_or(ReconciliationError::Conflict("headIndex"))?
            .operators;
        Ok(WitnessGossipReport {
            outcome: WitnessGossipOutcome::Stored,
            operator_count: u64::try_from(operators.len()).unwrap_or(u64::MAX),
            quorum_met: self.pin.quorum_size(operators),
            link_status: self.link_status_for_index(index),
        })
    }

    /// Records complete-pair clocks supplied by publication recovery inspection.
    ///
    /// The input must exact-match a retained witnessed complete-pair head.  This
    /// clock does not advance merely because witness gossip exists, and witness
    /// gossip is not refreshed merely because the pair clock advances.
    pub fn observe_pair_clock(
        &mut self,
        observation: &PairClockObservation,
    ) -> Result<ReconciliationMutationOutcome, ReconciliationError> {
        self.finish_pending_state()?;
        self.validate_pair_scope(observation)?;
        let clock = self.decode_pair_clock_observation(observation)?;
        if let Some(current) = &self.pair_clock {
            if *current == clock {
                return Ok(ReconciliationMutationOutcome::Replayed);
            }
            if clock.heartbeat_serial < current.heartbeat_serial {
                return Ok(ReconciliationMutationOutcome::Superseded);
            }
            if clock.heartbeat_serial == current.heartbeat_serial {
                return Err(ReconciliationError::PairClockMismatch);
            }
        }
        let mut candidate = self.current_state();
        candidate.pair_clock = Some(clock);
        validate_persistent_relationships(&candidate)?;
        self.publish_candidate(candidate)?;
        Ok(ReconciliationMutationOutcome::Recorded)
    }

    /// Records a verified intake-ticket obligation without touching pair/check clocks.
    pub fn observe_obligation(
        &mut self,
        obligation: &IntakeObligation,
    ) -> Result<ReconciliationMutationOutcome, ReconciliationError> {
        self.finish_pending_state()?;
        validate_obligation(&self.pin, obligation)?;
        let key = ObligationKey::of(obligation);
        if let Some(existing) = self.obligations.get(&key) {
            if existing.obligation == *obligation {
                return Ok(ReconciliationMutationOutcome::Replayed);
            }
            return Err(ReconciliationError::ObligationConflict);
        }
        if self.obligations.len() >= MAX_TRACKED_OBLIGATIONS {
            return Err(ReconciliationError::ObligationCapacity);
        }
        let mut candidate = self.current_state();
        candidate.obligations.insert(
            key,
            ObligationRecord {
                obligation: obligation.clone(),
                coverage: None,
            },
        );
        validate_persistent_relationships(&candidate)?;
        self.publish_candidate(candidate)?;
        Ok(ReconciliationMutationOutcome::Recorded)
    }

    /// Marks one verified obligation covered and advances only the obligation clock.
    ///
    /// Coverage must reach the end of the obligation's first independent
    /// observation and must be backed by a complete-pair clock at or beyond the
    /// covering head.  Witness gossip alone cannot retire the obligation.
    pub fn cover_obligation(
        &mut self,
        coverage: &ObligationCoverage,
    ) -> Result<ReconciliationMutationOutcome, ReconciliationError> {
        self.finish_pending_state()?;
        if coverage.domain != self.pin.domain || coverage.account != self.pin.account {
            return Err(ReconciliationError::ScopeMismatch);
        }
        validate_native_id(&self.pin, &coverage.covering_head)?;
        let key = ObligationKey {
            account: coverage.account,
            serial: coverage.serial,
        };
        let Some(existing) = self.obligations.get(&key) else {
            return Err(ReconciliationError::UnknownObligation);
        };
        if let Some(current) = &existing.coverage {
            if *current == *coverage {
                return Ok(ReconciliationMutationOutcome::Replayed);
            }
            return Err(ReconciliationError::ObligationConflict);
        }
        if coverage.covered_through_ms < existing.obligation.first_observation.end_ms() {
            return Err(ReconciliationError::InsufficientCoverage);
        }
        let Some(covering) = self
            .heads
            .iter()
            .find(|evidence| evidence.head.head == coverage.covering_head)
        else {
            return Err(ReconciliationError::UnknownWitnessedHead);
        };
        let Some(pair_clock) = &self.pair_clock else {
            return Err(ReconciliationError::InsufficientCoverage);
        };
        let covering_index = self
            .head_index_by_id(&coverage.covering_head)
            .ok_or(ReconciliationError::UnknownWitnessedHead)?;
        if !matches!(
            self.link_status_for_index(covering_index),
            QuorumLinkStatus::ChainRoot | QuorumLinkStatus::Linked
        ) {
            return Err(ReconciliationError::InsufficientCoverage);
        }
        if covering.head.covered_through_ms != coverage.covered_through_ms
            || pair_clock.heartbeat_serial < covering.head.heartbeat_serial
            || pair_clock.covered_through_ms < coverage.covered_through_ms
        {
            return Err(ReconciliationError::InsufficientCoverage);
        }

        let mut candidate = self.current_state();
        let Some(record) = candidate.obligations.get_mut(&key) else {
            return Err(ReconciliationError::UnknownObligation);
        };
        record.coverage = Some(coverage.clone());
        let advance = candidate
            .obligation_clock
            .as_ref()
            .is_none_or(|clock| coverage.covered_through_ms > clock.covered_through_ms);
        if advance {
            candidate.obligation_clock = Some(ObligationClock {
                covered_through_ms: coverage.covered_through_ms,
                covering_head: coverage.covering_head.clone(),
            });
        }
        validate_persistent_relationships(&candidate)?;
        self.publish_candidate(candidate)?;
        Ok(ReconciliationMutationOutcome::Recorded)
    }

    /// Records or combines a write-enabling live monitor-check quorum.
    ///
    /// Exact replay is inert.  A later independently gathered quorum for the
    /// same challenge and interval unions operators without changing the check
    /// time.  A newer interval replaces the check clock; an older interval is
    /// superseded.  Conflicting exact-time evidence is refused before mutation.
    pub fn observe_check_quorum(
        &mut self,
        quorum: &MonitorCheckQuorum,
    ) -> Result<ReconciliationMutationOutcome, ReconciliationError> {
        self.finish_pending_state()?;
        validate_check(&self.pin, quorum)?;
        if let Some(current) = &self.check_clock {
            if current.quorum == *quorum {
                return Ok(ReconciliationMutationOutcome::Replayed);
            }
            let same_interval = current.quorum.interval == quorum.interval;
            let same_subject = current.quorum.note_digest32 == quorum.note_digest32
                && current.quorum.j_head == quorum.j_head
                && current.quorum.cut_size == quorum.cut_size
                && current.quorum.cut_root == quorum.cut_root
                && current.quorum.policy == quorum.policy;
            if same_interval && !same_subject {
                return Err(ReconciliationError::ConflictingCheck);
            }
            if same_interval && !current.quorum.operators.is_superset(&quorum.operators) {
                let mut candidate = self.current_state();
                let mut combined = quorum.clone();
                combined
                    .operators
                    .extend(current.quorum.operators.iter().copied());
                candidate.check_clock = Some(CheckClock { quorum: combined });
                validate_persistent_relationships(&candidate)?;
                self.publish_candidate(candidate)?;
                return Ok(ReconciliationMutationOutcome::Recorded);
            }
            if quorum.interval.end_ms() < current.quorum.interval.end_ms()
                || (quorum.interval.end_ms() == current.quorum.interval.end_ms()
                    && quorum.interval.start_ms() <= current.quorum.interval.start_ms())
            {
                return Ok(ReconciliationMutationOutcome::Superseded);
            }
        }
        let mut candidate = self.current_state();
        candidate.check_clock = Some(CheckClock {
            quorum: quorum.clone(),
        });
        validate_persistent_relationships(&candidate)?;
        self.publish_candidate(candidate)?;
        Ok(ReconciliationMutationOutcome::Recorded)
    }

    /// Verifies one retained exact historical head without consulting current freshness.
    ///
    /// This method is deliberately available when the live-check clock is absent,
    /// stale or unknown.  It is evidence about history, not permission to write.
    pub fn verify_historical(&self, head: &TypedId) -> HistoricalVerification {
        let Some(index) = self.head_index_by_id(head) else {
            return HistoricalVerification {
                verified: false,
                head: None,
                operator_count: 0,
                chain_intersection_size: None,
                unknown_reason: Some(HistoricalUnknownReason::UnknownHead),
            };
        };
        let evidence = match self.heads.get(index) {
            Some(evidence) => evidence,
            None => {
                return HistoricalVerification {
                    verified: false,
                    head: None,
                    operator_count: 0,
                    chain_intersection_size: None,
                    unknown_reason: Some(HistoricalUnknownReason::UnknownHead),
                };
            }
        };
        let operator_count = u64::try_from(evidence.operators.len()).unwrap_or(u64::MAX);
        if !self.pin.quorum_size(&evidence.operators) {
            return HistoricalVerification {
                verified: false,
                head: Some(evidence.head.clone()),
                operator_count,
                chain_intersection_size: None,
                unknown_reason: Some(HistoricalUnknownReason::QuorumNotMet),
            };
        }
        let (status, intersection) = self.link_status_and_intersection(index);
        let verified = matches!(
            status,
            QuorumLinkStatus::ChainRoot | QuorumLinkStatus::Linked
        );
        HistoricalVerification {
            verified,
            head: Some(evidence.head.clone()),
            operator_count,
            chain_intersection_size: intersection,
            unknown_reason: (!verified)
                .then_some(HistoricalUnknownReason::InsufficientIntersection),
        }
    }

    /// Evaluates a protected write fail-closed against the three independent clocks.
    ///
    /// No clock is allowed to substitute for another: a fresh check does not
    /// cover an obligation, a complete pair does not prove a live intake quorum,
    /// and a covered obligation does not refresh either time clock.  Unknown is
    /// refusal, never a partial grant.
    pub fn evaluate_protected_write(&self, now: TimeIntervalMs) -> ProtectedWriteEvaluation {
        let mut refusals = BTreeSet::new();
        let pair_status = match &self.pair_clock {
            Some(clock) => classify_point_age(now, clock.checkpoint_ms, self.pin.pair_max_age_ms),
            None => ReconciliationClockStatus::Unknown,
        };
        match pair_status {
            ReconciliationClockStatus::Affirmative => {}
            ReconciliationClockStatus::Stale => {
                refusals.insert(ProtectedWriteRefusal::PairClockStale);
            }
            ReconciliationClockStatus::Unknown => {
                refusals.insert(ProtectedWriteRefusal::PairClockUnknown);
            }
        }

        let obligation_status = if self.uncovered_obligation_count() == 0 {
            ReconciliationClockStatus::Affirmative
        } else {
            refusals.insert(ProtectedWriteRefusal::UncoveredObligations);
            ReconciliationClockStatus::Unknown
        };

        let check_status = match &self.check_clock {
            Some(clock) => match checked_age_interval(now, clock.quorum.interval) {
                Some(age) => classify_age(age, self.pin.check_max_age_ms),
                None => ReconciliationClockStatus::Unknown,
            },
            None => ReconciliationClockStatus::Unknown,
        };
        match check_status {
            ReconciliationClockStatus::Affirmative => {}
            ReconciliationClockStatus::Stale => {
                refusals.insert(ProtectedWriteRefusal::CheckClockStale);
            }
            ReconciliationClockStatus::Unknown => {
                refusals.insert(ProtectedWriteRefusal::CheckClockUnknown);
            }
        }

        let newest = self.newest_quorum_head();
        let Some((index, witness_operators)) = newest else {
            refusals.insert(ProtectedWriteRefusal::NoWitnessQuorum);
            return self.write_evaluation(
                pair_status,
                obligation_status,
                check_status,
                None,
                refusals,
            );
        };
        let (link_status, _) = self.link_status_and_intersection(index);
        if !matches!(
            link_status,
            QuorumLinkStatus::ChainRoot | QuorumLinkStatus::Linked
        ) {
            refusals.insert(ProtectedWriteRefusal::QuorumIntersectionUnknown);
        }
        let newest_quorum_serial = self
            .heads
            .get(index)
            .map(|evidence| evidence.head.heartbeat_serial)
            .unwrap_or(0);
        if self
            .heads
            .iter()
            .any(|evidence| evidence.head.heartbeat_serial > newest_quorum_serial)
        {
            refusals.insert(ProtectedWriteRefusal::WitnessHeadReconciliationUnknown);
        }

        let Some(witnessed) = self.heads.get(index).map(|evidence| &evidence.head) else {
            return self.write_evaluation(
                pair_status,
                obligation_status,
                check_status,
                None,
                refusals,
            );
        };
        if self
            .pair_clock
            .as_ref()
            .is_none_or(|clock| clock.head != witnessed.head)
        {
            refusals.insert(ProtectedWriteRefusal::PairClockUnknown);
        }

        let intersection = self.check_clock.as_ref().map(|check| {
            if check.quorum.note_digest32 != witnessed.publication_note_digest32
                || check.quorum.cut_size != witnessed.native_size
                || check.quorum.cut_root != witnessed.native_root
            {
                refusals.insert(ProtectedWriteRefusal::WitnessCheckMismatch);
            }
            quorum_intersection_size(witness_operators, &check.quorum.operators)
        });
        match intersection {
            Some(size) if size >= self.pin.required_intersection() => {}
            _ => {
                refusals.insert(ProtectedWriteRefusal::QuorumIntersectionUnknown);
            }
        }
        self.write_evaluation(
            pair_status,
            obligation_status,
            check_status,
            intersection,
            refusals,
        )
    }

    fn write_evaluation(
        &self,
        pair_status: ReconciliationClockStatus,
        obligation_status: ReconciliationClockStatus,
        check_status: ReconciliationClockStatus,
        intersection: Option<u64>,
        refusals: BTreeSet<ProtectedWriteRefusal>,
    ) -> ProtectedWriteEvaluation {
        let decision = if refusals.is_empty() {
            ProtectedWriteDecision::Allowed
        } else {
            ProtectedWriteDecision::Refused
        };
        ProtectedWriteEvaluation {
            decision,
            pair_clock: pair_status,
            obligation_clock: obligation_status,
            check_clock: check_status,
            witness_check_intersection_size: intersection,
            refusals: refusals.into_iter().collect(),
        }
    }

    fn validate_gossip_scope(&self, gossip: &WitnessGossip) -> Result<(), ReconciliationError> {
        if gossip.domain != self.pin.domain
            || gossip.origin != self.pin.origin
            || gossip.roster_hash != self.pin.roster_hash
            || gossip.roster_epoch != self.pin.roster_epoch
        {
            return Err(ReconciliationError::ScopeMismatch);
        }
        Ok(())
    }

    fn validate_pair_scope(
        &self,
        observation: &PairClockObservation,
    ) -> Result<(), ReconciliationError> {
        if observation.domain != self.pin.domain
            || observation.origin != self.pin.origin
            || observation.roster_hash != self.pin.roster_hash
            || observation.roster_epoch != self.pin.roster_epoch
        {
            return Err(ReconciliationError::ScopeMismatch);
        }
        Ok(())
    }

    fn decode_pair_clock_observation(
        &self,
        observation: &PairClockObservation,
    ) -> Result<PairClock, ReconciliationError> {
        validate_native_id(&self.pin, &observation.head)?;
        let Some(evidence) = self
            .heads
            .iter()
            .find(|evidence| evidence.head.head == observation.head)
        else {
            return Err(ReconciliationError::UnknownWitnessedHead);
        };
        let clocks = &observation.clocks;
        let (Some(checkpoint_ms), Some(heartbeat_serial)) =
            (clocks.checkpoint_ms, clocks.heartbeat_serial)
        else {
            return Err(ReconciliationError::IncompletePairClock);
        };
        if clocks.complete_tree_root.len() != SHA256_ROOT_BYTES {
            return Err(ReconciliationError::Malformed("pairRoot"));
        }
        let mut complete_tree_root = [0u8; SHA256_ROOT_BYTES];
        complete_tree_root.copy_from_slice(&clocks.complete_tree_root);
        let clock = PairClock {
            head: observation.head.clone(),
            complete_tree_size: clocks.complete_tree_size,
            complete_tree_root,
            covered_through_ms: clocks.covered_through_ms,
            checkpoint_ms,
            heartbeat_serial,
            next_idle_tick_ms: clocks.next_idle_tick_ms,
        };
        if !validate_clock_matches_head(&evidence.head, &clock) {
            return Err(ReconciliationError::PairClockMismatch);
        }
        if let Some(current) = &self.pair_clock {
            if heartbeat_serial > current.heartbeat_serial
                && clock.covered_through_ms < current.covered_through_ms
            {
                return Err(ReconciliationError::PairClockMismatch);
            }
            if clock.next_idle_tick_ms < current.next_idle_tick_ms {
                return Err(ReconciliationError::PairClockMismatch);
            }
        }
        Ok(clock)
    }

    fn find_evidence(&self, evidence_id: &TypedId) -> Option<(TypedId, [u8; 16])> {
        for evidence in &self.heads {
            if let Some(operator) = evidence.evidence.get(evidence_id) {
                return Some((evidence.head.head.clone(), *operator));
            }
        }
        None
    }

    fn head_index_by_id(&self, head: &TypedId) -> Option<usize> {
        self.heads
            .iter()
            .position(|evidence| evidence.head.head == *head)
    }

    fn quorum_head_indices(&self) -> Vec<usize> {
        self.heads
            .iter()
            .enumerate()
            .filter(|(_, evidence)| self.pin.quorum_size(&evidence.operators))
            .map(|(index, _)| index)
            .collect()
    }

    fn newest_quorum_head(&self) -> Option<(usize, &BTreeSet<[u8; 16]>)> {
        self.quorum_head_indices().last().and_then(|index| {
            self.heads
                .get(*index)
                .map(|evidence| (*index, &evidence.operators))
        })
    }

    fn link_status_and_intersection(&self, index: usize) -> (QuorumLinkStatus, Option<u64>) {
        let Some(evidence) = self.heads.get(index) else {
            return (QuorumLinkStatus::QuorumNotMet, None);
        };
        if !self.pin.quorum_size(&evidence.operators) {
            return (QuorumLinkStatus::QuorumNotMet, None);
        }
        let quorum_indices = self.quorum_head_indices();
        let Some(position) = quorum_indices
            .iter()
            .position(|candidate| *candidate == index)
        else {
            return (QuorumLinkStatus::QuorumNotMet, None);
        };
        if position == 0 {
            return (QuorumLinkStatus::ChainRoot, None);
        }
        let Some(previous_index) = quorum_indices.get(position.saturating_sub(1)) else {
            return (QuorumLinkStatus::QuorumNotMet, None);
        };
        let Some(previous) = self.heads.get(*previous_index) else {
            return (QuorumLinkStatus::QuorumNotMet, None);
        };
        let intersection = quorum_intersection_size(&previous.operators, &evidence.operators);
        if intersection >= self.pin.required_intersection() {
            (QuorumLinkStatus::Linked, Some(intersection))
        } else {
            (
                QuorumLinkStatus::InsufficientIntersection,
                Some(intersection),
            )
        }
    }

    fn link_status_for_index(&self, index: usize) -> QuorumLinkStatus {
        self.link_status_and_intersection(index).0
    }

    fn current_state(&self) -> DurableState {
        DurableState {
            pin: self.pin.clone(),
            heads: self.heads.clone(),
            pair_clock: self.pair_clock.clone(),
            obligations: self.obligations.clone(),
            obligation_clock: self.obligation_clock.clone(),
            check_clock: self.check_clock.clone(),
        }
    }

    fn commit_state(&mut self, state: DurableState) {
        self.heads = state.heads;
        self.pair_clock = state.pair_clock;
        self.obligations = state.obligations;
        self.obligation_clock = state.obligation_clock;
        self.check_clock = state.check_clock;
    }

    fn finish_pending_state(&mut self) -> Result<(), ReconciliationError> {
        let Some(pending) = self.pending_state.clone() else {
            return Ok(());
        };
        let metadata = self.storage.stat(self.paths.state())?;
        if metadata.generation != pending.receipt.generation
            || metadata.fence != pending.receipt.fence
        {
            return Err(ReconciliationError::Conflict("pendingState"));
        }
        let stored = read_object(&mut self.storage, self.paths.state())?;
        if stored != pending.candidate.encode()? {
            return Err(ReconciliationError::Conflict("pendingState"));
        }
        self.storage.sync_dir(&self.paths.state().parent())?;
        self.state_head = Some(pending.receipt);
        self.commit_state(pending.candidate);
        self.pending_state = None;
        Ok(())
    }

    fn publish_candidate(&mut self, candidate: DurableState) -> Result<(), ReconciliationError> {
        if let Some(pending) = &self.pending_state {
            if pending.candidate != candidate {
                return Err(ReconciliationError::Conflict("pendingState"));
            }
        }
        if self.pending_state.is_some() {
            return self.finish_pending_state();
        }
        let current = self.current_state();
        if self.state_head.is_some() && candidate == current {
            return Ok(());
        }
        let bytes = candidate.encode()?;
        let mode = match self.state_head {
            Some(head) => PublishMode::ReplaceExpected {
                generation: head.generation,
                fence: head.fence,
            },
            None => PublishMode::NoReplace,
        };
        let receipt = self.storage.publish(self.paths.state(), &bytes, mode)?;
        self.pending_state = Some(PendingState { receipt, candidate });
        self.finish_pending_state()
    }
}

fn validate_head_sequence(heads: &[HeadEvidence]) -> Result<(), ReconciliationError> {
    for pair in heads.windows(2) {
        let Some(prior) = pair.first() else {
            continue;
        };
        let Some(next) = pair.get(1) else {
            continue;
        };
        if next.head.heartbeat_serial <= prior.head.heartbeat_serial
            || next.head.anchor_position <= prior.head.anchor_position
            || next.head.dependent_position <= prior.head.dependent_position
            || next.head.publication_size <= prior.head.publication_size
            || next.head.native_size < prior.head.native_size
            || (next.head.native_size == prior.head.native_size
                && next.head.native_root != prior.head.native_root)
            || next.head.checkpoint_ms < prior.head.checkpoint_ms
            || next.head.covered_through_ms < prior.head.covered_through_ms
        {
            return Err(ReconciliationError::NonMonotonicHead);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{PublishMode, PublishReceipt, StorageObjectMetadata};

    struct NoStorage;

    impl StorageFs for NoStorage {
        fn read_at(
            &mut self,
            _path: &StoragePath,
            _offset: u64,
            _buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            Err(StorageFailure::NotFound)
        }

        fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
            Err(StorageFailure::NotFound)
        }

        fn create_exclusive(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            Err(StorageFailure::AlreadyExists)
        }

        fn publish(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
            _mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            Err(StorageFailure::Corrupted)
        }

        fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
            Ok(())
        }
    }

    fn interval(lo: u64, hi: u64) -> TimeIntervalMs {
        TimeIntervalMs::new(lo, hi).expect("test interval")
    }

    fn id(fill: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill; 48],
        }
    }

    fn test_pin() -> WitnessIntakeReconciliationPin {
        WitnessIntakeReconciliationPin {
            domain: [0xd0; 16],
            account: [0xa0; 16],
            origin: b"authority.example/private-c2sp".to_vec(),
            roster_hash: [0x44; 48],
            roster_epoch: 7,
            roster_operators: vec![[1; 16], [2; 16], [3; 16], [4; 16]],
            quorum_q: 3,
            fault_f: 1,
            native_hash: HashAlg::Sha384,
            pair_max_age_ms: 100,
            check_max_age_ms: 50,
        }
    }

    fn head(serial: u64, fill: u8) -> WitnessedPairHead {
        let anchor_position = serial.saturating_sub(1).saturating_mul(2);
        let dependent_position = anchor_position.saturating_add(1);
        let checkpoint_ms = serial.saturating_mul(1_000);
        WitnessedPairHead {
            head: id(fill),
            heartbeat_serial: serial,
            publication_size: dependent_position.saturating_add(1),
            publication_root: [fill; 32],
            publication_note_digest32: [fill.wrapping_add(9); 32],
            native_size: serial.saturating_mul(10),
            native_root: id(fill.wrapping_add(1)),
            anchor_position,
            anchor_payload: id(fill.wrapping_add(2)),
            dependent_position,
            dependent_payload: id(fill.wrapping_add(3)),
            checkpoint_ms,
            covered_through_ms: checkpoint_ms.saturating_sub(10),
        }
    }

    fn operators(count: usize) -> BTreeSet<[u8; 16]> {
        test_pin()
            .roster_operators
            .into_iter()
            .take(count)
            .collect()
    }

    fn pair_clock(head: &WitnessedPairHead) -> PairClock {
        PairClock {
            head: head.head.clone(),
            complete_tree_size: head.publication_size,
            complete_tree_root: head.publication_root,
            covered_through_ms: head.covered_through_ms,
            checkpoint_ms: head.checkpoint_ms,
            heartbeat_serial: head.heartbeat_serial,
            next_idle_tick_ms: 60_000,
        }
    }

    fn check_for(head: &WitnessedPairHead) -> MonitorCheckQuorum {
        MonitorCheckQuorum {
            domain: [0xd0; 16],
            account: [0xa0; 16],
            origin: b"authority.example/private-c2sp".to_vec(),
            roster_hash: [0x44; 48],
            roster_epoch: 7,
            note_digest32: head.publication_note_digest32,
            j_head: id(0x70),
            cut_size: head.native_size,
            cut_root: head.native_root.clone(),
            policy: id(0x71),
            interval: interval(980, 990),
            operators: operators(3),
        }
    }

    fn evidence(head: &WitnessedPairHead) -> HeadEvidence {
        let mut objects = BTreeMap::new();
        for operator in operators(3) {
            objects.insert(id(operator[0].wrapping_add(0x20)), operator);
        }
        HeadEvidence {
            head: head.clone(),
            operators: operators(3),
            evidence: objects,
        }
    }

    fn obligation() -> IntakeObligation {
        IntakeObligation {
            domain: [0xd0; 16],
            account: [0xa0; 16],
            lineage: [0xbb; 16],
            serial: 3,
            stop_payload: id(0x51),
            issue_j_head: id(0x52),
            policy: id(0x53),
            first_observation: interval(950, 960),
            coverage_deadline_ms: 2_000,
        }
    }

    fn coverage(head: &WitnessedPairHead) -> ObligationCoverage {
        ObligationCoverage {
            domain: [0xd0; 16],
            account: [0xa0; 16],
            serial: 3,
            covering_head: head.head.clone(),
            covered_through_ms: head.covered_through_ms,
        }
    }

    fn empty_state() -> DurableState {
        DurableState {
            pin: test_pin(),
            heads: Vec::new(),
            pair_clock: None,
            obligations: BTreeMap::new(),
            obligation_clock: None,
            check_clock: None,
        }
    }

    fn populated_state() -> DurableState {
        let head = head(1, 0x31);
        let mut obligations = BTreeMap::new();
        let obligation = obligation();
        obligations.insert(
            ObligationKey::of(&obligation),
            ObligationRecord {
                obligation,
                coverage: Some(coverage(&head)),
            },
        );
        DurableState {
            pin: test_pin(),
            heads: vec![evidence(&head)],
            pair_clock: Some(pair_clock(&head)),
            obligations,
            obligation_clock: Some(ObligationClock {
                covered_through_ms: head.covered_through_ms,
                covering_head: head.head.clone(),
            }),
            check_clock: Some(CheckClock {
                quorum: check_for(&head),
            }),
        }
    }

    #[test]
    fn durable_state_round_trips_empty_and_populated_forms() {
        let empty = empty_state();
        let encoded = empty.encode().expect("encode empty");
        assert_eq!(DurableState::decode(&encoded).expect("decode empty"), empty);

        let populated = populated_state();
        let encoded = populated.encode().expect("encode populated");
        assert_eq!(
            DurableState::decode(&encoded).expect("decode populated"),
            populated
        );
    }

    #[test]
    fn pin_validation_enforces_exact_quorum_intersection_shape() {
        let mut pin = test_pin();
        pin.quorum_q = 2;
        assert_eq!(
            pin.validate(),
            Err(ReconciliationError::InvalidConfig("quorumIntersection"))
        );

        let mut pin = test_pin();
        pin.fault_f = pin.quorum_q;
        assert_eq!(
            pin.validate(),
            Err(ReconciliationError::InvalidConfig("faults"))
        );

        let mut pin = test_pin();
        pin.roster_operators.push([4; 16]);
        assert_eq!(
            pin.validate(),
            Err(ReconciliationError::InvalidConfig("rosterOperators"))
        );
    }

    #[test]
    fn witnessed_head_shape_requires_adjacent_pair_and_bounded_coverage() {
        let pin = test_pin();
        let mut bad = head(1, 0x40);
        bad.dependent_position = bad.anchor_position;
        assert_eq!(
            bad.validate_shape(&pin),
            Err(ReconciliationError::Malformed("pairPositions"))
        );

        let mut bad = head(1, 0x40);
        bad.covered_through_ms = bad.checkpoint_ms.saturating_add(1);
        assert_eq!(
            bad.validate_shape(&pin),
            Err(ReconciliationError::Malformed("coverage"))
        );

        let mut bad = head(1, 0x40);
        bad.native_root.alg = HashAlg::Sha512;
        assert_eq!(
            bad.validate_shape(&pin),
            Err(ReconciliationError::NativeIdMismatch)
        );
    }

    #[test]
    fn clock_age_classification_uses_whole_uncertainty_interval() {
        assert_eq!(
            classify_point_age(interval(1_010, 1_020), 1_000, 100),
            ReconciliationClockStatus::Affirmative
        );
        assert_eq!(
            classify_point_age(interval(1_050, 1_150), 1_000, 100),
            ReconciliationClockStatus::Unknown
        );
        assert_eq!(
            classify_point_age(interval(1_101, 1_150), 1_000, 100),
            ReconciliationClockStatus::Stale
        );
        assert_eq!(
            classify_point_age(interval(900, 999), 1_000, 100),
            ReconciliationClockStatus::Unknown
        );

        let age = checked_age_interval(interval(1_010, 1_020), interval(980, 990))
            .expect("computable age");
        assert_eq!(age, interval(20, 40));
        assert_eq!(
            classify_age(age, 50),
            ReconciliationClockStatus::Affirmative
        );
        assert_eq!(classify_age(age, 30), ReconciliationClockStatus::Unknown);
        assert_eq!(classify_age(age, 10), ReconciliationClockStatus::Stale);
    }

    #[test]
    fn historical_verification_ignores_live_check_absence() {
        let head = head(1, 0x61);
        let client = WitnessIntakeReconciliation {
            storage: NoStorage,
            paths: ReconciliationPaths::new(StoragePath::parse(b"x").expect("path"))
                .expect("paths"),
            pin: test_pin(),
            state_head: None,
            pending_state: None,
            heads: vec![evidence(&head)],
            pair_clock: None,
            obligations: BTreeMap::new(),
            obligation_clock: None,
            check_clock: None,
        };
        let verification = client.verify_historical(&head.head);
        assert!(verification.verified);
        assert_eq!(verification.operator_count, 3);
        assert_eq!(verification.chain_intersection_size, None);

        let write = client.evaluate_protected_write(interval(1_010, 1_020));
        assert!(!write.write_allowed());
        assert!(write
            .refusals
            .contains(&ProtectedWriteRefusal::PairClockUnknown));
        assert!(write
            .refusals
            .contains(&ProtectedWriteRefusal::CheckClockUnknown));
    }

    #[test]
    fn write_evaluation_requires_exact_witness_pair_and_check_reconciliation() {
        let head = head(1, 0x62);
        let mut check = check_for(&head);
        check.note_digest32 = [0xee; 32];
        let client = WitnessIntakeReconciliation {
            storage: NoStorage,
            paths: ReconciliationPaths::new(StoragePath::parse(b"x").expect("path"))
                .expect("paths"),
            pin: test_pin(),
            state_head: None,
            pending_state: None,
            heads: vec![evidence(&head)],
            pair_clock: Some(pair_clock(&head)),
            obligations: BTreeMap::new(),
            obligation_clock: None,
            check_clock: Some(CheckClock { quorum: check }),
        };
        let evaluation = client.evaluate_protected_write(interval(1_010, 1_020));
        assert!(!evaluation.write_allowed());
        assert_eq!(
            evaluation.witness_check_intersection_size,
            Some(3),
            "operators still intersect even when exact evidence does not reconcile"
        );
        assert!(evaluation
            .refusals
            .contains(&ProtectedWriteRefusal::WitnessCheckMismatch));
    }
}
