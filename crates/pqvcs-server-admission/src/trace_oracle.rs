//! Executable trace oracle for FD-02(B) visibility (M4 task 3.10).
//!
//! The oracle compares an implementation's externally visible status projection
//! with the internal reference trace at the exact serialized pre-state carried
//! by that projection. It does not use wall-clock ordering or network delivery
//! as a durability proxy. A durable internal success requires the persisted
//! promise followed by the serialized HWM transition; external success in the
//! authoritative FD-02(B) profile additionally requires witnessed finality over
//! the contiguous prefix containing both the land and its adjacent issuance
//! seal.
//!
//! FD-02(A)'s promise-plus-HWM point is used only as a comparison floor in the
//! error evidence. There is deliberately no selectable A mode, route mode or
//! test bypass here: a disclosure satisfying only that floor is still rejected
//! as premature until witnessed finality is visible at the projection basis.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_governance::request_index::{RequestScope, RequestToken};
use pqvcs_server_hosted_types::prepare::{
    ConditionalCasInputs, HeadPosition, PreconditionDimension, PrepareError, PreparePrestate,
    UsageCondition,
};
use pqvcs_server_ops::group_boundary::Tuple;

/// Conservative default maximum number of events in one checked trace.
pub const DEFAULT_TRACE_ORACLE_MAX_EVENTS: usize = 4096;

/// Exact pin of immutable bytes whose disclosure or internal binding is compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExactBytesPin {
    /// Native content digest of the exact bytes.
    pub digest: Digest48,
    /// Exact byte length.
    pub len: u64,
}

impl ExactBytesPin {
    /// Constructs an unvalidated pin; the oracle validates it when observed.
    pub const fn new(digest: Digest48, len: u64) -> Self {
        Self { digest, len }
    }
}

/// Exact serialized pre-state for one scoped attempt under which a trace fact or projection was computed.
///
/// `serial` is the domain serialization order used to decide whether a fact is
/// visible at a projection basis. The remaining fields are the semantic, CAS
/// and attempt-reservation inputs cached by prepare and rechecked by the single
/// writer immediately before installation. Equality therefore means exact
/// content equality, not merely equal wall-clock time or equal repository head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerializedPrestate {
    serial: u64,
    journal: PreparePrestate,
    usage_generation: u64,
    usage_sequence: u64,
}

impl SerializedPrestate {
    /// Captures one serialized scheduler sample.
    pub const fn new(
        serial: u64,
        journal: PreparePrestate,
        usage_generation: u64,
        usage_sequence: u64,
    ) -> Self {
        Self {
            serial,
            journal,
            usage_generation,
            usage_sequence,
        }
    }

    /// Monotone domain serialization order.
    pub const fn serial(&self) -> u64 {
        self.serial
    }

    /// Journal, head, policy, deny, quota and head-CAS pre-state.
    pub const fn journal(&self) -> &PreparePrestate {
        &self.journal
    }

    /// Caller-controlled unpublished-work reservation generation.
    pub const fn usage_generation(&self) -> u64 {
        self.usage_generation
    }

    /// Append-only unpublished-work reservation sequence.
    pub const fn usage_sequence(&self) -> u64 {
        self.usage_sequence
    }

    fn same_content_as(&self, other: &Self) -> bool {
        self.journal == other.journal
            && self.usage_generation == other.usage_generation
            && self.usage_sequence == other.usage_sequence
    }
}

/// Stable scoped request identity selected by the immutable request index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TraceAttemptKey {
    /// Stable domain/repository scope.
    pub scope: RequestScope,
    /// Client-selected idempotency token within that scope.
    pub token: RequestToken,
}

impl TraceAttemptKey {
    /// Constructs one scoped attempt key.
    pub const fn new(scope: RequestScope, token: RequestToken) -> Self {
        Self { scope, token }
    }
}

/// Independent admission gate relevant to the trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdmissionGate {
    /// Ordinary admission is open.
    Open,
    /// New ordinary admission is paused; settlement/finality may continue.
    Paused,
    /// Recovery-ready pause substate.
    RecoveryReady,
    /// Fail-stop read-only gate.
    FailStop,
    /// Fork halt gate.
    ForkHalt,
}

/// Causal basis recorded for an internal advancement event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdvancementBasis {
    /// Serialized durable facts: exact compare, durable promise/HWM or verified witness evidence.
    SerializedDurableFacts,
    /// The implementation trace required client/network delivery. This is a mutant input and is always refused.
    NetworkDelivery,
}

/// Observed network outcome. It is diagnostic evidence only and never advances authority state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NetworkDeliveryOutcome {
    /// A response was attempted but lost before delivery.
    ResponseLost,
    /// A response reached the client transport.
    ResponseDelivered,
    /// The client acknowledged or synchronized the response.
    ClientAcknowledged,
}

/// Machine-readable disclosure kind in an externally visible projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DisclosureKind {
    /// Same opaque pending handle required before witnessed finality.
    OpaquePendingHandle,
    /// Persisted signed promise bytes.
    PersistedPromise,
    /// Signed receipt bytes.
    SignedReceipt,
    /// A success flag or successful commit DTO.
    SuccessFlag,
    /// Exposed entry or index.
    EntryOrIndex,
    /// Merge result.
    MergeResult,
    /// Proof bytes.
    ProofBytes,
    /// Tentative head/main exposure.
    TentativeHead,
    /// Finalized head exposure.
    FinalizedHead,
}

impl DisclosureKind {
    /// Stable machine-readable kind name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::OpaquePendingHandle => "opaquePendingHandle",
            Self::PersistedPromise => "persistedPromise",
            Self::SignedReceipt => "signedReceipt",
            Self::SuccessFlag => "successFlag",
            Self::EntryOrIndex => "entryOrIndex",
            Self::MergeResult => "mergeResult",
            Self::ProofBytes => "proofBytes",
            Self::TentativeHead => "tentativeHead",
            Self::FinalizedHead => "finalizedHead",
        }
    }

    const fn success_sensitive(self) -> bool {
        !matches!(self, Self::OpaquePendingHandle)
    }
}

/// Exact externally visible projection payload compared by the oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disclosure {
    /// Opaque pending handle with no success evidence.
    OpaquePendingHandle {
        /// Exact branch-visible opaque handle bytes. The handle carries no state and must remain unchanged before finality.
        handle: ExactBytesPin,
    },
    /// Disclosure of the persisted exact promise bytes.
    PersistedPromise {
        /// Exact bytes exposed.
        bytes: ExactBytesPin,
    },
    /// Disclosure of the signed exact receipt bytes.
    SignedReceipt {
        /// Exact bytes exposed.
        bytes: ExactBytesPin,
    },
    /// Successful status/commit DTO carrying receipt and head evidence.
    SuccessFlag {
        /// Exact receipt bytes implied or exposed.
        receipt: ExactBytesPin,
        /// Head exposed as successful.
        head: HeadPosition,
    },
    /// Exposed entry or index at the named head.
    EntryOrIndex {
        /// Head exposed.
        head: HeadPosition,
    },
    /// Exposed merge result at the named head.
    MergeResult {
        /// Head exposed.
        head: HeadPosition,
    },
    /// Exposed exact proof bytes and associated head.
    ProofBytes {
        /// Exact proof bytes exposed.
        proof: ExactBytesPin,
        /// Head whose proof was exposed.
        head: HeadPosition,
    },
    /// Tentative head/main exposure. This is forbidden in FD-02(B), even after finality.
    TentativeHead {
        /// Head exposed as tentative.
        head: HeadPosition,
        /// Receipt evidence associated with the exposure.
        receipt: ExactBytesPin,
    },
    /// Finalized head exposure.
    FinalizedHead {
        /// Finalized head exposed.
        head: HeadPosition,
        /// Exact receipt evidence associated with the exposure.
        receipt: ExactBytesPin,
    },
}

impl Disclosure {
    /// Machine-independent disclosure kind.
    pub const fn kind(&self) -> DisclosureKind {
        match self {
            Self::OpaquePendingHandle { .. } => DisclosureKind::OpaquePendingHandle,
            Self::PersistedPromise { .. } => DisclosureKind::PersistedPromise,
            Self::SignedReceipt { .. } => DisclosureKind::SignedReceipt,
            Self::SuccessFlag { .. } => DisclosureKind::SuccessFlag,
            Self::EntryOrIndex { .. } => DisclosureKind::EntryOrIndex,
            Self::MergeResult { .. } => DisclosureKind::MergeResult,
            Self::ProofBytes { .. } => DisclosureKind::ProofBytes,
            Self::TentativeHead { .. } => DisclosureKind::TentativeHead,
            Self::FinalizedHead { .. } => DisclosureKind::FinalizedHead,
        }
    }
}

/// Externally visible status projection and the exact pre-state basis at which it was computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusProjection {
    /// Scoped attempt whose status was projected.
    pub key: TraceAttemptKey,
    /// Serialized pre-state basis of the projection cache/status snapshot.
    pub basis: SerializedPrestate,
    /// Exact visible payload classification and pins.
    pub disclosure: Disclosure,
}

/// Observation that prepare compared all conditional inputs at a serialized pre-state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareObservation {
    /// Scoped attempt.
    pub key: TraceAttemptKey,
    /// Pre-state sampled under the serialization point.
    pub prestate: SerializedPrestate,
    /// Exact conditional inputs produced by prepare.
    pub conditional: ConditionalCasInputs,
    /// Native digest of the immutable candidate bytes.
    pub candidate_digest: Vec<u8>,
}

/// Observation that the exact signed promise/receipt bytes were durably persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromiseObservation {
    /// Scoped attempt.
    pub key: TraceAttemptKey,
    /// Serialized pre-state at which persistence completed.
    pub prestate: SerializedPrestate,
    /// Exact persisted promise/receipt bytes.
    pub receipt: ExactBytesPin,
}

/// Observation that the serialized group/HWM transition completed durably.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HwmObservation {
    /// Scoped attempt.
    pub key: TraceAttemptKey,
    /// Serialized pre-state rechecked immediately before install.
    pub prestate: SerializedPrestate,
    /// New ordinary HWM after the complete group.
    pub new_hwm: Tuple,
    /// Absolute journal sequence of the land frame.
    pub land_seq: u64,
    /// Absolute journal sequence of the adjacent issuance seal.
    pub seal_seq: u64,
    /// Exact receipt bytes committed by the group.
    pub receipt: ExactBytesPin,
    /// Repository head produced by the land.
    pub final_head: HeadPosition,
    /// Causal dependency evidence recorded for the advancement.
    pub basis: AdvancementBasis,
}

/// Observation that verified contiguous witness evidence reached finality.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalityObservation {
    /// Scoped attempt.
    pub key: TraceAttemptKey,
    /// Serialized pre-state at which the finality cursor was derived.
    pub prestate: SerializedPrestate,
    /// Verified contiguous witnessed prefix.
    pub covering_prefix: Tuple,
    /// Absolute journal sequence of the land frame.
    pub land_seq: u64,
    /// Absolute journal sequence of the adjacent issuance seal.
    pub seal_seq: u64,
    /// Exact receipt bytes proven final.
    pub receipt: ExactBytesPin,
    /// Exact proof/coverage bytes exposed after finality.
    pub proof: ExactBytesPin,
    /// Final repository head.
    pub final_head: HeadPosition,
    /// Causal dependency evidence recorded for the advancement.
    pub basis: AdvancementBasis,
}

/// Diagnostic network outcome. It never mutates internal oracle facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkObservation {
    /// Scoped attempt.
    pub key: TraceAttemptKey,
    /// Serialized pre-state when the network outcome was observed.
    pub prestate: SerializedPrestate,
    /// Observed outcome.
    pub outcome: NetworkDeliveryOutcome,
}

/// One reference or implementation trace event consumed by the oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceEvent {
    /// Prepare compared its exact cached conditional inputs.
    PrepareCompared(PrepareObservation),
    /// Exact promise bytes became durable.
    PromisePersisted(PromiseObservation),
    /// Complete serialized group/HWM durability advanced.
    HwmAdvanced(HwmObservation),
    /// Verified contiguous witnessed finality advanced.
    WitnessFinalized(FinalityObservation),
    /// Network delivery/acknowledgement occurred or was lost.
    NetworkDelivery(NetworkObservation),
    /// Implementation exposed a status projection.
    StatusProjection(StatusProjection),
    /// Independent admission gate changed. Gate transitions are deliberately not attempt pre-state mutations.
    AdmissionGateChanged {
        /// New gate.
        gate: AdmissionGate,
    },
    /// Process crash marker; durable facts are retained.
    Crash,
    /// Process restart marker after a crash.
    Restart,
}

/// Usage-specific exact compare dimension missing from prepare's public precondition enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UsagePrestateDimension {
    /// Reservation generation changed.
    UsageGeneration,
    /// Append-only reservation sequence changed.
    UsageSequence,
}

impl UsagePrestateDimension {
    /// Stable machine-readable dimension name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UsageGeneration => "usageGeneration",
            Self::UsageSequence => "usageSequence",
        }
    }
}

/// Machine-readable trace-oracle error kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceOracleErrorKind {
    /// Input shape is invalid.
    MalformedInput,
    /// Configured trace/event bound was exceeded.
    BoundExceeded,
    /// Event belongs to a different authority domain.
    WrongDomain,
    /// New ordinary admission was observed while the gate disallowed it.
    AdmissionClosed,
    /// A serialized pre-state moved backwards.
    PrestateRegression,
    /// The same serialization ordinal carried different pre-state content.
    PrestateConflict,
    /// Internal advancement lacked its prepared candidate.
    MissingPreparedCandidate,
    /// A second conflicting preparation was observed for the same scoped candidate.
    ConflictingPreparedCandidate,
    /// Exact prepare conditional inputs did not match the serialized pre-state.
    PreparePrestateMismatch(PreconditionDimension),
    /// Exact unpublished-work condition did not match the serialized pre-state.
    UsagePrestateMismatch(UsagePrestateDimension),
    /// HWM advancement lacked the persisted promise.
    MissingPersistedPromise,
    /// Witness finality lacked the durable HWM transition it finalizes.
    MissingDurableHwm,
    /// Land and issuance seal were not adjacent.
    NonAdjacentSeal,
    /// HWM regression, contradiction or malformed forward transition.
    HwmRegression,
    /// Receipt/promise byte binding mismatch.
    ReceiptBindingMismatch,
    /// Witness evidence did not cover the adjacent land/seal pair.
    WitnessCoverageIncomplete,
    /// Finality regression, contradiction or mismatched final evidence.
    FinalityRegression,
    /// Internal advancement was causally gated on network delivery.
    NetworkDeliveryGate,
    /// The trace exposed a forbidden tentative projection.
    ForbiddenDisclosure(DisclosureKind),
    /// The trace exposed success evidence before witnessed finality.
    PrematureDisclosure {
        /// Disclosure kind exposed too early.
        disclosure: DisclosureKind,
        /// Whether the comparison-only promise-plus-HWM floor was already visible at the projection basis.
        comparison_floor_satisfied: bool,
    },
    /// Pre-finality opaque pending projections were distinguishable.
    PendingProjectionMismatch,
    /// Post-finality disclosure did not match the exact stored bytes/head.
    DisclosureBindingMismatch,
    /// A non-restart event was observed while the traced process was crashed.
    Crashed,
}

impl TraceOracleErrorKind {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput => "ERR_TRACE_ORACLE_MALFORMED_INPUT",
            Self::BoundExceeded => "ERR_TRACE_ORACLE_BOUND_EXCEEDED",
            Self::WrongDomain => "ERR_TRACE_ORACLE_WRONG_DOMAIN",
            Self::AdmissionClosed => "ERR_TRACE_ORACLE_ADMISSION_CLOSED",
            Self::PrestateRegression => "ERR_TRACE_ORACLE_PRESTATE_REGRESSION",
            Self::PrestateConflict => "ERR_TRACE_ORACLE_PRESTATE_CONFLICT",
            Self::MissingPreparedCandidate => "ERR_TRACE_ORACLE_MISSING_PREPARED_CANDIDATE",
            Self::ConflictingPreparedCandidate => "ERR_TRACE_ORACLE_CONFLICTING_PREPARED_CANDIDATE",
            Self::PreparePrestateMismatch(_) => "ERR_TRACE_ORACLE_PREPARE_PRESTATE_MISMATCH",
            Self::UsagePrestateMismatch(_) => "ERR_TRACE_ORACLE_USAGE_PRESTATE_MISMATCH",
            Self::MissingPersistedPromise => "ERR_TRACE_ORACLE_MISSING_PERSISTED_PROMISE",
            Self::MissingDurableHwm => "ERR_TRACE_ORACLE_MISSING_DURABLE_HWM",
            Self::NonAdjacentSeal => "ERR_TRACE_ORACLE_NON_ADJACENT_SEAL",
            Self::HwmRegression => "ERR_TRACE_ORACLE_HWM_REGRESSION",
            Self::ReceiptBindingMismatch => "ERR_TRACE_ORACLE_RECEIPT_BINDING_MISMATCH",
            Self::WitnessCoverageIncomplete => "ERR_TRACE_ORACLE_WITNESS_COVERAGE_INCOMPLETE",
            Self::FinalityRegression => "ERR_TRACE_ORACLE_FINALITY_REGRESSION",
            Self::NetworkDeliveryGate => "ERR_TRACE_ORACLE_NETWORK_DELIVERY_GATE",
            Self::ForbiddenDisclosure(_) => "ERR_TRACE_ORACLE_FORBIDDEN_DISCLOSURE",
            Self::PrematureDisclosure { .. } => "ERR_TRACE_ORACLE_PREMATURE_DISCLOSURE",
            Self::PendingProjectionMismatch => "ERR_TRACE_ORACLE_PENDING_PROJECTION_MISMATCH",
            Self::DisclosureBindingMismatch => "ERR_TRACE_ORACLE_DISCLOSURE_BINDING_MISMATCH",
            Self::Crashed => "ERR_TRACE_ORACLE_CRASHED",
        }
    }
}

/// Exact trace-oracle failure with zero-based event position and stable field/dimension detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceOracleError {
    kind: TraceOracleErrorKind,
    position: usize,
    field: &'static str,
}

impl TraceOracleError {
    /// Machine-readable error kind.
    pub const fn kind(&self) -> &TraceOracleErrorKind {
        &self.kind
    }

    /// Zero-based position of the first rejected event in the oracle stream.
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Stable field or dimension detail.
    pub const fn field(&self) -> &'static str {
        self.field
    }

    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for TraceOracleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:position={}:{}",
            self.code(),
            self.position,
            self.field
        )
    }
}

impl Error for TraceOracleError {}

/// High-level internal state derived by the oracle for one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OracleAttemptState {
    /// No prepared candidate has been observed.
    Absent,
    /// Candidate/promise preparation exists but no durable committed group is visible internally.
    Prepared,
    /// Persisted promise plus complete serialized HWM exist internally.
    DurableCommitted,
    /// Contiguous witnessed finality including the adjacent seal exists.
    WitnessFinalized,
}

/// Aggregate result for a checked trace prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceReport {
    /// Successfully checked events.
    pub events_checked: usize,
    /// Distinct attempts with a prepared candidate.
    pub attempts: usize,
    /// Attempts that reached witnessed finality.
    pub finalized_attempts: usize,
    /// Accepted externally visible projections.
    pub projections_accepted: usize,
}

#[derive(Debug, Clone)]
struct PreparedRecord {
    prestate: SerializedPrestate,
    conditional: ConditionalCasInputs,
    candidate_digest: Vec<u8>,
}

#[derive(Debug, Clone)]
struct PromiseRecord {
    serial: u64,
    receipt: ExactBytesPin,
}

#[derive(Debug, Clone)]
struct HwmRecord {
    serial: u64,
    new_hwm: Tuple,
    land_seq: u64,
    seal_seq: u64,
    receipt: ExactBytesPin,
    final_head: HeadPosition,
}

#[derive(Debug, Clone)]
struct FinalityRecord {
    serial: u64,
    covering_prefix: Tuple,
    land_seq: u64,
    seal_seq: u64,
    receipt: ExactBytesPin,
    proof: ExactBytesPin,
    final_head: HeadPosition,
}

#[derive(Debug, Clone)]
struct AttemptRecord {
    prepared: PreparedRecord,
    promise: Option<PromiseRecord>,
    hwm: Option<HwmRecord>,
    finality: Option<FinalityRecord>,
}

/// Deterministic sans-I/O FD-02(B) trace oracle.
#[derive(Debug, Clone)]
pub struct TraceOracle {
    domain: [u8; 16],
    max_events: usize,
    events_observed: usize,
    projections_accepted: usize,
    gate: AdmissionGate,
    crashed: bool,
    latest_prestates: BTreeMap<TraceAttemptKey, SerializedPrestate>,
    attempts: BTreeMap<TraceAttemptKey, AttemptRecord>,
    pending_handles: BTreeMap<TraceAttemptKey, ExactBytesPin>,
}

impl TraceOracle {
    /// Creates an oracle for one authority domain with conservative limits.
    pub fn new(domain: [u8; 16]) -> Self {
        Self::with_limits(domain, DEFAULT_TRACE_ORACLE_MAX_EVENTS)
    }

    /// Creates an oracle for one authority domain with an explicit event bound.
    pub fn with_limits(domain: [u8; 16], max_events: usize) -> Self {
        Self {
            domain,
            max_events,
            events_observed: 0,
            projections_accepted: 0,
            gate: AdmissionGate::Open,
            crashed: false,
            latest_prestates: BTreeMap::new(),
            attempts: BTreeMap::new(),
            pending_handles: BTreeMap::new(),
        }
    }

    /// Number of successfully accepted events.
    pub const fn events_observed(&self) -> usize {
        self.events_observed
    }

    /// Current independent admission gate.
    pub const fn gate(&self) -> AdmissionGate {
        self.gate
    }

    /// High-level internal state derived for one scoped attempt.
    pub fn attempt_state(&self, key: &TraceAttemptKey) -> OracleAttemptState {
        let Some(record) = self.attempts.get(key) else {
            return OracleAttemptState::Absent;
        };
        if record.finality.is_some() {
            OracleAttemptState::WitnessFinalized
        } else if record.hwm.is_some() {
            OracleAttemptState::DurableCommitted
        } else {
            OracleAttemptState::Prepared
        }
    }

    /// Checks a sequence of events, stopping at the first rejection.
    ///
    /// Event positions in errors are zero-based positions in the oracle stream;
    /// with a fresh oracle they are the positions in `events`.
    pub fn check_trace(&mut self, events: &[TraceEvent]) -> Result<TraceReport, TraceOracleError> {
        for event in events {
            self.observe(event.clone())?;
        }
        Ok(self.report())
    }

    /// Returns an aggregate report for the successfully observed prefix.
    pub fn report(&self) -> TraceReport {
        TraceReport {
            events_checked: self.events_observed,
            attempts: self.attempts.len(),
            finalized_attempts: self
                .attempts
                .values()
                .filter(|record| record.finality.is_some())
                .count(),
            projections_accepted: self.projections_accepted,
        }
    }

    /// Observes one event and compares it against the exact serialized oracle state.
    pub fn observe(&mut self, event: TraceEvent) -> Result<(), TraceOracleError> {
        if self.events_observed >= self.max_events {
            return Err(self.error(TraceOracleErrorKind::BoundExceeded, "events"));
        }
        if self.crashed && !matches!(event, TraceEvent::Restart) {
            return Err(self.error(TraceOracleErrorKind::Crashed, "process"));
        }
        match event {
            TraceEvent::PrepareCompared(observation) => self.observe_prepare(&observation)?,
            TraceEvent::PromisePersisted(observation) => self.observe_promise(&observation)?,
            TraceEvent::HwmAdvanced(observation) => self.observe_hwm(&observation)?,
            TraceEvent::WitnessFinalized(observation) => self.observe_finality(&observation)?,
            TraceEvent::NetworkDelivery(observation) => {
                self.check_key(&observation.key)?;
                self.register_prestate(&observation.key, &observation.prestate)?;
            }
            TraceEvent::StatusProjection(projection) => self.observe_projection(&projection)?,
            TraceEvent::AdmissionGateChanged { gate } => {
                self.gate = gate;
            }
            TraceEvent::Crash => {
                self.crashed = true;
            }
            TraceEvent::Restart => {
                self.crashed = false;
            }
        }
        self.events_observed = self.events_observed.saturating_add(1);
        Ok(())
    }

    fn error(&self, kind: TraceOracleErrorKind, field: &'static str) -> TraceOracleError {
        TraceOracleError {
            kind,
            position: self.events_observed,
            field,
        }
    }

    fn check_key(&self, key: &TraceAttemptKey) -> Result<(), TraceOracleError> {
        if key.scope.domain() != &self.domain {
            Err(self.error(TraceOracleErrorKind::WrongDomain, "scope.domain"))
        } else {
            Ok(())
        }
    }

    fn register_prestate(
        &mut self,
        key: &TraceAttemptKey,
        prestate: &SerializedPrestate,
    ) -> Result<(), TraceOracleError> {
        let Some(latest) = self.latest_prestates.get(key).cloned() else {
            self.latest_prestates.insert(*key, prestate.clone());
            return Ok(());
        };
        if prestate.serial() < latest.serial() {
            return Err(self.error(TraceOracleErrorKind::PrestateRegression, "serial"));
        }
        if prestate.serial() == latest.serial() {
            if prestate.same_content_as(&latest) {
                return Ok(());
            }
            return Err(self.error(TraceOracleErrorKind::PrestateConflict, "prestate"));
        }
        if !content_monotone(&latest, prestate) {
            return Err(self.error(TraceOracleErrorKind::PrestateRegression, "prestate"));
        }
        self.latest_prestates.insert(*key, prestate.clone());
        Ok(())
    }

    fn validate_usage(
        &self,
        usage: UsageCondition,
        prestate: &SerializedPrestate,
    ) -> Result<(), TraceOracleError> {
        if usage.generation != prestate.usage_generation() {
            return Err(self.error(
                TraceOracleErrorKind::UsagePrestateMismatch(
                    UsagePrestateDimension::UsageGeneration,
                ),
                "usageGeneration",
            ));
        }
        if usage.sequence != prestate.usage_sequence() {
            return Err(self.error(
                TraceOracleErrorKind::UsagePrestateMismatch(UsagePrestateDimension::UsageSequence),
                "usageSequence",
            ));
        }
        Ok(())
    }

    fn validate_prepare_compare(
        &self,
        conditional: &ConditionalCasInputs,
        prestate: &SerializedPrestate,
    ) -> Result<(), TraceOracleError> {
        if let Err(error) = conditional.validate_install_prestate(prestate.journal()) {
            if let PrepareError::PreconditionFailed(dimension) = error {
                return Err(self.error(
                    TraceOracleErrorKind::PreparePrestateMismatch(dimension),
                    dimension.code(),
                ));
            }
            return Err(self.error(TraceOracleErrorKind::MalformedInput, "conditionalInputs"));
        }
        self.validate_usage(conditional.usage(), prestate)
    }

    fn observe_prepare(
        &mut self,
        observation: &PrepareObservation,
    ) -> Result<(), TraceOracleError> {
        self.check_key(&observation.key)?;
        if observation.candidate_digest.len() != 48 && observation.candidate_digest.len() != 64 {
            return Err(self.error(TraceOracleErrorKind::MalformedInput, "candidateDigest"));
        }
        self.register_prestate(&observation.key, &observation.prestate)?;
        if self.gate != AdmissionGate::Open && !self.attempts.contains_key(&observation.key) {
            return Err(self.error(TraceOracleErrorKind::AdmissionClosed, "prepare"));
        }
        self.validate_prepare_compare(&observation.conditional, &observation.prestate)?;
        let prepared = PreparedRecord {
            prestate: observation.prestate.clone(),
            conditional: observation.conditional.clone(),
            candidate_digest: observation.candidate_digest.clone(),
        };
        if let Some(existing) = self.attempts.get(&observation.key) {
            if existing.prepared.conditional == prepared.conditional
                && existing.prepared.candidate_digest == prepared.candidate_digest
                && existing
                    .prepared
                    .prestate
                    .same_content_as(&prepared.prestate)
            {
                return Ok(());
            }
            return Err(self.error(
                TraceOracleErrorKind::ConflictingPreparedCandidate,
                "conditionalInputs",
            ));
        }
        self.attempts.insert(
            observation.key,
            AttemptRecord {
                prepared,
                promise: None,
                hwm: None,
                finality: None,
            },
        );
        Ok(())
    }

    fn observe_promise(
        &mut self,
        observation: &PromiseObservation,
    ) -> Result<(), TraceOracleError> {
        self.check_key(&observation.key)?;
        validate_pin(&observation.receipt)
            .map_err(|field| self.error(TraceOracleErrorKind::MalformedInput, field))?;
        self.register_prestate(&observation.key, &observation.prestate)?;
        let Some(record) = self.attempts.get_mut(&observation.key) else {
            return Err(self.error(
                TraceOracleErrorKind::MissingPreparedCandidate,
                "preparedCandidate",
            ));
        };
        if !observation
            .prestate
            .same_content_as(&record.prepared.prestate)
        {
            return Err(self.error(
                TraceOracleErrorKind::PreparePrestateMismatch(PreconditionDimension::Hwm),
                "prestate",
            ));
        }
        match &record.promise {
            Some(existing) if existing.receipt == observation.receipt => Ok(()),
            Some(_) => Err(self.error(TraceOracleErrorKind::ReceiptBindingMismatch, "promise")),
            None => {
                record.promise = Some(PromiseRecord {
                    serial: observation.prestate.serial(),
                    receipt: observation.receipt,
                });
                Ok(())
            }
        }
    }

    fn observe_hwm(&mut self, observation: &HwmObservation) -> Result<(), TraceOracleError> {
        self.check_key(&observation.key)?;
        validate_pin(&observation.receipt)
            .map_err(|field| self.error(TraceOracleErrorKind::MalformedInput, field))?;
        self.register_prestate(&observation.key, &observation.prestate)?;
        if observation.basis == AdvancementBasis::NetworkDelivery {
            return Err(self.error(TraceOracleErrorKind::NetworkDeliveryGate, "hwmAdvancement"));
        }
        let Some(record) = self.attempts.get(&observation.key) else {
            return Err(self.error(
                TraceOracleErrorKind::MissingPreparedCandidate,
                "preparedCandidate",
            ));
        };
        let conditional = record.prepared.conditional.clone();
        let promise_receipt = record.promise.as_ref().map(|promise| promise.receipt);
        let prior_hwm = record.hwm.clone();
        self.validate_prepare_compare(&conditional, &observation.prestate)?;
        let Some(promise_receipt) = promise_receipt else {
            return Err(self.error(TraceOracleErrorKind::MissingPersistedPromise, "promise"));
        };
        if promise_receipt != observation.receipt {
            return Err(self.error(TraceOracleErrorKind::ReceiptBindingMismatch, "receipt"));
        }
        if let Err((kind, field)) = validate_land_seal(
            conditional.old_hwm(),
            &observation.new_hwm,
            observation.land_seq,
            observation.seal_seq,
        ) {
            return Err(self.error(kind, field));
        }
        if observation.final_head.index <= conditional.expected_head().index {
            return Err(self.error(TraceOracleErrorKind::HwmRegression, "finalHead"));
        }
        let hwm = HwmRecord {
            serial: observation.prestate.serial(),
            new_hwm: observation.new_hwm.clone(),
            land_seq: observation.land_seq,
            seal_seq: observation.seal_seq,
            receipt: observation.receipt,
            final_head: observation.final_head.clone(),
        };
        match prior_hwm {
            Some(existing) if same_hwm(&existing, &hwm) => Ok(()),
            Some(_) => Err(self.error(TraceOracleErrorKind::HwmRegression, "hwm")),
            None => {
                let Some(record) = self.attempts.get_mut(&observation.key) else {
                    return Err(self.error(
                        TraceOracleErrorKind::MissingPreparedCandidate,
                        "preparedCandidate",
                    ));
                };
                record.hwm = Some(hwm);
                Ok(())
            }
        }
    }

    fn observe_finality(
        &mut self,
        observation: &FinalityObservation,
    ) -> Result<(), TraceOracleError> {
        self.check_key(&observation.key)?;
        validate_pin(&observation.receipt)
            .map_err(|field| self.error(TraceOracleErrorKind::MalformedInput, field))?;
        validate_pin(&observation.proof)
            .map_err(|field| self.error(TraceOracleErrorKind::MalformedInput, field))?;
        self.register_prestate(&observation.key, &observation.prestate)?;
        if observation.basis == AdvancementBasis::NetworkDelivery {
            return Err(self.error(TraceOracleErrorKind::NetworkDeliveryGate, "witnessFinality"));
        }
        let Some(record) = self.attempts.get_mut(&observation.key) else {
            return Err(self.error(
                TraceOracleErrorKind::MissingPreparedCandidate,
                "preparedCandidate",
            ));
        };
        let Some(hwm) = &record.hwm else {
            return Err(self.error(TraceOracleErrorKind::MissingDurableHwm, "hwm"));
        };
        if hwm.receipt != observation.receipt
            || hwm.final_head != observation.final_head
            || hwm.land_seq != observation.land_seq
            || hwm.seal_seq != observation.seal_seq
        {
            return Err(self.error(TraceOracleErrorKind::FinalityRegression, "finalEvidence"));
        }
        if !covers_land_and_seal(&observation.covering_prefix, hwm) {
            return Err(self.error(
                TraceOracleErrorKind::WitnessCoverageIncomplete,
                "coveringPrefix",
            ));
        }
        let finality = FinalityRecord {
            serial: observation.prestate.serial(),
            covering_prefix: observation.covering_prefix.clone(),
            land_seq: observation.land_seq,
            seal_seq: observation.seal_seq,
            receipt: observation.receipt,
            proof: observation.proof,
            final_head: observation.final_head.clone(),
        };
        match &record.finality {
            Some(existing) if same_finality(existing, &finality) => Ok(()),
            Some(_) => Err(self.error(TraceOracleErrorKind::FinalityRegression, "finality")),
            None => {
                record.finality = Some(finality);
                Ok(())
            }
        }
    }

    fn observe_projection(
        &mut self,
        projection: &StatusProjection,
    ) -> Result<(), TraceOracleError> {
        self.check_key(&projection.key)?;
        self.register_prestate(&projection.key, &projection.basis)?;
        let kind = projection.disclosure.kind();
        if kind == DisclosureKind::TentativeHead {
            return Err(self.error(TraceOracleErrorKind::ForbiddenDisclosure(kind), kind.code()));
        }
        if !kind.success_sensitive() {
            let Disclosure::OpaquePendingHandle { handle } = &projection.disclosure else {
                return Err(self.error(TraceOracleErrorKind::MalformedInput, "disclosure"));
            };
            validate_pin(handle)
                .map_err(|field| self.error(TraceOracleErrorKind::MalformedInput, field))?;
            if let Some(existing) = self.pending_handles.get(&projection.key) {
                if existing != handle {
                    return Err(
                        self.error(TraceOracleErrorKind::PendingProjectionMismatch, kind.code())
                    );
                }
            } else {
                self.pending_handles.insert(projection.key, *handle);
            }
            self.projections_accepted = self.projections_accepted.saturating_add(1);
            return Ok(());
        }
        let Some(record) = self.attempts.get(&projection.key) else {
            return Err(self.error(
                TraceOracleErrorKind::PrematureDisclosure {
                    disclosure: kind,
                    comparison_floor_satisfied: false,
                },
                kind.code(),
            ));
        };
        let comparison_floor_satisfied = record
            .promise
            .as_ref()
            .is_some_and(|promise| promise.serial <= projection.basis.serial())
            && record
                .hwm
                .as_ref()
                .is_some_and(|hwm| hwm.serial <= projection.basis.serial());
        let finality_visible = record
            .finality
            .as_ref()
            .is_some_and(|finality| finality.serial <= projection.basis.serial());
        if !finality_visible {
            return Err(self.error(
                TraceOracleErrorKind::PrematureDisclosure {
                    disclosure: kind,
                    comparison_floor_satisfied,
                },
                kind.code(),
            ));
        }
        let (Some(finality), Some(promise)) = (&record.finality, &record.promise) else {
            return Err(self.error(TraceOracleErrorKind::FinalityRegression, "finalEvidence"));
        };
        let exact = match &projection.disclosure {
            Disclosure::OpaquePendingHandle { .. } => true,
            Disclosure::PersistedPromise { bytes } => *bytes == promise.receipt,
            Disclosure::SignedReceipt { bytes } => *bytes == finality.receipt,
            Disclosure::SuccessFlag { receipt, head } => {
                *receipt == finality.receipt && *head == finality.final_head
            }
            Disclosure::EntryOrIndex { head } | Disclosure::MergeResult { head } => {
                *head == finality.final_head
            }
            Disclosure::ProofBytes { proof, head } => {
                *proof == finality.proof && *head == finality.final_head
            }
            Disclosure::TentativeHead { .. } => false,
            Disclosure::FinalizedHead { head, receipt } => {
                *head == finality.final_head && *receipt == finality.receipt
            }
        };
        if !exact {
            return Err(self.error(TraceOracleErrorKind::DisclosureBindingMismatch, kind.code()));
        }
        self.projections_accepted = self.projections_accepted.saturating_add(1);
        Ok(())
    }
}

fn validate_pin(pin: &ExactBytesPin) -> Result<(), &'static str> {
    if pin.len == 0 {
        Err("len")
    } else {
        Ok(())
    }
}

fn content_monotone(old: &SerializedPrestate, new: &SerializedPrestate) -> bool {
    tuple_monotone(&old.journal.hwm, &new.journal.hwm)
        && head_monotone(&old.journal.head, &new.journal.head)
        && metadata_monotone(
            old.journal.head_metadata.generation,
            old.journal.head_metadata.fence,
            new.journal.head_metadata.generation,
            new.journal.head_metadata.fence,
        )
        && new.journal.deny_generation >= old.journal.deny_generation
        && new.journal.policy_generation >= old.journal.policy_generation
        && new.journal.quota_generations.account >= old.journal.quota_generations.account
        && new.journal.quota_generations.tenant >= old.journal.quota_generations.tenant
        && new.usage_generation >= old.usage_generation
        && new.usage_sequence >= old.usage_sequence
}

fn head_monotone(old: &HeadPosition, new: &HeadPosition) -> bool {
    new.index > old.index || (new.index == old.index && new.entry_id == old.entry_id)
}

fn metadata_monotone(
    old_generation: u64,
    old_fence: pqvcs_server_foundation::storage::FenceToken,
    new_generation: u64,
    new_fence: pqvcs_server_foundation::storage::FenceToken,
) -> bool {
    new_generation > old_generation || (new_generation == old_generation && new_fence == old_fence)
}

fn tuple_monotone(old: &Tuple, new: &Tuple) -> bool {
    if new.root.len() != old.root.len() {
        return false;
    }
    if new.count == old.count {
        return new.end == old.end && new.root == old.root;
    }
    new.count > old.count && new.end > old.end
}

fn validate_land_seal(
    old_hwm: &Tuple,
    new_hwm: &Tuple,
    land_seq: u64,
    seal_seq: u64,
) -> Result<(), (TraceOracleErrorKind, &'static str)> {
    if land_seq.checked_add(1) != Some(seal_seq) {
        return Err((TraceOracleErrorKind::NonAdjacentSeal, "sealSeq"));
    }
    if new_hwm.count <= old_hwm.count || new_hwm.end < old_hwm.end {
        return Err((TraceOracleErrorKind::HwmRegression, "newHwm"));
    }
    if new_hwm.root.len() != old_hwm.root.len() || new_hwm.root.iter().all(|byte| *byte == 0) {
        return Err((TraceOracleErrorKind::HwmRegression, "newHwm.root"));
    }
    if land_seq < old_hwm.count || seal_seq >= new_hwm.count {
        return Err((TraceOracleErrorKind::WitnessCoverageIncomplete, "landSeq"));
    }
    Ok(())
}

fn covers_land_and_seal(covering: &Tuple, hwm: &HwmRecord) -> bool {
    let exact_installed_prefix = covering.count == hwm.new_hwm.count
        && covering.end == hwm.new_hwm.end
        && covering.root == hwm.new_hwm.root;
    let strict_extension = covering.count > hwm.new_hwm.count && covering.end > hwm.new_hwm.end;
    covering.count > hwm.seal_seq
        && covering.root.len() == hwm.new_hwm.root.len()
        && (exact_installed_prefix || strict_extension)
}

fn same_hwm(old: &HwmRecord, new: &HwmRecord) -> bool {
    old.serial == new.serial
        && old.new_hwm == new.new_hwm
        && old.land_seq == new.land_seq
        && old.seal_seq == new.seal_seq
        && old.receipt == new.receipt
        && old.final_head == new.final_head
}

fn same_finality(old: &FinalityRecord, new: &FinalityRecord) -> bool {
    old.serial == new.serial
        && old.covering_prefix == new.covering_prefix
        && old.land_seq == new.land_seq
        && old.seal_seq == new.seal_seq
        && old.receipt == new.receipt
        && old.proof == new.proof
        && old.final_head == new.final_head
}
