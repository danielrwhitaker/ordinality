//! Sans-I/O real-process observation recorder (task 6.1).
//!
//! A live adapter supplies only observations it actually captured: invocation
//! bytes, response bytes, restart boundaries, post-recovery reads, and client
//! pins. The recorder assigns one monotone sequence, enforces unique request
//! IDs, compare-and-publishes the exact canonical history after every accepted
//! observation, and seals a bounded witness. It never fabricates missing
//! responses or treats transport uncertainty as durable success.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aws_lc_rs::digest::{digest, SHA384, SHA512};

use pqvcs_server_error::define_positioned_error;
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_n, put_u64, Reader, RecordError, RecordErrorKind,
    TypedId, MAX_RECORD_BYTES,
};
use pqvcs_server_foundation::storage::{
    read_bounded_object, BoundedReadError, BoundedReadOptions, FenceToken, OutOfRangePolicy,
    PublishMode, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_governance::request_index::RequestToken;
use pqvcs_server_hosted_types::prepare::{HeadPosition, IfMatch};
use pqvcs_server_ops::envelope_v2::NativeHash;

const TAG: &[u8] = b"pqvcs/real-process-history/v1\0";
const FIXED_BYTES: usize = 16;

/// Unique sixteen-byte ID of one invocation or post-recovery read capture.
/// This is distinct from an idempotency token: retries may share a token, but
/// every observation capture has a fresh request ID.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RealProcessRequestId([u8; FIXED_BYTES]);

impl RealProcessRequestId {
    /// Fixed byte width.
    pub const LEN: usize = FIXED_BYTES;
    /// Wraps fixed-width bytes.
    pub const fn from_array(bytes: [u8; FIXED_BYTES]) -> Self {
        Self(bytes)
    }
    /// Wraps a slice of exactly the fixed width.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != FIXED_BYTES {
            return None;
        }
        let mut out = [0u8; FIXED_BYTES];
        out.copy_from_slice(bytes);
        Some(Self(out))
    }
    /// Deterministic constructor for harnesses and tests.
    pub fn from_u64(value: u64) -> Self {
        let mut out = [0u8; FIXED_BYTES];
        if let Some(dst) = out.get_mut(8..) {
            dst.copy_from_slice(&value.to_be_bytes());
        }
        Self(out)
    }
    /// Fixed-width bytes.
    pub const fn as_bytes(&self) -> &[u8; FIXED_BYTES] {
        &self.0
    }
}

impl fmt::Debug for RealProcessRequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RealProcessRequestId(")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ")")
    }
}

/// Role of a process participating in the real-process run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RealProcessRole {
    /// Client process issuing requests or reads.
    Client,
    /// Authority/server process under test.
    Authority,
    /// Independent monitor process.
    Monitor,
}

impl RealProcessRole {
    const fn code(self) -> u64 {
        match self {
            Self::Client => 1,
            Self::Authority => 2,
            Self::Monitor => 3,
        }
    }
    const fn decode(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Client),
            2 => Some(Self::Authority),
            3 => Some(Self::Monitor),
            _ => None,
        }
    }
}

/// Stable process identity. `instance` distinguishes parallel processes and
/// process generations; it is evidence metadata, not authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RealProcessIdentity {
    /// Process role.
    pub role: RealProcessRole,
    /// Sixteen-byte process instance chosen by the launcher.
    pub instance: [u8; FIXED_BYTES],
}

impl RealProcessIdentity {
    /// Constructs one process identity.
    pub const fn new(role: RealProcessRole, instance: [u8; FIXED_BYTES]) -> Self {
        Self { role, instance }
    }
}

/// Cause attached to a restart boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RestartCause {
    /// Process kill or unexpected exit.
    ProcessKill,
    /// Real-OS power/machine loss.
    PowerCut,
    /// Clean intentional restart.
    CleanRestart,
    /// Runner-injected process/filesystem/network fault.
    FaultInjected,
}

impl RestartCause {
    const fn code(self) -> u64 {
        match self {
            Self::ProcessKill => 1,
            Self::PowerCut => 2,
            Self::CleanRestart => 3,
            Self::FaultInjected => 4,
        }
    }
    const fn decode(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::ProcessKill),
            2 => Some(Self::PowerCut),
            3 => Some(Self::CleanRestart),
            4 => Some(Self::FaultInjected),
            _ => None,
        }
    }
}

/// Closed operation class for one invocation. Exact request bytes are always
/// retained; this class is checker-facing metadata, not a semantic shortcut.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OperationClass {
    /// Landing submission.
    LandSubmit,
    /// Idempotent status lookup.
    StatusLookup,
    /// Identity authority update.
    IdentityUpdate,
    /// Key authority update.
    KeyUpdate,
    /// Policy update.
    PolicyUpdate,
    /// Hold lifecycle mutation.
    HoldTransition,
    /// Client synchronization/fetch.
    SyncFetch,
    /// Monitor read.
    MonitorRead,
    /// Another authenticated operation outside the current closed families.
    OtherAuthenticated,
}

impl OperationClass {
    const fn code(self) -> u64 {
        match self {
            Self::LandSubmit => 1,
            Self::StatusLookup => 2,
            Self::IdentityUpdate => 3,
            Self::KeyUpdate => 4,
            Self::PolicyUpdate => 5,
            Self::HoldTransition => 6,
            Self::SyncFetch => 7,
            Self::MonitorRead => 8,
            Self::OtherAuthenticated => 9,
        }
    }
    const fn decode(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::LandSubmit),
            2 => Some(Self::StatusLookup),
            3 => Some(Self::IdentityUpdate),
            4 => Some(Self::KeyUpdate),
            5 => Some(Self::PolicyUpdate),
            6 => Some(Self::HoldTransition),
            7 => Some(Self::SyncFetch),
            8 => Some(Self::MonitorRead),
            9 => Some(Self::OtherAuthenticated),
            _ => None,
        }
    }
}

/// Structured invocation bindings. Optional fields are interpreted only when
/// appropriate to `class`; malformed combinations are refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvocationOperation {
    /// Operation class.
    pub class: OperationClass,
    /// Idempotency token for mutating or status operations.
    pub idempotency: Option<RequestToken>,
    /// Exact conditional head precondition when supplied.
    pub conditional_head: Option<IfMatch>,
    /// Typed hold subject for hold operations.
    pub hold: Option<TypedId>,
    /// Expected generation/epoch for hold or policy operations.
    pub expected_generation: Option<u64>,
    /// Bounded stable operation label for `OtherAuthenticated`.
    pub operation_label: Vec<u8>,
}

impl InvocationOperation {
    /// Convenience constructor for a land submission.
    pub fn land_submit(idempotency: RequestToken, conditional_head: Option<IfMatch>) -> Self {
        Self {
            class: OperationClass::LandSubmit,
            idempotency: Some(idempotency),
            conditional_head,
            hold: None,
            expected_generation: None,
            operation_label: Vec::new(),
        }
    }
}

/// Coarse outcome class. Timeout and transport uncertainty are distinct from
/// all definite server outcomes and can never be interpreted as acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResponseOutcomeClass {
    /// Definite accepted response.
    Accepted,
    /// Definite held response.
    Held,
    /// Definite rejection after evaluation.
    Rejected,
    /// Definite conflict/precondition failure.
    Conflict,
    /// Definite pending response; not an acknowledgement.
    Pending,
    /// Authentication, authorization, or not-found refusal.
    UnauthorizedOrNotFound,
    /// Malformed server/adapter response.
    Malformed,
    /// Client timeout with unknown outcome.
    Timeout,
    /// Transport failed after possible dispatch.
    TransportUncertain,
}

impl ResponseOutcomeClass {
    const fn code(self) -> u64 {
        match self {
            Self::Accepted => 1,
            Self::Held => 2,
            Self::Rejected => 3,
            Self::Conflict => 4,
            Self::Pending => 5,
            Self::UnauthorizedOrNotFound => 6,
            Self::Malformed => 7,
            Self::Timeout => 8,
            Self::TransportUncertain => 9,
        }
    }
    const fn decode(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Accepted),
            2 => Some(Self::Held),
            3 => Some(Self::Rejected),
            4 => Some(Self::Conflict),
            5 => Some(Self::Pending),
            6 => Some(Self::UnauthorizedOrNotFound),
            7 => Some(Self::Malformed),
            8 => Some(Self::Timeout),
            9 => Some(Self::TransportUncertain),
            _ => None,
        }
    }
}

/// Structured response/read observation. Exact bytes remain authoritative.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseObservation {
    /// Outcome class.
    pub class: ResponseOutcomeClass,
    /// HTTP-like status, or zero when no status exists.
    pub status: u16,
    /// Bounded stable reason code bytes.
    pub reason_code: Vec<u8>,
    /// Observed result head, when explicit.
    pub head: Option<HeadPosition>,
    /// Observed receipt/result ID, when explicit.
    pub receipt: Option<TypedId>,
    /// Observed hold ID, when explicit.
    pub hold: Option<TypedId>,
}

impl ResponseObservation {
    /// Convenience constructor for a definite accepted response.
    pub fn accepted(status: u16) -> Self {
        Self {
            class: ResponseOutcomeClass::Accepted,
            status,
            reason_code: Vec::new(),
            head: None,
            receipt: None,
            hold: None,
        }
    }
}

/// Post-recovery read family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PostRecoveryReadKind {
    /// Final status for an idempotency token.
    Status,
    /// Repository head.
    Head,
    /// Current policy.
    Policy,
    /// Identity/key state.
    Identity,
    /// Hold state.
    Hold,
    /// Final state used by the history checker.
    FinalState,
}

impl PostRecoveryReadKind {
    const fn code(self) -> u64 {
        match self {
            Self::Status => 1,
            Self::Head => 2,
            Self::Policy => 3,
            Self::Identity => 4,
            Self::Hold => 5,
            Self::FinalState => 6,
        }
    }
    const fn decode(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Status),
            2 => Some(Self::Head),
            3 => Some(Self::Policy),
            4 => Some(Self::Identity),
            5 => Some(Self::Hold),
            6 => Some(Self::FinalState),
            _ => None,
        }
    }
}

/// Invocation capture supplied by the real-process adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvocationCapture {
    /// Unique invocation request ID.
    pub request_id: RealProcessRequestId,
    /// Issuing process.
    pub actor: RealProcessIdentity,
    /// Repository/domain scope.
    pub domain: [u8; FIXED_BYTES],
    /// Monotone runner timestamp/counter.
    pub monotonic_ns: u64,
    /// Structured operation metadata.
    pub operation: InvocationOperation,
    /// Exact canonical request bytes.
    pub request_bytes: Vec<u8>,
    /// Exact client pin bytes presented with this invocation.
    pub client_pin: Option<Vec<u8>>,
}

/// Response capture supplied by the real-process adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseCapture {
    /// Request ID this response resolves.
    pub request_id: RealProcessRequestId,
    /// Receiving client process; must match the invocation actor.
    pub actor: RealProcessIdentity,
    /// Repository/domain scope; must match the invocation scope.
    pub domain: [u8; FIXED_BYTES],
    /// Monotone runner timestamp/counter.
    pub monotonic_ns: u64,
    /// Structured response outcome.
    pub outcome: ResponseObservation,
    /// Exact canonical response bytes.
    pub response_bytes: Vec<u8>,
    /// Exact client pin bytes presented with this response.
    pub client_pin: Option<Vec<u8>>,
}

/// Process restart boundary capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartCapture {
    /// Restarted or crashed process.
    pub actor: RealProcessIdentity,
    /// Repository/domain scope.
    pub domain: [u8; FIXED_BYTES],
    /// Monotone runner timestamp/counter.
    pub monotonic_ns: u64,
    /// Restart cause.
    pub cause: RestartCause,
    /// Exact durable-boundary label chosen by the fault runner.
    pub boundary_label: Vec<u8>,
}

/// Atomic post-recovery read capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostRecoveryReadCapture {
    /// Unique read request ID.
    pub request_id: RealProcessRequestId,
    /// Reading process.
    pub actor: RealProcessIdentity,
    /// Repository/domain scope.
    pub domain: [u8; FIXED_BYTES],
    /// Monotone runner timestamp/counter.
    pub monotonic_ns: u64,
    /// Restart ordinal this read follows.
    pub after_restart: u64,
    /// Read family.
    pub kind: PostRecoveryReadKind,
    /// Structured read outcome.
    pub outcome: ResponseObservation,
    /// Exact canonical read bytes.
    pub read_bytes: Vec<u8>,
    /// Exact client pin bytes presented with this read.
    pub client_pin: Option<Vec<u8>>,
}

/// Canonical event payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RealProcessEventKind {
    /// Invocation observation.
    Invocation {
        /// Unique invocation request ID.
        request_id: RealProcessRequestId,
        /// Operation metadata.
        operation: InvocationOperation,
        /// Native digest of exact request bytes.
        request_digest: TypedId,
        /// Exact request bytes.
        request_bytes: Vec<u8>,
        /// Captured pin bytes and their checked digest.
        client_pin: Option<ClientPinCapture>,
    },
    /// Response observation.
    Response {
        /// Request ID resolved by this response.
        request_id: RealProcessRequestId,
        /// Response metadata.
        outcome: ResponseObservation,
        /// Native digest of exact response bytes.
        response_digest: TypedId,
        /// Exact response bytes.
        response_bytes: Vec<u8>,
        /// Captured pin bytes and their checked digest.
        client_pin: Option<ClientPinCapture>,
    },
    /// Restart/crash boundary.
    Restart {
        /// One-based restart ordinal.
        restart_ordinal: u64,
        /// Restart cause.
        cause: RestartCause,
        /// Exact durable-boundary label.
        boundary_label: Vec<u8>,
    },
    /// Atomic post-recovery read.
    PostRecoveryRead {
        /// Unique read request ID.
        request_id: RealProcessRequestId,
        /// Referenced restart ordinal.
        after_restart: u64,
        /// Read family.
        kind: PostRecoveryReadKind,
        /// Read metadata.
        outcome: ResponseObservation,
        /// Native digest of exact read bytes.
        read_digest: TypedId,
        /// Exact read bytes.
        read_bytes: Vec<u8>,
        /// Captured pin bytes and their checked digest.
        client_pin: Option<ClientPinCapture>,
    },
}

/// Exact client pin bytes and their checked native digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ClientPinCapture {
    /// Canonical client pin bytes.
    pub pin_bytes: Vec<u8>,
    /// Native digest recomputed by the recorder.
    pub pin_digest: TypedId,
}

/// One canonically ordered observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealProcessEvent {
    /// One-based recorder-assigned sequence.
    pub sequence: u64,
    /// Monotone runner timestamp/counter.
    pub monotonic_ns: u64,
    /// Process attached to the observation.
    pub actor: RealProcessIdentity,
    /// Repository/domain scope.
    pub domain: [u8; FIXED_BYTES],
    /// Event payload.
    pub kind: RealProcessEventKind,
}

/// Immutable run metadata in the canonical history header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealProcessRunMetadata {
    /// Unique sixteen-byte run ID.
    pub run_id: [u8; FIXED_BYTES],
    /// Evidence/conformance profile label.
    pub profile: Vec<u8>,
    /// Exact run seed bytes.
    pub run_seed: Vec<u8>,
    /// Server implementation/version label.
    pub server_version: Vec<u8>,
    /// Client implementation/version label.
    pub client_version: Vec<u8>,
    /// Recorder implementation/version label.
    pub recorder_version: Vec<u8>,
    /// Platform label such as `linux-x86_64` or `windows-x86_64`.
    pub platform: Vec<u8>,
    /// Typed digest of immutable fixture inputs.
    pub fixture_digest: TypedId,
    /// Native hash of the history.
    pub native_hash: NativeHash,
}

/// Hard recorder bounds. Hitting a bound refuses capture; bytes are never
/// silently truncated or treated as a complete passing run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealProcessRecorderLimits {
    /// Maximum events.
    pub max_events: usize,
    /// Maximum canonical history bytes.
    pub max_history_bytes: usize,
    /// Maximum request/response/read bytes per event.
    pub max_payload_bytes: usize,
    /// Maximum pin bytes per capture.
    pub max_pin_bytes: usize,
    /// Maximum label/version bytes.
    pub max_label_bytes: usize,
}

impl RealProcessRecorderLimits {
    /// Conservative interface defaults.
    pub const fn interface_default() -> Self {
        Self {
            max_events: 512,
            max_history_bytes: MAX_RECORD_BYTES,
            max_payload_bytes: 8_192,
            max_pin_bytes: 8_192,
            max_label_bytes: 128,
        }
    }
}

/// Storage paths used by the recorder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealProcessRecorderPaths {
    /// Single compare-and-published canonical history object.
    pub history: StoragePath,
}

impl RealProcessRecorderPaths {
    /// Constructs recorder paths.
    pub fn new(history: StoragePath) -> Self {
        Self { history }
    }
}

/// Dimension at which a witness is bounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WitnessBoundDimension {
    /// Event count.
    Events,
    /// Canonical history bytes.
    HistoryBytes,
    /// Per-event payload bytes.
    PayloadBytes,
    /// Pin bytes.
    PinBytes,
    /// Label bytes.
    LabelBytes,
}

impl WitnessBoundDimension {
    const fn code(self) -> u64 {
        match self {
            Self::Events => 1,
            Self::HistoryBytes => 2,
            Self::PayloadBytes => 3,
            Self::PinBytes => 4,
            Self::LabelBytes => 5,
        }
    }
    const fn decode(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Events),
            2 => Some(Self::HistoryBytes),
            3 => Some(Self::PayloadBytes),
            4 => Some(Self::PinBytes),
            5 => Some(Self::LabelBytes),
            _ => None,
        }
    }
}

/// Completion statement sealed into the history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealProcessCompletion {
    /// Every intended observation is present within bounds.
    Complete,
    /// Capture stopped at a bound; a checker must not treat this as passing.
    InconclusiveAtBound(WitnessBoundDimension),
}

impl RealProcessCompletion {
    const fn status(self) -> u64 {
        match self {
            Self::Complete => 2,
            Self::InconclusiveAtBound(_) => 3,
        }
    }
    const fn bound(self) -> u64 {
        match self {
            Self::Complete => 0,
            Self::InconclusiveAtBound(dimension) => dimension.code(),
        }
    }
}

/// Frozen bounded witness derived from a sealed canonical history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealProcessWitness {
    /// Run identifier.
    pub run_id: [u8; FIXED_BYTES],
    /// Completion statement.
    pub completion: RealProcessCompletion,
    /// Total event count.
    pub event_count: u64,
    /// Invocation count.
    pub invocation_count: u64,
    /// Response count.
    pub response_count: u64,
    /// Restart count.
    pub restart_count: u64,
    /// Post-recovery read count.
    pub post_recovery_read_count: u64,
    /// Invocations with no response capture.
    pub unresolved_requests: Vec<RealProcessRequestId>,
    /// Distinct client pin digests in canonical order.
    pub client_pin_digests: Vec<TypedId>,
    /// Native digest of the exact sealed canonical history bytes.
    pub history_digest: TypedId,
    /// Canonical history byte length.
    pub history_bytes: usize,
}

/// Receipt for one accepted observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealProcessCaptureReceipt {
    /// Recorder-assigned sequence.
    pub sequence: u64,
    /// New object generation.
    pub generation: u64,
    /// New object fence token.
    pub fence: FenceToken,
    /// Canonical history byte length.
    pub history_bytes: usize,
}

/// Result of sealing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealProcessSealOutcome {
    /// Frozen witness.
    pub witness: RealProcessWitness,
    /// True when the same seal was already durable.
    pub reused_existing_seal: bool,
}

/// Exact recorder failure family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealProcessRecorderErrorKind {
    /// Fixed-width, closed-set, digest, or binding validation failed.
    MalformedInput,
    /// A configured count/byte bound would be exceeded.
    BoundsExceeded,
    /// Observation monotonicity regressed.
    NonMonotonic,
    /// Request ID already exists.
    DuplicateRequestId,
    /// Response names no invocation.
    UnknownRequestId,
    /// Invocation already has a response.
    DuplicateResponse,
    /// Response actor/domain differs from its invocation.
    ScopeMismatch,
    /// Post-recovery read references no recorded restart.
    UnknownRestart,
    /// History is sealed.
    AlreadySealed,
    /// A different completion is already sealed.
    SealConflict,
    /// A storage failure left the durable state uncertain.
    StorageUncertain,
    /// Stored bytes are malformed or internally inconsistent.
    CorruptRecord,
    /// Acknowledged bytes differ on read-back.
    ReadbackMismatch,
    /// Creation found an existing object.
    AlreadyExists,
    /// No history object exists.
    NotFound,
    /// Underlying storage failure.
    Storage,
}

impl RealProcessRecorderErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedInput => "real-process-recorder/malformed-input",
            Self::BoundsExceeded => "real-process-recorder/bounds-exceeded",
            Self::NonMonotonic => "real-process-recorder/non-monotonic",
            Self::DuplicateRequestId => "real-process-recorder/duplicate-request-id",
            Self::UnknownRequestId => "real-process-recorder/unknown-request-id",
            Self::DuplicateResponse => "real-process-recorder/duplicate-response",
            Self::ScopeMismatch => "real-process-recorder/scope-mismatch",
            Self::UnknownRestart => "real-process-recorder/unknown-restart",
            Self::AlreadySealed => "real-process-recorder/already-sealed",
            Self::SealConflict => "real-process-recorder/seal-conflict",
            Self::StorageUncertain => "real-process-recorder/storage-uncertain",
            Self::CorruptRecord => "real-process-recorder/corrupt-record",
            Self::ReadbackMismatch => "real-process-recorder/readback-mismatch",
            Self::AlreadyExists => "real-process-recorder/already-exists",
            Self::NotFound => "real-process-recorder/not-found",
            Self::Storage => "real-process-recorder/storage",
        }
    }
}

define_positioned_error! {
    /// Exact recorder failure with stable field and position.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RealProcessRecorderError {
        /// Failure family.
        pub kind: RealProcessRecorderErrorKind,
        /// Responsible field or structural location.
        pub field: &'static str,
        /// Candidate event position or record byte offset.
        pub position: usize,
        /// Underlying storage failure when present.
        pub storage: Option<StorageFailure>,
    }
    format: "{} at {} position {}",
}

impl RealProcessRecorderError {
    const fn new(kind: RealProcessRecorderErrorKind, field: &'static str, position: usize) -> Self {
        Self {
            kind,
            field,
            position,
            storage: None,
        }
    }
    const fn storage_error(failure: StorageFailure, position: usize) -> Self {
        Self {
            kind: RealProcessRecorderErrorKind::Storage,
            field: "storage",
            position,
            storage: Some(failure),
        }
    }
}

/// Checked canonical real-process history decoded from exact recorder bytes.
///
/// This representation is the input preferred by the task-6.2 history checker:
/// decoding revalidates the closed record grammar, exact digest bindings,
/// sequence/request/restart linkage, actor/domain consistency and configured
/// bounds. `completion` must be [`RealProcessCompletion::Complete`] before the
/// history can qualify as passing evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealProcessHistory {
    /// Immutable run metadata and fixture/version pins.
    pub metadata: RealProcessRunMetadata,
    /// Bounds encoded with the canonical record.
    pub limits: RealProcessRecorderLimits,
    /// Completion statement; absent while recording, present after sealing.
    pub completion: Option<RealProcessCompletion>,
    /// Canonical events in exact recorder sequence order.
    pub events: Vec<RealProcessEvent>,
}

type HistoryRecord = RealProcessHistory;

/// Decodes and fully validates one canonical real-process history object.
///
/// The function performs no I/O and does not trust a caller-supplied digest or
/// witness in place of the exact bytes. Malformed trailing bytes, digest
/// mismatches, sequence gaps, duplicate request IDs and invalid bindings are
/// exact recorder errors.
pub fn decode_real_process_history(
    bytes: &[u8],
) -> Result<RealProcessHistory, RealProcessRecorderError> {
    decode_record(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RequestState {
    actor: RealProcessIdentity,
    domain: [u8; FIXED_BYTES],
    responded: bool,
}

fn native_bytes(native: NativeHash, bytes: &[u8]) -> Vec<u8> {
    match native {
        NativeHash::Sha384 => digest(&SHA384, bytes),
        NativeHash::Sha512 => digest(&SHA512, bytes),
    }
    .as_ref()
    .to_vec()
}

fn native_id(native: NativeHash, bytes: &[u8]) -> TypedId {
    TypedId {
        alg: native.hash_alg(),
        digest: native_bytes(native, bytes),
    }
}

fn malformed(field: &'static str, position: usize) -> RealProcessRecorderError {
    RealProcessRecorderError::new(
        RealProcessRecorderErrorKind::MalformedInput,
        field,
        position,
    )
}

fn bound_error(field: &'static str, position: usize) -> RealProcessRecorderError {
    RealProcessRecorderError::new(
        RealProcessRecorderErrorKind::BoundsExceeded,
        field,
        position,
    )
}

fn validate_label(
    bytes: &[u8],
    field: &'static str,
    limits: RealProcessRecorderLimits,
) -> Result<(), RealProcessRecorderError> {
    if bytes.is_empty() {
        return Err(malformed(field, 0));
    }
    if bytes.len() > limits.max_label_bytes {
        return Err(bound_error(field, 0));
    }
    Ok(())
}

fn validate_typed_id(
    id: &TypedId,
    native: NativeHash,
    field: &'static str,
    position: usize,
) -> Result<(), RealProcessRecorderError> {
    if id.alg != native.hash_alg() || id.digest.len() != id.alg.width() {
        return Err(malformed(field, position));
    }
    Ok(())
}

fn validate_head(
    head: &HeadPosition,
    native: NativeHash,
    position: usize,
) -> Result<(), RealProcessRecorderError> {
    let width = native.hash_alg().width();
    if head.index == 0 {
        if !head.entry_id.is_empty() {
            return Err(malformed("head", position));
        }
    } else if head.entry_id.len() != width {
        return Err(malformed("head.entry_id", position));
    }
    Ok(())
}

fn validate_limits(limits: RealProcessRecorderLimits) -> Result<(), RealProcessRecorderError> {
    if limits.max_events == 0
        || limits.max_payload_bytes == 0
        || limits.max_pin_bytes == 0
        || limits.max_label_bytes == 0
    {
        return Err(bound_error("limits", 0));
    }
    if limits.max_history_bytes == 0 || limits.max_history_bytes > MAX_RECORD_BYTES {
        return Err(bound_error("max_history_bytes", 0));
    }
    Ok(())
}

fn validate_metadata(
    metadata: &RealProcessRunMetadata,
    limits: RealProcessRecorderLimits,
) -> Result<(), RealProcessRecorderError> {
    if metadata.run_id.iter().all(|byte| *byte == 0) {
        return Err(malformed("run_id", 0));
    }
    validate_label(&metadata.profile, "profile", limits)?;
    validate_label(&metadata.run_seed, "run_seed", limits)?;
    validate_label(&metadata.server_version, "server_version", limits)?;
    validate_label(&metadata.client_version, "client_version", limits)?;
    validate_label(&metadata.recorder_version, "recorder_version", limits)?;
    validate_label(&metadata.platform, "platform", limits)?;
    validate_typed_id(
        &metadata.fixture_digest,
        metadata.native_hash,
        "fixture_digest",
        0,
    )
}

fn validate_operation(
    operation: &InvocationOperation,
    native: NativeHash,
    limits: RealProcessRecorderLimits,
    position: usize,
) -> Result<(), RealProcessRecorderError> {
    if let Some(head) = &operation.conditional_head {
        validate_head(&head.expected_head, native, position)?;
    }
    if let Some(id) = &operation.hold {
        validate_typed_id(id, native, "operation.hold", position)?;
    }
    if !operation.operation_label.is_empty() {
        validate_label(&operation.operation_label, "operation_label", limits)?;
    }
    let has_token = operation.idempotency.is_some();
    let has_if_match = operation.conditional_head.is_some();
    let has_hold = operation.hold.is_some();
    let has_generation = operation.expected_generation.is_some();
    let has_label = !operation.operation_label.is_empty();
    let valid_shape = match operation.class {
        OperationClass::LandSubmit | OperationClass::IdentityUpdate | OperationClass::KeyUpdate => {
            has_token && !has_hold && !has_generation && !has_label
        }
        OperationClass::StatusLookup => {
            has_token && !has_if_match && !has_hold && !has_generation && !has_label
        }
        OperationClass::PolicyUpdate => !has_token && !has_if_match && !has_hold && !has_label,
        OperationClass::HoldTransition => has_token && has_hold && !has_if_match && !has_label,
        OperationClass::SyncFetch | OperationClass::MonitorRead => {
            !has_token && !has_if_match && !has_hold && !has_generation && !has_label
        }
        OperationClass::OtherAuthenticated => {
            has_label && !has_if_match && !has_hold && !has_generation
        }
    };
    if !valid_shape {
        return Err(malformed("operation.binding", position));
    }
    Ok(())
}

fn validate_response(
    outcome: &ResponseObservation,
    native: NativeHash,
    limits: RealProcessRecorderLimits,
    position: usize,
) -> Result<(), RealProcessRecorderError> {
    if outcome.status != 0 && !(100..=599).contains(&outcome.status) {
        return Err(malformed("outcome.status", position));
    }
    if outcome.reason_code.len() > limits.max_label_bytes {
        return Err(bound_error("outcome.reason_code", position));
    }
    if let Some(head) = &outcome.head {
        validate_head(head, native, position)?;
    }
    if let Some(id) = &outcome.receipt {
        validate_typed_id(id, native, "outcome.receipt", position)?;
    }
    if let Some(id) = &outcome.hold {
        validate_typed_id(id, native, "outcome.hold", position)?;
    }
    match outcome.class {
        ResponseOutcomeClass::Timeout
        | ResponseOutcomeClass::TransportUncertain
        | ResponseOutcomeClass::Malformed => {
            if outcome.status != 0
                || outcome.head.is_some()
                || outcome.receipt.is_some()
                || outcome.hold.is_some()
            {
                return Err(malformed("outcome", position));
            }
        }
        ResponseOutcomeClass::Accepted => {
            if !outcome.reason_code.is_empty() || outcome.hold.is_some() {
                return Err(malformed("outcome.binding", position));
            }
        }
        ResponseOutcomeClass::Held => {
            if outcome.hold.is_none() || outcome.head.is_some() || outcome.receipt.is_some() {
                return Err(malformed("outcome.hold", position));
            }
        }
        ResponseOutcomeClass::Rejected
        | ResponseOutcomeClass::Conflict
        | ResponseOutcomeClass::Pending
        | ResponseOutcomeClass::UnauthorizedOrNotFound => {
            if outcome.head.is_some() || outcome.receipt.is_some() || outcome.hold.is_some() {
                return Err(malformed("outcome.binding", position));
            }
        }
    }
    Ok(())
}

fn pin_capture(
    pin: &Option<Vec<u8>>,
    native: NativeHash,
    limits: RealProcessRecorderLimits,
    position: usize,
) -> Result<Option<ClientPinCapture>, RealProcessRecorderError> {
    match pin {
        None => Ok(None),
        Some(bytes) => {
            if bytes.is_empty() {
                return Err(malformed("client_pin", position));
            }
            if bytes.len() > limits.max_pin_bytes {
                return Err(bound_error("client_pin", position));
            }
            Ok(Some(ClientPinCapture {
                pin_bytes: bytes.clone(),
                pin_digest: native_id(native, bytes),
            }))
        }
    }
}

fn invalid(reader: &Reader<'_>) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, reader.pos())
}

fn n_usize(reader: &mut Reader<'_>) -> Result<usize, RecordError> {
    usize::try_from(reader.n()?)
        .map_err(|_| RecordError::new(RecordErrorKind::Malformed, reader.pos()))
}

fn put_fixed(out: &mut Vec<u8>, bytes: &[u8; FIXED_BYTES]) -> Result<(), RecordError> {
    put_b(out, bytes)
}

fn get_fixed(reader: &mut Reader<'_>) -> Result<[u8; FIXED_BYTES], RecordError> {
    let bytes = reader.b()?.bytes;
    if bytes.len() != FIXED_BYTES {
        return Err(RecordError::new(RecordErrorKind::Malformed, reader.pos()));
    }
    let mut out = [0u8; FIXED_BYTES];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn put_head(out: &mut Vec<u8>, head: &HeadPosition) -> Result<(), RecordError> {
    put_u64(out, head.index);
    put_b(out, &head.entry_id)
}

fn get_head(reader: &mut Reader<'_>) -> Result<HeadPosition, RecordError> {
    Ok(HeadPosition {
        index: reader.u64()?,
        entry_id: reader.b()?.bytes.to_vec(),
    })
}

fn put_if_match(out: &mut Vec<u8>, value: &IfMatch) -> Result<(), RecordError> {
    put_head(out, &value.expected_head)?;
    put_u64(out, value.deny_generation);
    put_u64(out, value.policy_generation);
    Ok(())
}

fn get_if_match(reader: &mut Reader<'_>) -> Result<IfMatch, RecordError> {
    Ok(IfMatch {
        expected_head: get_head(reader)?,
        deny_generation: reader.u64()?,
        policy_generation: reader.u64()?,
    })
}

fn put_operation(out: &mut Vec<u8>, operation: &InvocationOperation) -> Result<(), RecordError> {
    put_u64(out, operation.class.code());
    match &operation.idempotency {
        None => put_u64(out, 0),
        Some(token) => {
            put_u64(out, 1);
            put_b(out, token.as_bytes())?;
        }
    }
    match &operation.conditional_head {
        None => put_u64(out, 0),
        Some(value) => {
            put_u64(out, 1);
            put_if_match(out, value)?;
        }
    }
    match &operation.hold {
        None => put_u64(out, 0),
        Some(id) => {
            put_u64(out, 1);
            put_id(out, id)?;
        }
    }
    match operation.expected_generation {
        None => put_u64(out, 0),
        Some(value) => {
            put_u64(out, 1);
            put_u64(out, value);
        }
    }
    put_b(out, &operation.operation_label)
}

fn get_operation(reader: &mut Reader<'_>) -> Result<InvocationOperation, RecordError> {
    let class = OperationClass::decode(reader.u64()?).ok_or_else(|| invalid(reader))?;
    let idempotency = match reader.u64()? {
        0 => None,
        1 => Some(
            RequestToken::from_slice(reader.b()?.bytes)
                .map_err(|_| RecordError::new(RecordErrorKind::Malformed, reader.pos()))?,
        ),
        _ => return Err(invalid(reader)),
    };
    let conditional_head = match reader.u64()? {
        0 => None,
        1 => Some(get_if_match(reader)?),
        _ => return Err(invalid(reader)),
    };
    let hold = match reader.u64()? {
        0 => None,
        1 => Some(reader.id()?),
        _ => return Err(invalid(reader)),
    };
    let expected_generation = match reader.u64()? {
        0 => None,
        1 => Some(reader.u64()?),
        _ => return Err(invalid(reader)),
    };
    Ok(InvocationOperation {
        class,
        idempotency,
        conditional_head,
        hold,
        expected_generation,
        operation_label: reader.b()?.bytes.to_vec(),
    })
}

fn put_response(out: &mut Vec<u8>, outcome: &ResponseObservation) -> Result<(), RecordError> {
    put_u64(out, outcome.class.code());
    put_u64(out, u64::from(outcome.status));
    put_b(out, &outcome.reason_code)?;
    match &outcome.head {
        None => put_u64(out, 0),
        Some(head) => {
            put_u64(out, 1);
            put_head(out, head)?;
        }
    }
    for value in [&outcome.receipt, &outcome.hold] {
        match value {
            None => put_u64(out, 0),
            Some(id) => {
                put_u64(out, 1);
                put_id(out, id)?;
            }
        }
    }
    Ok(())
}

fn get_response(reader: &mut Reader<'_>) -> Result<ResponseObservation, RecordError> {
    let class = ResponseOutcomeClass::decode(reader.u64()?).ok_or_else(|| invalid(reader))?;
    let status = u16::try_from(reader.u64()?).map_err(|_| invalid(reader))?;
    let reason_code = reader.b()?.bytes.to_vec();
    let head = match reader.u64()? {
        0 => None,
        1 => Some(get_head(reader)?),
        _ => return Err(invalid(reader)),
    };
    let receipt = match reader.u64()? {
        0 => None,
        1 => Some(reader.id()?),
        _ => return Err(invalid(reader)),
    };
    let hold = match reader.u64()? {
        0 => None,
        1 => Some(reader.id()?),
        _ => return Err(invalid(reader)),
    };
    Ok(ResponseObservation {
        class,
        status,
        reason_code,
        head,
        receipt,
        hold,
    })
}

fn put_pin(out: &mut Vec<u8>, pin: &Option<ClientPinCapture>) -> Result<(), RecordError> {
    match pin {
        None => put_u64(out, 0),
        Some(pin) => {
            put_u64(out, 1);
            put_b(out, &pin.pin_bytes)?;
            put_id(out, &pin.pin_digest)?;
        }
    }
    Ok(())
}

fn get_pin(reader: &mut Reader<'_>) -> Result<Option<ClientPinCapture>, RecordError> {
    match reader.u64()? {
        0 => Ok(None),
        1 => Ok(Some(ClientPinCapture {
            pin_bytes: reader.b()?.bytes.to_vec(),
            pin_digest: reader.id()?,
        })),
        _ => Err(invalid(reader)),
    }
}

fn put_event(out: &mut Vec<u8>, event: &RealProcessEvent) -> Result<(), RecordError> {
    put_u64(out, event.sequence);
    put_u64(out, event.monotonic_ns);
    put_u64(out, event.actor.role.code());
    put_fixed(out, &event.actor.instance)?;
    put_fixed(out, &event.domain)?;
    match &event.kind {
        RealProcessEventKind::Invocation {
            request_id,
            operation,
            request_digest,
            request_bytes,
            client_pin,
        } => {
            put_u64(out, 1);
            put_fixed(out, request_id.as_bytes())?;
            put_operation(out, operation)?;
            put_id(out, request_digest)?;
            put_b(out, request_bytes)?;
            put_pin(out, client_pin)?;
        }
        RealProcessEventKind::Response {
            request_id,
            outcome,
            response_digest,
            response_bytes,
            client_pin,
        } => {
            put_u64(out, 2);
            put_fixed(out, request_id.as_bytes())?;
            put_response(out, outcome)?;
            put_id(out, response_digest)?;
            put_b(out, response_bytes)?;
            put_pin(out, client_pin)?;
        }
        RealProcessEventKind::Restart {
            restart_ordinal,
            cause,
            boundary_label,
        } => {
            put_u64(out, 3);
            put_u64(out, *restart_ordinal);
            put_u64(out, cause.code());
            put_b(out, boundary_label)?;
        }
        RealProcessEventKind::PostRecoveryRead {
            request_id,
            after_restart,
            kind,
            outcome,
            read_digest,
            read_bytes,
            client_pin,
        } => {
            put_u64(out, 4);
            put_fixed(out, request_id.as_bytes())?;
            put_u64(out, *after_restart);
            put_u64(out, kind.code());
            put_response(out, outcome)?;
            put_id(out, read_digest)?;
            put_b(out, read_bytes)?;
            put_pin(out, client_pin)?;
        }
    }
    Ok(())
}

fn get_event(reader: &mut Reader<'_>) -> Result<RealProcessEvent, RecordError> {
    let sequence = reader.u64()?;
    let monotonic_ns = reader.u64()?;
    let role = RealProcessRole::decode(reader.u64()?).ok_or_else(|| invalid(reader))?;
    let instance = get_fixed(reader)?;
    let domain = get_fixed(reader)?;
    let kind = match reader.u64()? {
        1 => RealProcessEventKind::Invocation {
            request_id: RealProcessRequestId::from_array(get_fixed(reader)?),
            operation: get_operation(reader)?,
            request_digest: reader.id()?,
            request_bytes: reader.b()?.bytes.to_vec(),
            client_pin: get_pin(reader)?,
        },
        2 => RealProcessEventKind::Response {
            request_id: RealProcessRequestId::from_array(get_fixed(reader)?),
            outcome: get_response(reader)?,
            response_digest: reader.id()?,
            response_bytes: reader.b()?.bytes.to_vec(),
            client_pin: get_pin(reader)?,
        },
        3 => RealProcessEventKind::Restart {
            restart_ordinal: reader.u64()?,
            cause: RestartCause::decode(reader.u64()?).ok_or_else(|| invalid(reader))?,
            boundary_label: reader.b()?.bytes.to_vec(),
        },
        4 => RealProcessEventKind::PostRecoveryRead {
            request_id: RealProcessRequestId::from_array(get_fixed(reader)?),
            after_restart: reader.u64()?,
            kind: PostRecoveryReadKind::decode(reader.u64()?).ok_or_else(|| invalid(reader))?,
            outcome: get_response(reader)?,
            read_digest: reader.id()?,
            read_bytes: reader.b()?.bytes.to_vec(),
            client_pin: get_pin(reader)?,
        },
        _ => return Err(invalid(reader)),
    };
    Ok(RealProcessEvent {
        sequence,
        monotonic_ns,
        actor: RealProcessIdentity { role, instance },
        domain,
        kind,
    })
}

fn encode_record(record: &HistoryRecord) -> Result<Vec<u8>, RealProcessRecorderError> {
    let map = |error: RecordError| {
        RealProcessRecorderError::new(
            RealProcessRecorderErrorKind::CorruptRecord,
            "encode",
            error.offset,
        )
    };
    let mut out = Vec::new();
    out.extend_from_slice(TAG);
    put_fixed(&mut out, &record.metadata.run_id).map_err(map)?;
    for bytes in [
        &record.metadata.profile,
        &record.metadata.run_seed,
        &record.metadata.server_version,
        &record.metadata.client_version,
        &record.metadata.recorder_version,
        &record.metadata.platform,
    ] {
        put_b(&mut out, bytes).map_err(map)?;
    }
    put_id(&mut out, &record.metadata.fixture_digest).map_err(map)?;
    put_u64(
        &mut out,
        match record.metadata.native_hash {
            NativeHash::Sha384 => 1,
            NativeHash::Sha512 => 2,
        },
    );
    put_n(&mut out, record.limits.max_events).map_err(map)?;
    put_n(&mut out, record.limits.max_history_bytes).map_err(map)?;
    put_n(&mut out, record.limits.max_payload_bytes).map_err(map)?;
    put_n(&mut out, record.limits.max_pin_bytes).map_err(map)?;
    put_n(&mut out, record.limits.max_label_bytes).map_err(map)?;
    match record.completion {
        None => {
            put_u64(&mut out, 1);
            put_u64(&mut out, 0);
        }
        Some(completion) => {
            put_u64(&mut out, completion.status());
            put_u64(&mut out, completion.bound());
        }
    }
    put_n(&mut out, record.events.len()).map_err(map)?;
    for event in &record.events {
        put_event(&mut out, event).map_err(map)?;
    }
    if out.len() > record.limits.max_history_bytes || out.len() > MAX_RECORD_BYTES {
        return Err(bound_error("history_bytes", record.events.len()));
    }
    Ok(out)
}

fn decode_record(bytes: &[u8]) -> Result<HistoryRecord, RealProcessRecorderError> {
    let map = |error: RecordError| {
        RealProcessRecorderError::new(
            RealProcessRecorderErrorKind::CorruptRecord,
            "record",
            error.offset,
        )
    };
    check_record_size(bytes).map_err(map)?;
    if bytes.get(..TAG.len()) != Some(TAG) {
        return Err(RealProcessRecorderError::new(
            RealProcessRecorderErrorKind::CorruptRecord,
            "tag",
            0,
        ));
    }
    let Some(body) = bytes.get(TAG.len()..) else {
        return Err(RealProcessRecorderError::new(
            RealProcessRecorderErrorKind::CorruptRecord,
            "tag",
            0,
        ));
    };
    let reader = &mut Reader::new(body);
    let run_id = get_fixed(reader).map_err(map)?;
    let profile = reader.b().map_err(map)?.bytes.to_vec();
    let run_seed = reader.b().map_err(map)?.bytes.to_vec();
    let server_version = reader.b().map_err(map)?.bytes.to_vec();
    let client_version = reader.b().map_err(map)?.bytes.to_vec();
    let recorder_version = reader.b().map_err(map)?.bytes.to_vec();
    let platform = reader.b().map_err(map)?.bytes.to_vec();
    let fixture_digest = reader.id().map_err(map)?;
    let native_hash = match reader.u64().map_err(map)? {
        1 => NativeHash::Sha384,
        2 => NativeHash::Sha512,
        _ => {
            return Err(RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::CorruptRecord,
                "native_hash",
                reader.pos(),
            ))
        }
    };
    let limits = RealProcessRecorderLimits {
        max_events: n_usize(reader).map_err(map)?,
        max_history_bytes: n_usize(reader).map_err(map)?,
        max_payload_bytes: n_usize(reader).map_err(map)?,
        max_pin_bytes: n_usize(reader).map_err(map)?,
        max_label_bytes: n_usize(reader).map_err(map)?,
    };
    validate_limits(limits)?;
    let metadata = RealProcessRunMetadata {
        run_id,
        profile,
        run_seed,
        server_version,
        client_version,
        recorder_version,
        platform,
        fixture_digest,
        native_hash,
    };
    validate_metadata(&metadata, limits)?;
    let status = reader.u64().map_err(map)?;
    let bound = reader.u64().map_err(map)?;
    let completion = match (status, bound) {
        (1, 0) => None,
        (2, 0) => Some(RealProcessCompletion::Complete),
        (3, code) => Some(RealProcessCompletion::InconclusiveAtBound(
            WitnessBoundDimension::decode(code).ok_or_else(|| {
                RealProcessRecorderError::new(
                    RealProcessRecorderErrorKind::CorruptRecord,
                    "completion",
                    reader.pos(),
                )
            })?,
        )),
        _ => {
            return Err(RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::CorruptRecord,
                "completion",
                reader.pos(),
            ))
        }
    };
    let count = n_usize(reader).map_err(map)?;
    let mut events = Vec::new();
    for _ in 0..count {
        events.push(get_event(reader).map_err(map)?);
    }
    reader.finish().map_err(map)?;
    let record = HistoryRecord {
        metadata,
        limits,
        completion,
        events,
    };
    validate_history(&record)?;
    Ok(record)
}

fn validate_pin(
    pin: &Option<ClientPinCapture>,
    native: NativeHash,
    position: usize,
) -> Result<(), RealProcessRecorderError> {
    if let Some(pin) = pin {
        validate_typed_id(&pin.pin_digest, native, "client_pin.digest", position)?;
        if pin.pin_digest.digest != native_bytes(native, &pin.pin_bytes) {
            return Err(malformed("client_pin.digest", position));
        }
    }
    Ok(())
}

fn validate_history(record: &HistoryRecord) -> Result<(), RealProcessRecorderError> {
    if record.events.len() > record.limits.max_events {
        return Err(bound_error("events", record.events.len()));
    }
    let mut requests = BTreeMap::<RealProcessRequestId, RequestState>::new();
    let mut restarts = 0u64;
    let mut previous = None::<u64>;
    for (position, event) in record.events.iter().enumerate() {
        let expected = u64::try_from(position)
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or_else(|| bound_error("sequence", position))?;
        if event.sequence != expected {
            return Err(malformed("sequence", position));
        }
        if previous.is_some_and(|value| event.monotonic_ns < value) {
            return Err(RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::NonMonotonic,
                "monotonic_ns",
                position,
            ));
        }
        previous = Some(event.monotonic_ns);
        let native = record.metadata.native_hash;
        match &event.kind {
            RealProcessEventKind::Invocation {
                request_id,
                operation,
                request_digest,
                request_bytes,
                client_pin,
            } => {
                if request_bytes.is_empty() || request_bytes.len() > record.limits.max_payload_bytes
                {
                    return Err(bound_error("request_bytes", position));
                }
                validate_operation(operation, native, record.limits, position)?;
                validate_typed_id(request_digest, native, "request_digest", position)?;
                if request_digest.digest != native_bytes(native, request_bytes) {
                    return Err(malformed("request_digest", position));
                }
                validate_pin(client_pin, native, position)?;
                if requests
                    .insert(
                        *request_id,
                        RequestState {
                            actor: event.actor,
                            domain: event.domain,
                            responded: false,
                        },
                    )
                    .is_some()
                {
                    return Err(RealProcessRecorderError::new(
                        RealProcessRecorderErrorKind::DuplicateRequestId,
                        "request_id",
                        position,
                    ));
                }
            }
            RealProcessEventKind::Response {
                request_id,
                outcome,
                response_digest,
                response_bytes,
                client_pin,
            } => {
                if response_bytes.is_empty()
                    || response_bytes.len() > record.limits.max_payload_bytes
                {
                    return Err(bound_error("response_bytes", position));
                }
                validate_response(outcome, native, record.limits, position)?;
                validate_typed_id(response_digest, native, "response_digest", position)?;
                if response_digest.digest != native_bytes(native, response_bytes) {
                    return Err(malformed("response_digest", position));
                }
                validate_pin(client_pin, native, position)?;
                let Some(state) = requests.get_mut(request_id) else {
                    return Err(RealProcessRecorderError::new(
                        RealProcessRecorderErrorKind::UnknownRequestId,
                        "request_id",
                        position,
                    ));
                };
                if state.actor != event.actor || state.domain != event.domain {
                    return Err(RealProcessRecorderError::new(
                        RealProcessRecorderErrorKind::ScopeMismatch,
                        "actor/domain",
                        position,
                    ));
                }
                if state.responded {
                    return Err(RealProcessRecorderError::new(
                        RealProcessRecorderErrorKind::DuplicateResponse,
                        "request_id",
                        position,
                    ));
                }
                state.responded = true;
            }
            RealProcessEventKind::Restart {
                restart_ordinal,
                boundary_label,
                ..
            } => {
                restarts = restarts
                    .checked_add(1)
                    .ok_or_else(|| bound_error("restart_count", position))?;
                if *restart_ordinal != restarts {
                    return Err(malformed("restart_ordinal", position));
                }
                if boundary_label.is_empty() || boundary_label.len() > record.limits.max_label_bytes
                {
                    return Err(bound_error("boundary_label", position));
                }
            }
            RealProcessEventKind::PostRecoveryRead {
                request_id,
                after_restart,
                outcome,
                read_digest,
                read_bytes,
                client_pin,
                ..
            } => {
                if *after_restart == 0 || *after_restart > restarts {
                    return Err(RealProcessRecorderError::new(
                        RealProcessRecorderErrorKind::UnknownRestart,
                        "after_restart",
                        position,
                    ));
                }
                if read_bytes.is_empty() || read_bytes.len() > record.limits.max_payload_bytes {
                    return Err(bound_error("read_bytes", position));
                }
                validate_response(outcome, native, record.limits, position)?;
                validate_typed_id(read_digest, native, "read_digest", position)?;
                if read_digest.digest != native_bytes(native, read_bytes) {
                    return Err(malformed("read_digest", position));
                }
                validate_pin(client_pin, native, position)?;
                if requests
                    .insert(
                        *request_id,
                        RequestState {
                            actor: event.actor,
                            domain: event.domain,
                            responded: true,
                        },
                    )
                    .is_some()
                {
                    return Err(RealProcessRecorderError::new(
                        RealProcessRecorderErrorKind::DuplicateRequestId,
                        "request_id",
                        position,
                    ));
                }
            }
        }
    }
    Ok(())
}

fn read_object<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    max_bytes: usize,
) -> Result<Vec<u8>, RealProcessRecorderError> {
    let mut options = BoundedReadOptions::new(65_536, Some(max_bytes));
    options.out_of_range = OutOfRangePolicy::EofAfterStart;
    read_bounded_object(storage, path, options)
        .map(|output| output.bytes)
        .map_err(|error| match error {
            BoundedReadError::NotFoundAtStart => {
                RealProcessRecorderError::new(RealProcessRecorderErrorKind::NotFound, "history", 0)
            }
            BoundedReadError::Storage(failure) => {
                RealProcessRecorderError::storage_error(failure, 0)
            }
            _ => RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::CorruptRecord,
                "history",
                0,
            ),
        })
}

/// Compare-and-published real-process observation recorder.
#[derive(Debug)]
pub struct RealProcessRecorder {
    paths: RealProcessRecorderPaths,
    record: HistoryRecord,
    object: StorageObjectMetadata,
    requests: BTreeMap<RealProcessRequestId, RequestState>,
    restart_count: u64,
    last_monotonic_ns: Option<u64>,
    poisoned: bool,
}

impl RealProcessRecorder {
    /// Creates an empty history object. Existing objects are never overwritten.
    pub fn create<S: StorageFs + ?Sized>(
        storage: &mut S,
        paths: RealProcessRecorderPaths,
        metadata: RealProcessRunMetadata,
        limits: RealProcessRecorderLimits,
    ) -> Result<Self, RealProcessRecorderError> {
        validate_limits(limits)?;
        validate_metadata(&metadata, limits)?;
        let record = HistoryRecord {
            metadata,
            limits,
            completion: None,
            events: Vec::new(),
        };
        let bytes = encode_record(&record)?;
        storage
            .create_exclusive(&paths.history, &bytes)
            .map_err(|failure| {
                if failure == StorageFailure::AlreadyExists {
                    RealProcessRecorderError::new(
                        RealProcessRecorderErrorKind::AlreadyExists,
                        "history",
                        0,
                    )
                } else {
                    RealProcessRecorderError::storage_error(failure, 0)
                }
            })?;
        let parent = paths.history.parent();
        storage
            .sync_dir(&parent)
            .map_err(|failure| RealProcessRecorderError::storage_error(failure, 0))?;
        if read_object(storage, &paths.history, limits.max_history_bytes)? != bytes {
            return Err(RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::ReadbackMismatch,
                "history",
                0,
            ));
        }
        let object = storage
            .stat(&paths.history)
            .map_err(|failure| RealProcessRecorderError::storage_error(failure, 0))?;
        Ok(Self {
            paths,
            record,
            object,
            requests: BTreeMap::new(),
            restart_count: 0,
            last_monotonic_ns: None,
            poisoned: false,
        })
    }

    /// Opens and validates an existing canonical history.
    pub fn open<S: StorageFs + ?Sized>(
        storage: &mut S,
        paths: RealProcessRecorderPaths,
    ) -> Result<Self, RealProcessRecorderError> {
        let object = storage.stat(&paths.history).map_err(|failure| {
            if failure == StorageFailure::NotFound {
                RealProcessRecorderError::new(RealProcessRecorderErrorKind::NotFound, "history", 0)
            } else {
                RealProcessRecorderError::storage_error(failure, 0)
            }
        })?;
        let bytes = read_object(storage, &paths.history, MAX_RECORD_BYTES)?;
        let record = decode_record(&bytes)?;
        let mut requests = BTreeMap::new();
        let mut restart_count = 0u64;
        let mut last_monotonic_ns = None;
        for event in &record.events {
            last_monotonic_ns = Some(event.monotonic_ns);
            match &event.kind {
                RealProcessEventKind::Invocation { request_id, .. } => {
                    requests.insert(
                        *request_id,
                        RequestState {
                            actor: event.actor,
                            domain: event.domain,
                            responded: false,
                        },
                    );
                }
                RealProcessEventKind::Response { request_id, .. } => {
                    if let Some(state) = requests.get_mut(request_id) {
                        state.responded = true;
                    }
                }
                RealProcessEventKind::Restart {
                    restart_ordinal, ..
                } => restart_count = *restart_ordinal,
                RealProcessEventKind::PostRecoveryRead { request_id, .. } => {
                    requests.insert(
                        *request_id,
                        RequestState {
                            actor: event.actor,
                            domain: event.domain,
                            responded: true,
                        },
                    );
                }
            }
        }
        Ok(Self {
            paths,
            record,
            object,
            requests,
            restart_count,
            last_monotonic_ns,
            poisoned: false,
        })
    }

    /// Canonical events accepted into the history.
    pub fn events(&self) -> &[RealProcessEvent] {
        &self.record.events
    }
    /// Immutable run metadata.
    pub fn metadata(&self) -> &RealProcessRunMetadata {
        &self.record.metadata
    }
    /// Completion if sealed.
    pub const fn completion(&self) -> Option<RealProcessCompletion> {
        self.record.completion
    }
    /// Number of accepted events.
    pub fn len(&self) -> usize {
        self.record.events.len()
    }
    /// Whether the history is empty.
    pub fn is_empty(&self) -> bool {
        self.record.events.is_empty()
    }
    /// Invocation IDs with no response capture.
    pub fn unresolved_requests(&self) -> Vec<RealProcessRequestId> {
        self.requests
            .iter()
            .filter_map(|(id, state)| if state.responded { None } else { Some(*id) })
            .collect()
    }

    fn ensure_mutable(&self) -> Result<(), RealProcessRecorderError> {
        if self.poisoned {
            return Err(RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::StorageUncertain,
                "history",
                self.record.events.len(),
            ));
        }
        if self.record.completion.is_some() {
            return Err(RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::AlreadySealed,
                "history",
                self.record.events.len(),
            ));
        }
        Ok(())
    }

    fn check_monotonic(&self, monotonic_ns: u64) -> Result<(), RealProcessRecorderError> {
        if self
            .last_monotonic_ns
            .is_some_and(|previous| monotonic_ns < previous)
        {
            return Err(RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::NonMonotonic,
                "monotonic_ns",
                self.record.events.len(),
            ));
        }
        Ok(())
    }

    fn next_sequence(&self) -> Result<u64, RealProcessRecorderError> {
        u64::try_from(self.record.events.len())
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or_else(|| bound_error("sequence", self.record.events.len()))
    }

    fn poison<T>(
        &mut self,
        error: RealProcessRecorderError,
    ) -> Result<T, RealProcessRecorderError> {
        self.poisoned = true;
        Err(error)
    }

    fn publish<S: StorageFs + ?Sized>(
        &mut self,
        storage: &mut S,
        bytes: &[u8],
    ) -> Result<(), RealProcessRecorderError> {
        let receipt = match storage.publish(
            &self.paths.history,
            bytes,
            PublishMode::ReplaceExpected {
                generation: self.object.generation,
                fence: self.object.fence,
            },
        ) {
            Ok(receipt) => receipt,
            Err(failure) => {
                return self.poison(RealProcessRecorderError::storage_error(
                    failure,
                    self.record.events.len(),
                ))
            }
        };
        let parent = self.paths.history.parent();
        if let Err(failure) = storage.sync_dir(&parent) {
            return self.poison(RealProcessRecorderError::storage_error(
                failure,
                self.record.events.len(),
            ));
        }
        match read_object(
            storage,
            &self.paths.history,
            self.record.limits.max_history_bytes,
        ) {
            Ok(readback) if readback == bytes => {}
            Ok(_) => {
                return self.poison(RealProcessRecorderError::new(
                    RealProcessRecorderErrorKind::ReadbackMismatch,
                    "history",
                    self.record.events.len(),
                ))
            }
            Err(error) => return self.poison(error),
        }
        self.object = StorageObjectMetadata {
            generation: receipt.generation,
            fence: receipt.fence,
        };
        Ok(())
    }

    fn accept<S: StorageFs + ?Sized>(
        &mut self,
        storage: &mut S,
        event: RealProcessEvent,
    ) -> Result<RealProcessCaptureReceipt, RealProcessRecorderError> {
        self.ensure_mutable()?;
        if self.record.events.len() >= self.record.limits.max_events {
            return Err(bound_error("events", self.record.events.len()));
        }
        let mut candidate = self.record.clone();
        candidate.events.push(event.clone());
        let bytes = encode_record(&candidate)?;
        self.publish(storage, &bytes)?;
        let receipt = RealProcessCaptureReceipt {
            sequence: event.sequence,
            generation: self.object.generation,
            fence: self.object.fence,
            history_bytes: bytes.len(),
        };
        self.last_monotonic_ns = Some(event.monotonic_ns);
        match &event.kind {
            RealProcessEventKind::Invocation { request_id, .. } => {
                self.requests.insert(
                    *request_id,
                    RequestState {
                        actor: event.actor,
                        domain: event.domain,
                        responded: false,
                    },
                );
            }
            RealProcessEventKind::Response { request_id, .. } => {
                if let Some(state) = self.requests.get_mut(request_id) {
                    state.responded = true;
                }
            }
            RealProcessEventKind::Restart {
                restart_ordinal, ..
            } => self.restart_count = *restart_ordinal,
            RealProcessEventKind::PostRecoveryRead { request_id, .. } => {
                self.requests.insert(
                    *request_id,
                    RequestState {
                        actor: event.actor,
                        domain: event.domain,
                        responded: true,
                    },
                );
            }
        }
        self.record.events.push(event);
        Ok(receipt)
    }

    /// Captures one invocation with a globally unique request ID.
    pub fn capture_invocation<S: StorageFs + ?Sized>(
        &mut self,
        storage: &mut S,
        input: InvocationCapture,
    ) -> Result<RealProcessCaptureReceipt, RealProcessRecorderError> {
        self.ensure_mutable()?;
        self.check_monotonic(input.monotonic_ns)?;
        let position = self.record.events.len();
        if self.requests.contains_key(&input.request_id) {
            return Err(RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::DuplicateRequestId,
                "request_id",
                position,
            ));
        }
        if input.request_bytes.is_empty()
            || input.request_bytes.len() > self.record.limits.max_payload_bytes
        {
            return Err(bound_error("request_bytes", position));
        }
        validate_operation(
            &input.operation,
            self.record.metadata.native_hash,
            self.record.limits,
            position,
        )?;
        let pin = pin_capture(
            &input.client_pin,
            self.record.metadata.native_hash,
            self.record.limits,
            position,
        )?;
        let request_digest = native_id(self.record.metadata.native_hash, &input.request_bytes);
        let event = RealProcessEvent {
            sequence: self.next_sequence()?,
            monotonic_ns: input.monotonic_ns,
            actor: input.actor,
            domain: input.domain,
            kind: RealProcessEventKind::Invocation {
                request_id: input.request_id,
                operation: input.operation,
                request_digest,
                request_bytes: input.request_bytes,
                client_pin: pin,
            },
        };
        self.accept(storage, event)
    }

    /// Captures one response for a previously unresolved invocation.
    pub fn capture_response<S: StorageFs + ?Sized>(
        &mut self,
        storage: &mut S,
        input: ResponseCapture,
    ) -> Result<RealProcessCaptureReceipt, RealProcessRecorderError> {
        self.ensure_mutable()?;
        self.check_monotonic(input.monotonic_ns)?;
        let position = self.record.events.len();
        let Some(state) = self.requests.get(&input.request_id) else {
            return Err(RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::UnknownRequestId,
                "request_id",
                position,
            ));
        };
        if state.responded {
            return Err(RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::DuplicateResponse,
                "request_id",
                position,
            ));
        }
        if state.actor != input.actor || state.domain != input.domain {
            return Err(RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::ScopeMismatch,
                "actor/domain",
                position,
            ));
        }
        if input.response_bytes.is_empty()
            || input.response_bytes.len() > self.record.limits.max_payload_bytes
        {
            return Err(bound_error("response_bytes", position));
        }
        validate_response(
            &input.outcome,
            self.record.metadata.native_hash,
            self.record.limits,
            position,
        )?;
        let pin = pin_capture(
            &input.client_pin,
            self.record.metadata.native_hash,
            self.record.limits,
            position,
        )?;
        let response_digest = native_id(self.record.metadata.native_hash, &input.response_bytes);
        let event = RealProcessEvent {
            sequence: self.next_sequence()?,
            monotonic_ns: input.monotonic_ns,
            actor: input.actor,
            domain: input.domain,
            kind: RealProcessEventKind::Response {
                request_id: input.request_id,
                outcome: input.outcome,
                response_digest,
                response_bytes: input.response_bytes,
                client_pin: pin,
            },
        };
        self.accept(storage, event)
    }

    /// Captures one restart/crash boundary.
    pub fn capture_restart<S: StorageFs + ?Sized>(
        &mut self,
        storage: &mut S,
        input: RestartCapture,
    ) -> Result<RealProcessCaptureReceipt, RealProcessRecorderError> {
        self.ensure_mutable()?;
        self.check_monotonic(input.monotonic_ns)?;
        let position = self.record.events.len();
        if input.boundary_label.is_empty()
            || input.boundary_label.len() > self.record.limits.max_label_bytes
        {
            return Err(bound_error("boundary_label", position));
        }
        let restart_ordinal = self
            .restart_count
            .checked_add(1)
            .ok_or_else(|| bound_error("restart_count", position))?;
        let event = RealProcessEvent {
            sequence: self.next_sequence()?,
            monotonic_ns: input.monotonic_ns,
            actor: input.actor,
            domain: input.domain,
            kind: RealProcessEventKind::Restart {
                restart_ordinal,
                cause: input.cause,
                boundary_label: input.boundary_label,
            },
        };
        self.accept(storage, event)
    }

    /// Captures one atomic post-recovery read after a recorded restart.
    pub fn capture_post_recovery_read<S: StorageFs + ?Sized>(
        &mut self,
        storage: &mut S,
        input: PostRecoveryReadCapture,
    ) -> Result<RealProcessCaptureReceipt, RealProcessRecorderError> {
        self.ensure_mutable()?;
        self.check_monotonic(input.monotonic_ns)?;
        let position = self.record.events.len();
        if self.requests.contains_key(&input.request_id) {
            return Err(RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::DuplicateRequestId,
                "request_id",
                position,
            ));
        }
        if input.after_restart == 0 || input.after_restart > self.restart_count {
            return Err(RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::UnknownRestart,
                "after_restart",
                position,
            ));
        }
        if input.read_bytes.is_empty()
            || input.read_bytes.len() > self.record.limits.max_payload_bytes
        {
            return Err(bound_error("read_bytes", position));
        }
        validate_response(
            &input.outcome,
            self.record.metadata.native_hash,
            self.record.limits,
            position,
        )?;
        let pin = pin_capture(
            &input.client_pin,
            self.record.metadata.native_hash,
            self.record.limits,
            position,
        )?;
        let read_digest = native_id(self.record.metadata.native_hash, &input.read_bytes);
        let event = RealProcessEvent {
            sequence: self.next_sequence()?,
            monotonic_ns: input.monotonic_ns,
            actor: input.actor,
            domain: input.domain,
            kind: RealProcessEventKind::PostRecoveryRead {
                request_id: input.request_id,
                after_restart: input.after_restart,
                kind: input.kind,
                outcome: input.outcome,
                read_digest,
                read_bytes: input.read_bytes,
                client_pin: pin,
            },
        };
        self.accept(storage, event)
    }

    /// Seals the history. Repeating the same completion is idempotent; a
    /// conflicting completion is refused.
    pub fn seal<S: StorageFs + ?Sized>(
        &mut self,
        storage: &mut S,
        completion: RealProcessCompletion,
    ) -> Result<RealProcessSealOutcome, RealProcessRecorderError> {
        if self.poisoned {
            return Err(RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::StorageUncertain,
                "history",
                self.record.events.len(),
            ));
        }
        if let Some(existing) = self.record.completion {
            if existing != completion {
                return Err(RealProcessRecorderError::new(
                    RealProcessRecorderErrorKind::SealConflict,
                    "completion",
                    self.record.events.len(),
                ));
            }
            let witness = self.witness().ok_or_else(|| {
                RealProcessRecorderError::new(
                    RealProcessRecorderErrorKind::CorruptRecord,
                    "completion",
                    self.record.events.len(),
                )
            })?;
            return Ok(RealProcessSealOutcome {
                witness,
                reused_existing_seal: true,
            });
        }
        let mut candidate = self.record.clone();
        candidate.completion = Some(completion);
        let bytes = encode_record(&candidate)?;
        self.publish(storage, &bytes)?;
        self.record.completion = Some(completion);
        let witness = self.witness().ok_or_else(|| {
            RealProcessRecorderError::new(
                RealProcessRecorderErrorKind::CorruptRecord,
                "completion",
                self.record.events.len(),
            )
        })?;
        Ok(RealProcessSealOutcome {
            witness,
            reused_existing_seal: false,
        })
    }

    /// Derives the frozen witness for a sealed history.
    pub fn witness(&self) -> Option<RealProcessWitness> {
        let completion = self.record.completion?;
        let encoded = encode_record(&self.record).ok()?;
        let mut invocations = 0u64;
        let mut responses = 0u64;
        let mut reads = 0u64;
        let mut pins = BTreeSet::new();
        for event in &self.record.events {
            match &event.kind {
                RealProcessEventKind::Invocation { client_pin, .. } => {
                    invocations = invocations.checked_add(1)?;
                    if let Some(pin) = client_pin {
                        pins.insert(pin.pin_digest.clone());
                    }
                }
                RealProcessEventKind::Response { client_pin, .. } => {
                    responses = responses.checked_add(1)?;
                    if let Some(pin) = client_pin {
                        pins.insert(pin.pin_digest.clone());
                    }
                }
                RealProcessEventKind::Restart { .. } => {}
                RealProcessEventKind::PostRecoveryRead { client_pin, .. } => {
                    reads = reads.checked_add(1)?;
                    if let Some(pin) = client_pin {
                        pins.insert(pin.pin_digest.clone());
                    }
                }
            }
        }
        Some(RealProcessWitness {
            run_id: self.record.metadata.run_id,
            completion,
            event_count: u64::try_from(self.record.events.len()).ok()?,
            invocation_count: invocations,
            response_count: responses,
            restart_count: self.restart_count,
            post_recovery_read_count: reads,
            unresolved_requests: self.unresolved_requests(),
            client_pin_digests: pins.into_iter().collect(),
            history_digest: native_id(self.record.metadata.native_hash, &encoded),
            history_bytes: encoded.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_foundation::rec_codec::HashAlg;

    fn native() -> NativeHash {
        NativeHash::Sha384
    }

    fn metadata() -> RealProcessRunMetadata {
        RealProcessRunMetadata {
            run_id: [7; FIXED_BYTES],
            profile: b"AT-C12/AT-09".to_vec(),
            run_seed: b"seed-0001".to_vec(),
            server_version: b"server-test".to_vec(),
            client_version: b"client-test".to_vec(),
            recorder_version: b"recorder-test".to_vec(),
            platform: b"test-platform".to_vec(),
            fixture_digest: TypedId::sha384_filled(9),
            native_hash: native(),
        }
    }

    fn limits() -> RealProcessRecorderLimits {
        RealProcessRecorderLimits::interface_default()
    }

    fn actor() -> RealProcessIdentity {
        RealProcessIdentity::new(RealProcessRole::Client, [3; FIXED_BYTES])
    }

    fn domain() -> [u8; FIXED_BYTES] {
        [4; FIXED_BYTES]
    }

    fn land_operation() -> InvocationOperation {
        InvocationOperation::land_submit(RequestToken::from_u64(11), None)
    }

    fn invocation(sequence: u64, monotonic_ns: u64, id: u64) -> RealProcessEvent {
        let request_bytes = format!("request-{id}").into_bytes();
        RealProcessEvent {
            sequence,
            monotonic_ns,
            actor: actor(),
            domain: domain(),
            kind: RealProcessEventKind::Invocation {
                request_id: RealProcessRequestId::from_u64(id),
                operation: land_operation(),
                request_digest: native_id(native(), &request_bytes),
                request_bytes,
                client_pin: None,
            },
        }
    }

    fn response(sequence: u64, monotonic_ns: u64, id: u64) -> RealProcessEvent {
        let response_bytes = format!("response-{id}").into_bytes();
        RealProcessEvent {
            sequence,
            monotonic_ns,
            actor: actor(),
            domain: domain(),
            kind: RealProcessEventKind::Response {
                request_id: RealProcessRequestId::from_u64(id),
                outcome: ResponseObservation::accepted(200),
                response_digest: native_id(native(), &response_bytes),
                response_bytes,
                client_pin: None,
            },
        }
    }

    fn record(events: Vec<RealProcessEvent>) -> HistoryRecord {
        HistoryRecord {
            metadata: metadata(),
            limits: limits(),
            completion: None,
            events,
        }
    }

    #[test]
    fn empty_record_roundtrips_canonically() {
        let original = record(Vec::new());
        let encoded = encode_record(&original).expect("encode empty record");
        assert!(encoded.starts_with(TAG));
        let decoded = decode_record(&encoded).expect("decode empty record");
        assert_eq!(decoded, original);
        assert_eq!(encode_record(&decoded).expect("re-encode"), encoded);
    }

    #[test]
    fn malformed_tags_trailing_bytes_and_bad_limits_are_refused() {
        let encoded = encode_record(&record(Vec::new())).expect("encode");
        let mut bad_tag = encoded.clone();
        bad_tag[0] ^= 1;
        assert_eq!(
            decode_record(&bad_tag).expect_err("bad tag").kind,
            RealProcessRecorderErrorKind::CorruptRecord
        );
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            decode_record(&trailing).expect_err("trailing").kind,
            RealProcessRecorderErrorKind::CorruptRecord
        );

        let mut zero = limits();
        zero.max_events = 0;
        assert_eq!(
            validate_limits(zero).expect_err("zero events").kind,
            RealProcessRecorderErrorKind::BoundsExceeded
        );
        let mut wide = limits();
        wide.max_history_bytes = MAX_RECORD_BYTES + 1;
        assert_eq!(
            validate_limits(wide).expect_err("wide history").kind,
            RealProcessRecorderErrorKind::BoundsExceeded
        );
    }

    #[test]
    fn metadata_requires_nonzero_run_labels_and_native_fixture_width() {
        let mut bad = metadata();
        bad.run_id = [0; FIXED_BYTES];
        assert_eq!(
            validate_metadata(&bad, limits())
                .expect_err("zero run")
                .field,
            "run_id"
        );
        let mut empty_profile = metadata();
        empty_profile.profile.clear();
        assert_eq!(
            validate_metadata(&empty_profile, limits())
                .expect_err("empty profile")
                .field,
            "profile"
        );
        let mut bad_fixture = metadata();
        bad_fixture.fixture_digest.digest.pop();
        assert_eq!(
            validate_metadata(&bad_fixture, limits())
                .expect_err("bad fixture")
                .kind,
            RealProcessRecorderErrorKind::MalformedInput
        );
    }

    #[test]
    fn operation_binding_shape_is_exact() {
        validate_operation(&land_operation(), native(), limits(), 0).expect("valid land");

        let mut missing_token = land_operation();
        missing_token.idempotency = None;
        assert_eq!(
            validate_operation(&missing_token, native(), limits(), 0)
                .expect_err("missing token")
                .field,
            "operation.binding"
        );

        let mut mismatched = land_operation();
        mismatched.hold = Some(TypedId::sha384_filled(8));
        assert_eq!(
            validate_operation(&mismatched, native(), limits(), 0)
                .expect_err("mismatched hold")
                .kind,
            RealProcessRecorderErrorKind::MalformedInput
        );

        let other = InvocationOperation {
            class: OperationClass::OtherAuthenticated,
            idempotency: Some(RequestToken::from_u64(12)),
            conditional_head: None,
            hold: None,
            expected_generation: None,
            operation_label: b"future-operation".to_vec(),
        };
        validate_operation(&other, native(), limits(), 0).expect("valid other");
    }

    #[test]
    fn response_binding_shape_distinguishes_timeout_from_acknowledgement() {
        validate_response(&ResponseObservation::accepted(200), native(), limits(), 0)
            .expect("valid accepted");

        let mut accepted_with_hold = ResponseObservation::accepted(200);
        accepted_with_hold.hold = Some(TypedId::sha384_filled(8));
        assert_eq!(
            validate_response(&accepted_with_hold, native(), limits(), 0)
                .expect_err("accepted hold")
                .field,
            "outcome.binding"
        );

        let mut timeout = ResponseObservation::accepted(0);
        timeout.class = ResponseOutcomeClass::Timeout;
        validate_response(&timeout, native(), limits(), 0).expect("valid timeout");
        timeout.status = 500;
        assert_eq!(
            validate_response(&timeout, native(), limits(), 0)
                .expect_err("timeout status")
                .kind,
            RealProcessRecorderErrorKind::MalformedInput
        );
    }

    #[test]
    fn canonical_history_rejects_nonmonotonic_or_nonsequential_events() {
        let valid = record(vec![invocation(1, 10, 1), response(2, 10, 1)]);
        validate_history(&valid).expect("equal timestamps are monotonic");

        let mut regressed = valid.clone();
        regressed.events[1].monotonic_ns = 9;
        assert_eq!(
            validate_history(&regressed).expect_err("regression").kind,
            RealProcessRecorderErrorKind::NonMonotonic
        );

        let mut gap = valid.clone();
        gap.events[1].sequence = 3;
        assert_eq!(
            validate_history(&gap).expect_err("sequence gap").field,
            "sequence"
        );
    }

    #[test]
    fn canonical_history_rejects_duplicate_unknown_or_scoped_responses() {
        let duplicate = record(vec![invocation(1, 10, 1), invocation(2, 11, 1)]);

        assert_eq!(
            validate_history(&duplicate)
                .expect_err("duplicate request")
                .kind,
            RealProcessRecorderErrorKind::DuplicateRequestId
        );

        let unknown = record(vec![invocation(1, 10, 1), response(2, 11, 2)]);
        assert_eq!(
            validate_history(&unknown)
                .expect_err("unknown response")
                .kind,
            RealProcessRecorderErrorKind::UnknownRequestId
        );

        let mut wrong_actor = record(vec![invocation(1, 10, 1), response(2, 11, 1)]);
        wrong_actor.events[1].actor.instance = [9; FIXED_BYTES];
        assert_eq!(
            validate_history(&wrong_actor)
                .expect_err("wrong actor")
                .kind,
            RealProcessRecorderErrorKind::ScopeMismatch
        );
    }

    #[test]
    fn canonical_history_recomputes_payload_and_pin_digests() {
        let mut bad_payload = record(vec![invocation(1, 10, 1)]);
        let RealProcessEventKind::Invocation { request_digest, .. } =
            &mut bad_payload.events[0].kind
        else {
            panic!("invocation");
        };
        request_digest.digest[0] ^= 1;
        assert_eq!(
            validate_history(&bad_payload)
                .expect_err("payload digest")
                .field,
            "request_digest"
        );

        let pin = b"pin-file-v1".to_vec();
        let mut pinned = invocation(1, 10, 1);
        let RealProcessEventKind::Invocation { client_pin, .. } = &mut pinned.kind else {
            panic!("invocation");
        };
        *client_pin = Some(ClientPinCapture {
            pin_bytes: pin,
            pin_digest: native_id(native(), b"other-pin"),
        });
        let bad_pin = record(vec![pinned]);
        assert_eq!(
            validate_history(&bad_pin).expect_err("pin digest").field,
            "client_pin.digest"
        );
    }

    #[test]
    fn sha512_native_hash_roundtrips_with_matching_fixture_width() {
        let mut sha512_metadata = metadata();
        sha512_metadata.native_hash = NativeHash::Sha512;
        sha512_metadata.fixture_digest = TypedId {
            alg: HashAlg::Sha512,
            digest: vec![9; HashAlg::Sha512.width()],
        };
        let original = HistoryRecord {
            metadata: sha512_metadata,
            limits: limits(),
            completion: Some(RealProcessCompletion::Complete),
            events: Vec::new(),
        };
        let encoded = encode_record(&original).expect("encode sha512 record");
        assert_eq!(decode_record(&encoded).expect("decode sha512"), original);
    }

    #[test]
    fn error_codes_are_stable_and_positioned() {
        let error = RealProcessRecorderError::new(
            RealProcessRecorderErrorKind::DuplicateRequestId,
            "request_id",
            7,
        );
        assert_eq!(error.code(), "real-process-recorder/duplicate-request-id");
        assert!(error.to_string().contains("position 7"));
        assert_eq!(error.storage, None);
    }
}
