//! Observed run recorder (task 4.27, requirements 11.2/11.6).
//!
//! This is the sans-I/O client recorder boundary for one agent run. The
//! adapter must construct it before the run starts, serialize every admission
//! through [`ObservedRunRecorder::append`] as the operation happens, and keep
//! recorder state outside the workload's control. Every successful append
//! returns an [`ObservationReceipt`]; the adapter must durably append that
//! receipt (or an equivalent encoding of the same facts) before admitting the
//! operation to the run and before any later candidate presentation. If that
//! durable append fails or trusted state is later found torn, the adapter must
//! call [`ObservedRunRecorder::mark_interrupted`] with the number of receipts
//! in the trusted durable prefix before sealing or accepting more evidence. A
//! failed receipt and any torn suffix are excluded from that prefix. This
//! core deliberately performs no filesystem, process, network, clock or signature
//! I/O.
//!
//! The recorder independently accumulates the exact operation order, input and
//! output views, and per-signer previous-operation link for the fresh agent
//! key. Because that key exists only for one run, a broken agent chain is
//! evidence that observation missed history; the recorder becomes interrupted
//! and can never later upgrade that incomplete prefix to a closed boundary.
//! The delegator device's global chain may contain unrelated operations, so
//! its link is recorded but not interpreted as run ordering.
//!
//! [`ObservedRunRecorder::finish`] freezes the independent count and order
//! digest. A normal agent `RUN_END` remains distinct from a device-forced
//! `RUN_CLOSED` for a killed wrapper. An open or interrupted observation is
//! not closed-run evidence. Replayed or presented operations are refused as
//! retrospective reconstruction: they may be verified by other means, but they
//! are not independent observation by this recorder.
//!
//! Signature verification, process liveness, durable storage, observer-key
//! enrollment and recorder-profile qualification belong to the adapter and
//! later verifier. Consequently the strongest assurance label exposed here is
//! cooperative `MatchesDeviceBoundary`, never `IndependentlyObserved`.

use pqvcs_server_error::impl_positioned_error;
use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, SignedHeader, TypedId, MAX_LIST_ITEMS};
use pqvcs_server_identity::agentrun::{AgentRun, TERMINAL_RUN_CLOSED, TERMINAL_RUN_END};
use pqvcs_server_identity::agentrun_boundary::order_preimage;
use pqvcs_server_identity::e5_attachment::PresentedOp;
use pqvcs_server_identity::run_delegation_guard::{
    OP_RESCUE, OP_RESTORE, OP_RUN_START, OP_SAVE, OP_SNAPSHOT, OP_UNDO, OP_UNDO_RUN,
};

/// Stable assurance label for a cooperative device boundary.
pub const MATCHES_DEVICE_BOUNDARY: &str = "MatchesDeviceBoundary";
/// Stable assurance label when observation was interrupted.
pub const OBSERVATION_INTERRUPTED: &str = "ObservationInterrupted";

/// How one operation reached the recorder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObservationProvenance {
    /// The recorder observed the operation at admission time, before later presentation.
    LiveAppend,
    /// The operation comes from replayed history or a candidate's presented list.
    ReplayedOrPresented,
}

/// The close shape established by the terminal operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObservationClose {
    /// Genuine agent `RUN_END` (terminal type 7).
    NormalRunEnd,
    /// Device-forced `RUN_CLOSED` (terminal type 10) for a killed wrapper.
    KilledRunClosed,
}

impl ObservationClose {
    /// Terminal type encoded in `agentrun/v1` kind 3.
    pub const fn terminal_type(self) -> u64 {
        match self {
            Self::NormalRunEnd => TERMINAL_RUN_END,
            Self::KilledRunClosed => TERMINAL_RUN_CLOSED,
        }
    }

    /// Stable machine-readable close label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::NormalRunEnd => "NormalRunEnd",
            Self::KilledRunClosed => "KilledRunClosed",
        }
    }
}

/// Why observation is indeterminate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InterruptionCause {
    /// The first operation admitted to the recorder was not the run start.
    MissingRunStart,
    /// The fresh agent key's previous-operation chain does not connect to the observed prefix.
    SignerChainGap,
    /// The recorder or its observation channel restarted during the run.
    RecorderRestarted,
    /// Durable recorder state was torn, truncated or otherwise not completely replayed.
    RecorderStateTorn,
    /// The adapter knows that the observation channel dropped a span of operations.
    ObservationChannelGap,
    /// The recorder process, key custody or trusted state is known or suspected to be compromised.
    RecorderCompromised,
}

impl InterruptionCause {
    /// Stable machine-readable interruption label.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingRunStart => "MissingRunStart",
            Self::SignerChainGap => "SignerChainGap",
            Self::RecorderRestarted => "RecorderRestarted",
            Self::RecorderStateTorn => "RecorderStateTorn",
            Self::ObservationChannelGap => "ObservationChannelGap",
            Self::RecorderCompromised => "RecorderCompromised",
        }
    }
}

/// An interrupted observation report. The first interruption is retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct InterruptedObservation {
    /// Why completion cannot be claimed.
    pub cause: InterruptionCause,
    /// Zero-based position of the first operation outside the intact prefix.
    pub position: usize,
    /// Number of live operations in the intact prefix. It is never completed or padded.
    pub observed_prefix_len: usize,
}

impl InterruptedObservation {
    /// The strongest assurance statement for an interrupted observation.
    pub const fn assurance(&self) -> &'static str {
        OBSERVATION_INTERRUPTED
    }
}

/// Current recorder state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecorderState {
    /// The run has no observed terminal yet.
    Open,
    /// A genuine terminal operation was observed.
    Closed(ObservationClose),
    /// Observation is incomplete or indeterminate.
    Interrupted(InterruptedObservation),
}

/// Fixed run scope and signer roles pinned before the run starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecorderConfig {
    /// Signed-record scope for the boundary. Its repository must be present.
    pub ctx: Ctx,
    /// Exact run identifier.
    pub run: [u8; 16],
    /// Exact grant Entry_ID digest bytes.
    pub grant: Vec<u8>,
    /// Enrolled delegator-device Key_ID authenticated for the grant and authorized
    /// to force-close this run.
    pub delegator: [u8; 48],
    /// Fresh single-run agent Key_ID.
    pub agent_key: [u8; 48],
    /// Native hash algorithm; fixes operation, grant and view widths.
    pub native: HashAlg,
    /// Maximum operations retained for this run, start and terminal included.
    /// The last slot is reserved for `RUN_END` or `RUN_CLOSED`.
    pub max_operations: usize,
}

/// One operation admitted to the recorder at observation time.
///
/// `op` is the normalized run evidence also used by the E5 boundary checker.
/// The view fields are the exact operation input/output views. They are
/// recorded as evidence; equality with neighboring operations is not required
/// because unrelated operations may interleave in the broader operation log.
/// `previous_signer_op` is the operation's authenticated per-signer chain link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedOperation {
    /// Normalized ordered E5 facts.
    pub op: PresentedOp,
    /// Repository from the authenticated local signed operation context.
    pub repo: [u8; 16],
    /// Key_ID that signed the operation.
    pub signer: [u8; 48],
    /// M2 operation type (`6` start, `7` agent end, `10` device close).
    pub op_type: u64,
    /// Exact input view of the operation.
    pub input_view: TypedId,
    /// Exact output view of the operation. The terminal output view becomes the
    /// boundary final view.
    pub output_view: TypedId,
    /// Exact previous-operation chain hash for this signer; all zero bytes for
    /// that signer's first operation.
    pub previous_signer_op: Vec<u8>,
}

/// Durable sequencing receipt for one successful append.
///
/// This value is a copy of the facts the recorder sequenced. The adapter must
/// make it durable before admitting the operation to the workload or using it
/// in a candidate. The core intentionally does not prescribe the private
/// trusted-recorder storage encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationReceipt {
    /// Zero-based position in exact observation order.
    pub sequence: u64,
    /// Number of operations observed through this receipt.
    pub running_count: u64,
    /// The sequenced operation facts.
    pub operation: ObservedOperation,
    /// Close established by this operation, when terminal.
    pub close: Option<ObservationClose>,
}

/// Refusal labels for observed-run recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecorderErrorKind {
    /// A scalar width, type or configuration value is malformed.
    MalformedInput,
    /// The configured operation bound would be exceeded.
    BoundExceeded,
    /// Run, grant, delegator or scope bytes do not match the pinned values.
    ScopeMismatch,
    /// Replayed or candidate-presented operations cannot become independent observation.
    RetrospectiveReconstruction,
    /// The first live observation is not the agent's run start.
    MissingRunStart,
    /// The fresh agent key's signer chain does not connect to the observed prefix.
    SignerChainInterrupted,
    /// Operation type and signer are not valid for that position in the run.
    InvalidRunOperation,
    /// An operation was offered after the observed terminal.
    PostTerminalOperation,
    /// The recorder is already interrupted and cannot accept completion evidence.
    ObservationInterrupted,
    /// Finalization was requested before a genuine terminal observation.
    ObservationOpen,
    /// The caller-supplied hash returned a digest of the wrong width.
    HashWidthMismatch,
}

impl RecorderErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedInput => "ERR_OBSERVED_RUN_MALFORMED_INPUT",
            Self::BoundExceeded => "ERR_OBSERVED_RUN_BOUND_EXCEEDED",
            Self::ScopeMismatch => "ERR_OBSERVED_RUN_SCOPE_MISMATCH",
            Self::RetrospectiveReconstruction => "ERR_OBSERVED_RUN_RETROSPECTIVE_RECONSTRUCTION",
            Self::MissingRunStart => "ERR_OBSERVED_RUN_MISSING_RUN_START",
            Self::SignerChainInterrupted => "ERR_OBSERVED_RUN_SIGNER_CHAIN_INTERRUPTED",
            Self::InvalidRunOperation => "ERR_OBSERVED_RUN_INVALID_RUN_OPERATION",
            Self::PostTerminalOperation => "ERR_OBSERVED_RUN_POST_TERMINAL_OPERATION",
            Self::ObservationInterrupted => "ERR_OBSERVED_RUN_OBSERVATION_INTERRUPTED",
            Self::ObservationOpen => "ERR_OBSERVED_RUN_OBSERVATION_OPEN",
            Self::HashWidthMismatch => "ERR_OBSERVED_RUN_HASH_WIDTH_MISMATCH",
        }
    }
}

/// A recorder refusal with a stable field and item position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecorderError {
    /// Refusal label.
    pub kind: RecorderErrorKind,
    /// Input field or subfield responsible for the refusal.
    pub field: &'static str,
    /// Zero-based operation position, or zero for scalar configuration errors.
    pub position: usize,
}

impl_positioned_error!(RecorderError, position, "{} in {} at item {}");

impl RecorderError {
    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    const fn new(kind: RecorderErrorKind, field: &'static str, position: usize) -> Self {
        Self {
            kind,
            field,
            position,
        }
    }
}

/// Independently frozen closed-run expectation.
///
/// The values are derived only from live recorder appends. They are frozen
/// before candidate presentation and are never recomputed from a presented list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedBoundary {
    /// Boundary scope.
    pub ctx: Ctx,
    /// Exact run identifier.
    pub run: [u8; 16],
    /// Exact grant Entry_ID digest bytes.
    pub grant: Vec<u8>,
    /// First observed operation.
    pub start_op: Vec<u8>,
    /// Terminal observed operation.
    pub terminal_op: Vec<u8>,
    /// Terminal type: 7 (`RUN_END`) or 10 (`RUN_CLOSED`).
    pub terminal_type: u64,
    /// Number of observed operations, start and terminal included.
    pub observed_count: u64,
    /// Native hash of `L(B(opID))` in exact execution order.
    pub order_digest: Vec<u8>,
    /// Terminal operation's output view.
    pub final_view: TypedId,
    /// Whether this is a normal end or a killed-run forced close.
    pub close: ObservationClose,
}

impl ObservedBoundary {
    /// The strongest observation assurance this core may report.
    pub const fn assurance(&self) -> &'static str {
        MATCHES_DEVICE_BOUNDARY
    }

    /// Builds the unsigned kind-3 boundary value for the observer device to sign.
    ///
    /// The signed header identifies the observer device but this method does not
    /// sign or verify anything. Signature creation belongs to the trusted device adapter.
    pub fn agentrun(&self, signed_header: SignedHeader) -> AgentRun {
        AgentRun {
            signed_header,
            ctx: self.ctx.clone(),
            run: self.run,
            grant: self.grant.clone(),
            start_op: self.start_op.clone(),
            terminal_op: self.terminal_op.clone(),
            terminal_type: self.terminal_type,
            observed_count: self.observed_count,
            order_digest: self.order_digest.clone(),
            final_view: self.final_view.clone(),
        }
    }
}

/// Final recorder outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecorderFinish {
    /// A closed run with independently frozen count/order evidence.
    Closed(Box<ObservedBoundary>),
    /// Observation was interrupted; no boundary is produced.
    Interrupted(InterruptedObservation),
}

/// Append-only live recorder for one agent run.
#[derive(Debug, Clone)]
pub struct ObservedRunRecorder {
    config: RecorderConfig,
    operations: Vec<ObservedOperation>,
    agent_head: Option<Vec<u8>>,
    state: RecorderState,
}

impl ObservedRunRecorder {
    /// Constructs a recorder before the run starts.
    pub fn new(config: RecorderConfig) -> Result<Self, RecorderError> {
        if config.ctx.repo.is_none() {
            return Err(RecorderError::new(
                RecorderErrorKind::ScopeMismatch,
                "ctx.repo",
                0,
            ));
        }
        if config.grant.len() != config.native.width() {
            return Err(RecorderError::new(
                RecorderErrorKind::MalformedInput,
                "grant",
                0,
            ));
        }
        if config.agent_key == config.delegator {
            return Err(RecorderError::new(
                RecorderErrorKind::MalformedInput,
                "agent_key",
                0,
            ));
        }
        if config.max_operations < 2 || config.max_operations > MAX_LIST_ITEMS {
            return Err(RecorderError::new(
                RecorderErrorKind::BoundExceeded,
                "max_operations",
                0,
            ));
        }
        Ok(Self {
            config,
            operations: Vec::new(),
            agent_head: None,
            state: RecorderState::Open,
        })
    }

    /// Current state.
    pub const fn state(&self) -> RecorderState {
        self.state
    }

    /// Number of operations in the intact observed prefix.
    pub fn len(&self) -> usize {
        self.operations.len()
    }

    /// Whether no operation has been observed.
    pub fn is_empty(&self) -> bool {
        self.operations.is_empty()
    }

    /// Intact observed prefix. It is never reconstructed or padded after interruption.
    pub fn operations(&self) -> &[ObservedOperation] {
        &self.operations
    }

    /// Records adapter-observed interruption evidence. The first interruption wins.
    ///
    /// Use this when durable recorder state is torn, the recorder restarts while
    /// the run may have progressed, the observation channel reports a gap, or
    /// recorder/key custody is compromised.
    /// `intact_prefix_len` is the number of leading receipts the adapter knows
    /// are durable and intact. Pass the failed receipt's sequence on a failed
    /// write, or the first torn receipt's sequence on storage damage. It must
    /// not exceed the current sequence length; invalid values leave state intact.
    /// The untrusted suffix is discarded, never counted as observed evidence.
    /// This may conservatively interrupt a closed but not yet finalized recorder:
    /// the close shape was observed, yet damaged trusted state means the recorder
    /// cannot honestly persist and freeze the independent expectation.
    pub fn mark_interrupted(
        &mut self,
        cause: InterruptionCause,
        intact_prefix_len: usize,
    ) -> Result<(), RecorderError> {
        if intact_prefix_len > self.operations.len() {
            return Err(RecorderError::new(
                RecorderErrorKind::MalformedInput,
                "intact_prefix_len",
                self.operations.len(),
            ));
        }
        if matches!(self.state, RecorderState::Interrupted(_)) {
            return Ok(());
        }
        self.operations.truncate(intact_prefix_len);
        self.interrupt(cause, intact_prefix_len);
        Ok(())
    }

    /// Appends one operation observed at admission time.
    ///
    /// Validation refusals leave the recorder unchanged. A missing run start or
    /// broken fresh-agent chain is different: for authenticated input those are
    /// positive evidence that observation missed history, so the intact prefix is
    /// retained and the recorder becomes interrupted before returning the error.
    pub fn append(
        &mut self,
        operation: ObservedOperation,
        provenance: ObservationProvenance,
    ) -> Result<ObservationReceipt, RecorderError> {
        let position = self.operations.len();
        if provenance != ObservationProvenance::LiveAppend {
            return Err(RecorderError::new(
                RecorderErrorKind::RetrospectiveReconstruction,
                "provenance",
                position,
            ));
        }
        match self.state {
            RecorderState::Interrupted(_) => {
                return Err(RecorderError::new(
                    RecorderErrorKind::ObservationInterrupted,
                    "state",
                    position,
                ));
            }
            RecorderState::Closed(_) => {
                return Err(RecorderError::new(
                    RecorderErrorKind::PostTerminalOperation,
                    "state",
                    position,
                ));
            }
            RecorderState::Open => {}
        }
        self.validate_operation(&operation, position)?;

        let terminal = matches!(operation.op_type, TERMINAL_RUN_END | TERMINAL_RUN_CLOSED);
        if terminal {
            let expected_signer = if operation.op_type == TERMINAL_RUN_CLOSED {
                self.config.delegator
            } else {
                self.config.agent_key
            };
            if operation.signer != expected_signer {
                return Err(RecorderError::new(
                    RecorderErrorKind::InvalidRunOperation,
                    "signer",
                    position,
                ));
            }
        } else {
            let valid_type = matches!(
                operation.op_type,
                OP_RUN_START
                    | OP_SNAPSHOT
                    | OP_SAVE
                    | OP_UNDO
                    | OP_RESTORE
                    | OP_UNDO_RUN
                    | OP_RESCUE
            );
            if !valid_type || operation.signer != self.config.agent_key {
                return Err(RecorderError::new(
                    RecorderErrorKind::InvalidRunOperation,
                    if valid_type { "signer" } else { "op_type" },
                    position,
                ));
            }
        }

        if position == 0 && operation.op_type != OP_RUN_START {
            self.interrupt(InterruptionCause::MissingRunStart, position);
            return Err(RecorderError::new(
                RecorderErrorKind::MissingRunStart,
                "op_type",
                position,
            ));
        }
        if position != 0 && operation.op_type == OP_RUN_START {
            return Err(RecorderError::new(
                RecorderErrorKind::InvalidRunOperation,
                "op_type",
                position,
            ));
        }

        if operation.signer == self.config.agent_key {
            let expected_previous = self
                .agent_head
                .clone()
                .unwrap_or_else(|| vec![0; self.config.native.width()]);
            if operation.previous_signer_op != expected_previous {
                self.interrupt(InterruptionCause::SignerChainGap, position);
                return Err(RecorderError::new(
                    RecorderErrorKind::SignerChainInterrupted,
                    "previous_signer_op",
                    position,
                ));
            }
        }

        if self.operations.len() >= self.config.max_operations
            || (!terminal && self.operations.len().saturating_add(1) >= self.config.max_operations)
        {
            return Err(RecorderError::new(
                RecorderErrorKind::BoundExceeded,
                "max_operations",
                position,
            ));
        }

        let close = match operation.op_type {
            TERMINAL_RUN_END => Some(ObservationClose::NormalRunEnd),
            TERMINAL_RUN_CLOSED => Some(ObservationClose::KilledRunClosed),
            _ => None,
        };
        if operation.signer == self.config.agent_key {
            self.agent_head = Some(operation.op.id.clone());
        }
        self.operations.push(operation.clone());
        if let Some(close) = close {
            self.state = RecorderState::Closed(close);
        }
        let sequence = u64::try_from(position).unwrap_or(u64::MAX);
        Ok(ObservationReceipt {
            sequence,
            running_count: sequence.saturating_add(1),
            operation,
            close,
        })
    }

    /// Freezes the expected count/order evidence or reports interruption.
    ///
    /// Successful closure consumes the recorder, so no later append can mutate
    /// the evidence after it has been frozen for presentation. An interrupted
    /// observation is a report, not an error; an open observation is an error
    /// because unknown terminal evidence is not an open-or-closed ambiguity.
    pub fn finish(self, hash: &dyn Fn(&[u8]) -> Vec<u8>) -> Result<RecorderFinish, RecorderError> {
        let close = match self.state {
            RecorderState::Interrupted(interrupted) => {
                return Ok(RecorderFinish::Interrupted(interrupted));
            }
            RecorderState::Open => {
                return Err(RecorderError::new(
                    RecorderErrorKind::ObservationOpen,
                    "state",
                    self.operations.len(),
                ));
            }
            RecorderState::Closed(close) => close,
        };
        let presented = self
            .operations
            .iter()
            .map(|operation| operation.op.clone())
            .collect::<Vec<_>>();
        let preimage = order_preimage(&presented)
            .map_err(|_| RecorderError::new(RecorderErrorKind::MalformedInput, "orderDigest", 0))?;
        let order_digest = hash(&preimage);
        if order_digest.len() != self.config.native.width() {
            return Err(RecorderError::new(
                RecorderErrorKind::HashWidthMismatch,
                "orderDigest",
                0,
            ));
        }
        let Some(first) = self.operations.first() else {
            return Err(RecorderError::new(
                RecorderErrorKind::MissingRunStart,
                "startOp",
                0,
            ));
        };
        let Some(last) = self.operations.last() else {
            return Err(RecorderError::new(
                RecorderErrorKind::ObservationOpen,
                "terminalOp",
                0,
            ));
        };
        let observed_count = u64::try_from(self.operations.len()).unwrap_or(u64::MAX);
        Ok(RecorderFinish::Closed(Box::new(ObservedBoundary {
            ctx: self.config.ctx,
            run: self.config.run,
            grant: self.config.grant,
            start_op: first.op.id.clone(),
            terminal_op: last.op.id.clone(),
            terminal_type: close.terminal_type(),
            observed_count,
            order_digest,
            final_view: last.output_view.clone(),
            close,
        })))
    }

    fn interrupt(&mut self, cause: InterruptionCause, position: usize) {
        if matches!(self.state, RecorderState::Interrupted(_)) {
            return;
        }
        self.state = RecorderState::Interrupted(InterruptedObservation {
            cause,
            position,
            observed_prefix_len: self.operations.len(),
        });
    }

    fn validate_operation(
        &self,
        operation: &ObservedOperation,
        position: usize,
    ) -> Result<(), RecorderError> {
        let width = self.config.native.width();
        if operation.op.id.len() != width {
            return Err(RecorderError::new(
                RecorderErrorKind::MalformedInput,
                "op.id",
                position,
            ));
        }
        if operation.op.run != self.config.run {
            return Err(RecorderError::new(
                RecorderErrorKind::ScopeMismatch,
                "run",
                position,
            ));
        }
        if self.config.ctx.repo != Some(operation.repo) {
            return Err(RecorderError::new(
                RecorderErrorKind::ScopeMismatch,
                "repo",
                position,
            ));
        }
        if operation.op.grant != self.config.grant {
            return Err(RecorderError::new(
                RecorderErrorKind::ScopeMismatch,
                "grantID",
                position,
            ));
        }
        if operation.op.delegator != self.config.delegator {
            return Err(RecorderError::new(
                RecorderErrorKind::ScopeMismatch,
                "delegator",
                position,
            ));
        }
        if !valid_typed_id(&operation.input_view, self.config.native) {
            return Err(RecorderError::new(
                RecorderErrorKind::MalformedInput,
                "input_view",
                position,
            ));
        }
        if !valid_typed_id(&operation.output_view, self.config.native) {
            return Err(RecorderError::new(
                RecorderErrorKind::MalformedInput,
                "output_view",
                position,
            ));
        }
        if operation.previous_signer_op.len() != width {
            return Err(RecorderError::new(
                RecorderErrorKind::MalformedInput,
                "previous_signer_op",
                position,
            ));
        }
        let keeps_view = matches!(
            operation.op_type,
            OP_RUN_START | TERMINAL_RUN_END | OP_RESCUE
        );
        if keeps_view && operation.input_view != operation.output_view {
            return Err(RecorderError::new(
                RecorderErrorKind::InvalidRunOperation,
                "input_view",
                position,
            ));
        }
        Ok(())
    }
}

fn valid_typed_id(id: &TypedId, native: HashAlg) -> bool {
    id.alg == native && id.digest.len() == native.width()
}
