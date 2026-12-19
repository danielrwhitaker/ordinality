//! Pause and guarded recovery admission controller (M4 task 4.38).
//!
//! The controller is deliberately small and deterministic. It does not verify
//! stop cryptography, witness gossip, kind-8 signatures or install a journal
//! group itself. Instead it joins evidence already verified by the owning
//! lanes: deny-floor/HWM reconciliation, the task-4.33 protected-write
//! evaluation, the task-2.18 recovery authorization, the task-4.37 finality
//! cursor and the task-3.18 unpublished-work reserve ledger.
//!
//! `Paused` is not a verification outage. Publication pairs, quorum checks,
//! finality derivation, existing-evidence export, stop handling, expiry and
//! independent recovery authentication remain available while ordinary power
//! gains are refused. `RecoveryReady` admits exactly one independently
//! authorized kind-8 recovery transaction after ticket coverage, fresh
//! independent time, floor/HWM reconciliation and ordinary capacity for the
//! whole group. Capacity is reserved through `UnpublishedWorkLedger` in the
//! ordinary lane before signing; the safety reserve is never used. A newer
//! deny preempts an uninstalled permit, while an installed recovery is never
//! undone: its witnessed coverage must precede restored-actor admission and a
//! healthy re-poll is required before the gate can return to `Open`.

use std::error::Error;
use std::fmt;

use crate::delivery_predicate::VerifiedFinalityCursor;
use crate::envelope_v2::NativeHash;
use crate::group_boundary::{StorageRole, Tuple, MIN_FRAME_BYTES};
use crate::identity_replay::ReplayedRecoveryState;
use crate::recovery_authorization::RecoveryAuthorization;
use crate::stop_priority::OrdinaryInstallFence;
use crate::storage::StorageFs;
use crate::time::TimeIntervalMs;
use crate::trace_oracle::AdmissionGate;
use crate::unpublished_work::{
    HeadroomCharge, ObligationId, ObligationInput, ObligationKind, ResolutionOutcome,
    UnpublishedWorkError, UnpublishedWorkLedger, WorkLane, WorkReservation, WorkResolution,
};
use crate::witness_intake_reconciliation::{
    ProtectedWriteEvaluation, ProtectedWriteRefusal, ReconciliationClockStatus,
};

/// Fixed scope and recovery-window pins for one authority domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PauseRecoveryPins {
    domain: [u8; 16],
    journal: [u8; 16],
    identity_log: [u8; 16],
    repo_log: [u8; 16],
    native_hash: NativeHash,
    role: StorageRole,
    max_recovery_ready_ms: u64,
}

impl PauseRecoveryPins {
    /// Constructs pins. `max_recovery_ready_ms` is the largest fresh interval
    /// accepted for one recovery-ready admission and must be nonzero.
    pub fn new(
        domain: [u8; 16],
        journal: [u8; 16],
        identity_log: [u8; 16],
        repo_log: [u8; 16],
        native_hash: NativeHash,
        role: StorageRole,
        max_recovery_ready_ms: u64,
    ) -> Result<Self, PauseRecoveryError> {
        if max_recovery_ready_ms == 0 {
            return Err(PauseRecoveryError::InvalidPins("maxRecoveryReadyMs"));
        }
        Ok(Self {
            domain,
            journal,
            identity_log,
            repo_log,
            native_hash,
            role,
            max_recovery_ready_ms,
        })
    }

    /// Authority domain.
    pub const fn domain(self) -> [u8; 16] {
        self.domain
    }

    /// Authority journal identifier.
    pub const fn journal(self) -> [u8; 16] {
        self.journal
    }

    /// Identity projection log identifier.
    pub const fn identity_log(self) -> [u8; 16] {
        self.identity_log
    }

    /// Repository log identifier used by finality evidence.
    pub const fn repo_log(self) -> [u8; 16] {
        self.repo_log
    }
}

/// Compact evidence that local deny state, the acknowledged floor, the HWM
/// descriptor generation and the surveyed stop-ticket fence name one cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloorReconciliationProof {
    local_deny_generation: u64,
    acknowledged_floor_generation: u64,
    hwm_deny_generation: u64,
    surveyed_stop_fence: u64,
}

impl FloorReconciliationProof {
    /// Constructs evidence for later validation. The constructor intentionally
    /// does not collapse unequal inputs; validation must expose the mismatch.
    pub const fn new(
        local_deny_generation: u64,
        acknowledged_floor_generation: u64,
        hwm_deny_generation: u64,
        surveyed_stop_fence: u64,
    ) -> Self {
        Self {
            local_deny_generation,
            acknowledged_floor_generation,
            hwm_deny_generation,
            surveyed_stop_fence,
        }
    }

    /// Returns the single reconciled generation, or refuses mismatching facts.
    pub fn reconciled_generation(self) -> Result<u64, PauseRecoveryError> {
        if self.local_deny_generation == self.acknowledged_floor_generation
            && self.local_deny_generation == self.hwm_deny_generation
            && self.local_deny_generation == self.surveyed_stop_fence
        {
            Ok(self.local_deny_generation)
        } else {
            Err(PauseRecoveryError::FloorNotReconciled)
        }
    }
}

/// Action classes whose admissibility changes with the independent gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PausedAction {
    /// New ordinary authority-increasing admission.
    OrdinaryAdmission,
    /// Issue or complete a publication pair at the actual durable cut.
    PublishPair,
    /// Verify witness/intake quorum evidence.
    VerifyQuorum,
    /// Derive or persist contiguous witnessed finality.
    DeriveFinality,
    /// Read/export evidence already permitted by policy.
    ExportExistingEvidence,
    /// Bounded settlement of already accepted work.
    SettleAcceptedWork,
    /// Expire or cancel uncommitted work.
    ExpireUncommitted,
    /// Authenticated stop/deny intake.
    StopIntake,
    /// Deterministic causal stop disposition.
    StopDisposition,
    /// Authenticate independent recovery evidence.
    AuthenticateRecovery,
    /// Remote admission by an actor restored through kind-8 recovery.
    RestoredActorAdmission,
}

/// Inputs for entering or refreshing the guarded recovery-ready substate.
#[derive(Debug, Clone)]
pub struct RecoveryReadyInput<'a> {
    /// Fresh independently witnessed time interval.
    pub now: TimeIntervalMs,
    /// Exact deny/HWM/fence reconciliation evidence.
    pub floor: FloorReconciliationProof,
    /// Current protected-write evaluation from witness/intake reconciliation.
    pub coverage: &'a ProtectedWriteEvaluation,
    /// Whole-group ordinary capacity reservation for the kind-8 transaction.
    pub obligation: ObligationInput,
    /// A currently observed durability fault or uncertain persistence fact.
    pub durability_fault: bool,
    /// A currently observed fork fact.
    pub fork_fault: bool,
}

/// Inputs for reopening ordinary admission after a pause.
#[derive(Debug, Clone)]
pub struct ReopenInput<'a> {
    /// Fresh independently witnessed time interval.
    pub now: TimeIntervalMs,
    /// Exact deny/HWM/fence reconciliation evidence.
    pub floor: FloorReconciliationProof,
    /// Current protected-write evaluation from witness/intake reconciliation.
    pub coverage: &'a ProtectedWriteEvaluation,
    /// A currently observed durability fault or uncertain persistence fact.
    pub durability_fault: bool,
    /// A currently observed fork fact.
    pub fork_fault: bool,
}

/// Exact independently authorized recovery transaction presented for install.
#[derive(Debug, Clone)]
pub struct RecoveryInstallInput<'a> {
    /// Permit issued while the gate was recovery-ready.
    pub permit: RecoveryPermit,
    /// Recovered account owner.
    pub owner: [u8; 16],
    /// Exact immutable identity/v2 payload bytes.
    pub subject_payload: &'a [u8],
    /// Exact replayed pre-state.
    pub prestate: &'a ReplayedRecoveryState,
    /// Authorization produced by the recovery-authorization lane.
    pub authorization: &'a RecoveryAuthorization,
    /// Old policy epoch.
    pub policy_epoch: u64,
    /// Exact parent journal-header digest.
    pub parent: &'a [u8],
    /// Exact prior signed-policy digest.
    pub prior_policy: &'a [u8],
    /// Installation/authentication time in milliseconds.
    pub at_ms: u64,
    /// Current reconciled deny floor generation.
    pub current_floor_generation: u64,
    /// Exact ordinary install fence prepared for this transaction.
    pub install_fence: OrdinaryInstallFence,
    /// Current durable HWM sampled under the same serialization point.
    pub current_hwm: Tuple,
}

/// A one-transaction recovery-ready reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPermit {
    obligation: ObligationInput,
    reservation: WorkReservation,
    floor_generation: u64,
    valid_from_ms: u64,
    valid_until_ms: u64,
}

impl RecoveryPermit {
    /// Reserved obligation identifier.
    pub const fn obligation_id(&self) -> ObligationId {
        self.obligation.id
    }

    /// Durable ordinary-lane reservation.
    pub const fn reservation(&self) -> &WorkReservation {
        &self.reservation
    }

    /// Deny floor generation at admission.
    pub const fn floor_generation(&self) -> u64 {
        self.floor_generation
    }

    /// Inclusive start of the fresh admission interval.
    pub const fn valid_from_ms(&self) -> u64 {
        self.valid_from_ms
    }

    /// Inclusive end of the fresh admission interval.
    pub const fn valid_until_ms(&self) -> u64 {
        self.valid_until_ms
    }
}

/// Authorization to install the exact recovery transaction once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryInstallPermit {
    obligation_id: ObligationId,
    reservation_sequence: u64,
    account: [u8; 16],
    floor_generation: u64,
    at_ms: u64,
    subject_payload: Vec<u8>,
}

impl RecoveryInstallPermit {
    /// Reserved obligation identifier.
    pub const fn obligation_id(&self) -> ObligationId {
        self.obligation_id
    }

    /// Account restored by the exact transaction.
    pub const fn account(&self) -> [u8; 16] {
        self.account
    }

    /// Installation/authentication time in milliseconds.
    pub const fn at_ms(&self) -> u64 {
        self.at_ms
    }
}

/// Effect of observing a newer deny floor behind a recovery permit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DenyPreemption {
    /// No active permit was affected.
    None,
    /// The permit was not installed; its reservation was durably aborted.
    BeforeInstall,
    /// The recovery had already installed; admission paused without undoing it.
    AfterInstallNoUndo,
}

/// Inputs for processing a newer deny-floor observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DenyObservation {
    /// Current reconciled deny floor generation.
    pub floor_generation: u64,
    /// Resolution generation used for a durable abort record.
    pub resolution_generation: u64,
    /// Headroom actually incurred before verified abandonment.
    pub consumed: HeadroomCharge,
}

/// Verified restart evidence for a recovery group whose install already
/// committed but whose witnessed coverage may still be outstanding.
///
/// The owning recovery/install lane constructs this value only after it has
/// revalidated the committed ordinary reservation and exact installed HWM from
/// durable storage. The controller uses it to preserve the post-install
/// coverage inhibition across process restart; it is not client-supplied proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedInstalledRecovery {
    obligation: ObligationInput,
    reservation: WorkReservation,
    floor_generation: u64,
    installed_hwm: Tuple,
}

impl VerifiedInstalledRecovery {
    /// Constructs restart evidence and checks its internal exact reservation
    /// binding plus HWM shape. The caller remains responsible for deriving the
    /// facts from durable journal and ledger evidence, never from a retry payload.
    pub fn new(
        obligation: ObligationInput,
        reservation: WorkReservation,
        floor_generation: u64,
        installed_hwm: Tuple,
        role: StorageRole,
        native_hash: NativeHash,
    ) -> Result<Self, PauseRecoveryError> {
        validate_hwm_shape(&installed_hwm, role, native_hash)?;
        if reservation.id != obligation.id
            || reservation.domain != obligation.domain
            || reservation.account != obligation.account
            || reservation.kind != obligation.kind
            || reservation.direct != obligation.direct
            || reservation.headroom != obligation.headroom
        {
            return Err(PauseRecoveryError::RecoveryPermitMismatch);
        }
        Ok(Self {
            obligation,
            reservation,
            floor_generation,
            installed_hwm,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingRecovery {
    obligation: ObligationInput,
    reservation: WorkReservation,
    floor_generation: u64,
    valid_from_ms: u64,
    valid_until_ms: u64,
    installed_hwm: Option<Tuple>,
    covered: bool,
}

impl PendingRecovery {
    fn permit(&self) -> RecoveryPermit {
        RecoveryPermit {
            obligation: self.obligation.clone(),
            reservation: self.reservation.clone(),
            floor_generation: self.floor_generation,
            valid_from_ms: self.valid_from_ms,
            valid_until_ms: self.valid_until_ms,
        }
    }

    fn matches_permit(&self, permit: &RecoveryPermit) -> bool {
        self.obligation == permit.obligation
            && self.reservation == permit.reservation
            && self.floor_generation == permit.floor_generation
            && self.valid_from_ms == permit.valid_from_ms
            && self.valid_until_ms == permit.valid_until_ms
    }

    fn matches_install_permit(&self, permit: &RecoveryInstallPermit) -> bool {
        self.obligation.id == permit.obligation_id
            && self.reservation.sequence == permit.reservation_sequence
            && self.obligation.account == permit.account
            && self.floor_generation == permit.floor_generation
    }
}

/// Pause/recovery controller failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PauseRecoveryError {
    /// Static controller pins are malformed.
    InvalidPins(&'static str),
    /// Fresh independent time is absent, zero-width or unbounded.
    InvalidTime,
    /// Ordinary authority-increasing admission is not open.
    OrdinaryAdmissionRefused,
    /// The selected action is not permitted in the current gate.
    ActionRefused(&'static str),
    /// The operation requires the paused gate.
    GateNotPaused,
    /// The operation requires the recovery-ready gate.
    GateNotRecoveryReady,
    /// Deny floor, HWM generation and surveyed stop fence do not reconcile.
    FloorNotReconciled,
    /// The protected-write/ticket coverage guard is not affirmative.
    CoverageGuardRefused(Vec<ProtectedWriteRefusal>),
    /// A durability fault or uncertain persistence fact is present.
    ExternalDurabilityFault,
    /// A fork fact is present.
    ExternalForkFault,
    /// The recovery reservation is not ordinary whole-group work.
    RecoveryLaneNotOrdinary,
    /// Presented permit does not name the one active exact transaction.
    RecoveryPermitMismatch,
    /// The independently authorized recovery does not match its replayed scope.
    RecoveryAuthorizationMismatch,
    /// Recovery proof time is outside the fresh admission interval.
    RecoveryProofExpired,
    /// A newer deny preempted the uninstalled recovery permit.
    NewDenyPreempted,
    /// HWM/root or deny generation does not match the install fence.
    InstallFenceMismatch,
    /// Deny/floor evidence regressed behind the admitted recovery floor.
    FloorRegression,
    /// The recovery transaction has already been marked installed.
    RecoveryAlreadyInstalled,
    /// The recovery transaction has not yet been marked installed.
    RecoveryNotInstalled,
    /// Installed recovery lacks verified witnessed coverage.
    RecoveryCoverageMissing,
    /// Ordinary capacity has not been restored for the whole group/domain.
    OrdinaryCapacityNotRestored,
    /// Durable unpublished-work accounting refused or failed.
    Ledger(UnpublishedWorkError),
    /// Finality evidence is scoped to another domain or repository log.
    FinalityScopeMismatch(&'static str),
    /// Finality cursor shape is malformed.
    InvalidCursor(&'static str),
    /// HWM shape is malformed.
    InvalidHwm(&'static str),
    /// Cursor and HWM root widths differ.
    HwmAlgorithmMismatch,
    /// Same-cut finality evidence is contradictory.
    FinalityConflict(&'static str),
    /// Finality cursor regressed relative to the retained verified cursor.
    FinalityRegression,
}

impl fmt::Display for PauseRecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPins(field) => write!(f, "invalid pause/recovery pins: {field}"),
            Self::InvalidTime => f.write_str("fresh independent recovery time is invalid"),
            Self::OrdinaryAdmissionRefused => {
                f.write_str("ordinary authority-increasing admission is not open")
            }
            Self::ActionRefused(action) => write!(f, "action refused in current gate: {action}"),
            Self::GateNotPaused => f.write_str("operation requires paused admission"),
            Self::GateNotRecoveryReady => {
                f.write_str("operation requires recovery-ready admission")
            }
            Self::FloorNotReconciled => {
                f.write_str("deny floor, HWM generation and stop fence do not reconcile")
            }
            Self::CoverageGuardRefused(refusals) => {
                write!(f, "coverage guard is not affirmative: {refusals:?}")
            }
            Self::ExternalDurabilityFault => f.write_str("durability fault is present"),
            Self::ExternalForkFault => f.write_str("fork fault is present"),
            Self::RecoveryLaneNotOrdinary => {
                f.write_str("independent recovery must reserve ordinary whole-group capacity")
            }
            Self::RecoveryPermitMismatch => f.write_str("recovery permit mismatch"),
            Self::RecoveryAuthorizationMismatch => {
                f.write_str("recovery authorization does not match replayed scope")
            }
            Self::RecoveryProofExpired => {
                f.write_str("recovery proof is outside its fresh interval")
            }
            Self::NewDenyPreempted => f.write_str("a newer deny preempted recovery install"),
            Self::InstallFenceMismatch => f.write_str(
                "recovery install fence does not match current HWM/root and deny generation",
            ),
            Self::FloorRegression => f.write_str("deny floor evidence regressed"),
            Self::RecoveryAlreadyInstalled => f.write_str("recovery already installed"),
            Self::RecoveryNotInstalled => f.write_str("recovery is not installed"),
            Self::RecoveryCoverageMissing => {
                f.write_str("installed recovery lacks witnessed coverage")
            }
            Self::OrdinaryCapacityNotRestored => f.write_str("ordinary capacity is not restored"),
            Self::Ledger(error) => write!(f, "unpublished-work ledger failure: {error}"),
            Self::FinalityScopeMismatch(field) => write!(f, "finality scope mismatch: {field}"),
            Self::InvalidCursor(field) => write!(f, "invalid finality cursor: {field}"),
            Self::InvalidHwm(field) => write!(f, "invalid high-water mark: {field}"),
            Self::HwmAlgorithmMismatch => f.write_str("cursor and HWM root widths differ"),
            Self::FinalityConflict(field) => write!(f, "contradictory finality evidence: {field}"),
            Self::FinalityRegression => f.write_str("finality cursor regressed"),
        }
    }
}

impl Error for PauseRecoveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Ledger(error) => Some(error),
            _ => None,
        }
    }
}

impl From<UnpublishedWorkError> for PauseRecoveryError {
    fn from(error: UnpublishedWorkError) -> Self {
        Self::Ledger(error)
    }
}

fn affirmative_coverage(evaluation: &ProtectedWriteEvaluation) -> Result<(), PauseRecoveryError> {
    let affirmative = evaluation.write_allowed()
        && evaluation.refusals.is_empty()
        && matches!(
            evaluation.pair_clock,
            ReconciliationClockStatus::Affirmative
        )
        && matches!(
            evaluation.obligation_clock,
            ReconciliationClockStatus::Affirmative
        )
        && matches!(
            evaluation.check_clock,
            ReconciliationClockStatus::Affirmative
        )
        && evaluation
            .witness_check_intersection_size
            .is_some_and(|size| size > 0);
    if affirmative {
        Ok(())
    } else {
        Err(PauseRecoveryError::CoverageGuardRefused(
            evaluation.refusals.clone(),
        ))
    }
}

fn validate_window(now: TimeIntervalMs, max_span_ms: u64) -> Result<(), PauseRecoveryError> {
    if now.span_ms() == 0 || now.span_ms() > max_span_ms {
        Err(PauseRecoveryError::InvalidTime)
    } else {
        Ok(())
    }
}

fn validate_guard_input(
    pins: &PauseRecoveryPins,
    now: TimeIntervalMs,
    floor: FloorReconciliationProof,
    coverage: &ProtectedWriteEvaluation,
    durability_fault: bool,
    fork_fault: bool,
) -> Result<u64, PauseRecoveryError> {
    validate_window(now, pins.max_recovery_ready_ms)?;
    if durability_fault {
        return Err(PauseRecoveryError::ExternalDurabilityFault);
    }
    if fork_fault {
        return Err(PauseRecoveryError::ExternalForkFault);
    }
    let generation = floor.reconciled_generation()?;
    affirmative_coverage(coverage)?;
    Ok(generation)
}

fn validate_recovery_obligation(
    pins: &PauseRecoveryPins,
    obligation: &ObligationInput,
) -> Result<(), PauseRecoveryError> {
    if obligation.domain != pins.domain
        || obligation.kind != ObligationKind::OrdinaryGroup
        || obligation.kind.lane() != WorkLane::Ordinary
        || obligation.direct.journal_frames == 0
        || obligation.direct.event_bytes == 0
    {
        Err(PauseRecoveryError::RecoveryLaneNotOrdinary)
    } else {
        Ok(())
    }
}

fn validate_hwm_shape(
    tuple: &Tuple,
    role: StorageRole,
    native_hash: NativeHash,
) -> Result<(), PauseRecoveryError> {
    let Some(frame_bytes) = tuple.count.checked_mul(MIN_FRAME_BYTES) else {
        return Err(PauseRecoveryError::InvalidHwm("end"));
    };
    let Some(minimum_end) = frame_bytes.checked_add(role.header_len()) else {
        return Err(PauseRecoveryError::InvalidHwm("end"));
    };
    if tuple.end < minimum_end {
        return Err(PauseRecoveryError::InvalidHwm("end"));
    }
    if tuple.root.len() != native_hash.width() {
        return Err(PauseRecoveryError::InvalidHwm("root"));
    }
    if tuple.count == 0 {
        if tuple.end != role.header_len() {
            return Err(PauseRecoveryError::InvalidHwm("end"));
        }
        if tuple.root.iter().any(|byte| *byte != 0) {
            return Err(PauseRecoveryError::InvalidHwm("root"));
        }
    } else if tuple.root.iter().all(|byte| *byte == 0) {
        return Err(PauseRecoveryError::InvalidHwm("root"));
    }
    Ok(())
}

fn validate_cursor_shape(
    cursor: &VerifiedFinalityCursor,
    native_hash: NativeHash,
) -> Result<(), PauseRecoveryError> {
    if cursor.publication_size == 0 || cursor.publication_size.checked_rem(2) != Some(0) {
        return Err(PauseRecoveryError::InvalidCursor("publicationSize"));
    }
    if cursor.cut_root.digest.len() != cursor.cut_root.alg.width() {
        return Err(PauseRecoveryError::InvalidCursor("cutRoot"));
    }
    if cursor.cut_root.digest.len() != native_hash.width() {
        return Err(PauseRecoveryError::HwmAlgorithmMismatch);
    }
    Ok(())
}

fn cursor_covers(cursor: &VerifiedFinalityCursor, hwm: &Tuple) -> Result<bool, PauseRecoveryError> {
    if cursor.cut_root.digest.len() != hwm.root.len() {
        return Err(PauseRecoveryError::HwmAlgorithmMismatch);
    }
    if cursor.cut_size == hwm.count {
        if cursor.cut_root.digest == hwm.root {
            Ok(true)
        } else {
            Err(PauseRecoveryError::FinalityConflict("cutRoot"))
        }
    } else {
        Ok(cursor.cut_size > hwm.count)
    }
}

fn check_capacity<S: StorageFs>(
    pins: &PauseRecoveryPins,
    ledger: &UnpublishedWorkLedger<S>,
) -> Result<(), PauseRecoveryError> {
    let status = ledger.horizon_status(pins.domain)?;
    if status.ordinary_inhibited || status.horizon_reached {
        Err(PauseRecoveryError::OrdinaryCapacityNotRestored)
    } else {
        Ok(())
    }
}

/// Deterministic admission-gate controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PauseRecoveryController {
    pins: PauseRecoveryPins,
    gate: AdmissionGate,
    pending_recovery: Option<PendingRecovery>,
    latest_finality: Option<VerifiedFinalityCursor>,
}

impl PauseRecoveryController {
    /// Constructs a fail-closed controller in `Paused` state. Startup code may
    /// open it only through the explicit healthy re-poll path.
    pub const fn new_paused(pins: PauseRecoveryPins) -> Self {
        Self {
            pins,
            gate: AdmissionGate::Paused,
            pending_recovery: None,
            latest_finality: None,
        }
    }

    /// Reconstructs the fail-closed controller after restart when durable
    /// recovery evidence says a kind-8 group is already installed. Coverage is
    /// always revalidated from a fresh verified finality cursor; no cached
    /// visibility or coverage bit is carried across the restart.
    pub fn recovered_paused(
        pins: PauseRecoveryPins,
        installed: Option<VerifiedInstalledRecovery>,
    ) -> Result<Self, PauseRecoveryError> {
        let mut controller = Self::new_paused(pins);
        if let Some(installed) = installed {
            validate_recovery_obligation(&pins, &installed.obligation)?;
            validate_hwm_shape(&installed.installed_hwm, pins.role, pins.native_hash)?;
            controller.pending_recovery = Some(PendingRecovery {
                obligation: installed.obligation,
                reservation: installed.reservation,
                floor_generation: installed.floor_generation,
                valid_from_ms: 0,
                valid_until_ms: 0,
                installed_hwm: Some(installed.installed_hwm),
                covered: false,
            });
        }
        Ok(controller)
    }

    /// Current independent admission gate.
    pub const fn gate(&self) -> AdmissionGate {
        self.gate
    }

    /// Static pins.
    pub const fn pins(&self) -> PauseRecoveryPins {
        self.pins
    }

    /// Whether an installed recovery still lacks witnessed coverage.
    pub fn recovery_coverage_pending(&self) -> bool {
        self.pending_recovery
            .as_ref()
            .is_some_and(|pending| pending.installed_hwm.is_some() && !pending.covered)
    }

    /// Whether any reserved or installed recovery transition still inhibits
    /// restored-actor remote admission. This is broader than
    /// `recovery_coverage_pending`: an authorized but not yet installed group
    /// is unresolved as well.
    pub fn restored_actor_inhibited(&self) -> bool {
        self.pending_recovery
            .as_ref()
            .is_some_and(|pending| pending.installed_hwm.is_none() || !pending.covered)
    }

    /// Active recovery permit, when one exact transaction is reserved.
    pub fn active_recovery_permit(&self) -> Option<RecoveryPermit> {
        self.pending_recovery
            .as_ref()
            .filter(|pending| pending.installed_hwm.is_none())
            .map(PendingRecovery::permit)
    }

    /// Latest retained verified finality cursor.
    pub const fn latest_finality(&self) -> Option<&VerifiedFinalityCursor> {
        self.latest_finality.as_ref()
    }

    /// Closes ordinary admission. Settlement, publication, finality and
    /// recovery authentication remain governed by `authorize_action`.
    pub fn pause(&mut self) {
        if matches!(
            self.gate,
            AdmissionGate::Open | AdmissionGate::RecoveryReady
        ) {
            self.gate = AdmissionGate::Paused;
        }
    }

    /// Enters fail-stop because persistence or restore validity is uncertain.
    pub fn enter_fail_stop(&mut self) {
        self.gate = AdmissionGate::FailStop;
    }

    /// Enters fork halt. There is deliberately no timeout or administrative
    /// exit transition on this controller.
    pub fn enter_fork_halt(&mut self) {
        self.gate = AdmissionGate::ForkHalt;
    }

    /// Evaluates one action class against the independent gate. This method is
    /// deliberately not a substitute for object-level authentication or ACLs.
    pub fn authorize_action(&self, action: PausedAction) -> Result<(), PauseRecoveryError> {
        match self.gate {
            AdmissionGate::Open => match action {
                PausedAction::RestoredActorAdmission if self.restored_actor_inhibited() => {
                    Err(PauseRecoveryError::RecoveryCoverageMissing)
                }
                _ => Ok(()),
            },
            AdmissionGate::Paused | AdmissionGate::RecoveryReady => match action {
                PausedAction::PublishPair
                | PausedAction::VerifyQuorum
                | PausedAction::DeriveFinality
                | PausedAction::ExportExistingEvidence
                | PausedAction::SettleAcceptedWork
                | PausedAction::ExpireUncommitted
                | PausedAction::StopIntake
                | PausedAction::StopDisposition
                | PausedAction::AuthenticateRecovery => Ok(()),
                PausedAction::OrdinaryAdmission => {
                    Err(PauseRecoveryError::OrdinaryAdmissionRefused)
                }
                PausedAction::RestoredActorAdmission => {
                    Err(PauseRecoveryError::ActionRefused("restoredActorAdmission"))
                }
            },
            AdmissionGate::FailStop | AdmissionGate::ForkHalt => match action {
                PausedAction::ExportExistingEvidence => Ok(()),
                PausedAction::OrdinaryAdmission => {
                    Err(PauseRecoveryError::OrdinaryAdmissionRefused)
                }
                _ => Err(PauseRecoveryError::ActionRefused("gate")),
            },
        }
    }

    /// Enters or refreshes `RecoveryReady` and durably reserves ordinary
    /// capacity for the whole exact kind-8 group before signing. A matching
    /// active reservation may be re-polled after a transient guard failure;
    /// a different transaction is never interleaved with it.
    pub fn enter_recovery_ready<S: StorageFs>(
        &mut self,
        input: RecoveryReadyInput<'_>,
        ledger: &mut UnpublishedWorkLedger<S>,
    ) -> Result<RecoveryPermit, PauseRecoveryError> {
        let repoll_active = self
            .pending_recovery
            .as_ref()
            .is_some_and(|pending| pending.installed_hwm.is_none());
        let floor_generation = match validate_guard_input(
            &self.pins,
            input.now,
            input.floor,
            input.coverage,
            input.durability_fault,
            input.fork_fault,
        ) {
            Ok(generation) => generation,
            Err(error) => {
                if repoll_active {
                    self.gate = AdmissionGate::Paused;
                }
                return Err(error);
            }
        };
        validate_recovery_obligation(&self.pins, &input.obligation)?;
        if let Err(error) = check_capacity(&self.pins, ledger) {
            if repoll_active {
                self.gate = AdmissionGate::Paused;
            }
            return Err(error);
        }

        if let Some(pending) = self.pending_recovery.as_mut() {
            if !matches!(
                self.gate,
                AdmissionGate::Paused | AdmissionGate::RecoveryReady
            ) {
                return Err(PauseRecoveryError::GateNotPaused);
            }
            if pending.installed_hwm.is_some() {
                return Err(PauseRecoveryError::RecoveryAlreadyInstalled);
            }
            if pending.obligation != input.obligation {
                return Err(PauseRecoveryError::RecoveryPermitMismatch);
            }
            let reservation = match ledger.reserve(input.obligation.clone()) {
                Ok(reservation) => reservation,
                Err(error) => {
                    self.gate = AdmissionGate::Paused;
                    return Err(error.into());
                }
            };
            if reservation != pending.reservation {
                return Err(PauseRecoveryError::RecoveryPermitMismatch);
            }
            pending.floor_generation = floor_generation;
            pending.valid_from_ms = input.now.start_ms();
            pending.valid_until_ms = input.now.end_ms();
            self.gate = AdmissionGate::RecoveryReady;
            return Ok(pending.permit());
        }

        if !matches!(self.gate, AdmissionGate::Paused) {
            return Err(PauseRecoveryError::GateNotPaused);
        }
        let reservation = ledger.reserve(input.obligation.clone())?;
        let pending = PendingRecovery {
            obligation: input.obligation,
            reservation,
            floor_generation,
            valid_from_ms: input.now.start_ms(),
            valid_until_ms: input.now.end_ms(),
            installed_hwm: None,
            covered: false,
        };
        let permit = pending.permit();
        self.pending_recovery = Some(pending);
        self.gate = AdmissionGate::RecoveryReady;
        Ok(permit)
    }

    /// Authorizes the exact kind-8 payload for one install attempt. This is a
    /// signing/install admission decision only; the caller must install the
    /// group and then call `mark_recovery_installed` after the durable HWM is
    /// established. A newer deny or expired fresh interval returns the gate to
    /// paused and never mints install authority.
    pub fn authorize_recovery_install<S: StorageFs>(
        &mut self,
        input: RecoveryInstallInput<'_>,
        ledger: &UnpublishedWorkLedger<S>,
    ) -> Result<RecoveryInstallPermit, PauseRecoveryError> {
        if !matches!(self.gate, AdmissionGate::RecoveryReady) {
            return Err(PauseRecoveryError::GateNotRecoveryReady);
        }
        let Some(pending) = self.pending_recovery.as_ref() else {
            return Err(PauseRecoveryError::RecoveryPermitMismatch);
        };
        if !pending.matches_permit(&input.permit) {
            return Err(PauseRecoveryError::RecoveryPermitMismatch);
        }
        if input.current_floor_generation > pending.floor_generation {
            self.gate = AdmissionGate::Paused;
            return Err(PauseRecoveryError::NewDenyPreempted);
        }
        if input.current_floor_generation < pending.floor_generation {
            self.enter_fail_stop();
            return Err(PauseRecoveryError::FloorRegression);
        }
        validate_hwm_shape(&input.current_hwm, self.pins.role, self.pins.native_hash)?;
        validate_hwm_shape(
            &input.install_fence.old_hwm,
            self.pins.role,
            self.pins.native_hash,
        )?;
        if input.install_fence.old_hwm != input.current_hwm
            || input.install_fence.deny_generation != input.current_floor_generation
        {
            self.gate = AdmissionGate::Paused;
            return Err(PauseRecoveryError::InstallFenceMismatch);
        }
        if input.at_ms < pending.valid_from_ms || input.at_ms > pending.valid_until_ms {
            self.gate = AdmissionGate::Paused;
            return Err(PauseRecoveryError::RecoveryProofExpired);
        }
        if input.owner != pending.obligation.account
            || !input.authorization.matches_replay(
                input.subject_payload,
                &input.owner,
                self.pins.domain,
                self.pins.journal,
                self.pins.identity_log,
                input.policy_epoch,
                input.parent,
                input.prior_policy,
                input.at_ms,
                input.prestate,
            )
        {
            return Err(PauseRecoveryError::RecoveryAuthorizationMismatch);
        }
        ledger.check_signing_gate(pending.obligation.id)?;
        Ok(RecoveryInstallPermit {
            obligation_id: pending.obligation.id,
            reservation_sequence: pending.reservation.sequence,
            account: pending.obligation.account,
            floor_generation: pending.floor_generation,
            at_ms: input.at_ms,
            subject_payload: input.subject_payload.to_vec(),
        })
    }

    /// Marks the exact authorized subject/group installed and commits its
    /// ordinary capacity reservation. The gate returns to paused; no restored actor is
    /// admitted until `record_recovery_coverage` succeeds.
    pub fn mark_recovery_installed<S: StorageFs>(
        &mut self,
        permit: &RecoveryInstallPermit,
        subject_payload: &[u8],
        new_hwm: Tuple,
        resolution_generation: u64,
        consumed: HeadroomCharge,
        ledger: &mut UnpublishedWorkLedger<S>,
    ) -> Result<WorkResolution, PauseRecoveryError> {
        validate_hwm_shape(&new_hwm, self.pins.role, self.pins.native_hash)?;
        if permit.subject_payload != subject_payload {
            return Err(PauseRecoveryError::RecoveryPermitMismatch);
        }
        let matches_permit = self
            .pending_recovery
            .as_ref()
            .is_some_and(|pending| pending.matches_install_permit(permit));
        if !matches_permit {
            return Err(PauseRecoveryError::RecoveryPermitMismatch);
        }
        if self
            .pending_recovery
            .as_ref()
            .and_then(|pending| pending.installed_hwm.as_ref())
            .is_some()
        {
            return Err(PauseRecoveryError::RecoveryAlreadyInstalled);
        }
        let resolution = ledger.commit(permit.obligation_id, resolution_generation, consumed)?;
        if !matches!(resolution.outcome, ResolutionOutcome::Committed) {
            return Err(PauseRecoveryError::Ledger(
                UnpublishedWorkError::ObligationConflict(permit.obligation_id),
            ));
        }
        if let Some(pending) = self.pending_recovery.as_mut() {
            pending.installed_hwm = Some(new_hwm);
            pending.covered = false;
        }
        self.gate = AdmissionGate::Paused;
        Ok(resolution)
    }

    /// Processes a newer durable deny floor. Before install the permit is
    /// preempted and its reservation aborted. After install the group remains
    /// immutable history; only admission returns to paused.
    pub fn observe_deny_floor<S: StorageFs>(
        &mut self,
        observation: DenyObservation,
        ledger: &mut UnpublishedWorkLedger<S>,
    ) -> Result<DenyPreemption, PauseRecoveryError> {
        let Some(pending) = self.pending_recovery.clone() else {
            return Ok(DenyPreemption::None);
        };
        if observation.floor_generation < pending.floor_generation {
            self.enter_fail_stop();
            return Err(PauseRecoveryError::FloorRegression);
        }
        if observation.floor_generation == pending.floor_generation {
            return Ok(DenyPreemption::None);
        }
        if pending.installed_hwm.is_some() {
            self.gate = AdmissionGate::Paused;
            return Ok(DenyPreemption::AfterInstallNoUndo);
        }
        let permit = pending.permit();
        ledger.abort(
            permit.obligation_id(),
            observation.resolution_generation,
            observation.consumed,
        )?;
        self.pending_recovery = None;
        self.gate = AdmissionGate::Paused;
        Ok(DenyPreemption::BeforeInstall)
    }

    /// Retains a newer verified finality cursor monotonically. Equal-cut root
    /// contradiction is fork evidence, not a stale-read condition.
    pub fn record_verified_finality(
        &mut self,
        cursor: VerifiedFinalityCursor,
    ) -> Result<(), PauseRecoveryError> {
        validate_cursor_shape(&cursor, self.pins.native_hash)?;
        if cursor.domain != self.pins.domain {
            return Err(PauseRecoveryError::FinalityScopeMismatch("domain"));
        }
        if cursor.repo_log != self.pins.repo_log {
            return Err(PauseRecoveryError::FinalityScopeMismatch("repoLog"));
        }
        if let Some(latest) = self.latest_finality.as_ref() {
            if cursor.cut_size < latest.cut_size {
                return Err(PauseRecoveryError::FinalityRegression);
            }
            if cursor.cut_size == latest.cut_size {
                if cursor.cut_root != latest.cut_root {
                    self.enter_fork_halt();
                    return Err(PauseRecoveryError::FinalityConflict("cutRoot"));
                }
                return Ok(());
            }
        }
        self.latest_finality = Some(cursor);
        Ok(())
    }

    /// Records witnessed finality covering the installed recovery HWM. The
    /// gate remains paused; this only releases the restored-actor inhibition
    /// after a later healthy re-poll opens ordinary admission.
    pub fn record_recovery_coverage(
        &mut self,
        cursor: VerifiedFinalityCursor,
    ) -> Result<(), PauseRecoveryError> {
        let Some(pending) = self.pending_recovery.as_ref() else {
            return Err(PauseRecoveryError::RecoveryNotInstalled);
        };
        let Some(hwm) = pending.installed_hwm.clone() else {
            return Err(PauseRecoveryError::RecoveryNotInstalled);
        };
        self.record_verified_finality(cursor.clone())?;
        let covered = match cursor_covers(&cursor, &hwm) {
            Ok(covered) => covered,
            Err(error) => {
                if matches!(error, PauseRecoveryError::FinalityConflict(_)) {
                    self.enter_fork_halt();
                }
                return Err(error);
            }
        };
        if !covered {
            return Err(PauseRecoveryError::RecoveryCoverageMissing);
        }
        if let Some(pending) = self.pending_recovery.as_mut() {
            pending.covered = true;
        }
        Ok(())
    }

    /// Re-polls the original healthy guards and opens ordinary admission only
    /// when all are positive. There is no grace period and client acknowledgement
    /// or network receipt delivery plays no part in the decision.
    pub fn reopen<S: StorageFs>(
        &mut self,
        input: ReopenInput<'_>,
        ledger: &UnpublishedWorkLedger<S>,
    ) -> Result<AdmissionGate, PauseRecoveryError> {
        if !matches!(self.gate, AdmissionGate::Paused) {
            return Err(PauseRecoveryError::GateNotPaused);
        }
        validate_guard_input(
            &self.pins,
            input.now,
            input.floor,
            input.coverage,
            input.durability_fault,
            input.fork_fault,
        )?;
        if self.restored_actor_inhibited() {
            return Err(PauseRecoveryError::RecoveryCoverageMissing);
        }
        check_capacity(&self.pins, ledger)?;
        if self.pending_recovery.is_some() {
            // A covered recovery is complete once the original healthy reopen
            // guards pass. Retaining its old floor would make every unrelated
            // later deny look like a preemption of ancient immutable history.
            self.pending_recovery = None;
        }
        self.gate = AdmissionGate::Open;
        Ok(self.gate)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::publication_roles::PUBLICATION_DIGEST_BYTES;
    use crate::rec_codec::{HashAlg, TypedId};
    use crate::recovery_authorization::RecoveryScope;
    use crate::unpublished_work::WorkCharge;

    const DOMAIN: [u8; 16] = [1; 16];
    const JOURNAL: [u8; 16] = [2; 16];
    const IDENTITY: [u8; 16] = [3; 16];
    const REPO: [u8; 16] = [4; 16];
    const ACCOUNT: [u8; 16] = [5; 16];

    fn pins() -> PauseRecoveryPins {
        PauseRecoveryPins::new(
            DOMAIN,
            JOURNAL,
            IDENTITY,
            REPO,
            NativeHash::Sha384,
            StorageRole::B,
            1_000,
        )
        .expect("valid pins")
    }

    fn evaluation() -> ProtectedWriteEvaluation {
        ProtectedWriteEvaluation {
            decision: crate::witness_intake_reconciliation::ProtectedWriteDecision::Allowed,
            pair_clock: ReconciliationClockStatus::Affirmative,
            obligation_clock: ReconciliationClockStatus::Affirmative,
            check_clock: ReconciliationClockStatus::Affirmative,
            witness_check_intersection_size: Some(2),
            refusals: Vec::new(),
        }
    }

    fn cursor(cut: u64, fill: u8) -> VerifiedFinalityCursor {
        VerifiedFinalityCursor {
            domain: DOMAIN,
            repo_log: REPO,
            publication_size: cut.saturating_mul(2),
            publication_root: [fill; PUBLICATION_DIGEST_BYTES],
            note_digest: [fill.wrapping_add(1); PUBLICATION_DIGEST_BYTES],
            cut_size: cut,
            cut_root: TypedId {
                alg: HashAlg::Sha384,
                digest: vec![fill; 48],
            },
        }
    }

    #[test]
    fn paused_permits_publication_finality_and_export_but_not_power() {
        let controller = PauseRecoveryController::new_paused(pins());
        for action in [
            PausedAction::PublishPair,
            PausedAction::VerifyQuorum,
            PausedAction::DeriveFinality,
            PausedAction::ExportExistingEvidence,
            PausedAction::SettleAcceptedWork,
            PausedAction::ExpireUncommitted,
            PausedAction::StopIntake,
            PausedAction::StopDisposition,
            PausedAction::AuthenticateRecovery,
        ] {
            controller.authorize_action(action).expect("paused lane");
        }
        assert_eq!(
            controller.authorize_action(PausedAction::OrdinaryAdmission),
            Err(PauseRecoveryError::OrdinaryAdmissionRefused)
        );
        assert_eq!(
            controller.authorize_action(PausedAction::RestoredActorAdmission),
            Err(PauseRecoveryError::ActionRefused("restoredActorAdmission"))
        );
    }

    #[test]
    fn floor_reconciliation_requires_one_exact_generation() {
        assert_eq!(
            FloorReconciliationProof::new(7, 7, 7, 7)
                .reconciled_generation()
                .expect("reconciled"),
            7
        );
        assert_eq!(
            FloorReconciliationProof::new(7, 7, 7, 8).reconciled_generation(),
            Err(PauseRecoveryError::FloorNotReconciled)
        );
    }

    #[test]
    fn coverage_guard_requires_affirmative_independent_clocks() {
        affirmative_coverage(&evaluation()).expect("healthy evaluation");
        let mut uncovered = evaluation();
        uncovered.decision = crate::witness_intake_reconciliation::ProtectedWriteDecision::Refused;
        uncovered.obligation_clock = ReconciliationClockStatus::Stale;
        uncovered.refusals = vec![ProtectedWriteRefusal::UncoveredObligations];
        assert_eq!(
            affirmative_coverage(&uncovered),
            Err(PauseRecoveryError::CoverageGuardRefused(vec![
                ProtectedWriteRefusal::UncoveredObligations
            ]))
        );
    }

    #[test]
    fn finality_is_monotonic_and_same_cut_conflict_is_fork_halt() {
        let mut controller = PauseRecoveryController::new_paused(pins());
        controller
            .record_verified_finality(cursor(3, 0x11))
            .expect("first cursor");
        controller
            .record_verified_finality(cursor(4, 0x22))
            .expect("newer cursor");
        assert_eq!(
            controller.record_verified_finality(cursor(3, 0x11)),
            Err(PauseRecoveryError::FinalityRegression)
        );
        assert_eq!(
            controller.record_verified_finality(cursor(4, 0x23)),
            Err(PauseRecoveryError::FinalityConflict("cutRoot"))
        );
        assert_eq!(controller.gate(), AdmissionGate::ForkHalt);
    }

    #[test]
    fn recovery_scope_replay_binding_is_exact() {
        let scope = RecoveryScope {
            domain: DOMAIN,
            journal: JOURNAL,
            identity_log: IDENTITY,
            policy_epoch: 7,
            parent: b"parent".to_vec(),
            prior_policy: b"policy".to_vec(),
        };
        let prestate = ReplayedRecoveryState {
            counter: 4,
            lineages: BTreeMap::new(),
            stop_edges: BTreeMap::new(),
            used_lineages: BTreeSet::new(),
            used_keys: BTreeSet::new(),
            personal_credential: None,
            notice_key: None,
        };
        let authorization = RecoveryAuthorization::test_replay_witness(
            b"subject",
            ACCOUNT,
            scope.clone(),
            prestate.clone(),
        );
        assert!(authorization.matches_replay(
            b"subject",
            &ACCOUNT,
            DOMAIN,
            JOURNAL,
            IDENTITY,
            7,
            &scope.parent,
            &scope.prior_policy,
            50,
            &prestate,
        ));
        assert!(!authorization.matches_replay(
            b"mutated",
            &ACCOUNT,
            DOMAIN,
            JOURNAL,
            IDENTITY,
            7,
            &scope.parent,
            &scope.prior_policy,
            50,
            &prestate,
        ));
    }

    #[test]
    fn obligation_kind_must_be_ordinary_whole_group() {
        let mut obligation = ObligationInput {
            id: ObligationId::from_u64(9),
            domain: DOMAIN,
            account: ACCOUNT,
            generation: 1,
            kind: ObligationKind::OrdinaryGroup,
            direct: WorkCharge {
                journal_frames: 1,
                event_bytes: 64,
                referenced_bytes: 0,
                proof_replay_bytes: 0,
                history_bytes: 64,
            },
            headroom: HeadroomCharge::ZERO,
        };
        validate_recovery_obligation(&pins(), &obligation).expect("ordinary group");
        obligation.kind = ObligationKind::SafetyPowerReduction;
        assert_eq!(
            validate_recovery_obligation(&pins(), &obligation),
            Err(PauseRecoveryError::RecoveryLaneNotOrdinary)
        );
    }
}
