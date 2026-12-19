//! Persistence and recovery checkpoint evidence gate (M4 task 3.100).
//!
//! The checkpoint is a closed, sans-I/O comparator over simulation evidence for
//! the task-3.17/3.18/3.20 persistence lane. It does not install groups, sign
//! receipts, touch storage, or trust a process exit code. A runner must supply
//! exact observations for every canonical case: fenced sealed install, joint
//! HWM/deny-floor behavior, protected receipt recovery, deny rollback refusal,
//! the crash/recovery matrix, unpublished-work restart accounting, and bounded
//! history reserve behavior. Missing, duplicated, mismatched, hollow, or
//! internally inconsistent evidence fails closed before real-storage
//! qualification may be attempted.

use std::fmt;

use crate::checkpoint_validation::{
    collect_cases, fmt_incomplete, incomplete_any, push_invalid_fact, CheckpointCase,
    IncompleteCheckpoint,
};

/// Schema/version identifier required on runner execution evidence.
pub const PERSISTENCE_CHECKPOINT_EXECUTION_SCHEMA_VERSION: &str =
    "m4-persistence-checkpoint-execution/v1";

/// Exact refusal expected when a land envelope binding is mutated before install.
pub const REQUIRED_LAND_BINDING_REFUSAL: &str = "ERR_SEALED_INSTALL_FRAME";
/// Exact refusal expected when prepared conditional input is stale.
pub const REQUIRED_PRECONDITION_REFUSAL: &str = "ERR_PRECONDITION_FAILED";
/// Exact refusal expected when a stale ordinary install loses the joint fence.
pub const REQUIRED_FENCE_REFUSAL: &str = "ERR_STOP_PRIORITY_FENCED_PREFIX_CHANGED";
/// Exact refusal expected when reopening lacks independent floor coverage.
pub const REQUIRED_MISSING_FLOOR_REFUSAL: &str = "ERR_STOP_PRIORITY_MISSING_FLOOR";
/// Exact refusal expected when a known receipt lacks its exact checkpoint binding.
pub const REQUIRED_RECEIPT_CHECKPOINT_REFUSAL: &str = "ERR_SEALED_RECOVERY_RECEIPT_CHECKPOINT";
/// Exact refusal expected for same-HWM rollback of acknowledged deny evidence.
pub const REQUIRED_DENY_ROLLBACK_REFUSAL: &str = "ERR_SEALED_RECOVERY_DENY_ROLLBACK";
/// Exact refusal expected when recovery skips the earliest unpaid obligation.
pub const REQUIRED_RECOVERY_ORDER_REFUSAL: &str = "ERR_UNPUBLISHED_RECOVERY_ORDER";
/// Exact refusal expected when a terminal unpublished-work id is recycled.
pub const REQUIRED_TERMINAL_RECYCLE_REFUSAL: &str = "ERR_UNPUBLISHED_TERMINAL_OBLIGATION";
/// Exact refusal expected at the bounded history horizon.
pub const REQUIRED_HISTORY_HORIZON_REFUSAL: &str = "ERR_HISTORY_HORIZON_REACHED";
/// Number of frames in the canonical adjacent land/seal group.
pub const REQUIRED_LAND_GROUP_FRAMES: u64 = 2;
/// Minimum distinct crash positions accepted as a matrix. Normal simulation
/// closures normally exceed it; this floor rejects empty, short, or one-sided evidence.
pub const MIN_CRASH_POSITIONS: u64 = 20;

/// One canonical persistence-checkpoint case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PersistenceCase {
    /// A land installs only with its exact adjacent presealed receipt and checkpoint.
    SealedLandInstall,
    /// A non-land uses the same fence without an unneeded seal or closed-run consumption.
    NonLandFenceInstall,
    /// Ordinary HWM publication is linearized with the independent deny floor.
    HwmDenyFloorJoin,
    /// A protected known-receipt floor restores/replays the whole exact group.
    ReceiptFloorRecovery,
    /// Same-HWM rollback of an acknowledged deny is FailStop and mutation-free.
    DenyRollbackRefusal,
    /// Crash closure resolves to old abort or whole installed replay, never a partial frame.
    CrashRecoveryMatrix,
    /// Unpublished-work reservations survive restart and reconcile in earliest-unpaid order.
    UnpublishedWorkRecovery,
    /// Ordinary/safety/latch lanes and finite idle/monitor/history headroom are enforced.
    BoundedHistoryReserve,
}

impl PersistenceCase {
    /// Stable machine-readable case identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::SealedLandInstall => "sealed-land-install",
            Self::NonLandFenceInstall => "non-land-fence-install",
            Self::HwmDenyFloorJoin => "hwm-deny-floor-join",
            Self::ReceiptFloorRecovery => "receipt-floor-recovery",
            Self::DenyRollbackRefusal => "deny-rollback-refusal",
            Self::CrashRecoveryMatrix => "crash-recovery-matrix",
            Self::UnpublishedWorkRecovery => "unpublished-work-recovery",
            Self::BoundedHistoryReserve => "bounded-history-reserve",
        }
    }

    /// Every canonical case in deterministic order.
    pub const fn all() -> [Self; 8] {
        [
            Self::SealedLandInstall,
            Self::NonLandFenceInstall,
            Self::HwmDenyFloorJoin,
            Self::ReceiptFloorRecovery,
            Self::DenyRollbackRefusal,
            Self::CrashRecoveryMatrix,
            Self::UnpublishedWorkRecovery,
            Self::BoundedHistoryReserve,
        ]
    }
}

/// Runner-supplied observations for one checkpoint case.
///
/// Booleans are exact execution facts rather than claims of intent. Counts and
/// refusal codes are compared closedly; a positive case with omitted negative
/// control is not evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistenceObservation {
    /// Fenced land-install facts.
    SealedLandInstall {
        /// Number of frames in the installed land/seal group.
        frame_count: u64,
        /// Number of issuance-seal frames in that group.
        seal_count: u64,
        /// The seal was adjacent to the land event.
        adjacent_seal: bool,
        /// The install carried the exact preseal reserved-prefix checkpoint.
        preseal_checkpoint_bound: bool,
        /// Group journal/HWM installation was ordered before fence publication.
        group_before_stop: bool,
        /// Fence publication was ordered before terminal quota/usage accounting.
        stop_before_terminal_accounting: bool,
        /// Terminal generation committed by both accounting lanes.
        terminal_generation: u64,
        /// Quota terminal commit was recorded.
        quota_committed: bool,
        /// Unpublished-work terminal commit was recorded as committed.
        usage_committed: bool,
        /// Exact retry revalidated the same installed group.
        exact_retry_revalidated: bool,
        /// Exact retry republished the stop fence.
        retry_republished_fence: bool,
        /// Refusal code for the wrong-envelope intended mutant.
        wrong_envelope_refusal_code: String,
        /// The wrong-envelope refusal happened before every lane mutation.
        wrong_envelope_mutation_free: bool,
    },
    /// Fenced non-land install facts.
    NonLandFenceInstall {
        /// Number of frames in the installed group.
        frame_count: u64,
        /// Number of issuance-seal frames in that group.
        seal_count: u64,
        /// No land-seal input was present.
        land_seal_absent: bool,
        /// The joint ordinary HWM/deny fence was used.
        same_fence_used: bool,
        /// Group journal/HWM installation was ordered before fence publication.
        group_before_stop: bool,
        /// Fence publication was ordered before terminal quota/usage accounting.
        stop_before_terminal_accounting: bool,
        /// Exact retry revalidated the same installed group.
        exact_retry_revalidated: bool,
        /// Exact retry republished the stop fence.
        retry_republished_fence: bool,
        /// Refusal code for stale prepared conditional input.
        stale_prestate_refusal_code: String,
        /// The stale-prestate refusal happened before every lane mutation.
        stale_prestate_mutation_free: bool,
        /// Closed-run consumption was incorrectly inserted for the non-land.
        closed_run_consumed: bool,
    },
    /// Joint HWM/deny-floor facts.
    HwmDenyFloorJoin {
        /// Ordinary admission was closed immediately after storage reopen.
        recovery_initially_closed: bool,
        /// Exact empty-floor reconciliation opened ordinary admission.
        empty_floor_reopen_opened: bool,
        /// Deny generation of the stop that won the fenced prefix.
        stop_won_generation: u64,
        /// Exact refusal for the stale ordinary land CAS.
        stale_land_refusal_code: String,
        /// The losing ordinary install left the prior HWM intact.
        stale_hwm_preserved: bool,
        /// Exact refusal when reopening without covering floor evidence.
        missing_floor_reopen_refusal_code: String,
        /// Missing-floor reopen left ordinary admission closed.
        missing_floor_left_closed: bool,
    },
    /// Protected receipt-floor recovery facts.
    ReceiptFloorRecovery {
        /// Recovery restored a protected old mark from original complete bytes.
        protected_restore: bool,
        /// The whole exact installed group, not a prefix, replayed after recovery.
        whole_group_replayed: bool,
        /// An unpublished partial tail was quarantined before restore.
        tail_quarantined: bool,
        /// No signer was invoked during reopen/recovery.
        no_signing: bool,
        /// Refusal for a claimed receipt missing its exact checkpoint evidence.
        missing_checkpoint_refusal_code: String,
        /// The missing-checkpoint refusal mutated no storage bytes.
        missing_checkpoint_mutation_free: bool,
    },
    /// Acknowledged-deny rollback facts.
    DenyRollbackRefusal {
        /// Exact rollback refusal code.
        refusal_code: String,
        /// The refusal was classified FailStop.
        fail_stop: bool,
        /// Durable storage remained byte-for-byte unchanged.
        mutation_free: bool,
        /// No signer was invoked while reopening.
        no_signing: bool,
    },
    /// Crash/recovery matrix facts.
    CrashRecoveryMatrix {
        /// Total distinct before/after crash positions executed.
        crash_positions: u64,
        /// Distinct crash-before-operation positions executed.
        before_positions: u64,
        /// Distinct crash-after-operation positions executed.
        after_positions: u64,
        /// Runs that recovered by aborting to the verified old mark.
        old_abort_count: u64,
        /// Runs that recovered by replaying the whole installed group.
        installed_replay_count: u64,
        /// Runs that promoted a partial frame or incomplete group.
        partial_frame_promotions: u64,
        /// Runs that produced a mixed old/new generation.
        mixed_generation_count: u64,
        /// Runs whose prescribed recovery outcome failed.
        recovery_failures: u64,
    },
    /// Unpublished-work restart and ordering facts.
    UnpublishedWorkRecovery {
        /// Reserve bytes were durable before signing authority was granted.
        reserve_durable_before_signing: bool,
        /// Exact active retry appended no second reserve event.
        exact_retry_no_mutation: bool,
        /// Crash recovery replayed the reserve ledger.
        restart_replayed: bool,
        /// Recovery exposed and enforced the earliest unpaid obligation.
        earliest_unpaid_honored: bool,
        /// Exact refusal for out-of-order recovery.
        out_of_order_refusal_code: String,
        /// Exact terminal resolution retry converged without double charge.
        terminal_exact_retry: bool,
        /// Exact refusal for recycling a terminal obligation id.
        recycled_terminal_refusal_code: String,
        /// Aborting unpublished work released its unpublished direct lane.
        abort_released_unpublished_lane: bool,
        /// Aborting unpublished work still charged verifiably consumed headroom.
        abort_charged_consumed_headroom: bool,
    },
    /// Bounded history and independent reserve-lane facts.
    BoundedHistoryReserve {
        /// The domain-wide closed latch was preallocated and committed.
        latch_preallocated: bool,
        /// Ordinary admission was inhibited before the irreversible cap.
        ordinary_inhibited_before_cap: bool,
        /// Safety work remained independently admitted while ordinary work was inhibited.
        safety_lane_independent: bool,
        /// Idle publication growth was charged with no ordinary land.
        idle_charged_without_land: bool,
        /// Monitor growth was charged with no ordinary land.
        monitor_charged_without_land: bool,
        /// Exact finite-horizon refusal code.
        overflow_refusal_code: String,
        /// The overflowed obligation had no signing authority.
        overflow_before_signing: bool,
        /// Horizon refusal mutated no storage.
        overflow_mutation_free: bool,
        /// Settlement consumed exact headroom, released unused reserve, and exact-retried.
        settlement_exact_release: bool,
    },
}

impl PersistenceObservation {
    /// Case represented by this observation shape.
    pub const fn case(&self) -> PersistenceCase {
        match self {
            Self::SealedLandInstall { .. } => PersistenceCase::SealedLandInstall,
            Self::NonLandFenceInstall { .. } => PersistenceCase::NonLandFenceInstall,
            Self::HwmDenyFloorJoin { .. } => PersistenceCase::HwmDenyFloorJoin,
            Self::ReceiptFloorRecovery { .. } => PersistenceCase::ReceiptFloorRecovery,
            Self::DenyRollbackRefusal { .. } => PersistenceCase::DenyRollbackRefusal,
            Self::CrashRecoveryMatrix { .. } => PersistenceCase::CrashRecoveryMatrix,
            Self::UnpublishedWorkRecovery { .. } => PersistenceCase::UnpublishedWorkRecovery,
            Self::BoundedHistoryReserve { .. } => PersistenceCase::BoundedHistoryReserve,
        }
    }
}

/// One case/observation row supplied by the simulation runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistenceCaseFact {
    /// Canonical case identity.
    pub case: PersistenceCase,
    /// Observed execution facts.
    pub observation: PersistenceObservation,
}

/// Runner execution evidence for the complete case set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistenceCheckpointExecution<'a> {
    /// Execution schema version.
    pub schema_version: &'a str,
    /// Case observations.
    pub facts: &'a [PersistenceCaseFact],
}

/// Classified checkpoint incompleteness.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersistenceCheckpointIncomplete {
    /// Execution schema is not supported.
    pub wrong_schema_version: bool,
    /// Canonical cases absent from the evidence.
    pub missing_cases: Vec<&'static str>,
    /// Cases supplied more than once.
    pub duplicate_cases: Vec<&'static str>,
    /// Cases whose observation variant does not match the declared case.
    pub mismatched_observations: Vec<&'static str>,
    /// Case-specific fact violations, rendered as `case:field`.
    pub invalid_facts: Vec<String>,
}

impl CheckpointCase for PersistenceCase {
    fn id(self) -> &'static str {
        PersistenceCase::id(self)
    }
}

impl IncompleteCheckpoint for PersistenceCheckpointIncomplete {
    fn wrong_schema_version(&self) -> bool {
        self.wrong_schema_version
    }

    fn missing_cases(&self) -> &[&'static str] {
        &self.missing_cases
    }

    fn duplicate_cases(&self) -> &[&'static str] {
        &self.duplicate_cases
    }

    fn mismatched_observations(&self) -> &[&'static str] {
        &self.mismatched_observations
    }

    fn invalid_facts(&self) -> &[String] {
        &self.invalid_facts
    }

    fn missing_cases_mut(&mut self) -> &mut Vec<&'static str> {
        &mut self.missing_cases
    }

    fn duplicate_cases_mut(&mut self) -> &mut Vec<&'static str> {
        &mut self.duplicate_cases
    }
}

impl PersistenceCheckpointIncomplete {
    fn any(&self) -> bool {
        incomplete_any(self)
    }
}

/// Persistence-checkpoint qualification failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistenceCheckpointError {
    /// Evidence is incomplete, inconsistent, or non-canonical.
    Incomplete(Box<PersistenceCheckpointIncomplete>),
}

impl PersistenceCheckpointError {
    /// Stable machine-readable error code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Incomplete(_) => "ERR_PERSISTENCE_CHECKPOINT_INCOMPLETE",
        }
    }
}

impl fmt::Display for PersistenceCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(incomplete) => fmt_incomplete(f, self.code(), incomplete.as_ref()),
        }
    }
}

impl std::error::Error for PersistenceCheckpointError {}

/// Accepted checkpoint summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistenceCheckpointReport {
    /// Number of canonical cases accepted.
    pub cases: usize,
    /// Terminal generation jointly committed by the install accounting lanes.
    pub terminal_generation: u64,
    /// Total distinct crash positions accepted.
    pub crash_positions: u64,
    /// Accepted old-mark abort outcomes.
    pub old_aborts: u64,
    /// Accepted whole-installed replay outcomes.
    pub installed_replays: u64,
}

fn invalid(invalid_facts: &mut Vec<String>, case: PersistenceCase, field: &'static str) {
    push_invalid_fact(invalid_facts, case, field);
}

#[allow(clippy::too_many_arguments)]
fn validate_land_install(
    invalid_facts: &mut Vec<String>,
    frame_count: u64,
    seal_count: u64,
    adjacent_seal: bool,
    preseal_checkpoint_bound: bool,
    group_before_stop: bool,
    stop_before_terminal_accounting: bool,
    terminal_generation: u64,
    quota_committed: bool,
    usage_committed: bool,
    exact_retry_revalidated: bool,
    retry_republished_fence: bool,
    wrong_envelope_refusal_code: &str,
    wrong_envelope_mutation_free: bool,
) {
    let case = PersistenceCase::SealedLandInstall;
    if frame_count != REQUIRED_LAND_GROUP_FRAMES {
        invalid(invalid_facts, case, "frameCount");
    }
    if seal_count != 1 {
        invalid(invalid_facts, case, "sealCount");
    }
    for (present, field) in [
        (adjacent_seal, "adjacentSeal"),
        (preseal_checkpoint_bound, "presealCheckpointBound"),
        (group_before_stop, "groupBeforeStop"),
        (
            stop_before_terminal_accounting,
            "stopBeforeTerminalAccounting",
        ),
        (quota_committed, "quotaCommitted"),
        (usage_committed, "usageCommitted"),
        (exact_retry_revalidated, "exactRetryRevalidated"),
        (wrong_envelope_mutation_free, "wrongEnvelopeMutationFree"),
    ] {
        if !present {
            invalid(invalid_facts, case, field);
        }
    }
    if terminal_generation == 0 {
        invalid(invalid_facts, case, "terminalGeneration");
    }
    if retry_republished_fence {
        invalid(invalid_facts, case, "retryRepublishedFence");
    }
    if wrong_envelope_refusal_code != REQUIRED_LAND_BINDING_REFUSAL {
        invalid(invalid_facts, case, "wrongEnvelopeRefusalCode");
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_non_land_install(
    invalid_facts: &mut Vec<String>,
    frame_count: u64,
    seal_count: u64,
    land_seal_absent: bool,
    same_fence_used: bool,
    group_before_stop: bool,
    stop_before_terminal_accounting: bool,
    exact_retry_revalidated: bool,
    retry_republished_fence: bool,
    stale_prestate_refusal_code: &str,
    stale_prestate_mutation_free: bool,
    closed_run_consumed: bool,
) {
    let case = PersistenceCase::NonLandFenceInstall;
    if frame_count == 0 {
        invalid(invalid_facts, case, "frameCount");
    }
    if seal_count != 0 {
        invalid(invalid_facts, case, "sealCount");
    }
    for (present, field) in [
        (land_seal_absent, "landSealAbsent"),
        (same_fence_used, "sameFenceUsed"),
        (group_before_stop, "groupBeforeStop"),
        (
            stop_before_terminal_accounting,
            "stopBeforeTerminalAccounting",
        ),
        (exact_retry_revalidated, "exactRetryRevalidated"),
        (stale_prestate_mutation_free, "stalePrestateMutationFree"),
    ] {
        if !present {
            invalid(invalid_facts, case, field);
        }
    }
    if stale_prestate_refusal_code != REQUIRED_PRECONDITION_REFUSAL {
        invalid(invalid_facts, case, "stalePrestateRefusalCode");
    }
    if retry_republished_fence {
        invalid(invalid_facts, case, "retryRepublishedFence");
    }
    if closed_run_consumed {
        invalid(invalid_facts, case, "closedRunConsumed");
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_hwm_deny_floor(
    invalid_facts: &mut Vec<String>,
    recovery_initially_closed: bool,
    empty_floor_reopen_opened: bool,
    stop_won_generation: u64,
    stale_land_refusal_code: &str,
    stale_hwm_preserved: bool,
    missing_floor_reopen_refusal_code: &str,
    missing_floor_left_closed: bool,
) {
    let case = PersistenceCase::HwmDenyFloorJoin;
    for (present, field) in [
        (recovery_initially_closed, "recoveryInitiallyClosed"),
        (empty_floor_reopen_opened, "emptyFloorReopenOpened"),
        (stale_hwm_preserved, "staleHwmPreserved"),
        (missing_floor_left_closed, "missingFloorLeftClosed"),
    ] {
        if !present {
            invalid(invalid_facts, case, field);
        }
    }
    if stop_won_generation == 0 {
        invalid(invalid_facts, case, "stopWonGeneration");
    }
    if stale_land_refusal_code != REQUIRED_FENCE_REFUSAL {
        invalid(invalid_facts, case, "staleLandRefusalCode");
    }
    if missing_floor_reopen_refusal_code != REQUIRED_MISSING_FLOOR_REFUSAL {
        invalid(invalid_facts, case, "missingFloorReopenRefusalCode");
    }
}

fn validate_receipt_floor(
    invalid_facts: &mut Vec<String>,
    protected_restore: bool,
    whole_group_replayed: bool,
    tail_quarantined: bool,
    no_signing: bool,
    missing_checkpoint_refusal_code: &str,
    missing_checkpoint_mutation_free: bool,
) {
    let case = PersistenceCase::ReceiptFloorRecovery;
    for (present, field) in [
        (protected_restore, "protectedRestore"),
        (whole_group_replayed, "wholeGroupReplayed"),
        (tail_quarantined, "tailQuarantined"),
        (no_signing, "noSigning"),
        (
            missing_checkpoint_mutation_free,
            "missingCheckpointMutationFree",
        ),
    ] {
        if !present {
            invalid(invalid_facts, case, field);
        }
    }
    if missing_checkpoint_refusal_code != REQUIRED_RECEIPT_CHECKPOINT_REFUSAL {
        invalid(invalid_facts, case, "missingCheckpointRefusalCode");
    }
}

fn validate_deny_rollback(
    invalid_facts: &mut Vec<String>,
    refusal_code: &str,
    fail_stop: bool,
    mutation_free: bool,
    no_signing: bool,
) {
    let case = PersistenceCase::DenyRollbackRefusal;
    if refusal_code != REQUIRED_DENY_ROLLBACK_REFUSAL {
        invalid(invalid_facts, case, "refusalCode");
    }
    for (present, field) in [
        (fail_stop, "failStop"),
        (mutation_free, "mutationFree"),
        (no_signing, "noSigning"),
    ] {
        if !present {
            invalid(invalid_facts, case, field);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_crash_matrix(
    invalid_facts: &mut Vec<String>,
    crash_positions: u64,
    before_positions: u64,
    after_positions: u64,
    old_abort_count: u64,
    installed_replay_count: u64,
    partial_frame_promotions: u64,
    mixed_generation_count: u64,
    recovery_failures: u64,
) {
    let case = PersistenceCase::CrashRecoveryMatrix;
    if crash_positions < MIN_CRASH_POSITIONS {
        invalid(invalid_facts, case, "crashPositions");
    }
    if before_positions == 0 || after_positions == 0 {
        invalid(invalid_facts, case, "positionSides");
    }
    if before_positions.checked_add(after_positions) != Some(crash_positions) {
        invalid(invalid_facts, case, "positionTotal");
    }
    if old_abort_count == 0 {
        invalid(invalid_facts, case, "oldAbortCount");
    }
    if installed_replay_count == 0 {
        invalid(invalid_facts, case, "installedReplayCount");
    }
    if old_abort_count.checked_add(installed_replay_count) != Some(crash_positions) {
        invalid(invalid_facts, case, "outcomeTotal");
    }
    if partial_frame_promotions != 0 {
        invalid(invalid_facts, case, "partialFramePromotions");
    }
    if mixed_generation_count != 0 {
        invalid(invalid_facts, case, "mixedGenerationCount");
    }
    if recovery_failures != 0 {
        invalid(invalid_facts, case, "recoveryFailures");
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_unpublished_recovery(
    invalid_facts: &mut Vec<String>,
    reserve_durable_before_signing: bool,
    exact_retry_no_mutation: bool,
    restart_replayed: bool,
    earliest_unpaid_honored: bool,
    out_of_order_refusal_code: &str,
    terminal_exact_retry: bool,
    recycled_terminal_refusal_code: &str,
    abort_released_unpublished_lane: bool,
    abort_charged_consumed_headroom: bool,
) {
    let case = PersistenceCase::UnpublishedWorkRecovery;
    for (present, field) in [
        (
            reserve_durable_before_signing,
            "reserveDurableBeforeSigning",
        ),
        (exact_retry_no_mutation, "exactRetryNoMutation"),
        (restart_replayed, "restartReplayed"),
        (earliest_unpaid_honored, "earliestUnpaidHonored"),
        (terminal_exact_retry, "terminalExactRetry"),
        (
            abort_released_unpublished_lane,
            "abortReleasedUnpublishedLane",
        ),
        (
            abort_charged_consumed_headroom,
            "abortChargedConsumedHeadroom",
        ),
    ] {
        if !present {
            invalid(invalid_facts, case, field);
        }
    }
    if out_of_order_refusal_code != REQUIRED_RECOVERY_ORDER_REFUSAL {
        invalid(invalid_facts, case, "outOfOrderRefusalCode");
    }
    if recycled_terminal_refusal_code != REQUIRED_TERMINAL_RECYCLE_REFUSAL {
        invalid(invalid_facts, case, "recycledTerminalRefusalCode");
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_bounded_history(
    invalid_facts: &mut Vec<String>,
    latch_preallocated: bool,
    ordinary_inhibited_before_cap: bool,
    safety_lane_independent: bool,
    idle_charged_without_land: bool,
    monitor_charged_without_land: bool,
    overflow_refusal_code: &str,
    overflow_before_signing: bool,
    overflow_mutation_free: bool,
    settlement_exact_release: bool,
) {
    let case = PersistenceCase::BoundedHistoryReserve;
    for (present, field) in [
        (latch_preallocated, "latchPreallocated"),
        (ordinary_inhibited_before_cap, "ordinaryInhibitedBeforeCap"),
        (safety_lane_independent, "safetyLaneIndependent"),
        (idle_charged_without_land, "idleChargedWithoutLand"),
        (monitor_charged_without_land, "monitorChargedWithoutLand"),
        (overflow_before_signing, "overflowBeforeSigning"),
        (overflow_mutation_free, "overflowMutationFree"),
        (settlement_exact_release, "settlementExactRelease"),
    ] {
        if !present {
            invalid(invalid_facts, case, field);
        }
    }
    if overflow_refusal_code != REQUIRED_HISTORY_HORIZON_REFUSAL {
        invalid(invalid_facts, case, "overflowRefusalCode");
    }
}

fn validate_fact(fact: &PersistenceCaseFact, incomplete: &mut PersistenceCheckpointIncomplete) {
    let invalid_facts = &mut incomplete.invalid_facts;
    match (&fact.case, &fact.observation) {
        (
            PersistenceCase::SealedLandInstall,
            PersistenceObservation::SealedLandInstall {
                frame_count,
                seal_count,
                adjacent_seal,
                preseal_checkpoint_bound,
                group_before_stop,
                stop_before_terminal_accounting,
                terminal_generation,
                quota_committed,
                usage_committed,
                exact_retry_revalidated,
                retry_republished_fence,
                wrong_envelope_refusal_code,
                wrong_envelope_mutation_free,
            },
        ) => validate_land_install(
            invalid_facts,
            *frame_count,
            *seal_count,
            *adjacent_seal,
            *preseal_checkpoint_bound,
            *group_before_stop,
            *stop_before_terminal_accounting,
            *terminal_generation,
            *quota_committed,
            *usage_committed,
            *exact_retry_revalidated,
            *retry_republished_fence,
            wrong_envelope_refusal_code,
            *wrong_envelope_mutation_free,
        ),
        (
            PersistenceCase::NonLandFenceInstall,
            PersistenceObservation::NonLandFenceInstall {
                frame_count,
                seal_count,
                land_seal_absent,
                same_fence_used,
                group_before_stop,
                stop_before_terminal_accounting,
                exact_retry_revalidated,
                retry_republished_fence,
                stale_prestate_refusal_code,
                stale_prestate_mutation_free,
                closed_run_consumed,
            },
        ) => validate_non_land_install(
            invalid_facts,
            *frame_count,
            *seal_count,
            *land_seal_absent,
            *same_fence_used,
            *group_before_stop,
            *stop_before_terminal_accounting,
            *exact_retry_revalidated,
            *retry_republished_fence,
            stale_prestate_refusal_code,
            *stale_prestate_mutation_free,
            *closed_run_consumed,
        ),
        (
            PersistenceCase::HwmDenyFloorJoin,
            PersistenceObservation::HwmDenyFloorJoin {
                recovery_initially_closed,
                empty_floor_reopen_opened,
                stop_won_generation,
                stale_land_refusal_code,
                stale_hwm_preserved,
                missing_floor_reopen_refusal_code,
                missing_floor_left_closed,
            },
        ) => validate_hwm_deny_floor(
            invalid_facts,
            *recovery_initially_closed,
            *empty_floor_reopen_opened,
            *stop_won_generation,
            stale_land_refusal_code,
            *stale_hwm_preserved,
            missing_floor_reopen_refusal_code,
            *missing_floor_left_closed,
        ),
        (
            PersistenceCase::ReceiptFloorRecovery,
            PersistenceObservation::ReceiptFloorRecovery {
                protected_restore,
                whole_group_replayed,
                tail_quarantined,
                no_signing,
                missing_checkpoint_refusal_code,
                missing_checkpoint_mutation_free,
            },
        ) => validate_receipt_floor(
            invalid_facts,
            *protected_restore,
            *whole_group_replayed,
            *tail_quarantined,
            *no_signing,
            missing_checkpoint_refusal_code,
            *missing_checkpoint_mutation_free,
        ),
        (
            PersistenceCase::DenyRollbackRefusal,
            PersistenceObservation::DenyRollbackRefusal {
                refusal_code,
                fail_stop,
                mutation_free,
                no_signing,
            },
        ) => validate_deny_rollback(
            invalid_facts,
            refusal_code,
            *fail_stop,
            *mutation_free,
            *no_signing,
        ),
        (
            PersistenceCase::CrashRecoveryMatrix,
            PersistenceObservation::CrashRecoveryMatrix {
                crash_positions,
                before_positions,
                after_positions,
                old_abort_count,
                installed_replay_count,
                partial_frame_promotions,
                mixed_generation_count,
                recovery_failures,
            },
        ) => validate_crash_matrix(
            invalid_facts,
            *crash_positions,
            *before_positions,
            *after_positions,
            *old_abort_count,
            *installed_replay_count,
            *partial_frame_promotions,
            *mixed_generation_count,
            *recovery_failures,
        ),
        (
            PersistenceCase::UnpublishedWorkRecovery,
            PersistenceObservation::UnpublishedWorkRecovery {
                reserve_durable_before_signing,
                exact_retry_no_mutation,
                restart_replayed,
                earliest_unpaid_honored,
                out_of_order_refusal_code,
                terminal_exact_retry,
                recycled_terminal_refusal_code,
                abort_released_unpublished_lane,
                abort_charged_consumed_headroom,
            },
        ) => validate_unpublished_recovery(
            invalid_facts,
            *reserve_durable_before_signing,
            *exact_retry_no_mutation,
            *restart_replayed,
            *earliest_unpaid_honored,
            out_of_order_refusal_code,
            *terminal_exact_retry,
            recycled_terminal_refusal_code,
            *abort_released_unpublished_lane,
            *abort_charged_consumed_headroom,
        ),
        (
            PersistenceCase::BoundedHistoryReserve,
            PersistenceObservation::BoundedHistoryReserve {
                latch_preallocated,
                ordinary_inhibited_before_cap,
                safety_lane_independent,
                idle_charged_without_land,
                monitor_charged_without_land,
                overflow_refusal_code,
                overflow_before_signing,
                overflow_mutation_free,
                settlement_exact_release,
            },
        ) => validate_bounded_history(
            invalid_facts,
            *latch_preallocated,
            *ordinary_inhibited_before_cap,
            *safety_lane_independent,
            *idle_charged_without_land,
            *monitor_charged_without_land,
            overflow_refusal_code,
            *overflow_before_signing,
            *overflow_mutation_free,
            *settlement_exact_release,
        ),
        (_, observation) => {
            incomplete
                .mismatched_observations
                .push(observation.case().id());
        }
    }
}

/// Compare one complete simulation execution against the canonical case set.
pub fn qualify_persistence_checkpoint(
    evidence: &PersistenceCheckpointExecution<'_>,
) -> Result<PersistenceCheckpointReport, PersistenceCheckpointError> {
    let mut incomplete = PersistenceCheckpointIncomplete {
        wrong_schema_version: evidence.schema_version
            != PERSISTENCE_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
        ..PersistenceCheckpointIncomplete::default()
    };
    let seen_cases = collect_cases(
        evidence.facts,
        PersistenceCase::all(),
        &mut incomplete,
        |fact| fact.case,
        validate_fact,
    );
    if incomplete.any() {
        return Err(PersistenceCheckpointError::Incomplete(Box::new(incomplete)));
    }

    let mut report = PersistenceCheckpointReport {
        cases: seen_cases,
        terminal_generation: 0,
        crash_positions: 0,
        old_aborts: 0,
        installed_replays: 0,
    };
    for fact in evidence.facts {
        match &fact.observation {
            PersistenceObservation::SealedLandInstall {
                terminal_generation,
                ..
            } => report.terminal_generation = *terminal_generation,
            PersistenceObservation::CrashRecoveryMatrix {
                crash_positions,
                old_abort_count,
                installed_replay_count,
                ..
            } => {
                report.crash_positions = *crash_positions;
                report.old_aborts = *old_abort_count;
                report.installed_replays = *installed_replay_count;
            }
            _ => {}
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fact(case: PersistenceCase, observation: PersistenceObservation) -> PersistenceCaseFact {
        PersistenceCaseFact { case, observation }
    }

    fn valid_facts() -> Vec<PersistenceCaseFact> {
        vec![
            fact(
                PersistenceCase::SealedLandInstall,
                PersistenceObservation::SealedLandInstall {
                    frame_count: 2,
                    seal_count: 1,
                    adjacent_seal: true,
                    preseal_checkpoint_bound: true,
                    group_before_stop: true,
                    stop_before_terminal_accounting: true,
                    terminal_generation: 21,
                    quota_committed: true,
                    usage_committed: true,
                    exact_retry_revalidated: true,
                    retry_republished_fence: false,
                    wrong_envelope_refusal_code: REQUIRED_LAND_BINDING_REFUSAL.to_owned(),
                    wrong_envelope_mutation_free: true,
                },
            ),
            fact(
                PersistenceCase::NonLandFenceInstall,
                PersistenceObservation::NonLandFenceInstall {
                    frame_count: 1,
                    seal_count: 0,
                    land_seal_absent: true,
                    same_fence_used: true,
                    group_before_stop: true,
                    stop_before_terminal_accounting: true,
                    exact_retry_revalidated: true,
                    retry_republished_fence: false,
                    stale_prestate_refusal_code: REQUIRED_PRECONDITION_REFUSAL.to_owned(),
                    stale_prestate_mutation_free: true,
                    closed_run_consumed: false,
                },
            ),
            fact(
                PersistenceCase::HwmDenyFloorJoin,
                PersistenceObservation::HwmDenyFloorJoin {
                    recovery_initially_closed: true,
                    empty_floor_reopen_opened: true,
                    stop_won_generation: 1,
                    stale_land_refusal_code: REQUIRED_FENCE_REFUSAL.to_owned(),
                    stale_hwm_preserved: true,
                    missing_floor_reopen_refusal_code: REQUIRED_MISSING_FLOOR_REFUSAL.to_owned(),
                    missing_floor_left_closed: true,
                },
            ),
            fact(
                PersistenceCase::ReceiptFloorRecovery,
                PersistenceObservation::ReceiptFloorRecovery {
                    protected_restore: true,
                    whole_group_replayed: true,
                    tail_quarantined: true,
                    no_signing: true,
                    missing_checkpoint_refusal_code: REQUIRED_RECEIPT_CHECKPOINT_REFUSAL.to_owned(),
                    missing_checkpoint_mutation_free: true,
                },
            ),
            fact(
                PersistenceCase::DenyRollbackRefusal,
                PersistenceObservation::DenyRollbackRefusal {
                    refusal_code: REQUIRED_DENY_ROLLBACK_REFUSAL.to_owned(),
                    fail_stop: true,
                    mutation_free: true,
                    no_signing: true,
                },
            ),
            fact(
                PersistenceCase::CrashRecoveryMatrix,
                PersistenceObservation::CrashRecoveryMatrix {
                    crash_positions: 20,
                    before_positions: 10,
                    after_positions: 10,
                    old_abort_count: 12,
                    installed_replay_count: 8,
                    partial_frame_promotions: 0,
                    mixed_generation_count: 0,
                    recovery_failures: 0,
                },
            ),
            fact(
                PersistenceCase::UnpublishedWorkRecovery,
                PersistenceObservation::UnpublishedWorkRecovery {
                    reserve_durable_before_signing: true,
                    exact_retry_no_mutation: true,
                    restart_replayed: true,
                    earliest_unpaid_honored: true,
                    out_of_order_refusal_code: REQUIRED_RECOVERY_ORDER_REFUSAL.to_owned(),
                    terminal_exact_retry: true,
                    recycled_terminal_refusal_code: REQUIRED_TERMINAL_RECYCLE_REFUSAL.to_owned(),
                    abort_released_unpublished_lane: true,
                    abort_charged_consumed_headroom: true,
                },
            ),
            fact(
                PersistenceCase::BoundedHistoryReserve,
                PersistenceObservation::BoundedHistoryReserve {
                    latch_preallocated: true,
                    ordinary_inhibited_before_cap: true,
                    safety_lane_independent: true,
                    idle_charged_without_land: true,
                    monitor_charged_without_land: true,
                    overflow_refusal_code: REQUIRED_HISTORY_HORIZON_REFUSAL.to_owned(),
                    overflow_before_signing: true,
                    overflow_mutation_free: true,
                    settlement_exact_release: true,
                },
            ),
        ]
    }

    fn evidence(facts: &[PersistenceCaseFact]) -> PersistenceCheckpointExecution<'_> {
        PersistenceCheckpointExecution {
            schema_version: PERSISTENCE_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
            facts,
        }
    }

    fn incomplete_details(
        result: Result<PersistenceCheckpointReport, PersistenceCheckpointError>,
    ) -> PersistenceCheckpointIncomplete {
        match result {
            Err(PersistenceCheckpointError::Incomplete(incomplete)) => *incomplete,
            Ok(report) => panic!("unexpected checkpoint success: {report:?}"),
        }
    }

    #[test]
    fn positive_complete_persistence_checkpoint_evidence_passes() {
        let facts = valid_facts();
        let report = qualify_persistence_checkpoint(&evidence(&facts)).expect("valid evidence");
        assert_eq!(report.cases, 8);
        assert_eq!(report.terminal_generation, 21);
        assert_eq!(report.crash_positions, 20);
        assert_eq!(report.old_aborts, 12);
        assert_eq!(report.installed_replays, 8);
    }

    #[test]
    fn wrong_schema_missing_duplicate_and_mismatched_cases_fail_closed() {
        let facts = valid_facts();
        let wrong = PersistenceCheckpointExecution {
            schema_version: "wrong",
            facts: &facts,
        };
        let incomplete = incomplete_details(qualify_persistence_checkpoint(&wrong));
        assert!(incomplete.wrong_schema_version);

        let missing = &facts[1..];
        let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(missing)));
        assert_eq!(incomplete.missing_cases, vec!["sealed-land-install"]);

        let mut duplicated = facts.clone();
        duplicated.push(facts[0].clone());
        let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&duplicated)));
        assert_eq!(incomplete.duplicate_cases, vec!["sealed-land-install"]);

        let mut mismatched = facts.clone();
        mismatched[0].observation = mismatched[1].observation.clone();
        let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&mismatched)));
        assert_eq!(
            incomplete.mismatched_observations,
            vec!["non-land-fence-install"]
        );
    }

    #[test]
    fn land_install_mutants_fail_exactly() {
        for mutate in 0..5u8 {
            let mut facts = valid_facts();
            let PersistenceObservation::SealedLandInstall {
                frame_count,
                seal_count,
                adjacent_seal,
                preseal_checkpoint_bound,
                retry_republished_fence,
                ..
            } = &mut facts[0].observation
            else {
                panic!("fixture shape");
            };
            match mutate {
                0 => *frame_count = 1,
                1 => *seal_count = 0,
                2 => *adjacent_seal = false,
                3 => *preseal_checkpoint_bound = false,
                _ => *retry_republished_fence = true,
            }
            let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
            assert!(incomplete
                .invalid_facts
                .iter()
                .any(|fact| fact.starts_with("sealed-land-install:")));
        }

        let mut facts = valid_facts();
        let PersistenceObservation::SealedLandInstall {
            wrong_envelope_refusal_code,
            ..
        } = &mut facts[0].observation
        else {
            panic!("fixture shape");
        };
        *wrong_envelope_refusal_code = "ERR_OTHER".to_owned();
        let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
        assert!(incomplete
            .invalid_facts
            .contains(&"sealed-land-install:wrongEnvelopeRefusalCode".to_owned()));
    }

    #[test]
    fn non_land_and_floor_mutants_fail_exactly() {
        let mut facts = valid_facts();
        let PersistenceObservation::NonLandFenceInstall {
            closed_run_consumed,
            ..
        } = &mut facts[1].observation
        else {
            panic!("fixture shape");
        };
        *closed_run_consumed = true;
        let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
        assert!(incomplete
            .invalid_facts
            .contains(&"non-land-fence-install:closedRunConsumed".to_owned()));

        let mut facts = valid_facts();
        let PersistenceObservation::HwmDenyFloorJoin {
            stale_land_refusal_code,
            ..
        } = &mut facts[2].observation
        else {
            panic!("fixture shape");
        };
        *stale_land_refusal_code = "ERR_OTHER".to_owned();
        let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
        assert!(incomplete
            .invalid_facts
            .contains(&"hwm-deny-floor-join:staleLandRefusalCode".to_owned()));
    }

    #[test]
    fn recovery_and_crash_matrix_mutants_fail_exactly() {
        let mut facts = valid_facts();
        let PersistenceObservation::ReceiptFloorRecovery {
            whole_group_replayed,
            ..
        } = &mut facts[3].observation
        else {
            panic!("fixture shape");
        };
        *whole_group_replayed = false;
        let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
        assert!(incomplete
            .invalid_facts
            .contains(&"receipt-floor-recovery:wholeGroupReplayed".to_owned()));

        let mut facts = valid_facts();
        let PersistenceObservation::DenyRollbackRefusal { fail_stop, .. } =
            &mut facts[4].observation
        else {
            panic!("fixture shape");
        };
        *fail_stop = false;
        let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
        assert!(incomplete
            .invalid_facts
            .contains(&"deny-rollback-refusal:failStop".to_owned()));

        for mutate in 0..4u8 {
            let mut facts = valid_facts();
            let PersistenceObservation::CrashRecoveryMatrix {
                before_positions,
                old_abort_count,
                installed_replay_count,
                partial_frame_promotions,
                ..
            } = &mut facts[5].observation
            else {
                panic!("fixture shape");
            };
            match mutate {
                0 => *before_positions = 0,
                1 => *old_abort_count = 0,
                2 => *installed_replay_count = 0,
                _ => *partial_frame_promotions = 1,
            }
            let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
            assert!(incomplete
                .invalid_facts
                .iter()
                .any(|fact| fact.starts_with("crash-recovery-matrix:")));
        }
    }

    #[test]
    fn unpublished_and_bounded_history_mutants_fail_exactly() {
        let mut facts = valid_facts();
        let PersistenceObservation::UnpublishedWorkRecovery {
            out_of_order_refusal_code,
            ..
        } = &mut facts[6].observation
        else {
            panic!("fixture shape");
        };
        *out_of_order_refusal_code = "ERR_OTHER".to_owned();
        let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
        assert!(incomplete
            .invalid_facts
            .contains(&"unpublished-work-recovery:outOfOrderRefusalCode".to_owned()));

        for mutate in 0..4u8 {
            let mut facts = valid_facts();
            let PersistenceObservation::BoundedHistoryReserve {
                safety_lane_independent,
                idle_charged_without_land,
                overflow_before_signing,
                settlement_exact_release,
                ..
            } = &mut facts[7].observation
            else {
                panic!("fixture shape");
            };
            match mutate {
                0 => *safety_lane_independent = false,
                1 => *idle_charged_without_land = false,
                2 => *overflow_before_signing = false,
                _ => *settlement_exact_release = false,
            }
            let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
            assert!(incomplete
                .invalid_facts
                .iter()
                .any(|fact| fact.starts_with("bounded-history-reserve:")));
        }
    }

    #[test]
    fn crash_matrix_comparison_is_overflow_free() {
        let mut facts = valid_facts();
        let PersistenceObservation::CrashRecoveryMatrix {
            crash_positions,
            before_positions,
            after_positions,
            ..
        } = &mut facts[5].observation
        else {
            panic!("fixture shape");
        };
        *crash_positions = u64::MAX;
        *before_positions = u64::MAX;
        *after_positions = 1;
        let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
        assert!(incomplete
            .invalid_facts
            .contains(&"crash-recovery-matrix:positionTotal".to_owned()));
    }
}
