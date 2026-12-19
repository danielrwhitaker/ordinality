//! Portable protected-write reconciliation evaluation types.

/// Status of one independent reconciliation freshness clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReconciliationClockStatus {
    /// The clock is present and affirmatively inside its configured bound.
    Affirmative,
    /// The clock is present but definitely outside its configured bound.
    Stale,
    /// Evidence is absent, future, indeterminate or insufficiently reconciled.
    Unknown,
}

/// Fail-closed protected write decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProtectedWriteDecision {
    /// Every independent clock and quorum intersection is affirmative.
    Allowed,
    /// At least one dimension is stale or unknown; the write is refused.
    Refused,
}

/// Why a protected write is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProtectedWriteRefusal {
    /// No current witness quorum exists.
    NoWitnessQuorum,
    /// A newer witnessed head exists but has not yet reconciled to quorum.
    WitnessHeadReconciliationUnknown,
    /// A witness-chain or witness/intake quorum intersection is insufficient.
    QuorumIntersectionUnknown,
    /// Witness and intake-check evidence do not bind the same note or journal cut.
    WitnessCheckMismatch,
    /// The complete-pair clock is absent, future or indeterminate.
    PairClockUnknown,
    /// The complete-pair clock is definitely stale.
    PairClockStale,
    /// One or more intake obligations are not covered.
    UncoveredObligations,
    /// The live monitor-check clock is absent, future or indeterminate.
    CheckClockUnknown,
    /// The live monitor-check clock is definitely stale.
    CheckClockStale,
}

/// Complete protected-write evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedWriteEvaluation {
    /// Fail-closed write decision.
    pub decision: ProtectedWriteDecision,
    /// Independent complete-pair clock status.
    pub pair_clock: ReconciliationClockStatus,
    /// Independent obligation-clock status.
    pub obligation_clock: ReconciliationClockStatus,
    /// Independent monitor-check clock status.
    pub check_clock: ReconciliationClockStatus,
    /// Witness/intake intersection size, when both quorums exist.
    pub witness_check_intersection_size: Option<u64>,
    /// Sorted distinct refusal reasons; empty only when allowed.
    pub refusals: Vec<ProtectedWriteRefusal>,
}

impl ProtectedWriteEvaluation {
    /// Whether a protected write is allowed.
    pub const fn write_allowed(&self) -> bool {
        matches!(self.decision, ProtectedWriteDecision::Allowed)
    }
}
