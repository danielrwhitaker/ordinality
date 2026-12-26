//! Sans-I/O black-box real-process history checker (task 6.2).
//!
//! The checker consumes the canonical observations produced by task 6.1 and
//! searches for one serialization per authority domain. Real-time precedence is
//! the black-box rule that a completed operation precedes every operation whose
//! invocation was observed after that completion. Precedence is intentionally
//! per-domain: the recorder's total capture order is not a cross-domain CAS
//! ordering. Unresolved invocations and timeout/transport-uncertain/pending
//! mutations are pending unknowns. They never count as acknowledgements; if a
//! contradiction could be explained by one of them the checker returns
//! `INCONCLUSIVE` rather than passing or inventing an effect.
//!
//! The sequential authority/CAS model checked here is deliberately limited to
//! facts exposed in the recorder contract: strict conditional-head CAS, one
//! idempotent effect for one scoped token/payload, monotone repository heads,
//! exact post-recovery final-state heads, and status/final reads that may not
//! erase an acknowledged effect. It performs no parsing, network, clock,
//! filesystem, signature or cryptographic verification. Exact request and
//! response bytes remain authoritative through the task-6.1 digests.

use std::collections::BTreeMap;

use crate::real_process_recorder::{
    InvocationOperation, OperationClass, PostRecoveryReadKind, RealProcessEvent,
    RealProcessEventKind, RealProcessHistory, RealProcessRequestId, ResponseOutcomeClass,
};
use pqvcs_server_error::define_positioned_error;
use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_governance::request_index::RequestToken;
use pqvcs_server_hosted_types::prepare::HeadPosition;

/// Conservative default maximum operations in one domain-specific search.
pub const DEFAULT_HISTORY_CHECK_MAX_OPERATIONS: usize = 16;
/// Conservative default maximum recursive search nodes in one minimization or search run.
pub const DEFAULT_HISTORY_CHECK_MAX_SEARCH_NODES: usize = 65_536;

/// Machine-readable schema label for checker reports.
pub const HISTORY_CHECKER_SCHEMA: &str = "pqvcs/real-process-history-check/v1";

fn mutating_class(class: OperationClass) -> bool {
    matches!(
        class,
        OperationClass::LandSubmit
            | OperationClass::IdentityUpdate
            | OperationClass::KeyUpdate
            | OperationClass::PolicyUpdate
            | OperationClass::HoldTransition
            | OperationClass::OtherAuthenticated
    )
}

fn uncertain_response(class: ResponseOutcomeClass) -> bool {
    matches!(
        class,
        ResponseOutcomeClass::Pending
            | ResponseOutcomeClass::Timeout
            | ResponseOutcomeClass::TransportUncertain
    )
}

fn successful_response(class: ResponseOutcomeClass) -> bool {
    matches!(class, ResponseOutcomeClass::Accepted)
}

fn definite_negative_response(class: ResponseOutcomeClass) -> bool {
    matches!(
        class,
        ResponseOutcomeClass::Rejected
            | ResponseOutcomeClass::Conflict
            | ResponseOutcomeClass::UnauthorizedOrNotFound
    )
}

fn definite_non_success_response(class: ResponseOutcomeClass) -> bool {
    matches!(
        class,
        ResponseOutcomeClass::Held
            | ResponseOutcomeClass::Rejected
            | ResponseOutcomeClass::Conflict
            | ResponseOutcomeClass::UnauthorizedOrNotFound
            | ResponseOutcomeClass::Malformed
    )
}

/// Byte/count bounds for the checker. Exceeding one is `INCONCLUSIVE`, never a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryCheckerLimits {
    /// Maximum operations in one domain-specific serialization search.
    pub max_operations: usize,
    /// Maximum recursive search nodes for one search or minimization step.
    pub max_search_nodes: usize,
}

impl HistoryCheckerLimits {
    /// Conservative interface defaults.
    pub const fn interface_default() -> Self {
        Self {
            max_operations: DEFAULT_HISTORY_CHECK_MAX_OPERATIONS,
            max_search_nodes: DEFAULT_HISTORY_CHECK_MAX_SEARCH_NODES,
        }
    }
}

impl Default for HistoryCheckerLimits {
    fn default() -> Self {
        Self::interface_default()
    }
}

/// Exact input/config refusal family. These are malformed checker inputs, not history verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HistoryCheckerErrorKind {
    /// The event stream does not satisfy the task-6.1 pairing contract.
    MalformedInput,
    /// A configured bound is zero.
    BoundExceeded,
}

impl HistoryCheckerErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedInput => "history-checker/malformed-input",
            Self::BoundExceeded => "history-checker/bounds-exceeded",
        }
    }
}

define_positioned_error! {
    /// Exact checker input refusal with stable field and zero-based event position.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct HistoryCheckerError {
        /// Failure family.
        pub kind: HistoryCheckerErrorKind,
        /// Responsible field.
        pub field: &'static str,
        /// Zero-based event position, or zero for configuration.
        pub position: usize,
    }
    format: "{} at {} position {}",
}

impl HistoryCheckerError {
    const fn new(kind: HistoryCheckerErrorKind, field: &'static str, position: usize) -> Self {
        Self {
            kind,
            field,
            position,
        }
    }
}

/// Dimension that made the check inconclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HistoryInconclusiveDimension {
    /// Too many operations for the configured serialization search.
    Operations,
    /// The bounded search or contradiction minimization exhausted its node budget.
    SearchNodes,
    /// The definite evidence is insufficient to prove either legality or a contradiction.
    InsufficientEvidence,
    /// A pending unknown could explain the otherwise contradictory evidence.
    PendingUnknowns,
    /// The canonical capture itself is incomplete or bounded.
    CaptureIncomplete,
}

impl HistoryInconclusiveDimension {
    /// Stable machine-readable dimension label.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Operations => "operations",
            Self::SearchNodes => "search-nodes",
            Self::InsufficientEvidence => "insufficient-evidence",
            Self::PendingUnknowns => "pending-unknowns",
            Self::CaptureIncomplete => "capture-incomplete",
        }
    }
}

/// `INCONCLUSIVE` is evidence of a bound or missing observation, never a pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryInconclusive {
    /// Dimension that stopped the proof.
    pub dimension: HistoryInconclusiveDimension,
    /// Domain when the bound is domain-specific.
    pub domain: Option<[u8; 16]>,
    /// Stable detail field.
    pub detail: &'static str,
    /// Events in the input history.
    pub events_checked: usize,
    /// Operations extracted from the input history.
    pub operations_checked: usize,
    /// Pending unknown invocation IDs.
    pub pending_unknowns: Vec<RealProcessRequestId>,
}

/// Machine-readable contradiction family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HistoryContradictionKind {
    /// One head position or idempotency effect was claimed by two distinct commits.
    TwinCommit,
    /// A later exact read/status cannot contain or agree with an acknowledged success.
    LostAcknowledgedPrefix,
    /// An accepted conditional land does not directly extend its exact expected head.
    ConditionalHeadMismatch,
    /// Exact post-recovery final state differs from the only possible serialized state.
    FinalStateMismatch,
    /// A positive status/final read has no possible commit in the serialization.
    MissingCommit,
    /// Exact idempotent retries returned different success facts.
    RetryDivergence,
    /// No serialization can satisfy the complete contradiction subset.
    NoLegalSerialization,
}

impl HistoryContradictionKind {
    /// Stable machine-readable contradiction code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::TwinCommit => "twin-commit",
            Self::LostAcknowledgedPrefix => "lost-acknowledged-prefix",
            Self::ConditionalHeadMismatch => "conditional-head-mismatch",
            Self::FinalStateMismatch => "final-state-mismatch",
            Self::MissingCommit => "missing-commit",
            Self::RetryDivergence => "retry-divergence",
            Self::NoLegalSerialization => "no-legal-serialization",
        }
    }
}

/// A contradiction witness. For search contradictions the operation set is
/// inclusion-minimized within the configured search budget; direct token/head
/// contradictions are the minimal pair already.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryContradiction {
    /// Contradiction family.
    pub kind: HistoryContradictionKind,
    /// Authority domain containing the contradiction.
    pub domain: [u8; 16],
    /// Inclusion-minimal or minimal-pair operation witness.
    pub operations: Vec<RealProcessRequestId>,
    /// Stable detail field.
    pub detail: &'static str,
}

/// One domain's legal serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainLinearization {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Completed operations in the found serialization order.
    pub ordered_requests: Vec<RealProcessRequestId>,
    /// Unresolved or outcome-unknown mutating invocations in this domain.
    pub pending_unknowns: Vec<RealProcessRequestId>,
}

/// Legal checker result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryLinearization {
    /// Stable schema label.
    pub schema: &'static str,
    /// Legal serialization for each domain in deterministic domain order.
    pub domains: Vec<DomainLinearization>,
    /// Events in the input history.
    pub events_checked: usize,
    /// Operations extracted from the input history.
    pub operations_checked: usize,
}

/// Tri-state checker outcome. `Contradiction` and `Inconclusive` are both non-passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryCheckOutcome {
    /// A legal serialization exists and one deterministic witness is returned.
    Legal(HistoryLinearization),
    /// No legal serialization exists; the witness is bounded and minimized where possible.
    Contradiction(HistoryContradiction),
    /// Configured bounds or missing/pending evidence prevent either proof.
    Inconclusive(HistoryInconclusive),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ObservedOperationKind {
    Invocation(InvocationOperation),
    PostRecoveryRead(PostRecoveryReadKind),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObservedOperation {
    request_id: RealProcessRequestId,
    domain: [u8; 16],
    start_sequence: u64,
    end_sequence: Option<u64>,
    operation: ObservedOperationKind,
    outcome: Option<crate::real_process_recorder::ResponseObservation>,
    request_digest: Option<TypedId>,
    event_position: usize,
}

impl ObservedOperation {
    fn mutating(&self) -> bool {
        match &self.operation {
            ObservedOperationKind::Invocation(operation) => mutating_class(operation.class),
            ObservedOperationKind::PostRecoveryRead(_) => false,
        }
    }

    fn pending_unknown(&self) -> bool {
        if !self.mutating() {
            return false;
        }
        match &self.outcome {
            None => true,
            Some(outcome) => uncertain_response(outcome.class),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CommitFact {
    head: Option<HeadPosition>,
    receipt: Option<TypedId>,
}

impl CommitFact {
    fn from_outcome(outcome: &crate::real_process_recorder::ResponseObservation) -> Self {
        Self {
            head: outcome.head.clone(),
            receipt: outcome.receipt.clone(),
        }
    }

    fn compatible_with(&self, other: &Self) -> bool {
        if let (Some(left), Some(right)) = (&self.head, &other.head)
            && left != right
        {
            return false;
        }
        if let (Some(left), Some(right)) = (&self.receipt, &other.receipt)
            && left != right
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TokenState {
    payload_digest: TypedId,
    effect: Option<CommitFact>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ModelState {
    current_head: Option<HeadPosition>,
    token_states: BTreeMap<RequestToken, TokenState>,
    serialization: Vec<usize>,
}

impl ModelState {
    fn new() -> Self {
        Self {
            current_head: None,
            token_states: BTreeMap::new(),
            serialization: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum StepRefusal {
    NoLegalSerialization,
    ConditionalHeadMismatch,
    HeadRegression,
    RetryDivergence,
    MissingCommit,
    FinalStateMismatch,
    LostAcknowledgedPrefix,
    TwinCommit,
}

impl StepRefusal {
    fn public_kind(self) -> HistoryContradictionKind {
        match self {
            Self::NoLegalSerialization => HistoryContradictionKind::NoLegalSerialization,
            Self::ConditionalHeadMismatch => HistoryContradictionKind::ConditionalHeadMismatch,
            Self::HeadRegression | Self::LostAcknowledgedPrefix => {
                HistoryContradictionKind::LostAcknowledgedPrefix
            }
            Self::RetryDivergence => HistoryContradictionKind::RetryDivergence,
            Self::MissingCommit => HistoryContradictionKind::MissingCommit,
            Self::FinalStateMismatch => HistoryContradictionKind::FinalStateMismatch,
            Self::TwinCommit => HistoryContradictionKind::TwinCommit,
        }
    }
}

fn forward_successor(previous: &HeadPosition, next: &HeadPosition) -> bool {
    previous
        .index
        .checked_add(1)
        .is_some_and(|expected| next.index == expected)
        && !next.entry_id.is_empty()
}

fn observed_fact_matches(
    effect: &CommitFact,
    outcome: &crate::real_process_recorder::ResponseObservation,
) -> bool {
    effect.compatible_with(&CommitFact::from_outcome(outcome))
}

fn any_effect_matches(
    token_states: &BTreeMap<RequestToken, TokenState>,
    outcome: &crate::real_process_recorder::ResponseObservation,
) -> bool {
    token_states
        .values()
        .filter_map(|state| state.effect.as_ref())
        .any(|effect| observed_fact_matches(effect, outcome))
}

fn apply_land(
    operation: &InvocationOperation,
    outcome: &crate::real_process_recorder::ResponseObservation,
    op: &ObservedOperation,
    state: &ModelState,
    op_index: usize,
) -> Result<ModelState, StepRefusal> {
    let Some(token) = operation.idempotency else {
        return apply_untokenized_land(operation, outcome, state, op_index);
    };
    let Some(payload_digest) = &op.request_digest else {
        return Err(StepRefusal::MissingCommit);
    };
    let mut next = state.clone();
    let existing = state.token_states.get(&token).cloned();
    if let Some(existing_state) = existing {
        if existing_state.payload_digest != *payload_digest {
            if successful_response(outcome.class) {
                return Err(StepRefusal::TwinCommit);
            }
            next.serialization.push(op_index);
            return Ok(next);
        }
        if let Some(effect) = &existing_state.effect {
            if successful_response(outcome.class) {
                let observed = CommitFact::from_outcome(outcome);
                if !effect.compatible_with(&observed) {
                    return Err(StepRefusal::RetryDivergence);
                }
                next.serialization.push(op_index);
                return Ok(next);
            }
            if definite_non_success_response(outcome.class) {
                return Err(StepRefusal::LostAcknowledgedPrefix);
            }
            next.serialization.push(op_index);
            return Ok(next);
        }
    }

    if successful_response(outcome.class) {
        let observed = CommitFact::from_outcome(outcome);
        let Some(result_head) = &observed.head else {
            return Err(StepRefusal::MissingCommit);
        };
        if let Some(expected) = operation
            .conditional_head
            .as_ref()
            .map(|value| &value.expected_head)
        {
            if let Some(current) = &state.current_head
                && current != expected
            {
                return Err(StepRefusal::ConditionalHeadMismatch);
            }
            if !forward_successor(expected, result_head) {
                return Err(StepRefusal::HeadRegression);
            }
        } else if let Some(current) = &state.current_head
            && !forward_successor(current, result_head)
        {
            return Err(StepRefusal::HeadRegression);
        }
        next.current_head = Some(result_head.clone());
        next.token_states.insert(
            token,
            TokenState {
                payload_digest: payload_digest.clone(),
                effect: Some(observed),
            },
        );
    } else {
        next.token_states
            .entry(token)
            .or_insert_with(|| TokenState {
                payload_digest: payload_digest.clone(),
                effect: None,
            });
    }
    next.serialization.push(op_index);
    Ok(next)
}

fn apply_untokenized_land(
    operation: &InvocationOperation,
    outcome: &crate::real_process_recorder::ResponseObservation,
    state: &ModelState,
    op_index: usize,
) -> Result<ModelState, StepRefusal> {
    let mut next = state.clone();
    if successful_response(outcome.class) {
        let observed = CommitFact::from_outcome(outcome);
        let Some(result_head) = observed.head else {
            return Err(StepRefusal::MissingCommit);
        };
        if let Some(expected) = operation
            .conditional_head
            .as_ref()
            .map(|value| &value.expected_head)
        {
            if let Some(current) = &state.current_head
                && current != expected
            {
                return Err(StepRefusal::ConditionalHeadMismatch);
            }
            if !forward_successor(expected, &result_head) {
                return Err(StepRefusal::HeadRegression);
            }
        } else if let Some(current) = &state.current_head
            && !forward_successor(current, &result_head)
        {
            return Err(StepRefusal::HeadRegression);
        }
        next.current_head = Some(result_head);
    }
    next.serialization.push(op_index);
    Ok(next)
}

fn apply_operation(
    op: &ObservedOperation,
    state: &ModelState,
    op_index: usize,
) -> Result<ModelState, StepRefusal> {
    let mut next = state.clone();
    let Some(outcome) = &op.outcome else {
        next.serialization.push(op_index);
        return Ok(next);
    };
    match &op.operation {
        ObservedOperationKind::Invocation(operation) => match operation.class {
            OperationClass::LandSubmit => apply_land(operation, outcome, op, state, op_index),
            OperationClass::StatusLookup => {
                if successful_response(outcome.class) {
                    let Some(token) = operation.idempotency else {
                        return Err(StepRefusal::MissingCommit);
                    };
                    let Some(token_state) = state.token_states.get(&token) else {
                        return Err(StepRefusal::MissingCommit);
                    };
                    let Some(effect) = &token_state.effect else {
                        return Err(StepRefusal::MissingCommit);
                    };
                    if !observed_fact_matches(effect, outcome) {
                        return Err(StepRefusal::LostAcknowledgedPrefix);
                    }
                } else if definite_negative_response(outcome.class)
                    && operation
                        .idempotency
                        .and_then(|token| state.token_states.get(&token))
                        .and_then(|token_state| token_state.effect.as_ref())
                        .is_some()
                {
                    return Err(StepRefusal::LostAcknowledgedPrefix);
                }
                next.serialization.push(op_index);
                Ok(next)
            }
            OperationClass::SyncFetch | OperationClass::MonitorRead => {
                if successful_response(outcome.class)
                    && let Some(head) = &outcome.head
                {
                    if let Some(current) = &state.current_head {
                        if head.index > current.index
                            || (head.index == current.index && head.entry_id != current.entry_id)
                        {
                            return Err(StepRefusal::LostAcknowledgedPrefix);
                        }
                    } else {
                        next.current_head = Some(head.clone());
                    }
                }
                next.serialization.push(op_index);
                Ok(next)
            }
            OperationClass::IdentityUpdate
            | OperationClass::KeyUpdate
            | OperationClass::PolicyUpdate
            | OperationClass::HoldTransition
            | OperationClass::OtherAuthenticated => {
                if successful_response(outcome.class)
                    && let (Some(token), Some(payload_digest)) =
                        (operation.idempotency, op.request_digest.as_ref())
                {
                    if let Some(existing) = state.token_states.get(&token) {
                        if existing.payload_digest != *payload_digest {
                            return Err(StepRefusal::TwinCommit);
                        }
                        if existing.effect.is_some()
                            && !existing
                                .effect
                                .as_ref()
                                .is_some_and(|effect| observed_fact_matches(effect, outcome))
                        {
                            return Err(StepRefusal::RetryDivergence);
                        }
                    }
                    next.token_states.insert(
                        token,
                        TokenState {
                            payload_digest: payload_digest.clone(),
                            effect: Some(CommitFact::from_outcome(outcome)),
                        },
                    );
                }
                next.serialization.push(op_index);
                Ok(next)
            }
        },
        ObservedOperationKind::PostRecoveryRead(kind) => {
            if successful_response(outcome.class) {
                match kind {
                    PostRecoveryReadKind::FinalState => {
                        let Some(head) = &outcome.head else {
                            return Err(StepRefusal::MissingCommit);
                        };
                        if let Some(current) = &state.current_head {
                            if current != head {
                                return Err(StepRefusal::FinalStateMismatch);
                            }
                        } else {
                            next.current_head = Some(head.clone());
                        }
                    }
                    PostRecoveryReadKind::Head => {
                        if let Some(head) = &outcome.head {
                            if let Some(current) = &state.current_head {
                                if head.index > current.index
                                    || (head.index == current.index
                                        && head.entry_id != current.entry_id)
                                {
                                    return Err(StepRefusal::LostAcknowledgedPrefix);
                                }
                            } else {
                                next.current_head = Some(head.clone());
                            }
                        }
                    }
                    PostRecoveryReadKind::Status => {
                        if !any_effect_matches(&state.token_states, outcome) {
                            return Err(StepRefusal::MissingCommit);
                        }
                    }
                    PostRecoveryReadKind::Policy
                    | PostRecoveryReadKind::Identity
                    | PostRecoveryReadKind::Hold => {}
                }
            }
            next.serialization.push(op_index);
            Ok(next)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SearchOutcome {
    Legal(Vec<usize>),
    Contradiction(StepRefusal, usize),
    Bound,
}

fn precedence_violated(candidate: usize, remaining: &[bool], before: &[Vec<bool>]) -> bool {
    before.iter().enumerate().any(|(other, row)| {
        other != candidate
            && remaining.get(other).copied().unwrap_or(false)
            && row.get(candidate).copied().unwrap_or(false)
    })
}

#[allow(clippy::too_many_arguments)]
fn search_recursive(
    ops: &[ObservedOperation],
    before: &[Vec<bool>],
    remaining: &mut [bool],
    state: ModelState,
    nodes: &mut usize,
    max_nodes: usize,
    deepest: &mut Option<(usize, StepRefusal, usize)>,
    found_order: &mut Vec<usize>,
) -> SearchOutcome {
    *nodes = (*nodes).saturating_add(1);
    if *nodes > max_nodes {
        return SearchOutcome::Bound;
    }
    if state.serialization.len() == ops.len() {
        *found_order = state.serialization.clone();
        return SearchOutcome::Legal(state.serialization);
    }
    let mut any_candidate = false;
    for candidate in 0..ops.len() {
        if !remaining.get(candidate).copied().unwrap_or(false) {
            continue;
        }
        if precedence_violated(candidate, remaining, before) {
            continue;
        }
        any_candidate = true;
        let Some(candidate_op) = ops.get(candidate) else {
            continue;
        };
        match apply_operation(candidate_op, &state, candidate) {
            Ok(applied) => {
                if let Some(slot) = remaining.get_mut(candidate) {
                    *slot = false;
                }
                let result = search_recursive(
                    ops,
                    before,
                    remaining,
                    applied,
                    nodes,
                    max_nodes,
                    deepest,
                    found_order,
                );
                if let Some(slot) = remaining.get_mut(candidate) {
                    *slot = true;
                }
                match result {
                    SearchOutcome::Legal(order) => return SearchOutcome::Legal(order),
                    SearchOutcome::Bound => return SearchOutcome::Bound,
                    SearchOutcome::Contradiction(_, _) => {}
                }
            }
            Err(refusal) => {
                let depth = state.serialization.len();
                if deepest.is_none_or(|existing| depth >= existing.0) {
                    *deepest = Some((depth, refusal, candidate));
                }
            }
        }
    }
    if !any_candidate {
        return SearchOutcome::Contradiction(StepRefusal::LostAcknowledgedPrefix, usize::MAX);
    }
    let (_, refusal, op) = deepest.unwrap_or((0, StepRefusal::NoLegalSerialization, usize::MAX));
    SearchOutcome::Contradiction(refusal, op)
}

fn build_precedence(ops: &[ObservedOperation]) -> Vec<Vec<bool>> {
    let mut before = vec![vec![false; ops.len()]; ops.len()];
    for (left_index, left) in ops.iter().enumerate() {
        for (right_index, right) in ops.iter().enumerate() {
            if left_index == right_index {
                continue;
            }
            if let Some(end) = left.end_sequence
                && end < right.start_sequence
                && let Some(row) = before.get_mut(left_index)
                && let Some(cell) = row.get_mut(right_index)
            {
                *cell = true;
            }
        }
    }
    before
}

fn search_operations(
    ops: &[ObservedOperation],
    max_nodes: usize,
) -> (SearchOutcome, Vec<usize>, StepRefusal, usize) {
    let before = build_precedence(ops);
    let mut remaining = vec![true; ops.len()];
    let mut nodes = 0usize;
    let mut deepest = None;
    let mut found_order = Vec::new();
    let outcome = search_recursive(
        ops,
        &before,
        &mut remaining,
        ModelState::new(),
        &mut nodes,
        max_nodes,
        &mut deepest,
        &mut found_order,
    );
    let order = match &outcome {
        SearchOutcome::Legal(_) => found_order,
        _ => Vec::new(),
    };
    (
        outcome,
        order,
        deepest.map_or(StepRefusal::NoLegalSerialization, |item| item.1),
        deepest.map_or(usize::MAX, |item| item.2),
    )
}

fn pending_unknowns(ops: &[ObservedOperation]) -> Vec<RealProcessRequestId> {
    ops.iter()
        .filter(|op| op.pending_unknown())
        .map(|op| op.request_id)
        .collect()
}

fn insufficient_evidence(ops: &[ObservedOperation]) -> Option<&'static str> {
    for op in ops {
        let Some(outcome) = &op.outcome else {
            continue;
        };
        if !successful_response(outcome.class) {
            continue;
        }
        match &op.operation {
            ObservedOperationKind::Invocation(operation) => match operation.class {
                OperationClass::LandSubmit => {
                    if outcome.head.is_none() || outcome.receipt.is_none() {
                        return Some("land acknowledgement lacks exact head/receipt");
                    }
                }
                OperationClass::StatusLookup
                    if outcome.head.is_none() && outcome.receipt.is_none() =>
                {
                    return Some("status acknowledgement lacks exact fact");
                }
                _ => {}
            },
            ObservedOperationKind::PostRecoveryRead(PostRecoveryReadKind::FinalState) => {
                if outcome.head.is_none() {
                    return Some("final state lacks exact head");
                }
            }
            ObservedOperationKind::PostRecoveryRead(PostRecoveryReadKind::Status)
                if outcome.head.is_none() && outcome.receipt.is_none() =>
            {
                return Some("post-recovery status lacks exact fact");
            }
            _ => {}
        }
    }
    None
}

type LogicalClaimKey = (
    Option<RequestToken>,
    Option<TypedId>,
    Option<RealProcessRequestId>,
);
type HeadPositionClaims = BTreeMap<u64, (Vec<u8>, LogicalClaimKey, usize)>;

fn direct_contradiction(
    ops: &[ObservedOperation],
) -> Option<(HistoryContradictionKind, Vec<RealProcessRequestId>)> {
    type TokenKey = RequestToken;
    let mut token_payload_successes: BTreeMap<TokenKey, BTreeMap<TypedId, Vec<usize>>> =
        BTreeMap::new();
    let mut exact_facts: BTreeMap<(TokenKey, TypedId), (CommitFact, usize)> = BTreeMap::new();
    let mut positions: HeadPositionClaims = BTreeMap::new();

    for (index, op) in ops.iter().enumerate() {
        let ObservedOperationKind::Invocation(operation) = &op.operation else {
            continue;
        };
        if !mutating_class(operation.class) {
            continue;
        }
        let Some(outcome) = &op.outcome else {
            continue;
        };
        if !successful_response(outcome.class) {
            continue;
        }
        let Some(token) = operation.idempotency else {
            continue;
        };
        let Some(payload) = op.request_digest.clone() else {
            continue;
        };
        token_payload_successes
            .entry(token)
            .or_default()
            .entry(payload.clone())
            .or_default()
            .push(index);
        let fact = CommitFact::from_outcome(outcome);
        let key = (token, payload.clone());
        if let Some((existing, existing_index)) = exact_facts.get(&key) {
            if existing != &fact {
                return Some((
                    HistoryContradictionKind::RetryDivergence,
                    pair_request_ids(ops, *existing_index, index),
                ));
            }
        } else {
            exact_facts.insert(key, (fact.clone(), index));
        }
        if operation.class == OperationClass::LandSubmit
            && let Some(head) = &outcome.head
        {
            let logical_key = (Some(token), Some(payload.clone()), None);
            if let Some((entry, existing_key, existing_index)) = positions.get(&head.index) {
                if existing_key != &logical_key || entry != &head.entry_id {
                    return Some((
                        HistoryContradictionKind::TwinCommit,
                        pair_request_ids(ops, *existing_index, index),
                    ));
                }
            } else {
                positions.insert(head.index, (head.entry_id.clone(), logical_key, index));
            }
        }
    }
    for successes in token_payload_successes.values() {
        if successes.len() > 1 {
            let mut witnesses = successes
                .values()
                .filter_map(|indices| indices.first())
                .copied()
                .collect::<Vec<_>>();
            witnesses.sort_unstable();
            if let (Some(first), Some(second)) = (witnesses.first(), witnesses.get(1)) {
                return Some((
                    HistoryContradictionKind::TwinCommit,
                    pair_request_ids(ops, *first, *second),
                ));
            }
        }
    }
    None
}

fn pair_request_ids(
    ops: &[ObservedOperation],
    first: usize,
    second: usize,
) -> Vec<RealProcessRequestId> {
    let mut requests = [first, second]
        .iter()
        .filter_map(|index| ops.get(*index))
        .map(|op| op.request_id)
        .collect::<Vec<_>>();
    requests.sort();
    requests.dedup();
    requests
}

fn contradiction_witness(
    ops: &[ObservedOperation],
    kind: HistoryContradictionKind,
    max_nodes: usize,
) -> Vec<RealProcessRequestId> {
    if matches!(
        kind,
        HistoryContradictionKind::TwinCommit | HistoryContradictionKind::RetryDivergence
    ) {
        let mut accepted = ops
            .iter()
            .filter(|op| {
                op.outcome
                    .as_ref()
                    .is_some_and(|outcome| successful_response(outcome.class))
                    && op.mutating()
            })
            .map(|op| op.request_id)
            .collect::<Vec<_>>();
        accepted.sort();
        accepted.dedup();
        if accepted.len() <= 2 {
            return accepted;
        }
    }

    let mut subset = (0..ops.len()).collect::<Vec<_>>();
    let mut index = 0usize;
    while index < subset.len() && subset.len() > 1 {
        let mut trial = subset.clone();
        trial.remove(index);
        let trial_ops = trial
            .iter()
            .filter_map(|position| ops.get(*position).cloned())
            .collect::<Vec<_>>();
        let (outcome, _, _, _) = search_operations(&trial_ops, max_nodes);
        if matches!(outcome, SearchOutcome::Contradiction(_, _)) {
            subset = trial;
        } else {
            index = index.saturating_add(1);
        }
    }
    let mut requests = subset
        .iter()
        .filter_map(|position| ops.get(*position))
        .map(|op| op.request_id)
        .collect::<Vec<_>>();
    requests.sort();
    requests.dedup();
    requests
}

fn check_domain(
    domain: [u8; 16],
    ops: &[ObservedOperation],
    total_events: usize,
    total_operations: usize,
    limits: HistoryCheckerLimits,
) -> (
    Option<DomainLinearization>,
    Option<HistoryContradiction>,
    Option<HistoryInconclusive>,
) {
    let pending = pending_unknowns(ops);
    if ops.len() > limits.max_operations {
        return (
            None,
            None,
            Some(HistoryInconclusive {
                dimension: HistoryInconclusiveDimension::Operations,
                domain: Some(domain),
                detail: "domain operation count exceeds configured bound",
                events_checked: total_events,
                operations_checked: total_operations,
                pending_unknowns: pending,
            }),
        );
    }
    if let Some(detail) = insufficient_evidence(ops) {
        return (
            None,
            None,
            Some(HistoryInconclusive {
                dimension: HistoryInconclusiveDimension::InsufficientEvidence,
                domain: Some(domain),
                detail,
                events_checked: total_events,
                operations_checked: total_operations,
                pending_unknowns: pending,
            }),
        );
    }
    if let Some((kind, operations)) = direct_contradiction(ops) {
        return (
            None,
            Some(HistoryContradiction {
                kind,
                domain,
                operations,
                detail: "minimal direct idempotency/head-position contradiction",
            }),
            None,
        );
    }

    let (outcome, order, refusal, _) = search_operations(ops, limits.max_search_nodes);
    match outcome {
        SearchOutcome::Legal(_) => (
            Some(DomainLinearization {
                domain,
                ordered_requests: order
                    .iter()
                    .filter_map(|index| ops.get(*index))
                    .map(|op| op.request_id)
                    .collect(),
                pending_unknowns: pending,
            }),
            None,
            None,
        ),
        SearchOutcome::Bound => (
            None,
            None,
            Some(HistoryInconclusive {
                dimension: HistoryInconclusiveDimension::SearchNodes,
                domain: Some(domain),
                detail: "serialization search exhausted configured node bound",
                events_checked: total_events,
                operations_checked: total_operations,
                pending_unknowns: pending,
            }),
        ),
        SearchOutcome::Contradiction(_, _) => {
            let kind = refusal.public_kind();
            if !pending.is_empty()
                && matches!(
                    kind,
                    HistoryContradictionKind::MissingCommit
                        | HistoryContradictionKind::LostAcknowledgedPrefix
                        | HistoryContradictionKind::FinalStateMismatch
                )
            {
                return (
                    None,
                    None,
                    Some(HistoryInconclusive {
                        dimension: HistoryInconclusiveDimension::PendingUnknowns,
                        domain: Some(domain),
                        detail: "pending unknown could supply the missing or contradictory effect",
                        events_checked: total_events,
                        operations_checked: total_operations,
                        pending_unknowns: pending,
                    }),
                );
            }
            (
                None,
                Some(HistoryContradiction {
                    kind,
                    domain,
                    operations: contradiction_witness(ops, kind, limits.max_search_nodes),
                    detail: "inclusion-minimized contradiction witness",
                }),
                None,
            )
        }
    }
}

fn extract_operations(
    events: &[RealProcessEvent],
) -> Result<Vec<ObservedOperation>, HistoryCheckerError> {
    let mut operations = Vec::<ObservedOperation>::new();
    let mut open = BTreeMap::<RealProcessRequestId, usize>::new();
    for (position, event) in events.iter().enumerate() {
        match &event.kind {
            RealProcessEventKind::Invocation {
                request_id,
                operation,
                request_digest,
                ..
            } => {
                if open.insert(*request_id, operations.len()).is_some() {
                    return Err(HistoryCheckerError::new(
                        HistoryCheckerErrorKind::MalformedInput,
                        "request_id",
                        position,
                    ));
                }
                operations.push(ObservedOperation {
                    request_id: *request_id,
                    domain: event.domain,
                    start_sequence: event.sequence,
                    end_sequence: None,
                    operation: ObservedOperationKind::Invocation(operation.clone()),
                    outcome: None,
                    request_digest: Some(request_digest.clone()),
                    event_position: position,
                });
            }
            RealProcessEventKind::Response {
                request_id,
                outcome,
                ..
            } => {
                let Some(index) = open.remove(request_id) else {
                    return Err(HistoryCheckerError::new(
                        HistoryCheckerErrorKind::MalformedInput,
                        "request_id",
                        position,
                    ));
                };
                let Some(op) = operations.get_mut(index) else {
                    return Err(HistoryCheckerError::new(
                        HistoryCheckerErrorKind::MalformedInput,
                        "operation",
                        position,
                    ));
                };
                op.end_sequence = Some(event.sequence);
                op.outcome = Some(outcome.clone());
            }
            RealProcessEventKind::Restart { .. } => {}
            RealProcessEventKind::PostRecoveryRead {
                request_id,
                kind,
                outcome,
                ..
            } => {
                operations.push(ObservedOperation {
                    request_id: *request_id,
                    domain: event.domain,
                    start_sequence: event.sequence,
                    end_sequence: Some(event.sequence),
                    operation: ObservedOperationKind::PostRecoveryRead(*kind),
                    outcome: Some(outcome.clone()),
                    request_digest: None,
                    event_position: position,
                });
            }
        }
    }
    Ok(operations)
}

/// Checks one checked canonical task-6.1 record.
///
/// This is the preferred evidence entry point. Only a record sealed
/// [`crate::real_process_recorder::RealProcessCompletion::Complete`] can produce `Legal`;
/// unsealed or bounded captures return `INCONCLUSIVE` even when every observed
/// operation happens to serialize.
pub fn check_real_process_record(
    record: &RealProcessHistory,
    limits: HistoryCheckerLimits,
) -> Result<HistoryCheckOutcome, HistoryCheckerError> {
    if record.completion != Some(crate::real_process_recorder::RealProcessCompletion::Complete) {
        return Ok(HistoryCheckOutcome::Inconclusive(HistoryInconclusive {
            dimension: HistoryInconclusiveDimension::CaptureIncomplete,
            domain: None,
            detail: "canonical capture is unsealed, incomplete, or bounded",
            events_checked: record.events.len(),
            operations_checked: record
                .events
                .iter()
                .filter(|event| !matches!(event.kind, RealProcessEventKind::Restart { .. }))
                .count(),
            pending_unknowns: Vec::new(),
        }));
    }
    check_real_process_history(&record.events, limits)
}

/// Checks one canonical task-6.1 event history.
///
/// This low-level entry point assumes the caller has separately established
/// that the event slice came from a complete canonical capture. Prefer
/// [`check_real_process_record`] for evidence qualification. Restart events
/// partition evidence for the adapter but are not themselves state transitions
/// in the black-box sequential model.
pub fn check_real_process_history(
    events: &[RealProcessEvent],
    limits: HistoryCheckerLimits,
) -> Result<HistoryCheckOutcome, HistoryCheckerError> {
    if limits.max_operations == 0 || limits.max_search_nodes == 0 {
        return Err(HistoryCheckerError::new(
            HistoryCheckerErrorKind::BoundExceeded,
            "limits",
            0,
        ));
    }
    let operations = extract_operations(events)?;
    let mut by_domain = BTreeMap::<[u8; 16], Vec<ObservedOperation>>::new();
    for operation in operations.iter().cloned() {
        by_domain
            .entry(operation.domain)
            .or_default()
            .push(operation);
    }

    let all_pending = pending_unknowns(&operations);
    let mut domains = Vec::new();
    let mut first_contradiction = None;
    let mut first_inconclusive = None;
    for (domain, domain_ops) in by_domain {
        let (legal, contradiction, inconclusive) =
            check_domain(domain, &domain_ops, events.len(), operations.len(), limits);
        if let Some(legal) = legal {
            domains.push(legal);
        }
        if first_contradiction.is_none() {
            first_contradiction = contradiction;
        }
        if first_inconclusive.is_none() {
            first_inconclusive = inconclusive;
        }
    }

    if let Some(contradiction) = first_contradiction {
        return Ok(HistoryCheckOutcome::Contradiction(contradiction));
    }
    if let Some(inconclusive) = first_inconclusive {
        return Ok(HistoryCheckOutcome::Inconclusive(inconclusive));
    }
    Ok(HistoryCheckOutcome::Legal(HistoryLinearization {
        schema: HISTORY_CHECKER_SCHEMA,
        domains,
        events_checked: events.len(),
        operations_checked: operations.len(),
    }))
    .map(|outcome| {
        if matches!(outcome, HistoryCheckOutcome::Legal(_)) && operations.is_empty() {
            HistoryCheckOutcome::Inconclusive(HistoryInconclusive {
                dimension: HistoryInconclusiveDimension::InsufficientEvidence,
                domain: None,
                detail: "history contains no operations",
                events_checked: events.len(),
                operations_checked: 0,
                pending_unknowns: all_pending,
            })
        } else {
            outcome
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::real_process_recorder::{RealProcessIdentity, RealProcessRole, ResponseObservation};
    use pqvcs_server_foundation::rec_codec::HashAlg;
    use pqvcs_server_hosted_types::prepare::IfMatch;

    fn token(value: u64) -> RequestToken {
        RequestToken::from_u64(value)
    }

    fn head(index: u64, fill: u8) -> HeadPosition {
        HeadPosition {
            index,
            entry_id: vec![fill; HashAlg::Sha384.width()],
        }
    }

    fn actor() -> RealProcessIdentity {
        RealProcessIdentity::new(RealProcessRole::Client, [9; 16])
    }

    fn invocation_event(
        sequence: u64,
        request: u64,
        token_value: u64,
        payload_fill: u8,
        conditional: Option<HeadPosition>,
    ) -> RealProcessEvent {
        RealProcessEvent {
            sequence,
            monotonic_ns: sequence,
            actor: actor(),
            domain: [7; 16],
            kind: RealProcessEventKind::Invocation {
                request_id: RealProcessRequestId::from_u64(request),
                operation: InvocationOperation::land_submit(
                    token(token_value),
                    conditional.map(|expected_head| IfMatch {
                        expected_head,
                        deny_generation: 0,
                        policy_generation: 0,
                    }),
                ),
                request_digest: TypedId::sha384_filled(payload_fill),
                request_bytes: vec![payload_fill, 1],
                client_pin: None,
            },
        }
    }

    fn response_event(
        sequence: u64,
        request: u64,
        head_position: HeadPosition,
        receipt_fill: u8,
    ) -> RealProcessEvent {
        let mut outcome = ResponseObservation::accepted(200);
        outcome.head = Some(head_position);
        outcome.receipt = Some(TypedId::sha384_filled(receipt_fill));
        RealProcessEvent {
            sequence,
            monotonic_ns: sequence,
            actor: actor(),
            domain: [7; 16],
            kind: RealProcessEventKind::Response {
                request_id: RealProcessRequestId::from_u64(request),
                outcome,
                response_digest: TypedId::sha384_filled(receipt_fill),
                response_bytes: vec![receipt_fill, 2],
                client_pin: None,
            },
        }
    }

    fn limits() -> HistoryCheckerLimits {
        HistoryCheckerLimits::interface_default()
    }

    #[test]
    fn exact_retry_linearizes_as_one_effect() {
        let first_head = head(1, 0x31);
        let events = vec![
            invocation_event(1, 1, 50, 0x41, None),
            response_event(2, 1, first_head.clone(), 0x51),
            invocation_event(3, 2, 50, 0x41, None),
            response_event(4, 2, first_head, 0x51),
        ];
        let outcome = check_real_process_history(&events, limits()).expect("valid input");
        let HistoryCheckOutcome::Legal(report) = outcome else {
            panic!("expected legal serialization: {outcome:?}");
        };
        assert_eq!(report.schema, HISTORY_CHECKER_SCHEMA);
        assert_eq!(report.operations_checked, 2);
    }

    #[test]
    fn divergent_exact_retry_is_twin_commit_or_retry_divergence() {
        let events = vec![
            invocation_event(1, 1, 50, 0x41, None),
            response_event(2, 1, head(1, 0x31), 0x51),
            invocation_event(3, 2, 50, 0x41, None),
            response_event(4, 2, head(2, 0x32), 0x52),
        ];
        let outcome = check_real_process_history(&events, limits()).expect("valid input");
        assert!(matches!(
            outcome,
            HistoryCheckOutcome::Contradiction(HistoryContradiction {
                kind: HistoryContradictionKind::RetryDivergence
                    | HistoryContradictionKind::TwinCommit,
                ..
            })
        ));
    }

    #[test]
    fn conflicting_payload_successes_under_one_token_are_twin_commit() {
        let events = vec![
            invocation_event(1, 1, 50, 0x41, None),
            response_event(2, 1, head(1, 0x31), 0x51),
            invocation_event(3, 2, 50, 0x42, None),
            response_event(4, 2, head(2, 0x32), 0x52),
        ];
        let outcome = check_real_process_history(&events, limits()).expect("valid input");
        let HistoryCheckOutcome::Contradiction(contradiction) = outcome else {
            panic!("expected conflicting-token twin commit: {outcome:?}");
        };
        assert_eq!(contradiction.kind, HistoryContradictionKind::TwinCommit);
        assert_eq!(contradiction.operations.len(), 2);
    }

    #[test]
    fn operation_bound_is_inconclusive_not_pass() {
        let events = vec![
            invocation_event(1, 1, 50, 0x41, None),
            response_event(2, 1, head(1, 0x31), 0x51),
            invocation_event(3, 2, 51, 0x42, None),
            response_event(4, 2, head(2, 0x32), 0x52),
        ];
        let outcome = check_real_process_history(
            &events,
            HistoryCheckerLimits {
                max_operations: 0,
                max_search_nodes: 1,
            },
        );
        assert_eq!(
            outcome.expect_err("zero operation bound").kind,
            HistoryCheckerErrorKind::BoundExceeded
        );
        let outcome = check_real_process_history(
            &events,
            HistoryCheckerLimits {
                max_operations: 1,
                max_search_nodes: 16,
            },
        )
        .expect("valid input");
        assert!(matches!(
            outcome,
            HistoryCheckOutcome::Inconclusive(HistoryInconclusive {
                dimension: HistoryInconclusiveDimension::Operations,
                ..
            })
        ));
    }

    #[test]
    fn rollback_after_acknowledgement_has_no_legal_serialization() {
        let mut final_outcome = ResponseObservation::accepted(200);
        final_outcome.head = Some(HeadPosition::genesis());
        let final_read = RealProcessEvent {
            sequence: 5,
            monotonic_ns: 5,
            actor: actor(),
            domain: [7; 16],
            kind: RealProcessEventKind::PostRecoveryRead {
                request_id: RealProcessRequestId::from_u64(9),
                after_restart: 1,
                kind: PostRecoveryReadKind::FinalState,
                outcome: final_outcome,
                read_digest: TypedId::sha384_filled(0x99),
                read_bytes: vec![0x99],
                client_pin: None,
            },
        };
        let restart = RealProcessEvent {
            sequence: 4,
            monotonic_ns: 4,
            actor: actor(),
            domain: [7; 16],
            kind: RealProcessEventKind::Restart {
                restart_ordinal: 1,
                cause: crate::real_process_recorder::RestartCause::ProcessKill,
                boundary_label: b"test".to_vec(),
            },
        };
        let events = vec![
            invocation_event(1, 1, 50, 0x41, None),
            response_event(2, 1, head(1, 0x31), 0x51),
            restart,
            final_read,
        ];
        let outcome = check_real_process_history(&events, limits()).expect("valid input");
        let HistoryCheckOutcome::Contradiction(contradiction) = outcome else {
            panic!("expected contradiction: {outcome:?}");
        };
        assert_eq!(
            contradiction.kind,
            HistoryContradictionKind::FinalStateMismatch
        );
        assert!(!contradiction.operations.is_empty());
    }

    #[test]
    fn unresolved_pending_unknown_is_reported_not_failed() {
        let events = vec![invocation_event(1, 1, 50, 0x41, None)];
        let outcome = check_real_process_history(&events, limits()).expect("valid input");
        let HistoryCheckOutcome::Legal(report) = outcome else {
            panic!("pending unknown must not itself fail: {outcome:?}");
        };
        assert_eq!(report.domains[0].pending_unknowns.len(), 1);
    }

    #[test]
    fn malformed_response_pairing_is_input_error() {
        let response = response_event(1, 99, head(1, 0x31), 0x51);
        let error =
            check_real_process_history(&[response], limits()).expect_err("unpaired response");
        assert_eq!(error.kind, HistoryCheckerErrorKind::MalformedInput);
        assert_eq!(error.field, "request_id");
    }
}
