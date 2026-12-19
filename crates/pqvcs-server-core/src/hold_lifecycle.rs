//! Sans-I/O hold lifecycle transitions (task 2.11).
//!
//! A hold is journal-derived state for one immutable subject and generation.
//! This reducer never treats a receipt as intrinsically authoritative: the
//! server-generated [`HoldSubject`] and [`PolicyReceipt`] shapes are checked,
//! votes must name the exact subject ID and open generation, and affirmative
//! human authority is re-evaluated through [`evaluate_human_decisions`] at the
//! exact pre-state supplied by the caller.
//!
//! There is deliberately no accept effect in this module. Successful release
//! produces [`TransitionEffect::ReenterPrepare`] for a full fresh recheck. A
//! result-1 receipt is always [`HoldError::DirectAcceptance`]. Expiry produces
//! the terminal expired receipt and can never become acceptance. A safety
//! denial (`hard deny` at re-evaluation) is terminal and cannot be vetoed or
//! released by accumulated approvals.

use std::collections::BTreeMap;
use std::fmt;

use crate::approval_basis::{
    ApprovalAssurance, AssuranceEvidence, AssuranceLevel, AssuranceSatisfaction,
};
use crate::hard_authorization::{
    evaluate_human_decision_basis, AcceptanceWindow, AuthorizationError, DecisionEvaluationInput,
    DecisionPurpose, DecisionRequirement, DecisionWitness, HoldRequirement, Involvement,
    PolicyScope,
};
use crate::hold_approval::{HoldApproval, Vote};
use crate::hold_subject::HoldSubject;
use crate::identity_replay::Prestate;
use crate::policy::Policy;
use crate::policy_receipt::{DecisionTuple, PolicyReceipt, Provenance};
use crate::rec_codec::TypedId;

/// Terminal outcome of one hold generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TerminalOutcome {
    /// All required release authority was established; re-enter preparation.
    Eligible,
    /// A current veto vote cancelled the hold.
    Vetoed,
    /// The hold deadline passed before release.
    Expired,
    /// The candidate changed, so this immutable subject/generation ended.
    Superseded,
    /// The proposer cancelled the uncommitted request.
    Canceled,
    /// A hard-deny safety stop was established; no vote can release it.
    SafetyDenied,
}

impl TerminalOutcome {
    /// `policyreceipt/v1` result discriminant.
    pub const fn result(self) -> u64 {
        match self {
            Self::Eligible => 3,
            Self::Vetoed | Self::SafetyDenied => 4,
            Self::Expired => 5,
            Self::Superseded => 6,
            Self::Canceled => 7,
        }
    }

    fn reason(self, subject_reason: u64) -> u64 {
        match self {
            Self::Eligible => 0,
            Self::Vetoed => 9,
            Self::Expired => 11,
            Self::Superseded => 8,
            Self::Canceled => 10,
            Self::SafetyDenied => subject_reason,
        }
    }
}

/// What a terminal hold transition does to the attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransitionEffect {
    /// Queue the exact unchanged subject for a complete fresh preparation and
    /// re-evaluation. This is not acceptance and moves no main head.
    ReenterPrepare,
    /// Reject the attempt for this generation.
    Reject,
}

impl TransitionEffect {
    const fn of(outcome: TerminalOutcome) -> Self {
        match outcome {
            TerminalOutcome::Eligible => Self::ReenterPrepare,
            TerminalOutcome::Vetoed
            | TerminalOutcome::Expired
            | TerminalOutcome::Superseded
            | TerminalOutcome::Canceled
            | TerminalOutcome::SafetyDenied => Self::Reject,
        }
    }
}

/// Exact lifecycle refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldError {
    /// A client supplied the server-generated subject or receipt.
    ClientSupplied,
    /// The open inputs do not form one exact subject/digest/requirement binding.
    InvalidOpenBinding,
    /// A vote or receipt names another subject, context, candidate or policy.
    SubjectMismatch,
    /// A vote or receipt names another generation.
    StaleGeneration,
    /// Withdraw was offered without an existing current vote by that account.
    NoExistingVote,
    /// The voter is the proposer, the subject account or a relevant delegator.
    IneligibleVoter,
    /// A different terminal transition already exists for this generation.
    TerminalAlready {
        /// Outcome already installed.
        existing: TerminalOutcome,
        /// Outcome now requested.
        requested: TerminalOutcome,
    },
    /// A hold lifecycle receipt attempted result 1 (allow). Held subjects must
    /// re-enter prepare and can never directly accept.
    DirectAcceptance,
    /// The release interval overlaps the deadline, so expiry is indeterminate.
    TimeIndeterminate,
    /// The deadline has not yet been reached.
    NotExpired,
    /// No current veto exists to journal as a veto outcome.
    NoVeto,
    /// The cancelling account is not the proposer.
    NotCanceller,
    /// The candidate did not change, so supersession is false.
    NotSuperseded,
    /// A witness does not match the exact current approve vote it claims.
    VoteWitnessMismatch,
    /// Signed human authority failed at the exact replayed pre-state.
    Authorization(AuthorizationError),
    /// The assurance floor of a stronger protected policy is unmet. The hold
    /// remains pending; expiry, not downgrade or solo override, ends it.
    InsufficientAssurance {
        /// Assurance required by signed policy.
        required: AssuranceLevel,
        /// Strongest lower assurance established by the valid approval quorum.
        established: ApprovalAssurance,
        /// Distinct counted accounts below the required assurance level.
        accounts_below_required: Vec<[u8; 16]>,
    },
    /// A policy receipt is malformed for the lifecycle transition it claims.
    InvalidReceipt,
}

impl HoldError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ClientSupplied => "ERR_HOLD_CLIENT_SUPPLIED",
            Self::InvalidOpenBinding => "ERR_HOLD_INVALID_OPEN_BINDING",
            Self::SubjectMismatch => "ERR_HOLD_SUBJECT_MISMATCH",
            Self::StaleGeneration => "ERR_HOLD_STALE_GENERATION",
            Self::NoExistingVote => "ERR_HOLD_NO_EXISTING_VOTE",
            Self::IneligibleVoter => "ERR_HOLD_INELIGIBLE_VOTER",
            Self::TerminalAlready { .. } => "ERR_HOLD_TERMINAL_ALREADY",
            Self::DirectAcceptance => "ERR_HOLD_DIRECT_ACCEPTANCE",
            Self::TimeIndeterminate => "ERR_HOLD_TIME_INDETERMINATE",
            Self::NotExpired => "ERR_HOLD_NOT_EXPIRED",
            Self::NoVeto => "ERR_HOLD_NO_VETO",
            Self::NotCanceller => "ERR_HOLD_NOT_CANCELLER",
            Self::NotSuperseded => "ERR_HOLD_NOT_SUPERSEDED",
            Self::VoteWitnessMismatch => "ERR_HOLD_VOTE_WITNESS_MISMATCH",
            Self::Authorization(_) => "ERR_HOLD_AUTHORIZATION",
            Self::InsufficientAssurance { .. } => "ERR_HOLD_INSUFFICIENT_ASSURANCE",
            Self::InvalidReceipt => "ERR_HOLD_INVALID_RECEIPT",
        }
    }
}

impl fmt::Display for HoldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TerminalAlready {
                existing,
                requested,
            } => write!(
                f,
                "{} existing {existing:?} requested {requested:?}",
                self.code()
            ),
            Self::Authorization(error) => write!(f, "{} {error}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for HoldError {}

/// Inputs needed to open one journal-derived hold generation.
#[derive(Debug, Clone)]
pub struct OpenHoldInput {
    /// Server-generated hold subject.
    pub subject: HoldSubject,
    /// Typed ID of the exact encoded subject payload, supplied by the caller's
    /// pinned hash implementation.
    pub subject_id: TypedId,
    /// Raw native digest of the exact encoded subject payload.
    pub subject_digest: Vec<u8>,
    /// Conjunctive requirements produced by hard authorization.
    pub requirements: Vec<HoldRequirement>,
    /// Accounts excluded by involvement: proposer, subject author and every
    /// relevant delegator.
    pub excluded_voters: Vec<[u8; 16]>,
    /// Account allowed to cancel its own uncommitted request.
    pub proposer_account: [u8; 16],
    /// Who supplied the subject bytes.
    pub provenance: Provenance,
}

/// A successfully opened hold plus its generated opening receipt.
#[derive(Debug, Clone)]
pub struct OpenedHold {
    /// Open lifecycle state.
    pub lifecycle: HoldLifecycle,
    /// Generated result-2 receipt for the durable hold opening.
    pub opening_receipt: PolicyReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VoteRecord {
    vote: Vote,
    vote_id: TypedId,
}

/// A receipt-bearing terminal transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalRecord {
    /// Installed outcome.
    pub outcome: TerminalOutcome,
    /// Exact generated policy receipt for the transition.
    pub receipt: PolicyReceipt,
    /// Evidence-bound assurance reported for an affirmative release, when one
    /// was evaluated. This metadata is orthogonal to the receipt result.
    pub approval_assurance: Option<ApprovalAssurance>,
}

/// Output of one terminal transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldTransition {
    /// Outcome installed or exactly redelivered.
    pub outcome: TerminalOutcome,
    /// Generated receipt to journal or return on duplicate lookup.
    pub receipt: PolicyReceipt,
    /// Attempt effect. This type intentionally has no accept variant.
    pub effect: TransitionEffect,
    /// Evidence-bound assurance reported for an affirmative release. It is
    /// absent for veto, expiry, supersession, cancellation and safety denial.
    pub approval_assurance: Option<ApprovalAssurance>,
    /// Whether this was byte-identical redelivery of an already installed outcome.
    pub duplicate: bool,
}

/// Signature-verified witness for one exact current approve vote.
///
/// Signature verification itself remains outside this sans-I/O reducer. The
/// witness must already have been bound to the exact payload whose typed ID is
/// `vote_id`; this reducer checks that the vote is current, approves the exact
/// subject and names the same account before counting it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseVoteWitness {
    /// Typed ID of the exact current `holdapproval/v1` payload.
    pub vote_id: TypedId,
    /// Hard-authorization witness for that exact payload.
    pub witness: DecisionWitness,
}

/// Inputs for evaluating release at the exact final decision pre-state.
#[derive(Debug, Clone)]
pub struct ReleaseContext<'a> {
    /// Exact replayed journal/roster pre-state.
    pub prestate: &'a Prestate,
    /// Exact signed prior policy preimage.
    pub policy: &'a Policy,
    /// Expected policy scope/epoch.
    pub scope: PolicyScope,
    /// Involvement exclusions.
    pub involvement: Involvement,
    /// Final acceptance interval.
    pub window: AcceptanceWindow,
    /// Candidate being re-evaluated.
    pub candidate: TypedId,
    /// Signature-verified witnesses for current approve votes.
    pub witnesses: &'a [ReleaseVoteWitness],
    /// Exact authenticated assurance-evidence closure for those decisions.
    /// No entry is needed for ordinary cooperative device signatures.
    pub assurance_evidence: &'a [AssuranceEvidence],
    /// Whether the fresh hard-authorization re-evaluation found a hard deny.
    /// A hard deny is a non-vetoable safety stop.
    pub safety_denied: bool,
}

/// Classification of a lifecycle receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReceiptClass {
    /// Result-2 opening receipt; non-terminal.
    Opening,
    /// Terminal transition receipt.
    Terminal(TerminalOutcome),
}

/// Lifecycle state for one hold generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldLifecycle {
    subject: HoldSubject,
    subject_id: TypedId,
    subject_digest: Vec<u8>,
    requirements: Vec<HoldRequirement>,
    excluded_voters: Vec<[u8; 16]>,
    proposer_account: [u8; 16],
    votes: BTreeMap<[u8; 16], VoteRecord>,
    terminal: Option<TerminalRecord>,
}

fn weaker_assurance(left: ApprovalAssurance, right: ApprovalAssurance) -> ApprovalAssurance {
    if left.positive_rank().unwrap_or(0) <= right.positive_rank().unwrap_or(0) {
        left
    } else {
        right
    }
}

fn trigger_reason(trigger: crate::hard_authorization::HoldTrigger) -> u64 {
    use crate::hard_authorization::HoldTrigger;
    match trigger {
        HoldTrigger::MassDelete => 1,
        HoldTrigger::ProtectedPath => 2,
        HoldTrigger::CiPath => 3,
        HoldTrigger::Rewrite => 4,
        HoldTrigger::Secret => 5,
        HoldTrigger::MissingEvidence => 7,
    }
}

fn valid_id(id: &TypedId) -> bool {
    id.digest.len() == id.alg.width()
}

impl HoldLifecycle {
    /// Opens a hold after validating the server-generated exact subject binding.
    pub fn open(input: OpenHoldInput) -> Result<OpenedHold, HoldError> {
        if input.subject.admit(input.provenance).is_err() {
            return Err(HoldError::ClientSupplied);
        }
        let valid_open = input.subject.generation != 0
            && valid_id(&input.subject_id)
            && input.subject_id.digest == input.subject_digest
            && !input.requirements.is_empty();
        if !valid_open {
            return Err(HoldError::InvalidOpenBinding);
        }
        let mut lowest_reason: Option<u64> = None;
        for requirement in &input.requirements {
            let reason = trigger_reason(requirement.trigger);
            lowest_reason = Some(lowest_reason.map_or(reason, |old| old.min(reason)));
        }
        if lowest_reason != Some(input.subject.reason) {
            return Err(HoldError::InvalidOpenBinding);
        }

        let lifecycle = Self {
            subject: input.subject,
            subject_id: input.subject_id,
            subject_digest: input.subject_digest,
            requirements: input.requirements,
            excluded_voters: input.excluded_voters,
            proposer_account: input.proposer_account,
            votes: BTreeMap::new(),
            terminal: None,
        };
        let opening_receipt = lifecycle.receipt(2, lifecycle.subject.reason, Vec::new());
        Ok(OpenedHold {
            lifecycle,
            opening_receipt,
        })
    }

    /// The exact subject payload ID votes must name.
    pub const fn subject_id(&self) -> &TypedId {
        &self.subject_id
    }

    /// The open generation.
    pub const fn generation(&self) -> u64 {
        self.subject.generation
    }

    /// The installed terminal record, if this generation is closed.
    pub const fn terminal(&self) -> Option<&TerminalRecord> {
        self.terminal.as_ref()
    }

    /// Applies one already signature-admitted vote projection.
    ///
    /// Only the latest vote per account is retained. Votes are evidence for a
    /// later decision cut; they do not mutate main and do not release the hold.
    pub fn apply_vote(
        &mut self,
        approval: &HoldApproval,
        vote_id: TypedId,
    ) -> Result<(), HoldError> {
        if let Some(record) = &self.terminal {
            return Err(HoldError::TerminalAlready {
                existing: record.outcome,
                requested: TerminalOutcome::Vetoed,
            });
        }
        if approval.subject != self.subject_id || !valid_id(&vote_id) {
            return Err(HoldError::SubjectMismatch);
        }
        if approval.generation != self.subject.generation {
            return Err(HoldError::StaleGeneration);
        }
        if approval.ctx != self.subject.ctx {
            return Err(HoldError::SubjectMismatch);
        }
        approval
            .check_eligible(&self.excluded_voters)
            .map_err(|_| HoldError::IneligibleVoter)?;
        match approval.vote {
            Vote::Approve | Vote::Veto => {
                self.votes.insert(
                    approval.account,
                    VoteRecord {
                        vote: approval.vote,
                        vote_id,
                    },
                );
            }
            Vote::Withdraw => {
                let existing = self
                    .votes
                    .get(&approval.account)
                    .ok_or(HoldError::NoExistingVote)?;
                if existing.vote != Vote::Approve {
                    return Err(HoldError::NoExistingVote);
                }
                self.votes.remove(&approval.account);
            }
        }
        Ok(())
    }

    /// Installs the veto outcome when a current veto exists at the decision cut.
    pub fn decide_veto(&mut self) -> Result<HoldTransition, HoldError> {
        if !self.votes.values().any(|record| record.vote == Vote::Veto) {
            return Err(HoldError::NoVeto);
        }
        let used = self.vote_ids_for(Vote::Veto);
        self.finish(TerminalOutcome::Vetoed, used)
    }

    /// Expires the hold if the complete decision interval is at or after the
    /// deadline. An overlap is indeterminate and causes no mutation.
    pub fn expire(&mut self, window: AcceptanceWindow) -> Result<HoldTransition, HoldError> {
        if let Some(record) = &self.terminal {
            return self.repeat_or_conflict(record.clone(), TerminalOutcome::Expired);
        }
        if window.lower_ms > window.upper_ms {
            return Err(HoldError::TimeIndeterminate);
        }
        if window.lower_ms < self.subject.deadline_ms {
            if window.upper_ms >= self.subject.deadline_ms {
                return Err(HoldError::TimeIndeterminate);
            }
            return Err(HoldError::NotExpired);
        }
        self.finish(TerminalOutcome::Expired, Vec::new())
    }

    /// Cancels the proposer's own uncommitted request.
    pub fn cancel(&mut self, account: [u8; 16]) -> Result<HoldTransition, HoldError> {
        if account != self.proposer_account {
            return Err(HoldError::NotCanceller);
        }
        self.finish(TerminalOutcome::Canceled, Vec::new())
    }

    /// Supersedes this immutable subject when the candidate changed. Votes are
    /// deliberately not carried into any replacement subject or generation.
    pub fn supersede(&mut self, candidate: &TypedId) -> Result<HoldTransition, HoldError> {
        if *candidate == self.subject.candidate {
            return Err(HoldError::NotSuperseded);
        }
        self.finish(TerminalOutcome::Superseded, Vec::new())
    }

    /// Evaluates release authority and, only on success, queues the exact
    /// unchanged subject for a full fresh preparation. This method cannot emit
    /// acceptance: its successful effect is always [`TransitionEffect::ReenterPrepare`].
    pub fn release(&mut self, input: ReleaseContext<'_>) -> Result<HoldTransition, HoldError> {
        if let Some(record) = &self.terminal {
            return self.repeat_or_conflict(record.clone(), TerminalOutcome::Eligible);
        }
        self.subject
            .check_current(&input.candidate, self.subject.generation)
            .map_err(|_| HoldError::SubjectMismatch)?;
        if input.safety_denied {
            return self.finish(TerminalOutcome::SafetyDenied, Vec::new());
        }
        if input.window.lower_ms > input.window.upper_ms {
            return Err(HoldError::TimeIndeterminate);
        }
        if input.window.lower_ms >= self.subject.deadline_ms {
            return self.finish(TerminalOutcome::Expired, Vec::new());
        }
        if input.window.upper_ms >= self.subject.deadline_ms {
            return Err(HoldError::TimeIndeterminate);
        }
        if self.votes.values().any(|record| record.vote == Vote::Veto) {
            let used = self.vote_ids_for(Vote::Veto);
            return self.finish(TerminalOutcome::Vetoed, used);
        }

        let mut witnesses_by_id = BTreeMap::new();
        for release_witness in input.witnesses {
            if witnesses_by_id
                .insert(
                    release_witness.vote_id.clone(),
                    release_witness.witness.clone(),
                )
                .is_some()
            {
                return Err(HoldError::VoteWitnessMismatch);
            }
        }
        let mut decisions = Vec::new();
        let mut used_votes = Vec::new();
        for (account, record) in &self.votes {
            if record.vote != Vote::Approve {
                continue;
            }
            let Some(witness) = witnesses_by_id.get(&record.vote_id) else {
                return Err(HoldError::VoteWitnessMismatch);
            };
            if witness.account != *account {
                return Err(HoldError::VoteWitnessMismatch);
            }
            decisions.push(witness.clone());
            used_votes.push(record.vote_id.clone());
        }
        if decisions.is_empty() {
            return Err(HoldError::VoteWitnessMismatch);
        }

        let mut release_assurance = None;
        for requirement in &self.requirements {
            let decision_requirement = DecisionRequirement {
                threshold: requirement.threshold,
                eligible: requirement.eligible.clone(),
                assurance: requirement.assurance,
                purpose: DecisionPurpose::Hold,
            };
            let evaluation = evaluate_human_decision_basis(DecisionEvaluationInput {
                prestate: input.prestate,
                policy: input.policy,
                scope: input.scope,
                requirement: &decision_requirement,
                involvement: input.involvement,
                window: input.window,
                subject_id: self.subject_id.clone(),
                decisions: &decisions,
                assurance_evidence: input.assurance_evidence,
            })
            .map_err(HoldError::Authorization)?;
            if let AssuranceSatisfaction::MissingEvidence {
                required,
                established,
                accounts_below_required,
            } = evaluation.basis.satisfaction
            {
                return Err(HoldError::InsufficientAssurance {
                    required,
                    established,
                    accounts_below_required,
                });
            }
            release_assurance = Some(match release_assurance {
                Some(current) => weaker_assurance(current, evaluation.outcome.approval_assurance),
                None => evaluation.outcome.approval_assurance,
            });
        }
        used_votes.sort();
        self.finish_with_assurance(TerminalOutcome::Eligible, used_votes, release_assurance)
    }

    /// Verifies the lifecycle shape of a generated receipt for this subject.
    ///
    /// This is binding validation, not a substitute for event/package proof.
    /// Result 1 is always refused, result 2 is the opening shape, and terminal
    /// results must use their exact outcome/reason pair. If this generation is
    /// already terminal, terminal receipts must byte-for-byte equal the installed
    /// deterministic receipt.
    pub fn verify_receipt(&self, receipt: &PolicyReceipt) -> Result<ReceiptClass, HoldError> {
        if receipt.ctx != self.subject.ctx
            || receipt.request != self.subject.request
            || receipt.candidate != self.subject.candidate
            || receipt.policy != self.subject.policy
        {
            return Err(HoldError::SubjectMismatch);
        }
        if receipt.decision.generation != self.subject.generation {
            return Err(HoldError::StaleGeneration);
        }
        if receipt.decision.hold_subject != self.subject_digest {
            return Err(HoldError::SubjectMismatch);
        }
        if receipt.decision.result == 1 {
            return Err(HoldError::DirectAcceptance);
        }
        let outcome = match receipt.decision.result {
            2 if receipt.decision.reason == self.subject.reason
                && receipt.decision.used_votes.is_empty() =>
            {
                return Ok(ReceiptClass::Opening);
            }
            3 if receipt.decision.reason == 0 => TerminalOutcome::Eligible,
            4 if receipt.decision.reason == 9 => TerminalOutcome::Vetoed,
            4 if receipt.decision.reason == self.subject.reason => TerminalOutcome::SafetyDenied,
            5 if receipt.decision.reason == 11 => TerminalOutcome::Expired,
            6 if receipt.decision.reason == 8 => TerminalOutcome::Superseded,
            7 if receipt.decision.reason == 10 => TerminalOutcome::Canceled,
            _ => return Err(HoldError::InvalidReceipt),
        };
        if let Some(record) = &self.terminal {
            if record.receipt != *receipt || record.outcome != outcome {
                return Err(HoldError::InvalidReceipt);
            }
        }
        Ok(ReceiptClass::Terminal(outcome))
    }

    fn repeat_or_conflict(
        &self,
        record: TerminalRecord,
        requested: TerminalOutcome,
    ) -> Result<HoldTransition, HoldError> {
        if record.outcome == requested {
            Ok(HoldTransition {
                outcome: record.outcome,
                receipt: record.receipt,
                effect: TransitionEffect::of(record.outcome),
                approval_assurance: record.approval_assurance,
                duplicate: true,
            })
        } else {
            Err(HoldError::TerminalAlready {
                existing: record.outcome,
                requested,
            })
        }
    }

    fn finish(
        &mut self,
        outcome: TerminalOutcome,
        used_votes: Vec<TypedId>,
    ) -> Result<HoldTransition, HoldError> {
        self.finish_with_assurance(outcome, used_votes, None)
    }

    fn finish_with_assurance(
        &mut self,
        outcome: TerminalOutcome,
        used_votes: Vec<TypedId>,
        approval_assurance: Option<ApprovalAssurance>,
    ) -> Result<HoldTransition, HoldError> {
        if let Some(record) = &self.terminal {
            return self.repeat_or_conflict(record.clone(), outcome);
        }
        let receipt = self.receipt(
            outcome.result(),
            outcome.reason(self.subject.reason),
            used_votes,
        );
        let record = TerminalRecord {
            outcome,
            receipt: receipt.clone(),
            approval_assurance,
        };
        self.terminal = Some(record);
        Ok(HoldTransition {
            outcome,
            receipt,
            effect: TransitionEffect::of(outcome),
            approval_assurance,
            duplicate: false,
        })
    }

    fn receipt(&self, result: u64, reason: u64, used_votes: Vec<TypedId>) -> PolicyReceipt {
        PolicyReceipt {
            ctx: self.subject.ctx.clone(),
            request: self.subject.request,
            candidate: self.subject.candidate.clone(),
            policy: self.subject.policy.clone(),
            decision: DecisionTuple {
                result,
                reason,
                generation: self.subject.generation,
                hold_subject: self.subject_digest.clone(),
                used_votes,
            },
        }
    }

    fn vote_ids_for(&self, vote: Vote) -> Vec<TypedId> {
        let mut out: Vec<TypedId> = self
            .votes
            .values()
            .filter(|record| record.vote == vote)
            .map(|record| record.vote_id.clone())
            .collect();
        out.sort();
        out
    }
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-C03/AT-14/AT-15/AT-A-HUM: hold lifecycle
    use super::*;
    use crate::config::Profile;
    use crate::endorsement::Role;
    use crate::governance_test_fixtures::{
        account, key, prestate, voter, DOMAIN, JLOG, PROPOSER, REPO, SERVICE, VOTER1, VOTER2,
    };
    use crate::hard_authorization::{AssuranceLevel, DecisionAttribution, HoldTrigger};
    use crate::identity_replay::PURPOSE_LAND;
    use crate::policy::Rule;
    use crate::policy_receipt::Provenance;
    use crate::rec_codec::{Ctx, HashAlg, SignedHeader};

    fn grant(seed: u8, pattern: &[u8], effect: u64) -> Rule {
        Rule::Grant {
            purpose: PURPOSE_LAND,
            account: account(seed),
            pattern: pattern.to_vec(),
            effect,
        }
    }

    fn merge(pattern: &[u8], mode: u64) -> Rule {
        Rule::Merge {
            pattern: pattern.to_vec(),
            mode,
        }
    }

    fn hold_with_assurance(trigger: u64, pattern: &[u8], parameter: u64, assurance: u64) -> Rule {
        Rule::Hold {
            trigger,
            pattern: pattern.to_vec(),
            parameter,
            threshold: 1,
            eligible: vec![account(VOTER1)],
            assurance,
            ttl_ms: 500,
            review_required: false,
        }
    }

    fn policy_with_rules(epoch: u64, rules: Vec<Rule>) -> Policy {
        Policy {
            domain: DOMAIN,
            repo: Some(REPO),
            epoch,
            previous: vec![0x77; 48],
            proposer_account: account(PROPOSER),
            proposer_key: key(PROPOSER),
            update_threshold: 2,
            voters: vec![voter(VOTER1), voter(VOTER2)],
            e5_human: 4,
            e5_agent: 4,
            wait_enabled: false,
            max_requests: 1,
            request_lifetime_ms: 1_000,
            rules,
        }
    }

    fn scope(epoch: u64) -> PolicyScope {
        PolicyScope {
            domain: DOMAIN,
            repo: Some(REPO),
            epoch,
        }
    }

    fn window() -> AcceptanceWindow {
        AcceptanceWindow {
            lower_ms: 10,
            upper_ms: 20,
        }
    }

    fn id(seed: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![seed; 48],
        }
    }

    fn ctx() -> Ctx {
        Ctx {
            domain: DOMAIN,
            journal: JLOG,
            repo: Some(REPO),
            target_log: REPO,
            policy_epoch: 3,
        }
    }

    fn subject() -> HoldSubject {
        HoldSubject {
            ctx: ctx(),
            request: account(0xee),
            candidate: id(0xc1),
            main: id(0xa0),
            result_tree: id(0xa1),
            policy: id(0x77),
            generation: 7,
            reason: 2,
            deadline_ms: 500,
            evidence: vec![id(0xe1)],
        }
    }

    fn requirement() -> HoldRequirement {
        HoldRequirement {
            rule_index: 2,
            trigger: HoldTrigger::ProtectedPath,
            threshold: 1,
            eligible: vec![account(VOTER1)],
            assurance: AssuranceLevel::Cooperative,
            ttl_ms: 500,
            review_required: false,
            matched_paths: vec![b"src/protected".to_vec()],
        }
    }

    fn requirement_with_assurance(assurance: AssuranceLevel) -> HoldRequirement {
        let mut requirement = requirement();
        requirement.assurance = assurance;
        requirement
    }

    fn independent_pair_requirement() -> HoldRequirement {
        let mut requirement = requirement_with_assurance(AssuranceLevel::IndependentAccount);
        requirement.threshold = 2;
        requirement.eligible = vec![account(VOTER1), account(VOTER2)];
        requirement
    }

    fn open() -> OpenedHold {
        open_with_requirement(requirement())
    }

    fn open_with_requirement(requirement: HoldRequirement) -> OpenedHold {
        open_with_requirements(vec![requirement])
    }

    fn open_with_requirements(requirements: Vec<HoldRequirement>) -> OpenedHold {
        let subject = subject();
        let subject_id = id(0x5b);
        HoldLifecycle::open(OpenHoldInput {
            subject,
            subject_id: subject_id.clone(),
            subject_digest: subject_id.digest.clone(),
            requirements,
            excluded_voters: vec![account(PROPOSER)],
            proposer_account: account(PROPOSER),
            provenance: Provenance::Generated,
        })
        .expect("valid open")
    }

    fn header(seed: u8) -> SignedHeader {
        SignedHeader {
            profile: Profile::Strict,
            algorithm: b"ML-DSA-87".to_vec(),
            key_ids: vec![key(seed)],
            profile_offset: 0,
        }
    }

    fn approval(seed: u8, vote: Vote) -> HoldApproval {
        let opened = open();
        HoldApproval {
            header: header(seed),
            ctx: ctx(),
            subject: opened.lifecycle.subject_id().clone(),
            generation: 7,
            account: account(seed),
            vote,
        }
    }

    fn policy() -> Policy {
        policy_with_assurance(1)
    }

    fn policy_with_assurance(assurance: u64) -> Policy {
        policy_with_rules(
            3,
            vec![
                grant(PROPOSER, b"src/**", 1),
                merge(b"**", 1),
                hold_with_assurance(2, b"src/**", 0, assurance),
            ],
        )
    }

    fn independent_pair_policy() -> Policy {
        let mut hold = hold_with_assurance(2, b"src/**", 0, 2);
        let Rule::Hold {
            threshold,
            eligible,
            ..
        } = &mut hold
        else {
            panic!("hold rule");
        };
        *threshold = 2;
        *eligible = vec![account(VOTER1), account(VOTER2)];
        policy_with_rules(
            3,
            vec![grant(PROPOSER, b"src/**", 1), merge(b"**", 1), hold],
        )
    }

    fn involvement() -> Involvement {
        Involvement {
            proposer_account: account(PROPOSER),
            author_account: account(PROPOSER),
            delegator_account: None,
        }
    }

    fn release_input<'a>(
        prestate: &'a Prestate,
        policy: &'a Policy,
        witnesses: &'a [ReleaseVoteWitness],
    ) -> ReleaseContext<'a> {
        ReleaseContext {
            prestate,
            policy,
            scope: scope(3),
            involvement: involvement(),
            window: window(),
            candidate: id(0xc1),
            witnesses,
            assurance_evidence: &[],
            safety_denied: false,
        }
    }

    fn witness_pair(seed: u8, vote_id: &TypedId) -> ReleaseVoteWitness {
        ReleaseVoteWitness {
            vote_id: vote_id.clone(),
            witness: DecisionWitness {
                account: account(seed),
                key: key(seed),
                role: Role::OriginalSubject,
                attribution: DecisionAttribution::Human,
                decision_id: vote_id.clone(),
                subject_id: id(0x5b),
            },
        }
    }

    #[test]
    fn positive_open_emits_generated_held_receipt() {
        let opened = open();
        assert_eq!(opened.opening_receipt.decision.result, 2);
        assert_eq!(opened.opening_receipt.decision.reason, 2);
        assert_eq!(opened.opening_receipt.decision.generation, 7);
        assert!(opened.opening_receipt.decision.used_votes.is_empty());
        assert!(opened.lifecycle.terminal().is_none());
    }

    #[test]
    fn positive_valid_approval_release_reenters_prepare_never_accepts() {
        let prestate = prestate();
        let policy = policy();
        let mut lifecycle = open().lifecycle;
        let vote = approval(VOTER1, Vote::Approve);
        let vote_id = id(0x71);
        lifecycle.apply_vote(&vote, vote_id.clone()).expect("vote");
        let witnesses = vec![witness_pair(VOTER1, &vote_id)];
        let transition = lifecycle
            .release(release_input(&prestate, &policy, &witnesses))
            .expect("release authorized");
        assert_eq!(transition.outcome, TerminalOutcome::Eligible);
        assert_eq!(transition.effect, TransitionEffect::ReenterPrepare);
        assert_eq!(transition.receipt.decision.result, 3);
        assert_ne!(transition.receipt.decision.result, 1);
        assert_eq!(transition.receipt.decision.used_votes, vec![vote_id]);
        assert_eq!(
            transition.approval_assurance,
            Some(ApprovalAssurance::CooperativeDeviceAttribution)
        );
        assert_eq!(
            lifecycle.verify_receipt(&transition.receipt),
            Ok(ReceiptClass::Terminal(TerminalOutcome::Eligible))
        );
    }

    #[test]
    fn one_terminal_per_generation_duplicate_noops_conflict_refuses() {
        let mut lifecycle = open().lifecycle;
        let first = lifecycle.cancel(account(PROPOSER)).expect("cancel");
        let again = lifecycle
            .cancel(account(PROPOSER))
            .expect("exact duplicate");
        assert!(again.duplicate);
        assert_eq!(again.receipt, first.receipt);
        assert_eq!(
            lifecycle.supersede(&id(0xc2)),
            Err(HoldError::TerminalAlready {
                existing: TerminalOutcome::Canceled,
                requested: TerminalOutcome::Superseded,
            })
        );
    }

    #[test]
    fn exact_subject_and_generation_binding_reject_substituted_vote() {
        let mut lifecycle = open().lifecycle;
        let mut wrong_subject = approval(VOTER1, Vote::Approve);
        wrong_subject.subject = id(0x99);
        assert_eq!(
            lifecycle.apply_vote(&wrong_subject, id(0x71)),
            Err(HoldError::SubjectMismatch)
        );
        let mut wrong_generation = approval(VOTER1, Vote::Approve);
        wrong_generation.generation = 8;
        assert_eq!(
            lifecycle.apply_vote(&wrong_generation, id(0x71)),
            Err(HoldError::StaleGeneration)
        );
        let mut wrong_ctx = approval(VOTER1, Vote::Approve);
        wrong_ctx.ctx.policy_epoch = 4;
        assert_eq!(
            lifecycle.apply_vote(&wrong_ctx, id(0x71)),
            Err(HoldError::SubjectMismatch)
        );
    }

    #[test]
    fn subject_author_or_proposer_cannot_approve_own_release() {
        let mut lifecycle = open().lifecycle;
        assert_eq!(
            lifecycle.apply_vote(&approval(PROPOSER, Vote::Approve), id(0x71)),
            Err(HoldError::IneligibleVoter)
        );
    }

    #[test]
    fn latest_vote_controls_withdraw_and_veto_terminal() {
        let mut lifecycle = open().lifecycle;
        lifecycle
            .apply_vote(&approval(VOTER1, Vote::Approve), id(0x71))
            .expect("approve");
        lifecycle
            .apply_vote(&approval(VOTER1, Vote::Withdraw), id(0x72))
            .expect("withdraw replaces approve");
        assert_eq!(
            lifecycle.apply_vote(&approval(VOTER1, Vote::Withdraw), id(0x73)),
            Err(HoldError::NoExistingVote)
        );
        lifecycle
            .apply_vote(&approval(VOTER1, Vote::Veto), id(0x74))
            .expect("veto");
        let transition = lifecycle.decide_veto().expect("veto outcome");
        assert_eq!(transition.outcome, TerminalOutcome::Vetoed);
        assert_eq!(transition.effect, TransitionEffect::Reject);
        assert_eq!(transition.receipt.decision.result, 4);
        assert_eq!(transition.receipt.decision.reason, 9);
    }

    #[test]
    fn candidate_change_supersedes_and_old_votes_cannot_be_reused() {
        let prestate = prestate();
        let policy = policy();
        let mut lifecycle = open().lifecycle;
        let vote = approval(VOTER1, Vote::Approve);
        lifecycle.apply_vote(&vote, id(0x71)).expect("vote");
        let transition = lifecycle.supersede(&id(0xc2)).expect("supersede");
        assert_eq!(transition.outcome, TerminalOutcome::Superseded);
        assert_eq!(transition.receipt.decision.reason, 8);
        let witnesses = vec![witness_pair(VOTER1, &id(0x71))];
        assert!(matches!(
            lifecycle.release(release_input(&prestate, &policy, &witnesses)),
            Err(HoldError::TerminalAlready { .. })
        ));
    }

    #[test]
    fn expiry_is_terminal_and_never_accepts_even_with_valid_vote() {
        let prestate = prestate();
        let policy = policy();
        let mut lifecycle = open().lifecycle;
        let vote = approval(VOTER1, Vote::Approve);
        let vote_id = id(0x71);
        lifecycle.apply_vote(&vote, vote_id.clone()).expect("vote");
        let witnesses = [witness_pair(VOTER1, &vote_id)];
        let mut input = release_input(&prestate, &policy, &witnesses);
        input.window = AcceptanceWindow {
            lower_ms: 500,
            upper_ms: 510,
        };
        let transition = lifecycle.release(input).expect("expiry decision");
        assert_eq!(transition.outcome, TerminalOutcome::Expired);
        assert_eq!(transition.effect, TransitionEffect::Reject);
        assert_eq!(transition.receipt.decision.result, 5);
        assert_eq!(transition.receipt.decision.reason, 11);
    }

    #[test]
    fn at_a_hum_stronger_policy_holds_without_downgrade_and_rejects_at_expiry() {
        let prestate = prestate();
        let policy = policy_with_assurance(2);
        let mut lifecycle = open_with_requirement(requirement_with_assurance(
            AssuranceLevel::IndependentAccount,
        ))
        .lifecycle;
        let vote = approval(VOTER1, Vote::Approve);
        let vote_id = id(0x71);
        lifecycle.apply_vote(&vote, vote_id.clone()).expect("vote");
        let witnesses = vec![witness_pair(VOTER1, &vote_id)];
        let before = lifecycle.clone();
        let error = lifecycle
            .release(release_input(&prestate, &policy, &witnesses))
            .expect_err("ordinary signatures cannot satisfy independent assurance");
        assert_eq!(
            error,
            HoldError::InsufficientAssurance {
                required: AssuranceLevel::IndependentAccount,
                established: ApprovalAssurance::CooperativeDeviceAttribution,
                accounts_below_required: vec![account(VOTER1)],
            }
        );
        assert_eq!(lifecycle, before);
        assert!(lifecycle.terminal().is_none());

        let mut input = release_input(&prestate, &policy, &witnesses);
        input.window = AcceptanceWindow {
            lower_ms: 500,
            upper_ms: 510,
        };
        let transition = lifecycle.release(input).expect("expiry rejection");
        assert_eq!(transition.outcome, TerminalOutcome::Expired);
        assert_eq!(transition.effect, TransitionEffect::Reject);
        assert_eq!(transition.receipt.decision.result, 5);
        assert_eq!(transition.receipt.decision.reason, 11);
    }

    #[test]
    fn at_a_hum_branch_b_second_account_releases_without_claiming_human_presence() {
        let prestate = prestate();
        let policy = independent_pair_policy();
        let mut lifecycle = open_with_requirement(independent_pair_requirement()).lifecycle;
        let vote1 = approval(VOTER1, Vote::Approve);
        let vote1_id = id(0x71);
        let vote2 = approval(VOTER2, Vote::Approve);
        let vote2_id = id(0x72);
        lifecycle
            .apply_vote(&vote1, vote1_id.clone())
            .expect("vote one");
        lifecycle
            .apply_vote(&vote2, vote2_id.clone())
            .expect("vote two");
        let witnesses = vec![
            witness_pair(VOTER1, &vote1_id),
            witness_pair(VOTER2, &vote2_id),
        ];
        let transition = lifecycle
            .release(release_input(&prestate, &policy, &witnesses))
            .expect("distinct eligible accounts satisfy branch-B independent-account assurance");
        assert_eq!(transition.outcome, TerminalOutcome::Eligible);
        assert_eq!(
            transition.approval_assurance,
            Some(ApprovalAssurance::IndependentAccount)
        );
    }

    #[test]
    fn conjunctive_release_reports_the_weakest_satisfied_assurance() {
        let prestate = prestate();
        let mut cooperative_rule = hold_with_assurance(2, b"src/**", 0, 1);
        let Rule::Hold {
            eligible: cooperative_eligible,
            ..
        } = &mut cooperative_rule
        else {
            panic!("hold rule");
        };
        *cooperative_eligible = vec![account(VOTER1), account(VOTER2)];
        let mut independent_rule = hold_with_assurance(2, b"src/**", 0, 2);
        let Rule::Hold {
            threshold,
            eligible,
            ..
        } = &mut independent_rule
        else {
            panic!("hold rule");
        };
        *threshold = 2;
        *eligible = vec![account(VOTER1), account(VOTER2)];
        let policy = policy_with_rules(
            3,
            vec![
                grant(PROPOSER, b"src/**", 1),
                merge(b"**", 1),
                cooperative_rule,
                independent_rule,
            ],
        );
        let mut cooperative_requirement = requirement();
        cooperative_requirement.eligible = vec![account(VOTER1), account(VOTER2)];
        let mut independent_requirement = independent_pair_requirement();
        independent_requirement.rule_index = 3;
        let mut lifecycle =
            open_with_requirements(vec![cooperative_requirement, independent_requirement])
                .lifecycle;
        let vote1 = approval(VOTER1, Vote::Approve);
        let vote1_id = id(0x71);
        let vote2 = approval(VOTER2, Vote::Approve);
        let vote2_id = id(0x72);
        lifecycle
            .apply_vote(&vote1, vote1_id.clone())
            .expect("vote one");
        lifecycle
            .apply_vote(&vote2, vote2_id.clone())
            .expect("vote two");
        let witnesses = vec![
            witness_pair(VOTER1, &vote1_id),
            witness_pair(VOTER2, &vote2_id),
        ];
        let transition = lifecycle
            .release(release_input(&prestate, &policy, &witnesses))
            .expect("both conjunctive requirements are satisfied");
        assert_eq!(transition.outcome, TerminalOutcome::Eligible);
        assert_eq!(
            transition.approval_assurance,
            Some(ApprovalAssurance::CooperativeDeviceAttribution)
        );
    }

    #[test]
    fn at_a_hum_isolated_release_requires_provisioning_and_trusted_confirmation() {
        let prestate = prestate();
        let policy = policy_with_assurance(3);
        let mut lifecycle =
            open_with_requirement(requirement_with_assurance(AssuranceLevel::IsolatedHuman))
                .lifecycle;
        let vote = approval(VOTER1, Vote::Approve);
        let vote_id = id(0x71);
        lifecycle.apply_vote(&vote, vote_id.clone()).expect("vote");
        let witnesses = vec![witness_pair(VOTER1, &vote_id)];
        let witness = &witnesses[0].witness;
        let binding = crate::approval_basis::EvidenceBinding {
            decision_id: witness.decision_id.clone(),
            subject_id: witness.subject_id.clone(),
            account: witness.account,
            key: witness.key,
            key_role: witness.role,
            policy_epoch: 3,
        };
        let mut wrong_epoch = binding.clone();
        wrong_epoch.policy_epoch = 4;
        let wrong_evidence = vec![
            AssuranceEvidence::IsolatedKeyProvisioning {
                evidence_id: id(0xe3),
                binding: wrong_epoch.clone(),
            },
            AssuranceEvidence::TrustedConfirmation {
                evidence_id: id(0xe4),
                binding: wrong_epoch,
            },
        ];
        let before = lifecycle.clone();
        let mut input = release_input(&prestate, &policy, &witnesses);
        input.assurance_evidence = &wrong_evidence;
        let error = lifecycle
            .release(input)
            .expect_err("wrong epoch evidence must not strengthen the vote");
        assert_eq!(lifecycle, before);
        let HoldError::Authorization(error) = error else {
            panic!("wrong epoch evidence must be an authorization refusal");
        };
        assert_eq!(
            error.kind(),
            crate::hard_authorization::AuthorizationErrorKind::InvalidAssuranceEvidence
        );
        assert_eq!(error.position(), 0);

        let evidence = vec![
            AssuranceEvidence::IsolatedKeyProvisioning {
                evidence_id: id(0xe3),
                binding: binding.clone(),
            },
            AssuranceEvidence::TrustedConfirmation {
                evidence_id: id(0xe4),
                binding,
            },
        ];
        let mut input = release_input(&prestate, &policy, &witnesses);
        input.assurance_evidence = &evidence;
        let transition = lifecycle
            .release(input)
            .expect("paired isolated evidence satisfies isolated-human policy");
        assert_eq!(transition.outcome, TerminalOutcome::Eligible);
        assert_eq!(
            transition.approval_assurance,
            Some(ApprovalAssurance::IsolatedDeviceApproval)
        );
    }

    #[test]
    fn uncertain_expiry_boundary_causes_no_mutation() {
        let mut lifecycle = open().lifecycle;
        let before = lifecycle.clone();
        assert_eq!(
            lifecycle.expire(AcceptanceWindow {
                lower_ms: 499,
                upper_ms: 500,
            }),
            Err(HoldError::TimeIndeterminate)
        );
        assert_eq!(lifecycle, before);
        assert_eq!(
            lifecycle.expire(AcceptanceWindow {
                lower_ms: 10,
                upper_ms: 20,
            }),
            Err(HoldError::NotExpired)
        );
    }

    #[test]
    fn safety_stop_is_non_vetoable_even_with_valid_approval() {
        let prestate = prestate();
        let policy = policy();
        let mut lifecycle = open().lifecycle;
        let vote = approval(VOTER1, Vote::Approve);
        let vote_id = id(0x71);
        lifecycle.apply_vote(&vote, vote_id.clone()).expect("vote");
        let witnesses = vec![witness_pair(VOTER1, &vote_id)];
        let mut input = release_input(&prestate, &policy, &witnesses);
        input.safety_denied = true;
        let transition = lifecycle.release(input).expect("safety stop");
        assert_eq!(transition.outcome, TerminalOutcome::SafetyDenied);
        assert_eq!(transition.effect, TransitionEffect::Reject);
        assert_eq!(transition.receipt.decision.result, 4);
        assert_eq!(transition.receipt.decision.reason, 2);
        assert!(transition.receipt.decision.used_votes.is_empty());
        assert!(matches!(
            lifecycle.cancel(account(PROPOSER)),
            Err(HoldError::TerminalAlready { .. })
        ));
    }

    #[test]
    fn hard_authorization_rejects_service_or_missing_vote_evidence() {
        let prestate = prestate();
        let policy = policy();
        let mut lifecycle = open().lifecycle;
        let vote = approval(VOTER1, Vote::Approve);
        let vote_id = id(0x71);
        lifecycle.apply_vote(&vote, vote_id.clone()).expect("vote");
        assert_eq!(
            lifecycle.release(release_input(&prestate, &policy, &[])),
            Err(HoldError::VoteWitnessMismatch)
        );
        let service_vote = approval(SERVICE, Vote::Approve);
        let service_vote_id = id(0x81);
        lifecycle
            .apply_vote(&service_vote, service_vote_id.clone())
            .expect("service-shaped vote is exact but not authoritative");
        let bad = witness_pair(SERVICE, &service_vote_id);
        let witnesses = vec![witness_pair(VOTER1, &vote_id), bad];
        assert!(matches!(
            lifecycle.release(release_input(&prestate, &policy, &witnesses)),
            Err(HoldError::Authorization(_))
        ));
    }

    #[test]
    fn receipt_mutants_direct_accept_wrong_digest_and_wrong_reason_fail() {
        let mut lifecycle = open().lifecycle;
        let transition = lifecycle.cancel(account(PROPOSER)).expect("cancel");
        assert_eq!(
            lifecycle.verify_receipt(&transition.receipt),
            Ok(ReceiptClass::Terminal(TerminalOutcome::Canceled))
        );

        let mut direct = transition.receipt.clone();
        direct.decision.result = 1;
        direct.decision.reason = 0;
        assert_eq!(
            lifecycle.verify_receipt(&direct),
            Err(HoldError::DirectAcceptance)
        );

        let mut wrong_digest = transition.receipt.clone();
        wrong_digest.decision.hold_subject = vec![0x99; 48];
        assert_eq!(
            lifecycle.verify_receipt(&wrong_digest),
            Err(HoldError::SubjectMismatch)
        );

        let mut wrong_reason = transition.receipt.clone();
        wrong_reason.decision.reason = 11;
        assert_eq!(
            lifecycle.verify_receipt(&wrong_reason),
            Err(HoldError::InvalidReceipt)
        );

        let mut wrong_generation = transition.receipt.clone();
        wrong_generation.decision.generation = 8;
        assert_eq!(
            lifecycle.verify_receipt(&wrong_generation),
            Err(HoldError::StaleGeneration)
        );
    }

    #[test]
    fn client_supplied_subject_and_digest_substitution_refuse_open() {
        let subject = subject();
        let subject_id = id(0x5b);
        let mut input = OpenHoldInput {
            subject,
            subject_id: subject_id.clone(),
            subject_digest: subject_id.digest.clone(),
            requirements: vec![requirement()],
            excluded_voters: vec![account(PROPOSER)],
            proposer_account: account(PROPOSER),
            provenance: Provenance::ClientSupplied,
        };
        assert_eq!(
            HoldLifecycle::open(input.clone()).map(|_| ()),
            Err(HoldError::ClientSupplied)
        );
        input.provenance = Provenance::Generated;
        input.subject_digest = vec![0x99; 48];
        assert_eq!(
            HoldLifecycle::open(input).map(|_| ()),
            Err(HoldError::InvalidOpenBinding)
        );
    }
}
