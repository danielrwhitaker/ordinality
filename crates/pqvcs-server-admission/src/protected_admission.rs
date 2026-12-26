//! Protected admission composition (M4 task 4.39).
//!
//! This is the service-owner seam for an ordinary protected write. It joins the
//! already independent primitives in the only acceptable order: exact internal
//! route scope, pause/recovery admission state, complete affirmative proof
//! composition, hard land authorization, Git privacy closure, complete
//! live-write monitor/cut evidence, and only then the task-3.20 fenced sealed
//! install primitive.
//!
//! The module deliberately exposes no public HTTP route and consumes no request
//! body directly. Authentication, token redemption, object decoding, signature
//! verification, scheduling and storage adaptation remain outside. Every input
//! is exact typed evidence bound to the same pre-state. In particular the
//! monitor evidence is complete only when the live quorum binds the prepared
//! old journal cut and every intake leaf position has its own verified observed
//! stop ticket; omitting even one ticket refuses before any install lane is
//! invoked. Unknown reconciliation, a restricted actor or an inactive mandatory
//! policy are likewise pre-install refusals.

#[cfg(test)]
use std::collections::BTreeSet;
use std::fmt;

use crate::pause_recovery::PauseRecoveryError;
use crate::sealed_install::{SealedInstallError, SealedInstallInput, SealedInstallReport};
use pqvcs_server_error::error::ErrorClass;
#[cfg(test)]
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_foundation::rec_codec::TypedId;
#[cfg(test)]
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_governance::request_index::RequestScope;
use pqvcs_server_hosted_types::git_closure_privacy::{
    GitClosureAdmission, GitClosurePrivacyError, GitClosurePrivacyInput,
};
use pqvcs_server_identity::hard_authorization::{AuthorizationError, LandAuthorizationInput};
use pqvcs_server_identity::http_request::Ctx;
#[cfg(test)]
use pqvcs_server_identity::identity_replay::{KeyIdDerivation, NativeDigest};
use pqvcs_server_ops::envelope_v2::NativeHash;
#[cfg(test)]
use pqvcs_server_proofs::intake_fence::verify_ticket;
use pqvcs_server_proofs::intake_fence::{
    InclusionProof, IntakeChallenge, IntakeResponse, MonitorPins, MonitorTicket, VerifyError,
};
use pqvcs_server_proofs::proof_composition::ProofComposition;
use pqvcs_server_proofs::witness_intake_reconciliation::{
    MonitorCheckQuorum, ProtectedWriteEvaluation, ProtectedWriteRefusal,
};

/// Exact service-internal scope pins for one protected repository write.
///
/// These pins are server configuration/evidence, not client claims. The write
/// itself is repository scoped; domain operations and public unauthenticated
/// routes are outside this composition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedAdmissionPins {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Authority journal log.
    pub journal_log: [u8; 16],
    /// Repository log authenticated in the exact internal route scope.
    pub repo_log: [u8; 16],
    /// Raw repository identifier.
    pub repo_id: [u8; 16],
    /// Target log for the protected write.
    pub target_log: [u8; 16],
    /// Governing policy epoch at the exact pre-state.
    pub policy_epoch: u64,
    /// Native repository hash.
    pub native_hash: NativeHash,
}

/// One observed-stop ticket and its inclusion evidence.
///
/// The ticket is verified against its own signed new tree root. The composition
/// separately requires the complete serial census for the live tree size.
#[derive(Debug, Clone, Copy)]
pub struct ObservedStopEvidence<'a> {
    /// Exact decoded monitor ticket.
    pub ticket: &'a MonitorTicket,
    /// Inclusion proof for the ticket leaf in its signed new tree.
    pub inclusion: &'a InclusionProof,
}

/// Complete live monitor/cut evidence for this exact write.
///
/// `responses` are the decoded exact-cut nonce replies. `check_quorum` and
/// `evaluation` are the already reconciled task-4.33 views of the same facts;
/// the composition cross-pins their cut, note, policy, operators and common
/// interval instead of accepting a bare boolean.
pub struct LiveWriteAdmissionEvidence<'a> {
    /// Decoded exact-cut nonce replies.
    pub responses: &'a [IntakeResponse],
    /// Externally pinned monitor scope and roster.
    pub monitor: MonitorPins<'a>,
    /// Exact one-use challenge and cut pins.
    pub challenge: &'a IntakeChallenge,
    /// Verification time supplied by the caller.
    pub now_ms: u64,
    /// Live monitor-check quorum retained by task 4.33 reconciliation.
    pub check_quorum: &'a MonitorCheckQuorum,
    /// Protected-write evaluation over the same retained evidence.
    pub evaluation: &'a ProtectedWriteEvaluation,
    /// Every observed stop ticket in the live intake tree, ordered by serial.
    pub observed_stops: &'a [ObservedStopEvidence<'a>],
}

impl fmt::Debug for LiveWriteAdmissionEvidence<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveWriteAdmissionEvidence")
            .field("response_count", &self.responses.len())
            .field("challenge", self.challenge)
            .field("now_ms", &self.now_ms)
            .field("check_quorum", self.check_quorum)
            .field("evaluation", self.evaluation)
            .field("observed_stop_count", &self.observed_stops.len())
            .finish_non_exhaustive()
    }
}

/// Exact input to one protected admission attempt.
///
/// `journal_head` is the server-derived current journal-head object ID at the
/// same pre-state as the prepared conditional inputs. `land` and `privacy`
/// must have been constructed from the same pre-state; this composition checks
/// their scope and exact candidate bindings before use.
pub struct ProtectedAdmissionInput<'a> {
    /// Static exact route/repository pins.
    pub pins: ProtectedAdmissionPins,
    /// Authenticated request context for the internal protected operation.
    pub authenticated_ctx: &'a Ctx,
    /// Idempotency/request scope of the exact internal operation.
    pub request_scope: &'a RequestScope,
    /// Current journal-head object ID bound by the monitor challenge.
    pub journal_head: &'a TypedId,
    /// Hard land-authorization input.
    pub land: LandAuthorizationInput<'a>,
    /// Git metadata/closure privacy input.
    pub privacy: GitClosurePrivacyInput<'a>,
    /// Complete live-admission proof result.
    pub proof: &'a ProofComposition,
    /// Complete live-write monitor/cut evidence.
    pub live: LiveWriteAdmissionEvidence<'a>,
    /// Prepared sealed-install input and its fenced conditional evidence.
    pub install: SealedInstallInput<'a>,
}

impl fmt::Debug for ProtectedAdmissionInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtectedAdmissionInput")
            .field("pins", &self.pins)
            .field("authenticated_ctx", self.authenticated_ctx)
            .field("request_scope", self.request_scope)
            .field("journal_head", self.journal_head)
            .field("land", &self.land)
            .field("proof", self.proof)
            .field("live", &self.live)
            .field("install", &self.install)
            .finish_non_exhaustive()
    }
}

/// Successful protected admission and installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedAdmissionReport {
    /// Privacy-closure token bound to the exact prepared candidate.
    pub closure: GitClosureAdmission,
    /// Fenced sealed-install report. This is the only success evidence.
    pub install: SealedInstallReport,
}

impl ProtectedAdmissionReport {
    /// Whether this report is durable success evidence. It is, because it is
    /// constructed only after the complete fenced install returns success.
    pub const fn is_durable_success(&self) -> bool {
        true
    }
}

/// Stable pre-install or install failure of protected admission.
#[derive(Debug)]
pub enum ProtectedAdmissionError {
    /// Input shape is invalid for this composition.
    MalformedInput(&'static str),
    /// Exact route, proof, monitor or install evidence is bound elsewhere.
    ScopeMismatch(&'static str),
    /// The proof composition is incomplete or missing dependencies.
    ProofIncomplete,
    /// The complete proof is not affirmative under live-admission requirements.
    ProofNotAffirmative,
    /// The pause/recovery controller refuses ordinary admission.
    Paused(PauseRecoveryError),
    /// Hard authorization failed.
    Authorization(AuthorizationError),
    /// Authorization produced a hold rather than a plain allow; no install occurs here.
    AuthorizationHeld,
    /// Privacy closure refused before installation.
    Privacy(GitClosurePrivacyError),
    /// Monitor ticket/quorum wire evidence failed verification.
    Monitor(VerifyError),
    /// The live-write monitor quorum is not write-enabling.
    MonitorQuorumUnknown,
    /// The reconciled monitor/cut evidence does not bind the exact live response set.
    MonitorCutMismatch(&'static str),
    /// Task-4.33 reconciliation does not affirmatively allow this write.
    LiveWriteRefused(Vec<ProtectedWriteRefusal>),
    /// At least one live intake position lacks its verified observed-stop ticket.
    ObservedStopIncomplete {
        /// Live intake tree size.
        expected: u64,
        /// Number of tickets supplied.
        supplied: u64,
    },
    /// The observed-stop census has duplicate, unordered or surplus serials.
    ObservedStopCensusMismatch(&'static str),
    /// The fenced storage primitive failed after all pre-install checks passed.
    Install(SealedInstallError),
}

impl ProtectedAdmissionError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_PROTECTED_ADMISSION_MALFORMED_INPUT",
            Self::ScopeMismatch(_) => "ERR_PROTECTED_ADMISSION_SCOPE_MISMATCH",
            Self::ProofIncomplete => "ERR_PROTECTED_ADMISSION_PROOF_INCOMPLETE",
            Self::ProofNotAffirmative => "ERR_PROTECTED_ADMISSION_PROOF_NOT_AFFIRMATIVE",
            Self::Paused(_) => "ERR_PROTECTED_ADMISSION_PAUSED",
            Self::Authorization(error) => error.code(),
            Self::AuthorizationHeld => "ERR_PROTECTED_ADMISSION_AUTHORIZATION_HELD",
            Self::Privacy(error) => error.code(),
            Self::Monitor(_) => "ERR_PROTECTED_ADMISSION_MONITOR",
            Self::MonitorQuorumUnknown => "ERR_PROTECTED_ADMISSION_MONITOR_QUORUM_UNKNOWN",
            Self::MonitorCutMismatch(_) => "ERR_PROTECTED_ADMISSION_MONITOR_CUT_MISMATCH",
            Self::LiveWriteRefused(_) => "ERR_PROTECTED_ADMISSION_LIVE_WRITE_REFUSED",
            Self::ObservedStopIncomplete { .. } => {
                "ERR_PROTECTED_ADMISSION_OBSERVED_STOP_INCOMPLETE"
            }
            Self::ObservedStopCensusMismatch(_) => {
                "ERR_PROTECTED_ADMISSION_OBSERVED_STOP_CENSUS_MISMATCH"
            }
            Self::Install(error) => error.code(),
        }
    }

    /// Broad canonical error class.
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::MalformedInput(_) | Self::ObservedStopCensusMismatch(_) => {
                ErrorClass::InvalidInput
            }
            Self::ScopeMismatch(_) | Self::MonitorCutMismatch(_) => ErrorClass::Conflict,
            Self::ProofIncomplete | Self::ProofNotAffirmative | Self::MonitorQuorumUnknown => {
                ErrorClass::Policy
            }
            Self::Paused(_) => ErrorClass::Policy,
            Self::Authorization(error) => error.class(),
            Self::AuthorizationHeld | Self::LiveWriteRefused(_) => ErrorClass::Policy,
            Self::Privacy(_) => ErrorClass::Policy,
            Self::Monitor(_) => ErrorClass::Authorization,
            Self::ObservedStopIncomplete { .. } => ErrorClass::Policy,
            Self::Install(_) => ErrorClass::Storage,
        }
    }
}

impl fmt::Display for ProtectedAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedInput(field)
            | Self::ScopeMismatch(field)
            | Self::MonitorCutMismatch(field)
            | Self::ObservedStopCensusMismatch(field) => {
                write!(f, "{}:{field}", self.code())
            }
            Self::Paused(error) => write!(f, "{error}"),
            Self::Install(error) => write!(f, "{error}"),
            Self::Authorization(error) => write!(f, "{error}"),
            Self::Privacy(error) => write!(f, "{error}"),
            Self::Monitor(error) => write!(f, "{error}"),
            Self::LiveWriteRefused(refusals) => {
                write!(f, "{}:{}", self.code(), refusals.len())
            }
            Self::ObservedStopIncomplete { expected, supplied } => write!(
                f,
                "{}: expected {expected} supplied {supplied}",
                self.code()
            ),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for ProtectedAdmissionError {}

impl From<SealedInstallError> for ProtectedAdmissionError {
    fn from(value: SealedInstallError) -> Self {
        Self::Install(value)
    }
}

#[cfg(test)]
fn response_operators(responses: &[IntakeResponse]) -> BTreeSet<[u8; 16]> {
    responses.iter().map(|response| response.operator).collect()
}

#[cfg(test)]
fn common_interval(responses: &[IntakeResponse]) -> Option<TimeIntervalMs> {
    let first = responses.first()?;
    let mut lo = first.lo_ms;
    let mut hi = first.hi_ms;
    for response in responses.iter().skip(1) {
        lo = lo.max(response.lo_ms);
        hi = hi.min(response.hi_ms);
    }
    TimeIntervalMs::new(lo, hi).ok()
}

#[cfg(test)]
fn check_reconciled_cut(
    live: &LiveWriteAdmissionEvidence<'_>,
) -> Result<(), ProtectedAdmissionError> {
    let Some(first) = live.responses.first() else {
        return Err(ProtectedAdmissionError::MonitorQuorumUnknown);
    };
    let quorum = live.check_quorum;
    if quorum.domain != live.monitor.domain || quorum.account != live.monitor.account {
        return Err(ProtectedAdmissionError::MonitorCutMismatch("quorumScope"));
    }
    if quorum.note_digest32 != live.challenge.note_digest32
        || quorum.j_head != live.challenge.j_head
        || quorum.cut_size != live.challenge.cut_size
        || quorum.cut_root != live.challenge.cut_root
        || quorum.policy != live.challenge.policy
    {
        return Err(ProtectedAdmissionError::MonitorCutMismatch("quorumCut"));
    }
    if quorum.operators != response_operators(live.responses) {
        return Err(ProtectedAdmissionError::MonitorCutMismatch(
            "quorumOperators",
        ));
    }
    if first.note_digest32 != live.challenge.note_digest32 {
        return Err(ProtectedAdmissionError::MonitorCutMismatch("responseNote"));
    }
    if common_interval(live.responses) != Some(quorum.interval) {
        return Err(ProtectedAdmissionError::MonitorCutMismatch(
            "quorumInterval",
        ));
    }
    Ok(())
}

#[cfg(test)]
fn verify_observed_stops<D: NativeDigest + ?Sized, K: KeyIdDerivation + ?Sized>(
    live: &LiveWriteAdmissionEvidence<'_>,
    digester: &D,
    keys: &K,
) -> Result<(), ProtectedAdmissionError> {
    let Some(first) = live.responses.first() else {
        return Err(ProtectedAdmissionError::MonitorQuorumUnknown);
    };
    let supplied = u64::try_from(live.observed_stops.len()).unwrap_or(u64::MAX);
    if supplied != first.intake_size {
        return Err(ProtectedAdmissionError::ObservedStopIncomplete {
            expected: first.intake_size,
            supplied,
        });
    }
    for (index, evidence) in live.observed_stops.iter().enumerate() {
        let serial = u64::try_from(index).unwrap_or(u64::MAX);
        if evidence.ticket.leaf.serial != serial {
            return Err(ProtectedAdmissionError::ObservedStopCensusMismatch(
                "serialOrder",
            ));
        }
        if evidence.ticket.new_size > first.intake_size {
            return Err(ProtectedAdmissionError::ObservedStopCensusMismatch(
                "futureTicket",
            ));
        }
        verify_ticket(
            evidence.ticket,
            &live.monitor,
            evidence.inclusion,
            digester,
            keys,
        )
        .map_err(ProtectedAdmissionError::Monitor)?;
    }
    Ok(())
}

#[cfg(test)]
fn check_live_reconciliation(
    live: &LiveWriteAdmissionEvidence<'_>,
) -> Result<(), ProtectedAdmissionError> {
    if !live.evaluation.write_allowed() {
        return Err(ProtectedAdmissionError::LiveWriteRefused(
            live.evaluation.refusals.clone(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
