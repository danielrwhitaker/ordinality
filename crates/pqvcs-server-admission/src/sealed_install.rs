//! Fenced sealed-install composition (M4 task 3.20).
//!
//! This module joins a prepared immutable candidate, its private presealed
//! land receipt, the stop fence, quota and unpublished-work terminal
//! accounting, and closed-run consumption before using the task-3.3 complete
//! group installer. It is an offline validated storage interface, not a
//! protected service endpoint: no route, authentication, network, witness,
//! signer or clock wait exists here. Active service admission remains the
//! later task-4.39 composition.
//!
//! Ordering is deliberate. Every conditional input is compared before the
//! first durable mutation and closed-run admission is a pure compare at that
//! same point. The complete journal image is then installed; only after its
//! HWM is durable are the stop fence, quota, usage and run-consumption
//! terminal facts committed. Exact retries revalidate the group and continue
//! the idempotent terminal lanes rather than charging or consuming twice.

use std::error::Error;
use std::fmt;

use crate::group_install::{
    GroupInstallError, GroupInstallInput, GroupInstallOutcome, MAX_GROUP_FRAMES,
    MAX_GROUP_FRAME_BYTES,
};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::storage::PublishReceipt;
use pqvcs_server_foundation::wire::WireError;
use pqvcs_server_governance::closed_run_admission::{
    ClosedRunAdmission, ClosedRunAdmissionError, ClosedRunAdmissionInput, ClosedRunTransition,
};
use pqvcs_server_governance::preseal::{PresealError, StoredPreseal};
use pqvcs_server_hosted_types::prepare::{PrepareError, PreparePrestate, PreparedCandidate};
use pqvcs_server_hosted_types::stop_priority::{StopPriorityError, StopPriorityIntake};
use pqvcs_server_identity::authority_event::{
    self, AuthorityEvent, Body, EventType, PolicyBody, ProjectionBody,
};
use pqvcs_server_ops::envelope_v2::{self, NativeHash};
use pqvcs_server_ops::group_boundary::crc32c;
use pqvcs_server_ops::land_receipt::{self, ReceiptPin};
use pqvcs_server_ops::quota::{QuotaCommit, QuotaError, QuotaLedger, Reservation};
use pqvcs_server_ops::unpublished_work::{
    HeadroomCharge, ObligationId, UnpublishedWorkError, UnpublishedWorkLedger, WorkReservation,
    WorkResolution,
};
use pqvcs_server_proofs::issuance_seal::{check_seal, SealCheck};

const EVENT_TYPE_OFFSET: usize = 25;
const EVENT_TYPE_END: usize = EVENT_TYPE_OFFSET + 8;
const EVENT_DOMAIN_LEN_OFFSET: usize = 33;
const EVENT_DOMAIN_OFFSET: usize = 37;
const EVENT_SEQ_OFFSET: usize = 53;
const EVENT_PREV_LEN_OFFSET: usize = 61;
const EVENT_HEADER_FIXED_BYTES: usize = 65;

/// Group-install effect needed by the fenced composer.
pub trait GroupInstallLane {
    /// Purely validates whether this exact complete sealed group is already installed.
    fn validate_sealed_group_installed(
        &mut self,
        input: &GroupInstallInput,
    ) -> Result<bool, GroupInstallError>;
    /// Installs or exactly revalidates one complete sealed group.
    fn install_sealed_group(
        &mut self,
        input: &GroupInstallInput,
    ) -> Result<GroupInstallOutcome, GroupInstallError>;
}

impl<S, V> GroupInstallLane for crate::group_install::GroupInstaller<S, V>
where
    S: crate::group_install::GroupStorageFs,
    V: crate::group_install::JournalRootVerifier,
{
    fn validate_sealed_group_installed(
        &mut self,
        input: &GroupInstallInput,
    ) -> Result<bool, GroupInstallError> {
        self.exact_group_is_installed(input)
    }

    fn install_sealed_group(
        &mut self,
        input: &GroupInstallInput,
    ) -> Result<GroupInstallOutcome, GroupInstallError> {
        self.install(input)
    }
}

/// Stop-priority fence effect needed by the fenced composer.
pub trait StopFenceLane {
    /// Current HWM in the joint stop/HWM fence.
    fn current_hwm(&self) -> &pqvcs_server_ops::group_boundary::Tuple;
    /// Current installed deny generation.
    fn current_deny_generation(&self) -> u64;
    /// Purely checks whether a first ordinary install may publish this fence.
    fn check_ordinary_admission(
        &self,
        fence: &pqvcs_server_hosted_types::stop_priority::OrdinaryInstallFence,
        new_hwm: &pqvcs_server_ops::group_boundary::Tuple,
    ) -> Result<(), StopPriorityError>;
    /// Compare-and-advance the joint ordinary-install fence.
    fn commit_ordinary_fence(
        &mut self,
        fence: &pqvcs_server_hosted_types::stop_priority::OrdinaryInstallFence,
        new_hwm: pqvcs_server_ops::group_boundary::Tuple,
    ) -> Result<PublishReceipt, StopPriorityError>;
    /// Completes the fence after the exact group was already proven durable.
    fn complete_interrupted_ordinary_fence(
        &mut self,
        fence: &pqvcs_server_hosted_types::stop_priority::OrdinaryInstallFence,
        new_hwm: pqvcs_server_ops::group_boundary::Tuple,
    ) -> Result<PublishReceipt, StopPriorityError>;
}

impl<S: pqvcs_server_proofs::floor_custody::FloorStorageFs> StopFenceLane
    for StopPriorityIntake<S>
{
    fn current_hwm(&self) -> &pqvcs_server_ops::group_boundary::Tuple {
        self.hwm()
    }

    fn current_deny_generation(&self) -> u64 {
        self.deny_generation()
    }

    fn check_ordinary_admission(
        &self,
        fence: &pqvcs_server_hosted_types::stop_priority::OrdinaryInstallFence,
        new_hwm: &pqvcs_server_ops::group_boundary::Tuple,
    ) -> Result<(), StopPriorityError> {
        self.check_ordinary_land_admission(fence, new_hwm)
    }

    fn commit_ordinary_fence(
        &mut self,
        fence: &pqvcs_server_hosted_types::stop_priority::OrdinaryInstallFence,
        new_hwm: pqvcs_server_ops::group_boundary::Tuple,
    ) -> Result<PublishReceipt, StopPriorityError> {
        self.install_ordinary_land(fence, new_hwm)
    }

    fn complete_interrupted_ordinary_fence(
        &mut self,
        fence: &pqvcs_server_hosted_types::stop_priority::OrdinaryInstallFence,
        new_hwm: pqvcs_server_ops::group_boundary::Tuple,
    ) -> Result<PublishReceipt, StopPriorityError> {
        self.complete_interrupted_ordinary_land(fence, new_hwm)
    }
}

/// Final quota effect needed by the fenced composer.
pub trait QuotaCommitLane {
    /// Purely recognizes the exact terminal commit for an idempotent retry.
    fn is_exact_terminal_commit(
        &self,
        reservation: &Reservation,
        terminal_generation: u64,
    ) -> Result<bool, QuotaError>;
    /// Purely validates the exact terminal commit before group publication.
    fn check_quota_before_group(
        &self,
        reservation: &Reservation,
        terminal_generation: u64,
        exact_retry: bool,
    ) -> Result<(), QuotaError>;
    /// Compares budget generations and commits the exact reservation.
    fn commit_quota_at_final_cas(
        &mut self,
        reservation: &Reservation,
        terminal_generation: u64,
    ) -> Result<QuotaCommit, QuotaError>;
    /// Purely validates recovery settlement for a reservation whose group is durable.
    fn check_installed_quota_recovery(
        &self,
        reservation: &Reservation,
        terminal_generation: u64,
    ) -> Result<(), QuotaError>;
    /// Settles the exact reservation of an already durable install without generation strictness.
    fn commit_installed_quota(
        &mut self,
        reservation: &Reservation,
        terminal_generation: u64,
    ) -> Result<QuotaCommit, QuotaError>;
}

impl<S: pqvcs_server_foundation::storage::StorageFs> QuotaCommitLane for QuotaLedger<S> {
    fn is_exact_terminal_commit(
        &self,
        reservation: &Reservation,
        terminal_generation: u64,
    ) -> Result<bool, QuotaError> {
        self.is_exact_terminal_commit(reservation, terminal_generation)
    }

    fn check_quota_before_group(
        &self,
        reservation: &Reservation,
        terminal_generation: u64,
        exact_retry: bool,
    ) -> Result<(), QuotaError> {
        self.check_commit_at_final_cas_preflight(reservation, terminal_generation, !exact_retry)
    }

    fn commit_quota_at_final_cas(
        &mut self,
        reservation: &Reservation,
        terminal_generation: u64,
    ) -> Result<QuotaCommit, QuotaError> {
        self.commit_at_final_cas(reservation, terminal_generation)
    }

    fn check_installed_quota_recovery(
        &self,
        reservation: &Reservation,
        terminal_generation: u64,
    ) -> Result<(), QuotaError> {
        self.check_installed_commit_recovery_preflight(reservation, terminal_generation)
    }

    fn commit_installed_quota(
        &mut self,
        reservation: &Reservation,
        terminal_generation: u64,
    ) -> Result<QuotaCommit, QuotaError> {
        self.commit_installed_reservation(reservation, terminal_generation)
    }
}

/// Final unpublished-work effect needed by the fenced composer.
pub trait UsageCommitLane {
    /// Purely validates the exact usage commit before group publication.
    fn check_usage_before_group(
        &self,
        reservation: &WorkReservation,
        generation: u64,
        consumed: HeadroomCharge,
        exact_retry: bool,
    ) -> Result<(), UnpublishedWorkError>;
    /// Commits the exact ordinary-work obligation after durability.
    fn commit_usage_after_hwm(
        &mut self,
        obligation: ObligationId,
        generation: u64,
        consumed: HeadroomCharge,
    ) -> Result<WorkResolution, UnpublishedWorkError>;
}

impl<S: pqvcs_server_foundation::storage::StorageFs> UsageCommitLane for UnpublishedWorkLedger<S> {
    fn check_usage_before_group(
        &self,
        reservation: &WorkReservation,
        generation: u64,
        consumed: HeadroomCharge,
        exact_retry: bool,
    ) -> Result<(), UnpublishedWorkError> {
        if exact_retry {
            self.check_commit_preflight(reservation, generation, consumed)
        } else {
            self.check_first_commit_preflight(reservation, generation, consumed)
        }
    }

    fn commit_usage_after_hwm(
        &mut self,
        obligation: ObligationId,
        generation: u64,
        consumed: HeadroomCharge,
    ) -> Result<WorkResolution, UnpublishedWorkError> {
        self.commit(obligation, generation, consumed)
    }
}

/// Whether the candidate is a land requiring an adjacent presealed receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SealedInstallKind {
    /// A land; exactly one adjacent issuance seal and one exact preseal are mandatory.
    Land,
    /// A non-land install; the same fence is used but no seal may be present.
    NonLand,
}

/// Lane objects used by one serialized fenced install.
pub struct SealedInstallLanes<'a, G, F, Q, U> {
    /// Complete-group storage primitive.
    pub group: &'a mut G,
    /// Stop/HWM fenced prefix lane.
    pub stop: &'a mut F,
    /// Durable quota ledger lane.
    pub quota: &'a mut Q,
    /// Durable unpublished-work ledger lane.
    pub usage: &'a mut U,
    /// Deterministic closed-run consumption index.
    pub run: &'a mut ClosedRunAdmission,
}

impl<G, F, Q, U> fmt::Debug for SealedInstallLanes<'_, G, F, Q, U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedInstallLanes").finish_non_exhaustive()
    }
}

/// Land-only seal evidence carried as typed input to the serialized install.
#[derive(Debug, Clone, Copy)]
pub struct LandSealInput<'a> {
    /// Exact stored private preseal.
    pub preseal: &'a StoredPreseal,
    /// Exact encoded envelope bytes of the land being sealed.
    pub land_envelope_bytes: &'a [u8],
    /// Caller-computed journal prefix root through the land.
    pub prefix_root: &'a [u8],
    /// Repository log identifier pinned in the signed receipt.
    pub repo_log: [u8; 16],
}

/// Exact input to one serialized fenced install.
pub struct SealedInstallInput<'a> {
    /// Immutable candidate and conditional CAS inputs from task 3.6.
    pub prepared: &'a PreparedCandidate,
    /// Fresh prestate sampled under the install lease.
    pub install_prestate: &'a PreparePrestate,
    /// Complete group material for task 3.3.
    pub group: GroupInstallInput,
    /// Whether this is a land or a non-land group.
    pub kind: SealedInstallKind,
    /// Exact land seal binding inputs. Non-land installs must use `None`.
    pub land_seal: Option<LandSealInput<'a>>,
    /// Exact recovered quota reservation named by the prepared conditional inputs.
    pub quota_reservation: &'a Reservation,
    /// Exact recovered unpublished-work reservation named by the prepared inputs.
    pub usage_reservation: &'a WorkReservation,
    /// Headroom actually consumed while finalizing the group.
    pub consumed_headroom: HeadroomCharge,
    /// Terminal generation recorded by both accounting ledgers.
    pub terminal_generation: u64,
    /// Closed-run land admission input, when this land consumes a closed run.
    pub closed_run: Option<ClosedRunAdmissionInput<'a>>,
    /// Profiles enabled for authority-event decoding.
    pub enabled_profiles: ProfileSet,
    /// Exact committed-tip authority-event header prefix (`65 + native width` bytes).
    /// `None` is valid only when the old HWM count is zero.
    pub committed_tip_header: Option<Vec<u8>>,
    /// Native hash of the journal.
    pub native: NativeHash,
}

impl fmt::Debug for SealedInstallInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedInstallInput")
            .field("kind", &self.kind)
            .field("terminal_generation", &self.terminal_generation)
            .finish_non_exhaustive()
    }
}

/// Successful fenced-install report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedInstallReport {
    /// Whether task 3.3 newly installed the group or exactly revalidated it.
    pub group_outcome: GroupInstallOutcome,
    /// Stop-fence publication receipt. `None` when exact retry found the fence
    /// already advanced to this same new HWM.
    pub stop_receipt: Option<PublishReceipt>,
    /// Quota terminal commit record.
    pub quota_commit: QuotaCommit,
    /// Unpublished-work terminal commit record.
    pub usage_commit: WorkResolution,
    /// Whether this call inserted a first closed-run consumption.
    pub closed_run_consumed: bool,
}

/// Exact fenced sealed-install failure.
#[derive(Debug)]
pub enum SealedInstallError {
    /// Input shape or binding is inconsistent before mutation.
    MalformedInput(&'static str),
    /// Prepare conditional input is stale.
    Prepare(PrepareError),
    /// Stored preseal bytes or binding are invalid.
    Preseal(PresealError),
    /// Group frames are malformed or do not carry the required seal shape.
    Frame(&'static str),
    /// Authority-event or receipt-envelope decode failed.
    Wire(WireError),
    /// Complete-group storage failed.
    Group(GroupInstallError),
    /// Stop fence refused or failed.
    Stop(StopPriorityError),
    /// Quota final CAS refused or failed.
    Quota(QuotaError),
    /// Unpublished-work final commit refused or failed.
    Usage(UnpublishedWorkError),
    /// Closed-run compare/apply refused or failed.
    ClosedRun(ClosedRunAdmissionError),
    /// Closed-run apply was lost after the pure compare; this is a serialization violation.
    ClosedRunApplyConflict,
}

impl SealedInstallError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_SEALED_INSTALL_MALFORMED_INPUT",
            Self::Prepare(error) => error.code(),
            Self::Preseal(error) => error.code(),
            Self::Frame(_) => "ERR_SEALED_INSTALL_FRAME",
            Self::Wire(error) => error.kind.code(),
            Self::Group(error) => error.code(),
            Self::Stop(error) => error.code(),
            Self::Quota(error) => error.code(),
            Self::Usage(error) => error.code(),
            Self::ClosedRun(error) => error.code(),
            Self::ClosedRunApplyConflict => "ERR_CLOSED_RUN_APPLY_CONFLICT",
        }
    }
}

impl fmt::Display for SealedInstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedInput(field) | Self::Frame(field) => {
                write!(f, "{}:{field}", self.code())
            }
            Self::Prepare(error) => write!(f, "{error}"),
            Self::Preseal(error) => write!(f, "{error}"),
            Self::Wire(error) => write!(f, "{error}"),
            Self::Group(error) => write!(f, "{error}"),
            Self::Stop(error) => write!(f, "{error}"),
            Self::Quota(error) => write!(f, "{error}"),
            Self::Usage(error) => write!(f, "{error}"),
            Self::ClosedRun(error) => write!(f, "{error}"),
            Self::ClosedRunApplyConflict => f.write_str(self.code()),
        }
    }
}
impl Error for SealedInstallError {}

impl From<PrepareError> for SealedInstallError {
    fn from(value: PrepareError) -> Self {
        Self::Prepare(value)
    }
}
impl From<PresealError> for SealedInstallError {
    fn from(value: PresealError) -> Self {
        Self::Preseal(value)
    }
}
impl From<WireError> for SealedInstallError {
    fn from(value: WireError) -> Self {
        Self::Wire(value)
    }
}
impl From<GroupInstallError> for SealedInstallError {
    fn from(value: GroupInstallError) -> Self {
        Self::Group(value)
    }
}
impl From<StopPriorityError> for SealedInstallError {
    fn from(value: StopPriorityError) -> Self {
        Self::Stop(value)
    }
}
impl From<QuotaError> for SealedInstallError {
    fn from(value: QuotaError) -> Self {
        Self::Quota(value)
    }
}
impl From<UnpublishedWorkError> for SealedInstallError {
    fn from(value: UnpublishedWorkError) -> Self {
        Self::Usage(value)
    }
}
impl From<ClosedRunAdmissionError> for SealedInstallError {
    fn from(value: ClosedRunAdmissionError) -> Self {
        Self::ClosedRun(value)
    }
}

fn malformed(field: &'static str) -> SealedInstallError {
    SealedInstallError::MalformedInput(field)
}

fn event_type(payload: &[u8]) -> Option<EventType> {
    let raw = payload.get(EVENT_TYPE_OFFSET..EVENT_TYPE_END)?;
    EventType::from_u64(u64::from_be_bytes(raw.try_into().ok()?))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FramePayload<'a> {
    payload: &'a [u8],
    absolute_end: u64,
}

fn scan_frame_payloads(
    frame_bytes: &[u8],
    old_end: u64,
) -> Result<Vec<FramePayload<'_>>, SealedInstallError> {
    if frame_bytes.len() > MAX_GROUP_FRAME_BYTES {
        return Err(SealedInstallError::Frame("group frame bytes"));
    }
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset < frame_bytes.len() {
        let len_end = offset.checked_add(4).ok_or(malformed("frame offset"))?;
        let len_bytes = frame_bytes
            .get(offset..len_end)
            .ok_or(SealedInstallError::Frame("length"))?;
        let payload_len = u32::from_be_bytes(
            len_bytes
                .try_into()
                .map_err(|_| SealedInstallError::Frame("length"))?,
        ) as usize;
        let payload_start = len_end;
        let payload_end = payload_start
            .checked_add(payload_len)
            .ok_or(malformed("frame payload offset"))?;
        let crc_end = payload_end
            .checked_add(4)
            .ok_or(malformed("frame crc offset"))?;
        let payload = frame_bytes
            .get(payload_start..payload_end)
            .ok_or(SealedInstallError::Frame("truncated payload"))?;
        let crc_bytes = frame_bytes
            .get(payload_end..crc_end)
            .ok_or(SealedInstallError::Frame("truncated crc"))?;
        let expected_crc = u32::from_be_bytes(
            crc_bytes
                .try_into()
                .map_err(|_| SealedInstallError::Frame("crc shape"))?,
        );
        if payload_len == 0 || crc32c(payload) != expected_crc {
            return Err(SealedInstallError::Frame("crc"));
        }
        let relative_end = u64::try_from(crc_end).map_err(|_| malformed("frame length"))?;
        if u64::try_from(frames.len()).map_err(|_| malformed("frame count"))? >= MAX_GROUP_FRAMES {
            return Err(SealedInstallError::Frame("group frame count"));
        }
        frames.push(FramePayload {
            payload,
            absolute_end: old_end
                .checked_add(relative_end)
                .ok_or(malformed("frame end overflow"))?,
        });
        offset = crc_end;
    }
    if frames.is_empty() {
        return Err(SealedInstallError::Frame("empty group"));
    }
    Ok(frames)
}

#[derive(Debug)]
struct CandidateProjection {
    event: AuthorityEvent,
    projection: ProjectionBody,
}

fn candidate_projection_body(event: &AuthorityEvent) -> Option<ProjectionBody> {
    match &event.body {
        Body::Projection(projection) => Some((**projection).clone()),
        Body::Policy(PolicyBody::Repo(projection)) => Some((**projection).clone()),
        _ => None,
    }
}

fn candidate_projection_type(event_type: EventType) -> bool {
    matches!(
        event_type,
        EventType::IdentityCommitted
            | EventType::RepoAccepted
            | EventType::ArtifactAccepted
            | EventType::PolicyCommitted
            | EventType::RedactionCommitted
            | EventType::LegalHoldCommitted
    )
}

fn authority_header_len(native: NativeHash) -> usize {
    EVENT_HEADER_FIXED_BYTES.saturating_add(native.width())
}

fn authority_header_prefix(
    payload: &[u8],
    native: NativeHash,
) -> Result<&[u8], SealedInstallError> {
    payload
        .get(..authority_header_len(native))
        .ok_or(SealedInstallError::Frame("event header"))
}

fn authority_header_digest(native: NativeHash, header: &[u8]) -> Vec<u8> {
    native_hash_bytes(native, header)
}

fn be_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn be_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_be_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

type CommittedTipBinding = ([u8; 16], Vec<u8>);

fn committed_tip_binding(
    input: &SealedInstallInput<'_>,
) -> Result<Option<CommittedTipBinding>, SealedInstallError> {
    let old_count = input.group.descriptor().old.count;
    let Some(header) = input.committed_tip_header.as_deref() else {
        return if old_count == 0 {
            Ok(None)
        } else {
            Err(malformed("committedTipHeader"))
        };
    };
    if old_count == 0 || header.len() != authority_header_len(input.native) {
        return Err(malformed("committedTipHeader"));
    }
    let width = u32::try_from(input.native.width()).map_err(|_| malformed("nativeWidth"))?;
    if !header.starts_with(authority_event::TAG)
        || be_u32(header, EVENT_DOMAIN_LEN_OFFSET) != Some(16)
        || be_u32(header, EVENT_PREV_LEN_OFFSET) != Some(width)
        || EventType::from_u64(
            be_u64(header, EVENT_TYPE_OFFSET).ok_or(malformed("committedTipHeader"))?,
        )
        .is_none()
    {
        return Err(malformed("committedTipHeader"));
    }
    let expected_seq = old_count
        .checked_sub(1)
        .ok_or(malformed("committedTipHeader"))?;
    if be_u64(header, EVENT_SEQ_OFFSET) != Some(expected_seq) {
        return Err(malformed("committedTipHeader"));
    }
    let domain_bytes = header
        .get(EVENT_DOMAIN_OFFSET..EVENT_SEQ_OFFSET)
        .ok_or(malformed("committedTipHeader"))?;
    let mut domain = [0u8; 16];
    domain.copy_from_slice(domain_bytes);
    Ok(Some((
        domain,
        authority_header_digest(input.native, header),
    )))
}

fn scan_candidate_projection(
    input: &SealedInstallInput<'_>,
    frames: &[FramePayload<'_>],
) -> Result<CandidateProjection, SealedInstallError> {
    let committed_tip = committed_tip_binding(input)?;
    let mut expected_domain = committed_tip.as_ref().map(|(domain, _)| *domain);
    let mut previous_header_digest = committed_tip.map(|(_, digest)| digest);
    let mut selected = None;
    for (frame_index, frame) in frames.iter().enumerate() {
        let event = authority_event::decode(frame.payload, &input.enabled_profiles)?;
        let frame_index = u64::try_from(frame_index).map_err(|_| malformed("frame index"))?;
        let expected_seq = input
            .group
            .descriptor()
            .old
            .count
            .checked_add(frame_index)
            .ok_or(malformed("event sequence"))?;
        if event.seq != expected_seq {
            return Err(SealedInstallError::Frame("event sequence"));
        }
        if let Some(domain) = expected_domain {
            if event.domain != domain {
                return Err(SealedInstallError::Frame("event domain"));
            }
        } else {
            expected_domain = Some(event.domain);
        }
        match &previous_header_digest {
            Some(expected) if event.prev_header_hash != *expected => {
                return Err(SealedInstallError::Frame("event predecessor"));
            }
            None if !event.prev_header_hash.is_empty() => {
                return Err(SealedInstallError::Frame("event predecessor"));
            }
            _ => {}
        }
        let header = authority_header_prefix(frame.payload, input.native)?;
        previous_header_digest = Some(authority_header_digest(input.native, header));
        if !candidate_projection_type(event.event_type) {
            continue;
        }
        let Some(projection) = candidate_projection_body(&event) else {
            continue;
        };
        if selected.is_some() {
            return Err(SealedInstallError::Frame("candidate projection count"));
        }
        selected = Some(CandidateProjection { event, projection });
    }
    let selected = selected.ok_or(SealedInstallError::Frame("candidate projection"))?;
    if selected.projection.candidate.as_slice() != input.prepared.candidate_native_digest() {
        return Err(malformed("preparedCandidate"));
    }
    Ok(selected)
}

fn validate_continuation_prestate(
    input: &SealedInstallInput<'_>,
    projection: &CandidateProjection,
    exact_terminal_commit: bool,
) -> Result<(), PrepareError> {
    let conditional = input.prepared.conditional_inputs();
    let current = input.install_prestate;
    let original_hwm = current.hwm == input.group.descriptor().old;
    let installed_hwm = current.hwm == input.group.descriptor().new;
    let continued_hwm = tuple_strictly_past(&current.hwm, &input.group.descriptor().new);
    if !original_hwm && !installed_hwm && !continued_hwm {
        return Err(PrepareError::PreconditionFailed(
            pqvcs_server_hosted_types::prepare::PreconditionDimension::Hwm,
        ));
    }
    let original_head = current.head == *conditional.expected_head();
    let installed_land_head = projection.event.event_type == EventType::RepoAccepted
        && current.head.index == projection.projection.repo_index
        && current.head.entry_id == projection.projection.new_head;
    if !original_head && !installed_land_head && !continued_hwm {
        return Err(PrepareError::PreconditionFailed(
            pqvcs_server_hosted_types::prepare::PreconditionDimension::ExpectedHead,
        ));
    }
    if current.head_metadata != conditional.head_object() && !continued_hwm {
        return Err(PrepareError::PreconditionFailed(
            pqvcs_server_hosted_types::prepare::PreconditionDimension::HeadObject,
        ));
    }
    if current.deny_generation != conditional.deny_generation() && !continued_hwm {
        return Err(PrepareError::PreconditionFailed(
            pqvcs_server_hosted_types::prepare::PreconditionDimension::DenyGeneration,
        ));
    }
    if current.policy_generation != conditional.policy_generation() && !continued_hwm {
        return Err(PrepareError::PreconditionFailed(
            pqvcs_server_hosted_types::prepare::PreconditionDimension::PolicyGeneration,
        ));
    }
    let _ = exact_terminal_commit;
    let _ = conditional;
    Ok(())
}

fn validate_conditional(
    input: &SealedInstallInput<'_>,
    projection: &CandidateProjection,
    already_installed: bool,
    exact_terminal_commit: bool,
) -> Result<(), SealedInstallError> {
    let conditional = input.prepared.conditional_inputs();
    if already_installed {
        validate_continuation_prestate(input, projection, exact_terminal_commit)?;
    } else {
        conditional.validate_install_prestate(input.install_prestate)?;
    }
    if conditional.old_hwm() != &input.group.descriptor().old {
        return Err(malformed("conditional.oldHwm"));
    }
    if conditional.deny_generation() != input.group.descriptor().deny_generation
        || input.group.lease_deny_generation() != conditional.deny_generation()
    {
        return Err(malformed("denyGeneration"));
    }
    let quota = conditional.quota();
    if quota.reservation != input.quota_reservation.id()
        || quota.generation != input.quota_reservation.generation()
        || quota.generations != input.quota_reservation.generations()
    {
        return Err(malformed("quotaCondition"));
    }
    let usage = conditional.usage();
    if usage.obligation != input.usage_reservation.id
        || usage.sequence != input.usage_reservation.sequence
    {
        return Err(malformed("usageCondition"));
    }
    if input.usage_reservation.domain != input.quota_reservation.scope().domain()
        || input.usage_reservation.account != input.quota_reservation.scope().account()
        || input.usage_reservation.domain != projection.event.domain
    {
        return Err(malformed("usageScope"));
    }
    Ok(())
}

fn tuple_at_or_past(
    current: &pqvcs_server_ops::group_boundary::Tuple,
    mark: &pqvcs_server_ops::group_boundary::Tuple,
) -> bool {
    current == mark || tuple_strictly_past(current, mark)
}

fn tuple_strictly_past(
    current: &pqvcs_server_ops::group_boundary::Tuple,
    mark: &pqvcs_server_ops::group_boundary::Tuple,
) -> bool {
    current != mark && current.count >= mark.count && current.end >= mark.end
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn encode_binding_charge(
    out: &mut Vec<u8>,
    charge: &pqvcs_server_ops::unpublished_work::WorkCharge,
) {
    put_u64(out, charge.journal_frames);
    put_u64(out, charge.event_bytes);
    put_u64(out, charge.referenced_bytes);
    put_u64(out, charge.proof_replay_bytes);
    put_u64(out, charge.history_bytes);
}

fn put_binding_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u64(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn closed_run_binding_digest(
    input: &SealedInstallInput<'_>,
    run_input: &ClosedRunAdmissionInput<'_>,
) -> Vec<u8> {
    let mut preimage = b"pqvcs/sealed-install-binding/closed-run/v1 ".to_vec();
    put_u64(&mut preimage, run_input.disposition as u64);
    put_u64(&mut preimage, run_input.journal_seq);
    put_u64(&mut preimage, run_input.request_outcome);
    put_binding_bytes(&mut preimage, run_input.native_hash.name());
    put_binding_bytes(&mut preimage, run_input.action_id.alg.name());
    put_binding_bytes(&mut preimage, &run_input.action_id.digest);
    put_binding_bytes(&mut preimage, &run_input.boundary.ctx.domain);
    match run_input.boundary.ctx.repo {
        Some(repo) => put_binding_bytes(&mut preimage, &repo),
        None => put_binding_bytes(&mut preimage, &[]),
    }
    put_binding_bytes(&mut preimage, &run_input.boundary.run);
    put_binding_bytes(&mut preimage, run_input.grant_id);
    put_binding_bytes(&mut preimage, &run_input.boundary.grant);
    put_binding_bytes(&mut preimage, &run_input.boundary.terminal_op);
    put_u64(&mut preimage, run_input.boundary.terminal_type);
    put_u64(&mut preimage, input.terminal_generation);
    native_hash_bytes(input.native, &preimage)
}

fn install_binding_bytes(input: &SealedInstallInput<'_>) -> Vec<u8> {
    let mut out = b"pqvcs/sealed-install-binding/v1\0".to_vec();
    let quota = input.quota_reservation;
    out.extend_from_slice(quota.id().as_bytes());
    put_u64(&mut out, quota.generation());
    put_u64(&mut out, quota.generations().account);
    put_u64(&mut out, quota.generations().tenant);
    let usage = input.usage_reservation;
    out.extend_from_slice(usage.id.as_bytes());
    put_u64(&mut out, usage.sequence);
    put_u64(
        &mut out,
        input.prepared.conditional_inputs().usage().generation,
    );
    put_u64(&mut out, input.terminal_generation);
    for charge in [
        &input.consumed_headroom.safety,
        &input.consumed_headroom.settlement,
        &input.consumed_headroom.idle,
        &input.consumed_headroom.monitor,
    ] {
        encode_binding_charge(&mut out, charge);
    }
    if let Some(run_input) = input.closed_run.as_ref() {
        out.push(1);
        out.extend_from_slice(&closed_run_binding_digest(input, run_input));
    } else {
        out.push(0);
    }
    out
}

fn native_hash_bytes(native: NativeHash, bytes: &[u8]) -> Vec<u8> {
    match native {
        NativeHash::Sha384 => aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, bytes),
        NativeHash::Sha512 => aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA512, bytes),
    }
    .as_ref()
    .to_vec()
}

fn validate_seal_binding(
    input: &SealedInstallInput<'_>,
    frames: &[FramePayload<'_>],
    candidate: &CandidateProjection,
) -> Result<(), SealedInstallError> {
    let seal_count = frames
        .iter()
        .filter(|frame| event_type(frame.payload) == Some(EventType::IssuanceSealed))
        .count();
    let is_land = candidate.event.event_type == EventType::RepoAccepted;
    if input.kind == SealedInstallKind::NonLand {
        if is_land || input.land_seal.is_some() || seal_count != 0 || input.closed_run.is_some() {
            return Err(malformed("nonLandSeal"));
        }
        return Ok(());
    }
    if !is_land {
        return Err(malformed("landProjection"));
    }
    let land_input = input.land_seal.ok_or(malformed("missingPreseal"))?;
    let land_envelope = envelope_v2::decode(land_input.land_envelope_bytes, input.native)?;
    let land_hash = native_hash_bytes(input.native, land_input.land_envelope_bytes);
    let preseal = land_input.preseal;
    if seal_count != 1 {
        return Err(SealedInstallError::Frame("seal count"));
    }
    if preseal.binding().fence != input.prepared.conditional_inputs().head_object().fence {
        return Err(PresealError::FenceMismatch.into());
    }
    if preseal.binding().reserved_prefix.root != land_input.prefix_root {
        return Err(PresealError::ReservedPrefixMismatch.into());
    }

    let mut found = false;
    for pair in frames.windows(2) {
        let land_frame = pair
            .first()
            .ok_or(SealedInstallError::Frame("land frame"))?;
        let seal_frame = pair.get(1).ok_or(SealedInstallError::Frame("seal frame"))?;
        if event_type(seal_frame.payload) != Some(EventType::IssuanceSealed) {
            continue;
        }
        if event_type(land_frame.payload) != Some(EventType::RepoAccepted) {
            return Err(SealedInstallError::Frame("seal predecessor"));
        }
        let land_event = authority_event::decode(land_frame.payload, &input.enabled_profiles)?;
        let Body::Projection(projection) = &land_event.body else {
            return Err(SealedInstallError::Frame("land body"));
        };
        if projection.envelope_digest != land_hash
            || projection.repo != land_envelope.repo
            || projection.journal_log != land_envelope.journal
        {
            return Err(SealedInstallError::Frame("land envelope binding"));
        }
        let seal = authority_event::decode(seal_frame.payload, &input.enabled_profiles)?;
        if seal.seq
            != preseal
                .seq()
                .checked_add(1)
                .ok_or(malformed("preseal sequence"))?
        {
            return Err(SealedInstallError::Frame("seal sequence"));
        }
        if preseal.binding().reserved_prefix.count != seal.seq
            || preseal.binding().reserved_prefix.end != land_frame.absolute_end
        {
            return Err(PresealError::ReservedPrefixMismatch.into());
        }
        let pin = ReceiptPin {
            domain: land_envelope.domain,
            repo: land_envelope.repo,
            journal_log: land_envelope.journal,
            repo_log: land_input.repo_log,
        };
        let receipt = land_receipt::decode(preseal.payload(), &input.enabled_profiles, &pin)?;
        let receipt_payload_hash = native_hash_bytes(input.native, preseal.payload());
        let receipt_signature_hash = native_hash_bytes(input.native, preseal.signature());
        check_seal(&SealCheck {
            land_event: &land_event,
            land_envelope: &land_envelope,
            land_hash: &land_hash,
            seal: Some(&seal),
            receipt: &receipt,
            native: input.native,
            receipt_payload_hash: &receipt_payload_hash,
            receipt_signature_hash: &receipt_signature_hash,
            prefix_root: land_input.prefix_root,
        })?;
        found = true;
    }
    if !found {
        return Err(SealedInstallError::Frame("adjacent seal"));
    }
    if input.group.descriptor().new.count <= preseal.binding().reserved_prefix.count
        || input.group.descriptor().new.end <= preseal.binding().reserved_prefix.end
    {
        return Err(malformed("descriptor seal position"));
    }
    Ok(())
}

fn validate_closed_run_binding(
    input: &SealedInstallInput<'_>,
    run_input: &ClosedRunAdmissionInput<'_>,
    candidate: &CandidateProjection,
) -> Result<(), SealedInstallError> {
    if candidate.event.event_type != EventType::RepoAccepted {
        return Err(malformed("closedRunBinding"));
    }
    let expected_native = match input.native {
        NativeHash::Sha384 => pqvcs_server_foundation::rec_codec::HashAlg::Sha384,
        NativeHash::Sha512 => pqvcs_server_foundation::rec_codec::HashAlg::Sha512,
    };
    let projection = &candidate.projection;
    if run_input.native_hash != expected_native
        || run_input.journal_seq != candidate.event.seq
        || run_input.action_id.digest != projection.candidate
        || run_input.action.domain != candidate.event.domain
        || run_input.action.scope.repo_id != projection.repo
        || run_input.boundary.ctx.journal != projection.journal_log
        || run_input.boundary.ctx.repo != Some(projection.repo)
        || run_input.delegation.ctx.journal != projection.journal_log
        || run_input.delegation.ctx.repo != projection.repo
    {
        return Err(malformed("closedRunBinding"));
    }
    Ok(())
}

fn validate_closed_run_retry_binding(
    record: &pqvcs_server_governance::closed_run_admission::ClosedRunConsumptionRecord,
    run_input: &ClosedRunAdmissionInput<'_>,
    candidate: &CandidateProjection,
) -> Result<(), SealedInstallError> {
    if record.journal_seq != candidate.event.seq
        || record.action_id != *run_input.action_id
        || record.key.scope.repo != candidate.projection.repo
    {
        return Err(malformed("closedRunBinding"));
    }
    Ok(())
}

/// Installs one prepared sealed group under the composed fences.
///
/// This method performs no network or signer wait. Every result of those
/// independent lanes must already have re-entered as typed input before this
/// serialized storage transition starts.
pub fn install_fenced_sealed<G, F, Q, U>(
    lanes: &mut SealedInstallLanes<'_, G, F, Q, U>,
    input: &SealedInstallInput<'_>,
) -> Result<SealedInstallReport, SealedInstallError>
where
    G: GroupInstallLane,
    F: StopFenceLane,
    Q: QuotaCommitLane,
    U: UsageCommitLane,
{
    let conditional = input.prepared.conditional_inputs();
    let frames = scan_frame_payloads(input.group.frame_bytes(), input.group.descriptor().old.end)?;
    let candidate = scan_candidate_projection(input, &frames)?;
    let frame_count = u64::try_from(frames.len()).map_err(|_| malformed("frame count"))?;
    if input.usage_reservation.direct.journal_frames < frame_count {
        return Err(malformed("usageFrameReservation"));
    }
    let group_frame_bytes = u64::try_from(input.group.frame_bytes().len())
        .map_err(|_| malformed("group frame bytes"))?;
    if input.usage_reservation.direct.event_bytes < group_frame_bytes {
        return Err(malformed("usageEventByteReservation"));
    }
    if input.usage_reservation.direct.history_bytes < group_frame_bytes {
        return Err(malformed("usageHistoryByteReservation"));
    }
    let mut group_input = input
        .group
        .clone()
        .with_install_binding(install_binding_bytes(input));
    if input.kind == SealedInstallKind::Land
        && let Some(land_input) = input.land_seal
    {
        group_input = group_input
            .with_additional_checkpoint(land_input.preseal.binding().reserved_prefix.clone());
    }
    if input.quota_reservation.retained().journal_frame_bytes < group_frame_bytes {
        return Err(malformed("quotaJournalFrameReservation"));
    }
    let binding_len = u64::try_from(
        group_input
            .install_binding()
            .ok_or(malformed("installBinding"))?
            .len(),
    )
    .map_err(|_| malformed("installBinding"))?;
    let hash_width = u64::try_from(input.native.width()).map_err(|_| malformed("nativeWidth"))?;
    let descriptor_len = 56u64
        .checked_add(
            hash_width
                .checked_mul(2)
                .ok_or(malformed("descriptorBytes"))?,
        )
        .ok_or(malformed("descriptorBytes"))?;
    let descriptor_binding_bytes = descriptor_len
        .checked_add(binding_len)
        .ok_or(malformed("descriptorBytes"))?;
    if input.quota_reservation.retained().descriptor_bytes < descriptor_binding_bytes {
        return Err(malformed("quotaDescriptorReservation"));
    }
    let already_installed = lanes.group.validate_sealed_group_installed(&group_input)?;
    let exact_terminal_commit = if already_installed {
        lanes
            .quota
            .is_exact_terminal_commit(input.quota_reservation, input.terminal_generation)?
    } else {
        false
    };
    validate_conditional(input, &candidate, already_installed, exact_terminal_commit)?;
    validate_seal_binding(input, &frames, &candidate)?;
    let new_hwm = input.group.descriptor().new.clone();
    let stop_already_advanced = tuple_at_or_past(lanes.stop.current_hwm(), &new_hwm);
    if lanes.stop.current_deny_generation() != conditional.deny_generation()
        && !stop_already_advanced
    {
        return Err(StopPriorityError::FencedPrefixChanged.into());
    }

    let run_plan = match input.closed_run.as_ref() {
        Some(run_input) => {
            validate_closed_run_binding(input, run_input, &candidate)?;
            match lanes.run.transition(run_input.clone())? {
                ClosedRunTransition::Consume(plan) => Some(plan),
                ClosedRunTransition::Retry(record) => {
                    validate_closed_run_retry_binding(&record, run_input, &candidate)?;
                    None
                }
                ClosedRunTransition::NotConsumed(_) => {
                    return Err(malformed("closedRunDisposition"))
                }
            }
        }
        None => None,
    };

    let ordinary_fence = conditional.ordinary_install_fence();
    if stop_already_advanced && !already_installed {
        return Err(StopPriorityError::FencedPrefixChanged.into());
    }
    if !already_installed {
        lanes
            .stop
            .check_ordinary_admission(&ordinary_fence, &new_hwm)?;
    }

    lanes.usage.check_usage_before_group(
        input.usage_reservation,
        input.terminal_generation,
        input.consumed_headroom,
        already_installed,
    )?;
    if already_installed {
        lanes
            .quota
            .check_installed_quota_recovery(input.quota_reservation, input.terminal_generation)?;
    } else {
        lanes.quota.check_quota_before_group(
            input.quota_reservation,
            input.terminal_generation,
            false,
        )?;
    }
    let group_outcome = lanes.group.install_sealed_group(&group_input)?;
    let stop_receipt = if stop_already_advanced {
        if group_outcome != GroupInstallOutcome::AlreadyInstalled {
            return Err(StopPriorityError::FencedPrefixChanged.into());
        }
        None
    } else if already_installed {
        Some(
            lanes
                .stop
                .complete_interrupted_ordinary_fence(&ordinary_fence, new_hwm.clone())?,
        )
    } else {
        Some(
            lanes
                .stop
                .commit_ordinary_fence(&ordinary_fence, new_hwm.clone())?,
        )
    };

    let mut closed_run_consumed = false;
    if let Some(plan) = run_plan {
        match lanes.run.apply(&plan) {
            Ok(()) => closed_run_consumed = true,
            Err(_) => return Err(SealedInstallError::ClosedRunApplyConflict),
        }
    }

    let quota_commit = if already_installed {
        lanes
            .quota
            .commit_installed_quota(input.quota_reservation, input.terminal_generation)?
    } else {
        lanes
            .quota
            .commit_quota_at_final_cas(input.quota_reservation, input.terminal_generation)?
    };
    let usage_commit = lanes.usage.commit_usage_after_hwm(
        conditional.usage().obligation,
        input.terminal_generation,
        input.consumed_headroom,
    )?;

    Ok(SealedInstallReport {
        group_outcome,
        stop_receipt,
        quota_commit,
        usage_commit,
        closed_run_consumed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny_frame(payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(payload);
        out.extend_from_slice(&crc32c(payload).to_be_bytes());
        out
    }

    #[test]
    fn scan_rejects_group_frame_byte_cap_before_metadata_collection() {
        let mut bytes = vec![0xff; MAX_GROUP_FRAME_BYTES + 1];
        bytes[0..4].copy_from_slice(&1u32.to_be_bytes());
        assert!(matches!(
            scan_frame_payloads(&bytes, 0),
            Err(SealedInstallError::Frame("group frame bytes"))
        ));
    }

    #[test]
    fn scan_rejects_frame_after_max_group_frames() {
        let mut bytes = Vec::new();
        for _ in 0..=MAX_GROUP_FRAMES {
            bytes.extend_from_slice(&tiny_frame(b"x"));
        }
        assert!(matches!(
            scan_frame_payloads(&bytes, 0),
            Err(SealedInstallError::Frame("group frame count"))
        ));

        let mut at_cap = Vec::new();
        for _ in 0..MAX_GROUP_FRAMES {
            at_cap.extend_from_slice(&tiny_frame(b"x"));
        }
        let scanned = scan_frame_payloads(&at_cap, 0).expect("cap exactly is accepted");
        assert_eq!(scanned.len(), MAX_GROUP_FRAMES as usize);
    }
}
