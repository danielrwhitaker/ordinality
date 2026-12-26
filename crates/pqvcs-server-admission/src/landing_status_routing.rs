//! Landing submit/status routing (task 4.10).
//!
//! This module is the sans-I/O route reducer for requests whose HTTP request
//! proof, principal, scope authorization and protected-admission policy have
//! already been evaluated by the caller. It owns no authentication state and
//! never re-executes a retry before consulting the task-3.7 idempotent status
//! lane. Both submit and lookup project durable completion through the single
//! task-4.37 A/B delivery predicate; this module contains no parallel
//! visibility rule.
//!
//! A disconnect is a response-delivery fact only. It does not cancel protected
//! admission, erase an outcome, or authorize replacement response bytes. A
//! later retry selects the first stored outcome and therefore receives the same
//! promise bytes when the predicate makes them visible. Waiting is represented
//! only as a bounded number of caller-driven lane probes before an injected
//! clock deadline; the reducer itself performs no sleeping, locking or network
//! I/O.

use std::fmt;

use aws_lc_rs::digest;

use crate::delivery_predicate::{
    DeliveryAttempt, DeliveryInput, DeliveryPredicate, DeliveryPredicateError, DeliveryReadKind,
    DeliveryVisibility, VerifiedFinalityCursor,
};
use crate::group_install::GroupInstallInput;
use crate::idempotent_status::StoredStatusOutcome;
use pqvcs_server_error::error::DomainError;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_u64, Reader, RecordError, RecordErrorKind, MAX_RECORD_BYTES,
};
use pqvcs_server_governance::request_index::{RequestIntent, RequestScope, RequestToken};
use pqvcs_server_identity::http_request::{BodyId, HashAlgorithm, HttpRequest, Method};
use pqvcs_server_ops::group_boundary::{StorageRole, Tuple};

/// Canonical authenticated landing submission route.
pub const LANDING_SUBMIT_ROUTE: &[u8] = b"/api/v1/lands";
/// Canonical authenticated landing status lookup route.
pub const LANDING_STATUS_ROUTE: &[u8] = b"/api/v1/lands/status";
/// Exact media type adapters must use for the typed status DTO.
///
/// The core deliberately returns typed data rather than performing JSON
/// serialization. This constant freezes the adapter's content type; the `ERR_`
/// values inside the DTO are reason codes, never RFC 9457 problem types.
pub const LANDING_STATUS_MEDIA_TYPE: &str = "application/vnd.pqvcs.land-status+json";
/// Maximum server-permitted logical wait for one routed call.
pub const MAX_LANDING_WAIT_MS: u64 = 5_000;
/// Maximum number of additional lane probes after the first evaluation.
pub const MAX_LANDING_POLLS: u32 = 16;
/// Maximum encoded route body bytes.
pub const MAX_LANDING_BODY_BYTES: usize = MAX_RECORD_BYTES;
/// Maximum opaque hold identifier bytes carried in a status DTO.
pub const MAX_HOLD_ID_BYTES: usize = 128;

const SUBMIT_BODY_TAG: &[u8] = b"pqvcs/landing-submit/v1\0";
const STATUS_BODY_TAG: &[u8] = b"pqvcs/landing-status/v1\0";
const BODY_VERSION: u64 = 1;
const HTTP_OK: u16 = 200;
const HTTP_ACCEPTED: u16 = 202;
const HTTP_BAD_REQUEST: u16 = 400;
const HTTP_FORBIDDEN: u16 = 403;
const HTTP_NOT_FOUND: u16 = 404;
const HTTP_METHOD_NOT_ALLOWED: u16 = 405;
const HTTP_PAYLOAD_TOO_LARGE: u16 = 413;
const HTTP_UNPROCESSABLE: u16 = 422;
const HTTP_INTERNAL_ERROR: u16 = 500;
const HTTP_UNAVAILABLE: u16 = 503;

fn malformed(error: RecordError) -> LandingRoutingError {
    LandingRoutingError::MalformedBody {
        kind: error.kind,
        position: error.offset,
    }
}

/// Encoded submit body presented as the authenticated HTTP entity.
///
/// The canonical payload is the unsigned operation payload whose equality is
/// deduplicated by the request index. The signed intent is the exact signed
/// representation first offered for that payload; signature verification and
/// protected-admission interpretation remain upstream lane responsibilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandingSubmitBody {
    token: RequestToken,
    canonical_payload: Vec<u8>,
    signed_intent: Vec<u8>,
}

impl LandingSubmitBody {
    /// Constructs a submit body with a nonempty canonical payload and signed intent.
    pub fn new(
        token: RequestToken,
        canonical_payload: Vec<u8>,
        signed_intent: Vec<u8>,
    ) -> Result<Self, LandingRoutingError> {
        if canonical_payload.is_empty() || signed_intent.is_empty() {
            return Err(LandingRoutingError::MalformedBody {
                kind: RecordErrorKind::Malformed,
                position: 0,
            });
        }
        Ok(Self {
            token,
            canonical_payload,
            signed_intent,
        })
    }

    /// Stable client-selected idempotency token.
    pub const fn token(&self) -> RequestToken {
        self.token
    }

    /// Exact canonical unsigned payload bytes.
    pub fn canonical_payload(&self) -> &[u8] {
        &self.canonical_payload
    }

    /// Exact signed first-intent representation offered by this caller.
    pub fn signed_intent(&self) -> &[u8] {
        &self.signed_intent
    }
}

/// Encoded status lookup body. The canonical payload is required so a reused
/// token naming different request bytes is a 422 conflict rather than a miss.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandingStatusBody {
    token: RequestToken,
    canonical_payload: Vec<u8>,
}

impl LandingStatusBody {
    /// Constructs a lookup body.
    pub fn new(
        token: RequestToken,
        canonical_payload: Vec<u8>,
    ) -> Result<Self, LandingRoutingError> {
        if canonical_payload.is_empty() {
            return Err(LandingRoutingError::MalformedBody {
                kind: RecordErrorKind::Malformed,
                position: 0,
            });
        }
        Ok(Self {
            token,
            canonical_payload,
        })
    }

    /// Stable client-selected idempotency token.
    pub const fn token(&self) -> RequestToken {
        self.token
    }

    /// Exact canonical unsigned payload bytes.
    pub fn canonical_payload(&self) -> &[u8] {
        &self.canonical_payload
    }
}

/// Encodes one canonical submit body.
pub fn encode_submit_body(body: &LandingSubmitBody) -> Result<Vec<u8>, RecordError> {
    let mut out = Vec::new();
    out.extend_from_slice(SUBMIT_BODY_TAG);
    put_u64(&mut out, BODY_VERSION);
    put_b(&mut out, body.token().as_bytes())?;
    put_b(&mut out, body.canonical_payload())?;
    put_b(&mut out, body.signed_intent())?;
    check_record_size(&out)?;
    Ok(out)
}

/// Encodes one canonical status lookup body.
pub fn encode_status_body(body: &LandingStatusBody) -> Result<Vec<u8>, RecordError> {
    let mut out = Vec::new();
    out.extend_from_slice(STATUS_BODY_TAG);
    put_u64(&mut out, BODY_VERSION);
    put_b(&mut out, body.token().as_bytes())?;
    put_b(&mut out, body.canonical_payload())?;
    check_record_size(&out)?;
    Ok(out)
}

/// Decodes exactly one canonical submit body.
pub fn decode_submit_body(bytes: &[u8]) -> Result<LandingSubmitBody, LandingRoutingError> {
    check_record_size(bytes).map_err(malformed)?;
    let mut reader = Reader::new(bytes);
    reader.tag(SUBMIT_BODY_TAG).map_err(malformed)?;
    reader.u64_in(&[BODY_VERSION]).map_err(malformed)?;
    let token_bytes = reader.d().map_err(malformed)?;
    let payload = reader.b().map_err(malformed)?;
    if payload.bytes.is_empty() {
        return Err(LandingRoutingError::MalformedBody {
            kind: RecordErrorKind::Malformed,
            position: payload.prefix(),
        });
    }
    let signed = reader.b().map_err(malformed)?;
    if signed.bytes.is_empty() {
        return Err(LandingRoutingError::MalformedBody {
            kind: RecordErrorKind::Malformed,
            position: signed.prefix(),
        });
    }
    reader.finish().map_err(malformed)?;
    LandingSubmitBody::new(
        RequestToken::from_array(token_bytes),
        payload.bytes.to_vec(),
        signed.bytes.to_vec(),
    )
}

/// Decodes exactly one canonical status lookup body.
pub fn decode_status_body(bytes: &[u8]) -> Result<LandingStatusBody, LandingRoutingError> {
    check_record_size(bytes).map_err(malformed)?;
    let mut reader = Reader::new(bytes);
    reader.tag(STATUS_BODY_TAG).map_err(malformed)?;
    reader.u64_in(&[BODY_VERSION]).map_err(malformed)?;
    let token_bytes = reader.d().map_err(malformed)?;
    let payload = reader.b().map_err(malformed)?;
    if payload.bytes.is_empty() {
        return Err(LandingRoutingError::MalformedBody {
            kind: RecordErrorKind::Malformed,
            position: payload.prefix(),
        });
    }
    reader.finish().map_err(malformed)?;
    LandingStatusBody::new(
        RequestToken::from_array(token_bytes),
        payload.bytes.to_vec(),
    )
}

/// Bounded caller-visible wait. Zero is valid and means evaluate once without
/// an additional lane probe. The reducer never converts this into an unbounded
/// sleep; a transport adapter owns any actual scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BoundedWait {
    max_wait_ms: u64,
    max_polls: u32,
}

impl BoundedWait {
    /// Constructs a wait under the server caps.
    pub fn new(max_wait_ms: u64, max_polls: u32) -> Result<Self, LandingRoutingError> {
        if max_wait_ms > MAX_LANDING_WAIT_MS {
            return Err(LandingRoutingError::WaitBudgetExceeded("maxWaitMs"));
        }
        if max_polls > MAX_LANDING_POLLS {
            return Err(LandingRoutingError::WaitBudgetExceeded("maxPolls"));
        }
        Ok(Self {
            max_wait_ms,
            max_polls,
        })
    }

    /// Evaluate once and return pending if no terminal response is available.
    pub const fn none() -> Self {
        Self {
            max_wait_ms: 0,
            max_polls: 0,
        }
    }

    /// Logical deadline width in milliseconds.
    pub const fn max_wait_ms(self) -> u64 {
        self.max_wait_ms
    }

    /// Number of additional probes permitted after the first evaluation.
    pub const fn max_polls(self) -> u32 {
        self.max_polls
    }
}

/// Input to either landing route. `request` must already be cryptographically
/// authenticated and authorized by the caller; this reducer verifies only the
/// route-local binding facts it relies on.
#[derive(Debug, Clone, Copy)]
pub struct LandingRouteInput<'a> {
    /// Already authenticated HTTP request payload.
    pub request: &'a HttpRequest,
    /// Exact entity bytes whose digest is pinned by `request.body`.
    pub entity_body: &'a [u8],
    /// Native storage role of the log being served. There is no runtime parallel
    /// implementation; this fact selects the one predicate's visibility rule.
    pub role: StorageRole,
    /// Bounded wait granted by deployment policy.
    pub wait: BoundedWait,
    /// Whether response delivery has already been lost. Submission is not cancelled.
    pub disconnected: bool,
}

/// Stable attempt identity available before a durable payload digest exists in
/// this reducer. The idempotency lane remains the authority for equality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LandingAttemptRef {
    scope: RequestScope,
    token: RequestToken,
}

impl LandingAttemptRef {
    /// Constructs an attempt reference.
    pub const fn new(scope: RequestScope, token: RequestToken) -> Self {
        Self { scope, token }
    }

    /// Stable token scope.
    pub const fn scope(self) -> RequestScope {
        self.scope
    }

    /// Stable idempotency token.
    pub const fn token(self) -> RequestToken {
        self.token
    }
}

/// Opaque continuation handle returned in a 202 DTO. It carries no authority:
/// the status link still requires authentication, authorization and the exact
/// canonical payload. Equality is deterministic so identical retries do not see
/// a freshly minted handle.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OpaqueNext([u8; 16]);

impl OpaqueNext {
    /// Derives the route-local opaque handle from the stable idempotency token.
    pub const fn from_token(token: RequestToken) -> Self {
        Self(*token.as_bytes())
    }

    /// Borrows the opaque bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Lowercase hexadecimal rendering for adapters.
    pub fn hex(self) -> String {
        pqvcs_server_foundation::id::hex_lower(&self.0)
    }
}

impl fmt::Debug for OpaqueNext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpaqueNext({})", self.hex())
    }
}

/// Why a durable non-final hold exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HoldReason {
    /// Durable quarantine hold.
    Quarantine,
    /// Durable secret-detection hold.
    SecretDetected,
}

impl HoldReason {
    /// Exact stable reason code required in the public status DTO.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Quarantine => "ERR_QUARANTINE_HELD",
            Self::SecretDetected => "ERR_SECRET_DETECTED",
        }
    }
}

/// Durable non-final hold reported by protected admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableHold {
    reason: HoldReason,
    hold_id: Vec<u8>,
}

impl DurableHold {
    /// Constructs a hold with nonempty bounded opaque identifier bytes.
    pub fn new(reason: HoldReason, hold_id: Vec<u8>) -> Result<Self, LandingRoutingError> {
        if hold_id.is_empty() || hold_id.len() > MAX_HOLD_ID_BYTES {
            return Err(LandingRoutingError::LaneInconsistent("holdId"));
        }
        Ok(Self { reason, hold_id })
    }

    /// Stable hold reason.
    pub const fn reason(&self) -> HoldReason {
        self.reason
    }

    /// Opaque durable hold identifier bytes.
    pub fn hold_id(&self) -> &[u8] {
        &self.hold_id
    }
}

/// Durable admission rejection reported without converting it into a receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableRejection {
    code: &'static str,
    http_status: u16,
}

impl DurableRejection {
    /// Constructs a rejection with an `ERR_` reason and client-visible 4xx status.
    pub fn new(code: &'static str, http_status: u16) -> Result<Self, LandingRoutingError> {
        if !code.starts_with("ERR_") || !(400..=499).contains(&http_status) {
            return Err(LandingRoutingError::LaneInconsistent("rejection"));
        }
        Ok(Self { code, http_status })
    }

    /// Stable original reason code.
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Exact HTTP status for this durable rejection.
    pub const fn http_status(&self) -> u16 {
        self.http_status
    }
}

/// Verified installed completion returned by protected admission. The exact
/// response bytes are candidate completion bytes only until the idempotent
/// status lane accepts or replays the first outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledLanding {
    group: GroupInstallInput,
    response_bytes: Vec<u8>,
}

impl InstalledLanding {
    /// Constructs a completion with nonempty exact response bytes.
    pub fn new(
        group: GroupInstallInput,
        response_bytes: Vec<u8>,
    ) -> Result<Self, LandingRoutingError> {
        if response_bytes.is_empty() {
            return Err(LandingRoutingError::LaneInconsistent("responseBytes"));
        }
        Ok(Self {
            group,
            response_bytes,
        })
    }

    /// Complete group input already verified by protected admission.
    pub const fn group(&self) -> &GroupInstallInput {
        &self.group
    }

    /// Exact candidate response bytes.
    pub fn response_bytes(&self) -> &[u8] {
        &self.response_bytes
    }
}

/// Protected-admission probe state. Pending is not a durable rejection and is
/// never serialized as a receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionProbe {
    /// No durable terminal admission state is visible yet.
    Pending,
    /// A durable non-final hold exists.
    Held(DurableHold),
    /// A durable rejection exists and keeps its original reason.
    Rejected(DurableRejection),
    /// A verified group installation completed.
    Completed(Box<InstalledLanding>),
}

/// Boundary supplied by the missing-protected-admission composition owner.
/// Implementations must already have applied scope concealment, authorization,
/// quota and candidate validation. A retry must remain idempotent.
pub trait LandingAdmissionLane {
    /// Begins or repeats one authenticated intent.
    fn begin_or_repeat(
        &mut self,
        intent: &RequestIntent,
    ) -> Result<AdmissionProbe, LandingRoutingError>;

    /// Polls the current protected-admission state without re-executing it.
    fn poll(&mut self, attempt: LandingAttemptRef) -> Result<AdmissionProbe, LandingRoutingError>;

    /// Returns the newest verified finality cursor visible to this authorized caller.
    fn verified_finality(
        &mut self,
        attempt: LandingAttemptRef,
    ) -> Result<Option<VerifiedFinalityCursor>, LandingRoutingError>;
}

/// Boundary over the task-3.7 idempotent status index.
pub trait LandingStatusLane {
    /// Reads an existing outcome without inserting a request intent.
    fn lookup_stored(
        &mut self,
        scope: RequestScope,
        token: RequestToken,
        canonical_payload: &[u8],
    ) -> Result<Option<StoredStatusOutcome>, LandingRoutingError>;

    /// Finishes or replays the immutable first outcome for an authenticated intent.
    fn finish_stored(
        &mut self,
        intent: &RequestIntent,
        completion: &InstalledLanding,
    ) -> Result<StoredStatusOutcome, LandingRoutingError>;
}

/// Injected monotonic clock. The reducer never reads ambient time.
pub trait LandingClock {
    /// Current time in milliseconds.
    fn now_ms(&mut self) -> u64;
}

impl<F> LandingClock for F
where
    F: FnMut() -> u64,
{
    fn now_ms(&mut self) -> u64 {
        self()
    }
}

/// Exact routing failure. Structural positions are zero when the fact comes
/// from an already decoded authenticated request rather than a body codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LandingRoutingError {
    /// Route entity malformed at the exact byte position.
    MalformedBody {
        /// Codec kind.
        kind: RecordErrorKind,
        /// Zero-based decisive byte position.
        position: usize,
    },
    /// Authenticated request used a method other than POST.
    MethodMismatch {
        /// Position in the already decoded outer request, or zero for a state error.
        position: usize,
    },
    /// Authenticated request named a different canonical route.
    RouteMismatch {
        /// Position in the already decoded outer request, or zero for a state error.
        position: usize,
    },
    /// Actual entity bytes exceed the hard route cap before any lookup or mutation.
    BodyTooLarge {
        /// First byte position beyond the accepted prefix.
        position: usize,
    },
    /// Actual entity bytes do not match the digest bound by the authenticated request.
    BodyDigestMismatch {
        /// Position in the already decoded outer request, or zero for a state error.
        position: usize,
    },
    /// Route scope required by the idempotency lane is absent or inconsistent.
    ScopeMismatch(&'static str),
    /// Caller requested a wait beyond the server cap.
    WaitBudgetExceeded(&'static str),
    /// Injected clock moved backwards or the deadline overflowed.
    ClockRegression {
        /// Previously observed time.
        previous_ms: u64,
        /// Newly observed time.
        now_ms: u64,
    },
    /// Same idempotency token was offered with different canonical payload bytes.
    TokenPayloadMismatch,
    /// Protected-admission lane refused or failed.
    AdmissionLane(&'static str),
    /// Idempotent-status lane refused or failed.
    StatusLane(&'static str),
    /// A lane returned internally inconsistent terminal facts.
    LaneInconsistent(&'static str),
    /// The single delivery predicate refused contradictory or malformed facts.
    Delivery(DeliveryPredicateError),
}

impl LandingRoutingError {
    /// Exact byte position where one is meaningful; state errors use zero.
    pub const fn position(&self) -> Option<usize> {
        match self {
            Self::MalformedBody { position, .. }
            | Self::MethodMismatch { position }
            | Self::RouteMismatch { position }
            | Self::BodyTooLarge { position }
            | Self::BodyDigestMismatch { position } => Some(*position),
            _ => None,
        }
    }

    /// Adapter-visible HTTP status for a routing refusal.
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::MalformedBody { .. } | Self::BodyDigestMismatch { .. } => HTTP_BAD_REQUEST,
            Self::BodyTooLarge { .. } => HTTP_PAYLOAD_TOO_LARGE,
            Self::MethodMismatch { .. } => HTTP_METHOD_NOT_ALLOWED,
            Self::RouteMismatch { .. } => HTTP_NOT_FOUND,
            Self::ScopeMismatch(_) => HTTP_FORBIDDEN,
            Self::WaitBudgetExceeded(_) => HTTP_BAD_REQUEST,
            Self::TokenPayloadMismatch => HTTP_UNPROCESSABLE,
            Self::AdmissionLane(_) | Self::StatusLane(_) => HTTP_UNAVAILABLE,
            Self::ClockRegression { .. } | Self::LaneInconsistent(_) | Self::Delivery(_) => {
                HTTP_INTERNAL_ERROR
            }
        }
    }

    /// Stable machine-readable routing code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedBody { .. } => "ERR_LANDING_BODY_MALFORMED",
            Self::MethodMismatch { .. } => "ERR_LANDING_METHOD_MISMATCH",
            Self::RouteMismatch { .. } => "ERR_LANDING_ROUTE_MISMATCH",
            Self::BodyTooLarge { .. } => "ERR_LANDING_BODY_TOO_LARGE",
            Self::BodyDigestMismatch { .. } => "ERR_LANDING_BODY_DIGEST_MISMATCH",
            Self::ScopeMismatch(_) => "ERR_SCOPE_MISMATCH",
            Self::WaitBudgetExceeded(_) => "ERR_LANDING_WAIT_BOUND",
            Self::ClockRegression { .. } => "ERR_LANDING_CLOCK_REGRESSION",
            Self::TokenPayloadMismatch => "ERR_TOKEN_PAYLOAD_MISMATCH",
            Self::AdmissionLane(_) => "ERR_LANDING_ADMISSION_LANE",
            Self::StatusLane(_) => "ERR_LANDING_STATUS_LANE",
            Self::LaneInconsistent(_) => "ERR_LANDING_LANE_INCONSISTENT",
            Self::Delivery(error) => error.code(),
        }
    }
}

impl fmt::Display for LandingRoutingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for LandingRoutingError {}

impl From<DeliveryPredicateError> for LandingRoutingError {
    fn from(value: DeliveryPredicateError) -> Self {
        Self::Delivery(value)
    }
}

/// Public status kind in the typed DTO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LandingStatusKind {
    /// No visible final completion exists yet.
    Pending,
    /// A durable non-final hold exists.
    Held,
    /// A durable rejection exists.
    Rejected,
    /// Witnessed-final or role-visible stored completion is final for this read.
    WitnessFinalized,
}

impl LandingStatusKind {
    /// Exact public string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Held => "held",
            Self::Rejected => "rejected",
            Self::WitnessFinalized => "WitnessFinalized",
        }
    }
}

/// Typed public landing status DTO. This is never an RFC 9457 problem object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandingStatusDto {
    status: LandingStatusKind,
    code: Option<&'static str>,
    hold_id: Option<Vec<u8>>,
    next: Option<OpaqueNext>,
    status_link: Option<Vec<u8>>,
    exposed_prefix: Option<VerifiedFinalityCursor>,
    land_head: Option<Tuple>,
    promise: Option<Vec<u8>>,
}

impl LandingStatusDto {
    /// Exact public status string discriminator.
    pub const fn status(&self) -> LandingStatusKind {
        self.status
    }

    /// Stable reason code when one is part of the status contract.
    pub const fn code(&self) -> Option<&'static str> {
        self.code
    }

    /// Opaque hold identifier for held status.
    pub fn hold_id(&self) -> Option<&[u8]> {
        self.hold_id.as_deref()
    }

    /// Opaque continuation handle for non-final status.
    pub const fn next(&self) -> Option<OpaqueNext> {
        self.next
    }

    /// Authorized status link.
    pub fn status_link(&self) -> Option<&[u8]> {
        self.status_link.as_deref()
    }

    /// Last verified finalized public prefix exposed to this authorized caller.
    pub fn exposed_prefix(&self) -> Option<&VerifiedFinalityCursor> {
        self.exposed_prefix.as_ref()
    }

    /// Visible stored land head, present only for a final stored completion.
    pub fn land_head(&self) -> Option<&Tuple> {
        self.land_head.as_ref()
    }

    /// Exact first stored promise bytes, present only when final and visible.
    pub fn promise_bytes(&self) -> Option<&[u8]> {
        self.promise.as_deref()
    }
}

/// HTTP response metadata plus typed DTO. Serialization belongs to the adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandingHttpResponse {
    http_status: u16,
    media_type: &'static str,
    body: LandingStatusDto,
}

impl LandingHttpResponse {
    /// Exact HTTP status.
    pub const fn http_status(&self) -> u16 {
        self.http_status
    }

    /// Exact media type.
    pub const fn media_type(&self) -> &'static str {
        self.media_type
    }

    /// Typed status DTO.
    pub const fn body(&self) -> &LandingStatusDto {
        &self.body
    }
}

/// Route output. A disconnected caller receives no response bytes, but the
/// continuation handle remains derivable from the same authenticated retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LandingRouteOutcome {
    /// Response bytes are authorized for delivery.
    Respond(Box<LandingHttpResponse>),
    /// The transport disconnected before response delivery; admission was not cancelled.
    Disconnected {
        /// Stable opaque continuation handle.
        next: OpaqueNext,
    },
}

struct WaitWindow {
    deadline_ms: u64,
    remaining_polls: u32,
    last_ms: u64,
}

impl WaitWindow {
    fn begin<C: LandingClock>(
        clock: &mut C,
        wait: BoundedWait,
    ) -> Result<Self, LandingRoutingError> {
        let now = clock.now_ms();
        let deadline_ms = now
            .checked_add(wait.max_wait_ms())
            .ok_or(LandingRoutingError::WaitBudgetExceeded("deadlineMs"))?;
        Ok(Self {
            deadline_ms,
            remaining_polls: wait.max_polls(),
            last_ms: now,
        })
    }

    /// Consumes one poll slot when time remains. False means return the pending DTO.
    fn begin_poll<C: LandingClock>(&mut self, clock: &mut C) -> Result<bool, LandingRoutingError> {
        if self.remaining_polls == 0 || self.last_ms >= self.deadline_ms {
            return Ok(false);
        }
        let now = clock.now_ms();
        if now < self.last_ms {
            return Err(LandingRoutingError::ClockRegression {
                previous_ms: self.last_ms,
                now_ms: now,
            });
        }
        self.last_ms = now;
        if now >= self.deadline_ms {
            return Ok(false);
        }
        self.remaining_polls = self
            .remaining_polls
            .checked_sub(1)
            .ok_or(LandingRoutingError::LaneInconsistent("polls"))?;
        Ok(true)
    }
}

fn digest_matches(body_id: &BodyId, bytes: &[u8]) -> bool {
    let algorithm = match body_id.algorithm {
        HashAlgorithm::Sha384 => &digest::SHA384,
        HashAlgorithm::Sha512 => &digest::SHA512,
    };
    body_id.digest.as_slice() == digest::digest(algorithm, bytes).as_ref()
}

fn validate_request_binding(
    request: &HttpRequest,
    expected_route: &[u8],
    entity_body: &[u8],
) -> Result<(), LandingRoutingError> {
    if request.method != Method::Post {
        return Err(LandingRoutingError::MethodMismatch { position: 0 });
    }
    if request.route.as_slice() != expected_route {
        return Err(LandingRoutingError::RouteMismatch { position: 0 });
    }
    if entity_body.len() > MAX_LANDING_BODY_BYTES {
        return Err(LandingRoutingError::BodyTooLarge {
            position: MAX_LANDING_BODY_BYTES,
        });
    }
    if !digest_matches(&request.body, entity_body) {
        return Err(LandingRoutingError::BodyDigestMismatch { position: 0 });
    }
    Ok(())
}

fn scope_from_request(request: &HttpRequest) -> Result<RequestScope, LandingRoutingError> {
    let Some(repo) = request.ctx.repo else {
        return Err(LandingRoutingError::ScopeMismatch("repo"));
    };
    Ok(RequestScope::new(
        request.ctx.domain,
        request.ctx.target_log,
        repo,
    ))
}

fn validate_finality_scope(
    scope: RequestScope,
    cursor: &Option<VerifiedFinalityCursor>,
) -> Result<(), LandingRoutingError> {
    if let Some(cursor) = cursor {
        if cursor.domain != *scope.domain() {
            return Err(LandingRoutingError::ScopeMismatch("finality.domain"));
        }
        if cursor.repo_log != *scope.repo_log() {
            return Err(LandingRoutingError::ScopeMismatch("finality.repoLog"));
        }
    }
    Ok(())
}

fn response(http_status: u16, body: LandingStatusDto) -> LandingHttpResponse {
    LandingHttpResponse {
        http_status,
        media_type: LANDING_STATUS_MEDIA_TYPE,
        body,
    }
}

fn pending_response(
    exposed_prefix: Option<VerifiedFinalityCursor>,
    next: OpaqueNext,
) -> LandingHttpResponse {
    response(
        HTTP_ACCEPTED,
        LandingStatusDto {
            status: LandingStatusKind::Pending,
            code: None,
            hold_id: None,
            next: Some(next),
            status_link: Some(LANDING_STATUS_ROUTE.to_vec()),
            exposed_prefix,
            land_head: None,
            promise: None,
        },
    )
}

fn held_response(
    hold: &DurableHold,
    exposed_prefix: Option<VerifiedFinalityCursor>,
    next: OpaqueNext,
) -> LandingHttpResponse {
    response(
        HTTP_ACCEPTED,
        LandingStatusDto {
            status: LandingStatusKind::Held,
            code: Some(hold.reason().code()),
            hold_id: Some(hold.hold_id().to_vec()),
            next: Some(next),
            status_link: Some(LANDING_STATUS_ROUTE.to_vec()),
            exposed_prefix,
            land_head: None,
            promise: None,
        },
    )
}

fn rejected_response(rejection: &DurableRejection) -> LandingHttpResponse {
    response(
        rejection.http_status(),
        LandingStatusDto {
            status: LandingStatusKind::Rejected,
            code: Some(rejection.code()),
            hold_id: None,
            next: None,
            status_link: None,
            exposed_prefix: None,
            land_head: None,
            promise: None,
        },
    )
}

struct ProjectedResponse {
    response: LandingHttpResponse,
    final_visible: bool,
}

fn project_stored_response(
    stored: &StoredStatusOutcome,
    role: StorageRole,
    finality: Option<&VerifiedFinalityCursor>,
    next: OpaqueNext,
) -> Result<ProjectedResponse, LandingRoutingError> {
    let attempt = DeliveryAttempt::from(stored);
    let dto = DeliveryPredicate::project(DeliveryInput {
        role,
        read: DeliveryReadKind::Status,
        attempt: &attempt,
        finality,
    })?;
    match dto.visibility() {
        DeliveryVisibility::Final => {
            let promise = dto
                .promise_bytes()
                .ok_or(LandingRoutingError::LaneInconsistent("promise"))?
                .to_vec();
            Ok(ProjectedResponse {
                response: response(
                    HTTP_OK,
                    LandingStatusDto {
                        status: LandingStatusKind::WitnessFinalized,
                        code: None,
                        hold_id: None,
                        next: None,
                        status_link: None,
                        exposed_prefix: dto.finality().cloned(),
                        land_head: dto.hwm().cloned(),
                        promise: Some(promise),
                    },
                ),
                final_visible: true,
            })
        }
        DeliveryVisibility::PendingCompletion | DeliveryVisibility::HeldForFinality => {
            Ok(ProjectedResponse {
                response: pending_response(dto.finality().cloned(), next),
                final_visible: false,
            })
        }
    }
}

fn emit(
    response: LandingHttpResponse,
    disconnected: bool,
    next: OpaqueNext,
) -> LandingRouteOutcome {
    if disconnected {
        LandingRouteOutcome::Disconnected { next }
    } else {
        LandingRouteOutcome::Respond(Box::new(response))
    }
}

#[allow(clippy::too_many_arguments)]
fn drive_submit<A, S, C>(
    input: LandingRouteInput<'_>,
    intent: &RequestIntent,
    attempt: LandingAttemptRef,
    mut probe: AdmissionProbe,
    mut stored: Option<StoredStatusOutcome>,
    mut finality: Option<VerifiedFinalityCursor>,
    admission: &mut A,
    outcomes: &mut S,
    clock: &mut C,
) -> Result<LandingRouteOutcome, LandingRoutingError>
where
    A: LandingAdmissionLane,
    S: LandingStatusLane,
    C: LandingClock,
{
    let next = OpaqueNext::from_token(attempt.token());
    let mut window = WaitWindow::begin(clock, input.wait)?;
    loop {
        let mut terminal_response: Option<LandingHttpResponse> = None;
        match &probe {
            AdmissionProbe::Completed(completion) => {
                let finished = outcomes.finish_stored(intent, completion)?;
                stored = Some(finished);
            }
            AdmissionProbe::Held(hold) => {
                terminal_response = Some(held_response(hold, finality.clone(), next));
            }
            AdmissionProbe::Rejected(rejection) => {
                terminal_response = Some(rejected_response(rejection));
            }
            AdmissionProbe::Pending => {}
        }
        if let Some(response) = terminal_response {
            return Ok(emit(response, input.disconnected, next));
        }

        let mut pending = pending_response(finality.clone(), next);
        if let Some(stored_outcome) = &stored {
            let projected =
                project_stored_response(stored_outcome, input.role, finality.as_ref(), next)?;
            if projected.final_visible {
                return Ok(emit(projected.response, input.disconnected, next));
            }
            pending = projected.response;
        }

        if input.disconnected {
            return Ok(LandingRouteOutcome::Disconnected { next });
        }
        if !window.begin_poll(clock)? {
            return Ok(emit(pending, input.disconnected, next));
        }
        probe = admission.poll(attempt)?;
        finality = admission.verified_finality(attempt)?;
        validate_finality_scope(attempt.scope(), &finality)?;
    }
}

/// Routes an authenticated landing submission.
///
/// The first operation after validation is a read of the immutable status lane.
/// Only a miss invokes protected admission. Completion is committed through
/// the same immutable lane before visibility is projected, so a disconnect or
/// retry never causes replacement response bytes to be manufactured.
pub fn route_authenticated_submit<A, S, C>(
    input: LandingRouteInput<'_>,
    admission: &mut A,
    outcomes: &mut S,
    clock: &mut C,
) -> Result<LandingRouteOutcome, LandingRoutingError>
where
    A: LandingAdmissionLane,
    S: LandingStatusLane,
    C: LandingClock,
{
    validate_request_binding(input.request, LANDING_SUBMIT_ROUTE, input.entity_body)?;
    let body = decode_submit_body(input.entity_body)?;
    let scope = scope_from_request(input.request)?;
    let attempt = LandingAttemptRef::new(scope, body.token());
    let finality = admission.verified_finality(attempt)?;
    validate_finality_scope(scope, &finality)?;

    let intent = RequestIntent::new(
        scope,
        body.token(),
        body.canonical_payload().to_vec(),
        body.signed_intent().to_vec(),
    )
    .map_err(|_| LandingRoutingError::LaneInconsistent("requestIntent"))?;

    if let Some(stored) = outcomes.lookup_stored(scope, body.token(), body.canonical_payload())? {
        return drive_submit(
            input,
            &intent,
            attempt,
            AdmissionProbe::Pending,
            Some(stored),
            finality,
            admission,
            outcomes,
            clock,
        );
    }

    let probe = admission.begin_or_repeat(&intent)?;
    drive_submit(
        input, &intent, attempt, probe, None, finality, admission, outcomes, clock,
    )
}

/// Routes an authenticated landing status lookup.
///
/// Lookup is read-only with respect to the request index. If protected
/// admission reports completion but no immutable first outcome exists, the
/// response remains pending: this route does not invent or reconstruct receipt
/// bytes outside the task-3.7 lane.
pub fn route_authenticated_lookup<A, S, C>(
    input: LandingRouteInput<'_>,
    admission: &mut A,
    outcomes: &mut S,
    clock: &mut C,
) -> Result<LandingRouteOutcome, LandingRoutingError>
where
    A: LandingAdmissionLane,
    S: LandingStatusLane,
    C: LandingClock,
{
    validate_request_binding(input.request, LANDING_STATUS_ROUTE, input.entity_body)?;
    let body = decode_status_body(input.entity_body)?;
    let scope = scope_from_request(input.request)?;
    let attempt = LandingAttemptRef::new(scope, body.token());
    let next = OpaqueNext::from_token(body.token());
    let mut finality = admission.verified_finality(attempt)?;
    validate_finality_scope(scope, &finality)?;
    let mut probe = admission.poll(attempt)?;
    let mut window = WaitWindow::begin(clock, input.wait)?;

    loop {
        let stored = outcomes.lookup_stored(scope, body.token(), body.canonical_payload())?;
        let mut pending = pending_response(finality.clone(), next);
        if let Some(stored_outcome) = &stored {
            let projected =
                project_stored_response(stored_outcome, input.role, finality.as_ref(), next)?;
            if projected.final_visible {
                return Ok(emit(projected.response, input.disconnected, next));
            }
            pending = projected.response;
        }

        match &probe {
            AdmissionProbe::Held(hold) => {
                return Ok(emit(
                    held_response(hold, finality.clone(), next),
                    input.disconnected,
                    next,
                ));
            }
            AdmissionProbe::Rejected(rejection) => {
                return Ok(emit(rejected_response(rejection), input.disconnected, next));
            }
            AdmissionProbe::Pending | AdmissionProbe::Completed(_) => {}
        }

        if input.disconnected {
            return Ok(LandingRouteOutcome::Disconnected { next });
        }
        if !window.begin_poll(clock)? {
            return Ok(emit(pending, input.disconnected, next));
        }
        probe = admission.poll(attempt)?;
        finality = admission.verified_finality(attempt)?;
        validate_finality_scope(scope, &finality)?;
    }
}

/// Maps the task-3.7 token/payload mismatch without exposing storage details.
pub fn map_status_lane_error(error: &DomainError) -> LandingRoutingError {
    if matches!(
        error,
        DomainError::Conflict(pqvcs_server_error::error::ConflictKind::TokenPayloadMismatch)
    ) {
        LandingRoutingError::TokenPayloadMismatch
    } else {
        LandingRoutingError::StatusLane("domain")
    }
}

#[cfg(test)]
mod tests;
