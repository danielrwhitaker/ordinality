//! Public HTTP/CLI status mapping (M4 task 4.15, requirement 14.7).
//!
//! This module is the single sans-I/O projection from already evaluated
//! authentication, concealment, landing-status and verification facts to their
//! public status contracts. It performs no transport, filesystem, wall-clock or
//! cryptographic work. In particular it does not authenticate a request and it
//! does not decide whether a resource is concealed; those decisions are inputs
//! produced by tasks 4.35, 4.36, 4.10 and 4.13.
//!
//! The mapping deliberately separates facts that must never collapse into one
//! success flag:
//!
//! * failure to establish an authenticated principal is the uniform HTTP 401
//!   `ERR_AUTH_SIGNATURE` response with `WWW-Authenticate: PQVCS`;
//! * an authenticated but concealed principal/target outcome is the uniform
//!   HTTP 403 `ERR_ACTION_FORBIDDEN` response, with no absent-versus-forbidden
//!   oracle;
//! * a durable hold is the task-4.10 typed status DTO at HTTP 202 with its
//!   stable reason code, hold ID, opaque continuation and authorized status
//!   link, never a receipt; and
//! * offline verification failure is CLI exit 7/`ERR_UNVERIFIED`, while
//!   transport, overload and writes waiting for fresh evidence are exit 6.

use std::fmt;

use crate::delivery_predicate::VerifiedFinalityCursor;
use crate::landing_status_routing::{
    LandingHttpResponse, LandingStatusKind, OpaqueNext, LANDING_STATUS_MEDIA_TYPE,
};
use pqvcs_server_concealment::concealment_acl::{ConcealmentAclError, ConcealmentAclErrorKind};
use pqvcs_server_error::error::{BackendErrorKind, DomainError, StorageFailure};
use pqvcs_server_governance::request_auth::RequestAuthError;
use pqvcs_server_hosted_types::LandNextAction;

/// CLI exit status for a verified success.
pub const CLI_EXIT_SUCCESS: u8 = 0;
/// CLI exit status for an ordinary failed operation.
pub const CLI_EXIT_FAILURE: u8 = 1;
/// CLI exit status for usage, malformed input, unsupported input or token misuse.
pub const CLI_EXIT_USAGE: u8 = 2;
/// CLI exit status for a well-formed conflict or stale precondition.
pub const CLI_EXIT_CONFLICT: u8 = 3;
/// CLI exit status for a durable quarantine hold or missing required review.
pub const CLI_EXIT_HELD_QUARANTINE: u8 = 4;
/// CLI exit status for authentication or authorization refusal.
pub const CLI_EXIT_AUTH: u8 = 5;
/// CLI exit status for transport, overload, or current writes awaiting fresh evidence.
pub const CLI_EXIT_TRANSIENT: u8 = 6;
/// CLI exit status when requested offline verification assurance is not established.
pub const CLI_EXIT_UNVERIFIED: u8 = 7;
/// CLI exit status for secret detection.
pub const CLI_EXIT_SECRET: u8 = 8;

/// Uniform public code when request authentication cannot establish a principal.
pub const PUBLIC_AUTH_ERROR_CODE: &str = "ERR_AUTH_SIGNATURE";
/// Uniform public code for a concealed authenticated action/target refusal.
pub const PUBLIC_ACTION_FORBIDDEN_CODE: &str = "ERR_ACTION_FORBIDDEN";
/// Public code for an offline verification claim whose assurance is absent.
pub const PUBLIC_UNVERIFIED_CODE: &str = "ERR_UNVERIFIED";
/// Exact challenge header name for the 401 response.
pub const PUBLIC_AUTHENTICATE_HEADER: &str = "WWW-Authenticate";
/// Exact challenge scheme for the 401 response.
pub const PUBLIC_AUTHENTICATE_VALUE: &str = "PQVCS";

const HTTP_SUCCESS: u16 = 200;
const HTTP_PAYLOAD_TOO_LARGE: u16 = 413;
const HTTP_ACCEPTED: u16 = 202;
const HTTP_TOO_MANY_REQUESTS: u16 = 429;

fn push_json_string(out: &mut Vec<u8>, value: &str) {
    out.push(b'"');
    for byte in value.as_bytes() {
        match *byte {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x00..=0x1f => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend_from_slice(b"\\u00");
                out.push(HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0'));
                out.push(HEX.get(usize::from(byte & 0x0f)).copied().unwrap_or(b'0'));
            }
            other => out.push(other),
        }
    }
    out.push(b'"');
}

fn json_error_body(code: &str, retry_after_ms: Option<BoundedRetryAfter>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"{\"code\":");
    push_json_string(&mut out, code);
    if let Some(retry_after) = retry_after_ms {
        out.extend_from_slice(b",\"retry_after_ms\":");
        out.extend_from_slice(retry_after.milliseconds().to_string().as_bytes());
    }
    out.push(b'}');
    out
}

/// Nonzero bounded retry delay carried by a transient public status.
///
/// The width is deliberately the same `u32` width used by the canonical busy
/// error in the design. Zero is not a useful retry delay and is refused at
/// construction instead of being serialized as a retry hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BoundedRetryAfter(u32);

impl BoundedRetryAfter {
    /// Constructs a nonzero bounded retry delay in milliseconds.
    pub fn new(milliseconds: u32) -> Result<Self, StatusMappingError> {
        if milliseconds == 0 {
            Err(StatusMappingError::InvalidInput("retryAfterMs"))
        } else {
            Ok(Self(milliseconds))
        }
    }

    /// Retry delay in milliseconds.
    pub const fn milliseconds(self) -> u32 {
        self.0
    }
}

/// Uniform public HTTP error response metadata.
///
/// The response body is deterministic and contains no target path, principal,
/// key material, storage path, OS error text or upstream network detail. In
/// particular every authentication failure that establishes no principal has
/// the same body, and every concealed target/action refusal has the same body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicHttpError {
    http_status: u16,
    code: &'static str,
    authenticate: bool,
    retry_after_ms: Option<BoundedRetryAfter>,
}

impl PublicHttpError {
    fn new(http_status: u16, code: &'static str) -> Self {
        Self {
            http_status,
            code,
            authenticate: false,
            retry_after_ms: None,
        }
    }

    fn authentication() -> Self {
        Self {
            http_status: pqvcs_server_governance::request_auth::REQUEST_AUTH_UNAUTHORIZED_STATUS,
            code: PUBLIC_AUTH_ERROR_CODE,
            authenticate: true,
            retry_after_ms: None,
        }
    }

    fn concealed_action() -> Self {
        Self::new(
            pqvcs_server_concealment::concealment_acl::CONCEALMENT_ACL_CONCEALED_STATUS,
            PUBLIC_ACTION_FORBIDDEN_CODE,
        )
    }

    /// Exact HTTP status.
    pub const fn http_status(&self) -> u16 {
        self.http_status
    }

    /// Stable public reason code.
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Exact challenge header/value pair when required.
    pub fn authenticate_challenge(&self) -> Option<(&'static str, &'static str)> {
        self.authenticate
            .then_some((PUBLIC_AUTHENTICATE_HEADER, PUBLIC_AUTHENTICATE_VALUE))
    }

    /// Bounded retry delay carried by a transient response.
    pub const fn retry_after_ms(&self) -> Option<BoundedRetryAfter> {
        self.retry_after_ms
    }

    /// Canonical deterministic JSON body bytes.
    ///
    /// This is not RFC 9457. Durable non-final admission statuses use the
    /// landing status media type instead; authentication/concealment failures
    /// use this deliberately small uniform body before any repository lookup.
    pub fn body_bytes(&self) -> Vec<u8> {
        json_error_body(self.code, self.retry_after_ms)
    }
}

/// Maps a request-authentication failure without leaking which proof fact failed.
///
/// Every variant that task 4.35 classifies as failure to establish the
/// principal becomes the same 401/`ERR_AUTH_SIGNATURE` response with the exact
/// PQVCS challenge. Non-authentication outcomes retain their already approved
/// status: altered payload after token consumption remains 422, while issuer
/// storage/capacity outcomes remain availability failures rather than proof
/// failures.
pub fn map_request_auth_error(error: &RequestAuthError) -> PublicHttpError {
    if matches!(error, RequestAuthError::PayloadTooLarge) {
        return PublicHttpError::new(HTTP_PAYLOAD_TOO_LARGE, error.code());
    }
    if error.is_unauthorized() {
        return PublicHttpError::authentication();
    }
    PublicHttpError::new(error.http_status(), error.code())
}

/// Maps a concealment-ACL failure without opening an existence oracle.
///
/// `Concealed` already intentionally covers unauthorized scope, absent target
/// and backend permission denial. Its public projection is therefore one
/// fixed 403/`ERR_ACTION_FORBIDDEN` value with no position or storage detail.
/// Malformed-input, invalid-policy and storage-availability failures are not
/// target-existence facts and retain their distinct pre-existing statuses.
pub fn map_concealment_acl_error(error: &ConcealmentAclError) -> PublicHttpError {
    if error.kind() == ConcealmentAclErrorKind::Concealed {
        return PublicHttpError::concealed_action();
    }
    PublicHttpError::new(error.http_status(), error.code())
}

/// Why the mapper rejects inconsistent input rather than manufacturing a status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StatusMappingError {
    /// Caller constructed an internally inconsistent typed input.
    InvalidInput(&'static str),
    /// A non-final landing status carried receipt/promise bytes.
    NonFinalCarriesReceipt,
    /// A final landing status omitted exact stored receipt/promise bytes.
    FinalMissingReceipt,
    /// A durable hold omitted one of its required public fields.
    MissingHeldField(&'static str),
    /// A non-final continuation omitted the opaque next handle or status link.
    MissingNextAction(&'static str),
    /// The HTTP status did not match the typed status kind.
    WrongHttpStatus,
    /// The response media type differed from the pinned status media type.
    WrongMediaType,
}

impl StatusMappingError {
    /// Stable machine-readable mapping error code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "ERR_STATUS_MAPPING_INPUT",
            Self::NonFinalCarriesReceipt => "ERR_STATUS_MAPPING_NONFINAL_RECEIPT",
            Self::FinalMissingReceipt => "ERR_STATUS_MAPPING_FINAL_RECEIPT",
            Self::MissingHeldField(_) => "ERR_STATUS_MAPPING_HELD_FIELD",
            Self::MissingNextAction(_) => "ERR_STATUS_MAPPING_NEXT_ACTION",
            Self::WrongHttpStatus => "ERR_STATUS_MAPPING_HTTP_STATUS",
            Self::WrongMediaType => "ERR_STATUS_MAPPING_MEDIA_TYPE",
        }
    }
}

impl fmt::Display for StatusMappingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(field)
            | Self::MissingHeldField(field)
            | Self::MissingNextAction(field) => write!(f, "{} in {field}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for StatusMappingError {}

/// The next client action in a CLI result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliNextAction {
    /// No further action is useful for this outcome.
    None,
    /// Poll the authorized status link with the opaque continuation handle.
    PollStatus {
        /// Opaque continuation handle copied from the status DTO.
        next: OpaqueNext,
        /// Authorized status link copied from the status DTO.
        status_link: Vec<u8>,
    },
    /// Re-prepare on the actual remote head using the already durable intent.
    ReprepareOnActualHead {
        /// Always true: no new client signature is created for this retry lane.
        without_new_client_signature: bool,
    },
    /// Retry the byte-exact durable intent after the bounded delay.
    RetryExactIntent {
        /// Bounded retry delay.
        retry_after_ms: BoundedRetryAfter,
    },
    /// Show the pinned verified prefix, or explicitly show that none exists.
    ShowPinnedPrefix,
    /// Stop; retrying cannot make this outcome successful.
    Stop,
}

/// One complete machine-readable CLI outcome.
///
/// This is intentionally a single result record. A receipt, proof verdict,
/// hold and authentication failure are mutually exclusive inputs before they
/// reach this type, and the type has no boolean combination that can coerce
/// them into one success flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliResult {
    ok: bool,
    status: Option<LandingStatusKind>,
    code: Option<&'static str>,
    exit_code: u8,
    next_action: CliNextAction,
    verified_prefix: Option<VerifiedFinalityCursor>,
}

impl CliResult {
    fn new(
        ok: bool,
        status: Option<LandingStatusKind>,
        code: Option<&'static str>,
        exit_code: u8,
        next_action: CliNextAction,
    ) -> Self {
        Self {
            ok,
            status,
            code,
            exit_code,
            next_action,
            verified_prefix: None,
        }
    }

    /// Whether the requested operation fully succeeded.
    pub const fn ok(&self) -> bool {
        self.ok
    }

    /// Landing status when the result projects one.
    pub const fn status(&self) -> Option<LandingStatusKind> {
        self.status
    }

    /// Stable public reason code when one exists.
    pub const fn code(&self) -> Option<&'static str> {
        self.code
    }

    /// Exact CLI exit status.
    pub const fn exit_code(&self) -> u8 {
        self.exit_code
    }

    /// Next action the client may take.
    pub fn next_action(&self) -> &CliNextAction {
        &self.next_action
    }

    /// Pinned verified prefix to display for an offline verification outcome.
    pub fn verified_prefix(&self) -> Option<&VerifiedFinalityCursor> {
        self.verified_prefix.as_ref()
    }
}

fn continuation(
    dto: &crate::landing_status_routing::LandingStatusDto,
) -> Result<CliNextAction, StatusMappingError> {
    let next = dto
        .next()
        .ok_or(StatusMappingError::MissingNextAction("next"))?;
    let status_link = dto
        .status_link()
        .ok_or(StatusMappingError::MissingNextAction("statusLink"))?
        .to_vec();
    Ok(CliNextAction::PollStatus { next, status_link })
}

/// Projects the task-4.10 typed status response into exactly one CLI result.
///
/// The function first enforces the public invariants rather than trusting the
/// shape implied by the type: exact status media type, no receipt/promise on a
/// non-final status, and all required hold/continuation fields. A durable hold
/// is `ok=false` and exits 4 for quarantine or 8 for secret detection. Pending
/// work is exit 6 because the write is waiting for fresh evidence/finality; it
/// is never represented as failed offline proof or as success.
pub fn cli_result_for_landing_response(
    response: &LandingHttpResponse,
) -> Result<CliResult, StatusMappingError> {
    if response.media_type() != LANDING_STATUS_MEDIA_TYPE {
        return Err(StatusMappingError::WrongMediaType);
    }
    let dto = response.body();
    let final_receipt = dto.promise_bytes().is_some() || dto.land_head().is_some();
    match dto.status() {
        LandingStatusKind::Held => {
            if response.http_status() != HTTP_ACCEPTED {
                return Err(StatusMappingError::WrongHttpStatus);
            }
            if final_receipt {
                return Err(StatusMappingError::NonFinalCarriesReceipt);
            }
            let code = dto
                .code()
                .ok_or(StatusMappingError::MissingHeldField("code"))?;
            if dto.hold_id().is_none() {
                return Err(StatusMappingError::MissingHeldField("holdId"));
            }
            let next_action = continuation(dto)?;
            let exit_code = match code {
                "ERR_QUARANTINE_HELD" => CLI_EXIT_HELD_QUARANTINE,
                "ERR_SECRET_DETECTED" => CLI_EXIT_SECRET,
                _ => return Err(StatusMappingError::MissingHeldField("code")),
            };
            Ok(CliResult::new(
                false,
                Some(LandingStatusKind::Held),
                Some(code),
                exit_code,
                next_action,
            ))
        }
        LandingStatusKind::Pending => {
            if response.http_status() != HTTP_ACCEPTED {
                return Err(StatusMappingError::WrongHttpStatus);
            }
            if final_receipt {
                return Err(StatusMappingError::NonFinalCarriesReceipt);
            }
            let next_action = continuation(dto)?;
            Ok(CliResult::new(
                false,
                Some(LandingStatusKind::Pending),
                None,
                CLI_EXIT_TRANSIENT,
                next_action,
            ))
        }
        LandingStatusKind::WitnessFinalized => {
            if response.http_status() != HTTP_SUCCESS {
                return Err(StatusMappingError::WrongHttpStatus);
            }
            if !final_receipt || dto.promise_bytes().is_none() {
                return Err(StatusMappingError::FinalMissingReceipt);
            }
            Ok(CliResult::new(
                true,
                Some(LandingStatusKind::WitnessFinalized),
                None,
                CLI_EXIT_SUCCESS,
                CliNextAction::None,
            ))
        }
        LandingStatusKind::Rejected => {
            if final_receipt {
                return Err(StatusMappingError::NonFinalCarriesReceipt);
            }
            let code = dto.code().ok_or(StatusMappingError::InvalidInput("code"))?;
            let exit_code = match code {
                "ERR_REVIEW_REQUIRED" => CLI_EXIT_HELD_QUARANTINE,
                "ERR_SECRET_DETECTED" => CLI_EXIT_SECRET,
                "ERR_TOKEN_PAYLOAD_MISMATCH" => CLI_EXIT_USAGE,
                _ => CLI_EXIT_FAILURE,
            };
            Ok(CliResult::new(
                false,
                Some(LandingStatusKind::Rejected),
                Some(code),
                exit_code,
                CliNextAction::Stop,
            ))
        }
    }
}

/// Projects a requirement-14.4 client land retry decision into one CLI result.
///
/// The classifier in task 4.13 decides the action; this projection only gives
/// that action a stable public code, exit status and machine-readable next
/// action. `RetryExactIntent` requires an explicit bounded retry delay from the
/// caller so the CLI contract never fabricates timing evidence. Re-prepare on
/// the moved head is refused unless the input explicitly preserves the rule
/// that no new client signature is created.
pub fn cli_result_for_land_next_action(
    action: LandNextAction,
    retry_after_ms: Option<BoundedRetryAfter>,
) -> Result<CliResult, StatusMappingError> {
    match action {
        LandNextAction::Complete => Ok(CliResult::new(
            true,
            None,
            None,
            CLI_EXIT_SUCCESS,
            CliNextAction::None,
        )),
        LandNextAction::ReprepareOnActualHead {
            without_new_client_signature,
        } => {
            if !without_new_client_signature {
                return Err(StatusMappingError::InvalidInput(
                    "withoutNewClientSignature",
                ));
            }
            Ok(CliResult::new(
                false,
                None,
                Some("ERR_PRECONDITION_FAILED"),
                CLI_EXIT_CONFLICT,
                CliNextAction::ReprepareOnActualHead {
                    without_new_client_signature,
                },
            ))
        }
        LandNextAction::StopPreconditionFailed => Ok(CliResult::new(
            false,
            None,
            Some("ERR_PRECONDITION_FAILED"),
            CLI_EXIT_CONFLICT,
            CliNextAction::Stop,
        )),
        LandNextAction::StopTokenPayloadMismatch => Ok(CliResult::new(
            false,
            None,
            Some("ERR_CLIENT_TOKEN_PAYLOAD_MISMATCH"),
            CLI_EXIT_USAGE,
            CliNextAction::Stop,
        )),
        LandNextAction::StopAuthorityLost => Ok(CliResult::new(
            false,
            None,
            Some("ERR_CLIENT_AUTHORITY_LOST"),
            CLI_EXIT_AUTH,
            CliNextAction::Stop,
        )),
        LandNextAction::RetryExactIntent => {
            let retry_after_ms =
                retry_after_ms.ok_or(StatusMappingError::InvalidInput("retryAfterMs"))?;
            Ok(CliResult::new(
                false,
                None,
                Some("ERR_CLIENT_RETRY_EXACT_INTENT"),
                CLI_EXIT_TRANSIENT,
                CliNextAction::RetryExactIntent { retry_after_ms },
            ))
        }
        LandNextAction::StopRetryExhausted => Ok(CliResult::new(
            false,
            None,
            Some("ERR_CLIENT_RETRY_EXHAUSTED"),
            CLI_EXIT_TRANSIENT,
            CliNextAction::Stop,
        )),
    }
}

/// Why offline verification assurance was not established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OfflineUnverifiedCause {
    /// Required proof bytes or evidence inputs were missing.
    MissingProof,
    /// Presented proof bytes were invalid for the requested claim.
    InvalidProof,
    /// Evidence parsed, but the required witnessed finality was absent.
    RequiredWitnessMissing,
    /// Integrity or authorization assurance for the requested claim was absent.
    AssuranceNotEstablished,
}

/// Offline verification input supplied after the verifier has finished.
///
/// `Unverified` is used for missing proof, invalid proof, parsed-but-unwitnessed
/// evidence and every other failure to establish the requested assurance. That
/// class is deliberately disjoint from transport/transient obstruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfflineVerificationOutcome {
    /// The requested claim verified.
    Verified {
        /// Pinned verified prefix available for display.
        pinned_prefix: Option<VerifiedFinalityCursor>,
    },
    /// The requested assurance was not established.
    Unverified {
        /// Most precise missing/invalid assurance cause.
        cause: OfflineUnverifiedCause,
        /// Pinned verified prefix available for display, or none.
        pinned_prefix: Option<VerifiedFinalityCursor>,
    },
}

/// Projects offline verification to the CLI table in requirement 14.7.
///
/// Every unverified assurance outcome exits 7 with `ERR_UNVERIFIED`, regardless
/// of whether proof was absent or invalid. The pinned verified prefix is
/// carried for display when one exists; absence is explicit rather than being
/// converted into success. This function has no transient input variant, so a
/// transport failure cannot accidentally be classified as failed offline proof.
pub fn cli_result_for_offline_verification(outcome: &OfflineVerificationOutcome) -> CliResult {
    match outcome {
        OfflineVerificationOutcome::Verified { pinned_prefix } => {
            let mut result =
                CliResult::new(true, None, None, CLI_EXIT_SUCCESS, CliNextAction::None);
            result.verified_prefix = pinned_prefix.clone();
            result
        }
        OfflineVerificationOutcome::Unverified {
            cause: _,
            pinned_prefix,
        } => {
            let mut result = CliResult::new(
                false,
                None,
                Some(PUBLIC_UNVERIFIED_CODE),
                CLI_EXIT_UNVERIFIED,
                CliNextAction::ShowPinnedPrefix,
            );
            result.verified_prefix = pinned_prefix.clone();
            result
        }
    }
}

/// Closed set of transient conditions assigned CLI exit 6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransientKind {
    /// Transport was unavailable, reset, timed out or otherwise did not establish a server outcome.
    Transport,
    /// The server or local scheduler refused current work because of overload or saturation.
    Overload,
    /// Current writes are blocked waiting for fresh evidence or witnessed finality.
    WritesAwaitingFreshEvidence,
}

impl TransientKind {
    /// Stable machine-readable class string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Transport => "transport",
            Self::Overload => "overload",
            Self::WritesAwaitingFreshEvidence => "writes_awaiting_fresh_evidence",
        }
    }
}

/// A typed transient failure supplied by the transport/scheduler adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransientFailure {
    kind: TransientKind,
    code: &'static str,
    retry_after_ms: BoundedRetryAfter,
}

impl TransientFailure {
    /// Constructs a typed transient failure with a stable `ERR_` code and nonzero bounded delay.
    pub fn new(
        kind: TransientKind,
        code: &'static str,
        retry_after_ms: BoundedRetryAfter,
    ) -> Result<Self, StatusMappingError> {
        if !code.starts_with("ERR_") {
            return Err(StatusMappingError::InvalidInput("code"));
        }
        Ok(Self {
            kind,
            code,
            retry_after_ms,
        })
    }

    /// Transient class.
    pub const fn kind(self) -> TransientKind {
        self.kind
    }

    /// Stable existing transient reason code.
    pub const fn code(self) -> &'static str {
        self.code
    }

    /// Bounded retry delay.
    pub const fn retry_after_ms(self) -> BoundedRetryAfter {
        self.retry_after_ms
    }
}

/// Projects transport/scheduler transience to exit 6.
///
/// This is the only construction in this module whose result is based on
/// transport or overload. It never carries `ERR_UNVERIFIED`, so a transient
/// transport failure cannot be reported as a failed offline integrity claim.
pub fn cli_result_for_transient(failure: TransientFailure) -> CliResult {
    CliResult::new(
        false,
        None,
        Some(failure.code()),
        CLI_EXIT_TRANSIENT,
        CliNextAction::RetryExactIntent {
            retry_after_ms: failure.retry_after_ms(),
        },
    )
}

/// Projects transient public HTTP metadata for a write obstruction.
///
/// Overload maps to 429; transport and freshness obstruction map to 503. The
/// same bounded retry delay is present in the typed metadata and deterministic
/// body.
pub fn public_http_error_for_transient(failure: TransientFailure) -> PublicHttpError {
    let status = match failure.kind() {
        TransientKind::Overload => HTTP_TOO_MANY_REQUESTS,
        TransientKind::Transport | TransientKind::WritesAwaitingFreshEvidence => 503,
    };
    let mut out = PublicHttpError::new(status, failure.code());
    out.retry_after_ms = Some(failure.retry_after_ms());
    out
}

/// Classifies a canonical domain error as a transient input when it is one.
///
/// Busy, timeout, unavailable-backend and capacity-exceeded classes are
/// eligible. Proof, authorization, conflict and corruption failures return
/// `false` rather than being laundered into a retry. The caller still chooses
/// the concrete transport/scheduler code and retry bound when constructing
/// [`TransientFailure`].
pub fn domain_error_is_transient(error: DomainError) -> bool {
    match error {
        DomainError::Busy | DomainError::Timeout => true,
        DomainError::Storage(StorageFailure::Busy | StorageFailure::Timeout) => true,
        DomainError::Storage(StorageFailure::Backend(error)) => matches!(
            error.kind(),
            BackendErrorKind::Unavailable | BackendErrorKind::CapacityExceeded
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_concealment::concealment_acl::CONCEALMENT_ACL_CONCEALED_STATUS;
    use pqvcs_server_governance::request_auth::REQUEST_AUTH_UNAUTHORIZED_STATUS;

    fn retry() -> BoundedRetryAfter {
        BoundedRetryAfter::new(250).expect("nonzero retry")
    }

    #[test]
    fn auth_and_concealed_public_errors_are_uniform_and_distinct() {
        let auth = map_request_auth_error(&RequestAuthError::Signature(
            pqvcs_server_identity::certificate_lifecycle::SignatureVerificationRefusal::Invalid,
        ));
        assert_eq!(auth.http_status(), REQUEST_AUTH_UNAUTHORIZED_STATUS);
        assert_eq!(auth.code(), PUBLIC_AUTH_ERROR_CODE);
        assert_eq!(
            auth.authenticate_challenge(),
            Some((PUBLIC_AUTHENTICATE_HEADER, PUBLIC_AUTHENTICATE_VALUE))
        );
        assert_eq!(auth.body_bytes(), br#"{"code":"ERR_AUTH_SIGNATURE"}"#);

        for error in [
            RequestAuthError::UnknownChallenge,
            RequestAuthError::ChallengeExpired,
            RequestAuthError::EarlyData,
            RequestAuthError::BindingMismatch("route"),
            RequestAuthError::TokenConsumed,
            RequestAuthError::NonceReused,
        ] {
            let mapped = map_request_auth_error(&error);
            assert_eq!(mapped, auth, "every no-principal proof failure is uniform");
        }
        let too_large = map_request_auth_error(&RequestAuthError::PayloadTooLarge);
        assert_eq!(too_large.http_status(), 413);
        assert_eq!(too_large.authenticate_challenge(), None);
        assert_ne!(too_large.code(), PUBLIC_AUTH_ERROR_CODE);
        let mismatch = map_request_auth_error(&RequestAuthError::ResentTokenPayloadMismatch);
        assert_eq!(mismatch.http_status(), 422);
        assert_eq!(mismatch.authenticate_challenge(), None);
        assert_ne!(mismatch.code(), PUBLIC_AUTH_ERROR_CODE);

        let concealed = PublicHttpError::concealed_action();
        assert_eq!(concealed.http_status(), CONCEALMENT_ACL_CONCEALED_STATUS);
        assert_eq!(concealed.code(), PUBLIC_ACTION_FORBIDDEN_CODE);
        assert_eq!(concealed.authenticate_challenge(), None);
        assert_eq!(
            concealed.body_bytes(),
            br#"{"code":"ERR_ACTION_FORBIDDEN"}"#
        );
        assert_ne!(auth.http_status(), concealed.http_status());
    }

    #[test]
    fn offline_unverified_is_exit_seven_and_transient_is_exit_six() {
        let unverified =
            cli_result_for_offline_verification(&OfflineVerificationOutcome::Unverified {
                cause: OfflineUnverifiedCause::RequiredWitnessMissing,
                pinned_prefix: None,
            });
        assert!(!unverified.ok());
        assert_eq!(unverified.code(), Some(PUBLIC_UNVERIFIED_CODE));
        assert_eq!(unverified.exit_code(), CLI_EXIT_UNVERIFIED);
        assert_eq!(unverified.next_action(), &CliNextAction::ShowPinnedPrefix);

        let transient = TransientFailure::new(TransientKind::Transport, "ERR_TIMEOUT", retry())
            .expect("valid transient");
        let result = cli_result_for_transient(transient);
        assert!(!result.ok());
        assert_eq!(result.code(), Some("ERR_TIMEOUT"));
        assert_eq!(result.exit_code(), CLI_EXIT_TRANSIENT);
        assert_ne!(result.exit_code(), unverified.exit_code());
        assert_ne!(result.code(), Some(PUBLIC_UNVERIFIED_CODE));

        let http = public_http_error_for_transient(transient);
        assert_eq!(http.http_status(), 503);
        assert_eq!(http.retry_after_ms(), Some(retry()));
    }

    #[test]
    fn transient_input_validation_and_domain_classification_are_closed() {
        assert!(BoundedRetryAfter::new(0).is_err());
        assert!(TransientFailure::new(TransientKind::Transport, "TIMEOUT", retry()).is_err());
        assert!(domain_error_is_transient(DomainError::Busy));
        assert!(domain_error_is_transient(DomainError::Timeout));
        assert!(domain_error_is_transient(DomainError::Storage(
            StorageFailure::Busy,
        )));
        assert!(domain_error_is_transient(DomainError::Storage(
            StorageFailure::Backend(pqvcs_server_error::error::BackendError::new(
                BackendErrorKind::CapacityExceeded,
            )),
        )));
        assert!(!domain_error_is_transient(DomainError::Storage(
            StorageFailure::Backend(pqvcs_server_error::error::BackendError::new(
                BackendErrorKind::Rejected,
            )),
        )));
        assert!(!domain_error_is_transient(DomainError::Conflict(
            pqvcs_server_error::error::ConflictKind::TokenPayloadMismatch,
        )));
    }
}
