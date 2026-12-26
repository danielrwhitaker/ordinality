//! `http-request/v1` wire records (approved wire table 1.21).
//!
//! An HTTP request authentication payload is
//!
//! ```text
//! tag(pqvcs/http-request/v1) || SH || CTX || U(method) || B(route)
//! || ID(body) || D(token) || D(nonce) || U(expiresMs)
//! ```
//!
//! `U` is a big-endian `u64`, `N` a big-endian `u32`, `B(x)` is `N(len)||x`,
//! `D` is a 16-byte `B`, `ID` is `B("sha384"|"sha512")||B(digest)`, `SH` is
//! `B(profile)||B(algorithm)||L(B(48-byte component Key_ID))`, and `CTX` is
//! `D(domain)||D(journal)||B(repo)||D(targetLog)||U(policyEpoch)`. In `CTX`,
//! `repo` is empty only for a domain operation; otherwise it is exactly the 16
//! raw repository bytes.
//!
//! The record is authentication evidence for one API request only. It is never
//! a log record and admission gives no log rights. Signature verification and
//! the signer-role/purpose rules are outside this byte codec: the detached
//! signature package is not part of this payload.
//!
//! The pure codec cannot mint or consume server state. [`Expect`] therefore
//! pins the server challenge binding for the current TLS session and principal
//! (`method`, `route`, `body` and `token`; `ctx.policyEpoch` pins the epoch),
//! the verification time, and the pre-state consumption flags. A conforming
//! server must atomically consume a successfully verified token before dispatch
//! and retain the redeemed nonce until expiry. A consumed token or reused nonce
//! is reported as `StaleNonce`; an HTTP adapter can translate a resent token
//! whose payload differs from the original to status 422. A request carried on
//! a 0-RTT connection is refused as `NotEnabled` at tag offset 0.
//!
//! The wire table does not define a more precise route grammar. This module
//! uses the URI path form needed to make the stated canonical rules objective:
//! ASCII, rooted at `/`, no empty segments apart from the root itself, no `.`
//! or `..` segments, no query/percent/fragment bytes, and only unreserved or
//! URI path characters. A non-canonical route is `InvalidValue` at the first
//! byte of the route length prefix, as the row's "route length" position says.

#![warn(missing_docs)]

use crate::field_wire::{
    decode_signed_header, encode_signed_header, impl_extended_error_label, put_b, put_u,
    BaseErrorLabel, FieldWireError, Reader, SignedHeaderPolicy,
};
use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::config::{Profile, ProfileSet};

/// Exact record tag, including its terminal NUL (22 bytes).
pub const TAG: &[u8] = b"pqvcs/http-request/v1\0";
/// Width of every `D` identifier and of a nonempty repository identifier in `CTX`.
pub const CTX_ID_LEN: usize = 16;
/// Width of a component Key_ID.
pub const KEY_ID_LEN: usize = 48;
/// Digest width for SHA-384 object IDs.
pub const SHA384_DIGEST_LEN: usize = 48;
/// Digest width for SHA-512 object IDs.
pub const SHA512_DIGEST_LEN: usize = 64;

#[doc(hidden)]
pub const SH_PROFILE_CONTENT_OFFSET: usize = 26;
const SIGNED_HEADER_POLICY: SignedHeaderPolicy = SignedHeaderPolicy {
    bounded: false,
    reject_adjacent_duplicate_key_ids: true,
};

/// Refusal labels used by this wire format, from table section 3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorLabel {
    /// The record tag does not match this format.
    UnknownRecord,
    /// The record's capability, era, carrier, purpose, transport, or profile is not enabled.
    NotEnabled,
    /// Input ends inside a fixed-width scalar or length prefix.
    Truncated,
    /// Bytes remain after the final field.
    TrailingBytes,
    /// A length or count exceeds the remaining input or a stated bound.
    Malformed,
    /// A value is outside its closed set, range or canonical form.
    InvalidValue,
    /// A bound context or pinned field differs from its pin.
    ScopeMismatch,
    /// The token or nonce was already consumed, or the request is expired.
    StaleNonce,
}

impl ErrorLabel {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => BaseErrorLabel::UnknownRecord.code(),
            Self::NotEnabled => BaseErrorLabel::NotEnabled.code(),
            Self::Truncated => BaseErrorLabel::Truncated.code(),
            Self::TrailingBytes => BaseErrorLabel::TrailingBytes.code(),
            Self::Malformed => BaseErrorLabel::Malformed.code(),
            Self::InvalidValue => BaseErrorLabel::InvalidValue.code(),
            Self::ScopeMismatch => BaseErrorLabel::ScopeMismatch.code(),
            Self::StaleNonce => "ERR_WIRE_STALE_NONCE",
        }
    }
}

impl_extended_error_label!(ErrorLabel);

/// A wire refusal with the table field name and decisive byte offset.
pub type WireError = FieldWireError<ErrorLabel>;

impl crate::field_wire::FieldWireDomainError for ErrorLabel {
    fn into_domain_error(error: WireError) -> DomainError {
        let reason = match error.label {
            ErrorLabel::NotEnabled => RefusalReason::CapabilityUnavailable,
            ErrorLabel::ScopeMismatch => match error.field {
                "ctx.domain" => RefusalReason::AuthorityDomainMismatch,
                "ctx.repo" => RefusalReason::RepoLogMismatch,
                "ctx.journal" | "ctx.targetLog" => RefusalReason::LogIdMismatch,
                "ctx.policyEpoch" => RefusalReason::AuthorityEraMismatch,
                _ => RefusalReason::MalformedInput,
            },
            ErrorLabel::UnknownRecord
            | ErrorLabel::Truncated
            | ErrorLabel::TrailingBytes
            | ErrorLabel::Malformed
            | ErrorLabel::InvalidValue
            | ErrorLabel::StaleNonce => RefusalReason::MalformedInput,
        };
        DomainError::refused(reason)
    }
}

/// Signature algorithm and validated signed header (`SH`) shared across v2 wire formats.
pub use crate::field_wire::{SignatureAlgorithm, SignedHeader};

pub(crate) const fn expected_signed_header_key_count(profile: Profile) -> usize {
    match profile {
        Profile::Strict => 1,
        Profile::Default => 2,
    }
}

pub(crate) fn adjacent_duplicate_key_id(
    previous: Option<[u8; KEY_ID_LEN]>,
    key_id: [u8; KEY_ID_LEN],
) -> bool {
    previous == Some(key_id)
}

/// Whether a signed header has the shape required by the `http-request/v1` wire rules.
#[doc(hidden)]
pub fn valid_signed_header_shape(header: &SignedHeader) -> bool {
    if header.algorithm.profile() != header.profile
        || header.key_ids.len() != expected_signed_header_key_count(header.profile)
    {
        return false;
    }
    let mut previous = None;
    for key_id in &header.key_ids {
        if adjacent_duplicate_key_id(previous, *key_id) {
            return false;
        }
        previous = Some(*key_id);
    }
    true
}

/// Hash algorithm named by the request body `ID`.
pub use pqvcs_server_foundation::rec_codec::HashAlg as HashAlgorithm;

/// A typed digest of the actual request entity, including an empty entity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BodyId {
    /// Hash algorithm.
    pub algorithm: HashAlgorithm,
    /// Raw digest bytes, exactly the width required by `algorithm`.
    pub digest: Vec<u8>,
}

/// The request context (`CTX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ctx {
    /// Authority domain identifier.
    pub domain: [u8; CTX_ID_LEN],
    /// Domain journal identifier.
    pub journal: [u8; CTX_ID_LEN],
    /// Raw 16-byte repository identifier, or `None` for a domain operation.
    pub repo: Option<[u8; CTX_ID_LEN]>,
    /// Target log identifier.
    pub target_log: [u8; CTX_ID_LEN],
    /// Policy epoch.
    pub policy_epoch: u64,
}

/// Verifier pins supplied to decoding.
///
/// The method, route, body and token are the server challenge binding for the
/// current TLS session and principal. `token_consumed` and `nonce_redeemed`
/// describe the pre-state before this request. `now_ms` is supplied by the
/// verifier because this core reads no wall clock; a request is expired when
/// `expiresMs <= now_ms`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// Expected context, including the challenge's epoch.
    pub ctx: Ctx,
    /// Actual HTTP method of the request being authenticated.
    pub method: Method,
    /// Actual canonical ASCII path of the request being authenticated.
    pub route: Vec<u8>,
    /// Digest of the actual request entity, including an empty entity.
    pub body: BodyId,
    /// One-use server challenge minted for this binding.
    pub token: [u8; CTX_ID_LEN],
    /// Whether this token was already consumed in the pre-state.
    pub token_consumed: bool,
    /// Whether this nonce was already redeemed for the same challenge scope.
    pub nonce_redeemed: bool,
    /// Verification time in milliseconds since the Unix epoch.
    pub now_ms: u64,
    /// Whether the request arrived on a 0-RTT connection.
    pub zero_rtt: bool,
}

/// HTTP method discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Method {
    /// 1: POST.
    Post,
    /// 2: PUT.
    Put,
    /// 3: DELETE.
    Delete,
}

impl Method {
    /// Wire discriminant.
    pub const fn code(self) -> u64 {
        match self {
            Self::Post => 1,
            Self::Put => 2,
            Self::Delete => 3,
        }
    }

    fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Post),
            2 => Some(Self::Put),
            3 => Some(Self::Delete),
            _ => None,
        }
    }
}

/// A decoded `http-request/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Signed header of the human signer.
    pub signed_header: SignedHeader,
    /// Request context.
    pub ctx: Ctx,
    /// HTTP method.
    pub method: Method,
    /// Canonical ASCII API path.
    pub route: Vec<u8>,
    /// Digest of the actual request entity.
    pub body: BodyId,
    /// Server one-use challenge token.
    pub token: [u8; CTX_ID_LEN],
    /// Client nonce retained until expiry.
    pub nonce: [u8; CTX_ID_LEN],
    /// Expiry time in milliseconds since the Unix epoch.
    pub expires_ms: u64,
}

impl HttpRequest {
    /// Decodes exactly one canonical payload against the verifier's pins.
    pub fn decode(bytes: &[u8], expect: &Expect) -> Result<Self, WireError> {
        let mut reader = Reader::new(bytes);
        reader.tag(TAG)?;
        if expect.zero_rtt {
            return Err(WireError::new(ErrorLabel::NotEnabled, "tag", 0));
        }
        let signed_header = decode_signed_header(&mut reader, SIGNED_HEADER_POLICY)?;
        let ctx = decode_ctx(&mut reader, expect)?;

        let (method_code, method_at) = reader.u("method")?;
        let method = Method::from_code(method_code)
            .ok_or_else(|| WireError::new(ErrorLabel::InvalidValue, "method", method_at))?;
        if method != expect.method {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "method",
                method_at,
            ));
        }

        let route_span = reader.b("route")?;
        if !canonical_route(route_span.bytes) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "route",
                route_span.prefix,
            ));
        }
        if route_span.bytes != expect.route {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "route",
                route_span.content,
            ));
        }
        let route = route_span.bytes.to_vec();

        let (body, body_alg_at, body_digest_at) = decode_body_id(&mut reader)?;
        if body.algorithm != expect.body.algorithm {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "body.alg",
                body_alg_at,
            ));
        }
        if body.digest != expect.body.digest {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "body.digest",
                body_digest_at,
            ));
        }

        let token_span = reader.fixed_b(CTX_ID_LEN, "token")?;
        let token = array16(token_span.bytes);
        if token != expect.token {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "token",
                token_span.content,
            ));
        }
        if expect.token_consumed {
            return Err(WireError::new(
                ErrorLabel::StaleNonce,
                "token",
                token_span.content,
            ));
        }

        let nonce_span = reader.fixed_b(CTX_ID_LEN, "nonce")?;
        let nonce = array16(nonce_span.bytes);
        if expect.nonce_redeemed {
            return Err(WireError::new(
                ErrorLabel::StaleNonce,
                "nonce",
                nonce_span.content,
            ));
        }

        let (expires_ms, expires_at) = reader.u("expiresMs")?;
        if expires_ms <= expect.now_ms {
            return Err(WireError::new(
                ErrorLabel::StaleNonce,
                "expiresMs",
                expires_at,
            ));
        }
        reader.finish()?;

        Ok(Self {
            signed_header,
            ctx,
            method,
            route,
            body,
            token,
            nonce,
            expires_ms,
        })
    }

    /// Encodes this payload in canonical byte form.
    ///
    /// Public fields make a non-canonical route, wrong digest width or bad
    /// signed-header shape constructible; those are refused rather than emitted.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        out.extend_from_slice(TAG);
        encode_signed_header(&self.signed_header, &mut out, SIGNED_HEADER_POLICY)?;
        encode_ctx(&self.ctx, &mut out)?;
        put_u(&mut out, self.method.code());

        let route_prefix = out.len();
        if !canonical_route(&self.route) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "route",
                route_prefix,
            ));
        }
        put_b(&mut out, &self.route, "route")?;
        encode_body_id(&self.body, &mut out)?;
        put_b(&mut out, &self.token, "token")?;
        put_b(&mut out, &self.nonce, "nonce")?;
        put_u(&mut out, self.expires_ms);
        Ok(out)
    }

    /// Authoritative core admission gate.
    ///
    /// This format has status `core`, so a canonically encodable payload under
    /// an active signed-header profile passes this gate. Request freshness and
    /// challenge binding are enforced when bytes are decoded against [`Expect`];
    /// signature verification, signer role and API-purpose authorization remain
    /// verifier responsibilities. A refusal allocates no state and is deterministic.
    pub fn admit(&self, active: &ProfileSet) -> Result<(), WireError> {
        if !active.contains(self.signed_header.profile) {
            return Err(WireError::new(
                ErrorLabel::NotEnabled,
                "sh.profile",
                SH_PROFILE_CONTENT_OFFSET,
            ));
        }
        self.encode().map(|_| ())
    }
}

fn decode_ctx(reader: &mut Reader<'_>, expect: &Expect) -> Result<Ctx, WireError> {
    let domain = pinned_d(reader, "ctx.domain", &expect.ctx.domain)?;
    let journal = pinned_d(reader, "ctx.journal", &expect.ctx.journal)?;

    let repo_span = reader.b("ctx.repo")?;
    let repo = if repo_span.bytes.is_empty() {
        None
    } else if repo_span.bytes.len() == CTX_ID_LEN {
        Some(array16(repo_span.bytes))
    } else {
        return Err(WireError::new(
            ErrorLabel::Malformed,
            "ctx.repo",
            repo_span.prefix,
        ));
    };
    if repo != expect.ctx.repo {
        return Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            "ctx.repo",
            repo_span.content,
        ));
    }

    let target_log = pinned_d(reader, "ctx.targetLog", &expect.ctx.target_log)?;
    let (policy_epoch, epoch_at) = reader.u("ctx.policyEpoch")?;
    if policy_epoch != expect.ctx.policy_epoch {
        return Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            "ctx.policyEpoch",
            epoch_at,
        ));
    }
    Ok(Ctx {
        domain,
        journal,
        repo,
        target_log,
        policy_epoch,
    })
}

fn encode_ctx(ctx: &Ctx, out: &mut Vec<u8>) -> Result<(), WireError> {
    put_b(out, &ctx.domain, "ctx.domain")?;
    put_b(out, &ctx.journal, "ctx.journal")?;
    match &ctx.repo {
        Some(repo) => put_b(out, repo, "ctx.repo")?,
        None => put_b(out, &[], "ctx.repo")?,
    };
    put_b(out, &ctx.target_log, "ctx.targetLog")?;
    put_u(out, ctx.policy_epoch);
    Ok(())
}

fn pinned_d(
    reader: &mut Reader<'_>,
    field: &'static str,
    expected: &[u8; CTX_ID_LEN],
) -> Result<[u8; CTX_ID_LEN], WireError> {
    let span = reader.fixed_b(CTX_ID_LEN, field)?;
    let value = array16(span.bytes);
    if value == *expected {
        Ok(value)
    } else {
        Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            field,
            span.content,
        ))
    }
}

fn decode_body_id(reader: &mut Reader<'_>) -> Result<(BodyId, usize, usize), WireError> {
    let algorithm_span = reader.b("body.alg")?;
    let algorithm = HashAlgorithm::from_name(algorithm_span.bytes).ok_or_else(|| {
        WireError::new(ErrorLabel::InvalidValue, "body.alg", algorithm_span.content)
    })?;
    let digest_span = reader.fixed_b(algorithm.digest_len(), "body.digest")?;
    Ok((
        BodyId {
            algorithm,
            digest: digest_span.bytes.to_vec(),
        },
        algorithm_span.content,
        digest_span.content,
    ))
}

fn encode_body_id(id: &BodyId, out: &mut Vec<u8>) -> Result<(), WireError> {
    put_b(out, id.algorithm.name(), "body.alg")?;
    let digest_prefix = out.len();
    if id.digest.len() != id.algorithm.digest_len() {
        return Err(WireError::new(
            ErrorLabel::Malformed,
            "body.digest",
            digest_prefix,
        ));
    }
    put_b(out, &id.digest, "body.digest")?;
    Ok(())
}

#[doc(hidden)]
pub fn canonical_route(route: &[u8]) -> bool {
    if !route.iter().all(|byte| route_byte_ok(*byte)) {
        return false;
    }
    if route == b"/" {
        return true;
    }
    if route.first() != Some(&b'/') {
        return false;
    }
    let mut count = 0usize;
    for segment in route.split(|byte| *byte == b'/').skip(1) {
        if segment.is_empty() || segment == b"." || segment == b".." {
            return false;
        }
        count = count.saturating_add(1);
    }
    count != 0
}

fn route_byte_ok(byte: u8) -> bool {
    if !byte.is_ascii() || matches!(byte, b'?' | b'%' | b'#' | b'\\') {
        return false;
    }
    byte == b'/'
        || byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | 0x27
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
}

fn array16(bytes: &[u8]) -> [u8; CTX_ID_LEN] {
    let mut out = [0u8; CTX_ID_LEN];
    for (dst, src) in out.iter_mut().zip(bytes.iter().copied()) {
        *dst = src;
    }
    out
}
