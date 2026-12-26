//! M7 hosted transport substrate.
//!
//! The crate deliberately uses a small synchronous socket protocol.  The wire
//! records are length-prefixed, bounded, canonical and independent of HTTP so
//! the same authenticated exchange can be used by the client and operator
//! processes.  A service adapter can sit behind [`ServiceListener`] without
//! taking a dependency on a database or on a runtime.
//!
//! This is the frame, challenge, chunk, deadline and cancellation substrate
//! for qualification. It is not the TLS 1.3 HTTPS reference transport in the
//! M7 design and must not be presented as a production encrypted endpoint.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod framing;
#[cfg(test)]
mod hello_v2_tests;
pub mod tls;

use aws_lc_rs::digest::{digest, SHA384};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

#[cfg(test)]
use crate::framing::sign_parts;
use crate::framing::{
    decode_hello, descriptor_from_bytes, encode_auth_frame_bytes, encode_hello_v1_bytes,
    encode_hello_v2, sign_auth_request, sign_auth_response,
};

/// Maximum encoded frame size, including the frame body but excluding the
/// four-byte socket length prefix.
pub const MAX_FRAME_BYTES: usize = 1_048_576;
/// Maximum application payload carried in one request or response.
pub const MAX_PAYLOAD_BYTES: usize = MAX_FRAME_BYTES - 256;
/// Maximum chunk bytes.
pub const MAX_CHUNK_BYTES: usize = 64 * 1024;
/// Exact request tag.
pub const REQUEST_TAG: &[u8] = b"pqvcs/hostedrequest/v1\0";
/// Exact response tag.
pub const RESPONSE_TAG: &[u8] = b"pqvcs/hostedresponse/v1\0";
const CHALLENGE_TAG: &[u8] = b"pqvcs/hostedchallenge/v1\0";
const HELLO_TAG: &[u8] = b"pqvcs/hostedhello/v1\0";
const CHUNK_TAG: &[u8] = b"pqvcs/hostedchunk/v1\0";
const SIGNATURE_TAG: &[u8] = b"pqvcs/hosted-auth/v1\0";
const ERROR_TAG: &[u8] = b"pqvcs/hostederror/v1\0";

/// Wire protocol version used for the initial `HELLO` frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HelloVersion {
    /// Legacy `pqvcs/hostedhello/v1\0` frame carrying the full encoded request.
    V1,
    /// Compact `pqvcs/hostedhello/v2\0` frame carrying only identity, scope, and digest.
    #[default]
    V2,
}
const ID_BYTES: usize = 16;
const DEFAULT_CHALLENGE_MS: u64 = 30_000;
const MAX_CHALLENGE_LIFETIME_MS: u64 = 60_000;
const MAX_ACTIVE_CHALLENGES: usize = 4_096;
const MAX_REDEEMED_NONCES: usize = 65_536;
pub(crate) const IO_POLL_INTERVAL: Duration = Duration::from_millis(50);
/// Default server-side idle timeout between keep-alive requests on one stream.
pub const DEFAULT_SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default maximum number of requests served on one persistent connection.
pub const DEFAULT_SERVER_MAX_REQUESTS: usize = 256;
/// Default maximum total lifetime of one persistent server connection.
pub const DEFAULT_SERVER_MAX_LIFETIME: Duration = Duration::from_secs(60);
/// Default maximum number of idle connections retained per client pool.
pub const DEFAULT_CLIENT_MAX_IDLE: usize = 8;
/// Default client-side idle TTL for pooled connections (shorter than server idle timeout).
pub const DEFAULT_CLIENT_IDLE_TTL: Duration = Duration::from_secs(3);
/// Default maximum total age of a pooled client connection before retirement.
pub const DEFAULT_CLIENT_MAX_AGE: Duration = Duration::from_secs(45);

/// Server-side keep-alive bounds enforced on every persistent framed stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepAliveConfig {
    /// Maximum idle time waiting between requests on an open connection.
    pub idle_timeout: Duration,
    /// Maximum number of requests served on a single connection.
    pub max_requests: usize,
    /// Maximum total lifetime of a single connection from accept to close.
    pub max_lifetime: Duration,
}

impl Default for KeepAliveConfig {
    fn default() -> Self {
        Self {
            idle_timeout: DEFAULT_SERVER_IDLE_TIMEOUT,
            max_requests: DEFAULT_SERVER_MAX_REQUESTS,
            max_lifetime: DEFAULT_SERVER_MAX_LIFETIME,
        }
    }
}

impl KeepAliveConfig {
    /// Single-request mode used by `serve_once` so one-shot callers exit immediately.
    pub(crate) const fn single_request() -> Self {
        Self {
            idle_timeout: Duration::ZERO,
            max_requests: 1,
            max_lifetime: DEFAULT_SERVER_MAX_LIFETIME,
        }
    }
}

/// Client-side bounded idle connection pool settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientPoolConfig {
    /// Maximum number of idle connections retained in the pool.
    pub max_idle: usize,
    /// Maximum idle duration before a pooled connection is discarded.
    pub idle_ttl: Duration,
    /// Maximum total age of a pooled connection before it is retired.
    pub max_age: Duration,
}

impl Default for ClientPoolConfig {
    fn default() -> Self {
        Self {
            max_idle: DEFAULT_CLIENT_MAX_IDLE,
            idle_ttl: DEFAULT_CLIENT_IDLE_TTL,
            max_age: DEFAULT_CLIENT_MAX_AGE,
        }
    }
}

impl ClientPoolConfig {
    /// Disables connection pooling so every RPC opens a fresh connection.
    pub const fn disabled() -> Self {
        Self {
            max_idle: 0,
            idle_ttl: Duration::ZERO,
            max_age: Duration::ZERO,
        }
    }
}

pub(crate) struct PooledEntry<T> {
    pub(crate) conn: T,
    pub(crate) created_at: Instant,
    pub(crate) last_used: Instant,
}

impl<T> PooledEntry<T> {
    pub(crate) fn new(conn: T, now: Instant) -> Self {
        Self {
            conn,
            created_at: now,
            last_used: now,
        }
    }

    fn is_expired(&self, config: ClientPoolConfig, now: Instant) -> bool {
        now.saturating_duration_since(self.last_used) >= config.idle_ttl
            || now.saturating_duration_since(self.created_at) >= config.max_age
    }
}

pub(crate) struct ConnectionPool<T> {
    config: ClientPoolConfig,
    idle: VecDeque<PooledEntry<T>>,
}

impl<T> fmt::Debug for ConnectionPool<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionPool")
            .field("config", &self.config)
            .field("idle_len", &self.idle.len())
            .finish()
    }
}

impl<T> ConnectionPool<T> {
    pub(crate) fn new(config: ClientPoolConfig) -> Self {
        Self {
            config,
            idle: VecDeque::with_capacity(config.max_idle.min(16)),
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        let config = self.config;
        self.idle.retain(|entry| !entry.is_expired(config, now));
    }

    pub(crate) fn checkout(&mut self, now: Instant) -> Option<PooledEntry<T>> {
        if self.config.max_idle == 0 {
            self.idle.clear();
            return None;
        }
        self.prune_expired(now);
        // Prefer the most recently used stream (LIFO) to minimize stale hits.
        self.idle.pop_back()
    }

    pub(crate) fn checkin(&mut self, mut entry: PooledEntry<T>, now: Instant) {
        if self.config.max_idle == 0 {
            return;
        }
        self.prune_expired(now);
        if now.saturating_duration_since(entry.created_at) >= self.config.max_age {
            return;
        }
        entry.last_used = now;
        while self.idle.len() >= self.config.max_idle {
            self.idle.pop_front();
        }
        self.idle.push_back(entry);
    }

    #[cfg(test)]
    pub(crate) fn idle_len(&self) -> usize {
        self.idle.len()
    }
}
const OPERATIONS: &[&str] = &[
    "amend",
    "archive",
    "cancel",
    "download",
    "enroll",
    "export",
    "policy-fetch",
    "policy-publish",
    "policy-sync",
    "purge",
    "restore",
    "revoke",
    "review",
    "status",
    "witness-status",
    "witness-submit",
];

/// A transport failure with a stable machine-readable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// The socket failed.
    Io(String),
    /// The caller cancelled before completion.
    Cancelled,
    /// The explicit deadline elapsed.
    DeadlineExceeded,
    /// A frame exceeded the hard bound.
    FrameTooLarge,
    /// A frame was truncated or not canonical.
    MalformedFrame(&'static str),
    /// An unknown protocol tag or operation was received.
    UnknownFrame,
    /// The peer could not be authenticated.
    AuthenticationFailed,
    /// The peer authenticated but is not allowed for the scope.
    ScopeDenied,
    /// A challenge or nonce was expired or reused.
    StaleChallenge,
    /// A bounded transport table reached its capacity.
    CapacityExceeded,
    /// A request was sent to a redirect or alternate endpoint.
    RedirectDenied,
    /// The repository's pinned enrollment currently disables hosted transfers.
    SyncDisabled,
    /// The service refused the operation.
    Rejected(String),
}

impl TransportError {
    /// Stable code used in diagnostics and service logs.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "ERR_NET_IO",
            Self::Cancelled => "ERR_NET_CANCELLED",
            Self::DeadlineExceeded => "ERR_NET_DEADLINE",
            Self::FrameTooLarge => "ERR_NET_FRAME_TOO_LARGE",
            Self::MalformedFrame(_) => "ERR_NET_MALFORMED_FRAME",
            Self::UnknownFrame => "ERR_NET_UNKNOWN_FRAME",
            Self::AuthenticationFailed => "ERR_NET_AUTH",
            Self::ScopeDenied => "ERR_NET_SCOPE",
            Self::StaleChallenge => "ERR_NET_STALE_CHALLENGE",
            Self::CapacityExceeded => "ERR_NET_LIMIT",
            Self::RedirectDenied => "ERR_NET_REDIRECT",
            Self::SyncDisabled => "ERR_NET_SYNC_DISABLED",
            Self::Rejected(_) => "ERR_NET_REJECTED",
        }
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(message) | Self::Rejected(message) => write!(f, "{}: {message}", self.code()),
            Self::MalformedFrame(field) => write!(f, "{} in {field}", self.code()),
            other => f.write_str(other.code()),
        }
    }
}
impl std::error::Error for TransportError {}

/// A cooperative cancellation flag.
#[derive(Clone, Default, Debug)]
pub struct CancellationToken(Arc<std::sync::atomic::AtomicBool>);

impl CancellationToken {
    /// Creates a live token.
    pub fn new() -> Self {
        Self::default()
    }
    /// Marks the operation cancelled.
    pub fn cancel(&self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
    /// Returns whether cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// A monotonic operation deadline.
#[derive(Clone, Copy, Debug)]
pub struct Deadline(Instant);

impl Deadline {
    /// Creates a deadline after `duration`.
    pub fn after(duration: Duration) -> Self {
        Self(Instant::now() + duration)
    }
    /// Creates a deadline from an absolute instant.
    pub const fn at(instant: Instant) -> Self {
        Self(instant)
    }
    fn remaining(self) -> Result<Duration, TransportError> {
        self.0
            .checked_duration_since(Instant::now())
            .ok_or(TransportError::DeadlineExceeded)
    }
}

/// A canonical hosted scope.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostedScope {
    /// Tenant/team identifier.
    pub team: [u8; ID_BYTES],
    /// Repository identifier.
    pub repository: [u8; ID_BYTES],
    /// Authority journal identifier.
    pub authority_journal: [u8; ID_BYTES],
    /// Target log identifier.
    pub target_log: [u8; ID_BYTES],
    /// Human-readable target name, encoded as bounded UTF-8.
    pub target: String,
}

impl HostedScope {
    /// Constructs a scope after checking the target bound.
    pub fn new(
        team: [u8; 16],
        repository: [u8; 16],
        authority_journal: [u8; 16],
        target_log: [u8; 16],
        target: impl Into<String>,
    ) -> Result<Self, TransportError> {
        let target = target.into();
        if target.is_empty() || target.len() > 256 || !target.is_char_boundary(target.len()) {
            return Err(TransportError::MalformedFrame("scope.target"));
        }
        Ok(Self {
            team,
            repository,
            authority_journal,
            target_log,
            target,
        })
    }
}

/// A request body using the exact M7 frame fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedRequest {
    /// Authenticated scope.
    pub scope: HostedScope,
    /// Canonical operation name, usually matching `/m7/<operation>`.
    pub operation: String,
    /// Caller-selected idempotency identifier.
    pub request_id: Vec<u8>,
    /// Expected state revision, where zero means an unversioned read/create.
    pub expected_revision: u64,
    /// Bounded application payload.
    pub payload: Vec<u8>,
}

impl HostedRequest {
    /// Encodes the exact `hostedrequest/v1` body.
    pub fn encode(&self) -> Result<Vec<u8>, TransportError> {
        if self.operation.is_empty()
            || self.operation.len() > 128
            || !self.operation.is_ascii()
            || self.operation.contains('/')
        {
            return Err(TransportError::MalformedFrame("operation"));
        }
        if !OPERATIONS.contains(&self.operation.as_str()) {
            return Err(TransportError::UnknownFrame);
        }
        if self.request_id.is_empty()
            || self.request_id.len() > 128
            || self.payload.len() > MAX_PAYLOAD_BYTES
        {
            return Err(TransportError::MalformedFrame("request"));
        }
        let scope_len = 68usize.saturating_add(self.scope.target.len());
        let mut out = Vec::with_capacity(
            REQUEST_TAG
                .len()
                .saturating_add(4)
                .saturating_add(scope_len)
                .saturating_add(4)
                .saturating_add(self.operation.len())
                .saturating_add(4)
                .saturating_add(self.request_id.len())
                .saturating_add(8)
                .saturating_add(4)
                .saturating_add(self.payload.len()),
        );
        out.extend_from_slice(REQUEST_TAG);
        let mut scope = Vec::with_capacity(scope_len);
        put_scope(&mut scope, &self.scope)?;
        put_bytes(&mut out, &scope, "scope")?;
        put_bytes(&mut out, self.operation.as_bytes(), "operation")?;
        put_bytes(&mut out, &self.request_id, "requestID")?;
        out.extend_from_slice(&self.expected_revision.to_be_bytes());
        put_bytes(&mut out, &self.payload, "payload")?;
        bounded(out)
    }

    /// Decodes one canonical request body.
    pub fn decode(bytes: &[u8]) -> Result<Self, TransportError> {
        let mut r = Reader::new(bytes);
        r.tag(REQUEST_TAG)?;
        let scope_bytes = r.bytes(512, "scope")?;
        let mut scope_reader = Reader::new(&scope_bytes);
        let scope = read_scope(&mut scope_reader)?;
        scope_reader.finish()?;
        let operation = read_ascii(&mut r, "operation", 128)?;
        if operation.contains('/') {
            return Err(TransportError::MalformedFrame("operation"));
        }
        if !OPERATIONS.contains(&operation.as_str()) {
            return Err(TransportError::UnknownFrame);
        }
        let request_id = r.bytes(128, "requestID")?;
        if request_id.is_empty() {
            return Err(TransportError::MalformedFrame("requestID"));
        }
        let expected_revision = r.u64("expectedRevision")?;
        let payload = r.bytes(MAX_PAYLOAD_BYTES, "payload")?;
        r.finish()?;
        Ok(Self {
            scope,
            operation,
            request_id,
            expected_revision,
            payload,
        })
    }
}

/// A bounded response body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedResponse {
    /// Echoed request ID.
    pub request_id: Vec<u8>,
    /// Stable outcome token.
    pub outcome: String,
    /// Bounded result bytes.
    pub result: Vec<u8>,
}

impl HostedResponse {
    /// Creates an accepted response.
    pub fn accepted(request_id: Vec<u8>, result: Vec<u8>) -> Result<Self, TransportError> {
        Self::new(request_id, "host-accepted", result)
    }
    /// Creates a response with a bounded outcome.
    pub fn new(
        request_id: Vec<u8>,
        outcome: impl Into<String>,
        result: Vec<u8>,
    ) -> Result<Self, TransportError> {
        let outcome = outcome.into();
        if request_id.is_empty()
            || request_id.len() > 128
            || outcome.is_empty()
            || outcome.len() > 64
            || !outcome.is_ascii()
            || result.len() > MAX_PAYLOAD_BYTES
        {
            return Err(TransportError::MalformedFrame("response"));
        }
        Ok(Self {
            request_id,
            outcome,
            result,
        })
    }
    /// Encodes `hostedresponse/v1`.
    pub fn encode(&self) -> Result<Vec<u8>, TransportError> {
        let mut out = Vec::new();
        out.extend_from_slice(RESPONSE_TAG);
        put_bytes(&mut out, &self.request_id, "requestID")?;
        put_bytes(&mut out, self.outcome.as_bytes(), "outcome")?;
        put_bytes(&mut out, &self.result, "result")?;
        bounded(out)
    }
    /// Decodes `hostedresponse/v1`.
    pub fn decode(bytes: &[u8]) -> Result<Self, TransportError> {
        let mut r = Reader::new(bytes);
        r.tag(RESPONSE_TAG)?;
        let request_id = r.bytes(128, "requestID")?;
        let outcome = read_ascii(&mut r, "outcome", 64)?;
        let result = r.bytes(MAX_PAYLOAD_BYTES, "result")?;
        r.finish()?;
        Self::new(request_id, outcome, result)
    }
}

/// A chunk for payloads larger than one application frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    /// Zero-based chunk index.
    pub index: u32,
    /// Total chunk count.
    pub total: u32,
    /// SHA-384 digest of the complete object.
    pub object_digest: [u8; 48],
    /// Chunk bytes.
    pub data: Vec<u8>,
}

/// Bounded reassembly of one chunked canonical object.
#[derive(Debug)]
pub struct ChunkAssembler {
    total: u32,
    digest: [u8; 48],
    chunks: BTreeMap<u32, Vec<u8>>,
    bytes: usize,
}

impl ChunkAssembler {
    /// Starts an assembler for one object.
    pub fn new(total: u32, digest: [u8; 48]) -> Result<Self, TransportError> {
        if total == 0 || total > 65_536 {
            return Err(TransportError::MalformedFrame("chunk.total"));
        }
        Ok(Self {
            total,
            digest,
            chunks: BTreeMap::new(),
            bytes: 0,
        })
    }

    /// Adds a chunk while checking its binding and aggregate size.
    pub fn push(&mut self, chunk: Chunk) -> Result<(), TransportError> {
        if chunk.total != self.total
            || chunk.object_digest != self.digest
            || chunk.index >= self.total
            || chunk.data.is_empty()
            || chunk.data.len() > MAX_CHUNK_BYTES
        {
            return Err(TransportError::MalformedFrame("chunk.binding"));
        }
        if self.chunks.contains_key(&chunk.index) {
            return Err(TransportError::MalformedFrame("chunk.duplicate"));
        }
        self.bytes = self
            .bytes
            .checked_add(chunk.data.len())
            .ok_or(TransportError::FrameTooLarge)?;
        if self.bytes > 256 * 1024 * 1024 {
            return Err(TransportError::FrameTooLarge);
        }
        self.chunks.insert(chunk.index, chunk.data);
        Ok(())
    }

    /// Finishes only when all chunks are present and the digest matches.
    pub fn finish(self) -> Result<Vec<u8>, TransportError> {
        if self.chunks.len()
            != usize::try_from(self.total)
                .map_err(|_| TransportError::MalformedFrame("chunk.total"))?
        {
            return Err(TransportError::MalformedFrame("chunk.missing"));
        }
        let mut bytes = Vec::with_capacity(self.bytes);
        for index in 0..self.total {
            bytes.extend_from_slice(
                self.chunks
                    .get(&index)
                    .ok_or(TransportError::MalformedFrame("chunk.missing"))?,
            );
        }
        if digest(&SHA384, &bytes).as_ref() != self.digest {
            return Err(TransportError::MalformedFrame("chunk.digest"));
        }
        Ok(bytes)
    }
}

impl Chunk {
    /// Builds a chunk and checks its local bounds.
    pub fn new(
        index: u32,
        total: u32,
        object_digest: [u8; 48],
        data: Vec<u8>,
    ) -> Result<Self, TransportError> {
        if total == 0 || index >= total || data.is_empty() || data.len() > MAX_CHUNK_BYTES {
            return Err(TransportError::MalformedFrame("chunk"));
        }
        Ok(Self {
            index,
            total,
            object_digest,
            data,
        })
    }

    /// Encodes one bounded `hostedchunk/v1` frame.
    pub fn encode(&self) -> Result<Vec<u8>, TransportError> {
        if self.total == 0
            || self.index >= self.total
            || self.data.is_empty()
            || self.data.len() > MAX_CHUNK_BYTES
        {
            return Err(TransportError::MalformedFrame("chunk"));
        }
        let mut out = Vec::new();
        out.extend_from_slice(CHUNK_TAG);
        out.extend_from_slice(&self.index.to_be_bytes());
        out.extend_from_slice(&self.total.to_be_bytes());
        out.extend_from_slice(&self.object_digest);
        put_bytes(&mut out, &self.data, "chunk.data")?;
        bounded(out)
    }

    /// Decodes one canonical `hostedchunk/v1` frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, TransportError> {
        let mut r = Reader::new(bytes);
        r.tag(CHUNK_TAG)?;
        let index = r.u32("chunk.index")?;
        let total = r.u32("chunk.total")?;
        let object_digest = r.fixed::<48>("chunk.digest")?;
        let data = r.bytes(MAX_CHUNK_BYTES, "chunk.data")?;
        r.finish()?;
        Self::new(index, total, object_digest, data)
    }
}

/// A server-side peer role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerRole {
    /// Ordinary enrolled client.
    Client,
    /// Independent operator process.
    Operator,
}

/// A configured authenticated peer.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerCredential {
    /// Stable identity string.
    pub identity: String,
    /// Shared credential used to authenticate the transport session.
    pub secret: Zeroizing<Vec<u8>>,
    /// Role granted to the identity.
    pub role: PeerRole,
    /// Allowed scopes; an empty set means all configured scopes.
    pub scopes: BTreeSet<HostedScope>,
}

impl fmt::Debug for PeerCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerCredential")
            .field("identity", &self.identity)
            .field("secret", &"<redacted>")
            .field("role", &self.role)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl PeerCredential {
    /// Creates a client credential.
    pub fn client(identity: impl Into<String>, secret: impl Into<Vec<u8>>) -> Self {
        Self {
            identity: identity.into(),
            secret: Zeroizing::new(secret.into()),
            role: PeerRole::Client,
            scopes: BTreeSet::new(),
        }
    }
    /// Creates an operator credential.
    pub fn operator(identity: impl Into<String>, secret: impl Into<Vec<u8>>) -> Self {
        Self {
            identity: identity.into(),
            secret: Zeroizing::new(secret.into()),
            role: PeerRole::Operator,
            scopes: BTreeSet::new(),
        }
    }
    /// Adds a scope restriction.
    pub fn allow_scope(mut self, scope: HostedScope) -> Self {
        self.scopes.insert(scope);
        self
    }
}

thread_local! {
    static CURRENT_PEER_IDENTITY: RefCell<Option<String>> = const { RefCell::new(None) };
}

struct PeerIdentityGuard;

impl PeerIdentityGuard {
    fn enter(identity: String) -> Self {
        CURRENT_PEER_IDENTITY.with(|slot| {
            *slot.borrow_mut() = Some(identity);
        });
        Self
    }
}

impl Drop for PeerIdentityGuard {
    fn drop(&mut self) {
        CURRENT_PEER_IDENTITY.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

/// Returns the transport-authenticated peer identity while a [`ServiceHandler`]
/// is synchronously handling its request. Outside that handler callback this
/// returns `None`; the value is never a client-supplied frame field.
pub fn current_peer_identity() -> Option<String> {
    CURRENT_PEER_IDENTITY.with(|slot| slot.borrow().clone())
}

/// A request handler behind the socket listener.
pub trait ServiceHandler: Send + Sync + 'static {
    /// Handles a fully authenticated request.
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError>;

    /// Handles a fully authenticated request with the authenticated peer identity.
    /// The compatibility default deliberately discards the identity for legacy
    /// echo/transport handlers; application adapters must override it.
    fn handle_authenticated(
        &self,
        role: PeerRole,
        _identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle(role, request)
    }
}

impl<F> ServiceHandler for F
where
    F: Fn(PeerRole, HostedRequest) -> Result<HostedResponse, TransportError>
        + Send
        + Sync
        + 'static,
{
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self(role, request)
    }
}

impl ServiceHandler for Box<dyn ServiceHandler> {
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        (**self).handle(role, request)
    }

    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        (**self).handle_authenticated(role, identity, request)
    }
}

/// A service listener configuration.
#[derive(Clone, Debug)]
pub struct ServiceConfig {
    /// Bind address.
    pub bind: SocketAddr,
    /// Maximum challenge lifetime.
    pub challenge_lifetime: Duration,
    /// Service identity presented in the challenge and pinned by clients.
    pub service_identity: String,
    /// Authenticated peers.
    pub peers: Vec<PeerCredential>,
}

impl ServiceConfig {
    /// A loopback test configuration.
    pub fn loopback(peer: PeerCredential) -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            challenge_lifetime: Duration::from_millis(DEFAULT_CHALLENGE_MS),
            service_identity: "service".into(),
            peers: vec![peer],
        }
    }
}

pub(crate) struct ChallengeState {
    pub(crate) expires_ms: u64,
    pub(crate) identity: String,
    pub(crate) descriptor: [u8; 48],
    pub(crate) session: [u8; 16],
}

pub(crate) type RedeemedNonceKey = (String, [u8; 16]);
type AuthFrame<'a> = (HostedRequest, &'a [u8], [u8; 16], [u8; 16], &'a [u8]);

/// Bounded active-challenge table backed by a lookup map and a time-indexed
/// min-heap so expiry pruning pops only expired entries.
pub(crate) struct ChallengeTable {
    entries: BTreeMap<[u8; 16], ChallengeState>,
    expiry: BinaryHeap<Reverse<(u64, [u8; 16])>>,
}

impl ChallengeTable {
    pub(crate) fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            expiry: BinaryHeap::new(),
        }
    }

    pub(crate) fn prune_expired(&mut self, now: u64) {
        while let Some(&Reverse((expires_ms, token))) = self.expiry.peek() {
            if expires_ms > now {
                break;
            }
            self.expiry.pop();
            if self
                .entries
                .get(&token)
                .is_some_and(|state| state.expires_ms == expires_ms && state.expires_ms <= now)
            {
                self.entries.remove(&token);
            }
        }
        if self.expiry.len() > MAX_ACTIVE_CHALLENGES.saturating_mul(2) {
            self.compact_expiry_heap();
        }
    }

    fn compact_expiry_heap(&mut self) {
        self.expiry = self
            .entries
            .iter()
            .map(|(&token, state)| Reverse((state.expires_ms, token)))
            .collect();
    }

    pub(crate) fn insert(
        &mut self,
        token: [u8; 16],
        state: ChallengeState,
        now: u64,
    ) -> Result<(), TransportError> {
        self.prune_expired(now);
        if self.entries.len() >= MAX_ACTIVE_CHALLENGES {
            return Err(TransportError::CapacityExceeded);
        }
        let expires_ms = state.expires_ms;
        self.entries.insert(token, state);
        self.expiry.push(Reverse((expires_ms, token)));
        Ok(())
    }

    pub(crate) fn get(&self, token: &[u8; 16]) -> Option<&ChallengeState> {
        self.entries.get(token)
    }

    pub(crate) fn remove(&mut self, token: &[u8; 16]) -> Option<ChallengeState> {
        self.entries.remove(token)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Bounded redeemed-nonce table backed by a lookup map and a time-indexed
/// min-heap so expiry pruning pops only expired entries.
pub(crate) struct NonceTable {
    entries: BTreeMap<RedeemedNonceKey, u64>,
    expiry: BinaryHeap<Reverse<(u64, RedeemedNonceKey)>>,
}

impl NonceTable {
    pub(crate) fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            expiry: BinaryHeap::new(),
        }
    }

    pub(crate) fn prune_expired(&mut self, now: u64) {
        while let Some(Reverse((expires_ms, _))) = self.expiry.peek() {
            if *expires_ms > now {
                break;
            }
            if let Some(Reverse((exp, key))) = self.expiry.pop()
                && self
                    .entries
                    .get(&key)
                    .is_some_and(|&stored| stored == exp && stored <= now)
            {
                self.entries.remove(&key);
            }
        }
    }

    pub(crate) fn redeem(
        &mut self,
        key: RedeemedNonceKey,
        expires_ms: u64,
        now: u64,
    ) -> Result<(), TransportError> {
        self.prune_expired(now);
        if self.entries.contains_key(&key) {
            return Err(TransportError::StaleChallenge);
        }
        if self.entries.len() >= MAX_REDEEMED_NONCES {
            return Err(TransportError::CapacityExceeded);
        }
        self.entries.insert(key.clone(), expires_ms);
        self.expiry.push(Reverse((expires_ms, key)));
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

pub(crate) fn default_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().saturating_mul(2))
        .unwrap_or(8)
        .clamp(4, 32)
}

pub(crate) fn default_queue_capacity(worker_count: usize) -> usize {
    worker_count.saturating_mul(4).max(16)
}

/// Runs a nonblocking accept loop dispatching connections to a bounded
/// standard-library worker pool. Excess connections when the bounded queue is
/// full are closed immediately for explicit overload backpressure.
pub(crate) fn serve_accept_loop<F>(
    listener: &TcpListener,
    cancel: &CancellationToken,
    worker_count: usize,
    queue_capacity: usize,
    handle_stream: F,
) -> Result<(), TransportError>
where
    F: Fn(TcpStream, &CancellationToken) + Send + Sync + 'static,
{
    let worker_count = worker_count.max(1);
    let queue_capacity = queue_capacity.max(1);
    listener.set_nonblocking(true).map_err(io_error)?;
    let (tx, rx) = std::sync::mpsc::sync_channel::<TcpStream>(queue_capacity);
    let rx = Arc::new(Mutex::new(rx));
    let handler = Arc::new(handle_stream);
    let mut workers = Vec::with_capacity(worker_count);
    for index in 0..worker_count {
        let rx = Arc::clone(&rx);
        let handler = Arc::clone(&handler);
        let worker_cancel = cancel.clone();
        match std::thread::Builder::new()
            .name(format!("pqvcs-net-worker-{index}"))
            .spawn(move || loop {
                let stream = {
                    let Ok(guard) = rx.lock() else {
                        break;
                    };
                    match guard.recv() {
                        Ok(stream) => stream,
                        Err(_) => break,
                    }
                };
                if worker_cancel.is_cancelled() {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    drop(stream);
                    break;
                }
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handler(stream, &worker_cancel);
                }));
            }) {
            Ok(handle) => workers.push(handle),
            Err(error) => {
                drop(tx);
                for handle in workers {
                    let _ = handle.join();
                }
                return Err(io_error(error));
            }
        }
    }

    let mut accept_result = Ok(());
    while !cancel.is_cancelled() {
        match listener.accept() {
            Ok((stream, _)) => match tx.try_send(stream) {
                Ok(()) => {}
                Err(std::sync::mpsc::TrySendError::Full(stream)) => {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    drop(stream);
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(stream)) => {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    drop(stream);
                    break;
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(error) => {
                accept_result = Err(io_error(error));
                break;
            }
        }
    }

    drop(tx);
    for handle in workers {
        let _ = handle.join();
    }
    accept_result
}

/// A real TCP service listener.
pub struct ServiceListener<H> {
    listener: TcpListener,
    config: Arc<ServiceConfig>,
    handler: Arc<H>,
    challenges: Arc<Mutex<ChallengeTable>>,
    redeemed_nonces: Arc<Mutex<NonceTable>>,
    keep_alive: KeepAliveConfig,
    accepted_connections: Arc<AtomicUsize>,
}

impl<H: ServiceHandler> ServiceListener<H> {
    /// Binds a listener without accepting a connection.
    pub fn bind(config: ServiceConfig, handler: H) -> Result<Self, TransportError> {
        if config.service_identity.is_empty()
            || config.service_identity.len() > 128
            || !config.service_identity.is_ascii()
        {
            return Err(TransportError::MalformedFrame("serviceIdentity"));
        }
        let challenge_lifetime_ms = u64::try_from(config.challenge_lifetime.as_millis())
            .map_err(|_| TransportError::MalformedFrame("challengeLifetime"))?;
        if !(1..=MAX_CHALLENGE_LIFETIME_MS).contains(&challenge_lifetime_ms) {
            return Err(TransportError::MalformedFrame("challengeLifetime"));
        }
        if config.peers.is_empty() {
            return Err(TransportError::MalformedFrame("peerCredential"));
        }
        let mut identities = BTreeSet::new();
        for peer in &config.peers {
            if peer.identity.is_empty()
                || peer.identity.len() > 128
                || !peer.identity.is_ascii()
                || peer.identity == config.service_identity
                || peer.secret.len() < 32
                || !identities.insert(peer.identity.as_str())
            {
                return Err(TransportError::MalformedFrame("peerCredential"));
            }
        }
        let listener = TcpListener::bind(config.bind).map_err(io_error)?;
        Ok(Self {
            listener,
            config: Arc::new(config),
            handler: Arc::new(handler),
            challenges: Arc::new(Mutex::new(ChallengeTable::new())),
            redeemed_nonces: Arc::new(Mutex::new(NonceTable::new())),
            keep_alive: KeepAliveConfig::default(),
            accepted_connections: Arc::new(AtomicUsize::new(0)),
        })
    }
    /// Overrides the server-side keep-alive bounds for persistent connections.
    pub fn with_keep_alive(mut self, keep_alive: KeepAliveConfig) -> Self {
        self.keep_alive = keep_alive;
        self
    }
    /// Number of TCP connections accepted by this listener.
    pub fn accepted_connections(&self) -> usize {
        self.accepted_connections.load(Ordering::SeqCst)
    }
    /// Actual bound address.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.listener.local_addr().map_err(io_error)
    }
    /// Accepts and serves one connection for a single request.
    pub fn serve_once(&self) -> Result<(), TransportError> {
        let (mut stream, _) = self.listener.accept().map_err(io_error)?;
        self.accepted_connections.fetch_add(1, Ordering::SeqCst);
        Self::serve_stream_with_cancel(
            &mut stream,
            &self.config,
            self.handler.as_ref(),
            &self.challenges,
            &self.redeemed_nonces,
            KeepAliveConfig::single_request(),
            &CancellationToken::new(),
        )
    }
    /// Runs until the supplied cancellation token is set.
    pub fn serve_until(&self, cancel: &CancellationToken) -> Result<(), TransportError> {
        let workers = default_worker_count();
        self.serve_until_with_pool(cancel, workers, default_queue_capacity(workers))
    }

    pub(crate) fn serve_until_with_pool(
        &self,
        cancel: &CancellationToken,
        worker_count: usize,
        queue_capacity: usize,
    ) -> Result<(), TransportError> {
        let config = Arc::clone(&self.config);
        let handler = Arc::clone(&self.handler);
        let challenges = Arc::clone(&self.challenges);
        let redeemed_nonces = Arc::clone(&self.redeemed_nonces);
        let keep_alive = self.keep_alive;
        let accepted_connections = Arc::clone(&self.accepted_connections);
        serve_accept_loop(
            &self.listener,
            cancel,
            worker_count,
            queue_capacity,
            move |mut stream, worker_cancel| {
                accepted_connections.fetch_add(1, Ordering::SeqCst);
                let _ = Self::serve_stream_with_cancel(
                    &mut stream,
                    &config,
                    handler.as_ref(),
                    &challenges,
                    &redeemed_nonces,
                    keep_alive,
                    worker_cancel,
                );
            },
        )
    }

    fn serve_stream_with_cancel(
        stream: &mut TcpStream,
        config: &ServiceConfig,
        handler: &H,
        challenges: &Mutex<ChallengeTable>,
        redeemed_nonces: &Mutex<NonceTable>,
        keep_alive: KeepAliveConfig,
        cancel: &CancellationToken,
    ) -> Result<(), TransportError> {
        stream.set_nonblocking(false).map_err(io_error)?;
        let _ = stream.set_nodelay(true);
        stream
            .set_read_timeout(Some(IO_POLL_INTERVAL))
            .map_err(io_error)?;
        stream
            .set_write_timeout(Some(IO_POLL_INTERVAL))
            .map_err(io_error)?;
        serve_framed_session(
            stream,
            config,
            handler,
            challenges,
            redeemed_nonces,
            None,
            keep_alive,
            cancel,
        )
    }
}

fn send_error<S: Write>(
    stream: &mut S,
    error: TransportError,
    cancel: &CancellationToken,
) -> Result<(), TransportError> {
    let _ = write_frame(
        stream,
        &encode_error(error.clone()),
        Deadline::after(Duration::from_secs(5)),
        cancel,
    );
    Err(error)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_framed_session<S: Read + Write, H: ServiceHandler>(
    stream: &mut S,
    config: &ServiceConfig,
    handler: &H,
    challenge_table: &Mutex<ChallengeTable>,
    nonce_table: &Mutex<NonceTable>,
    expected_peer: Option<(&str, PeerRole)>,
    keep_alive: KeepAliveConfig,
    cancel: &CancellationToken,
) -> Result<(), TransportError> {
    let connection_started = Instant::now();
    let max_requests = keep_alive.max_requests.max(1);
    let mut served_requests = 0usize;

    loop {
        let hello = if served_requests == 0 {
            read_frame(stream, Deadline::after(Duration::from_secs(5)), cancel)?
        } else {
            if served_requests >= max_requests || cancel.is_cancelled() {
                return Ok(());
            }
            let Some(remaining_lifetime) = keep_alive
                .max_lifetime
                .checked_sub(connection_started.elapsed())
            else {
                return Ok(());
            };
            let wait_budget = keep_alive.idle_timeout.min(remaining_lifetime);
            if wait_budget.is_zero() {
                return Ok(());
            }
            match read_next_keep_alive_frame(stream, Deadline::after(wait_budget), cancel)? {
                Some(frame) => frame,
                None => return Ok(()),
            }
        };

        let (identity, hello_scope, request_descriptor) = decode_hello(&hello)?;
        let Some(peer) = config.peers.iter().find(|p| p.identity == identity) else {
            return send_error(stream, TransportError::AuthenticationFailed, cancel);
        };
        if let Some((expected_identity, expected_role)) = expected_peer
            && (identity != expected_identity || peer.role != expected_role)
        {
            return send_error(stream, TransportError::AuthenticationFailed, cancel);
        }
        if !peer.scopes.is_empty() && !peer.scopes.contains(&hello_scope) {
            return send_error(stream, TransportError::ScopeDenied, cancel);
        }
        let session = random_id()?;
        let token = random_id()?;
        let now = now_ms();
        let lifetime_ms = u64::try_from(config.challenge_lifetime.as_millis())
            .map_err(|_| TransportError::MalformedFrame("challengeLifetime"))?;
        let expires_ms = now
            .checked_add(lifetime_ms)
            .ok_or(TransportError::MalformedFrame("challengeLifetime"))?;
        let challenge = ChallengeState {
            expires_ms,
            identity: identity.clone(),
            descriptor: request_descriptor,
            session,
        };
        {
            let mut challenges = challenge_table
                .lock()
                .map_err(|_| TransportError::Rejected("challenge lock poisoned".into()))?;
            challenges.insert(token, challenge, now)?;
        }
        write_frame(
            stream,
            &encode_challenge(&config.service_identity, token, session, expires_ms)?,
            Deadline::after(Duration::from_secs(5)),
            cancel,
        )?;
        let frame = read_frame(stream, Deadline::after(Duration::from_secs(30)), cancel)?;
        let (request, request_bytes, token, nonce, signature) = decode_auth_frame(&frame)?;

        // Look up the challenge under a brief in-memory lock with no I/O or crypto.
        let lookup_result = {
            let state = challenge_table
                .lock()
                .map_err(|_| TransportError::Rejected("challenge lock poisoned".into()))?;
            match state.get(&token) {
                Some(challenge)
                    if challenge.expires_ms > now_ms()
                        && challenge.identity == identity
                        && challenge.descriptor == request_descriptor =>
                {
                    Ok((challenge.descriptor, challenge.session))
                }
                _ => Err(TransportError::StaleChallenge),
            }
        };
        let (challenge_descriptor, challenge_session) = match lookup_result {
            Ok(values) => values,
            Err(error) => return send_error(stream, error, cancel),
        };

        // Perform request hashing, HMAC verification, and scope checks outside all locks.
        if descriptor_from_bytes(request_bytes) != challenge_descriptor {
            return send_error(stream, TransportError::AuthenticationFailed, cancel);
        }
        let expected =
            sign_auth_request(&peer.secret, request_bytes, token, nonce, challenge_session);
        if !constant_time_eq(signature, &expected) {
            return send_error(stream, TransportError::AuthenticationFailed, cancel);
        }
        if !peer.scopes.is_empty() && !peer.scopes.contains(&request.scope) {
            return send_error(stream, TransportError::ScopeDenied, cancel);
        }
        if request.scope != hello_scope {
            return send_error(stream, TransportError::AuthenticationFailed, cancel);
        }

        // Re-verify single-use challenge state and record the redeemed nonce in a
        // short, in-memory critical section with no socket I/O.
        let redeem_result = {
            let mut state = challenge_table
                .lock()
                .map_err(|_| TransportError::Rejected("challenge lock poisoned".into()))?;
            let now = now_ms();
            let valid_expires_ms = match state.get(&token) {
                Some(challenge)
                    if challenge.expires_ms > now
                        && challenge.identity == identity
                        && challenge.descriptor == request_descriptor
                        && challenge.session == challenge_session =>
                {
                    Some(challenge.expires_ms)
                }
                _ => None,
            };
            match valid_expires_ms {
                None => Err(TransportError::StaleChallenge),
                Some(expires_ms) => {
                    let mut nonces = nonce_table
                        .lock()
                        .map_err(|_| TransportError::Rejected("nonce lock poisoned".into()))?;
                    let nonce_key = (identity.clone(), nonce);
                    match nonces.redeem(nonce_key, expires_ms, now) {
                        Ok(()) => {
                            state.remove(&token);
                            Ok(())
                        }
                        Err(error) => Err(error),
                    }
                }
            }
        };
        if let Err(error) = redeem_result {
            return send_error(stream, error, cancel);
        }

        let handled = {
            let _peer_guard = PeerIdentityGuard::enter(identity.clone());
            handler.handle_authenticated(peer.role, &identity, request)
        };
        let response = match handled {
            Ok(response) => response,
            Err(error) => return send_error(stream, error, cancel),
        };
        let response_bytes = response.encode()?;
        let signature = sign_auth_response(
            &peer.secret,
            &response_bytes,
            token,
            challenge_session,
            request_descriptor,
        )?;
        write_frame(
            stream,
            &encode_auth_response(&response_bytes, token, challenge_session, &signature)?,
            Deadline::after(Duration::from_secs(30)),
            cancel,
        )?;
        served_requests = served_requests.saturating_add(1);
    }
}

/// A client-side authenticated transport.
#[derive(Clone, Debug)]
pub struct AuthenticatedClient {
    /// Service endpoint.
    pub endpoint: SocketAddr,
    /// Credential presented to the service.
    pub credential: PeerCredential,
    /// Expected service identity pinned by the caller.
    pub service_identity: String,
    pool: Arc<Mutex<ConnectionPool<TcpStream>>>,
    hello_version: HelloVersion,
}

/// Client transport contract.
pub trait HostedTransport {
    /// Exchanges one bounded authenticated request.
    fn exchange(
        &self,
        request: HostedRequest,
        deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError>;
}

impl AuthenticatedClient {
    /// Creates a client for a numeric endpoint.
    pub fn new(endpoint: SocketAddr, credential: PeerCredential) -> Self {
        Self {
            endpoint,
            credential,
            service_identity: "service".into(),
            pool: Arc::new(Mutex::new(ConnectionPool::new(ClientPoolConfig::default()))),
            hello_version: HelloVersion::default(),
        }
    }
    /// Creates a client with an explicit pinned service identity.
    pub fn with_service_identity(
        endpoint: SocketAddr,
        credential: PeerCredential,
        service_identity: impl Into<String>,
    ) -> Self {
        Self {
            endpoint,
            credential,
            service_identity: service_identity.into(),
            pool: Arc::new(Mutex::new(ConnectionPool::new(ClientPoolConfig::default()))),
            hello_version: HelloVersion::default(),
        }
    }
    /// Overrides the client-side idle connection pool bounds.
    pub fn with_pool_config(mut self, config: ClientPoolConfig) -> Self {
        self.pool = Arc::new(Mutex::new(ConnectionPool::new(config)));
        self
    }
    /// Overrides the wire protocol version used for the initial `HELLO` frame.
    pub fn with_hello_version(mut self, version: HelloVersion) -> Self {
        self.hello_version = version;
        self
    }
    /// Resolves a host:port endpoint and rejects URLs, paths and redirects.
    pub fn resolve(
        endpoint: impl ToSocketAddrs,
        credential: PeerCredential,
    ) -> Result<Self, TransportError> {
        let addresses = endpoint
            .to_socket_addrs()
            .map_err(io_error)?
            .collect::<Vec<_>>();
        let [addr] = addresses.as_slice() else {
            return Err(TransportError::RedirectDenied);
        };
        Ok(Self::new(*addr, credential))
    }

    fn connect_fresh(&self, deadline: Deadline) -> Result<PooledEntry<TcpStream>, TransportError> {
        let stream =
            TcpStream::connect_timeout(&self.endpoint, deadline.remaining()?).map_err(io_error)?;
        let _ = stream.set_nodelay(true);
        stream
            .set_read_timeout(Some(IO_POLL_INTERVAL))
            .map_err(io_error)?;
        stream
            .set_write_timeout(Some(IO_POLL_INTERVAL))
            .map_err(io_error)?;
        Ok(PooledEntry::new(stream, Instant::now()))
    }

    fn checkout(&self) -> Option<PooledEntry<TcpStream>> {
        self.pool
            .lock()
            .ok()
            .and_then(|mut pool| pool.checkout(Instant::now()))
    }

    fn checkin(&self, entry: PooledEntry<TcpStream>) {
        if let Ok(mut pool) = self.pool.lock() {
            pool.checkin(entry, Instant::now());
        }
    }

    #[cfg(test)]
    pub(crate) fn idle_pool_len(&self) -> usize {
        self.pool.lock().map(|pool| pool.idle_len()).unwrap_or(0)
    }
}

impl HostedTransport for AuthenticatedClient {
    fn exchange(
        &self,
        request: HostedRequest,
        deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError> {
        if cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        let request_bytes = request.encode()?;
        let request_descriptor = descriptor_from_bytes(&request_bytes);

        if let Some(mut pooled) = self.checkout() {
            match client_framed_exchange_retryable(
                &mut pooled.conn,
                &self.credential,
                &self.service_identity,
                &request,
                &request_bytes,
                request_descriptor,
                self.hello_version,
                deadline,
                cancel,
            ) {
                Ok(response) => {
                    if !cancel.is_cancelled() && deadline.remaining().is_ok() {
                        self.checkin(pooled);
                    }
                    return Ok(response);
                }
                Err(ExchangeFailure::RetryablePreRequest(_)) => {
                    // Discard the stale pooled connection and retry once on a fresh socket.
                    drop(pooled);
                }
                Err(ExchangeFailure::Fatal(error)) => {
                    drop(pooled);
                    return Err(error);
                }
            }
        }

        let mut fresh = self.connect_fresh(deadline)?;
        match client_framed_exchange_retryable(
            &mut fresh.conn,
            &self.credential,
            &self.service_identity,
            &request,
            &request_bytes,
            request_descriptor,
            self.hello_version,
            deadline,
            cancel,
        ) {
            Ok(response) => {
                if !cancel.is_cancelled() && deadline.remaining().is_ok() {
                    self.checkin(fresh);
                }
                Ok(response)
            }
            Err(error) => {
                drop(fresh);
                Err(error.into_transport_error())
            }
        }
    }
}

pub(crate) enum ExchangeFailure {
    /// Stale-connection EOF/reset while sending `HELLO_TAG` or reading
    /// `CHALLENGE_TAG` (before `REQUEST_TAG` was written). Safe to retry once.
    RetryablePreRequest(TransportError),
    /// Non-retryable error (protocol/auth/scope/deadline/cancel/post-request I/O).
    Fatal(TransportError),
}

impl ExchangeFailure {
    pub(crate) fn into_transport_error(self) -> TransportError {
        match self {
            Self::RetryablePreRequest(error) | Self::Fatal(error) => error,
        }
    }
}

/// Performs the canonical hello/challenge/authenticated-frame exchange over any
/// established readable and writable stream, classifying pre-`REQUEST_TAG`
/// stale-connection EOF/reset errors so pooled clients may safely retry once.
#[allow(clippy::too_many_arguments)]
pub(crate) fn client_framed_exchange_retryable<S: Read + Write>(
    stream: &mut S,
    credential: &PeerCredential,
    expected_service_identity: &str,
    request: &HostedRequest,
    request_bytes: &[u8],
    request_descriptor: [u8; 48],
    hello_version: HelloVersion,
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<HostedResponse, ExchangeFailure> {
    let hello = match hello_version {
        HelloVersion::V2 => {
            encode_hello_v2(&credential.identity, &request.scope, request_descriptor)
        }
        HelloVersion::V1 => {
            encode_hello_v1_bytes(&credential.identity, request_bytes, request_descriptor)
        }
    }
    .map_err(ExchangeFailure::Fatal)?;
    if let Err(err) = write_frame_classified(stream, &hello, deadline, cancel) {
        return Err(err.into_pre_request_failure());
    }
    let challenge = match read_frame_classified(stream, deadline, cancel) {
        Ok(frame) => frame,
        Err(err) => return Err(err.into_pre_request_failure()),
    };
    let (service_identity, token, session, expires_ms) =
        decode_challenge_or_error(&challenge).map_err(ExchangeFailure::Fatal)?;
    if service_identity != expected_service_identity {
        return Err(ExchangeFailure::Fatal(TransportError::AuthenticationFailed));
    }
    if expires_ms <= now_ms() {
        return Err(ExchangeFailure::Fatal(TransportError::StaleChallenge));
    }
    let nonce = random_id().map_err(ExchangeFailure::Fatal)?;
    let signature = sign_auth_request(&credential.secret, request_bytes, token, nonce, session);
    let frame = encode_auth_frame_bytes(request_bytes, token, nonce, &signature)
        .map_err(ExchangeFailure::Fatal)?;
    // Once REQUEST_TAG is written, never retry on a fresh connection.
    write_frame(stream, &frame, deadline, cancel).map_err(ExchangeFailure::Fatal)?;
    let response = read_frame(stream, deadline, cancel).map_err(ExchangeFailure::Fatal)?;
    let response = decode_auth_response_or_error(
        &response,
        &credential.secret,
        token,
        session,
        request_descriptor,
    )
    .map_err(ExchangeFailure::Fatal)?;
    if response.request_id != request.request_id {
        return Err(ExchangeFailure::Fatal(TransportError::MalformedFrame(
            "response.requestID",
        )));
    }
    Ok(response)
}

/// Operator transport contract.
pub trait OperatorTransport {
    /// Exchanges an operator request with the operator role enforced.
    fn exchange_operator(
        &self,
        request: HostedRequest,
        deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError>;
}

/// Operator client.
#[derive(Clone, Debug)]
pub struct OperatorClient(pub AuthenticatedClient);

impl OperatorClient {
    /// Creates an operator client and rejects a non-operator credential.
    pub fn new(endpoint: SocketAddr, credential: PeerCredential) -> Result<Self, TransportError> {
        if credential.role != PeerRole::Operator {
            return Err(TransportError::AuthenticationFailed);
        }
        Ok(Self(AuthenticatedClient::new(endpoint, credential)))
    }
}

impl OperatorTransport for OperatorClient {
    fn exchange_operator(
        &self,
        request: HostedRequest,
        deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError> {
        self.0.exchange(request, deadline, cancel)
    }
}

fn put_scope(out: &mut Vec<u8>, scope: &HostedScope) -> Result<(), TransportError> {
    out.extend_from_slice(&scope.team);
    out.extend_from_slice(&scope.repository);
    out.extend_from_slice(&scope.authority_journal);
    out.extend_from_slice(&scope.target_log);
    put_bytes(out, scope.target.as_bytes(), "scope.target")
}
fn read_scope(r: &mut Reader<'_>) -> Result<HostedScope, TransportError> {
    let team = r.fixed::<16>("scope.team")?;
    let repository = r.fixed::<16>("scope.repository")?;
    let authority_journal = r.fixed::<16>("scope.authorityJournal")?;
    let target_log = r.fixed::<16>("scope.targetLog")?;
    let target = String::from_utf8(r.bytes(256, "scope.target")?)
        .map_err(|_| TransportError::MalformedFrame("scope.target"))?;
    HostedScope::new(team, repository, authority_journal, target_log, target)
}
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8], field: &'static str) -> Result<(), TransportError> {
    let len = u32::try_from(bytes.len()).map_err(|_| TransportError::MalformedFrame(field))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}
fn read_ascii(
    r: &mut Reader<'_>,
    field: &'static str,
    max: usize,
) -> Result<String, TransportError> {
    let bytes = r.bytes(max, field)?;
    if !bytes.is_ascii() || bytes.is_empty() {
        return Err(TransportError::MalformedFrame(field));
    }
    String::from_utf8(bytes).map_err(|_| TransportError::MalformedFrame(field))
}
fn bounded(bytes: Vec<u8>) -> Result<Vec<u8>, TransportError> {
    if bytes.len() > MAX_FRAME_BYTES {
        Err(TransportError::FrameTooLarge)
    } else {
        Ok(bytes)
    }
}
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}
fn random_id() -> Result<[u8; 16], TransportError> {
    let mut id = [0u8; 16];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| TransportError::Io("secure randomness unavailable".into()))?;
    Ok(id)
}
#[cfg(test)]
pub(crate) fn sign_bytes(secret: &[u8], bytes: &[u8]) -> Vec<u8> {
    sign_parts(secret, &[bytes]).to_vec()
}
#[cfg(test)]
pub(crate) fn descriptor(request: &HostedRequest) -> Result<[u8; 48], TransportError> {
    Ok(descriptor_from_bytes(&request.encode()?))
}
#[cfg(test)]
pub(crate) fn auth_material(
    request: &HostedRequest,
    token: [u8; 16],
    nonce: [u8; 16],
    session: [u8; 16],
) -> Result<Vec<u8>, TransportError> {
    let mut out = request.encode()?;
    out.extend_from_slice(&token);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&session);
    Ok(out)
}
#[cfg(test)]
fn response_material(
    response: &[u8],
    token: [u8; 16],
    session: [u8; 16],
    request_descriptor: [u8; 48],
) -> Result<Vec<u8>, TransportError> {
    if response.len() > MAX_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge);
    }
    let mut out = Vec::with_capacity(response.len() + 80);
    out.extend_from_slice(response);
    out.extend_from_slice(&token);
    out.extend_from_slice(&session);
    out.extend_from_slice(&request_descriptor);
    Ok(out)
}
#[cfg(test)]
pub(crate) fn encode_hello(
    identity: &str,
    request: &HostedRequest,
    descriptor: [u8; 48],
) -> Result<Vec<u8>, TransportError> {
    encode_hello_v1_bytes(identity, &request.encode()?, descriptor)
}
pub(crate) fn encode_challenge(
    service_identity: &str,
    token: [u8; 16],
    session: [u8; 16],
    expires_ms: u64,
) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    out.extend_from_slice(CHALLENGE_TAG);
    put_bytes(&mut out, service_identity.as_bytes(), "serviceIdentity")?;
    out.extend_from_slice(&token);
    out.extend_from_slice(&session);
    out.extend_from_slice(&expires_ms.to_be_bytes());
    bounded(out)
}
pub(crate) fn encode_error(error: TransportError) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(ERROR_TAG);
    let _ = put_bytes(&mut out, error.code().as_bytes(), "error");
    out
}
pub(crate) fn decode_challenge(
    bytes: &[u8],
) -> Result<(String, [u8; 16], [u8; 16], u64), TransportError> {
    let mut r = Reader::new(bytes);
    r.tag(CHALLENGE_TAG)?;
    let service_identity = read_ascii(&mut r, "serviceIdentity", 128)?;
    let token = r.fixed::<16>("token")?;
    let session = r.fixed::<16>("session")?;
    let exp = r.u64("expiresMs")?;
    r.finish()?;
    Ok((service_identity, token, session, exp))
}
pub(crate) fn decode_challenge_or_error(
    bytes: &[u8],
) -> Result<(String, [u8; 16], [u8; 16], u64), TransportError> {
    if bytes.starts_with(ERROR_TAG) {
        let mut r = Reader::new(bytes);
        r.tag(ERROR_TAG)?;
        let code = r.bytes(64, "error")?;
        r.finish()?;
        return Err(decode_error_code(&code));
    }
    decode_challenge(bytes)
}
pub(crate) fn decode_error_code(code: &[u8]) -> TransportError {
    match code {
        b"ERR_NET_AUTH" => TransportError::AuthenticationFailed,
        b"ERR_NET_SCOPE" => TransportError::ScopeDenied,
        b"ERR_NET_STALE_CHALLENGE" => TransportError::StaleChallenge,
        b"ERR_NET_LIMIT" => TransportError::CapacityExceeded,
        b"ERR_NET_FRAME_TOO_LARGE" => TransportError::FrameTooLarge,
        _ => TransportError::Rejected(String::from_utf8_lossy(code).into_owned()),
    }
}
#[cfg(test)]
pub(crate) fn encode_auth_frame(
    request: &HostedRequest,
    token: [u8; 16],
    nonce: [u8; 16],
    signature: &[u8],
) -> Result<Vec<u8>, TransportError> {
    encode_auth_frame_bytes(&request.encode()?, token, nonce, signature)
}
fn decode_auth_frame(bytes: &[u8]) -> Result<AuthFrame<'_>, TransportError> {
    let mut r = Reader::new(bytes);
    r.tag(REQUEST_TAG)?;
    let token = r.fixed::<16>("token")?;
    let nonce = r.fixed::<16>("nonce")?;
    let signature = r.bytes_slice(64, "signature")?;
    let request_bytes = r.bytes_slice(MAX_FRAME_BYTES, "request")?;
    let request = HostedRequest::decode(request_bytes)?;
    r.finish()?;
    Ok((request, request_bytes, token, nonce, signature))
}
fn encode_auth_response(
    response: &[u8],
    token: [u8; 16],
    session: [u8; 16],
    signature: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::with_capacity(
        RESPONSE_TAG
            .len()
            .saturating_add(16)
            .saturating_add(16)
            .saturating_add(4)
            .saturating_add(signature.len())
            .saturating_add(4)
            .saturating_add(response.len()),
    );
    out.extend_from_slice(RESPONSE_TAG);
    out.extend_from_slice(&token);
    out.extend_from_slice(&session);
    put_bytes(&mut out, signature, "response.signature")?;
    put_bytes(&mut out, response, "response")?;
    bounded(out)
}
fn decode_auth_response_or_error(
    bytes: &[u8],
    secret: &[u8],
    expected_token: [u8; 16],
    expected_session: [u8; 16],
    request_descriptor: [u8; 48],
) -> Result<HostedResponse, TransportError> {
    if bytes.starts_with(ERROR_TAG) {
        let mut r = Reader::new(bytes);
        r.tag(ERROR_TAG)?;
        let code = r.bytes_slice(64, "error")?;
        r.finish()?;
        return Err(decode_error_code(code));
    }
    let mut r = Reader::new(bytes);
    r.tag(RESPONSE_TAG)?;
    let token = r.fixed::<16>("response.token")?;
    let session = r.fixed::<16>("response.session")?;
    let signature = r.bytes_slice(64, "response.signature")?;
    let response_bytes = r.bytes_slice(MAX_FRAME_BYTES, "response")?;
    r.finish()?;
    if token != expected_token || session != expected_session {
        return Err(TransportError::AuthenticationFailed);
    }
    let expected = sign_auth_response(secret, response_bytes, token, session, request_descriptor)?;
    if !constant_time_eq(signature, &expected) {
        return Err(TransportError::AuthenticationFailed);
    }
    HostedResponse::decode(response_bytes)
}
struct ClassifiedIoError {
    error: TransportError,
    stale_peer_closed: bool,
}

impl ClassifiedIoError {
    fn into_pre_request_failure(self) -> ExchangeFailure {
        if self.stale_peer_closed {
            ExchangeFailure::RetryablePreRequest(self.error)
        } else {
            ExchangeFailure::Fatal(self.error)
        }
    }
}

fn is_stale_close_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    )
}

pub(crate) fn write_frame<S: Write>(
    stream: &mut S,
    body: &[u8],
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<(), TransportError> {
    write_frame_classified(stream, body, deadline, cancel).map_err(|err| err.error)
}

fn write_frame_classified<S: Write>(
    stream: &mut S,
    body: &[u8],
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<(), ClassifiedIoError> {
    if body.len() > MAX_FRAME_BYTES {
        return Err(ClassifiedIoError {
            error: TransportError::FrameTooLarge,
            stale_peer_closed: false,
        });
    };
    if cancel.is_cancelled() {
        return Err(ClassifiedIoError {
            error: TransportError::Cancelled,
            stale_peer_closed: false,
        });
    };
    let len = u32::try_from(body.len())
        .map_err(|_| ClassifiedIoError {
            error: TransportError::FrameTooLarge,
            stale_peer_closed: false,
        })?
        .to_be_bytes();
    let mut framed = Vec::with_capacity(len.len() + body.len());
    framed.extend_from_slice(&len);
    framed.extend_from_slice(body);
    write_all_until_classified(stream, &framed, deadline, cancel)
}

pub(crate) fn read_frame<S: Read>(
    stream: &mut S,
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, TransportError> {
    read_frame_classified(stream, deadline, cancel).map_err(|err| err.error)
}

fn read_frame_classified<S: Read>(
    stream: &mut S,
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, ClassifiedIoError> {
    if cancel.is_cancelled() {
        return Err(ClassifiedIoError {
            error: TransportError::Cancelled,
            stale_peer_closed: false,
        });
    };
    let mut len = [0u8; 4];
    read_exact_until_classified(stream, &mut len, deadline, cancel)?;
    let size = usize::try_from(u32::from_be_bytes(len)).map_err(|_| ClassifiedIoError {
        error: TransportError::FrameTooLarge,
        stale_peer_closed: false,
    })?;
    if size > MAX_FRAME_BYTES {
        return Err(ClassifiedIoError {
            error: TransportError::FrameTooLarge,
            stale_peer_closed: false,
        });
    };
    let mut body = vec![0u8; size];
    read_exact_until_classified(stream, &mut body, deadline, cancel)?;
    Ok(body)
}

/// Waits for the next keep-alive request frame between requests.
/// Returns `Ok(None)` without recording an error if the peer closes cleanly,
/// the idle/lifetime deadline elapses, or `cancel` fires before any byte of
/// the next frame arrives.
fn read_next_keep_alive_frame<S: Read>(
    stream: &mut S,
    idle_deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<Option<Vec<u8>>, TransportError> {
    let mut len = [0u8; 4];
    let mut offset = 0;
    while offset < len.len() {
        if cancel.is_cancelled() {
            if offset == 0 {
                return Ok(None);
            }
            return Err(TransportError::Cancelled);
        }
        let active_deadline = if offset == 0 {
            if idle_deadline.remaining().is_err() {
                return Ok(None);
            }
            idle_deadline
        } else {
            Deadline::after(Duration::from_secs(5))
        };
        let _ = active_deadline;
        match stream.read(&mut len[offset..]) {
            Ok(0) => {
                if offset == 0 {
                    return Ok(None);
                }
                return Err(TransportError::Io(
                    std::io::Error::from(std::io::ErrorKind::UnexpectedEof).to_string(),
                ));
            }
            Ok(read) => {
                offset += read;
                if offset < len.len() {
                    read_exact_until_classified(
                        stream,
                        &mut len[offset..],
                        Deadline::after(Duration::from_secs(5)),
                        cancel,
                    )
                    .map_err(|err| err.error)?;
                    break;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(error) if offset == 0 && is_stale_close_kind(error.kind()) => {
                return Ok(None);
            }
            Err(error) => return Err(io_error(error)),
        }
    }
    let size =
        usize::try_from(u32::from_be_bytes(len)).map_err(|_| TransportError::FrameTooLarge)?;
    if size > MAX_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge);
    }
    let mut body = vec![0u8; size];
    read_exact_until_classified(
        stream,
        &mut body,
        Deadline::after(Duration::from_secs(5)),
        cancel,
    )
    .map_err(|err| err.error)?;
    Ok(Some(body))
}

fn read_exact_until_classified<S: Read>(
    stream: &mut S,
    buffer: &mut [u8],
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<(), ClassifiedIoError> {
    let mut offset = 0;
    while offset < buffer.len() {
        if cancel.is_cancelled() {
            return Err(ClassifiedIoError {
                error: TransportError::Cancelled,
                stale_peer_closed: false,
            });
        }
        deadline.remaining().map_err(|error| ClassifiedIoError {
            error,
            stale_peer_closed: false,
        })?;
        match stream.read(&mut buffer[offset..]) {
            Ok(0) => {
                return Err(ClassifiedIoError {
                    error: TransportError::Io(
                        std::io::Error::from(std::io::ErrorKind::UnexpectedEof).to_string(),
                    ),
                    stale_peer_closed: true,
                });
            }
            Ok(read) => offset += read,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => {
                let stale = is_stale_close_kind(error.kind());
                return Err(ClassifiedIoError {
                    error: io_error(error),
                    stale_peer_closed: stale,
                });
            }
        }
    }
    Ok(())
}

fn write_all_until_classified<S: Write>(
    stream: &mut S,
    buffer: &[u8],
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<(), ClassifiedIoError> {
    let mut offset = 0;
    while offset < buffer.len() {
        if cancel.is_cancelled() {
            return Err(ClassifiedIoError {
                error: TransportError::Cancelled,
                stale_peer_closed: false,
            });
        }
        deadline.remaining().map_err(|error| ClassifiedIoError {
            error,
            stale_peer_closed: false,
        })?;
        match stream.write(&buffer[offset..]) {
            Ok(0) => {
                return Err(ClassifiedIoError {
                    error: TransportError::Io("socket write returned zero".into()),
                    stale_peer_closed: true,
                });
            }
            Ok(written) => offset += written,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => {
                let stale = is_stale_close_kind(error.kind());
                return Err(ClassifiedIoError {
                    error: io_error(error),
                    stale_peer_closed: stale,
                });
            }
        }
    }
    Ok(())
}
fn io_error(error: std::io::Error) -> TransportError {
    if matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        TransportError::DeadlineExceeded
    } else {
        TransportError::Io(error.to_string())
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn tag(&mut self, tag: &[u8]) -> Result<(), TransportError> {
        if self.bytes.get(..tag.len()) != Some(tag) {
            return Err(TransportError::UnknownFrame);
        }
        self.pos = tag.len();
        Ok(())
    }
    fn fixed<const N: usize>(&mut self, field: &'static str) -> Result<[u8; N], TransportError> {
        let end = self
            .pos
            .checked_add(N)
            .ok_or(TransportError::MalformedFrame(field))?;
        let bytes = self
            .bytes
            .get(self.pos..end)
            .ok_or(TransportError::MalformedFrame(field))?;
        self.pos = end;
        let mut out = [0u8; N];
        out.copy_from_slice(bytes);
        Ok(out)
    }
    fn bytes_slice(&mut self, max: usize, field: &'static str) -> Result<&'a [u8], TransportError> {
        let len_bytes = self.fixed::<4>(field)?;
        let len = usize::try_from(u32::from_be_bytes(len_bytes))
            .map_err(|_| TransportError::MalformedFrame(field))?;
        if len > max {
            return Err(if field == "payload" || field == "request" {
                TransportError::FrameTooLarge
            } else {
                TransportError::MalformedFrame(field)
            });
        }
        let end = self
            .pos
            .checked_add(len)
            .ok_or(TransportError::MalformedFrame(field))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(TransportError::MalformedFrame(field))?;
        self.pos = end;
        Ok(slice)
    }
    fn bytes(&mut self, max: usize, field: &'static str) -> Result<Vec<u8>, TransportError> {
        self.bytes_slice(max, field).map(|slice| slice.to_vec())
    }
    fn u64(&mut self, field: &'static str) -> Result<u64, TransportError> {
        Ok(u64::from_be_bytes(self.fixed::<8>(field)?))
    }
    fn u32(&mut self, field: &'static str) -> Result<u32, TransportError> {
        Ok(u32::from_be_bytes(self.fixed::<4>(field)?))
    }
    fn rest(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }
    fn finish(&self) -> Result<(), TransportError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(TransportError::MalformedFrame("trailing"))
        }
    }
}

#[cfg(test)]
mod tests;
