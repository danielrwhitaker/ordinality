//! Mutually authenticated TLS 1.3 transport for the hosted service boundary.
//!
//! This is the M8-1.3 reference transport: TLS 1.3 only (TLS 1.2 is compiled
//! out of the workspace `rustls` dependency), pinned service, client and
//! operator identities, verified name, trust chain, validity, revocation and
//! rotation overlap. The canonical M7 framed challenge/nonce exchange runs
//! inside the encrypted channel, so request binding, replay refusal and
//! bounded framing are unchanged. No application bytes flow before the
//! negotiated protocol, ALPN, peer pin, validity and revocation checks pass,
//! and transport authentication never supplies a grant or proof verdict.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{digest, SHA384};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use zeroize::Zeroizing;

mod verifier;

use verifier::PinningClientVerifier;

use crate::{
    client_framed_exchange_retryable, default_queue_capacity, default_worker_count,
    descriptor_from_bytes, serve_accept_loop, serve_framed_session, CancellationToken,
    ChallengeTable, ClientPoolConfig, ConnectionPool, Deadline, ExchangeFailure, HelloVersion,
    HostedRequest, HostedResponse, HostedTransport, KeepAliveConfig, NonceTable, OperatorTransport,
    PeerCredential, PeerRole, PooledEntry, ServiceConfig, ServiceHandler, TransportError,
    IO_POLL_INTERVAL,
};

/// Exact ALPN token required on every hosted TLS session.
pub const TLS_TRANSPORT_ALPN: &[u8] = b"pqvcs-hosted/1";
/// Exact TLS 1.3 marker used in endpoint records.
pub const TLS13_PROTOCOL: &str = "TLS1.3";

/// SHA-384 digest of one DER certificate.
pub fn cert_digest(der: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out.copy_from_slice(digest(&SHA384, der).as_ref());
    out
}

/// The phase an endpoint reached before failure or completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlsPhase {
    /// TCP connect or accept.
    Connect,
    /// The TLS handshake itself.
    Handshake,
    /// Post-handshake pin, identity, revocation and ALPN verification.
    PeerVerification,
    /// The canonical framed exchange, including challenge and nonce checks.
    FrameExchange,
}

/// One redacted endpoint observation. Never carries secrets or payload bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointRecord {
    /// Which end of the connection produced the record.
    pub end: TransportEnd,
    /// Negotiated protocol string, or `none` when negotiation never completed.
    pub protocol: String,
    /// Whether the exact required ALPN token was negotiated.
    pub alpn_match: bool,
    /// Authenticated transport role bound to the peer pin, when established.
    pub role: Option<PeerRole>,
    /// Identity bound to the peer leaf pin, when established.
    pub peer_identity: Option<String>,
    /// Whether the peer leaf digest matched an enrolled pin for that identity.
    pub pin_match: bool,
    /// Furthest phase reached successfully.
    pub reached: TlsPhase,
    /// Phase in which the exchange failed, when it failed.
    pub failure_phase: Option<TlsPhase>,
    /// Stable failure detail class, never a secret or payload fragment.
    pub detail: String,
}

/// One end of a transport session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportEnd {
    /// The connecting side.
    Client,
    /// The listening side.
    Server,
}

impl EndpointRecord {
    fn new(end: TransportEnd) -> Self {
        Self {
            end,
            protocol: "none".into(),
            alpn_match: false,
            role: None,
            peer_identity: None,
            pin_match: false,
            reached: TlsPhase::Connect,
            failure_phase: None,
            detail: String::new(),
        }
    }
    fn fail(mut self, phase: TlsPhase, detail: &'static str) -> Self {
        self.failure_phase = Some(phase);
        self.detail = detail.into();
        self
    }
}

/// A thread-safe observation sink shared between endpoint and verifier.
#[derive(Clone, Default, Debug)]
pub struct EndpointLog(Arc<Mutex<Vec<EndpointRecord>>>);

impl EndpointLog {
    /// Creates an empty log.
    pub fn new() -> Self {
        Self::default()
    }
    /// Appends one record.
    pub fn push(&self, record: EndpointRecord) {
        if let Ok(mut log) = self.0.lock() {
            log.push(record);
        }
    }
    /// Copies all records in connection order.
    pub fn records(&self) -> Vec<EndpointRecord> {
        self.0.lock().map(|log| log.clone()).unwrap_or_default()
    }
}

/// Pin enrollment for one identity. Several simultaneous leaf digests express
/// rotation overlap; removing the predecessor ends acceptance of the old key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerPin {
    /// Role bound to this identity.
    pub role: PeerRole,
    /// Acceptable SHA-384 leaf certificate digests.
    pub leaf_digests: BTreeSet<[u8; 48]>,
}

/// Trust configuration for the pinned fixture or deployment trust domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsTrust {
    /// DER trust anchors (exact test CA or pinned production roots).
    pub root_certs_der: Vec<Vec<u8>>,
    /// Enrolled identities keyed by identity string.
    pub pins: BTreeMap<String, PeerPin>,
    /// Revoked leaf SHA-384 digests, checked before any pin acceptance.
    pub revoked_leaf_digests: BTreeSet<[u8; 48]>,
}

impl TlsTrust {
    fn root_store(&self) -> Result<RootCertStore, TransportError> {
        let mut store = RootCertStore::empty();
        for der in &self.root_certs_der {
            store
                .add(CertificateDer::from(der.clone()))
                .map_err(|_| TransportError::AuthenticationFailed)?;
        }
        Ok(store)
    }
    fn leaf_status(&self, leaf: &[u8]) -> Result<(String, PeerRole, [u8; 48]), TransportError> {
        let digest = cert_digest(leaf);
        if self.revoked_leaf_digests.contains(&digest) {
            return Err(TransportError::AuthenticationFailed);
        }
        for (identity, pin) in &self.pins {
            if pin.leaf_digests.contains(&digest) {
                return Ok((identity.clone(), pin.role, digest));
            }
        }
        Err(TransportError::AuthenticationFailed)
    }
}

/// Certificate chain and private key for one endpoint identity.
#[derive(Clone)]
pub struct TlsIdentityMaterial {
    /// DER chain, leaf first.
    pub cert_chain_der: Vec<Vec<u8>>,
    /// PKCS#8 DER private key.
    pub private_key_der: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for TlsIdentityMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsIdentityMaterial")
            .field("cert_chain_len", &self.cert_chain_der.len())
            .field("private_key_der", &"<redacted>")
            .finish()
    }
}

impl TlsIdentityMaterial {
    /// Constructs identity material from DER certificate chain (leaf first)
    /// and a PKCS#8 DER private key.
    pub fn from_der(cert_chain_der: Vec<Vec<u8>>, private_key_der: Vec<u8>) -> Self {
        Self {
            cert_chain_der,
            private_key_der: Zeroizing::new(private_key_der),
        }
    }

    fn certified_key(
        &self,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TransportError> {
        if self.cert_chain_der.is_empty() {
            return Err(TransportError::AuthenticationFailed);
        }
        let chain = self
            .cert_chain_der
            .iter()
            .map(|der| CertificateDer::from(der.clone()))
            .collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.private_key_der.to_vec()));
        Ok((chain, key))
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(default_provider())
}

fn configure_socket(stream: &TcpStream) -> Result<(), TransportError> {
    stream.set_nonblocking(false).map_err(io_err)?;
    let _ = stream.set_nodelay(true);
    stream
        .set_read_timeout(Some(IO_POLL_INTERVAL))
        .map_err(io_err)?;
    stream
        .set_write_timeout(Some(IO_POLL_INTERVAL))
        .map_err(io_err)?;
    Ok(())
}

fn io_err(error: std::io::Error) -> TransportError {
    if matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        TransportError::DeadlineExceeded
    } else {
        TransportError::Io(error.to_string())
    }
}

trait TlsConn {
    fn complete_io_bounded(
        &mut self,
        stream: &mut TcpStream,
        deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<(), TransportError>;
    fn negotiated_protocol_tls13(&self) -> bool;
    fn alpn(&self) -> Option<Vec<u8>>;
    fn leaf_cert(&self) -> Option<Vec<u8>>;
}

fn complete_io_bounded_common<SideData>(
    conn: &mut rustls::ConnectionCommon<SideData>,
    stream: &mut TcpStream,
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<(), TransportError> {
    while conn.is_handshaking() {
        if cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        deadline.remaining()?;
        match conn.complete_io(stream) {
            Ok(_) => {}
            Err(error) => {
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    continue;
                }
                let _ = error;
                return Err(TransportError::AuthenticationFailed);
            }
        }
    }
    Ok(())
}

impl TlsConn for ClientConnection {
    fn complete_io_bounded(
        &mut self,
        stream: &mut TcpStream,
        deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<(), TransportError> {
        complete_io_bounded_common(self, stream, deadline, cancel)
    }

    fn negotiated_protocol_tls13(&self) -> bool {
        self.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
    }

    fn alpn(&self) -> Option<Vec<u8>> {
        self.alpn_protocol().map(|p| p.to_vec())
    }

    fn leaf_cert(&self) -> Option<Vec<u8>> {
        self.peer_certificates()
            .and_then(|certs| certs.first())
            .map(|cert| cert.as_ref().to_vec())
    }
}

impl TlsConn for ServerConnection {
    fn complete_io_bounded(
        &mut self,
        stream: &mut TcpStream,
        deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<(), TransportError> {
        complete_io_bounded_common(self, stream, deadline, cancel)
    }

    fn negotiated_protocol_tls13(&self) -> bool {
        self.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
    }

    fn alpn(&self) -> Option<Vec<u8>> {
        self.alpn_protocol().map(|p| p.to_vec())
    }

    fn leaf_cert(&self) -> Option<Vec<u8>> {
        self.peer_certificates()
            .and_then(|certs| certs.first())
            .map(|cert| cert.as_ref().to_vec())
    }
}

fn verify_negotiated<C: TlsConn>(
    conn: &C,
    record: &mut EndpointRecord,
) -> Result<(), TransportError> {
    if !conn.negotiated_protocol_tls13() {
        return Err(TransportError::AuthenticationFailed);
    }
    record.protocol = TLS13_PROTOCOL.into();
    if conn.alpn().as_deref() != Some(TLS_TRANSPORT_ALPN) {
        return Err(TransportError::AuthenticationFailed);
    }
    record.alpn_match = true;
    record.reached = TlsPhase::Handshake;
    Ok(())
}

fn verify_leaf<C: TlsConn>(
    conn: &C,
    trust: &TlsTrust,
    expected_identity: Option<&str>,
    record: &mut EndpointRecord,
) -> Result<(String, PeerRole, [u8; 48]), TransportError> {
    let leaf = conn
        .leaf_cert()
        .ok_or(TransportError::AuthenticationFailed)?;
    let (identity, role, digest) = trust.leaf_status(&leaf)?;
    if let Some(expected) = expected_identity
        && identity != expected
    {
        return Err(TransportError::AuthenticationFailed);
    }
    record.pin_match = true;
    record.peer_identity = Some(identity.clone());
    record.role = Some(role);
    record.reached = TlsPhase::PeerVerification;
    Ok((identity, role, digest))
}

fn server_config(
    trust: &TlsTrust,
    material: &TlsIdentityMaterial,
) -> Result<ServerConfig, TransportError> {
    let roots = Arc::new(trust.root_store()?);
    let crypto = provider();
    let inner = WebPkiClientVerifier::builder_with_provider(roots, crypto.clone())
        .build()
        .map_err(|_| TransportError::AuthenticationFailed)?;
    let verifier = Arc::new(PinningClientVerifier {
        inner,
        pins: Arc::new(trust.pins.clone()),
        revoked: Arc::new(trust.revoked_leaf_digests.clone()),
    });
    let (chain, key) = material.certified_key()?;
    let mut config = ServerConfig::builder_with_provider(crypto)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TransportError::AuthenticationFailed)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|_| TransportError::AuthenticationFailed)?;
    config.alpn_protocols = vec![TLS_TRANSPORT_ALPN.to_vec()];
    Ok(config)
}

fn client_config(
    trust: &TlsTrust,
    material: &TlsIdentityMaterial,
) -> Result<ClientConfig, TransportError> {
    let (chain, key) = material.certified_key()?;
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TransportError::AuthenticationFailed)?
        .with_root_certificates(trust.root_store()?)
        .with_client_auth_cert(chain, key)
        .map_err(|_| TransportError::AuthenticationFailed)?;
    config.alpn_protocols = vec![TLS_TRANSPORT_ALPN.to_vec()];
    Ok(config)
}

/// Flushes queued TLS alert bytes and drains the receive side briefly so the
/// teardown cannot RST-discard a fatal alert already in flight. Closing a
/// socket with unread peer data discards the alert and the peer observes an
/// undifferentiated reset instead of the certificate verdict.
fn graceful_reject_server(
    conn: &mut ServerConnection,
    stream: &mut TcpStream,
    cancel: &CancellationToken,
) {
    if cancel.is_cancelled() {
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return;
    }
    conn.send_close_notify();
    for _ in 0..8 {
        if cancel.is_cancelled() || !conn.wants_write() {
            break;
        }
        if conn.complete_io(stream).is_err() {
            break;
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(80)));
    let mut sink = [0u8; 512];
    let deadline = std::time::Instant::now() + Duration::from_millis(200);
    while !cancel.is_cancelled() && std::time::Instant::now() < deadline {
        match stream.read(&mut sink) {
            Ok(0) => break,
            Ok(_) => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                break
            }
            Err(_) => break,
        }
    }
}

/// Maps a TLS fatal alert surfaced through the framed stream to channel
/// authentication failure. In TLS 1.3 the peer's certificate verdict can only
/// be delivered after the handshake nominally completes, so certificate
/// rejection alerts surface in the first framed exchange; they are not
/// ordinary io failures.
fn map_alert(
    result: Result<HostedResponse, TransportError>,
) -> Result<HostedResponse, TransportError> {
    result.map_err(|error| match error {
        TransportError::Io(ref message) if message.contains("received fatal alert") => {
            TransportError::AuthenticationFailed
        }
        other => other,
    })
}

fn map_alert_unit(result: Result<(), TransportError>) -> Result<(), TransportError> {
    result.map_err(|error| match error {
        TransportError::Io(ref message) if message.contains("received fatal alert") => {
            TransportError::AuthenticationFailed
        }
        other => other,
    })
}

/// TLS 1.3 service listener configuration.
pub struct TlsServiceConfig {
    /// Bind address.
    pub bind: SocketAddr,
    /// TLS certificate and key of the service identity.
    pub service_material: TlsIdentityMaterial,
    /// Trust domain: roots, identity pins and revocations.
    pub trust: TlsTrust,
    /// Framed-exchange configuration (service identity, peers, challenge lifetime).
    pub framed: ServiceConfig,
}

impl fmt::Debug for TlsServiceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsServiceConfig")
            .field("bind", &self.bind)
            .field("service_material", &self.service_material)
            .field("trust", &self.trust)
            .field("framed", &self.framed)
            .finish()
    }
}

/// A mutually authenticated TLS 1.3 service listener.
pub struct TlsServiceListener<H> {
    listener: TcpListener,
    server_config: Arc<ServerConfig>,
    trust: Arc<TlsTrust>,
    framed_config: Arc<ServiceConfig>,
    handler: Arc<H>,
    challenges: Arc<Mutex<ChallengeTable>>,
    redeemed_nonces: Arc<Mutex<NonceTable>>,
    observations: EndpointLog,
    keep_alive: KeepAliveConfig,
    accepted_connections: Arc<AtomicUsize>,
}

impl<H: ServiceHandler> TlsServiceListener<H> {
    /// Binds the listener, validating the TLS configuration before any accept.
    pub fn bind(config: TlsServiceConfig, handler: H) -> Result<Self, TransportError> {
        let server = server_config(&config.trust, &config.service_material)?;
        // Enroll every framed peer identity in the pin domain with matching role.
        for peer in &config.framed.peers {
            match config.trust.pins.get(&peer.identity) {
                Some(pin) if pin.role == peer.role => {}
                _ => return Err(TransportError::AuthenticationFailed),
            }
        }
        let listener = TcpListener::bind(config.bind).map_err(io_err)?;
        Ok(Self {
            listener,
            server_config: Arc::new(server),
            trust: Arc::new(config.trust),
            framed_config: Arc::new(ServiceConfig {
                bind: config.framed.bind,
                challenge_lifetime: config.framed.challenge_lifetime,
                service_identity: config.framed.service_identity,
                peers: config.framed.peers,
            }),
            handler: Arc::new(handler),
            challenges: Arc::new(Mutex::new(ChallengeTable::new())),
            redeemed_nonces: Arc::new(Mutex::new(NonceTable::new())),
            observations: EndpointLog::new(),
            keep_alive: KeepAliveConfig::default(),
            accepted_connections: Arc::new(AtomicUsize::new(0)),
        })
    }
    /// Overrides the server-side keep-alive bounds for persistent TLS connections.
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
        self.listener.local_addr().map_err(io_err)
    }
    /// Redacted endpoint observations in connection order.
    pub fn observations(&self) -> EndpointLog {
        self.observations.clone()
    }
    /// Accepts and serves one connection for a single request.
    pub fn serve_once(&self) -> Result<(), TransportError> {
        let (stream, _) = self.listener.accept().map_err(io_err)?;
        self.accepted_connections.fetch_add(1, Ordering::SeqCst);
        Self::serve_stream_with_cancel(
            stream,
            &self.server_config,
            &self.trust,
            &self.framed_config,
            self.handler.as_ref(),
            &self.challenges,
            &self.redeemed_nonces,
            &self.observations,
            KeepAliveConfig::single_request(),
            &CancellationToken::new(),
        )
    }
    /// Runs until the supplied cancellation token is set.
    pub fn serve_until(&self, cancel: &CancellationToken) -> Result<(), TransportError> {
        let workers = default_worker_count();
        self.serve_until_with_pool(cancel, workers, default_queue_capacity(workers))
    }

    #[cfg(test)]
    pub(crate) fn serve_until_with_pool(
        &self,
        cancel: &CancellationToken,
        worker_count: usize,
        queue_capacity: usize,
    ) -> Result<(), TransportError> {
        self.serve_until_with_pool_impl(cancel, worker_count, queue_capacity)
    }

    #[cfg(not(test))]
    fn serve_until_with_pool(
        &self,
        cancel: &CancellationToken,
        worker_count: usize,
        queue_capacity: usize,
    ) -> Result<(), TransportError> {
        self.serve_until_with_pool_impl(cancel, worker_count, queue_capacity)
    }

    fn serve_until_with_pool_impl(
        &self,
        cancel: &CancellationToken,
        worker_count: usize,
        queue_capacity: usize,
    ) -> Result<(), TransportError> {
        let server_config = Arc::clone(&self.server_config);
        let trust = Arc::clone(&self.trust);
        let framed_config = Arc::clone(&self.framed_config);
        let handler = Arc::clone(&self.handler);
        let challenges = Arc::clone(&self.challenges);
        let redeemed_nonces = Arc::clone(&self.redeemed_nonces);
        let observations = self.observations.clone();
        let keep_alive = self.keep_alive;
        let accepted_connections = Arc::clone(&self.accepted_connections);
        serve_accept_loop(
            &self.listener,
            cancel,
            worker_count,
            queue_capacity,
            move |stream, worker_cancel| {
                accepted_connections.fetch_add(1, Ordering::SeqCst);
                let _ = Self::serve_stream_with_cancel(
                    stream,
                    &server_config,
                    &trust,
                    &framed_config,
                    handler.as_ref(),
                    &challenges,
                    &redeemed_nonces,
                    &observations,
                    keep_alive,
                    worker_cancel,
                );
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn serve_stream_with_cancel(
        mut stream: TcpStream,
        server_config: &Arc<ServerConfig>,
        trust: &TlsTrust,
        framed_config: &ServiceConfig,
        handler: &H,
        challenges: &Mutex<ChallengeTable>,
        redeemed_nonces: &Mutex<NonceTable>,
        observations: &EndpointLog,
        keep_alive: KeepAliveConfig,
        cancel: &CancellationToken,
    ) -> Result<(), TransportError> {
        let mut record = EndpointRecord::new(TransportEnd::Server);
        let result = Self::serve_stream_inner(
            &mut stream,
            server_config,
            trust,
            framed_config,
            handler,
            challenges,
            redeemed_nonces,
            keep_alive,
            cancel,
            &mut record,
        );
        if let Err(error) = &result
            && record.failure_phase.is_none()
        {
            let phase = if record.reached == TlsPhase::PeerVerification {
                TlsPhase::FrameExchange
            } else {
                record.reached
            };
            let detail: &'static str = match error {
                TransportError::DeadlineExceeded => "deadline",
                TransportError::AuthenticationFailed => "authentication",
                TransportError::StaleChallenge => "stale-challenge",
                TransportError::ScopeDenied => "scope-denied",
                TransportError::FrameTooLarge => "frame-too-large",
                TransportError::MalformedFrame(_) => "malformed-frame",
                TransportError::UnknownFrame => "unknown-frame",
                _ => "io-or-rejected",
            };
            record = record.fail(phase, detail);
        }
        observations.push(record);
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn serve_stream_inner(
        stream: &mut TcpStream,
        server_config: &Arc<ServerConfig>,
        trust: &TlsTrust,
        framed_config: &ServiceConfig,
        handler: &H,
        challenges: &Mutex<ChallengeTable>,
        redeemed_nonces: &Mutex<NonceTable>,
        keep_alive: KeepAliveConfig,
        cancel: &CancellationToken,
        record: &mut EndpointRecord,
    ) -> Result<(), TransportError> {
        configure_socket(stream)?;
        let mut conn = ServerConnection::new(Arc::clone(server_config))
            .map_err(|_| TransportError::AuthenticationFailed)?;
        let verified = (|| -> Result<(String, PeerRole), TransportError> {
            conn.complete_io_bounded(stream, Deadline::after(Duration::from_secs(15)), cancel)
                .inspect_err(|_| {
                    record.failure_phase = Some(TlsPhase::Handshake);
                })?;
            verify_negotiated(&conn, record).inspect_err(|_| {
                record.failure_phase = Some(TlsPhase::Handshake);
            })?;
            let (identity, role, _) =
                verify_leaf(&conn, trust, None, record).inspect_err(|_| {
                    record.failure_phase = Some(TlsPhase::PeerVerification);
                })?;
            Ok((identity, role))
        })();
        let (tls_identity, tls_role) = match verified {
            Ok(peer) => peer,
            Err(error) => {
                graceful_reject_server(&mut conn, stream, cancel);
                return Err(error);
            }
        };
        let mut framed = StreamOwned::new(conn, stream.try_clone().map_err(io_err)?);
        map_alert_unit(serve_framed_session(
            &mut framed,
            framed_config,
            handler,
            challenges,
            redeemed_nonces,
            Some((tls_identity.as_str(), tls_role)),
            keep_alive,
            cancel,
        ))
    }
}

#[derive(Clone, Debug)]
struct VerifiedTlsPeer {
    peer_identity: String,
    role: PeerRole,
    leaf_digest: [u8; 48],
}

struct PooledTlsStream {
    stream: StreamOwned<ClientConnection, TcpStream>,
    peer: VerifiedTlsPeer,
}

/// A mutually authenticated TLS 1.3 client transport.
#[derive(Clone)]
pub struct TlsClient {
    endpoint: SocketAddr,
    service_identity: String,
    server_name: ServerName<'static>,
    client_config: Arc<ClientConfig>,
    trust: TlsTrust,
    credential: PeerCredential,
    framed_service_identity: String,
    observations: EndpointLog,
    pool: Arc<Mutex<ConnectionPool<PooledTlsStream>>>,
    hello_version: HelloVersion,
}

impl TlsClient {
    /// Creates a client pinned to one numeric endpoint and service identity.
    pub fn new(
        endpoint: SocketAddr,
        credential: PeerCredential,
        material: &TlsIdentityMaterial,
        trust: TlsTrust,
        service_identity: &str,
    ) -> Result<Self, TransportError> {
        if !trust.pins.contains_key(service_identity) {
            return Err(TransportError::AuthenticationFailed);
        }
        let config = client_config(&trust, material)?;
        let server_name = ServerName::try_from(service_identity.to_string())
            .map_err(|_| TransportError::AuthenticationFailed)?;
        Ok(Self {
            endpoint,
            service_identity: service_identity.to_string(),
            server_name,
            client_config: Arc::new(config),
            trust,
            framed_service_identity: service_identity.to_string(),
            credential,
            observations: EndpointLog::new(),
            pool: Arc::new(Mutex::new(ConnectionPool::new(ClientPoolConfig::default()))),
            hello_version: HelloVersion::default(),
        })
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
    /// Clones this client while sharing its underlying connection pool and
    /// attaching a fresh per-call [`EndpointLog`].
    pub fn with_fresh_observations(&self) -> Self {
        let mut cloned = self.clone();
        cloned.observations = EndpointLog::new();
        cloned
    }
    /// Resolves a host:port endpoint and rejects empty, multi-address or
    /// redirect-shaped resolution exactly like the unencrypted substrate.
    pub fn resolve(
        endpoint: impl ToSocketAddrs,
        credential: PeerCredential,
        material: &TlsIdentityMaterial,
        trust: TlsTrust,
        service_identity: &str,
    ) -> Result<Self, TransportError> {
        let addresses = endpoint
            .to_socket_addrs()
            .map_err(io_err)?
            .collect::<Vec<_>>();
        let [addr] = addresses.as_slice() else {
            return Err(TransportError::RedirectDenied);
        };
        Self::new(*addr, credential, material, trust, service_identity)
    }
    /// Redacted endpoint observations in connection order.
    pub fn observations(&self) -> EndpointLog {
        self.observations.clone()
    }
    /// The pinned service identity.
    pub fn service_identity(&self) -> &str {
        &self.service_identity
    }

    fn is_peer_still_trusted(&self, peer: &VerifiedTlsPeer) -> bool {
        if self.trust.revoked_leaf_digests.contains(&peer.leaf_digest) {
            return false;
        }
        self.trust
            .pins
            .get(&self.service_identity)
            .is_some_and(|pin| {
                pin.role == peer.role && pin.leaf_digests.contains(&peer.leaf_digest)
            })
    }

    fn checkout_trusted(&self) -> Option<PooledEntry<PooledTlsStream>> {
        let mut pool = self.pool.lock().ok()?;
        let now = Instant::now();
        while let Some(entry) = pool.checkout(now) {
            if self.is_peer_still_trusted(&entry.conn.peer) {
                return Some(entry);
            }
            drop(entry);
        }
        None
    }

    fn checkin(&self, entry: PooledEntry<PooledTlsStream>) {
        if let Ok(mut pool) = self.pool.lock() {
            pool.checkin(entry, Instant::now());
        }
    }

    #[cfg(test)]
    fn idle_pool_len(&self) -> usize {
        self.pool.lock().map(|pool| pool.idle_len()).unwrap_or(0)
    }

    fn exchange_inner(
        &self,
        request: HostedRequest,
        deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError> {
        let mut record = EndpointRecord::new(TransportEnd::Client);
        let outcome = self.exchange_recorded(request, deadline, cancel, &mut record);
        if let Err(error) = &outcome {
            if record.failure_phase.is_none() {
                let phase = if record.reached == TlsPhase::PeerVerification {
                    TlsPhase::FrameExchange
                } else {
                    record.reached
                };
                let detail: &'static str = match error {
                    TransportError::DeadlineExceeded => "deadline",
                    TransportError::AuthenticationFailed => "authentication",
                    TransportError::StaleChallenge => "stale-challenge",
                    TransportError::ScopeDenied => "scope-denied",
                    TransportError::RedirectDenied => "redirect-denied",
                    _ => "io-or-rejected",
                };
                record = record.fail(phase, detail);
            }
        } else {
            record.reached = TlsPhase::FrameExchange;
        }
        self.observations.push(record);
        outcome
    }

    fn exchange_recorded(
        &self,
        request: HostedRequest,
        deadline: Deadline,
        cancel: &CancellationToken,
        record: &mut EndpointRecord,
    ) -> Result<HostedResponse, TransportError> {
        if cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        let request_bytes = request.encode()?;
        let request_descriptor = descriptor_from_bytes(&request_bytes);

        if let Some(mut pooled) = self.checkout_trusted() {
            record.protocol = TLS13_PROTOCOL.into();
            record.alpn_match = true;
            record.pin_match = true;
            record.peer_identity = Some(pooled.conn.peer.peer_identity.clone());
            record.role = Some(pooled.conn.peer.role);
            record.reached = TlsPhase::PeerVerification;

            match client_framed_exchange_retryable(
                &mut pooled.conn.stream,
                &self.credential,
                &self.framed_service_identity,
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
                Err(ExchangeFailure::RetryablePreRequest(error)) => {
                    drop(pooled);
                    if matches!(&error, TransportError::Io(msg) if msg.contains("received fatal alert"))
                    {
                        return Err(TransportError::AuthenticationFailed);
                    }
                    // Reset observation for the fresh retry attempt.
                    *record = EndpointRecord::new(TransportEnd::Client);
                }
                Err(ExchangeFailure::Fatal(error)) => {
                    drop(pooled);
                    return map_alert(Err(error));
                }
            }
        }

        let mut stream = TcpStream::connect_timeout(&self.endpoint, deadline.remaining()?)
            .map_err(|error| {
                record.failure_phase = Some(TlsPhase::Connect);
                io_err(error)
            })?;
        configure_socket(&stream)?;
        let mut conn = ClientConnection::new(self.client_config.clone(), self.server_name.clone())
            .map_err(|_| TransportError::AuthenticationFailed)?;
        conn.complete_io_bounded(&mut stream, deadline, cancel)
            .inspect_err(|_| {
                record.failure_phase = Some(TlsPhase::Handshake);
            })?;
        verify_negotiated(&conn, record).inspect_err(|_| {
            record.failure_phase = Some(TlsPhase::Handshake);
        })?;
        let (peer_identity, role, leaf_digest) =
            verify_leaf(&conn, &self.trust, Some(&self.service_identity), record).inspect_err(
                |_| {
                    record.failure_phase = Some(TlsPhase::PeerVerification);
                },
            )?;
        let mut fresh = PooledEntry::new(
            PooledTlsStream {
                stream: StreamOwned::new(conn, stream),
                peer: VerifiedTlsPeer {
                    peer_identity,
                    role,
                    leaf_digest,
                },
            },
            Instant::now(),
        );
        match client_framed_exchange_retryable(
            &mut fresh.conn.stream,
            &self.credential,
            &self.framed_service_identity,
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
                map_alert(Err(error.into_transport_error()))
            }
        }
    }
}

impl fmt::Debug for TlsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsClient")
            .field("endpoint", &self.endpoint)
            .field("service_identity", &self.service_identity)
            .finish_non_exhaustive()
    }
}

impl HostedTransport for TlsClient {
    fn exchange(
        &self,
        request: HostedRequest,
        deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError> {
        self.exchange_inner(request, deadline, cancel)
    }
}

/// Operator transport over the mutually authenticated TLS 1.3 channel.
#[derive(Clone)]
pub struct TlsOperatorClient(TlsClient);

impl TlsOperatorClient {
    /// Creates an operator client, requiring both the application credential
    /// and the TLS pin enrollment to carry the operator role.
    pub fn new(client: TlsClient) -> Result<Self, TransportError> {
        if client.credential.role != PeerRole::Operator {
            return Err(TransportError::AuthenticationFailed);
        }
        match client.trust.pins.get(&client.credential.identity) {
            Some(pin) if pin.role == PeerRole::Operator => {}
            _ => return Err(TransportError::AuthenticationFailed),
        }
        Ok(Self(client))
    }
    /// Redacted endpoint observations in connection order.
    pub fn observations(&self) -> EndpointLog {
        self.0.observations()
    }
}

impl fmt::Debug for TlsOperatorClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsOperatorClient").finish_non_exhaustive()
    }
}

impl OperatorTransport for TlsOperatorClient {
    fn exchange_operator(
        &self,
        request: HostedRequest,
        deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError> {
        self.0.exchange_inner(request, deadline, cancel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth_material, decode_challenge, descriptor, encode_auth_frame, encode_hello, read_frame,
        sign_bytes, write_frame, HostedScope,
    };
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _};
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
        PKCS_ECDSA_P256_SHA256,
    };

    // ----- fixture certificate machinery (test-only, rcgen with zero features) -----

    struct AwsLcKey {
        key_pair: EcdsaKeyPair,
        public_key: Vec<u8>,
        pkcs8: Vec<u8>,
    }

    impl AwsLcKey {
        fn generate() -> Self {
            let rng = SystemRandom::new();
            let alg = &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
            let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
            let key_pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8_doc.as_ref()).unwrap();
            let public_key = key_pair.public_key().as_ref().to_vec();
            Self {
                key_pair,
                public_key,
                pkcs8: pkcs8_doc.as_ref().to_vec(),
            }
        }
    }

    impl PublicKeyData for AwsLcKey {
        fn der_bytes(&self) -> &[u8] {
            &self.public_key
        }
        fn algorithm(&self) -> &'static SignatureAlgorithm {
            &PKCS_ECDSA_P256_SHA256
        }
    }

    impl SigningKey for AwsLcKey {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            let rng = SystemRandom::new();
            self.key_pair
                .sign(&rng, msg)
                .map(|sig| sig.as_ref().to_vec())
                .map_err(|_| rcgen::Error::RingUnspecified)
        }
    }

    struct Fixture {
        ca_der: Vec<u8>,
        ca_key: AwsLcKey,
        ca_params: CertificateParams,
    }

    fn base_params(
        cn: &str,
        serial: u8,
        before: (i32, u8, u8),
        after: (i32, u8, u8),
    ) -> CertificateParams {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.serial_number = Some(SerialNumber::from_slice(&[serial]));
        params.not_before = rcgen::date_time_ymd(before.0, before.1, before.2);
        params.not_after = rcgen::date_time_ymd(after.0, after.1, after.2);
        params
    }

    fn make_ca() -> Fixture {
        let ca_key = AwsLcKey::generate();
        let mut params = base_params("fixture-ca", 1, (2020, 1, 1), (2040, 1, 1));
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&ca_key).unwrap();
        Fixture {
            ca_der: cert.der().to_vec(),
            ca_key,
            ca_params: params,
        }
    }

    impl Fixture {
        fn issuer(&self) -> Issuer<'_, &AwsLcKey> {
            Issuer::from_params(&self.ca_params, &self.ca_key)
        }
        /// Mints a leaf identity. Validity windows use fixed dates so expired
        /// and not-yet-valid fixtures need no clock arithmetic.
        fn mint(
            &self,
            identity: &str,
            serial: u8,
            eku: ExtendedKeyUsagePurpose,
            before: (i32, u8, u8),
            after: (i32, u8, u8),
        ) -> (TlsIdentityMaterial, [u8; 48]) {
            let key = AwsLcKey::generate();
            let mut params = CertificateParams::new(vec![identity.to_string()]).unwrap();
            params.distinguished_name.push(DnType::CommonName, identity);
            params.serial_number = Some(SerialNumber::from_slice(&[serial]));
            params.not_before = rcgen::date_time_ymd(before.0, before.1, before.2);
            params.not_after = rcgen::date_time_ymd(after.0, after.1, after.2);
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![eku];
            let cert = params.signed_by(&key, &self.issuer()).unwrap();
            let der = cert.der().to_vec();
            let digest = cert_digest(&der);
            (
                TlsIdentityMaterial {
                    cert_chain_der: vec![der],
                    private_key_der: Zeroizing::new(key.pkcs8.clone()),
                },
                digest,
            )
        }
    }

    const VALID: ((i32, u8, u8), (i32, u8, u8)) = ((2020, 1, 1), (2040, 1, 1));
    const EXPIRED: ((i32, u8, u8), (i32, u8, u8)) = ((2020, 1, 1), (2021, 1, 1));
    const NOT_YET: ((i32, u8, u8), (i32, u8, u8)) = ((2030, 1, 1), (2040, 1, 1));

    const SERVICE: &str = "service.test";
    const CLIENT: &str = "client-a1.test";
    const OPERATOR: &str = "operator-1.test";

    struct World {
        fixture: Fixture,
        service_material: TlsIdentityMaterial,
        service_digest: [u8; 48],
        client_material: TlsIdentityMaterial,
        client_digest: [u8; 48],
        operator_material: TlsIdentityMaterial,
        operator_digest: [u8; 48],
    }

    fn world() -> World {
        let fixture = make_ca();
        let (service_material, service_digest) = fixture.mint(
            SERVICE,
            2,
            ExtendedKeyUsagePurpose::ServerAuth,
            VALID.0,
            VALID.1,
        );
        let (client_material, client_digest) = fixture.mint(
            CLIENT,
            3,
            ExtendedKeyUsagePurpose::ClientAuth,
            VALID.0,
            VALID.1,
        );
        let (operator_material, operator_digest) = fixture.mint(
            OPERATOR,
            4,
            ExtendedKeyUsagePurpose::ClientAuth,
            VALID.0,
            VALID.1,
        );
        World {
            fixture,
            service_material,
            service_digest,
            client_material,
            client_digest,
            operator_material,
            operator_digest,
        }
    }

    impl World {
        fn trust(&self) -> TlsTrust {
            let mut pins = BTreeMap::new();
            pins.insert(
                SERVICE.to_string(),
                PeerPin {
                    role: PeerRole::Operator,
                    leaf_digests: BTreeSet::from([self.service_digest]),
                },
            );
            pins.insert(
                CLIENT.to_string(),
                PeerPin {
                    role: PeerRole::Client,
                    leaf_digests: BTreeSet::from([self.client_digest]),
                },
            );
            pins.insert(
                OPERATOR.to_string(),
                PeerPin {
                    role: PeerRole::Operator,
                    leaf_digests: BTreeSet::from([self.operator_digest]),
                },
            );
            TlsTrust {
                root_certs_der: vec![self.fixture.ca_der.clone()],
                pins,
                revoked_leaf_digests: BTreeSet::new(),
            }
        }
    }

    fn scope() -> HostedScope {
        HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "target").unwrap()
    }
    fn request() -> HostedRequest {
        HostedRequest {
            scope: scope(),
            operation: "status".into(),
            request_id: b"r1".to_vec(),
            expected_revision: 0,
            payload: b"hello".to_vec(),
        }
    }
    fn client_credential() -> PeerCredential {
        PeerCredential::client(CLIENT, b"test-peer-secret-32-bytes-long!!!!".to_vec())
    }
    fn operator_credential() -> PeerCredential {
        PeerCredential::operator(OPERATOR, b"test-peer-secret-32-bytes-long!!!!".to_vec())
    }

    fn echo_handler(
    ) -> impl Fn(PeerRole, HostedRequest) -> Result<HostedResponse, TransportError> + Send + Sync + 'static
    {
        |_, r: HostedRequest| HostedResponse::accepted(r.request_id, b"ok".to_vec())
    }

    struct Rig {
        listener: TlsServiceListener<Box<dyn ServiceHandler>>,
        addr: SocketAddr,
        dispatch_count: Arc<AtomicUsize>,
    }

    fn start_service(world: &World, trust: TlsTrust) -> Rig {
        let dispatch_count = Arc::new(AtomicUsize::new(0));
        let counter = dispatch_count.clone();
        let handler: Box<dyn ServiceHandler> =
            Box::new(move |role: PeerRole, request: HostedRequest| {
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = role;
                HostedResponse::accepted(request.request_id, b"ok".to_vec())
            });
        let framed = ServiceConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            challenge_lifetime: Duration::from_millis(30_000),
            service_identity: SERVICE.into(),
            peers: vec![client_credential(), operator_credential()],
        };
        let config = TlsServiceConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            service_material: world.service_material.clone(),
            trust,
            framed,
        };
        let listener = TlsServiceListener::bind(config, handler).unwrap();
        let addr = listener.local_addr().unwrap();
        Rig {
            listener,
            addr,
            dispatch_count,
        }
    }

    fn serve_background(
        listener: &'static TlsServiceListener<Box<dyn ServiceHandler>>,
    ) -> CancellationToken {
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        std::thread::spawn(move || listener.serve_until(&token));
        cancel
    }

    fn client_for(world: &World, trust: TlsTrust, addr: SocketAddr) -> TlsClient {
        TlsClient::new(
            addr,
            client_credential(),
            &world.client_material,
            trust,
            SERVICE,
        )
        .unwrap()
    }

    fn exchange_once(client: &TlsClient) -> Result<HostedResponse, TransportError> {
        client.exchange(
            request(),
            Deadline::after(Duration::from_secs(5)),
            &CancellationToken::new(),
        )
    }

    #[test]
    fn m8_tls_positive_negotiates_tls13_with_pins_on_both_endpoints() {
        let world = world();
        let trust = world.trust();
        let rig = start_service(&world, trust.clone());
        let log = rig.listener.observations();
        let rig: &'static Rig = Box::leak(Box::new(rig));
        let cancel = serve_background(&rig.listener);
        let client = client_for(&world, trust, rig.addr);
        let client_log = client.observations();
        let response = exchange_once(&client).unwrap();
        assert_eq!(response.outcome, "host-accepted");
        cancel.cancel();
        std::thread::sleep(Duration::from_millis(100));
        let server_records = log.records();
        assert_eq!(server_records.len(), 1);
        let record = &server_records[0];
        assert_eq!(record.protocol, TLS13_PROTOCOL);
        assert!(record.alpn_match);
        assert!(record.pin_match);
        assert_eq!(record.peer_identity.as_deref(), Some(CLIENT));
        assert_eq!(record.role, Some(PeerRole::Client));
        assert_eq!(record.failure_phase, None);
        let client_records = client_log.records();
        assert_eq!(client_records.len(), 1);
        let record = &client_records[0];
        assert_eq!(record.protocol, TLS13_PROTOCOL);
        assert!(record.alpn_match);
        assert!(record.pin_match);
        assert_eq!(record.peer_identity.as_deref(), Some(SERVICE));
        assert_eq!(record.failure_phase, None);
        assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn m8_tls_wrong_peer_pin_is_refused_before_application_bytes() {
        let world = world();
        let trust = world.trust();
        let rig = start_service(&world, trust.clone());
        let rig: &'static Rig = Box::leak(Box::new(rig));
        let cancel = serve_background(&rig.listener);
        // A valid fixture certificate that is not enrolled for the service identity.
        let (rogue_material, _) = world.fixture.mint(
            SERVICE,
            99,
            ExtendedKeyUsagePurpose::ServerAuth,
            VALID.0,
            VALID.1,
        );
        let wrong_service = TlsServiceListener::bind(
            TlsServiceConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                service_material: rogue_material,
                trust: trust.clone(),
                framed: ServiceConfig {
                    bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                    challenge_lifetime: Duration::from_millis(30_000),
                    service_identity: SERVICE.into(),
                    peers: vec![client_credential()],
                },
            },
            echo_handler(),
        );
        // The rogue listener cannot even be configured usefully for this test;
        // instead connect the pinned client to the genuine listener but present
        // an unenrolled client certificate: the server must refuse pre-dispatch.
        drop(wrong_service);
        let (rogue_client_material, _) = world.fixture.mint(
            CLIENT,
            98,
            ExtendedKeyUsagePurpose::ClientAuth,
            VALID.0,
            VALID.1,
        );
        let rogue_client = TlsClient::new(
            rig.addr,
            client_credential(),
            &rogue_client_material,
            trust.clone(),
            SERVICE,
        )
        .unwrap();
        let error = exchange_once(&rogue_client).unwrap_err();
        assert_eq!(error, TransportError::AuthenticationFailed);
        cancel.cancel();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 0);
        let records = rig.listener.observations().records();
        assert!(!records.is_empty());
        assert!(records.iter().all(|record| !record.pin_match));
    }

    #[test]
    fn m8_tls_expired_and_not_yet_valid_identities_are_refused() {
        let world = world();
        let trust = world.trust();
        for (label, window) in [("expired", EXPIRED), ("not-yet-valid", NOT_YET)] {
            let rig = start_service(&world, trust.clone());
            let rig: &'static Rig = Box::leak(Box::new(rig));
            let cancel = serve_background(&rig.listener);
            let (stale_material, stale_digest) = world.fixture.mint(
                CLIENT,
                if label == "expired" { 90 } else { 91 },
                ExtendedKeyUsagePurpose::ClientAuth,
                window.0,
                window.1,
            );
            // Even with the exact leaf pinned, chain validity fails first.
            let mut stale_trust = trust.clone();
            stale_trust
                .pins
                .get_mut(CLIENT)
                .unwrap()
                .leaf_digests
                .insert(stale_digest);
            let client = TlsClient::new(
                rig.addr,
                client_credential(),
                &stale_material,
                stale_trust,
                SERVICE,
            )
            .unwrap();
            let error = exchange_once(&client).unwrap_err();
            assert_eq!(error, TransportError::AuthenticationFailed, "{label}");
            cancel.cancel();
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 0, "{label}");
        }
    }

    #[test]
    fn m8_tls_revoked_identity_is_refused_before_dispatch() {
        let world = world();
        let mut trust = world.trust();
        trust.revoked_leaf_digests.insert(world.client_digest);
        let rig = start_service(&world, trust.clone());
        let rig: &'static Rig = Box::leak(Box::new(rig));
        let cancel = serve_background(&rig.listener);
        let client = client_for(&world, trust, rig.addr);
        let error = exchange_once(&client).unwrap_err();
        assert_eq!(error, TransportError::AuthenticationFailed);
        cancel.cancel();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn m8_tls_downgrade_and_cleartext_are_refused_before_application_bytes() {
        let world = world();
        let trust = world.trust();
        let rig = start_service(&world, trust);
        let rig: &'static Rig = Box::leak(Box::new(rig));
        let cancel = serve_background(&rig.listener);
        // 1. A hand-crafted TLS 1.2 ClientHello: record type handshake,
        // legacy version TLS 1.2, no supported_versions extension.
        let mut hello12 = vec![
            0x16, 0x03, 0x01, 0x00, 0x2f, // record header
            0x01, 0x00, 0x00, 0x2b, // client_hello, len 43
            0x03, 0x03, // TLS 1.2 legacy version
        ];
        hello12.extend_from_slice(&[0x42; 32]); // random
        hello12.extend_from_slice(&[0x00]); // session id len
        hello12.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]); // one TLS1.2 cipher suite
        hello12.extend_from_slice(&[0x01, 0x00]); // null compression
        hello12.extend_from_slice(&[0x00, 0x00]); // no extensions
        let mut stream = TcpStream::connect(rig.addr).unwrap();
        stream.write_all(&hello12).unwrap();
        stream.flush().unwrap();
        // 2. A cleartext framed hello on the TLS port.
        let mut plain = TcpStream::connect(rig.addr).unwrap();
        let framed_hello =
            encode_hello(CLIENT, &request(), descriptor(&request()).unwrap()).unwrap();
        let len = (framed_hello.len() as u32).to_be_bytes();
        plain.write_all(&len).unwrap();
        plain.write_all(&framed_hello).unwrap();
        plain.flush().unwrap();
        std::thread::sleep(Duration::from_millis(1200));
        cancel.cancel();
        assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 0);
        let records = rig.listener.observations().records();
        assert_eq!(records.len(), 2);
        for record in &records {
            assert_eq!(record.protocol, "none");
            assert!(!record.pin_match);
            assert_eq!(record.failure_phase, Some(TlsPhase::Handshake));
        }
    }

    #[test]
    fn m8_tls_redirect_resolution_is_refused() {
        let world = world();
        let trust = world.trust();
        struct Multi(Vec<SocketAddr>);
        impl ToSocketAddrs for Multi {
            type Iter = std::vec::IntoIter<SocketAddr>;
            fn to_socket_addrs(&self) -> std::io::Result<Self::Iter> {
                Ok(self.0.clone().into_iter())
            }
        }
        let first = SocketAddr::from(([127, 0, 0, 1], 8080));
        let second = SocketAddr::from(([127, 0, 0, 1], 8081));
        for addresses in [vec![], vec![first, second]] {
            assert_eq!(
                TlsClient::resolve(
                    Multi(addresses),
                    client_credential(),
                    &world.client_material,
                    trust.clone(),
                    SERVICE,
                )
                .unwrap_err(),
                TransportError::RedirectDenied
            );
        }
    }

    /// Performs the hello/challenge phase manually over TLS so tests can craft
    /// authentication frames byte by byte.
    fn raw_connect(
        world: &World,
        trust: &TlsTrust,
        addr: SocketAddr,
    ) -> (TcpStream, ClientConnection) {
        let config = client_config(trust, &world.client_material).unwrap();
        let mut stream = TcpStream::connect(addr).unwrap();
        configure_socket(&stream).unwrap();
        let name = ServerName::try_from(SERVICE.to_string()).unwrap();
        let mut conn = ClientConnection::new(Arc::new(config), name).unwrap();
        let deadline = Deadline::after(Duration::from_secs(5));
        while conn.is_handshaking() {
            match conn.complete_io(&mut stream) {
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) => {}
                Err(error) => panic!("handshake failed: {error}"),
            }
            deadline.remaining().unwrap();
        }
        (stream, conn)
    }

    #[test]
    fn m8_tls_replayed_nonce_is_refused() {
        let world = world();
        let trust = world.trust();
        let rig = start_service(&world, trust.clone());
        let rig: &'static Rig = Box::leak(Box::new(rig));
        let cancel = serve_background(&rig.listener);
        let nonce = [9u8; 16];
        let deadline = Duration::from_secs(5);
        for attempt in 0..2 {
            let (mut stream, mut conn) = raw_connect(&world, &trust, rig.addr);
            let request = request();
            let frame_result = {
                let mut tls = rustls::Stream::new(&mut conn, &mut stream);
                let dl = Deadline::after(deadline);
                let cn = CancellationToken::new();
                write_frame(
                    &mut tls,
                    &encode_hello(CLIENT, &request, descriptor(&request).unwrap()).unwrap(),
                    dl,
                    &cn,
                )
                .and_then(|_| read_frame(&mut tls, dl, &cn))
                .and_then(|challenge| {
                    let (_, token, session, _) = decode_challenge(&challenge)?;
                    let signature = sign_bytes(
                        b"test-peer-secret-32-bytes-long!!!!",
                        &auth_material(&request, token, nonce, session)?,
                    );
                    write_frame(
                        &mut tls,
                        &encode_auth_frame(&request, token, nonce, &signature)?,
                        dl,
                        &cn,
                    )?;
                    read_frame(&mut tls, dl, &cn)
                })
            };
            if attempt == 0 {
                assert!(frame_result.is_ok(), "first use of the nonce succeeds");
            } else {
                let bytes = frame_result.unwrap();
                assert!(
                    bytes.starts_with(b"pqvcs/hostederror/v1\0"),
                    "replayed nonce is refused"
                );
            }
        }
        cancel.cancel();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn m8_tls_changed_body_is_refused_before_dispatch() {
        let world = world();
        let trust = world.trust();
        let rig = start_service(&world, trust.clone());
        let rig: &'static Rig = Box::leak(Box::new(rig));
        let cancel = serve_background(&rig.listener);
        let (mut stream, mut conn) = raw_connect(&world, &trust, rig.addr);
        let mut tls = rustls::Stream::new(&mut conn, &mut stream);
        let dl = Deadline::after(Duration::from_secs(5));
        let cn = CancellationToken::new();
        let request = request();
        write_frame(
            &mut tls,
            &encode_hello(CLIENT, &request, descriptor(&request).unwrap()).unwrap(),
            dl,
            &cn,
        )
        .unwrap();
        let challenge = read_frame(&mut tls, dl, &cn).unwrap();
        let (_, token, session, _) = decode_challenge(&challenge).unwrap();
        // Sign the genuine request, then transmit a changed body in the frame.
        let nonce = [3u8; 16];
        let signature = sign_bytes(
            b"test-peer-secret-32-bytes-long!!!!",
            &auth_material(&request, token, nonce, session).unwrap(),
        );
        let mut changed = request.clone();
        changed.payload = b"HELLO-CHANGED".to_vec();
        write_frame(
            &mut tls,
            &encode_auth_frame(&changed, token, nonce, &signature).unwrap(),
            dl,
            &cn,
        )
        .unwrap();
        let reply = read_frame(&mut tls, dl, &cn).unwrap();
        assert!(
            reply.starts_with(b"pqvcs/hostederror/v1\0"),
            "changed body refused: {reply:x?}"
        );
        cancel.cancel();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn m8_tls_oversize_frame_is_refused_before_allocation() {
        let world = world();
        let trust = world.trust();
        let rig = start_service(&world, trust.clone());
        let rig: &'static Rig = Box::leak(Box::new(rig));
        let cancel = serve_background(&rig.listener);
        let (mut stream, mut conn) = raw_connect(&world, &trust, rig.addr);
        let mut tls = rustls::Stream::new(&mut conn, &mut stream);
        // A frame length prefix beyond the 1 MiB bound followed by nothing.
        let bogus = (crate::MAX_FRAME_BYTES as u32 + 1).to_be_bytes();
        tls.write_all(&bogus).unwrap();
        tls.flush().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        cancel.cancel();
        assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn m8_tls_deadline_is_enforced_on_a_stalled_peer() {
        let world = world();
        let trust = world.trust();
        // A black hole listener: accepts TCP and never speaks.
        let black_hole = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let addr = black_hole.local_addr().unwrap();
        std::thread::spawn(move || loop {
            if let Ok((stream, _)) = black_hole.accept() {
                std::thread::sleep(Duration::from_secs(10));
                drop(stream);
            }
        });
        let client = client_for(&world, trust, addr);
        let started = std::time::Instant::now();
        let error = client
            .exchange(
                request(),
                Deadline::after(Duration::from_millis(400)),
                &CancellationToken::new(),
            )
            .unwrap_err();
        assert_eq!(error, TransportError::DeadlineExceeded);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn m8_tls_rotation_overlap_accepts_both_pins_then_retires_predecessor() {
        let world = world();
        let base = world.trust();
        // Mint a successor client certificate.
        let (successor_material, successor_digest) = world.fixture.mint(
            CLIENT,
            77,
            ExtendedKeyUsagePurpose::ClientAuth,
            VALID.0,
            VALID.1,
        );
        // Phase 1: overlap enrollment at the service accepts both certificates.
        let mut overlap = base.clone();
        overlap
            .pins
            .get_mut(CLIENT)
            .unwrap()
            .leaf_digests
            .insert(successor_digest);
        let rig = start_service(&world, overlap);
        let rig: &'static Rig = Box::leak(Box::new(rig));
        let cancel = serve_background(&rig.listener);
        for material in [&world.client_material, &successor_material] {
            let client = TlsClient::new(
                rig.addr,
                client_credential(),
                material,
                base.clone(),
                SERVICE,
            )
            .unwrap();
            assert!(exchange_once(&client).is_ok(), "overlap accepts both pins");
        }
        cancel.cancel();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 2);
        // Phase 2: the service retires the predecessor pin; rotation overlap ends.
        let mut rotated = base.clone();
        rotated.pins.get_mut(CLIENT).unwrap().leaf_digests.clear();
        rotated
            .pins
            .get_mut(CLIENT)
            .unwrap()
            .leaf_digests
            .insert(successor_digest);
        let rig2 = start_service(&world, rotated);
        let rig2: &'static Rig = Box::leak(Box::new(rig2));
        let cancel2 = serve_background(&rig2.listener);
        let predecessor = TlsClient::new(
            rig2.addr,
            client_credential(),
            &world.client_material,
            base.clone(),
            SERVICE,
        )
        .unwrap();
        assert_eq!(
            exchange_once(&predecessor).unwrap_err(),
            TransportError::AuthenticationFailed
        );
        let successor = TlsClient::new(
            rig2.addr,
            client_credential(),
            &successor_material,
            base,
            SERVICE,
        )
        .unwrap();
        assert!(
            exchange_once(&successor).is_ok(),
            "successor remains accepted"
        );
        cancel2.cancel();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(rig2.dispatch_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn m8_tls_operator_channel_enforces_operator_role_binding() {
        let world = world();
        let trust = world.trust();
        let rig = start_service(&world, trust.clone());
        let rig: &'static Rig = Box::leak(Box::new(rig));
        let cancel = serve_background(&rig.listener);
        // A client-role credential cannot construct the operator channel.
        let client = TlsClient::new(
            rig.addr,
            client_credential(),
            &world.client_material,
            trust.clone(),
            SERVICE,
        )
        .unwrap();
        assert_eq!(
            TlsOperatorClient::new(client).unwrap_err(),
            TransportError::AuthenticationFailed
        );
        // A correctly enrolled operator identity exchanges with role evidence.
        let operator = TlsClient::new(
            rig.addr,
            operator_credential(),
            &world.operator_material,
            trust.clone(),
            SERVICE,
        )
        .unwrap();
        let operator = TlsOperatorClient::new(operator).unwrap();
        let response = operator
            .exchange_operator(
                request(),
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(response.outcome, "host-accepted");
        cancel.cancel();
        std::thread::sleep(Duration::from_millis(100));
        let records = rig.listener.observations().records();
        assert!(records
            .iter()
            .any(|record| record.role == Some(PeerRole::Operator)
                && record.peer_identity.as_deref() == Some(OPERATOR)));
    }

    #[test]
    fn m8_tls_stalled_handshake_peer_does_not_block_concurrent_clients() {
        let world = world();
        let trust = world.trust();
        let rig = Arc::new(start_service(&world, trust.clone()));
        let addr = rig.addr;
        let cancel = CancellationToken::new();
        let server_cancel = cancel.clone();
        let server_rig = Arc::clone(&rig);
        let server = std::thread::spawn(move || server_rig.listener.serve_until(&server_cancel));

        // Open a stalled TCP peer that never sends a TLS ClientHello.
        let stalled = TcpStream::connect(addr).unwrap();
        std::thread::sleep(Duration::from_millis(50));

        let started = std::time::Instant::now();
        let mut handles = Vec::new();
        for idx in 0..4 {
            let client = client_for(&world, trust.clone(), addr);
            handles.push(std::thread::spawn(move || {
                let mut req = request();
                req.request_id = format!("tls-concurrent-{idx}").into_bytes();
                let resp = client
                    .exchange(
                        req,
                        Deadline::after(Duration::from_secs(5)),
                        &CancellationToken::new(),
                    )
                    .unwrap();
                assert_eq!(resp.outcome, "host-accepted");
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "concurrent TLS clients must complete well under the 15s TLS handshake deadline"
        );
        assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 4);

        // Cancel while the stalled peer is still connected; serve_until must exit promptly.
        let shutdown_start = std::time::Instant::now();
        cancel.cancel();
        assert!(server.join().unwrap().is_ok());
        assert!(
            shutdown_start.elapsed() < Duration::from_secs(1),
            "TlsServiceListener::serve_until must cancel stalled handshakes and join workers promptly"
        );
        drop(stalled);

        let records = rig.listener.observations().records();
        let accepted = records
            .iter()
            .filter(|r| r.failure_phase.is_none() && r.pin_match)
            .count();
        assert_eq!(accepted, 4);
    }

    #[test]
    fn m8_tls_mismatched_cert_and_framed_identity_is_refused() {
        let world = world();
        for (label, revoke_client) in [("active-peer-b", false), ("revoked-peer-b", true)] {
            let mut trust = world.trust();
            if revoke_client {
                trust.revoked_leaf_digests.insert(world.client_digest);
            }
            let rig = start_service(&world, trust.clone());
            let rig: &'static Rig = Box::leak(Box::new(rig));
            let cancel = serve_background(&rig.listener);
            // Present Peer A's (OPERATOR) valid mTLS certificate while claiming
            // Peer B's (CLIENT) framed credential.
            let mismatched = TlsClient::new(
                rig.addr,
                client_credential(),
                &world.operator_material,
                trust.clone(),
                SERVICE,
            )
            .unwrap();
            let error = exchange_once(&mismatched).unwrap_err();
            assert_eq!(error, TransportError::AuthenticationFailed, "{label}");
            cancel.cancel();
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 0, "{label}");
            let records = rig.listener.observations().records();
            assert_eq!(records.len(), 1, "{label}");
            assert_eq!(records[0].peer_identity.as_deref(), Some(OPERATOR));
            assert_eq!(records[0].role, Some(PeerRole::Operator));
            assert_eq!(
                records[0].failure_phase,
                Some(TlsPhase::FrameExchange),
                "{label}"
            );
            assert_eq!(records[0].detail, "authentication", "{label}");
        }
    }

    #[test]
    fn m8_tls_bind_rejects_pin_role_mismatch() {
        let world = world();
        let mut trust = world.trust();
        trust.pins.get_mut(CLIENT).unwrap().role = PeerRole::Operator;
        let config = TlsServiceConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            service_material: world.service_material.clone(),
            trust,
            framed: ServiceConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                challenge_lifetime: Duration::from_millis(30_000),
                service_identity: SERVICE.into(),
                peers: vec![client_credential(), operator_credential()],
            },
        };
        let err = match TlsServiceListener::bind(config, echo_handler()) {
            Ok(_) => panic!("expected bind to reject mismatched pin role"),
            Err(err) => err,
        };
        assert_eq!(err, TransportError::AuthenticationFailed);
    }

    #[test]
    fn m8_tls_keep_alive_reuses_single_connection_for_50_sequential_rpcs() {
        let world = world();
        let trust = world.trust();

        // 1. TlsClient: 50 sequential RPCs across original + cloned client reuse 1 TLS 1.3 stream.
        let rig = Arc::new(start_service(&world, trust.clone()));
        let server_log = rig.listener.observations();
        let cancel = CancellationToken::new();
        let server_cancel = cancel.clone();
        let server_rig = Arc::clone(&rig);
        let server = std::thread::spawn(move || server_rig.listener.serve_until(&server_cancel));

        let client = client_for(&world, trust.clone(), rig.addr);
        let cloned = client.clone();
        let client_log = client.observations();
        for idx in 0..50usize {
            let mut req = request();
            req.request_id = format!("tls-ka-client-{idx}").into_bytes();
            let active = if idx % 2 == 0 { &client } else { &cloned };
            let resp = active
                .exchange(
                    req,
                    Deadline::after(Duration::from_secs(5)),
                    &CancellationToken::new(),
                )
                .unwrap();
            assert_eq!(resp.outcome, "host-accepted");
            assert_eq!(resp.request_id, format!("tls-ka-client-{idx}").into_bytes());
        }
        assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 50);
        assert_eq!(
            rig.listener.accepted_connections(),
            1,
            "regression guard: TlsClient must reuse a single TCP + mTLS 1.3 connection"
        );
        assert_eq!(client.idle_pool_len(), 1);
        drop(cloned);
        drop(client);
        cancel.cancel();
        assert!(server.join().unwrap().is_ok());

        let server_records = server_log.records();
        assert_eq!(
            server_records.len(),
            1,
            "regression guard: TlsServiceListener must observe exactly 1 TLS 1.3 handshake"
        );
        assert_eq!(server_records[0].protocol, TLS13_PROTOCOL);
        assert!(server_records[0].alpn_match);
        assert!(server_records[0].pin_match);
        assert_eq!(server_records[0].peer_identity.as_deref(), Some(CLIENT));
        assert_eq!(server_records[0].role, Some(PeerRole::Client));
        assert_eq!(server_records[0].failure_phase, None);

        let client_records = client_log.records();
        assert_eq!(client_records.len(), 50);
        for rec in &client_records {
            assert_eq!(rec.protocol, TLS13_PROTOCOL);
            assert!(rec.alpn_match);
            assert!(rec.pin_match);
            assert_eq!(rec.peer_identity.as_deref(), Some(SERVICE));
            assert_eq!(rec.reached, TlsPhase::FrameExchange);
            assert_eq!(rec.failure_phase, None);
        }

        // 2. TlsOperatorClient: 50 sequential RPCs reuse 1 TLS 1.3 connection.
        let op_rig = Arc::new(start_service(&world, trust.clone()));
        let op_server_log = op_rig.listener.observations();
        let op_cancel = CancellationToken::new();
        let op_server_cancel = op_cancel.clone();
        let op_server_rig = Arc::clone(&op_rig);
        let op_server =
            std::thread::spawn(move || op_server_rig.listener.serve_until(&op_server_cancel));

        let op_base = TlsClient::new(
            op_rig.addr,
            operator_credential(),
            &world.operator_material,
            trust,
            SERVICE,
        )
        .unwrap();
        let operator = TlsOperatorClient::new(op_base).unwrap();
        let op_client_log = operator.observations();
        for idx in 0..50usize {
            let mut req = request();
            req.request_id = format!("tls-ka-op-{idx}").into_bytes();
            let resp = operator
                .exchange_operator(
                    req,
                    Deadline::after(Duration::from_secs(5)),
                    &CancellationToken::new(),
                )
                .unwrap();
            assert_eq!(resp.outcome, "host-accepted");
        }
        assert_eq!(op_rig.dispatch_count.load(Ordering::SeqCst), 50);
        assert_eq!(op_rig.listener.accepted_connections(), 1);
        drop(operator);
        op_cancel.cancel();
        assert!(op_server.join().unwrap().is_ok());

        let op_server_records = op_server_log.records();
        assert_eq!(op_server_records.len(), 1);
        assert_eq!(op_server_records[0].role, Some(PeerRole::Operator));
        assert_eq!(
            op_server_records[0].peer_identity.as_deref(),
            Some(OPERATOR)
        );
        assert_eq!(op_server_records[0].failure_phase, None);
        assert_eq!(op_client_log.records().len(), 50);
    }

    #[test]
    fn m8_tls_stale_keep_alive_connection_retries_once_and_succeeds() {
        let world = world();
        let trust = world.trust();
        let dispatch_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&dispatch_count);
        let handler: Box<dyn ServiceHandler> =
            Box::new(move |_role: PeerRole, request: HostedRequest| {
                counter.fetch_add(1, Ordering::SeqCst);
                HostedResponse::accepted(request.request_id, b"ok".to_vec())
            });
        let framed = ServiceConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            challenge_lifetime: Duration::from_millis(30_000),
            service_identity: SERVICE.into(),
            peers: vec![client_credential(), operator_credential()],
        };
        let config = TlsServiceConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            service_material: world.service_material.clone(),
            trust: trust.clone(),
            framed,
        };
        let listener = Arc::new(
            TlsServiceListener::bind(config, handler)
                .unwrap()
                .with_keep_alive(KeepAliveConfig {
                    idle_timeout: Duration::from_millis(80),
                    max_requests: 16,
                    max_lifetime: Duration::from_secs(10),
                }),
        );
        let addr = listener.local_addr().unwrap();
        let server_log = listener.observations();
        let cancel = CancellationToken::new();
        let server_cancel = cancel.clone();
        let server_listener = Arc::clone(&listener);
        let server = std::thread::spawn(move || server_listener.serve_until(&server_cancel));

        let client = client_for(&world, trust, addr).with_pool_config(ClientPoolConfig {
            max_idle: 4,
            idle_ttl: Duration::from_secs(5),
            max_age: Duration::from_secs(30),
        });
        let client_log = client.observations();

        let first = exchange_once(&client).unwrap();
        assert_eq!(first.outcome, "host-accepted");
        assert_eq!(listener.accepted_connections(), 1);
        assert_eq!(client.idle_pool_len(), 1);

        // Wait for server idle timeout to close the keep-alive stream cleanly.
        std::thread::sleep(Duration::from_millis(200));

        let mut second_req = request();
        second_req.request_id = b"tls-retry-after-idle".to_vec();
        let second = client
            .exchange(
                second_req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(second.outcome, "host-accepted");
        assert_eq!(listener.accepted_connections(), 2);
        assert_eq!(dispatch_count.load(Ordering::SeqCst), 2);

        drop(client);
        cancel.cancel();
        assert!(server.join().unwrap().is_ok());

        let server_records = server_log.records();
        assert_eq!(server_records.len(), 2);
        assert!(server_records.iter().all(|r| r.failure_phase.is_none()));
        let client_records = client_log.records();
        assert_eq!(client_records.len(), 2);
        assert!(client_records
            .iter()
            .all(|r| r.failure_phase.is_none() && r.reached == TlsPhase::FrameExchange));
    }

    #[test]
    fn m8_tls_revoked_leaf_and_scope_denied_evict_pooled_connection() {
        let world = world();
        let trust = world.trust();
        let allowed_scope = scope();
        let scoped_client_cred = client_credential().allow_scope(allowed_scope.clone());
        let dispatch_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&dispatch_count);
        let handler: Box<dyn ServiceHandler> =
            Box::new(move |_role: PeerRole, request: HostedRequest| {
                counter.fetch_add(1, Ordering::SeqCst);
                HostedResponse::accepted(request.request_id, b"ok".to_vec())
            });
        let framed = ServiceConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            challenge_lifetime: Duration::from_millis(30_000),
            service_identity: SERVICE.into(),
            peers: vec![scoped_client_cred.clone(), operator_credential()],
        };
        let config = TlsServiceConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            service_material: world.service_material.clone(),
            trust: trust.clone(),
            framed,
        };
        let listener = Arc::new(TlsServiceListener::bind(config, handler).unwrap());
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let server_cancel = cancel.clone();
        let server_listener = Arc::clone(&listener);
        let server = std::thread::spawn(move || server_listener.serve_until(&server_cancel));

        // 1. ScopeDenied on a warm pooled stream fails closed and closes the pooled stream.
        let mut client = TlsClient::new(
            addr,
            scoped_client_cred,
            &world.client_material,
            trust.clone(),
            SERVICE,
        )
        .unwrap();
        assert!(exchange_once(&client).is_ok());
        assert_eq!(client.idle_pool_len(), 1);

        let mut denied_req = request();
        denied_req.scope = HostedScope::new([9; 16], [2; 16], [3; 16], [4; 16], "other").unwrap();
        assert_eq!(
            client
                .exchange(
                    denied_req,
                    Deadline::after(Duration::from_secs(5)),
                    &CancellationToken::new(),
                )
                .unwrap_err(),
            TransportError::ScopeDenied
        );
        assert_eq!(client.idle_pool_len(), 0);
        assert_eq!(dispatch_count.load(Ordering::SeqCst), 1);

        // 2. Re-warm the pool, then revoke the cached service leaf digest: the client
        // must discard the pooled stream and fail closed on the next exchange.
        assert!(exchange_once(&client).is_ok());
        assert_eq!(client.idle_pool_len(), 1);
        assert_eq!(dispatch_count.load(Ordering::SeqCst), 2);
        client
            .trust
            .revoked_leaf_digests
            .insert(world.service_digest);
        assert_eq!(
            exchange_once(&client).unwrap_err(),
            TransportError::AuthenticationFailed
        );
        assert_eq!(client.idle_pool_len(), 0);
        assert_eq!(dispatch_count.load(Ordering::SeqCst), 2);

        drop(client);
        cancel.cancel();
        assert!(server.join().unwrap().is_ok());
    }

    #[test]
    fn m8_tls_keep_alive_subsequent_request_enforces_identity_nonce_and_expiry() {
        let world = world();
        let trust = world.trust();
        let rig = Arc::new(start_service(&world, trust.clone()));
        let cancel = CancellationToken::new();
        let server_cancel = cancel.clone();
        let server_rig = Arc::clone(&rig);
        let server = std::thread::spawn(move || server_rig.listener.serve_until(&server_cancel));

        let dl = Deadline::after(Duration::from_secs(5));
        let cn = CancellationToken::new();

        // 1. Mismatched framed identity on 2nd request over the same TLS 1.3 connection.
        {
            let (mut stream, mut conn) = raw_connect(&world, &trust, rig.addr);
            let mut tls = rustls::Stream::new(&mut conn, &mut stream);
            let req1 = request();
            let desc1 = descriptor(&req1).unwrap();
            write_frame(
                &mut tls,
                &encode_hello(CLIENT, &req1, desc1).unwrap(),
                dl,
                &cn,
            )
            .unwrap();
            let ch1 = read_frame(&mut tls, dl, &cn).unwrap();
            let (_, tok1, ses1, _) = decode_challenge(&ch1).unwrap();
            let nonce1 = [0x11; 16];
            let sig1 = sign_bytes(
                b"test-peer-secret-32-bytes-long!!!!",
                &auth_material(&req1, tok1, nonce1, ses1).unwrap(),
            );
            write_frame(
                &mut tls,
                &encode_auth_frame(&req1, tok1, nonce1, &sig1).unwrap(),
                dl,
                &cn,
            )
            .unwrap();
            let resp1 = read_frame(&mut tls, dl, &cn).unwrap();
            assert!(resp1.starts_with(crate::RESPONSE_TAG));

            // Request 2 on the same stream claims OPERATOR identity over CLIENT's mTLS cert.
            write_frame(
                &mut tls,
                &encode_hello(OPERATOR, &req1, desc1).unwrap(),
                dl,
                &cn,
            )
            .unwrap();
            let err_frame = read_frame(&mut tls, dl, &cn).unwrap();
            assert!(err_frame.starts_with(b"pqvcs/hostederror/v1\0"));
        }

        // 2. Replayed nonce on 2nd request over the same TLS 1.3 connection.
        {
            let (mut stream, mut conn) = raw_connect(&world, &trust, rig.addr);
            let mut tls = rustls::Stream::new(&mut conn, &mut stream);
            let req1 = request();
            let desc1 = descriptor(&req1).unwrap();
            let reused_nonce = [0x22; 16];
            for attempt in 0..2 {
                write_frame(
                    &mut tls,
                    &encode_hello(CLIENT, &req1, desc1).unwrap(),
                    dl,
                    &cn,
                )
                .unwrap();
                let ch = read_frame(&mut tls, dl, &cn).unwrap();
                let (_, tok, ses, _) = decode_challenge(&ch).unwrap();
                let sig = sign_bytes(
                    b"test-peer-secret-32-bytes-long!!!!",
                    &auth_material(&req1, tok, reused_nonce, ses).unwrap(),
                );
                write_frame(
                    &mut tls,
                    &encode_auth_frame(&req1, tok, reused_nonce, &sig).unwrap(),
                    dl,
                    &cn,
                )
                .unwrap();
                let reply = read_frame(&mut tls, dl, &cn).unwrap();
                if attempt == 0 {
                    assert!(reply.starts_with(crate::RESPONSE_TAG));
                } else {
                    assert!(reply.starts_with(b"pqvcs/hostederror/v1\0"));
                }
            }
        }

        assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 2);
        cancel.cancel();
        assert!(server.join().unwrap().is_ok());

        // 3. Expired challenge on 2nd request over the same TLS 1.3 connection.
        let framed = ServiceConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            challenge_lifetime: Duration::from_millis(120),
            service_identity: SERVICE.into(),
            peers: vec![client_credential()],
        };
        let exp_listener = Arc::new(
            TlsServiceListener::bind(
                TlsServiceConfig {
                    bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                    service_material: world.service_material.clone(),
                    trust: trust.clone(),
                    framed,
                },
                echo_handler(),
            )
            .unwrap(),
        );
        let exp_addr = exp_listener.local_addr().unwrap();
        let exp_cancel = CancellationToken::new();
        let exp_server_cancel = exp_cancel.clone();
        let exp_server_listener = Arc::clone(&exp_listener);
        let exp_server =
            std::thread::spawn(move || exp_server_listener.serve_until(&exp_server_cancel));
        {
            let (mut stream, mut conn) = raw_connect(&world, &trust, exp_addr);
            let mut tls = rustls::Stream::new(&mut conn, &mut stream);
            let req1 = request();
            let desc1 = descriptor(&req1).unwrap();
            // Request 1 succeeds.
            write_frame(
                &mut tls,
                &encode_hello(CLIENT, &req1, desc1).unwrap(),
                dl,
                &cn,
            )
            .unwrap();
            let ch1 = read_frame(&mut tls, dl, &cn).unwrap();
            let (_, tok1, ses1, _) = decode_challenge(&ch1).unwrap();
            let sig1 = sign_bytes(
                b"test-peer-secret-32-bytes-long!!!!",
                &auth_material(&req1, tok1, [0x33; 16], ses1).unwrap(),
            );
            write_frame(
                &mut tls,
                &encode_auth_frame(&req1, tok1, [0x33; 16], &sig1).unwrap(),
                dl,
                &cn,
            )
            .unwrap();
            assert!(read_frame(&mut tls, dl, &cn)
                .unwrap()
                .starts_with(crate::RESPONSE_TAG));

            // Request 2 lets the 120ms challenge expire before sending auth frame.
            write_frame(
                &mut tls,
                &encode_hello(CLIENT, &req1, desc1).unwrap(),
                dl,
                &cn,
            )
            .unwrap();
            let ch2 = read_frame(&mut tls, dl, &cn).unwrap();
            let (_, tok2, ses2, _) = decode_challenge(&ch2).unwrap();
            std::thread::sleep(Duration::from_millis(180));
            let sig2 = sign_bytes(
                b"test-peer-secret-32-bytes-long!!!!",
                &auth_material(&req1, tok2, [0x34; 16], ses2).unwrap(),
            );
            write_frame(
                &mut tls,
                &encode_auth_frame(&req1, tok2, [0x34; 16], &sig2).unwrap(),
                dl,
                &cn,
            )
            .unwrap();
            assert!(read_frame(&mut tls, dl, &cn)
                .unwrap()
                .starts_with(b"pqvcs/hostederror/v1\0"));
        }
        exp_cancel.cancel();
        assert!(exp_server.join().unwrap().is_ok());
    }

    #[test]
    fn m8_tls_worker_pool_releases_idle_keep_alive_workers_on_timeout_and_cancel() {
        let world = world();
        let trust = world.trust();
        let framed = ServiceConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            challenge_lifetime: Duration::from_millis(30_000),
            service_identity: SERVICE.into(),
            peers: vec![client_credential()],
        };
        let listener = Arc::new(
            TlsServiceListener::bind(
                TlsServiceConfig {
                    bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                    service_material: world.service_material.clone(),
                    trust: trust.clone(),
                    framed,
                },
                echo_handler(),
            )
            .unwrap()
            .with_keep_alive(KeepAliveConfig {
                idle_timeout: Duration::from_millis(120),
                max_requests: 16,
                max_lifetime: Duration::from_secs(10),
            }),
        );
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let server_cancel = cancel.clone();
        let server_listener = Arc::clone(&listener);
        let server =
            std::thread::spawn(move || server_listener.serve_until_with_pool(&server_cancel, 2, 2));

        let c1 = client_for(&world, trust.clone(), addr);
        let c2 = client_for(&world, trust.clone(), addr);
        assert!(exchange_once(&c1).is_ok());
        assert!(exchange_once(&c2).is_ok());

        // All 2 workers are occupied by idle keep-alive TLS streams; a 3rd client must
        // succeed promptly once the 120ms server idle timeout releases a worker.
        let started = Instant::now();
        let c3 = client_for(&world, trust.clone(), addr);
        assert!(exchange_once(&c3).is_ok());
        assert!(started.elapsed() < Duration::from_secs(1));

        let shutdown_started = Instant::now();
        cancel.cancel();
        assert!(server.join().unwrap().is_ok());
        assert!(
            shutdown_started.elapsed() < Duration::from_secs(1),
            "idle keep-alive TLS workers must exit promptly on CancellationToken"
        );
        let records = listener.observations().records();
        assert_eq!(records.len(), 3);
        assert!(records.iter().all(|r| r.failure_phase.is_none()));
        drop((c1, c2, c3));
    }

    #[test]
    fn m8_tls_hello_v1_and_v2_interoperate_with_large_payloads() {
        let world = world();
        let trust = world.trust();
        let framed = ServiceConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            challenge_lifetime: Duration::from_millis(30_000),
            service_identity: SERVICE.into(),
            peers: vec![client_credential()],
        };
        let listener = Arc::new(
            TlsServiceListener::bind(
                TlsServiceConfig {
                    bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                    service_material: world.service_material.clone(),
                    trust: trust.clone(),
                    framed,
                },
                echo_handler(),
            )
            .unwrap(),
        );
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let server_cancel = cancel.clone();
        let server_listener = Arc::clone(&listener);
        let server = std::thread::spawn(move || server_listener.serve_until(&server_cancel));

        let v1_client =
            client_for(&world, trust.clone(), addr).with_hello_version(HelloVersion::V1);
        let v2_client = client_for(&world, trust, addr).with_hello_version(HelloVersion::V2);

        for size in [64usize, 128 * 1024, 512 * 1024] {
            let mut req1 = request();
            req1.payload = vec![0x31; size];
            let resp1 = v1_client
                .exchange(
                    req1,
                    Deadline::after(Duration::from_secs(5)),
                    &CancellationToken::new(),
                )
                .expect("TLS v1 client must succeed");
            assert_eq!(resp1.outcome, "host-accepted");

            let mut req2 = request();
            req2.payload = vec![0x32; size];
            let resp2 = v2_client
                .exchange(
                    req2,
                    Deadline::after(Duration::from_secs(5)),
                    &CancellationToken::new(),
                )
                .expect("TLS v2 client must succeed");
            assert_eq!(resp2.outcome, "host-accepted");
        }

        drop((v1_client, v2_client));
        cancel.cancel();
        assert!(server.join().unwrap().is_ok());
    }
}
