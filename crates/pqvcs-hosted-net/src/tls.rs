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

macro_rules! impl_tls_conn {
    ($ty:ty) => {
        impl TlsConn for $ty {
            fn complete_io_bounded(
                &mut self,
                stream: &mut TcpStream,
                deadline: Deadline,
                cancel: &CancellationToken,
            ) -> Result<(), TransportError> {
                while self.is_handshaking() {
                    if cancel.is_cancelled() {
                        return Err(TransportError::Cancelled);
                    }
                    deadline.remaining()?;
                    match self.complete_io(stream) {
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
    };
}
impl_tls_conn!(ClientConnection);
impl_tls_conn!(ServerConnection);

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

/// Client certificate verifier that first applies webpki chain, name and
/// validity verification and then enforces the pinned-identity enrollment and
/// revocation list inside the handshake. Rejection here means the peer never
/// reaches a completed handshake, so no application bytes can flow.
#[derive(Debug)]
struct PinningClientVerifier {
    inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    pins: Arc<BTreeMap<String, PeerPin>>,
    revoked: Arc<BTreeSet<[u8; 48]>>,
}

impl rustls::server::danger::ClientCertVerifier for PinningClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }
    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        let digest = cert_digest(end_entity.as_ref());
        if self.revoked.contains(&digest) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        let enrolled = self
            .pins
            .values()
            .any(|pin| pin.leaf_digests.contains(&digest));
        if !enrolled {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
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
mod tests;
