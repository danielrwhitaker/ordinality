use super::*;
use crate::HostedScope;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
    PKCS_ECDSA_P256_SHA256,
};

mod handshake;
mod keep_alive;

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

/// Performs the hello/challenge phase manually over TLS so tests can craft
/// authentication frames byte by byte.
fn raw_connect(world: &World, trust: &TlsTrust, addr: SocketAddr) -> (TcpStream, ClientConnection) {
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
