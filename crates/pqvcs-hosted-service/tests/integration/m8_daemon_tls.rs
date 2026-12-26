//! Focused real-loopback-mTLS tests for the M8 daemon services.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use pqvcs_hosted_net::tls::{
    cert_digest, PeerPin, TlsClient, TlsIdentityMaterial, TlsServiceListener, TlsTrust,
};
use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedScope, HostedTransport, PeerCredential,
    PeerRole, ServiceHandler, TransportError,
};
use pqvcs_hosted_service::daemon_backup::{
    BackupCustodyDaemon, BackupCustodyService, ACTION_APPEND_JOURNAL, ACTION_PUT_FLOORS,
    ACTION_READ_JOURNAL,
};
use pqvcs_hosted_service::daemon_config::{hex_encode, DaemonConfig};
use pqvcs_hosted_service::daemon_telemetry::{
    encode_observation, encode_request as telemetry_request, TelemetryDaemon, TelemetryService,
    ACTION_APPEND_AUDIT, ACTION_CHECKPOINT_AUDIT, ACTION_EMIT_OBSERVATION, ACTION_READ_STATUS,
    TELEMETRY_RESPONSE_TAG,
};
use pqvcs_hosted_service::daemon_witness::{
    encode_strict_request, StrictHeadInput, WitnessOperatorDaemon, WitnessOperatorService,
};
use pqvcs_hosted_service::ingress::canonical_scope_digest;
use pqvcs_hosted_service::operators::{OperatorNoteComponent, OperatorWitnessChallenge};
use pqvcs_kernel_primitives::crypto::{
    verify_signature, KeyPair, Profile, PublicKey, SigAlgorithm, Signature,
};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_ops::hosted_operations::{
    AlertSeverity, Deployment, MetricObservation, MetricPhase, MetricValue, OperationOutcome,
    OperationsObservation, ServiceOperation,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
    PKCS_ECDSA_P256_SHA256,
};

const SERVICE: &str = "daemon-01.m8.local";
const CLIENT: &str = "hosted-service-01.m8.local";
const VALID_BEFORE: (i32, u8, u8) = (2020, 1, 1);
const VALID_AFTER: (i32, u8, u8) = (2040, 1, 1);

struct AwsLcKey {
    key_pair: EcdsaKeyPair,
    public_key: Vec<u8>,
    pkcs8: Vec<u8>,
}
impl AwsLcKey {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let key_pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref()).unwrap();
        Self {
            public_key: key_pair.public_key().as_ref().to_vec(),
            key_pair,
            pkcs8: pkcs8.as_ref().to_vec(),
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
        self.key_pair
            .sign(&SystemRandom::new(), msg)
            .map(|signature| signature.as_ref().to_vec())
            .map_err(|_| rcgen::Error::RingUnspecified)
    }
}

struct Fixture {
    ca_der: Vec<u8>,
    ca_key: AwsLcKey,
    ca_params: CertificateParams,
}
fn params(cn: &str, serial: u8) -> CertificateParams {
    let mut out = CertificateParams::default();
    out.distinguished_name.push(DnType::CommonName, cn);
    out.serial_number = Some(SerialNumber::from_slice(&[serial]));
    out.not_before = rcgen::date_time_ymd(VALID_BEFORE.0, VALID_BEFORE.1, VALID_BEFORE.2);
    out.not_after = rcgen::date_time_ymd(VALID_AFTER.0, VALID_AFTER.1, VALID_AFTER.2);
    out
}
fn make_ca() -> Fixture {
    let ca_key = AwsLcKey::generate();
    let mut ca_params = params("m8-test-ca", 1);
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let cert = ca_params.self_signed(&ca_key).unwrap();
    Fixture {
        ca_der: cert.der().to_vec(),
        ca_key,
        ca_params,
    }
}
impl Fixture {
    fn mint(
        &self,
        identity: &str,
        serial: u8,
        eku: ExtendedKeyUsagePurpose,
    ) -> (TlsIdentityMaterial, [u8; 48], Vec<u8>) {
        let key = AwsLcKey::generate();
        let mut leaf_params = CertificateParams::new(vec![identity.to_owned()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, identity);
        leaf_params.serial_number = Some(SerialNumber::from_slice(&[serial]));
        leaf_params.not_before =
            rcgen::date_time_ymd(VALID_BEFORE.0, VALID_BEFORE.1, VALID_BEFORE.2);
        leaf_params.not_after = rcgen::date_time_ymd(VALID_AFTER.0, VALID_AFTER.1, VALID_AFTER.2);
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![eku];
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let cert = leaf_params.signed_by(&key, &issuer).unwrap();
        let der = cert.der().to_vec();
        let digest = cert_digest(&der);
        (
            TlsIdentityMaterial::from_der(vec![der], key.pkcs8.clone()),
            digest,
            key.pkcs8,
        )
    }
}

struct World {
    fixture: Fixture,
    service_material: TlsIdentityMaterial,
    service_digest: [u8; 48],
    service_key: Vec<u8>,
    client_material: TlsIdentityMaterial,
    client_digest: [u8; 48],
    secret: Vec<u8>,
}
fn world() -> World {
    let fixture = make_ca();
    let (service_material, service_digest, service_key) =
        fixture.mint(SERVICE, 2, ExtendedKeyUsagePurpose::ServerAuth);
    let (client_material, client_digest, _) =
        fixture.mint(CLIENT, 3, ExtendedKeyUsagePurpose::ClientAuth);
    World {
        fixture,
        service_material,
        service_digest,
        service_key,
        client_material,
        client_digest,
        secret: vec![42; 32],
    }
}
impl World {
    fn trust(&self) -> TlsTrust {
        let mut pins = BTreeMap::new();
        pins.insert(
            SERVICE.to_owned(),
            PeerPin {
                role: PeerRole::Client,
                leaf_digests: BTreeSet::from([self.service_digest]),
            },
        );
        pins.insert(
            CLIENT.to_owned(),
            PeerPin {
                role: PeerRole::Client,
                leaf_digests: BTreeSet::from([self.client_digest]),
            },
        );
        TlsTrust {
            root_certs_der: vec![self.fixture.ca_der.clone()],
            pins,
            revoked_leaf_digests: BTreeSet::new(),
        }
    }
}

fn test_root(name: &str) -> PathBuf {
    let root =
        std::env::temp_dir().join(format!("pqvcs-m8-daemon-tls-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    root
}
fn write(path: &Path, bytes: &[u8], private: bool) {
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = private;
}
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_common_config(
    world: &World,
    root: &Path,
    kind: &str,
    logical: &str,
    extra: &str,
) -> PathBuf {
    let port = free_port();
    write(&root.join("ca.der"), &world.fixture.ca_der, false);
    write(
        &root.join("service.der"),
        &world.service_material.cert_chain_der[0],
        false,
    );
    write(&root.join("service.key.der"), &world.service_key, true);
    write(&root.join("peer.secret"), &world.secret, true);
    let storage = root.join("storage");
    let text = format!(
        concat!(
            "schema=pqvcs/m8-daemon-config/v1\n",
            "daemon={kind}\n",
            "logical_id={logical}\n",
            "administration={kind}-admin-01\n",
            "access={kind}-access-01\n",
            "failure_domain={kind}-failure-01\n",
            "key_custody={kind}-custody-01\n",
            "storage_dir=storage\n",
            "bind=127.0.0.1:{port}\n",
            "tls_identity={SERVICE}\n",
            "tls.certificate_chain_der=service.der\n",
            "tls.private_key_pkcs8_der=service.key.der\n",
            "tls.trust_root_der=ca.der\n",
            "tls.leaf_digest={service_digest}\n",
            "peer.1.identity={CLIENT}\n",
            "peer.1.role={peer_role}\n",
            "peer.1.secret_file=peer.secret\n",
            "peer.1.leaf_digest={client_digest}\n",
            "{extra}"
        ),
        kind = kind,
        logical = logical,
        port = port,
        service_digest = hex_encode(&world.service_digest),
        client_digest = hex_encode(&world.client_digest),
        extra = extra,
        peer_role = if kind == "witness-operator" {
            "operator"
        } else {
            "client"
        },
        SERVICE = SERVICE,
        CLIENT = CLIENT,
    );
    let path = root.join("daemon.conf");
    fs::write(&path, text).unwrap();
    let _ = storage;
    path
}

fn start<H>(config: &DaemonConfig, service: H) -> (SocketAddr, CancellationToken)
where
    H: ServiceHandler,
{
    let listener = TlsServiceListener::bind(
        config.tls.listener_config(),
        Box::new(service) as Box<dyn ServiceHandler>,
    )
    .unwrap();
    let addr = listener.local_addr().unwrap();
    let listener: &'static TlsServiceListener<Box<dyn ServiceHandler>> =
        Box::leak(Box::new(listener));
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    std::thread::spawn(move || listener.serve_until(&token));
    (addr, cancel)
}

fn client_with_role(world: &World, addr: SocketAddr, operator: bool) -> TlsClient {
    let credential = if operator {
        PeerCredential::operator(CLIENT, world.secret.clone())
    } else {
        PeerCredential::client(CLIENT, world.secret.clone())
    };
    TlsClient::new(
        addr,
        credential,
        &world.client_material,
        world.trust(),
        SERVICE,
    )
    .unwrap()
}
fn client(world: &World, addr: SocketAddr) -> TlsClient {
    client_with_role(world, addr, false)
}

fn scope() -> HostedScope {
    HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "synthetic-target").unwrap()
}
fn exchange(
    client: &TlsClient,
    operation: &str,
    request_id: &[u8],
    payload: Vec<u8>,
) -> Result<pqvcs_hosted_net::HostedResponse, TransportError> {
    client.exchange(
        HostedRequest {
            scope: scope(),
            operation: operation.to_owned(),
            request_id: request_id.to_vec(),
            expected_revision: 0,
            payload,
        },
        Deadline::after(Duration::from_secs(5)),
        &CancellationToken::new(),
    )
}

#[test]
fn daemon_binaries_expose_help_without_secret_material() {
    let binary = std::env::var_os("NEXTEST_BIN_EXE_pqvcs-hosted-service")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-hosted-service"))
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_pqvcs-hosted-service").into());
    for subcommand in ["backup-custody", "telemetry-server", "witness-operator"] {
        let output = std::process::Command::new(&binary)
            .args(["daemon", subcommand, "--help"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{subcommand}: {:?}", output.status);
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("--config"), "{subcommand}: {stdout}");
        assert!(!stdout.contains("pqvcs-secret-key-v1:"), "{subcommand}");
    }
}

#[test]
fn backup_custody_daemon_uses_real_mtls_and_durable_exact_retry() {
    let world = world();
    let root = test_root("backup");
    let path = write_common_config(
        &world,
        &root,
        "backup-custody",
        "BACKUP-CUSTODY-01",
        "backup.receipt_secret_file=receipt.secret\n",
    );
    write(&root.join("receipt.secret"), &[9; 32], true);
    let config = DaemonConfig::load(&path, "backup-custody").unwrap();
    let daemon = BackupCustodyDaemon::new(config.storage_dir.clone(), &[9; 32]).unwrap();
    let (addr, cancel) = start(&config, BackupCustodyService::new(daemon));
    let client = client(&world, addr);
    let scope_digest = canonical_scope_digest(&scope());
    let payload =
        pqvcs_hosted_service::daemon_backup::encode_request(ACTION_APPEND_JOURNAL, |out| {
            pqvcs_hosted_service::daemon_backup::encode_key_field(out, &scope_digest);
            pqvcs_hosted_service::daemon_backup::encode_u64_field(out, 1);
            pqvcs_hosted_service::daemon_backup::encode_key_field(out, &[0; 48]);
            pqvcs_hosted_service::daemon_backup::encode_bytes_field(out, b"journal-entry");
        });
    let response = exchange(&client, "archive", b"backup-req-1", payload.clone()).unwrap();
    assert_eq!(response.outcome, "host-accepted");
    let retry = exchange(&client, "archive", b"backup-req-1", payload).unwrap();
    assert_eq!(retry.outcome, "host-inert-retry");
    assert_eq!(retry.result, response.result);
    cancel.cancel();
    let _ = fs::remove_dir_all(root);
}

#[test]
fn telemetry_daemon_uses_real_mtls_and_accepts_only_fixed_redacted_observations() {
    let world = world();
    let root = test_root("telemetry");
    let path = write_common_config(&world, &root, "telemetry", "TELEMETRY-01", "");
    let config = DaemonConfig::load(&path, "telemetry").unwrap();
    let daemon = TelemetryDaemon::new(config.storage_dir.clone()).unwrap();
    let (addr, cancel) = start(&config, TelemetryService::new(daemon));
    let client = client(&world, addr);
    let observation = OperationsObservation::Metric(MetricObservation {
        operation: ServiceOperation::Archive,
        phase: MetricPhase::Storage,
        result: OperationOutcome::HostAccepted,
        deployment: Deployment::Active,
        severity: AlertSeverity::None,
        value: MetricValue::DurationMs(11),
        time_ms: 100,
    });
    let encoded = encode_observation(&observation).unwrap();
    let payload = telemetry_request(ACTION_EMIT_OBSERVATION, |out| {
        pqvcs_hosted_service::daemon_telemetry::encode_bytes_field(out, &encoded);
    });
    let response = exchange(&client, "status", b"telemetry-req-1", payload.clone()).unwrap();
    assert_eq!(response.outcome, "host-accepted");
    let retry = exchange(&client, "status", b"telemetry-req-1", payload).unwrap();
    assert_eq!(retry.outcome, "host-inert-retry");
    cancel.cancel();
    let _ = fs::remove_dir_all(root);
}

fn itemless_floor(reader: &mut pqvcs_server_foundation::rec_codec::Reader<'_>) -> [u8; 48] {
    reader.k().unwrap()
}

fn write_kernel_key(path: &Path) -> (Vec<u8>, [u8; 48]) {
    let (pair, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let public = pair.public().encode();
    let key_id = pair.key_id();
    let text = secret.to_text().unwrap();
    write(path, text.as_str().as_bytes(), true);
    (public, *key_id.as_bytes())
}

#[test]
fn witness_operator_mtls_signs_real_kernel_component_and_preserves_exact_old_retry() {
    let world = world();
    let root = test_root("witness");
    let (epoch0_public, epoch0_key_id) = write_kernel_key(&root.join("epoch0.key"));
    let _epoch1 = write_kernel_key(&root.join("epoch1.key"));
    let _epoch2 = write_kernel_key(&root.join("epoch2.key"));
    let extra = format!(
        concat!(
            "witness.operator_id={operator}\n",
            "witness.epoch.0.roster_digest={r0}\n",
            "witness.epoch.0.key.1.label=wit-a-e0\n",
            "witness.epoch.0.key.1.secret_file=epoch0.key\n",
            "witness.epoch.1.roster_digest={r1}\n",
            "witness.epoch.1.key.1.label=wit-a-e1\n",
            "witness.epoch.1.key.1.secret_file=epoch1.key\n",
            "witness.epoch.2.roster_digest={r2}\n",
            "witness.epoch.2.key.1.label=wit-a-e2\n",
            "witness.epoch.2.key.1.secret_file=epoch2.key\n"
        ),
        operator = hex_encode(&[5; 16]),
        r0 = hex_encode(&[10; 48]),
        r1 = hex_encode(&[11; 48]),
        r2 = hex_encode(&[12; 48]),
    );
    let path = write_common_config(&world, &root, "witness-operator", "WITNESS-OP-01", &extra);
    let config = DaemonConfig::load(&path, "witness-operator").unwrap();
    let daemon = WitnessOperatorDaemon::load(
        &path,
        config.independence.logical_id.clone(),
        config.independence.key_custody.clone(),
        config.independence.failure_domain.clone(),
        config.storage_dir.clone(),
    )
    .unwrap();
    let (addr, cancel) = start(&config, WitnessOperatorService::new(daemon));
    let client = client_with_role(&world, addr, true);
    let challenge = OperatorWitnessChallenge {
        request_digest: [8; 48],
        roster_epoch: 0,
        roster_digest: [10; 48],
        note_text: b"witness-note\n".to_vec(),
        strict_head_count: 0,
        service_time: TimeIntervalMs::new(100, 200).unwrap(),
    };
    let strict_input = StrictHeadInput {
        domain: [6; 16],
        log: [7; 16],
        kind: 1,
        size: 10,
        native_hash_algorithm: b"sha384".to_vec(),
        native_root: vec![9; 48],
        cut_size: 5,
        cut_hash_algorithm: b"sha384".to_vec(),
        cut_root: vec![10; 48],
        head_payload_algorithm: b"sha384".to_vec(),
        head_payload: vec![11; 48],
        origin: b"synthetic-origin".to_vec(),
        publication_position: 1,
    };
    let strict_challenge = OperatorWitnessChallenge {
        strict_head_count: 1,
        ..challenge.clone()
    };
    let payload =
        encode_strict_request(&strict_challenge, std::slice::from_ref(&strict_input)).unwrap();
    let response = exchange(&client, "witness-submit", b"witness-req-1", payload.clone()).unwrap();
    assert_eq!(response.outcome, "host-accepted");
    let component = OperatorNoteComponent::decode_vec(&response.result).unwrap();
    assert_eq!(component.operator, [5; 16]);
    assert_eq!(component.signatures.len(), 1);
    assert_eq!(component.strict_items.len(), 1);
    let mut item_reader =
        pqvcs_server_foundation::rec_codec::Reader::new(&component.strict_items[0]);
    let strict_payload = item_reader.b().unwrap().bytes.to_vec();
    let strict_algorithm = item_reader.b().unwrap().bytes.to_vec();
    let strict_signature = item_reader.b().unwrap().bytes.to_vec();
    item_reader.finish().unwrap();
    let pin = pqvcs_server_ops::strict_witness::WitnessPin {
        domain: strict_input.domain,
        log: strict_input.log,
        kind: strict_input.kind,
        native_hash: b"sha384",
        roster_epoch: 0,
        operators: &[([5; 16], epoch0_key_id)],
    };
    let statement = pqvcs_server_ops::strict_witness::decode(
        &strict_payload,
        &pqvcs_server_foundation::config::ProfileSet::all(),
        &pin,
    )
    .unwrap();
    assert_eq!(statement.roster_epoch, 0);
    let public = PublicKey::from_encoded(SigAlgorithm::MlDsa87, &epoch0_public).unwrap();
    let signature = Signature::new(SigAlgorithm::MlDsa87, strict_signature);
    assert_eq!(strict_algorithm, b"ML-DSA-87");
    verify_signature(&public, &strict_payload, &signature).unwrap();
    let retry = exchange(&client, "witness-submit", b"witness-req-1", payload.clone()).unwrap();
    assert_eq!(retry.outcome, "host-inert-retry");
    assert_eq!(retry.result, response.result);

    let rotation =
        pqvcs_hosted_service::daemon_witness::WitnessOperatorDaemon::encode_rotation_request(
            1, 10, [21; 48], [0; 48],
        );
    let rotated = exchange(&client, "witness-status", b"rotate-1", rotation).unwrap();
    assert_eq!(rotated.outcome, "host-accepted");
    let mut result_reader = pqvcs_server_foundation::rec_codec::Reader::new(&rotated.result);
    result_reader
        .tag(pqvcs_hosted_service::daemon_witness::WITNESS_ROTATION_TAG)
        .unwrap();
    assert_eq!(result_reader.u64().unwrap(), 1);
    let floor1: [u8; 48] = itemless_floor(&mut result_reader);
    let forked =
        pqvcs_hosted_service::daemon_witness::WitnessOperatorDaemon::encode_rotation_request(
            2, 20, [22; 48], [0; 48],
        );
    assert!(exchange(&client, "witness-status", b"rotate-fork", forked).is_err());
    let rotation2 =
        pqvcs_hosted_service::daemon_witness::WitnessOperatorDaemon::encode_rotation_request(
            2, 20, [22; 48], floor1,
        );
    let rotated2 = exchange(&client, "witness-status", b"rotate-2", rotation2).unwrap();
    assert_eq!(rotated2.outcome, "host-accepted");

    // The exact pre-cut retry remains inert and byte-identical after the cut.
    let old_retry = exchange(&client, "witness-submit", b"witness-req-1", payload.clone()).unwrap();
    assert_eq!(old_retry.outcome, "host-inert-retry");
    assert_eq!(old_retry.result, response.result);
    // A logically new epoch-zero challenge is refused rather than signed with stale keys.
    let stale = exchange(&client, "witness-submit", b"witness-req-2", payload).unwrap_err();
    assert_eq!(stale.code(), "ERR_NET_REJECTED");
    cancel.cancel();
    let _ = fs::remove_dir_all(root);
}

fn format_scope_config(scope: &HostedScope) -> String {
    format!(
        "{}:{}:{}:{}:{}",
        hex_encode(&scope.team),
        hex_encode(&scope.repository),
        hex_encode(&scope.authority_journal),
        hex_encode(&scope.target_log),
        scope.target,
    )
}

#[test]
fn backup_and_telemetry_daemons_enforce_peer_scope_and_payload_scope_binding() {
    let fixture = make_ca();
    let (service_material, service_digest, service_key) =
        fixture.mint(SERVICE, 2, ExtendedKeyUsagePurpose::ServerAuth);
    let tenant_a_id = "tenant-a.m8.local";
    let tenant_b_id = "tenant-b.m8.local";
    let (tenant_a_material, tenant_a_digest, _) =
        fixture.mint(tenant_a_id, 3, ExtendedKeyUsagePurpose::ClientAuth);
    let (tenant_b_material, tenant_b_digest, _) =
        fixture.mint(tenant_b_id, 4, ExtendedKeyUsagePurpose::ClientAuth);
    let secret_a = vec![0x11; 32];
    let secret_b = vec![0x22; 32];

    let scope_a = HostedScope::new([0xaa; 16], [1; 16], [2; 16], [3; 16], "tenant-a/main").unwrap();
    let scope_b = HostedScope::new([0xbb; 16], [1; 16], [2; 16], [3; 16], "tenant-b/main").unwrap();
    let digest_b = canonical_scope_digest(&scope_b);

    let make_trust = |client_id: &str, client_digest: [u8; 48]| {
        let mut pins = BTreeMap::new();
        pins.insert(
            SERVICE.to_owned(),
            PeerPin {
                role: PeerRole::Client,
                leaf_digests: BTreeSet::from([service_digest]),
            },
        );
        pins.insert(
            client_id.to_owned(),
            PeerPin {
                role: PeerRole::Client,
                leaf_digests: BTreeSet::from([client_digest]),
            },
        );
        TlsTrust {
            root_certs_der: vec![fixture.ca_der.clone()],
            pins,
            revoked_leaf_digests: BTreeSet::new(),
        }
    };

    let write_multi_tenant_config = |root: &Path, kind: &str, logical: &str, extra: &str| {
        let port = free_port();
        write(&root.join("ca.der"), &fixture.ca_der, false);
        write(
            &root.join("service.der"),
            &service_material.cert_chain_der[0],
            false,
        );
        write(&root.join("service.key.der"), &service_key, true);
        write(&root.join("secret-a.bin"), &secret_a, true);
        write(&root.join("secret-b.bin"), &secret_b, true);
        let text = format!(
            concat!(
                "schema=pqvcs/m8-daemon-config/v1\n",
                "daemon={kind}\n",
                "logical_id={logical}\n",
                "administration={kind}-admin-01\n",
                "access={kind}-access-01\n",
                "failure_domain={kind}-failure-01\n",
                "key_custody={kind}-custody-01\n",
                "storage_dir=storage\n",
                "bind=127.0.0.1:{port}\n",
                "tls_identity={SERVICE}\n",
                "tls.certificate_chain_der=service.der\n",
                "tls.private_key_pkcs8_der=service.key.der\n",
                "tls.trust_root_der=ca.der\n",
                "tls.leaf_digest={service_digest}\n",
                "peer.1.identity={tenant_a_id}\n",
                "peer.1.role=client\n",
                "peer.1.secret_file=secret-a.bin\n",
                "peer.1.leaf_digest={tenant_a_digest}\n",
                "peer.1.scope={scope_a}\n",
                "peer.2.identity={tenant_b_id}\n",
                "peer.2.role=client\n",
                "peer.2.secret_file=secret-b.bin\n",
                "peer.2.leaf_digest={tenant_b_digest}\n",
                "peer.2.scope={scope_b}\n",
                "{extra}"
            ),
            kind = kind,
            logical = logical,
            port = port,
            service_digest = hex_encode(&service_digest),
            tenant_a_id = tenant_a_id,
            tenant_a_digest = hex_encode(&tenant_a_digest),
            scope_a = format_scope_config(&scope_a),
            tenant_b_id = tenant_b_id,
            tenant_b_digest = hex_encode(&tenant_b_digest),
            scope_b = format_scope_config(&scope_b),
            extra = extra,
            SERVICE = SERVICE,
        );
        let path = root.join("daemon.conf");
        fs::write(&path, text).unwrap();
        path
    };

    let exchange_scoped = |client: &TlsClient,
                           req_scope: HostedScope,
                           operation: &str,
                           request_id: &[u8],
                           payload: Vec<u8>| {
        client.exchange(
            HostedRequest {
                scope: req_scope,
                operation: operation.to_owned(),
                request_id: request_id.to_vec(),
                expected_revision: 0,
                payload,
            },
            Deadline::after(Duration::from_secs(5)),
            &CancellationToken::new(),
        )
    };

    // 1. Backup custody daemon with per-peer scope allowlists.
    let backup_root = test_root("backup-multitenant");
    let backup_conf = write_multi_tenant_config(
        &backup_root,
        "backup-custody",
        "BACKUP-CUSTODY-01",
        "backup.receipt_secret_file=receipt.secret\n",
    );
    write(&backup_root.join("receipt.secret"), &[9; 32], true);
    let backup_cfg = DaemonConfig::load(&backup_conf, "backup-custody").unwrap();
    let backup_daemon = BackupCustodyDaemon::new(backup_cfg.storage_dir.clone(), &[9; 32]).unwrap();
    let (backup_addr, backup_cancel) = start(&backup_cfg, BackupCustodyService::new(backup_daemon));

    let client_a_backup = TlsClient::new(
        backup_addr,
        PeerCredential::client(tenant_a_id, secret_a.clone()),
        &tenant_a_material,
        make_trust(tenant_a_id, tenant_a_digest),
        SERVICE,
    )
    .unwrap();
    let client_b_backup = TlsClient::new(
        backup_addr,
        PeerCredential::client(tenant_b_id, secret_b.clone()),
        &tenant_b_material,
        make_trust(tenant_b_id, tenant_b_digest),
        SERVICE,
    )
    .unwrap();

    // Baseline: tenant-b writes a journal entry to Scope B.
    let put_journal_b =
        pqvcs_hosted_service::daemon_backup::encode_request(ACTION_APPEND_JOURNAL, |out| {
            pqvcs_hosted_service::daemon_backup::encode_key_field(out, &digest_b);
            pqvcs_hosted_service::daemon_backup::encode_u64_field(out, 1);
            pqvcs_hosted_service::daemon_backup::encode_key_field(out, &[0; 48]);
            pqvcs_hosted_service::daemon_backup::encode_bytes_field(out, b"tenant-b-secret-entry");
        });
    let resp_b = exchange_scoped(
        &client_b_backup,
        scope_b.clone(),
        "archive",
        b"req-b-1",
        put_journal_b,
    )
    .unwrap();
    assert_eq!(resp_b.outcome, "host-accepted");

    // Cross-scope read: tenant-a authenticates with Scope A but sends digest_b in payload.
    let read_journal_b =
        pqvcs_hosted_service::daemon_backup::encode_request(ACTION_READ_JOURNAL, |out| {
            pqvcs_hosted_service::daemon_backup::encode_key_field(out, &digest_b);
            pqvcs_hosted_service::daemon_backup::encode_u64_field(out, 1);
        });
    let err_read = exchange_scoped(
        &client_a_backup,
        scope_a.clone(),
        "restore",
        b"req-a-read-b",
        read_journal_b.clone(),
    )
    .unwrap_err();
    assert_eq!(err_read, TransportError::ScopeDenied);
    assert_eq!(err_read.code(), "ERR_NET_SCOPE");

    // Cross-scope floor write: tenant-a authenticates with Scope A but sends digest_b in payload.
    let put_floors_b =
        pqvcs_hosted_service::daemon_backup::encode_request(ACTION_PUT_FLOORS, |out| {
            pqvcs_hosted_service::daemon_backup::encode_key_field(out, &digest_b);
            pqvcs_hosted_service::daemon_backup::encode_u64_field(out, 1);
            pqvcs_hosted_service::daemon_backup::encode_bytes_field(out, b"forged-floors");
        });
    let err_floors = exchange_scoped(
        &client_a_backup,
        scope_a.clone(),
        "archive",
        b"req-a-floors-b",
        put_floors_b,
    )
    .unwrap_err();
    assert_eq!(err_floors, TransportError::ScopeDenied);

    // Transport-layer peer.1.scope allowlist: tenant-a trying to claim Scope B directly is denied.
    let err_transport = exchange_scoped(
        &client_a_backup,
        scope_b.clone(),
        "restore",
        b"req-a-claim-b",
        read_journal_b,
    )
    .unwrap_err();
    assert_eq!(err_transport, TransportError::ScopeDenied);

    backup_cancel.cancel();
    let _ = fs::remove_dir_all(backup_root);

    // 2. Telemetry daemon with per-peer scope allowlists.
    let tel_root = test_root("telemetry-multitenant");
    let tel_conf = write_multi_tenant_config(&tel_root, "telemetry", "TELEMETRY-01", "");
    let tel_cfg = DaemonConfig::load(&tel_conf, "telemetry").unwrap();
    let tel_daemon = TelemetryDaemon::new(tel_cfg.storage_dir.clone()).unwrap();
    let (tel_addr, tel_cancel) = start(&tel_cfg, TelemetryService::new(tel_daemon));

    let client_a_tel = TlsClient::new(
        tel_addr,
        PeerCredential::client(tenant_a_id, secret_a),
        &tenant_a_material,
        make_trust(tenant_a_id, tenant_a_digest),
        SERVICE,
    )
    .unwrap();
    let client_b_tel = TlsClient::new(
        tel_addr,
        PeerCredential::client(tenant_b_id, secret_b),
        &tenant_b_material,
        make_trust(tenant_b_id, tenant_b_digest),
        SERVICE,
    )
    .unwrap();

    // Baseline: tenant-b appends 2 audit events to Scope B and emits 1 observation.
    let append_audit_b = telemetry_request(ACTION_APPEND_AUDIT, |out| {
        pqvcs_hosted_service::daemon_telemetry::encode_key_field(out, &digest_b);
        let _ = pqvcs_server_foundation::rec_codec::put_b(out, &[2; 16]);
        pqvcs_hosted_service::daemon_telemetry::encode_key_field(out, &[3; 48]);
        pqvcs_hosted_service::daemon_telemetry::encode_u64_field(out, 8);
        pqvcs_hosted_service::daemon_telemetry::encode_key_field(out, &[4; 48]);
        pqvcs_hosted_service::daemon_telemetry::encode_u64_field(out, 1);
        pqvcs_hosted_service::daemon_telemetry::encode_u64_field(out, 1);
        pqvcs_hosted_service::daemon_telemetry::encode_u64_field(out, 100);
    });
    let tel_b_resp = exchange_scoped(
        &client_b_tel,
        scope_b.clone(),
        "archive",
        b"req-b-audit-1",
        append_audit_b.clone(),
    )
    .unwrap();
    assert_eq!(tel_b_resp.outcome, "host-accepted");

    let append_audit_b_2 = telemetry_request(ACTION_APPEND_AUDIT, |out| {
        pqvcs_hosted_service::daemon_telemetry::encode_key_field(out, &digest_b);
        let _ = pqvcs_server_foundation::rec_codec::put_b(out, &[2; 16]);
        pqvcs_hosted_service::daemon_telemetry::encode_key_field(out, &[5; 48]);
        pqvcs_hosted_service::daemon_telemetry::encode_u64_field(out, 8);
        pqvcs_hosted_service::daemon_telemetry::encode_key_field(out, &[6; 48]);
        pqvcs_hosted_service::daemon_telemetry::encode_u64_field(out, 2);
        pqvcs_hosted_service::daemon_telemetry::encode_u64_field(out, 1);
        pqvcs_hosted_service::daemon_telemetry::encode_u64_field(out, 110);
    });
    let tel_b_resp_2 = exchange_scoped(
        &client_b_tel,
        scope_b.clone(),
        "archive",
        b"req-b-audit-2",
        append_audit_b_2,
    )
    .unwrap();
    assert_eq!(tel_b_resp_2.outcome, "host-accepted");

    let observation_b = OperationsObservation::Metric(MetricObservation {
        operation: ServiceOperation::Archive,
        phase: MetricPhase::Storage,
        result: OperationOutcome::HostAccepted,
        deployment: Deployment::Active,
        severity: AlertSeverity::None,
        value: MetricValue::DurationMs(12),
        time_ms: 120,
    });
    let encoded_obs_b = encode_observation(&observation_b).unwrap();
    let emit_obs_b = telemetry_request(ACTION_EMIT_OBSERVATION, |out| {
        pqvcs_hosted_service::daemon_telemetry::encode_bytes_field(out, &encoded_obs_b);
    });
    let tel_b_obs_resp = exchange_scoped(
        &client_b_tel,
        scope_b.clone(),
        "status",
        b"req-b-obs-1",
        emit_obs_b,
    )
    .unwrap();
    assert_eq!(tel_b_obs_resp.outcome, "host-accepted");

    // Tenant-scoped status isolation: tenant-a on empty Scope A must observe zero counts and zero spool bytes.
    let status_req = telemetry_request(ACTION_READ_STATUS, |_out| {});
    let status_a = exchange_scoped(
        &client_a_tel,
        scope_a.clone(),
        "status",
        b"a-status-1",
        status_req.clone(),
    )
    .unwrap();
    assert_eq!(status_a.outcome, "host-accepted");
    {
        let mut reader = pqvcs_server_foundation::rec_codec::Reader::new(&status_a.result);
        reader.tag(TELEMETRY_RESPONSE_TAG).unwrap();
        assert_eq!(reader.u64().unwrap(), ACTION_READ_STATUS);
        assert_eq!(
            reader.u64().unwrap(),
            0,
            "tenant-a must not see shared spool bytes"
        );
        assert_eq!(
            reader.u64().unwrap(),
            0,
            "tenant-a must not see tenant-b scope count"
        );
        assert_eq!(
            reader.u64().unwrap(),
            0,
            "tenant-a must not see tenant-b audit events"
        );
        let _digest = reader.k().unwrap();
        assert_eq!(reader.pos(), status_a.result.len());
    }

    // Tenant B on Scope B observes only its own scope and 2 audit events, with zero shared spool bytes.
    let status_b =
        exchange_scoped(&client_b_tel, scope_b, "status", b"b-status-1", status_req).unwrap();
    assert_eq!(status_b.outcome, "host-accepted");
    {
        let mut reader = pqvcs_server_foundation::rec_codec::Reader::new(&status_b.result);
        reader.tag(TELEMETRY_RESPONSE_TAG).unwrap();
        assert_eq!(reader.u64().unwrap(), ACTION_READ_STATUS);
        assert_eq!(
            reader.u64().unwrap(),
            0,
            "client status must not expose shared spool bytes"
        );
        assert_eq!(reader.u64().unwrap(), 1);
        assert_eq!(reader.u64().unwrap(), 2);
        let _digest = reader.k().unwrap();
        assert_eq!(reader.pos(), status_b.result.len());
    }

    // Cross-scope audit append: tenant-a authenticates with Scope A, sends digest_b in payload.
    let err_aud = exchange_scoped(
        &client_a_tel,
        scope_a.clone(),
        "archive",
        b"req-a-audit-b",
        append_audit_b,
    )
    .unwrap_err();
    assert_eq!(err_aud, TransportError::ScopeDenied);
    assert_eq!(err_aud.code(), "ERR_NET_SCOPE");

    // Cross-scope audit checkpoint: tenant-a authenticates with Scope A, sends digest_b in payload.
    let checkpoint_b = telemetry_request(ACTION_CHECKPOINT_AUDIT, |out| {
        pqvcs_hosted_service::daemon_telemetry::encode_key_field(out, &digest_b);
        pqvcs_hosted_service::daemon_telemetry::encode_u64_field(out, 100);
    });
    let err_cp = exchange_scoped(
        &client_a_tel,
        scope_a,
        "archive",
        b"req-a-checkpoint-b",
        checkpoint_b,
    )
    .unwrap_err();
    assert_eq!(err_cp, TransportError::ScopeDenied);
    assert_eq!(err_cp.code(), "ERR_NET_SCOPE");

    tel_cancel.cancel();
    let _ = fs::remove_dir_all(tel_root);
}
