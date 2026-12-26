//! Self-hosted single-tenant appliance bootstrap, policy publication, witness
//! recording, and offline-verifiable evidence export workflows.

mod bootstrap;
mod ops;

pub use bootstrap::bootstrap_appliance;
pub use ops::{export_evidence, publish_policy, record_witness};

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _};
use pqvcs_hosted_net::tls::cert_digest;
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile, PublicKey};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::PublicKeyFile;
use pqvcs_server_ops::hosted_terms::G1Signature;
use pqvcs_wire::hosted_enrollment::HostedScope as CoreScope;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
    PKCS_ECDSA_P256_SHA256,
};

use crate::admission::g1_signature_message;
use crate::daemon_config::DAEMON_CONFIG_SCHEMA;

pub(super) const DEFAULT_TRUSTED_TIME_LO_MS: u64 = 1_750_000_000_000;
pub(super) const DEFAULT_TRUSTED_TIME_HI_MS: u64 = 1_750_000_005_000;
pub(super) const DEFAULT_TERMS_START_MS: u64 = 1_700_000_000_000;
pub(super) const DEFAULT_TERMS_END_MS: u64 = 2_200_000_000_000;
pub(super) const DEFAULT_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub(super) const DEFAULT_CANCEL_EXPORT_MS: u64 = 7 * 24 * 60 * 60 * 1000;
pub(super) const DEFAULT_PURGE_LAG_MS: u64 = 60 * 60 * 1000;
pub(super) const DEFAULT_BACKUP_DEADLINE_MS: u64 = 24 * 60 * 60 * 1000;
pub(super) const DEFAULT_NOTIFY_MS: u64 = 4 * 60 * 60 * 1000;
pub(super) const DEFAULT_ESCALATE_MS: u64 = 24 * 60 * 60 * 1000;

/// Options for [`bootstrap_appliance`].
#[derive(Debug, Clone)]
pub struct BootstrapOptions {
    /// Directory where all appliance configuration, TLS material, keys, and bundles are written.
    pub output_dir: PathBuf,
    /// Optional PostgreSQL connection URL. When present and `!skip_db`, installs the hosted schema.
    pub postgres_url: Option<String>,
    /// Skip PostgreSQL schema installation (useful when generating config offline before DB start).
    pub skip_db: bool,
    /// Environment variable name read by `pqvcs-m8-production-service` for the PostgreSQL URL.
    pub postgres_connection_env: String,
    /// Socket address bound by `pqvcs-m8-production-service`.
    pub service_bind: SocketAddr,
    /// Host:port endpoint embedded in the signed enrollment bundle for `ord` clients.
    pub service_endpoint: String,
    /// DNS/TLS identity of `pqvcs-m8-production-service`.
    pub service_identity: String,
    /// Socket address bound by `witness_operator` instance 1.
    pub witness1_bind: SocketAddr,
    /// Socket address bound by `witness_operator` instance 2.
    pub witness2_bind: SocketAddr,
    /// Socket address bound by `backup_custody`.
    pub backup_bind: SocketAddr,
    /// Socket address bound by `telemetry_server`.
    pub telemetry_bind: SocketAddr,
    /// Optional 16-byte team ID (random if `None`).
    pub team_id: Option<[u8; 16]>,
    /// Optional 16-byte repository ID (random if `None`).
    pub repository_id: Option<[u8; 16]>,
    /// Optional 16-byte authority journal ID (random if `None`).
    pub authority_journal_id: Option<[u8; 16]>,
    /// Optional 16-byte target log ID (random if `None`).
    pub target_log_id: Option<[u8; 16]>,
    /// Target ref (default `refs/heads/main`).
    pub target: String,
    /// Client peer TLS/framed identity.
    pub client_identity: String,
    /// Operator peer TLS/framed identity.
    pub operator_identity: String,
    /// Repository format version (default `1`).
    pub repository_format: u64,
    /// Repository object hash algorithm name (default `"sha384"`).
    pub repository_hash_algorithm: String,
    /// Repository signature profile identifier (default `"default"`).
    pub repository_signature_profile: String,
}

impl Default for BootstrapOptions {
    fn default() -> Self {
        Self {
            output_dir: PathBuf::from("./appliance-state"),
            postgres_url: None,
            skip_db: false,
            postgres_connection_env: "PQVCS_POSTGRES_URL".to_owned(),
            service_bind: SocketAddr::from(([0, 0, 0, 0], 8443)),
            service_endpoint: "127.0.0.1:8443".to_owned(),
            service_identity: "appliance.ordinality.local".to_owned(),
            witness1_bind: SocketAddr::from(([0, 0, 0, 0], 8444)),
            witness2_bind: SocketAddr::from(([0, 0, 0, 0], 8445)),
            backup_bind: SocketAddr::from(([0, 0, 0, 0], 8446)),
            telemetry_bind: SocketAddr::from(([0, 0, 0, 0], 8447)),
            team_id: None,
            repository_id: None,
            authority_journal_id: None,
            target_log_id: None,
            target: "refs/heads/main".to_owned(),
            client_identity: "cli-client.ordinality.local".to_owned(),
            operator_identity: "appliance-operator.ordinality.local".to_owned(),
            repository_format: 1,
            repository_hash_algorithm: "sha384".to_owned(),
            repository_signature_profile: "pqvcs-profile-default-v1".to_owned(),
        }
    }
}

/// Artifacts produced by [`bootstrap_appliance`].
#[derive(Debug, Clone)]
pub struct BootstrapOutput {
    /// Root output directory.
    pub output_dir: PathBuf,
    /// Path to `service-config.json`.
    pub service_config: PathBuf,
    /// Path to `daemons/witness-1.conf`.
    pub witness1_config: PathBuf,
    /// Path to `daemons/witness-2.conf`.
    pub witness2_config: PathBuf,
    /// Path to `daemons/backup.conf`.
    pub backup_config: PathBuf,
    /// Path to `daemons/telemetry.conf`.
    pub telemetry_config: PathBuf,
    /// Path to the signed enrollment bundle (`enrollment-bundle.txt`).
    pub enrollment_bundle: PathBuf,
    /// Path to the trusted publisher public key (`keys/publisher.pub`).
    pub publisher_public_key: PathBuf,
    /// Path to the publisher secret key (`keys/publisher.key`).
    pub publisher_secret_key: PathBuf,
    /// Path to client mTLS credentials (`client-credentials.conf`).
    pub client_credentials: PathBuf,
    /// Path to operator mTLS credentials (`operator-credentials.conf`).
    pub operator_credentials: PathBuf,
    /// Path to the root CA certificate DER (`tls/ca.der`).
    pub ca_cert_der: PathBuf,
    /// Hex-encoded 48-byte enrollment preview digest required for `--approve-digest`.
    pub preview_digest_hex: String,
    /// Provisioned hosted scope.
    pub scope: CoreScope,
    /// Service leaf certificate SHA-384 digest.
    pub service_leaf_digest: [u8; 48],
    /// Witness-1 leaf certificate SHA-384 digest.
    pub witness1_leaf_digest: [u8; 48],
    /// Witness-2 leaf certificate SHA-384 digest.
    pub witness2_leaf_digest: [u8; 48],
    /// Witness-1 operator 16-byte ID.
    pub witness1_operator_id: [u8; 16],
    /// Witness-2 operator 16-byte ID.
    pub witness2_operator_id: [u8; 16],
    /// Witness epoch 0 roster digest.
    pub witness_roster_digest: [u8; 48],
}

struct AwsLcKey {
    key_pair: EcdsaKeyPair,
    public_key: Vec<u8>,
    pkcs8: Vec<u8>,
}

impl AwsLcKey {
    pub(super) fn generate() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let alg = &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
        let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(alg, &rng)
            .map_err(|_| "failed to generate ECDSA P-256 keypair".to_owned())?;
        let key_pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8_doc.as_ref())
            .map_err(|_| "failed to parse generated ECDSA P-256 keypair".to_owned())?;
        let public_key = key_pair.public_key().as_ref().to_vec();
        Ok(Self {
            key_pair,
            public_key,
            pkcs8: pkcs8_doc.as_ref().to_vec(),
        })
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

pub(super) struct ApplianceCa {
    ca_der: Vec<u8>,
    ca_key: AwsLcKey,
    ca_params: CertificateParams,
}

type MintedLeaf = (Vec<u8>, Vec<u8>, [u8; 48]);

impl ApplianceCa {
    pub(super) fn generate(cn: &str) -> Result<Self, String> {
        let ca_key = AwsLcKey::generate()?;
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.serial_number = Some(SerialNumber::from_slice(&[1]));
        params.not_before = rcgen::date_time_ymd(2024, 1, 1);
        params.not_after = rcgen::date_time_ymd(2039, 12, 31);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params
            .self_signed(&ca_key)
            .map_err(|err| format!("failed to self-sign appliance CA: {err}"))?;
        Ok(Self {
            ca_der: cert.der().to_vec(),
            ca_key,
            ca_params: params,
        })
    }

    pub(super) fn mint_leaf(
        &self,
        identity: &str,
        extra_sans: &[&str],
        serial: u8,
        eku: ExtendedKeyUsagePurpose,
    ) -> Result<MintedLeaf, String> {
        let key = AwsLcKey::generate()?;
        let mut sans = vec![identity.to_owned()];
        for extra in extra_sans {
            if !sans.iter().any(|existing| existing == extra) {
                sans.push((*extra).to_owned());
            }
        }
        let mut params = CertificateParams::new(sans)
            .map_err(|err| format!("failed to build leaf cert params for {identity}: {err}"))?;
        params.distinguished_name.push(DnType::CommonName, identity);
        params.serial_number = Some(SerialNumber::from_slice(&[serial]));
        params.not_before = rcgen::date_time_ymd(2024, 1, 1);
        params.not_after = rcgen::date_time_ymd(2039, 12, 31);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![eku];
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let cert = params
            .signed_by(&key, &issuer)
            .map_err(|err| format!("failed to sign leaf cert for {identity}: {err}"))?;
        let der = cert.der().to_vec();
        let digest = cert_digest(&der);
        Ok((der, key.pkcs8, digest))
    }
}

pub(super) fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let rng = SystemRandom::new();
    let mut out = [0u8; N];
    rng.fill(&mut out)
        .map_err(|_| "system CSPRNG failure".to_owned())?;
    if out.iter().all(|b| *b == 0) {
        out[0] = 1;
    }
    Ok(out)
}

pub(super) fn create_dir(path: &Path, private: bool) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|err| format!("mkdir {}: {err}", path.display()))?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("chmod {}: {err}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

pub(super) fn write_file(path: &Path, bytes: &[u8], private: bool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        create_dir(parent, false)?;
    }
    fs::write(path, bytes).map_err(|err| format!("write {}: {err}", path.display()))?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("chmod {}: {err}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

pub(super) fn write_pq_keypair(
    pub_path: &Path,
    sec_path: &Path,
    profile: Profile,
) -> Result<(KeyPair, PublicKey), String> {
    let (pair, secret) =
        KeyPair::generate_exportable(profile).map_err(|err| format!("PQ keygen failed: {err}"))?;
    let pk = pair.public().clone();
    let pub_file = PublicKeyFile { key: pk.clone() };
    let pub_bytes = pub_file
        .encode()
        .map_err(|err| format!("encode public key failed: {err}"))?;
    write_file(pub_path, &pub_bytes, false)?;
    let sec_text = secret
        .to_text()
        .map_err(|err| format!("encode secret key failed: {err}"))?;
    write_file(sec_path, sec_text.as_str().as_bytes(), true)?;
    Ok((pair, pk))
}

pub(super) fn sign_g1(
    role: &str,
    identity: &str,
    pair: &KeyPair,
    terms_digest: [u8; 48],
) -> Result<G1Signature, String> {
    let key_id = *pair.key_id().as_bytes();
    let msg = g1_signature_message(role, &key_id, &terms_digest);
    let sig = pair
        .sign(&msg)
        .map_err(|err| format!("sign {role} approval: {err}"))?;
    Ok(G1Signature {
        signer_identity: identity.as_bytes().to_vec(),
        signer_key_id: key_id,
        signed_terms_digest: terms_digest,
        signature: sig.bytes().to_vec(),
        signature_valid: true,
        human_verified: true,
        independent: true,
        exact_scope: true,
    })
}

pub(super) fn format_scope_colon(scope: &CoreScope) -> Result<String, String> {
    let target = String::from_utf8(scope.target.clone())
        .map_err(|_| "scope target is not valid UTF-8".to_owned())?;
    Ok(format!(
        "{}:{}:{}:{}:{}",
        hex::encode(scope.team_id),
        hex::encode(scope.repository.repository_id),
        hex::encode(scope.authority_journal_id),
        hex::encode(scope.target_log_id),
        target
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_daemon_common(
    daemon_kind: &str,
    bind: SocketAddr,
    tls_identity: &str,
    logical_id: &str,
    admin: &str,
    access: &str,
    failure_domain: &str,
    key_custody: &str,
    storage_dir: &str,
    cert_rel: &str,
    key_rel: &str,
    leaf_digest: &[u8; 48],
    ca_rel: &str,
    operator_identity: &str,
    operator_secret_rel: &str,
    operator_leaf_digest: &[u8; 48],
    scope_colon: &str,
) -> String {
    format!(
        "schema = {DAEMON_CONFIG_SCHEMA}\n\
daemon = {daemon_kind}\n\
deployment_mode = self-hosted-single-tenant\n\
bind = {bind}\n\
tls_identity = {tls_identity}\n\
logical_id = {logical_id}\n\
administration = {admin}\n\
access = {access}\n\
failure_domain = {failure_domain}\n\
key_custody = {key_custody}\n\
storage_dir = {storage_dir}\n\
tls.certificate_chain_der = {cert_rel}\n\
tls.private_key_pkcs8_der = {key_rel}\n\
tls.leaf_digest = {}\n\
tls.trust_root_der = {ca_rel}\n\
challenge_lifetime_ms = 30000\n\
peer.1.identity = {operator_identity}\n\
peer.1.role = operator\n\
peer.1.secret_file = {operator_secret_rel}\n\
peer.1.leaf_digest = {}\n\
peer.1.scope = {scope_colon}\n",
        hex::encode(leaf_digest),
        hex::encode(operator_leaf_digest),
    )
}
