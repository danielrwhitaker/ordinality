//! SCRUM-314 disposable real-service functional acceptance test.
//!
//! This test intentionally uses only synthetic local identities and disposable
//! PostgreSQL state. The request path is the real production service process
//! and mutually authenticated TLS transport; no service component is called
//! directly by the test.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use pqvcs_hosted_net::tls::{cert_digest, PeerPin, TlsClient, TlsIdentityMaterial, TlsTrust};
use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedScope as WireScope, HostedTransport,
    PeerCredential, PeerRole,
};
use pqvcs_hosted_service::admission::{g1_signature_message, tenant_consent_message};
use pqvcs_hosted_service::daemon_config::hex_encode;
use pqvcs_hosted_service::{encode_archive_payload, payload, ExpectedArchiveInventory};
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::{
    HostedPolicyRelease, PublicKeyFile, SignedRecord, StoredRecord,
};
use pqvcs_server_hosted::hosted_archive::ProofSetInput;
use pqvcs_server_ops::hosted_operations::{AuditAction, AuditEvent, AuditOutcome};
use pqvcs_server_ops::hosted_terms::{
    ExternalApprovalV1, ExternalTermsV1, G1Signature, G2Disposition, RolloutAuthority,
    TenantConsent,
};
use pqvcs_server_proofs::change_proof::{canonical_policy_digest, sha384};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
    PKCS_ECDSA_P256_SHA256,
};
use serde_json::json;

const SERVICE_IDENTITY: &str = "svc-hosted-01.m8.local";
const CLIENT_IDENTITY: &str = "acceptance-client.m8.local";
const TENANT: [u8; 16] = [0xaa; 16];
const BUILD: [u8; 48] = [0xbb; 48];
const TEAM: [u8; 16] = [0x11; 16];
const REPOSITORY: [u8; 16] = [0x22; 16];
const AUTHORITY: [u8; 16] = [0x33; 16];
const TARGET_LOG: [u8; 16] = [0x44; 16];
const TEAM_2: [u8; 16] = [0x51; 16];
const REPOSITORY_2: [u8; 16] = [0x52; 16];
const AUTHORITY_2: [u8; 16] = [0x53; 16];
const TARGET_LOG_2: [u8; 16] = [0x54; 16];
const TARGET: &str = "refs/heads/main";
const VALID_BEFORE: (i32, u8, u8) = (2020, 1, 1);
const VALID_AFTER: (i32, u8, u8) = (2040, 1, 1);

fn sha384_text(bytes: &[u8]) -> String {
    format!("sha384:{}", hex_encode(&sha384(bytes)))
}

struct AwsLcKey {
    key_pair: EcdsaKeyPair,
    public_key: Vec<u8>,
    pkcs8: Vec<u8>,
}
impl AwsLcKey {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let algorithm = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).unwrap();
        let key_pair = EcdsaKeyPair::from_pkcs8(algorithm, pkcs8.as_ref()).unwrap();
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
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.key_pair
            .sign(&SystemRandom::new(), message)
            .map(|signature| signature.as_ref().to_vec())
            .map_err(|_| rcgen::Error::RingUnspecified)
    }
}

struct CaFixture {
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
fn make_ca() -> CaFixture {
    let ca_key = AwsLcKey::generate();
    let mut ca_params = params("m8-functional-acceptance-ca", 1);
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let cert = ca_params.self_signed(&ca_key).unwrap();
    CaFixture {
        ca_der: cert.der().to_vec(),
        ca_key,
        ca_params,
    }
}
impl CaFixture {
    fn mint(
        &self,
        identity: &str,
        serial: u8,
        eku: ExtendedKeyUsagePurpose,
    ) -> (Vec<u8>, Vec<u8>, [u8; 48]) {
        let key = AwsLcKey::generate();
        let mut leaf = CertificateParams::new(vec![identity.to_owned()]).unwrap();
        leaf.distinguished_name.push(DnType::CommonName, identity);
        leaf.serial_number = Some(SerialNumber::from_slice(&[serial]));
        leaf.not_before = rcgen::date_time_ymd(VALID_BEFORE.0, VALID_BEFORE.1, VALID_BEFORE.2);
        leaf.not_after = rcgen::date_time_ymd(VALID_AFTER.0, VALID_AFTER.1, VALID_AFTER.2);
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![eku];
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let cert = leaf.signed_by(&key, &issuer).unwrap();
        let der = cert.der().to_vec();
        let digest = cert_digest(&der);
        (der, key.pkcs8, digest)
    }
}

fn wire_scope() -> WireScope {
    WireScope::new(TEAM, REPOSITORY, AUTHORITY, TARGET_LOG, TARGET).unwrap()
}
fn wire_scope_team2() -> WireScope {
    WireScope::new(TEAM_2, REPOSITORY_2, AUTHORITY_2, TARGET_LOG_2, TARGET).unwrap()
}
fn store_scope_key(scope: &HostedScope) -> [u8; 48] {
    let mut preimage = b"pqvcs/hosted-store/scope/v1\0".to_vec();
    preimage.extend_from_slice(&scope.encode_vec().unwrap());
    sha384(&preimage)
}

fn core_scope() -> HostedScope {
    HostedScope::new(
        TEAM,
        HostedRepositoryIdentity::new(
            REPOSITORY,
            1,
            b"sha384".to_vec(),
            b"pqvcs-profile-strict-v1".to_vec(),
        )
        .unwrap(),
        AUTHORITY,
        TARGET_LOG,
        TARGET.as_bytes().to_vec(),
    )
    .unwrap()
}
fn core_scope_team2() -> HostedScope {
    HostedScope::new(
        TEAM_2,
        HostedRepositoryIdentity::new(
            REPOSITORY_2,
            1,
            b"sha384".to_vec(),
            b"pqvcs-profile-strict-v1".to_vec(),
        )
        .unwrap(),
        AUTHORITY_2,
        TARGET_LOG_2,
        TARGET.as_bytes().to_vec(),
    )
    .unwrap()
}
fn foreign_core_scope() -> HostedScope {
    HostedScope::new(
        TEAM,
        HostedRepositoryIdentity::new(
            [0x99; 16],
            1,
            b"sha384".to_vec(),
            b"pqvcs-profile-strict-v1".to_vec(),
        )
        .unwrap(),
        AUTHORITY,
        TARGET_LOG,
        TARGET.as_bytes().to_vec(),
    )
    .unwrap()
}

fn signed_g1(terms_digest: [u8; 48], role: &str, identity: &[u8], key: &KeyPair) -> G1Signature {
    let signer_key_id = *key.key_id().as_bytes();
    let message = g1_signature_message(role, &signer_key_id, &terms_digest);
    G1Signature {
        signer_identity: identity.to_vec(),
        signer_key_id,
        signed_terms_digest: terms_digest,
        signature: key.sign(&message).unwrap().bytes().to_vec(),
        signature_valid: true,
        human_verified: true,
        independent: true,
        exact_scope: true,
    }
}
fn write_terms_files(root: &Path) {
    write_terms_files_for_scope(root, core_scope(), "");
}

fn write_terms_files_for_scope(root: &Path, scope: HostedScope, prefix: &str) {
    let terms = ExternalTermsV1 {
        tenant_id: TENANT,
        environment: b"production".to_vec(),
        cohort: b"fixture-cohort".to_vec(),
        scope,
        revision: 1,
        predecessor_digest: [0; 48],
        effective_start_ms: 10,
        effective_end_ms: 10_000,
        allowed_data_classes: BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::PolicyReleases,
            EvidenceClass::RefusalReports,
            EvidenceClass::ReviewEvents,
        ]),
        excluded_data_classes: BTreeSet::new(),
        locations: vec![b"local-fixture".to_vec()],
        custodians: vec![b"custody-a".to_vec(), b"custody-b".to_vec()],
        key_policy: b"separate scoped keys".to_vec(),
        backup_policy: b"independent backup custody".to_vec(),
        operator_independence: b"verified failure domains".to_vec(),
        limits: b"bounded".to_vec(),
        abuse_rules: b"stop on abuse".to_vec(),
        retention_ms: 100,
        cancellation_export_ms: 50,
        purge_lag_ms: 10,
        backup_deadline_ms: 20,
        permitted_residual_markers: vec![b"deletion-marker".to_vec()],
        recovery_targets: vec![b"rpo-zero".to_vec()],
        incident_owner: b"owner".to_vec(),
        incident_contact: b"contact".to_vec(),
        notification_deadline_ms: 10,
        escalation_deadline_ms: 20,
        legal_review: b"review".to_vec(),
        permitted_claims: b"claims".to_vec(),
        continue_criteria: b"continue".to_vec(),
        revise_criteria: b"revise".to_vec(),
        stop_criteria: b"stop".to_vec(),
    };
    let digest = terms.digest().unwrap();
    let founder_key = KeyPair::generate(Profile::Strict).unwrap();
    let operations_key = KeyPair::generate(Profile::Strict).unwrap();
    let legal_key = KeyPair::generate(Profile::Strict).unwrap();
    let consent_key = KeyPair::generate(Profile::Strict).unwrap();
    for (name, key) in [
        ("founder.pub", &founder_key),
        ("operations.pub", &operations_key),
        ("legal.pub", &legal_key),
        ("tenant-consent.pub", &consent_key),
    ] {
        let encoded = PublicKeyFile {
            key: key.public().clone(),
        }
        .encode()
        .unwrap();
        write_file(&root.join(format!("{prefix}{name}")), &encoded, false);
    }
    let mut tenant_consent = TenantConsent {
        tenant_id: TENANT,
        revision: 1,
        accepted_at_ms: 11,
        accepted_terms_digest: digest,
        accepted: true,
        signature_valid: true,
        exact_scope: true,
        signature: Vec::new(),
    };
    let consent_message = tenant_consent_message(&tenant_consent, &digest);
    tenant_consent.signature = consent_key.sign(&consent_message).unwrap().bytes().to_vec();
    let approval = ExternalApprovalV1 {
        tenant_id: TENANT,
        revision: 1,
        terms_digest: digest,
        founder: signed_g1(digest, "founder", b"founder-a", &founder_key),
        operations: signed_g1(digest, "operations", b"operations-b", &operations_key),
        legal: signed_g1(digest, "legal", b"legal-c", &legal_key),
        tenant_consent,
        g2: G2Disposition::Continue,
        rollout: RolloutAuthority {
            cohort: b"fixture-cohort".to_vec(),
            terms_digest: digest,
            build_digest: BUILD,
            authorized: true,
            exact_scope: true,
        },
        issued_at_ms: 10,
        expires_at_ms: 10_000,
        revoked_at_ms: None,
    };
    fs::write(
        root.join(format!("{prefix}terms.bin")),
        terms.encode_vec().unwrap(),
    )
    .unwrap();
    fs::write(
        root.join(format!("{prefix}approval.bin")),
        approval.encode_vec().unwrap(),
    )
    .unwrap();
}

fn lifecycle_enrollment_preview(scope: &HostedScope, policy_key: &KeyPair) -> Vec<u8> {
    EnrollmentPreview::new(
        scope.clone(),
        *policy_key.key_id().as_bytes(),
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::PolicyPublisher,
            HostedGrant::EvidenceWriter,
            HostedGrant::EvidenceReader,
            HostedGrant::Exporter,
            HostedGrant::Reviewer,
            HostedGrant::RetentionAdministrator,
            HostedGrant::AuditReader,
        ]),
        TransferChoices::none()
            .with(TransferKind::EvidenceRetention)
            .with(TransferKind::PolicyDistribution)
            .with(TransferKind::ReviewSharing),
        BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::PolicyReleases,
            EvidenceClass::RefusalReports,
            EvidenceClass::ReviewEvents,
        ]),
        RetentionTerms {
            retention_ms: 100,
            cancellation_export_ms: 50,
        },
        [8; 48],
    )
    .unwrap()
    .encode_vec()
    .unwrap()
}

fn enrollment_preview(scope: &HostedScope, policy_key: &KeyPair) -> Vec<u8> {
    EnrollmentPreview::new(
        scope.clone(),
        *policy_key.key_id().as_bytes(),
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::PolicyPublisher,
            HostedGrant::Reviewer,
        ]),
        TransferChoices::none()
            .with(TransferKind::EvidenceRetention)
            .with(TransferKind::PolicyDistribution)
            .with(TransferKind::ReviewSharing),
        BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::PolicyReleases,
            EvidenceClass::RefusalReports,
            EvidenceClass::ReviewEvents,
        ]),
        RetentionTerms {
            retention_ms: 100,
            cancellation_export_ms: 50,
        },
        [8; 48],
    )
    .unwrap()
    .encode_vec()
    .unwrap()
}

fn signed_policy_release(
    policy_key: &KeyPair,
    scope: &HostedScope,
    epoch: u64,
    label: &str,
    predecessor: Option<[u8; 48]>,
) -> (Vec<u8>, Vec<u8>, [u8; 48]) {
    let policy_bytes = format!("m8-acceptance-policy-{label}-epoch-{epoch}").into_bytes();
    let digest = canonical_policy_digest(&policy_bytes);
    let record = HostedPolicyRelease {
        team_id: scope.team_id.to_vec(),
        repository: scope.repository.repository_id.to_vec(),
        branch_or_target: scope.target.clone(),
        policy_id: vec![8; 48],
        epoch,
        version: epoch,
        policy_digest: digest.to_vec(),
        predecessor_policy_digest: predecessor.map_or_else(Vec::new, |x| x.to_vec()),
        policy_bytes,
    };
    let signed = SignedRecord::sign(&record, policy_key, Profile::Strict).unwrap();
    let release_bytes = StoredRecord::from_signed(&signed).encode().unwrap();
    let key_file = PublicKeyFile {
        key: policy_key.public().clone(),
    }
    .encode()
    .unwrap();
    (key_file, release_bytes, digest)
}

fn write_file(path: &Path, bytes: &[u8], private: bool) {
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

fn container_runtime() -> String {
    std::env::var("ORD_M8_ACCEPTANCE_CONTAINER_RUNTIME").unwrap_or_else(|_| "podman".to_owned())
}

fn state_digest(container: &str) -> String {
    state_digest_in_db(container, "m8accept")
}

fn state_digest_in_db(container: &str, db: &str) -> String {
    let runtime = container_runtime();
    let sql = "SELECT COALESCE(string_agg(encode(subject,'hex')||':'||encode(revision,'hex')||':'||encode(fence,'hex')||':'||md5(encode(state,'hex')), ',' ORDER BY encode(subject,'hex')), '') FROM pqvcs_hosted_store.state";
    let output = Command::new(&runtime)
        .args([
            "exec", container, "psql", "-U", "m8accept", "-d", db, "-Atc", sql,
        ])
        .output()
        .expect("container exec state digest");
    assert!(
        output.status.success(),
        "state digest failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn sql_scalar(container: &str, sql: &str) -> String {
    sql_scalar_in_db(container, "m8accept", sql)
}

fn sql_scalar_in_db(container: &str, db: &str, sql: &str) -> String {
    let runtime = container_runtime();
    let output = Command::new(&runtime)
        .args([
            "exec", container, "psql", "-U", "m8accept", "-d", db, "-Atc", sql,
        ])
        .output()
        .expect("container exec sql scalar");
    assert!(
        output.status.success(),
        "sql scalar failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn create_disposable_database(container: &str, db: &str) {
    let runtime = container_runtime();
    let drop_sql = format!("DROP DATABASE IF EXISTS {db};");
    let drop_out = Command::new(&runtime)
        .args([
            "exec", container, "psql", "-U", "m8accept", "-d", "postgres", "-Atc", &drop_sql,
        ])
        .output()
        .expect("drop disposable database");
    assert!(
        drop_out.status.success(),
        "drop database {db} failed: {}",
        String::from_utf8_lossy(&drop_out.stderr)
    );
    let create_sql = format!("CREATE DATABASE {db} OWNER m8accept;");
    let create_out = Command::new(&runtime)
        .args([
            "exec",
            container,
            "psql",
            "-U",
            "m8accept",
            "-d",
            "postgres",
            "-Atc",
            &create_sql,
        ])
        .output()
        .expect("create disposable database");
    assert!(
        create_out.status.success(),
        "create database {db} failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
}

fn dsn_for_database(base_dsn: &str, db: &str) -> String {
    assert!(
        base_dsn.contains("dbname=m8accept"),
        "expected base DSN to contain dbname=m8accept"
    );
    base_dsn.replacen("dbname=m8accept", &format!("dbname={db}"), 1)
}

fn control_plane_audit_count_in_db(container: &str, db: &str) -> u64 {
    sql_scalar_in_db(
        container,
        db,
        "SELECT count(*) FROM pqvcs_hosted_store.audit WHERE subject=convert_to('hosted-control-plane','UTF8')",
    )
    .parse()
    .unwrap()
}

fn operations_audit_count_in_db(container: &str, db: &str) -> u64 {
    sql_scalar_in_db(
        container,
        db,
        "SELECT count(*) FROM pqvcs_hosted_store.audit WHERE subject=convert_to('hosted-service-operations-audit','UTF8')",
    )
    .parse()
    .unwrap()
}

fn lifecycle_audit_count_in_db(container: &str, db: &str) -> u64 {
    sql_scalar_in_db(
        container,
        db,
        "SELECT count(*) FROM pqvcs_hosted_store.audit WHERE subject=convert_to('archive-service','UTF8')",
    )
    .parse()
    .unwrap()
}

fn total_audit_count_in_db(container: &str, db: &str) -> u64 {
    sql_scalar_in_db(
        container,
        db,
        "SELECT count(*) FROM pqvcs_hosted_store.audit",
    )
    .parse()
    .unwrap()
}

fn recovery_journal_head_sequence_in_db(container: &str, db: &str) -> u64 {
    sql_scalar_in_db(
        container,
        db,
        "SELECT COALESCE(max(sequence), 0) FROM pqvcs_hosted_store.recovery_journal",
    )
    .parse()
    .unwrap()
}

fn mutation_gate_revision_in_db(container: &str, db: &str) -> u64 {
    let out = sql_scalar_in_db(
        container,
        db,
        "SELECT COALESCE(encode(revision,'hex'), '') FROM pqvcs_hosted_store.state WHERE subject=convert_to('hosted-mutation-custody-gate','UTF8')",
    );
    if out.is_empty() {
        0
    } else {
        u64::from_str_radix(&out, 16).unwrap()
    }
}

fn take<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> &'a [u8] {
    let end = pos.checked_add(len).expect("slice end");
    let out = bytes.get(*pos..end).expect("canonical slice");
    *pos = end;
    out
}
fn read_u32(bytes: &[u8], pos: &mut usize) -> u32 {
    u32::from_be_bytes(take(bytes, pos, 4).try_into().unwrap())
}
fn read_u64(bytes: &[u8], pos: &mut usize) -> u64 {
    u64::from_be_bytes(take(bytes, pos, 8).try_into().unwrap())
}
fn read_bytes(bytes: &[u8], pos: &mut usize) -> Vec<u8> {
    let len = read_u32(bytes, pos) as usize;
    take(bytes, pos, len).to_vec()
}

#[derive(Debug, PartialEq, Eq)]
struct ControlEvent {
    kind: u64,
    actor: String,
    request_id: Vec<u8>,
    payload: Vec<u8>,
    outcome: String,
    result: Vec<u8>,
}

fn parse_control_event(event: &[u8]) -> ControlEvent {
    let mut event_pos = 0;
    let kind = read_u64(event, &mut event_pos);
    let actor = String::from_utf8(read_bytes(event, &mut event_pos)).unwrap();
    let request_id = read_bytes(event, &mut event_pos);
    let payload = read_bytes(event, &mut event_pos);
    let outcome = String::from_utf8(read_bytes(event, &mut event_pos)).unwrap();
    let result = read_bytes(event, &mut event_pos);
    if event_pos < event.len() {
        let _evaluation_time_ms = read_u64(event, &mut event_pos);
    }
    assert_eq!(event_pos, event.len(), "canonical event length");
    ControlEvent {
        kind,
        actor,
        request_id,
        payload,
        outcome,
        result,
    }
}

fn parse_journal_head(state: &[u8]) -> (u64, [u8; 48]) {
    const JOURNAL_HEAD_TAG: &[u8] = b"pqvcs/hosted-control-plane/v2\0";
    assert!(
        state.starts_with(JOURNAL_HEAD_TAG),
        "control-plane journal head tag"
    );
    let mut pos = JOURNAL_HEAD_TAG.len();
    let count = read_u64(state, &mut pos);
    let chain_hash: [u8; 48] = take(state, &mut pos, 48).try_into().unwrap();
    assert_eq!(pos, state.len(), "fixed-size journal head length");
    (count, chain_hash)
}

fn next_journal_chain_hash(prev: &[u8; 48], event_bytes: &[u8]) -> [u8; 48] {
    const JOURNAL_CHAIN_TAG: &[u8] = b"pqvcs/hosted-control-plane-journal-chain/v1\0";
    let mut preimage = Vec::with_capacity(JOURNAL_CHAIN_TAG.len() + 48 + 8 + event_bytes.len());
    preimage.extend_from_slice(JOURNAL_CHAIN_TAG);
    preimage.extend_from_slice(prev);
    preimage.extend_from_slice(&(event_bytes.len() as u64).to_be_bytes());
    preimage.extend_from_slice(event_bytes);
    sha384(&preimage)
}

fn control_plane_journal_rows(container: &str) -> Vec<(u64, Vec<u8>)> {
    let sql = "SELECT COALESCE(string_agg(encode(sequence,'hex')||':'||encode(payload,'hex'), ',' ORDER BY sequence ASC), '') FROM pqvcs_hosted_store.journal WHERE subject=convert_to('hosted-control-plane','UTF8')";
    let out = sql_scalar(container, sql);
    if out.is_empty() {
        return Vec::new();
    }
    out.split(',')
        .map(|row| {
            let mut parts = row.splitn(2, ':');
            let sequence = u64::from_str_radix(parts.next().unwrap(), 16).unwrap();
            let payload = hex::decode(parts.next().unwrap()).unwrap();
            (sequence, payload)
        })
        .collect()
}

fn parse_stored_result(bytes: &[u8]) -> (String, Vec<u8>) {
    let mut pos = 0;
    let outcome = String::from_utf8(read_bytes(bytes, &mut pos)).unwrap();
    let result = read_bytes(bytes, &mut pos);
    assert_eq!(pos, bytes.len(), "canonical stored result length");
    (outcome, result)
}

#[derive(Debug, PartialEq, Eq)]
struct AcceptedEvidence {
    revision: u64,
    fence: u64,
    state_sha384: String,
    events: Vec<ControlEvent>,
    transaction_revision: u64,
    transaction_fence: u64,
    transaction_audit_rows: u64,
}

fn control_plane_state(container: &str) -> Option<(u64, u64, Vec<u8>)> {
    let sql = "SELECT encode(revision,'hex')||':'||encode(fence,'hex')||':'||encode(state,'hex') FROM pqvcs_hosted_store.state WHERE subject=convert_to('hosted-control-plane','UTF8')";
    let out = sql_scalar(container, sql);
    if out.is_empty() {
        return None;
    }
    let mut parts = out.splitn(3, ':');
    let revision = u64::from_str_radix(parts.next().unwrap(), 16).unwrap();
    let fence = u64::from_str_radix(parts.next().unwrap(), 16).unwrap();
    let state = hex::decode(parts.next().unwrap()).unwrap();
    Some((revision, fence, state))
}

fn committed_tx_count(container: &str, operation: &str, request_id: &str) -> u64 {
    sql_scalar(
        container,
        &format!(
            "SELECT count(*) FROM pqvcs_hosted_store.tx_intents WHERE operation=convert_to('{operation}','UTF8') AND request_id=convert_to('{request_id}','UTF8') AND status=1"
        ),
    )
    .parse()
    .unwrap()
}

fn control_plane_audit_count(container: &str) -> u64 {
    sql_scalar(
        container,
        "SELECT count(*) FROM pqvcs_hosted_store.audit WHERE subject=convert_to('hosted-control-plane','UTF8')",
    )
    .parse()
    .unwrap()
}

fn operations_audit_count(container: &str) -> u64 {
    sql_scalar(
        container,
        "SELECT count(*) FROM pqvcs_hosted_store.audit WHERE subject=convert_to('hosted-service-operations-audit','UTF8')",
    )
    .parse()
    .unwrap()
}

fn recovery_journal_head_sequence(container: &str) -> u64 {
    sql_scalar(
        container,
        "SELECT COALESCE(max(sequence), 0) FROM pqvcs_hosted_store.recovery_journal",
    )
    .parse()
    .unwrap()
}

fn control_plane_audit_payloads(container: &str) -> Vec<Vec<u8>> {
    let out = sql_scalar(
        container,
        "SELECT COALESCE(string_agg(encode(payload,'hex'), ',' ORDER BY audit_id ASC), '') FROM pqvcs_hosted_store.audit WHERE subject=convert_to('hosted-control-plane','UTF8')",
    );
    if out.is_empty() {
        return Vec::new();
    }
    out.split(',')
        .map(|entry| hex::decode(entry).expect("hex audit payload"))
        .collect()
}

fn verify_canonical_control_plane_audit_chain(
    container: &str,
    expected_actions: &[AuditAction],
    allowed_scope_digests: &[[u8; 48]],
) -> Vec<AuditEvent> {
    let payloads = control_plane_audit_payloads(container);
    assert_eq!(
        payloads.len(),
        expected_actions.len(),
        "control-plane audit row count matches mutations"
    );
    assert_eq!(
        operations_audit_count(container),
        0,
        "no duplicate outer hosted-service-operations-audit rows for control-plane mutations"
    );
    let subject_digest = sha384(b"hosted-control-plane");
    let mut prior = [0u8; 48];
    let mut prev_time_ms = 0u64;
    let mut observed_scope: Option<[u8; 48]> = None;
    let mut observed_actor: Option<[u8; 16]> = None;
    let mut decoded = Vec::with_capacity(payloads.len());
    for (idx, raw) in payloads.iter().enumerate() {
        let event = AuditEvent::decode(raw).unwrap_or_else(|err| {
            panic!(
                "control-plane audit row {} must decode as canonical AuditEvent: {err:?}",
                idx + 1
            )
        });
        let fact = event.fact();
        assert_eq!(
            fact.action,
            expected_actions[idx],
            "audit action mismatch at row {}",
            idx + 1
        );
        assert_eq!(
            fact.outcome,
            AuditOutcome::Accepted,
            "audit outcome must be Accepted at row {}",
            idx + 1
        );
        assert_eq!(
            fact.subject_digest,
            subject_digest,
            "audit subject_digest must bind hosted-control-plane at row {}",
            idx + 1
        );
        assert_eq!(
            fact.revision,
            (idx + 1) as u64,
            "audit revision must match monotonic control-plane revision at row {}",
            idx + 1
        );
        assert!(
            fact.time_ms > 0 && fact.time_ms >= prev_time_ms,
            "audit time_ms must be positive and non-decreasing at row {}",
            idx + 1
        );
        prev_time_ms = fact.time_ms;
        assert!(
            allowed_scope_digests.contains(&fact.scope_digest),
            "audit scope_digest must match enrolled scope at row {}",
            idx + 1
        );
        if let Some(scope) = observed_scope {
            assert_eq!(
                fact.scope_digest, scope,
                "audit scope_digest must stay consistent across mutations"
            );
        } else {
            observed_scope = Some(fact.scope_digest);
        }
        assert_ne!(
            fact.actor_alias,
            [0u8; 16],
            "audit actor_alias must be non-zero at row {}",
            idx + 1
        );
        if let Some(actor) = observed_actor {
            assert_eq!(
                fact.actor_alias, actor,
                "audit actor_alias must stay consistent for same client"
            );
        } else {
            observed_actor = Some(fact.actor_alias);
        }
        assert_eq!(
            event.prior_event_digest(),
            &prior,
            "audit hash chain prior_event_digest must link at row {}",
            idx + 1
        );
        prior = *event.digest();
        decoded.push(event);
    }
    decoded
}

fn read_accepted_evidence(
    container: &str,
    operation: &str,
    request_id: &str,
    expected_kind: u64,
    expected_event_count: usize,
    payload: &[u8],
    service_result: &[u8],
) -> AcceptedEvidence {
    let (revision, fence, state) = control_plane_state(container).expect("control-plane state row");
    assert!(
        state.len() < 128,
        "durable control-plane head must stay fixed-size (< 128 bytes), got {}",
        state.len()
    );
    let state_sha384 = hex_encode(&sha384(&state));
    let (head_count, head_chain_hash) = parse_journal_head(&state);
    assert_eq!(
        head_count as usize, expected_event_count,
        "durable control-plane head event count"
    );
    let journal_rows = control_plane_journal_rows(container);
    assert_eq!(
        journal_rows.len(),
        expected_event_count,
        "durable control-plane journal row count"
    );
    let mut chain_hash = [0u8; 48];
    let mut last_sequence = 0u64;
    let mut events = Vec::with_capacity(journal_rows.len());
    for (sequence, raw_event) in &journal_rows {
        assert!(
            *sequence > last_sequence,
            "journal sequence must be strictly increasing"
        );
        last_sequence = *sequence;
        chain_hash = next_journal_chain_hash(&chain_hash, raw_event);
        events.push(parse_control_event(raw_event));
    }
    assert_eq!(
        chain_hash, head_chain_hash,
        "journal head rolling SHA-384 chain hash must match ordered journal rows"
    );
    let event = events
        .iter()
        .find(|ev| ev.request_id == request_id.as_bytes())
        .expect("durable control-plane event for request_id");
    assert_eq!(event.kind, expected_kind, "durable event kind matches");
    assert_eq!(
        event.request_id,
        request_id.as_bytes(),
        "durable request id matches"
    );
    assert_eq!(event.payload, payload, "durable payload matches");
    assert_eq!(event.outcome, "host-accepted", "durable outcome matches");
    assert_eq!(
        event.result, service_result,
        "durable result matches service response"
    );

    let tx_sql = format!(
        "SELECT status||':'||revision||':'||fence||':'||encode(result,'hex')||':'||encode(state_digest,'hex') FROM pqvcs_hosted_store.tx_intents WHERE operation=convert_to('{operation}','UTF8') AND request_id=convert_to('{request_id}','UTF8')"
    );
    let tx = sql_scalar(container, &tx_sql);
    let mut parts = tx.splitn(5, ':');
    assert_eq!(parts.next().unwrap(), "1", "committed transaction status");
    let transaction_revision: u64 = parts.next().unwrap().parse().unwrap();
    let transaction_fence: u64 = parts.next().unwrap().parse().unwrap();
    let stored_result = hex::decode(parts.next().unwrap()).unwrap();
    let transaction_state_digest = parts.next().unwrap().to_owned();
    let (stored_outcome, stored_effect) = parse_stored_result(&stored_result);
    assert_eq!(
        stored_outcome, "host-accepted",
        "transaction outcome matches"
    );
    assert_eq!(
        stored_effect, service_result,
        "transaction result matches service response"
    );
    assert_eq!(
        transaction_revision, revision,
        "transaction revision matches state row"
    );
    assert_eq!(
        transaction_fence, fence,
        "transaction fence matches state row"
    );
    assert_eq!(
        transaction_state_digest, state_sha384,
        "transaction state digest matches durable business state"
    );
    assert_eq!(
        committed_tx_count(container, operation, request_id),
        1,
        "exactly one committed intent for {operation}/{request_id}"
    );
    let transaction_audit_rows = control_plane_audit_count(container);
    assert_eq!(
        transaction_audit_rows, expected_event_count as u64,
        "atomic transaction audit row count matches committed mutations"
    );
    AcceptedEvidence {
        revision,
        fence,
        state_sha384,
        events,
        transaction_revision,
        transaction_fence,
        transaction_audit_rows,
    }
}

struct ServiceProcess {
    child: Child,
    stderr_path: PathBuf,
}
impl ServiceProcess {
    fn start(binary: &Path, config: &Path, root: &Path, dsn: &str, ordinal: u32) -> Self {
        let stderr_path = root.join(format!("service-{ordinal}.stderr.log"));
        let stderr = fs::File::create(&stderr_path).unwrap();
        let child = Command::new(binary)
            .arg("--config")
            .arg(config)
            .env("ORD_M8_ACCEPTANCE_PG_DSN", dsn)
            .stderr(Stdio::from(stderr))
            .stdout(Stdio::null())
            .spawn()
            .expect("start production service");
        Self { child, stderr_path }
    }
    fn wait_ready(&mut self, address: SocketAddr) {
        if let Err(err) = self.try_wait_ready(address) {
            panic!("{err}");
        }
    }
    fn try_wait_ready(&mut self, address: SocketAddr) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Err(format!(
                    "service exited before readiness with {status}; stderr={}",
                    fs::read_to_string(&self.stderr_path).unwrap_or_default()
                ));
            }
            if std::net::TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(format!(
            "service did not become ready; stderr={}",
            fs::read_to_string(&self.stderr_path).unwrap_or_default()
        ))
    }
    fn stop(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            self.child.kill().unwrap();
        }
        let _ = self.child.wait();
    }
}
impl Drop for ServiceProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

fn tls_client(
    address: SocketAddr,
    ca_der: &[u8],
    client_der: &[u8],
    client_key: &[u8],
    client_digest: [u8; 48],
    service_digest: [u8; 48],
    secret: &[u8],
) -> TlsClient {
    let mut pins = BTreeMap::new();
    pins.insert(
        SERVICE_IDENTITY.to_owned(),
        PeerPin {
            role: PeerRole::Client,
            leaf_digests: BTreeSet::from([service_digest]),
        },
    );
    pins.insert(
        CLIENT_IDENTITY.to_owned(),
        PeerPin {
            role: PeerRole::Client,
            leaf_digests: BTreeSet::from([client_digest]),
        },
    );
    TlsClient::new(
        address,
        PeerCredential::client(CLIENT_IDENTITY, secret.to_vec()),
        &TlsIdentityMaterial::from_der(vec![client_der.to_vec()], client_key.to_vec()),
        TlsTrust {
            root_certs_der: vec![ca_der.to_vec()],
            pins,
            revoked_leaf_digests: BTreeSet::new(),
        },
        SERVICE_IDENTITY,
    )
    .unwrap()
}

fn exchange(
    client: &TlsClient,
    request: HostedRequest,
) -> Result<pqvcs_hosted_net::HostedResponse, pqvcs_hosted_net::TransportError> {
    client.exchange(
        request,
        Deadline::after(Duration::from_secs(5)),
        &CancellationToken::new(),
    )
}

#[test]
#[ignore = "requires disposable PostgreSQL acceptance harness (scripts/m8-functional-acceptance.py)"]
fn real_service_enrollment_acceptance_and_denial_are_durable() {
    let service_bin =
        PathBuf::from(std::env::var("ORD_M8_ACCEPTANCE_SERVICE_BIN").expect("service binary env"));
    let container =
        std::env::var("ORD_M8_ACCEPTANCE_PG_CONTAINER").expect("postgres container env");
    let dsn = std::env::var("ORD_M8_ACCEPTANCE_PG_DSN").expect("postgres dsn env");
    let root =
        PathBuf::from(std::env::var("ORD_M8_ACCEPTANCE_LAB_DIR").expect("acceptance lab dir env"));
    fs::create_dir_all(&root).unwrap();

    let ca = make_ca();
    let (service_der, service_key, service_digest) =
        ca.mint(SERVICE_IDENTITY, 2, ExtendedKeyUsagePurpose::ServerAuth);
    let (client_der, client_key, client_digest) =
        ca.mint(CLIENT_IDENTITY, 3, ExtendedKeyUsagePurpose::ClientAuth);
    write_file(&root.join("ca.der"), &ca.ca_der, false);
    write_file(&root.join("service.der"), &service_der, false);
    write_file(&root.join("service.key.der"), &service_key, true);
    write_file(&root.join("client.der"), &client_der, false);
    write_file(&root.join("client.key.der"), &client_key, true);
    let secret = b"m8-functional-acceptance-secret-32b".to_vec();
    write_file(&root.join("client.secret"), &secret, true);
    write_terms_files(&root);
    write_file(&root.join("backup-receipt.secret"), &[0x91; 32], true);
    write_file(&root.join("backup-floor.secret"), &[0x92; 32], true);
    write_file(&root.join("backup-recovery.key"), &[0x93; 32], true);

    let port = free_port();
    let bind: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let scope_json = json!({
        "teamHex": hex_encode(&TEAM),
        "repositoryHex": hex_encode(&REPOSITORY),
        "authorityJournalHex": hex_encode(&AUTHORITY),
        "targetLogHex": hex_encode(&TARGET_LOG),
        "target": TARGET,
        "repositoryFormat": 1,
        "repositoryHashAlgorithm": "sha384",
        "repositorySignatureProfile": "pqvcs-profile-strict-v1"
    });
    let operators_json = (0u8..6)
        .map(|index| {
            let mut operator = json!({
                "operatorHex": hex_encode(&[0x51 + index; 16]),
                "processIdentity": format!("operator-{index}"),
                "keyCustodyHex": hex_encode(&[0x61 + index; 16]),
                "failureDomainHex": hex_encode(&[0x71 + index; 16]),
                "administrationDomainHex": hex_encode(&[0x91 + index; 16]),
                "accessDomainHex": hex_encode(&[0xa1 + index; 16])
            });
            for name in [
                "operatorHex",
                "administrationDomainHex",
                "accessDomainHex",
                "failureDomainHex",
            ] {
                let value = operator.get(name).unwrap().clone();
                operator
                    .as_object_mut()
                    .unwrap()
                    .insert(format!("operators[{index}].{name}"), value);
            }
            operator
        })
        .collect::<Vec<_>>();
    let recovery_scope_digest = store_scope_key(&core_scope());
    let pg_root = std::env::var("ORD_M8_ACCEPTANCE_PG_ROOT_PEM").expect("postgres root pem env");
    let config = json!({
        "schema": "pqvcs/m8-production-service-config/v1",
        "syntheticOnly": true,
        "externalRoute": "none",
        "bind": bind.to_string(),
        "serviceIdentity": SERVICE_IDENTITY,
        "postgres": {
            "connectionEnv": "ORD_M8_ACCEPTANCE_PG_DSN",
            "rootCertificatePem": pg_root,
            "installSchema": true
        },
        "scopes": [scope_json],
        "admission": {
            "termsFile": "terms.bin",
            "approvalFile": "approval.bin",
            "fixtureDomainHex": hex_encode(&[0x55; 16]),
            "tenantIdHex": hex_encode(&TENANT),
            "trustedTime": {"loMs": 100, "hiMs": 100},
            "revokedSignerKeyIdsHex": [],
            "buildDigestHex": hex_encode(&BUILD),
            "signerPublicKeyFiles": ["founder.pub", "operations.pub", "legal.pub"],
            "tenantConsentPublicKeyFile": "tenant-consent.pub"
        },
        "tls": {
            "serviceCertificateChainDer": ["service.der"],
            "servicePrivateKeyPkcs8Der": "service.key.der",
            "rootCertificatesDer": ["ca.der"],
            "serviceLeafDigestsHex": [hex_encode(&service_digest)],
            "revokedLeafDigestsHex": [],
            "challengeLifetimeMs": 5000,
            "peers": [{
                "identity": CLIENT_IDENTITY,
                "role": "client",
                "secretFile": "client.secret",
                "leafDigestsHex": [hex_encode(&client_digest)]
            }]
        },
        "operations": {
            "telemetrySpoolFile": "telemetry.spool",
            "telemetryMaxBytes": 1048576
        },
        "operators": operators_json,
        "backupCustody": {
            "storageDir": "backup-custody",
            "receiptSecretFile": "backup-receipt.secret",
            "floorSecretFile": "backup-floor.secret",
            "recoveryKeyFile": "backup-recovery.key",
            "recoveryKeyVersion": 1,
            "floorRevision": 1
        },
        "recovery": {
            "scopeDigestHex": hex_encode(&recovery_scope_digest),
            "incidentDigestHex": hex_encode(&[0x82; 48]),
            "recoveryPlanDigestHex": hex_encode(&[0x83; 48])
        }
    });
    let config_text = serde_json::to_string_pretty(&config).unwrap();
    let config_path = root.join("service.json");
    fs::write(&config_path, config_text).unwrap();

    let executable_digest = sha384_text(&fs::read(&service_bin).unwrap());
    let policy_key = KeyPair::generate(Profile::Strict).unwrap();
    let enrolled_scope = core_scope();
    let allowed_audit_scopes = [
        recovery_scope_digest,
        sha384(&enrolled_scope.encode_vec().expect("encode core scope")),
    ];
    let preview = enrollment_preview(&enrolled_scope, &policy_key);
    let accepted_payload = payload::enroll(&preview, &[CLIENT_IDENTITY]);
    let foreign_preview = enrollment_preview(&foreign_core_scope(), &policy_key);
    let denied_payload = payload::enroll(&foreign_preview, &[CLIENT_IDENTITY]);
    let scope = wire_scope();
    let (policy_key_file, policy_epoch_0, policy_epoch_0_digest) =
        signed_policy_release(&policy_key, &enrolled_scope, 0, "initial", None);
    let policy_publish_0_payload = payload::policy(&scope, &policy_key_file, &policy_epoch_0);
    let (_, policy_epoch_1, _) = signed_policy_release(
        &policy_key,
        &enrolled_scope,
        1,
        "post-restart",
        Some(policy_epoch_0_digest),
    );
    let policy_publish_1_payload = payload::policy(&scope, &policy_key_file, &policy_epoch_1);
    let review_report_payload = payload::report(
        &scope,
        b"m8-accept-report-attempt-1",
        b"ERR_ACW_SCOPE demo/out-of-scope.txt",
        b"m8-accept-run-1",
        b"refs/heads/main",
        (policy_epoch_0_digest, 8, 1, [0x77; 48]),
        b"ERR_ACW_SCOPE",
        b"demo/out-of-scope.txt",
        b"narrow the delegation and rerun",
        110,
    );

    let accepted_enroll_request = || HostedRequest {
        scope: scope.clone(),
        operation: "enroll".to_owned(),
        request_id: b"m8-accept-enroll-001".to_vec(),
        expected_revision: 0,
        payload: accepted_payload.clone(),
    };
    let denied_request = HostedRequest {
        scope: scope.clone(),
        operation: "enroll".to_owned(),
        request_id: b"m8-deny-enroll-001".to_vec(),
        expected_revision: 0,
        payload: denied_payload,
    };
    let policy_publish_0_request = || HostedRequest {
        scope: scope.clone(),
        operation: "policy-publish".to_owned(),
        request_id: b"m8-accept-policy-001".to_vec(),
        expected_revision: 0,
        payload: policy_publish_0_payload.clone(),
    };
    let review_report_request = || HostedRequest {
        scope: scope.clone(),
        operation: "review".to_owned(),
        request_id: b"m8-accept-review-001".to_vec(),
        expected_revision: 0,
        payload: review_report_payload.clone(),
    };
    let policy_publish_1_request = || HostedRequest {
        scope: scope.clone(),
        operation: "policy-publish".to_owned(),
        request_id: b"m8-accept-policy-002".to_vec(),
        expected_revision: 0,
        payload: policy_publish_1_payload.clone(),
    };

    let mut service = ServiceProcess::start(&service_bin, &config_path, &root, &dsn, 1);
    service.wait_ready(bind);
    let initial_digest = state_digest(&container);
    let client = tls_client(
        bind,
        &ca.ca_der,
        &client_der,
        &client_key,
        client_digest,
        service_digest,
        &secret,
    );

    let before_denied = state_digest(&container);
    assert!(
        control_plane_state(&container).is_none(),
        "fixture starts without business state"
    );
    assert_eq!(
        committed_tx_count(&container, "enroll", "m8-accept-enroll-001"),
        0,
        "fixture starts without committed enroll intent"
    );
    assert_eq!(
        control_plane_audit_count(&container),
        0,
        "fixture starts without control-plane audit"
    );
    assert_eq!(
        operations_audit_count(&container),
        0,
        "fixture starts without operations audit"
    );
    assert_eq!(
        recovery_journal_head_sequence(&container),
        0,
        "fixture starts without recovery journal entries"
    );
    let denied = exchange(&client, denied_request).expect("denied enrollment response");
    assert_eq!(
        denied.outcome, "host-deny-scope",
        "denied enrollment outcome"
    );
    let after_denied = state_digest(&container);
    assert_eq!(
        before_denied, after_denied,
        "denied enrollment must leave durable state unchanged"
    );
    assert!(
        control_plane_state(&container).is_none(),
        "denial leaves business state absent"
    );
    assert_eq!(
        committed_tx_count(&container, "enroll", "m8-accept-enroll-001"),
        0,
        "denial leaves no committed enroll intent"
    );
    assert_eq!(
        control_plane_audit_count(&container),
        0,
        "denial leaves no control-plane audit"
    );
    assert_eq!(
        operations_audit_count(&container),
        0,
        "denial leaves no operations audit"
    );
    assert_eq!(
        recovery_journal_head_sequence(&container),
        0,
        "denial leaves no recovery journal entries"
    );

    // 1. Approved enroll + exact retry before restart
    let enroll_first =
        exchange(&client, accepted_enroll_request()).expect("approved enrollment response");
    assert_eq!(
        enroll_first.outcome, "host-accepted",
        "approved enrollment outcome"
    );
    let after_enroll_digest = state_digest(&container);
    assert_ne!(
        initial_digest, after_enroll_digest,
        "approved enrollment must change durable state once"
    );
    let enroll_evidence = read_accepted_evidence(
        &container,
        "enroll",
        "m8-accept-enroll-001",
        1,
        1,
        &accepted_payload,
        &enroll_first.result,
    );
    let enroll_retry =
        exchange(&client, accepted_enroll_request()).expect("exact enroll retry response");
    assert_eq!(
        enroll_retry.outcome, "host-inert-retry",
        "exact enroll retry outcome"
    );
    assert_eq!(
        after_enroll_digest,
        state_digest(&container),
        "exact enroll retry must not add state"
    );
    assert_eq!(
        enroll_evidence,
        read_accepted_evidence(
            &container,
            "enroll",
            "m8-accept-enroll-001",
            1,
            1,
            &accepted_payload,
            &enroll_first.result,
        ),
        "exact enroll retry must preserve original durable effect"
    );

    // 2. Approved policy-publish (epoch 0) + policy-fetch + exact retry before restart
    let policy0_first =
        exchange(&client, policy_publish_0_request()).expect("policy-publish epoch 0 response");
    assert_eq!(
        policy0_first.outcome, "host-accepted",
        "policy-publish epoch 0 outcome"
    );
    let after_policy0_digest = state_digest(&container);
    assert_ne!(
        after_enroll_digest, after_policy0_digest,
        "policy-publish must advance durable state"
    );
    let policy0_evidence = read_accepted_evidence(
        &container,
        "policy-publish",
        "m8-accept-policy-001",
        2,
        2,
        &policy_publish_0_payload,
        &policy0_first.result,
    );
    let policy0_fetch = exchange(
        &client,
        HostedRequest {
            scope: scope.clone(),
            operation: "policy-fetch".to_owned(),
            request_id: b"m8-accept-policy-fetch-001".to_vec(),
            expected_revision: 0,
            payload: Vec::new(),
        },
    )
    .expect("policy-fetch epoch 0 response");
    assert_eq!(policy0_fetch.outcome, "host-accepted");
    assert_eq!(
        policy0_fetch.result, policy_epoch_0,
        "policy-fetch must return published epoch 0 bytes"
    );
    let policy0_retry =
        exchange(&client, policy_publish_0_request()).expect("exact policy-publish retry response");
    assert_eq!(
        policy0_retry.outcome, "host-inert-retry",
        "exact policy-publish retry outcome"
    );
    assert_eq!(
        after_policy0_digest,
        state_digest(&container),
        "exact policy-publish retry must not add state"
    );

    // 3. Approved mutating review (report) + review get + exact retry before restart
    let review_first =
        exchange(&client, review_report_request()).expect("mutating review report response");
    assert_eq!(
        review_first.outcome, "host-accepted",
        "mutating review report outcome"
    );
    let (_, review_subject, _, _) =
        payload::ingest_result(&review_first.result).expect("decode review ingest result");
    let after_review_digest = state_digest(&container);
    assert_ne!(
        after_policy0_digest, after_review_digest,
        "mutating review must advance durable state"
    );
    let review_evidence = read_accepted_evidence(
        &container,
        "review",
        "m8-accept-review-001",
        3,
        3,
        &review_report_payload,
        &review_first.result,
    );
    let review_get = exchange(
        &client,
        HostedRequest {
            scope: scope.clone(),
            operation: "review".to_owned(),
            request_id: b"m8-accept-review-get-001".to_vec(),
            expected_revision: 0,
            payload: payload::get(&scope, review_subject),
        },
    )
    .expect("review get response");
    assert_eq!(
        review_get.outcome, "host-accepted",
        "review get after report must succeed"
    );
    let review_retry =
        exchange(&client, review_report_request()).expect("exact review retry response");
    assert_eq!(
        review_retry.outcome, "host-inert-retry",
        "exact review retry outcome"
    );
    assert_eq!(
        after_review_digest,
        state_digest(&container),
        "exact review retry must not add state"
    );

    let pre_restart_journal_seq = recovery_journal_head_sequence(&container);
    assert!(
        pre_restart_journal_seq >= 3,
        "recovery journal must record all pre-restart mutations (got {pre_restart_journal_seq})"
    );
    let pre_restart_audit = verify_canonical_control_plane_audit_chain(
        &container,
        &[
            AuditAction::Enroll,
            AuditAction::PolicyPublish,
            AuditAction::EvidenceWrite,
        ],
        &allowed_audit_scopes,
    );

    // 4. Restart service, verify exact retries stay inert, then commit post-restart distinct mutation
    service.stop();
    let mut restarted = ServiceProcess::start(&service_bin, &config_path, &root, &dsn, 2);
    restarted.wait_ready(bind);

    let enroll_after_restart =
        exchange(&client, accepted_enroll_request()).expect("post-restart enroll retry response");
    assert_eq!(
        enroll_after_restart.outcome, "host-inert-retry",
        "durable post-restart enroll retry outcome"
    );
    let review_after_restart =
        exchange(&client, review_report_request()).expect("post-restart review retry response");
    assert_eq!(
        review_after_restart.outcome, "host-inert-retry",
        "durable post-restart review retry outcome"
    );
    assert_eq!(
        after_review_digest,
        state_digest(&container),
        "post-restart exact retries must not add state"
    );
    assert_eq!(
        recovery_journal_head_sequence(&container),
        pre_restart_journal_seq,
        "post-restart exact retries must not append duplicate recovery journal entries"
    );

    let policy1_after_restart =
        exchange(&client, policy_publish_1_request()).expect("post-restart policy-publish epoch 1");
    assert_eq!(
        policy1_after_restart.outcome, "host-accepted",
        "post-restart distinct mutation must succeed"
    );
    let final_digest = state_digest(&container);
    assert_ne!(
        after_review_digest, final_digest,
        "post-restart distinct mutation must advance durable state"
    );
    let policy1_evidence = read_accepted_evidence(
        &container,
        "policy-publish",
        "m8-accept-policy-002",
        2,
        4,
        &policy_publish_1_payload,
        &policy1_after_restart.result,
    );
    let policy1_fetch = exchange(
        &client,
        HostedRequest {
            scope: scope.clone(),
            operation: "policy-fetch".to_owned(),
            request_id: b"m8-accept-policy-fetch-002".to_vec(),
            expected_revision: 0,
            payload: Vec::new(),
        },
    )
    .expect("policy-fetch epoch 1 response");
    assert_eq!(policy1_fetch.outcome, "host-accepted");
    assert_eq!(
        policy1_fetch.result, policy_epoch_1,
        "policy-fetch must return post-restart epoch 1 bytes"
    );
    let policy1_retry = exchange(&client, policy_publish_1_request())
        .expect("post-restart policy-publish exact retry");
    assert_eq!(
        policy1_retry.outcome, "host-inert-retry",
        "post-restart policy-publish exact retry outcome"
    );
    assert_eq!(
        final_digest,
        state_digest(&container),
        "post-restart policy-publish exact retry must not add state"
    );

    let post_restart_journal_seq = recovery_journal_head_sequence(&container);
    assert_eq!(
        post_restart_journal_seq,
        pre_restart_journal_seq + 1,
        "post-restart distinct mutation must advance recovery journal sequence by exactly 1"
    );
    let final_audit = verify_canonical_control_plane_audit_chain(
        &container,
        &[
            AuditAction::Enroll,
            AuditAction::PolicyPublish,
            AuditAction::EvidenceWrite,
            AuditAction::PolicyPublish,
        ],
        &allowed_audit_scopes,
    );
    assert_eq!(
        final_audit[3].prior_event_digest(),
        pre_restart_audit[2].digest(),
        "post-restart audit event must chain directly from pre-restart tip digest"
    );

    restarted.stop();

    let evidence = json!({
        "schema": "pqvcs/m8-functional-acceptance-evidence/v2",
        "syntheticOnly": true,
        "serviceExecutableSha384": executable_digest,
        "serviceEndpoint": bind.to_string(),
        "denied": {"outcome": denied.outcome, "stateUnchanged": before_denied == after_denied},
        "approved": {
            "enroll": {"firstOutcome": enroll_first.outcome, "retryOutcome": enroll_retry.outcome, "postRestartRetryOutcome": enroll_after_restart.outcome},
            "policyPublishEpoch0": {"firstOutcome": policy0_first.outcome, "retryOutcome": policy0_retry.outcome, "fetchMatched": policy0_fetch.result == policy_epoch_0},
            "reviewReport": {"firstOutcome": review_first.outcome, "retryOutcome": review_retry.outcome, "postRestartRetryOutcome": review_after_restart.outcome},
            "policyPublishEpoch1PostRestart": {"firstOutcome": policy1_after_restart.outcome, "retryOutcome": policy1_retry.outcome, "fetchMatched": policy1_fetch.result == policy_epoch_1}
        },
        "durableState": {
            "initialDigest": initial_digest,
            "afterEnrollDigest": after_enroll_digest,
            "afterPolicy0Digest": after_policy0_digest,
            "afterReviewDigest": after_review_digest,
            "finalDigest": final_digest
        },
        "recoveryJournal": {
            "preRestartSequence": pre_restart_journal_seq,
            "postRestartSequence": post_restart_journal_seq
        },
        "canonicalAuditChain": final_audit.iter().map(|event| json!({
            "revision": event.fact().revision,
            "action": format!("{:?}", event.fact().action),
            "outcome": format!("{:?}", event.fact().outcome),
            "timeMs": event.fact().time_ms,
            "digestSha384": hex_encode(event.digest()),
            "priorDigestSha384": hex_encode(event.prior_event_digest()),
        })).collect::<Vec<_>>(),
        "acceptedEvidence": {
            "enrollRevision": enroll_evidence.revision,
            "policy0Revision": policy0_evidence.revision,
            "reviewRevision": review_evidence.revision,
            "finalRevision": policy1_evidence.revision,
            "finalFence": policy1_evidence.fence,
            "finalStateSha384": policy1_evidence.state_sha384,
            "durableEventCount": policy1_evidence.events.len(),
            "transactionAuditRows": policy1_evidence.transaction_audit_rows
        }
    });
    fs::write(
        root.join("functional-evidence.json"),
        serde_json::to_string_pretty(&evidence).unwrap(),
    )
    .unwrap();
}

fn scope_config_json(scope: &HostedScope) -> serde_json::Value {
    json!({
        "teamHex": hex_encode(&scope.team_id),
        "repositoryHex": hex_encode(&scope.repository.repository_id),
        "authorityJournalHex": hex_encode(&scope.authority_journal_id),
        "targetLogHex": hex_encode(&scope.target_log_id),
        "target": String::from_utf8(scope.target.clone()).unwrap(),
        "repositoryFormat": scope.repository.format,
        "repositoryHashAlgorithm": String::from_utf8(scope.repository.hash_algorithm.clone()).unwrap(),
        "repositorySignatureProfile": String::from_utf8(scope.repository.signature_profile.clone()).unwrap()
    })
}

fn operators_config_json() -> Vec<serde_json::Value> {
    (0u8..6)
        .map(|index| {
            let mut operator = json!({
                "operatorHex": hex_encode(&[0x51 + index; 16]),
                "processIdentity": format!("operator-{index}"),
                "keyCustodyHex": hex_encode(&[0x61 + index; 16]),
                "failureDomainHex": hex_encode(&[0x71 + index; 16]),
                "administrationDomainHex": hex_encode(&[0x91 + index; 16]),
                "accessDomainHex": hex_encode(&[0xa1 + index; 16])
            });
            for name in [
                "operatorHex",
                "administrationDomainHex",
                "accessDomainHex",
                "failureDomainHex",
            ] {
                let value = operator.get(name).unwrap().clone();
                operator
                    .as_object_mut()
                    .unwrap()
                    .insert(format!("operators[{index}].{name}"), value);
            }
            operator
        })
        .collect()
}

struct D6ServiceMaterial {
    lab_dir: PathBuf,
    ca_der: Vec<u8>,
    client_der: Vec<u8>,
    client_key: Vec<u8>,
    client_digest: [u8; 48],
    service_digest: [u8; 48],
    secret: Vec<u8>,
    pg_root: String,
}

impl D6ServiceMaterial {
    fn prepare(lab_dir: PathBuf) -> Self {
        fs::create_dir_all(&lab_dir).unwrap();
        let ca = make_ca();
        let (service_der, service_key, service_digest) =
            ca.mint(SERVICE_IDENTITY, 2, ExtendedKeyUsagePurpose::ServerAuth);
        let (client_der, client_key, client_digest) =
            ca.mint(CLIENT_IDENTITY, 3, ExtendedKeyUsagePurpose::ClientAuth);
        write_file(&lab_dir.join("ca.der"), &ca.ca_der, false);
        write_file(&lab_dir.join("service.der"), &service_der, false);
        write_file(&lab_dir.join("service.key.der"), &service_key, true);
        write_file(&lab_dir.join("client.der"), &client_der, false);
        write_file(&lab_dir.join("client.key.der"), &client_key, true);
        let secret = b"m8-functional-acceptance-secret-32b".to_vec();
        write_file(&lab_dir.join("client.secret"), &secret, true);
        write_file(&lab_dir.join("backup-receipt.secret"), &[0x91; 32], true);
        write_file(&lab_dir.join("backup-floor.secret"), &[0x92; 32], true);
        write_file(&lab_dir.join("backup-recovery.key"), &[0x93; 32], true);
        let pg_root =
            std::env::var("ORD_M8_ACCEPTANCE_PG_ROOT_PEM").expect("postgres root pem env");
        Self {
            lab_dir,
            ca_der: ca.ca_der,
            client_der,
            client_key,
            client_digest,
            service_digest,
            secret,
            pg_root,
        }
    }

    fn write_config(
        &self,
        config_name: &str,
        bind: SocketAddr,
        scopes: &[HostedScope],
        terms_prefix: &str,
        recovery_scope_digest: [u8; 48],
    ) -> PathBuf {
        let config = json!({
            "schema": "pqvcs/m8-production-service-config/v1",
            "syntheticOnly": true,
            "externalRoute": "none",
            "bind": bind.to_string(),
            "serviceIdentity": SERVICE_IDENTITY,
            "postgres": {
                "connectionEnv": "ORD_M8_ACCEPTANCE_PG_DSN",
                "rootCertificatePem": self.pg_root,
                "installSchema": true
            },
            "scopes": scopes.iter().map(scope_config_json).collect::<Vec<_>>(),
            "admission": {
                "termsFile": format!("{terms_prefix}terms.bin"),
                "approvalFile": format!("{terms_prefix}approval.bin"),
                "fixtureDomainHex": hex_encode(&[0x55; 16]),
                "tenantIdHex": hex_encode(&TENANT),
                "trustedTime": {"loMs": 100, "hiMs": 100},
                "revokedSignerKeyIdsHex": [],
                "buildDigestHex": hex_encode(&BUILD),
                "signerPublicKeyFiles": [
                    format!("{terms_prefix}founder.pub"),
                    format!("{terms_prefix}operations.pub"),
                    format!("{terms_prefix}legal.pub")
                ],
                "tenantConsentPublicKeyFile": format!("{terms_prefix}tenant-consent.pub")
            },
            "tls": {
                "serviceCertificateChainDer": ["service.der"],
                "servicePrivateKeyPkcs8Der": "service.key.der",
                "rootCertificatesDer": ["ca.der"],
                "serviceLeafDigestsHex": [hex_encode(&self.service_digest)],
                "revokedLeafDigestsHex": [],
                "challengeLifetimeMs": 5000,
                "peers": [{
                    "identity": CLIENT_IDENTITY,
                    "role": "client",
                    "secretFile": "client.secret",
                    "leafDigestsHex": [hex_encode(&self.client_digest)]
                }]
            },
            "operations": {
                "telemetrySpoolFile": "telemetry.spool",
                "telemetryMaxBytes": 1048576
            },
            "operators": operators_config_json(),
            "backupCustody": {
                "storageDir": "backup-custody",
                "receiptSecretFile": "backup-receipt.secret",
                "floorSecretFile": "backup-floor.secret",
                "recoveryKeyFile": "backup-recovery.key",
                "recoveryKeyVersion": 1,
                "floorRevision": 1
            },
            "recovery": {
                "scopeDigestHex": hex_encode(&recovery_scope_digest),
                "incidentDigestHex": hex_encode(&[0x82; 48]),
                "recoveryPlanDigestHex": hex_encode(&[0x83; 48])
            }
        });
        let config_path = self.lab_dir.join(config_name);
        fs::write(&config_path, serde_json::to_string_pretty(&config).unwrap()).unwrap();
        config_path
    }

    fn client(&self, bind: SocketAddr) -> TlsClient {
        tls_client(
            bind,
            &self.ca_der,
            &self.client_der,
            &self.client_key,
            self.client_digest,
            self.service_digest,
            &self.secret,
        )
    }
}

#[test]
#[ignore = "requires disposable PostgreSQL acceptance harness (scripts/m8-functional-acceptance.py)"]
fn real_service_d6_denied_lifecycle_leaves_no_accepted_effects() {
    let service_bin =
        PathBuf::from(std::env::var("ORD_M8_ACCEPTANCE_SERVICE_BIN").expect("service binary env"));
    let container =
        std::env::var("ORD_M8_ACCEPTANCE_PG_CONTAINER").expect("postgres container env");
    let base_dsn = std::env::var("ORD_M8_ACCEPTANCE_PG_DSN").expect("postgres dsn env");
    let root =
        PathBuf::from(std::env::var("ORD_M8_ACCEPTANCE_LAB_DIR").expect("acceptance lab dir env"));
    let db = "m8accept_d6_denied";
    create_disposable_database(&container, db);
    let dsn = dsn_for_database(&base_dsn, db);

    let lab_dir = root.join("d6-denied-lifecycle");
    let material = D6ServiceMaterial::prepare(lab_dir.clone());
    let team1_core = core_scope();
    let team1_wire = wire_scope();
    write_terms_files_for_scope(&lab_dir, team1_core.clone(), "team1-");

    let bind: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let config_path = material.write_config(
        "service.json",
        bind,
        std::slice::from_ref(&team1_core),
        "team1-",
        store_scope_key(&team1_core),
    );

    let mut service = ServiceProcess::start(&service_bin, &config_path, &lab_dir, &dsn, 1);
    service.wait_ready(bind);
    let client = material.client(bind);

    let policy_key = KeyPair::generate(Profile::Strict).unwrap();
    let enroll_payload = payload::enroll(
        &lifecycle_enrollment_preview(&team1_core, &policy_key),
        &[CLIENT_IDENTITY],
    );
    let enroll = exchange(
        &client,
        HostedRequest {
            scope: team1_wire.clone(),
            operation: "enroll".to_owned(),
            request_id: b"m8-d6-denied-enroll-001".to_vec(),
            expected_revision: 0,
            payload: enroll_payload,
        },
    )
    .expect("enroll response");
    assert_eq!(enroll.outcome, "host-accepted", "enroll must succeed");

    let before_state = state_digest_in_db(&container, db);
    let before_cp_audit = control_plane_audit_count_in_db(&container, db);
    let before_ops_audit = operations_audit_count_in_db(&container, db);
    let before_lifecycle_audit = lifecycle_audit_count_in_db(&container, db);
    let before_total_audit = total_audit_count_in_db(&container, db);
    let before_journal_seq = recovery_journal_head_sequence_in_db(&container, db);
    let before_gate_rev = mutation_gate_revision_in_db(&container, db);

    let foreign = foreign_core_scope();
    let denied_archive_input = ProofSetInput {
        scope: foreign.clone(),
        target: foreign.target.clone(),
        proof_name: "objects/proof.ocp".to_owned(),
        proof_bytes: b"synthetic-denied-lifecycle-proof".to_vec(),
        objects: Vec::new(),
        evaluation_time_ms: None,
        object_roots: vec!["objects".to_owned()],
    };
    let denied_archive_expected = ExpectedArchiveInventory {
        objects: Vec::new(),
        aggregate_bytes: 0,
    };
    let denied_archive_payload =
        encode_archive_payload(&denied_archive_input, &denied_archive_expected)
            .expect("encode denied archive payload");

    let denied_archive = exchange(
        &client,
        HostedRequest {
            scope: team1_wire,
            operation: "archive".to_owned(),
            request_id: b"m8-d6-denied-archive-001".to_vec(),
            expected_revision: 0,
            payload: denied_archive_payload,
        },
    )
    .expect("denied lifecycle archive response");

    let after_state = state_digest_in_db(&container, db);
    let after_cp_audit = control_plane_audit_count_in_db(&container, db);
    let after_ops_audit = operations_audit_count_in_db(&container, db);
    let after_lifecycle_audit = lifecycle_audit_count_in_db(&container, db);
    let after_total_audit = total_audit_count_in_db(&container, db);
    let after_journal_seq = recovery_journal_head_sequence_in_db(&container, db);
    let after_gate_rev = mutation_gate_revision_in_db(&container, db);

    service.stop();

    let evidence = json!({
        "schema": "pqvcs/m8-d6-denied-lifecycle-evidence/v1",
        "syntheticOnly": true,
        "database": db,
        "deniedArchiveOutcome": denied_archive.outcome,
        "before": {
            "stateDigest": before_state,
            "controlPlaneAuditCount": before_cp_audit,
            "operationsAuditCount": before_ops_audit,
            "lifecycleAuditCount": before_lifecycle_audit,
            "totalAuditCount": before_total_audit,
            "recoveryJournalSequence": before_journal_seq,
            "mutationGateRevision": before_gate_rev
        },
        "after": {
            "stateDigest": after_state,
            "controlPlaneAuditCount": after_cp_audit,
            "operationsAuditCount": after_ops_audit,
            "lifecycleAuditCount": after_lifecycle_audit,
            "totalAuditCount": after_total_audit,
            "recoveryJournalSequence": after_journal_seq,
            "mutationGateRevision": after_gate_rev
        },
        "stateUnchanged": before_state == after_state
    });
    fs::write(
        root.join("d6-denied-lifecycle-evidence.json"),
        serde_json::to_string_pretty(&evidence).unwrap(),
    )
    .unwrap();

    assert_eq!(
        denied_archive.outcome, "host-deny-scope",
        "mismatched-scope archive must be denied with host-deny-scope"
    );
    assert_eq!(
        after_ops_audit, before_ops_audit,
        "denied lifecycle action must not commit accepted operations-audit rows (before={before_ops_audit}, after={after_ops_audit})"
    );
    assert_eq!(
        after_lifecycle_audit, before_lifecycle_audit,
        "denied lifecycle action must not commit accepted archive-service audit rows (before={before_lifecycle_audit}, after={after_lifecycle_audit})"
    );
    assert_eq!(
        after_total_audit, before_total_audit,
        "denied lifecycle action must not commit any durable audit rows (before={before_total_audit}, after={after_total_audit})"
    );
    assert_eq!(
        after_gate_rev, before_gate_rev,
        "denied lifecycle action must not advance mutation-gate revision (before={before_gate_rev}, after={after_gate_rev})"
    );
    assert_eq!(
        after_journal_seq, before_journal_seq,
        "denied lifecycle action must not advance recovery journal sequence (before={before_journal_seq}, after={after_journal_seq})"
    );
    assert_eq!(
        after_cp_audit, before_cp_audit,
        "denied lifecycle action must not add control-plane audit rows"
    );
    assert_eq!(
        after_state, before_state,
        "denied lifecycle action must leave durable PostgreSQL state unchanged"
    );
}

#[test]
#[ignore = "requires disposable PostgreSQL acceptance harness (scripts/m8-functional-acceptance.py)"]
fn real_service_d6_mixed_ordinary_lifecycle_and_restart_across_teams() {
    let service_bin =
        PathBuf::from(std::env::var("ORD_M8_ACCEPTANCE_SERVICE_BIN").expect("service binary env"));
    let container =
        std::env::var("ORD_M8_ACCEPTANCE_PG_CONTAINER").expect("postgres container env");
    let base_dsn = std::env::var("ORD_M8_ACCEPTANCE_PG_DSN").expect("postgres dsn env");
    let root =
        PathBuf::from(std::env::var("ORD_M8_ACCEPTANCE_LAB_DIR").expect("acceptance lab dir env"));
    let db = "m8accept_d6_mixed";
    create_disposable_database(&container, db);
    let dsn = dsn_for_database(&base_dsn, db);

    let lab_dir = root.join("d6-mixed-lifecycle");
    let material = D6ServiceMaterial::prepare(lab_dir.clone());
    let team1_core = core_scope();
    let team1_wire = wire_scope();
    let team2_core = core_scope_team2();
    let team2_wire = wire_scope_team2();
    let shared_scopes = vec![team1_core.clone(), team2_core.clone()];
    let shared_store_scope = store_scope_key(&team1_core);

    write_terms_files_for_scope(&lab_dir, team1_core.clone(), "team1-");
    write_terms_files_for_scope(&lab_dir, team2_core.clone(), "team2-");

    let bind_team1: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let config_team1 = material.write_config(
        "service-team1.json",
        bind_team1,
        &shared_scopes,
        "team1-",
        shared_store_scope,
    );
    let bind_team2: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let config_team2 = material.write_config(
        "service-team2.json",
        bind_team2,
        &shared_scopes,
        "team2-",
        shared_store_scope,
    );

    // Phase 1: Team 1 ordinary enroll -> lifecycle cancel -> ordinary policy-publish
    let mut service1 = ServiceProcess::start(&service_bin, &config_team1, &lab_dir, &dsn, 1);
    service1.wait_ready(bind_team1);
    let client1 = material.client(bind_team1);

    let team1_policy_key = KeyPair::generate(Profile::Strict).unwrap();
    let team1_enroll_req = || HostedRequest {
        scope: team1_wire.clone(),
        operation: "enroll".to_owned(),
        request_id: b"m8-d6-t1-enroll-001".to_vec(),
        expected_revision: 0,
        payload: payload::enroll(
            &lifecycle_enrollment_preview(&team1_core, &team1_policy_key),
            &[CLIENT_IDENTITY],
        ),
    };
    let team1_enroll = exchange(&client1, team1_enroll_req()).expect("team1 enroll response");
    assert_eq!(
        team1_enroll.outcome, "host-accepted",
        "team1 enroll must succeed"
    );

    let team1_cancel_req = || HostedRequest {
        scope: team1_wire.clone(),
        operation: "cancel".to_owned(),
        request_id: b"m8-d6-t1-cancel-001".to_vec(),
        expected_revision: 0,
        payload: Vec::new(),
    };
    let team1_cancel = exchange(&client1, team1_cancel_req()).expect("team1 cancel response");
    assert_eq!(
        team1_cancel.outcome, "host-accepted",
        "team1 lifecycle cancel must succeed"
    );

    let (t1_key_file, t1_policy0_bytes, t1_policy0_digest) =
        signed_policy_release(&team1_policy_key, &team1_core, 0, "d6-t1-initial", None);
    let team1_policy0_req = || HostedRequest {
        scope: team1_wire.clone(),
        operation: "policy-publish".to_owned(),
        request_id: b"m8-d6-t1-policy-001".to_vec(),
        expected_revision: 0,
        payload: payload::policy(&team1_wire, &t1_key_file, &t1_policy0_bytes),
    };
    let team1_policy0_res = exchange(&client1, team1_policy0_req());
    let team1_policy0_outcome = match &team1_policy0_res {
        Ok(resp) => Ok(resp.outcome.clone()),
        Err(err) => Err(err.to_string()),
    };

    // Check whether durable policy epoch 0 was committed even if policy-publish returned an error.
    let team1_policy0_fetch = exchange(
        &client1,
        HostedRequest {
            scope: team1_wire.clone(),
            operation: "policy-fetch".to_owned(),
            request_id: b"m8-d6-t1-policy-fetch-001".to_vec(),
            expected_revision: 0,
            payload: Vec::new(),
        },
    )
    .ok()
    .map(|resp| (resp.outcome, resp.result == t1_policy0_bytes));
    let after_t1_cp_audit = control_plane_audit_count_in_db(&container, db);
    let after_t1_ops_audit = operations_audit_count_in_db(&container, db);
    let after_t1_lifecycle_audit = lifecycle_audit_count_in_db(&container, db);
    let after_t1_journal_seq = recovery_journal_head_sequence_in_db(&container, db);

    service1.stop();

    // Phase 2: Restart after Team 1 mixed ordinary + lifecycle writes, then run Team 2 + restart
    let mut service1_restart =
        ServiceProcess::start(&service_bin, &config_team1, &lab_dir, &dsn, 2);
    let team1_restart_ready = service1_restart.try_wait_ready(bind_team1);
    let team1_restart_error = team1_restart_ready.as_ref().err().cloned();

    let mut team2_restart_error: Option<String> = None;
    let mut team2_enroll_outcome: Option<String> = None;
    let mut team2_cancel_outcome: Option<String> = None;
    let mut team2_policy0_outcome: Option<Result<String, String>> = None;
    let mut after_t2_lifecycle_audit: Option<u64> = None;
    let mut final_restart_error: Option<String> = None;
    let mut team1_post_restart_policy1_outcome: Option<Result<String, String>> = None;

    if team1_restart_ready.is_ok() {
        let retry_t1_enroll =
            exchange(&client1, team1_enroll_req()).expect("post-restart team1 enroll retry");
        assert_eq!(retry_t1_enroll.outcome, "host-inert-retry");
        service1_restart.stop();

        // Start Team 2 against the same PostgreSQL store, run enroll + cancel + policy-publish
        let mut service2 = ServiceProcess::start(&service_bin, &config_team2, &lab_dir, &dsn, 3);
        match service2.try_wait_ready(bind_team2) {
            Err(err) => {
                team2_restart_error = Some(err);
            }
            Ok(()) => {
                let client2 = material.client(bind_team2);
                let team2_policy_key = KeyPair::generate(Profile::Strict).unwrap();
                let t2_enroll = exchange(
                    &client2,
                    HostedRequest {
                        scope: team2_wire.clone(),
                        operation: "enroll".to_owned(),
                        request_id: b"m8-d6-t2-enroll-001".to_vec(),
                        expected_revision: 0,
                        payload: payload::enroll(
                            &lifecycle_enrollment_preview(&team2_core, &team2_policy_key),
                            &[CLIENT_IDENTITY],
                        ),
                    },
                )
                .expect("team2 enroll response");
                team2_enroll_outcome = Some(t2_enroll.outcome);

                let t2_cancel = exchange(
                    &client2,
                    HostedRequest {
                        scope: team2_wire.clone(),
                        operation: "cancel".to_owned(),
                        request_id: b"m8-d6-t2-cancel-001".to_vec(),
                        expected_revision: 0,
                        payload: Vec::new(),
                    },
                )
                .expect("team2 cancel response");
                team2_cancel_outcome = Some(t2_cancel.outcome);

                let (t2_key_file, t2_policy0_bytes, _) =
                    signed_policy_release(&team2_policy_key, &team2_core, 0, "d6-t2-initial", None);
                let t2_policy0 = exchange(
                    &client2,
                    HostedRequest {
                        scope: team2_wire.clone(),
                        operation: "policy-publish".to_owned(),
                        request_id: b"m8-d6-t2-policy-001".to_vec(),
                        expected_revision: 0,
                        payload: payload::policy(&team2_wire, &t2_key_file, &t2_policy0_bytes),
                    },
                );
                team2_policy0_outcome = Some(match t2_policy0 {
                    Ok(resp) => Ok(resp.outcome),
                    Err(err) => Err(err.to_string()),
                });
                after_t2_lifecycle_audit = Some(lifecycle_audit_count_in_db(&container, db));
                service2.stop();

                // Final restart across both teams' durable control-plane + lifecycle history
                let mut service1_final =
                    ServiceProcess::start(&service_bin, &config_team1, &lab_dir, &dsn, 4);
                match service1_final.try_wait_ready(bind_team1) {
                    Err(err) => {
                        final_restart_error = Some(err);
                    }
                    Ok(()) => {
                        let (_, t1_policy1_bytes, _) = signed_policy_release(
                            &team1_policy_key,
                            &team1_core,
                            1,
                            "d6-t1-post-restart",
                            Some(t1_policy0_digest),
                        );
                        let t1_policy1 = exchange(
                            &client1,
                            HostedRequest {
                                scope: team1_wire.clone(),
                                operation: "policy-publish".to_owned(),
                                request_id: b"m8-d6-t1-policy-002".to_vec(),
                                expected_revision: 0,
                                payload: payload::policy(
                                    &team1_wire,
                                    &t1_key_file,
                                    &t1_policy1_bytes,
                                ),
                            },
                        );
                        team1_post_restart_policy1_outcome = Some(match t1_policy1 {
                            Ok(resp) => Ok(resp.outcome),
                            Err(err) => Err(err.to_string()),
                        });
                        service1_final.stop();
                    }
                }
            }
        }
    } else {
        service1_restart.stop();
    }

    let result_json = |res: &Result<String, String>| match res {
        Ok(outcome) => json!({"ok": outcome}),
        Err(err) => json!({"err": err}),
    };
    let evidence = json!({
        "schema": "pqvcs/m8-d6-mixed-lifecycle-evidence/v1",
        "syntheticOnly": true,
        "database": db,
        "team1": {
            "enrollOutcome": team1_enroll.outcome,
            "cancelOutcome": team1_cancel.outcome,
            "policyPublishEpoch0AfterCancel": result_json(&team1_policy0_outcome),
            "policyFetchEpoch0Matched": team1_policy0_fetch,
            "controlPlaneAuditCount": after_t1_cp_audit,
            "operationsAuditCount": after_t1_ops_audit,
            "lifecycleAuditCount": after_t1_lifecycle_audit,
            "recoveryJournalSequence": after_t1_journal_seq,
            "restartError": team1_restart_error
        },
        "team2": {
            "startupError": team2_restart_error,
            "enrollOutcome": team2_enroll_outcome,
            "cancelOutcome": team2_cancel_outcome,
            "lifecycleAuditCount": after_t2_lifecycle_audit,
            "policyPublishEpoch0AfterCancel": team2_policy0_outcome.as_ref().map(result_json)
        },
        "crossTeamFinalRestart": {
            "startupError": final_restart_error,
            "team1PostRestartPolicy1": team1_post_restart_policy1_outcome.as_ref().map(result_json)
        }
    });
    fs::write(
        root.join("d6-mixed-lifecycle-evidence.json"),
        serde_json::to_string_pretty(&evidence).unwrap(),
    )
    .unwrap();

    assert_eq!(
        team1_policy0_outcome,
        Ok("host-accepted".to_owned()),
        "ordinary policy-publish after lifecycle cancel must succeed without audit-chain regression"
    );
    assert!(
        team1_restart_error.is_none(),
        "service restart after Team 1 mixed ordinary + lifecycle mutations must succeed: {team1_restart_error:?}"
    );
    assert!(
        team2_restart_error.is_none(),
        "Team 2 startup against shared store must succeed: {team2_restart_error:?}"
    );
    assert_eq!(
        team2_enroll_outcome.as_deref(),
        Some("host-accepted"),
        "Team 2 enroll must succeed"
    );
    assert_eq!(
        team2_cancel_outcome.as_deref(),
        Some("host-accepted"),
        "Team 2 lifecycle cancel must succeed"
    );
    assert_eq!(
        team2_policy0_outcome,
        Some(Ok("host-accepted".to_owned())),
        "Team 2 ordinary policy-publish after lifecycle cancel must succeed"
    );
    assert!(
        final_restart_error.is_none(),
        "cross-team service restart after Team 1 + Team 2 mixed ordinary + lifecycle mutations must succeed: {final_restart_error:?}"
    );
    assert_eq!(
        after_t1_lifecycle_audit, 1,
        "Team 1 accepted lifecycle cancel must commit one canonical archive-service audit row"
    );
    assert_eq!(
        after_t2_lifecycle_audit,
        Some(2),
        "Team 2 accepted lifecycle cancel must commit a second canonical archive-service audit row"
    );
    assert_eq!(
        team1_post_restart_policy1_outcome,
        Some(Ok("host-accepted".to_owned())),
        "post-restart Team 1 policy-publish epoch 1 after cross-team lifecycle writes must succeed"
    );
}
