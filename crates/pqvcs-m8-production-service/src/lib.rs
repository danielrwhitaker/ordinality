//! Production TLS hosted-service entrypoint for the local synthetic M8 boundary.
//!
//! The binary wires the real PostgreSQL control-plane store, durable hosted
//! control plane, scoped admission, production ingress dispatcher, operations
//! adapter, independent operator pins and recovery coordinator behind a
//! mutually authenticated TLS 1.3 listener. It contains no mock transport,
//! simulator, in-process harness or external tenant path. External production
//! intake remains closed; startup requires `syntheticOnly: true` and a numeric
//! loopback bind address.

#![forbid(unsafe_code)]
#![cfg(feature = "postgres")]

mod m8_service_ext;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM};
use aws_lc_rs::hmac;
use pqvcs_hosted_net::tls::{PeerPin, TlsIdentityMaterial, TlsServiceConfig, TlsTrust};
use pqvcs_hosted_net::{
    CancellationToken, HostedRequest, HostedResponse, HostedScope as WireScope, PeerCredential,
    PeerRole, ServiceConfig, ServiceHandler, TransportError,
};
use pqvcs_hosted_service::admission::{
    ControlCredential, FixtureControlDomain, PinnedApprovalKeys, ScopedServiceAdmission,
    SignedRevisionInputs,
};
use pqvcs_hosted_service::daemon_backup::{
    encode_bytes_field, encode_key_field, encode_request as encode_backup_request,
    encode_signed_safety_floors, encode_u64_field, BackupCustodyCoverageCustodian,
    BackupCustodyDaemon, BackupCustodyReceiptVerifier, BackupCustodyService, ACTION_PUT_FLOORS,
    ACTION_PUT_KEY, BACKUP_RESPONSE_TAG,
};
use pqvcs_hosted_service::ingress::{
    with_control_plane_scope_admission, ControlPlaneAdmissionContext, EncryptedIntakeListener,
    IngressContextProvider, IngressError, IngressEvaluationSnapshot, IngressEvaluationView,
    PayloadScopeError, PayloadScopeExtractor, ProductionDispatcher,
};
use pqvcs_hosted_service::operations::{FileOperationsSink, ServiceOperationsAdapter};
use pqvcs_hosted_service::operators::{IndependentOperatorBinding, IndependentOperatorBindings};
use pqvcs_hosted_service::recovery::RecoveryCoordinator;
use pqvcs_hosted_service::{
    hosted_scope_digest, ControlPlaneOperationsAudit, ControlPlaneService, ARCHIVE_STATE_SUBJECT,
};
use pqvcs_hosted_store::custody::{
    cover_journal_entry_before_ack, cover_journal_entry_before_ack_with_digest, CoverageCustodian,
    CoverageReceiptVerifier, CustodyAcknowledgement, CustodyOperator, CustodyOperatorSeparation,
    PendingCustodyAcknowledgement,
};
use pqvcs_hosted_store::recovery::{
    RecoveryKeyCustody, RecoveryStore, SafetyFloorAuthenticator, SafetyFloors, SealedJournalEntry,
    SignedSafetyFloors,
};
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedCommitReceipt, FencedResolution, FencedTransactionStore, OperationIntent,
    OperationRequest, TransactionCoordinator, TransactionCoverage, TransactionDisposition,
    TransactionFailure,
};
use pqvcs_hosted_store::{HostedAuditReplay, HostedStateStore, PgHostedStore, StoreConfig};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::PublicKeyFile;
use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{put_b, put_u64, Reader};
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_ops::hosted_incident::{IncidentRole, OnCallSchedule, OnCallSlot};
use pqvcs_server_ops::hosted_operations::{
    AuditAction, AuditAtomicCommitter, AuditChain, AuditCommitReceipt, AuditEvent, AuditEventFact,
    AuditOutcome, HostedOperationsError, OperationsSink, ScopedMutationFact,
};
use pqvcs_server_proofs::change_proof::sha384;
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, HostedRepositoryIdentity, HostedScope as CoreScope,
};
use serde_json::Value;

const CONFIG_SCHEMA: &str = "pqvcs/m8-production-service-config/v1";
const AUDIT_SUBJECT: &[u8] = b"hosted-service-operations-audit";
const AUDIT_HEAD_TAG: &[u8] = b"pqvcs/hosted-service-operations-audit/v2\0";

fn audit_journal_head(entry_count: u64) -> Vec<u8> {
    let mut out = AUDIT_HEAD_TAG.to_vec();
    put_u64(&mut out, entry_count);
    out
}

fn fail<T>(code: &'static str, field: impl AsRef<str>) -> Result<T, String> {
    Err(format!("{code}: {}", field.as_ref()))
}

fn obj<'a>(value: &'a Value, field: &str) -> Result<&'a Value, String> {
    value
        .get(field)
        .ok_or_else(|| format!("ERR_M8_SERVICE_CONFIG: missing {field}"))
}

fn object<'a>(value: &'a Value, field: &str) -> Result<&'a Value, String> {
    let value = obj(value, field)?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(format!("ERR_M8_SERVICE_CONFIG: {field} must be an object"))
    }
}

fn array<'a>(value: &'a Value, field: &str) -> Result<&'a [Value], String> {
    obj(value, field)?
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| format!("ERR_M8_SERVICE_CONFIG: {field} must be an array"))
}

fn string(value: &Value, field: &str) -> Result<String, String> {
    obj(value, field)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("ERR_M8_SERVICE_CONFIG: {field} must be a string"))
}

fn boolean(value: &Value, field: &str) -> Result<bool, String> {
    obj(value, field)?
        .as_bool()
        .ok_or_else(|| format!("ERR_M8_SERVICE_CONFIG: {field} must be a boolean"))
}

fn integer(value: &Value, field: &str) -> Result<u64, String> {
    obj(value, field)?
        .as_u64()
        .ok_or_else(|| format!("ERR_M8_SERVICE_CONFIG: {field} must be an unsigned integer"))
}

fn hex_bytes_direct(text: &str, field: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            format!("{field} must be lowercase hex"),
        );
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).expect("validated hex");
        let lo = (pair[1] as char).to_digit(16).expect("validated hex");
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn hex_bytes(value: &Value, field: &str) -> Result<Vec<u8>, String> {
    hex_bytes_direct(&string(value, field)?, field)
}

fn fixed_hex<const N: usize>(value: &Value, field: &str) -> Result<[u8; N], String> {
    hex_bytes(value, field)?
        .try_into()
        .map_err(|_| format!("ERR_M8_SERVICE_CONFIG: {field} must be {} bytes", N))
}

fn fixed_hex_array<const N: usize>(
    values: &[Value],
    field: &str,
) -> Result<BTreeSet<[u8; N]>, String> {
    values
        .iter()
        .map(|value| {
            let text = value.as_str().ok_or_else(|| {
                format!("ERR_M8_SERVICE_CONFIG: {field} entries must be lowercase hex strings")
            })?;
            hex_bytes_direct(text, field)?
                .try_into()
                .map_err(|_| format!("ERR_M8_SERVICE_CONFIG: {field} must be {} bytes", N))
        })
        .collect()
}

fn resolve_path(base: &Path, text: &str) -> Result<PathBuf, String> {
    if text.is_empty() || text.contains('\0') {
        return fail("ERR_M8_SERVICE_CONFIG", "path is empty or contains NUL");
    }
    let path = PathBuf::from(text);
    Ok(if path.is_absolute() {
        path
    } else {
        base.join(path)
    })
}

fn read_file(base: &Path, text: &str, field: &str) -> Result<Vec<u8>, String> {
    let path = resolve_path(base, text)?;
    fs::read(&path).map_err(|_| format!("ERR_M8_SERVICE_PREREQUISITE: cannot read {field}"))
}

fn parse_wire_scope(value: &Value, _field: &str) -> Result<WireScope, String> {
    let team = fixed_hex::<16>(value, "teamHex")?;
    let repository = fixed_hex::<16>(value, "repositoryHex")?;
    let authority = fixed_hex::<16>(value, "authorityJournalHex")?;
    let target_log = fixed_hex::<16>(value, "targetLogHex")?;
    let target = string(value, "target")?;
    WireScope::new(team, repository, authority, target_log, target)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid wire scope".to_owned())
}

fn core_scope(wire: &WireScope, value: &Value) -> Result<CoreScope, String> {
    let repository = HostedRepositoryIdentity::new(
        wire.repository,
        integer(value, "repositoryFormat")?,
        string(value, "repositoryHashAlgorithm")?.into_bytes(),
        string(value, "repositorySignatureProfile")?.into_bytes(),
    )
    .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid repository identity".to_owned())?;
    CoreScope::new(
        wire.team,
        repository,
        wire.authority_journal,
        wire.target_log,
        wire.target.clone().into_bytes(),
    )
    .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid core scope".to_owned())
}

fn parse_scope_pair(value: &Value) -> Result<(WireScope, CoreScope), String> {
    let wire = parse_wire_scope(value, "scope")?;
    let core = core_scope(&wire, value)?;
    Ok((wire, core))
}

fn decode_embedded_wire_key(bytes: &[u8]) -> Result<WireScope, PayloadScopeError> {
    let mut reader = Reader::new(bytes);
    let team = reader.d().map_err(|_| PayloadScopeError::Malformed)?;
    let repository = reader.d().map_err(|_| PayloadScopeError::Malformed)?;
    let authority = reader.d().map_err(|_| PayloadScopeError::Malformed)?;
    let target_log = reader.d().map_err(|_| PayloadScopeError::Malformed)?;
    let target = reader.b().map_err(|_| PayloadScopeError::Malformed)?.bytes;
    let target = std::str::from_utf8(target).map_err(|_| PayloadScopeError::Malformed)?;
    WireScope::new(team, repository, authority, target_log, target)
        .map_err(|_| PayloadScopeError::Malformed)
}

/// Production control-plane embedded-scope extractor. It performs no payload
/// mutation and runs only after admission has already passed.
#[derive(Debug, Default, Clone, Copy)]
struct ControlPlaneScopeExtractor;

impl PayloadScopeExtractor for ControlPlaneScopeExtractor {
    fn extract_scope(
        &self,
        operation: &str,
        payload: &[u8],
    ) -> Result<Option<WireScope>, PayloadScopeError> {
        match operation {
            "policy-fetch" | "policy-sync" => Ok(None),
            "policy-publish" => {
                let mut reader = Reader::new(payload);
                let key = reader.b().map_err(|_| PayloadScopeError::Malformed)?.bytes;
                decode_embedded_wire_key(key).map(Some)
            }
            "review" => {
                let mut reader = Reader::new(payload);
                let _op = reader.u64().map_err(|_| PayloadScopeError::Malformed)?;
                let key = reader.b().map_err(|_| PayloadScopeError::Malformed)?.bytes;
                decode_embedded_wire_key(key).map(Some)
            }
            _ => Ok(None),
        }
    }
}

/// Shared control-plane handler used by both the live admission provider and
/// the production dispatcher. All requests still pass through the same durable
/// service implementation; the `Arc` only shares ownership inside this process.
struct SharedControlPlane {
    service: Arc<ControlPlaneService<PgHostedStore>>,
    lifecycle_exit: Arc<m8_service_ext::w3_life_exit::LifecycleExitHandler>,
    ops_dr_recovery: Arc<Mutex<RecoveryCoordinator>>,
    ops_dr_rollout: Arc<Mutex<pqvcs_hosted_service::recovery::CanaryRolloutController>>,
    reread_store: Arc<Mutex<PgHostedStore>>,
    reread_scope: WireScope,
}

impl ServiceHandler for SharedControlPlane {
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle_authenticated(role, "", request)
    }

    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if m8_service_ext::w3_life_exit::handles_operation(&request.operation) {
            return self
                .lifecycle_exit
                .handle_authenticated(role, identity, request);
        }
        if m8_service_ext::w3_ops_dr::is_w3_ops_dr_operation(&request.operation) {
            return m8_service_ext::w3_ops_dr::handle_w3_ops_dr_request(
                role,
                &request,
                &self.ops_dr_recovery,
                &self.ops_dr_rollout,
            );
        }
        if m8_service_ext::w3_witness_prot::WITNESS_PROTECTED_OPERATIONS
            .contains(&request.operation.as_str())
        {
            let mut guard = self.reread_store.lock().map_err(|_| {
                TransportError::Rejected("ERR_M8_SERVICE_INTERNAL: reread store lock".to_owned())
            })?;
            return m8_service_ext::w3_witness_prot::handle_witness_protected_request(
                &mut guard,
                &self.reread_scope,
                identity,
                &request,
            );
        }
        self.service.handle_authenticated(role, identity, request)
    }
}

const MUTATION_GATE_SUBJECT: &[u8] = b"hosted-mutation-custody-gate";
const R_GET: u64 = 20;
const R_LIST: u64 = 21;

fn is_mutating_request(request: &HostedRequest) -> bool {
    if m8_service_ext::w3_life_exit::handles_operation(&request.operation) {
        return m8_service_ext::w3_life_exit::is_mutating_operation(&request.operation);
    }
    match request.operation.as_str() {
        "policy-publish" => true,
        "review" => {
            let mut reader = Reader::new(&request.payload);
            match reader.u64() {
                Ok(op) => !matches!(op, R_GET | R_LIST),
                Err(_) => true,
            }
        }
        _ => false,
    }
}

fn control_plane_transactional_request(request: &HostedRequest) -> bool {
    match request.operation.as_str() {
        "enroll" | "policy-publish" => true,
        "review" => {
            let mut reader = Reader::new(&request.payload);
            match reader.u64() {
                Ok(op) => !matches!(op, R_GET | R_LIST),
                Err(_) => false,
            }
        }
        _ => false,
    }
}

fn audit_action_for(operation: &str) -> AuditAction {
    match operation {
        "enroll" => AuditAction::Enroll,
        "policy-publish" => AuditAction::PolicyPublish,
        "archive" => AuditAction::Archive,
        "export" => AuditAction::Export,
        "download" => AuditAction::Download,
        "cancel" => AuditAction::Lifecycle,
        "retire" => AuditAction::Retire,
        "purge" => AuditAction::Purge,
        _ => AuditAction::EvidenceWrite,
    }
}

fn audit_subject_for(operation: &str) -> &'static [u8] {
    if m8_service_ext::w3_life_exit::handles_operation(operation) {
        ARCHIVE_STATE_SUBJECT
    } else {
        MUTATION_GATE_SUBJECT
    }
}

fn actor_alias(scope_digest: &[u8; 48], identity: &str) -> [u8; 16] {
    let mut preimage = b"pqvcs/hosted-mutation-gate-actor/v1\0".to_vec();
    preimage.extend_from_slice(scope_digest);
    put_u64(&mut preimage, identity.len() as u64);
    preimage.extend_from_slice(identity.as_bytes());
    let digest = sha384(&preimage);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn mutation_gate_effect_digest(
    operation: &str,
    request_id: &[u8],
    request_digest: &[u8; 48],
    revision: u64,
) -> [u8; 48] {
    let mut preimage = b"pqvcs/hosted-mutation-gate-effect/v1\0".to_vec();
    put_u64(&mut preimage, operation.len() as u64);
    preimage.extend_from_slice(operation.as_bytes());
    put_u64(&mut preimage, request_id.len() as u64);
    preimage.extend_from_slice(request_id);
    preimage.extend_from_slice(request_digest);
    put_u64(&mut preimage, revision);
    sha384(&preimage)
}

fn decode_audit_payloads(payloads: &[Vec<u8>]) -> Result<Vec<AuditEvent>, String> {
    payloads
        .iter()
        .map(|payload| {
            AuditEvent::decode(payload)
                .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: operations audit decode".to_owned())
        })
        .collect()
}

/// Fail-closed safety-floor authenticator placeholder used when no external
/// floor pin verifier is bound in the local synthetic service config.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
struct UnconfiguredFloorAuth;

#[cfg(test)]
impl SafetyFloorAuthenticator for UnconfiguredFloorAuth {
    fn verify(&self, _signing_bytes: &[u8], _signature: &[u8]) -> bool {
        false
    }
}

/// Fail-closed key-custody placeholder used when no external KMS/HSM custody
/// port is bound in the local synthetic service config.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
struct UnconfiguredKeyCustody;

#[cfg(test)]
impl RecoveryKeyCustody for UnconfiguredKeyCustody {
    fn active_key_version(
        &self,
        _scope: &[u8; 48],
    ) -> Result<u64, pqvcs_hosted_store::recovery::RecoveryError> {
        Err(pqvcs_hosted_store::recovery::RecoveryError::KeyUnavailable)
    }

    fn key_available(&self, _scope: &[u8; 48], _version: u64) -> bool {
        false
    }

    fn encrypt(
        &self,
        _scope: &[u8; 48],
        _version: u64,
        _aad: &[u8],
        _plaintext: &[u8],
    ) -> Result<Vec<u8>, pqvcs_hosted_store::recovery::RecoveryError> {
        Err(pqvcs_hosted_store::recovery::RecoveryError::KeyUnavailable)
    }

    fn decrypt(
        &self,
        _scope: &[u8; 48],
        _version: u64,
        _aad: &[u8],
        _ciphertext: &[u8],
    ) -> Result<Vec<u8>, pqvcs_hosted_store::recovery::RecoveryError> {
        Err(pqvcs_hosted_store::recovery::RecoveryError::KeyUnavailable)
    }

    fn rotate_key(
        &self,
        _scope: &[u8; 48],
        _previous_version: u64,
        _next_version: u64,
    ) -> Result<
        pqvcs_hosted_store::recovery::WrappedRecoveryKey,
        pqvcs_hosted_store::recovery::RecoveryError,
    > {
        Err(pqvcs_hosted_store::recovery::RecoveryError::KeyUnavailable)
    }
}

/// HMAC-authenticated safety-floor pins for the isolated synthetic custody
/// boundary. The verifier is still the established `SafetyFloorAuthenticator`
/// port; the symmetric fixture key never appears in logs or diagnostics.
struct HmacFloorAuth {
    key: hmac::Key,
}

impl HmacFloorAuth {
    fn new(secret: &[u8]) -> Result<Self, String> {
        if !(32..=256).contains(&secret.len()) {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "backupCustody.floorSecretFile must contain 32..=256 bytes",
            );
        }
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA384, secret),
        })
    }

    fn sign(&self, bytes: &[u8]) -> Vec<u8> {
        hmac::sign(&self.key, bytes).as_ref().to_vec()
    }
}

impl SafetyFloorAuthenticator for HmacFloorAuth {
    fn verify(&self, signing_bytes: &[u8], signature: &[u8]) -> bool {
        hmac::verify(&self.key, signing_bytes, signature).is_ok()
    }
}

/// Scoped AES-256-GCM recovery-key custody for the synthetic local service.
/// The key bytes are loaded from operator-pinned disposable fixture material
/// and are never emitted. Unknown scopes/versions and rotation fail closed.
struct ScopedRecoveryKeyCustody {
    scope: [u8; 48],
    version: u64,
    key: [u8; 32],
}

impl ScopedRecoveryKeyCustody {
    fn new(scope: [u8; 48], version: u64, key_bytes: &[u8]) -> Result<Self, String> {
        if version == 0 {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "backupCustody.recoveryKeyVersion must be nonzero",
            );
        }
        let key: [u8; 32] = key_bytes.try_into().map_err(|_| {
            "ERR_M8_SERVICE_CONFIG: backupCustody.recoveryKeyFile must contain exactly 32 bytes"
                .to_owned()
        })?;
        Ok(Self {
            scope,
            version,
            key,
        })
    }

    fn available(&self, scope: &[u8; 48], version: u64) -> bool {
        *scope == self.scope && version == self.version
    }
}

impl RecoveryKeyCustody for ScopedRecoveryKeyCustody {
    fn active_key_version(
        &self,
        scope: &[u8; 48],
    ) -> Result<u64, pqvcs_hosted_store::recovery::RecoveryError> {
        if *scope == self.scope {
            Ok(self.version)
        } else {
            Err(pqvcs_hosted_store::recovery::RecoveryError::KeyUnavailable)
        }
    }

    fn key_available(&self, scope: &[u8; 48], version: u64) -> bool {
        self.available(scope, version)
    }

    fn encrypt(
        &self,
        scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, pqvcs_hosted_store::recovery::RecoveryError> {
        use pqvcs_hosted_store::recovery::RecoveryError;
        if !self.available(scope, version) {
            return Err(RecoveryError::KeyUnavailable);
        }
        let key = RandomizedNonceKey::new(&AES_256_GCM, &self.key)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let mut in_out = plaintext.to_vec();
        let nonce = key
            .seal_in_place_append_tag(Aad::from(aad), &mut in_out)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let mut out = nonce.as_ref().to_vec();
        out.extend_from_slice(&in_out);
        Ok(out)
    }

    fn decrypt(
        &self,
        scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, pqvcs_hosted_store::recovery::RecoveryError> {
        use pqvcs_hosted_store::recovery::RecoveryError;
        if !self.available(scope, version) {
            return Err(RecoveryError::KeyUnavailable);
        }
        if ciphertext.len() <= 12 + AES_256_GCM.tag_len() {
            return Err(RecoveryError::Malformed("aead ciphertext"));
        }
        let key = RandomizedNonceKey::new(&AES_256_GCM, &self.key)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let nonce = Nonce::try_assume_unique_for_key(&ciphertext[..12])
            .map_err(|_| RecoveryError::Malformed("aead nonce"))?;
        let mut in_out = ciphertext[12..].to_vec();
        let opened = key
            .open_in_place(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| RecoveryError::KeyUnavailable)?;
        Ok(opened.to_vec())
    }

    fn rotate_key(
        &self,
        _scope: &[u8; 48],
        _previous_version: u64,
        _next_version: u64,
    ) -> Result<
        pqvcs_hosted_store::recovery::WrappedRecoveryKey,
        pqvcs_hosted_store::recovery::RecoveryError,
    > {
        Err(pqvcs_hosted_store::recovery::RecoveryError::KeyUnavailable)
    }
}

fn load_public_key(
    base: &Path,
    path: &str,
    field: &str,
) -> Result<pqvcs_kernel_primitives::crypto::PublicKey, String> {
    let bytes = read_file(base, path, field)?;
    Ok(PublicKeyFile::decode(&bytes)
        .map_err(|_| format!("ERR_M8_SERVICE_CONFIG: {field} must be a canonical public key file"))?
        .key)
}

fn load_pinned_approval_keys(
    base: &Path,
    admission_config: &Value,
) -> Result<PinnedApprovalKeys, String> {
    let signer_paths = array(admission_config, "signerPublicKeyFiles")?;
    if signer_paths.is_empty() || signer_paths.len() > 32 {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "admission.signerPublicKeyFiles must contain 1..=32 entries",
        );
    }
    let mut signer_keys = Vec::with_capacity(signer_paths.len());
    for value in signer_paths {
        let path = value.as_str().ok_or_else(|| {
            "ERR_M8_SERVICE_CONFIG: admission.signerPublicKeyFiles entries must be paths".to_owned()
        })?;
        signer_keys.push(load_public_key(
            base,
            path,
            "admission.signerPublicKeyFiles[]",
        )?);
    }
    let consent_key = load_public_key(
        base,
        &string(admission_config, "tenantConsentPublicKeyFile")?,
        "admission.tenantConsentPublicKeyFile",
    )?;
    Ok(PinnedApprovalKeys::new(signer_keys, consent_key))
}

fn parse_backup_response(response: &HostedResponse, expected_action: u64) -> Result<(), String> {
    if !matches!(
        response.outcome.as_str(),
        "host-accepted" | "host-inert-retry"
    ) {
        return fail(
            "ERR_M8_SERVICE_PREREQUISITE",
            format!("backup custody bootstrap outcome {}", response.outcome),
        );
    }
    let mut reader = Reader::new(&response.result);
    reader
        .tag(BACKUP_RESPONSE_TAG)
        .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: backup custody bootstrap response".to_owned())?;
    let action = reader
        .u64()
        .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: backup custody bootstrap action".to_owned())?;
    if action != expected_action {
        return fail(
            "ERR_M8_SERVICE_PREREQUISITE",
            "backup custody bootstrap action mismatch",
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn seed_backup_custody(
    service: &Arc<BackupCustodyService>,
    wire_scope: &WireScope,
    scope_digest: [u8; 48],
    key_version: u64,
    recovery_key: &[u8],
    floor_auth: &HmacFloorAuth,
    floor_revision: u64,
) -> Result<(), String> {
    if floor_revision == 0 {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "backupCustody.floorRevision must be nonzero",
        );
    }
    let daemon_scope = pqvcs_hosted_service::ingress::canonical_scope_digest(wire_scope);
    let key_payload = encode_backup_request(ACTION_PUT_KEY, |out| {
        encode_key_field(out, &daemon_scope);
        encode_u64_field(out, key_version);
        encode_bytes_field(out, recovery_key);
    });
    let key_response = service
        .handle_authenticated(
            PeerRole::Client,
            "production-service-bootstrap",
            HostedRequest {
                scope: wire_scope.clone(),
                operation: "archive".to_owned(),
                request_id: b"backup-bootstrap-key-v1".to_vec(),
                expected_revision: 0,
                payload: key_payload,
            },
        )
        .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: backup custody key seed".to_owned())?;
    parse_backup_response(&key_response, ACTION_PUT_KEY)?;

    let mut signed = SignedSafetyFloors {
        scope: scope_digest,
        floors: SafetyFloors::zero(),
        signature: Vec::new(),
    };
    signed.signature = floor_auth.sign(&signed.signing_bytes());
    let floor_payload = encode_backup_request(ACTION_PUT_FLOORS, |out| {
        encode_key_field(out, &daemon_scope);
        encode_u64_field(out, floor_revision);
        encode_bytes_field(out, &encode_signed_safety_floors(&signed));
    });
    let floor_response = service
        .handle_authenticated(
            PeerRole::Client,
            "production-service-bootstrap",
            HostedRequest {
                scope: wire_scope.clone(),
                operation: "archive".to_owned(),
                request_id: b"backup-bootstrap-floors-v1".to_vec(),
                expected_revision: 0,
                payload: floor_payload,
            },
        )
        .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: backup custody floor seed".to_owned())?;
    parse_backup_response(&floor_response, ACTION_PUT_FLOORS)
}

fn validate_recovery_scope_key(
    recovery_scope: [u8; 48],
    store_scope_key: [u8; 48],
) -> Result<(), String> {
    if recovery_scope != store_scope_key {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "recovery.scopeDigestHex must equal the primary hosted store scope key",
        );
    }
    Ok(())
}

fn custody_operator(value: &Value, index: usize) -> Result<CustodyOperator, String> {
    let field = |name: &str| format!("operators[{index}].{name}");
    Ok(CustodyOperator {
        operator: fixed_hex::<16>(value, &field("operatorHex"))?,
        administration_domain: fixed_hex::<16>(value, &field("administrationDomainHex"))?,
        access_domain: fixed_hex::<16>(value, &field("accessDomainHex"))?,
        failure_domain: fixed_hex::<16>(value, &field("failureDomainHex"))?,
    })
}

fn custody_separation(operator_values: &[Value]) -> Result<CustodyOperatorSeparation, String> {
    if operator_values.len() < 6 {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "backup custody requires at least six independently configured operators",
        );
    }
    CustodyOperatorSeparation::new(
        custody_operator(&operator_values[0], 0)?,
        custody_operator(&operator_values[1], 1)?,
        custody_operator(&operator_values[2], 2)?,
        custody_operator(&operator_values[3], 3)?,
        custody_operator(&operator_values[4], 4)?,
        custody_operator(&operator_values[5], 5)?,
    )
    .map_err(|error| format!("ERR_M8_SERVICE_CONFIG: custody operator separation {error}"))
}

/// Coverage adapter invoked by [`TransactionCoordinator`] before any mutation
/// may be acknowledged. It runs [`cover_journal_entry_before_ack`] and binds the
/// resulting receipt via [`PendingCustodyAcknowledgement::acknowledge`].
struct CustodyBeforeAckCoverage<R, Cu, F, K, V> {
    scope: [u8; 48],
    recovery_store: R,
    custodian: Cu,
    floor_auth: F,
    keys: K,
    receipt_verifier: V,
    separation: CustodyOperatorSeparation,
    key_version: u64,
    floors: SafetyFloors,
    last_acknowledgement: Option<CustodyAcknowledgement>,
    last_covered_receipt: Option<FencedCommitReceipt>,
}

enum CoveredEntryLookup {
    Found {
        matched: Box<SealedJournalEntry>,
        head: Box<SealedJournalEntry>,
    },
    Absent,
    CorruptOrUnavailable,
}

fn commit_coverage_digest(commit: &FencedCommitReceipt) -> [u8; 48] {
    let mut preimage = Vec::from(b"pqvcs/m8/custody-commit-coverage/v1\0".as_slice());
    preimage.extend_from_slice(&commit.revision.to_be_bytes());
    preimage.extend_from_slice(&commit.fence.get().to_be_bytes());
    preimage.extend_from_slice(&commit.state_digest);
    preimage.extend_from_slice(&commit.audit_digest);
    preimage.extend_from_slice(&commit.outbox_digest);
    preimage.extend_from_slice(&commit.quota_digest);
    preimage.extend_from_slice(&commit.effect_digest);
    sha384(&preimage)
}

impl<R, Cu, F, K, V> CustodyBeforeAckCoverage<R, Cu, F, K, V>
where
    R: RecoveryStore,
    Cu: CoverageCustodian,
    F: SafetyFloorAuthenticator,
    K: RecoveryKeyCustody,
    V: CoverageReceiptVerifier,
{
    fn read_single_entry(
        &mut self,
        sequence: u64,
    ) -> Result<Option<SealedJournalEntry>, StorageFailure> {
        let entries = match self
            .recovery_store
            .read_recovery_journal(sequence, sequence)
        {
            Ok(entries) => entries,
            Err(StorageFailure::Corrupted) => return Ok(None),
            Err(err) => return Err(err),
        };
        let Ok([entry]): Result<[SealedJournalEntry; 1], _> = entries.try_into() else {
            return Ok(None);
        };
        if entry.sequence != sequence {
            return Ok(None);
        }
        Ok(Some(entry))
    }

    fn lookup_covered_entry(
        &mut self,
        local_head: pqvcs_hosted_store::recovery::RecoveryJournalHead,
        expected_digest: &[u8; 48],
    ) -> Result<CoveredEntryLookup, StorageFailure> {
        if local_head.sequence == 0 {
            return Ok(CoveredEntryLookup::Absent);
        }

        let lookup = self
            .recovery_store
            .lookup_recovery_journal_digest(expected_digest)?;

        if let Some(matched_seq) = lookup.matched_sequence {
            if matched_seq == 0 || matched_seq > local_head.sequence {
                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
            }
            let Some(matched) = self.read_single_entry(matched_seq)? else {
                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
            };
            let Ok(plaintext) = matched.open(&self.scope, &self.keys) else {
                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
            };
            if plaintext.as_slice() != expected_digest.as_slice() {
                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
            }
            let head = if matched_seq == local_head.sequence {
                if matched.entry_hash != local_head.hash {
                    return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                }
                matched.clone()
            } else {
                let Some(head) = self.read_single_entry(local_head.sequence)? else {
                    return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                };
                if head.sequence != local_head.sequence || head.entry_hash != local_head.hash {
                    return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                }
                head
            };
            return Ok(CoveredEntryLookup::Found {
                matched: Box::new(matched),
                head: Box::new(head),
            });
        }

        let unindexed_end = match lookup.lowest_indexed_sequence {
            Some(1) => return Ok(CoveredEntryLookup::Absent),
            Some(0) => return Ok(CoveredEntryLookup::CorruptOrUnavailable),
            Some(min) if min > local_head.sequence => {
                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
            }
            Some(min) => min - 1,
            None => local_head.sequence,
        };

        const CHUNK: u64 = 64;
        let mut end = unindexed_end;
        let mut head_entry: Option<SealedJournalEntry> = None;
        while end > 0 {
            let start = end.saturating_sub(CHUNK - 1).max(1);
            let entries = match self.recovery_store.read_recovery_journal(start, end) {
                Ok(entries) => entries,
                Err(StorageFailure::Corrupted) => {
                    return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                }
                Err(err) => return Err(err),
            };
            let expected_len = usize::try_from(end - start + 1).unwrap_or(usize::MAX);
            if entries.len() != expected_len {
                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
            }
            if head_entry.is_none() && end == local_head.sequence {
                let Some(last) = entries.last() else {
                    return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                };
                if last.sequence != local_head.sequence || last.entry_hash != local_head.hash {
                    return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                }
                head_entry = Some(last.clone());
            }
            let mut backfill = Vec::with_capacity(entries.len());
            for entry in entries.iter().rev() {
                let Ok(plaintext) = entry.open(&self.scope, &self.keys) else {
                    return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                };
                if let Ok(digest) = <[u8; 48]>::try_from(plaintext.as_slice()) {
                    backfill.push((digest, entry.sequence));
                }
                if plaintext.as_slice() == expected_digest.as_slice() {
                    self.recovery_store
                        .record_recovery_journal_digests(&backfill)?;
                    let head = match head_entry {
                        Some(head) => head,
                        None => {
                            let Some(head) = self.read_single_entry(local_head.sequence)? else {
                                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                            };
                            if head.sequence != local_head.sequence
                                || head.entry_hash != local_head.hash
                            {
                                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                            }
                            head
                        }
                    };
                    return Ok(CoveredEntryLookup::Found {
                        matched: Box::new(entry.clone()),
                        head: Box::new(head),
                    });
                }
            }
            self.recovery_store
                .record_recovery_journal_digests(&backfill)?;
            end = start.saturating_sub(1);
        }
        Ok(CoveredEntryLookup::Absent)
    }

    fn verify_and_acknowledge(
        &mut self,
        commit: &FencedCommitReceipt,
        entry: &SealedJournalEntry,
        coverage_digest: Option<&[u8; 48]>,
    ) -> Result<bool, StorageFailure> {
        let coverage = match coverage_digest {
            Some(digest) => cover_journal_entry_before_ack_with_digest(
                &mut self.recovery_store,
                &self.custodian,
                &self.floor_auth,
                &self.keys,
                &self.receipt_verifier,
                &self.separation,
                entry,
                digest,
            ),
            None => cover_journal_entry_before_ack(
                &mut self.recovery_store,
                &self.custodian,
                &self.floor_auth,
                &self.keys,
                &self.receipt_verifier,
                &self.separation,
                entry,
            ),
        };
        let Ok(coverage) = coverage else {
            return Ok(false);
        };
        let pending =
            PendingCustodyAcknowledgement::new(entry.scope, entry.sequence, entry.entry_hash);
        match pending.acknowledge(&coverage) {
            Ok(ack) => {
                self.last_acknowledgement = Some(ack);
                self.last_covered_receipt = Some(commit.clone());
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }
}

impl<R, Cu, F, K, V> TransactionCoverage for CustodyBeforeAckCoverage<R, Cu, F, K, V>
where
    R: RecoveryStore,
    Cu: CoverageCustodian,
    F: SafetyFloorAuthenticator,
    K: RecoveryKeyCustody,
    V: CoverageReceiptVerifier,
{
    fn covers_commit(&mut self, commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
        let expected_digest = commit_coverage_digest(commit);
        let local_head = self.recovery_store.recovery_journal_head()?;

        // Check durable local recovery journal first so retries after restart or
        // interleaved commits never append duplicate recovery-journal entries.
        match self.lookup_covered_entry(local_head, &expected_digest)? {
            CoveredEntryLookup::Found { matched, head } => {
                if matched.sequence < head.sequence {
                    let Ok(remote) = self.custodian.read_journal(
                        &self.scope,
                        matched.sequence,
                        matched.sequence,
                    ) else {
                        return Ok(false);
                    };
                    if remote.as_slice() != std::slice::from_ref(matched.as_ref()) {
                        return Ok(false);
                    }
                }
                return self.verify_and_acknowledge(commit, &head, None);
            }
            CoveredEntryLookup::CorruptOrUnavailable => return Ok(false),
            CoveredEntryLookup::Absent => {}
        }

        let independent_head = match self.custodian.journal_head(&self.scope) {
            Ok(head) => head,
            Err(_) => return Ok(false),
        };
        let Some(next_sequence) = local_head.sequence.checked_add(1) else {
            return Ok(false);
        };

        // If independent custody already holds the next entry from a prior
        // attempt that failed before local journal append, reuse that exact
        // sealed copy once its decrypted payload matches this commit instead of
        // re-sealing with a fresh random nonce.
        let entry = if independent_head.sequence == next_sequence {
            let Ok(remote_entries) =
                self.custodian
                    .read_journal(&self.scope, next_sequence, next_sequence)
            else {
                return Ok(false);
            };
            let [remote]: [SealedJournalEntry; 1] = match remote_entries.try_into() {
                Ok(pair) => pair,
                Err(_) => return Ok(false),
            };
            if remote.scope != self.scope
                || remote.sequence != next_sequence
                || remote.previous_hash != local_head.hash
                || remote.entry_hash != independent_head.hash
            {
                return Ok(false);
            }
            let Ok(plaintext) = remote.open(&self.scope, &self.keys) else {
                return Ok(false);
            };
            if plaintext.as_slice() != expected_digest.as_slice() {
                return Ok(false);
            }
            remote
        } else {
            SealedJournalEntry::seal(
                self.scope,
                next_sequence,
                local_head.hash,
                self.key_version,
                self.floors,
                &expected_digest,
                &self.keys,
            )
            .map_err(|_| StorageFailure::Corrupted)?
        };

        self.verify_and_acknowledge(commit, &entry, Some(&expected_digest))
    }
}

type ProductionCustodyCoverage = CustodyBeforeAckCoverage<
    PgHostedStore,
    BackupCustodyCoverageCustodian,
    HmacFloorAuth,
    ScopedRecoveryKeyCustody,
    BackupCustodyReceiptVerifier,
>;
type ProductionTransactionCoordinator =
    TransactionCoordinator<PgHostedStore, ProductionCustodyCoverage>;

type AuditChainSource =
    Arc<dyn Fn() -> Result<BTreeMap<[u8; 48], AuditChain>, TransportError> + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct DurableCoordinates {
    revision: u64,
    fence: u64,
}

fn map_tx_failure(error: TransactionFailure) -> TransportError {
    let code = match error {
        TransactionFailure::Indeterminate => "ERR_M8_CUSTODY_INDETERMINATE",
        TransactionFailure::Conflict(_) => "ERR_M8_TX_CONFLICT",
        TransactionFailure::QuotaExceeded => "ERR_M8_TX_QUOTA",
        TransactionFailure::InvalidInput(_) => "ERR_M8_TX_INPUT",
        TransactionFailure::Unavailable => "ERR_M8_TX_UNAVAILABLE",
        TransactionFailure::Corrupted => "ERR_M8_TX_CORRUPTED",
    };
    TransportError::Rejected(format!("{code}: {error}"))
}
/// Composed production mutation gate enforcing transaction coordination,
/// custody-before-ack, mandatory audit commit and operational/recovery
/// boundaries before returning any mutation acknowledgement.
///
/// Any missing, unavailable or failed custody/transaction/audit check fails
/// closed so the caller never receives `host-accepted`.
struct ProductionMutationGate<H, C, S, St, Cv> {
    inner: H,
    scope_digest: [u8; 48],
    scope_digests: BTreeMap<WireScope, [u8; 48]>,
    commit_time_ms: u64,
    operations: Mutex<ServiceOperationsAdapter<C, S>>,
    audit_source: Option<AuditChainSource>,
    lifecycle_audit_source: Option<AuditChainSource>,
    operator_bindings: IndependentOperatorBindings,
    recovery: Mutex<RecoveryCoordinator>,
    coordinator: Mutex<Option<TransactionCoordinator<St, Cv>>>,
    coordinator_configured: bool,
    coordinates: Mutex<DurableCoordinates>,
    inline_lifecycle_transactions: bool,
}

impl<H, C, S, St, Cv> ProductionMutationGate<H, C, S, St, Cv>
where
    H: ServiceHandler,
    C: AuditAtomicCommitter,
    S: OperationsSink,
    St: FencedTransactionStore,
    Cv: TransactionCoverage,
{
    #[cfg(test)]
    fn new(
        inner: H,
        scope_digest: [u8; 48],
        commit_time_ms: u64,
        operations: ServiceOperationsAdapter<C, S>,
        operator_bindings: IndependentOperatorBindings,
        recovery: RecoveryCoordinator,
        coordinator: Option<TransactionCoordinator<St, Cv>>,
    ) -> Self {
        Self::with_coordinates(
            inner,
            scope_digest,
            commit_time_ms,
            operations,
            operator_bindings,
            recovery,
            coordinator,
            DurableCoordinates::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_coordinates(
        inner: H,
        scope_digest: [u8; 48],
        commit_time_ms: u64,
        operations: ServiceOperationsAdapter<C, S>,
        operator_bindings: IndependentOperatorBindings,
        recovery: RecoveryCoordinator,
        coordinator: Option<TransactionCoordinator<St, Cv>>,
        coordinates: DurableCoordinates,
    ) -> Self {
        Self {
            inner,
            scope_digest,
            scope_digests: BTreeMap::new(),
            commit_time_ms,
            operations: Mutex::new(operations),
            audit_source: None,
            lifecycle_audit_source: None,
            operator_bindings,
            recovery: Mutex::new(recovery),
            coordinator_configured: coordinator.is_some(),
            coordinator: Mutex::new(coordinator),
            coordinates: Mutex::new(coordinates),
            inline_lifecycle_transactions: false,
        }
    }

    fn with_inline_lifecycle_transactions(mut self) -> Self {
        self.inline_lifecycle_transactions = true;
        self
    }

    fn with_configured_scopes(
        mut self,
        configured_scopes: &BTreeMap<WireScope, CoreScope>,
    ) -> Result<Self, TransportError> {
        let mut map = BTreeMap::new();
        for (wire, core) in configured_scopes {
            map.insert(wire.clone(), hosted_scope_digest(core)?);
        }
        self.scope_digests = map;
        Ok(self)
    }

    fn with_audit_source(mut self, source: AuditChainSource) -> Result<Self, TransportError> {
        self.audit_source = Some(source);
        self.sync_inline_audit_chains()?;
        Ok(self)
    }

    fn with_lifecycle_audit_source(
        mut self,
        source: AuditChainSource,
    ) -> Result<Self, TransportError> {
        self.lifecycle_audit_source = Some(source);
        self.sync_inline_lifecycle_audit_chains()?;
        Ok(self)
    }

    fn sync_inline_audit_chains(&self) -> Result<(), TransportError> {
        let Some(source) = self.audit_source.as_ref() else {
            return Ok(());
        };
        let chains = source()?;
        if chains.is_empty() {
            return Ok(());
        }
        let mut ops = self
            .operations
            .lock()
            .map_err(|_| TransportError::Rejected("operations lock poisoned".to_owned()))?;
        for chain in chains.into_values() {
            ops.sync_audit_chain(chain)
                .map_err(|error| TransportError::Rejected(format!("ERR_M8_AUDIT_SYNC: {error}")))?;
        }
        Ok(())
    }

    fn sync_inline_lifecycle_audit_chains(&self) -> Result<(), TransportError> {
        let Some(source) = self.lifecycle_audit_source.as_ref() else {
            return Ok(());
        };
        let chains = source()?;
        if chains.is_empty() {
            return Ok(());
        }
        let mut ops = self
            .operations
            .lock()
            .map_err(|_| TransportError::Rejected("operations lock poisoned".to_owned()))?;
        for chain in chains.into_values() {
            ops.sync_lifecycle_audit_chain(chain).map_err(|error| {
                TransportError::Rejected(format!("ERR_M8_LIFECYCLE_AUDIT_SYNC: {error}"))
            })?;
        }
        Ok(())
    }

    fn resolve_request_scope_digest(
        &self,
        request: &HostedRequest,
    ) -> Result<[u8; 48], TransportError> {
        if let Some(digest) = self.scope_digests.get(&request.scope) {
            return Ok(*digest);
        }
        if request.operation == "enroll" {
            let mut reader = Reader::new(&request.payload);
            if let Ok(preview_bytes) = reader.b()
                && let Ok(preview) = EnrollmentPreview::decode(preview_bytes.bytes)
                && let Ok(target) = String::from_utf8(preview.scope.target.clone())
                && let Ok(wire) = WireScope::new(
                    preview.scope.team_id,
                    preview.scope.repository.repository_id,
                    preview.scope.authority_journal_id,
                    preview.scope.target_log_id,
                    target,
                )
                && wire == request.scope
            {
                return hosted_scope_digest(&preview.scope);
            }
        }
        if self.scope_digests.is_empty() {
            return Ok(self.scope_digest);
        }
        Err(TransportError::Rejected(
            "ERR_M8_SCOPE_UNKNOWN: unconfigured request scope".to_owned(),
        ))
    }

    fn commit_lifecycle_mutation_boundaries(
        &self,
        identity: &str,
        request: &HostedRequest,
        request_scope_digest: [u8; 48],
    ) -> Result<(), TransportError> {
        let mut coord_guard = self
            .coordinator
            .lock()
            .map_err(|_| TransportError::Rejected("coordinator lock poisoned".to_owned()))?;
        let Some(coordinator) = coord_guard.as_mut() else {
            return Err(TransportError::Rejected(
                "ERR_M8_CUSTODY_UNAVAILABLE: custody-before-ack pipeline not configured".to_owned(),
            ));
        };

        let request_digest = sha384(&request.payload);
        let expected_intent = OperationIntent {
            operation: request.operation.as_bytes().to_vec(),
            request_id: request.request_id.clone(),
            subject: MUTATION_GATE_SUBJECT.to_vec(),
            actor: identity.as_bytes().to_vec(),
            request_digest,
        };

        match coordinator
            .resolve_operation(&expected_intent.operation, &expected_intent.request_id)
            .map_err(map_tx_failure)?
        {
            FencedResolution::Committed { intent, receipt } => {
                if intent != expected_intent {
                    return Err(TransportError::Rejected(
                        "ERR_M8_TX_CONFLICT: fenced transaction conflict: reservation identity changed"
                            .to_owned(),
                    ));
                }
                let snapshot_coords = *self.coordinates.lock().map_err(|_| {
                    TransportError::Rejected("mutation coordinates lock poisoned".to_owned())
                })?;
                let retry_request = OperationRequest {
                    intent: expected_intent,
                    objects: Vec::new(),
                    commit: CommitInput {
                        expected_revision: snapshot_coords.revision,
                        expected_fence: FenceToken::new(snapshot_coords.fence),
                        state: receipt.state_digest.to_vec(),
                        result: receipt.result.clone(),
                        audit: receipt.audit_digest.to_vec(),
                        outbox: Vec::new(),
                        quota: Vec::new(),
                        journal_entry: None,
                        journal_backfill: Vec::new(),
                    },
                };
                let transaction = coordinator.execute(retry_request).map_err(map_tx_failure)?;
                let mut coords = self.coordinates.lock().map_err(|_| {
                    TransportError::Rejected("mutation coordinates lock poisoned".to_owned())
                })?;
                if transaction.receipt.revision > coords.revision {
                    coords.revision = transaction.receipt.revision;
                    coords.fence = transaction.receipt.fence.get();
                } else if transaction.receipt.revision == coords.revision {
                    coords.fence = coords.fence.max(transaction.receipt.fence.get());
                }
                return Ok(());
            }
            FencedResolution::Pending { intent, .. } => {
                if intent != expected_intent {
                    return Err(TransportError::Rejected(
                        "ERR_M8_TX_CONFLICT: fenced transaction conflict: pending reservation identity changed"
                            .to_owned(),
                    ));
                }
            }
            FencedResolution::Absent => {}
        }

        let snapshot_coords = *self.coordinates.lock().map_err(|_| {
            TransportError::Rejected("mutation coordinates lock poisoned".to_owned())
        })?;
        let next_revision = snapshot_coords.revision.checked_add(1).ok_or_else(|| {
            TransportError::Rejected("ERR_M8_TX_INPUT: mutation revision overflow".to_owned())
        })?;
        let subject_digest = sha384(audit_subject_for(&request.operation));
        let effect_digest = mutation_gate_effect_digest(
            &request.operation,
            &request.request_id,
            &request_digest,
            next_revision,
        );

        // 1. Commit mandatory audit event through ServiceOperationsAdapter
        // BEFORE mutating lifecycle state, enforcing active incident
        // write-freeze checks and failing closed on audit loss.
        let time_ms = self.commit_time_ms.max(next_revision);
        let fact = AuditEventFact {
            scope_digest: request_scope_digest,
            actor_alias: actor_alias(&request_scope_digest, identity),
            request_digest,
            action: audit_action_for(&request.operation),
            subject_digest,
            revision: next_revision,
            outcome: AuditOutcome::Accepted,
            time_ms,
        };
        let mutation = ScopedMutationFact {
            subject_digest,
            revision: next_revision,
            effect_digest,
        };
        let committed_audit = {
            let mut ops = self
                .operations
                .lock()
                .map_err(|_| TransportError::Rejected("operations lock poisoned".to_owned()))?;
            ops.commit_mutation(fact, mutation, time_ms)
                .map_err(|error| {
                    TransportError::Rejected(format!("ERR_M8_AUDIT_COMMIT: {error}"))
                })?
        };

        // 2. Execute fenced transaction + custody-before-ack coverage using the
        // exact durable (revision, fence) coordinates before inner mutation,
        // without holding self.coordinates or self.operations across I/O.
        let tx_request = OperationRequest {
            intent: expected_intent,
            objects: Vec::new(),
            commit: CommitInput {
                expected_revision: snapshot_coords.revision,
                expected_fence: FenceToken::new(snapshot_coords.fence),
                state: committed_audit.audit_event.payload().to_vec(),
                result: committed_audit.audit_event.digest().to_vec(),
                audit: committed_audit.audit_event.payload().to_vec(),
                outbox: Vec::new(),
                quota: Vec::new(),
                journal_entry: None,
                journal_backfill: Vec::new(),
            },
        };
        let transaction = coordinator.execute(tx_request).map_err(map_tx_failure)?;
        {
            let mut coords = self.coordinates.lock().map_err(|_| {
                TransportError::Rejected("mutation coordinates lock poisoned".to_owned())
            })?;
            if transaction.disposition == TransactionDisposition::Accepted
                || transaction.receipt.revision > coords.revision
            {
                coords.revision = transaction.receipt.revision;
                coords.fence = transaction.receipt.fence.get();
            }
        }
        drop(coord_guard);

        // Keep operator_bindings and recovery actively inspectable for Stage 2.
        let _ = &self.operator_bindings;
        let _recovery_quarantined = self
            .recovery
            .lock()
            .map_err(|_| TransportError::Rejected("recovery lock poisoned".to_owned()))?
            .traffic_quarantined();

        Ok(())
    }
}

impl<H, C, S, St, Cv> ServiceHandler for ProductionMutationGate<H, C, S, St, Cv>
where
    H: ServiceHandler,
    C: AuditAtomicCommitter + Send + 'static,
    S: OperationsSink + Send + 'static,
    St: FencedTransactionStore + Send + 'static,
    Cv: TransactionCoverage + Send + 'static,
{
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle_authenticated(role, "", request)
    }

    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        let mutating = is_mutating_request(&request);
        let request_scope_digest = if mutating {
            // A completely absent transaction/custody pipeline is a pre-dispatch
            // prerequisite failure. Check it before the inner service can commit
            // any business data; post-commit coverage failure remains indeterminate.
            if !self.coordinator_configured {
                return Err(TransportError::Rejected(
                    "ERR_M8_CUSTODY_UNAVAILABLE: custody-before-ack pipeline not configured"
                        .to_owned(),
                ));
            }
            let scope_digest = self.resolve_request_scope_digest(&request)?;
            let next_revision = self
                .coordinates
                .lock()
                .map_err(|_| {
                    TransportError::Rejected("mutation coordinates lock poisoned".to_owned())
                })?
                .revision
                .saturating_add(1);
            let check_time_ms = self.commit_time_ms.max(next_revision);
            let ops = self
                .operations
                .lock()
                .map_err(|_| TransportError::Rejected("operations lock poisoned".to_owned()))?;
            ops.check_scoped_write(scope_digest, check_time_ms)
                .map_err(|error| {
                    TransportError::Rejected(format!("ERR_M8_WRITE_FROZEN: {error}"))
                })?;
            Some(scope_digest)
        } else {
            None
        };
        if let Some(scope_digest) = request_scope_digest {
            let inline_lifecycle = self.inline_lifecycle_transactions
                && m8_service_ext::w3_life_exit::is_mutating_operation(&request.operation);
            if !control_plane_transactional_request(&request) && !inline_lifecycle {
                if request.operation == "purge" && role != PeerRole::Operator {
                    return Err(TransportError::ScopeDenied);
                }
                self.commit_lifecycle_mutation_boundaries(identity, &request, scope_digest)?;
            }
        }
        let response = self
            .inner
            .handle_authenticated(role, identity, request.clone())?;
        if mutating
            && matches!(
                response.outcome.as_str(),
                "host-accepted" | "host-inert-retry"
            )
        {
            if control_plane_transactional_request(&request) {
                self.sync_inline_audit_chains()?;
            } else if self.inline_lifecycle_transactions
                && m8_service_ext::w3_life_exit::is_mutating_operation(&request.operation)
            {
                self.sync_inline_lifecycle_audit_chains()?;
            }
        }
        Ok(response)
    }
}

struct ControlPlaneAdmissionProvider<S = PgHostedStore> {
    service: Arc<ControlPlaneService<S>>,
    credential: ControlCredential,
    tenant_id: [u8; 16],
    terms_revision: u64,
    terms_digest: [u8; 48],
    build_digest: Option<[u8; 48]>,
    trusted_time: TimeIntervalMs,
    revoked_signer_keys: BTreeSet<[u8; 48]>,
    configured_scopes: BTreeMap<WireScope, CoreScope>,
}

impl<S: HostedStateStore + Send + 'static> IngressContextProvider
    for ControlPlaneAdmissionProvider<S>
{
    fn with_snapshot<R>(
        &self,
        f: impl FnOnce(&IngressEvaluationSnapshot) -> Result<R, IngressError>,
    ) -> Result<R, IngressError> {
        let (scope_service, replayed_scopes) = self
            .service
            .admission_state()
            .map_err(|_| IngressError::InternalError)?;
        let mut enrolled_scopes = BTreeMap::new();
        for (wire, core) in replayed_scopes {
            if let Some(configured) = self.configured_scopes.get(&wire)
                && configured != &core
            {
                return Err(IngressError::InternalError);
            }
            enrolled_scopes.insert(wire, core);
        }
        let snapshot = IngressEvaluationSnapshot {
            scope_service,
            credential: self.credential,
            tenant_id: self.tenant_id,
            terms_revision: self.terms_revision,
            terms_digest: Some(self.terms_digest),
            build_digest: self.build_digest,
            trusted_time: Some(self.trusted_time),
            revoked_signer_keys: self.revoked_signer_keys.clone(),
            enrolled_scopes,
        };
        f(&snapshot)
    }

    fn with_scope_admission<R>(
        &self,
        wire_scope: &WireScope,
        f: impl FnOnce(&IngressEvaluationView<'_>) -> Result<R, IngressError>,
    ) -> Result<R, IngressError> {
        let ctx = ControlPlaneAdmissionContext {
            configured_scopes: &self.configured_scopes,
            credential: self.credential,
            tenant_id: self.tenant_id,
            terms_revision: self.terms_revision,
            terms_digest: Some(self.terms_digest),
            build_digest: self.build_digest,
            trusted_time: Some(self.trusted_time),
            revoked_signer_keys: &self.revoked_signer_keys,
        };
        with_control_plane_scope_admission(&self.service, &ctx, wire_scope, f)
    }
}

/// Durable atomic mutation/audit committer backed by the same PostgreSQL
/// transaction contract as the hosted control plane. Each mutation fact and
/// exact audit event payload is appended as one journal entry in one
/// `HostedStateStore::append_journal` transaction.
struct DurableAuditCommitter<S = PgHostedStore> {
    store: S,
    revision: u64,
    fence: u64,
}

impl<S: HostedStateStore + HostedAuditReplay> DurableAuditCommitter<S> {
    fn open(mut store: S) -> Result<(Self, Vec<AuditEvent>), String> {
        let loaded = store
            .load(AUDIT_SUBJECT)
            .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: operations audit store load".to_owned())?;
        let (revision, fence) = loaded
            .map(|snapshot| (snapshot.revision, snapshot.fence.get()))
            .unwrap_or((0, 0));
        let payloads = store
            .read_audit_payloads(AUDIT_SUBJECT)
            .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: operations audit replay read".to_owned())?;
        let events = decode_audit_payloads(&payloads)?;
        if revision != events.len() as u64 {
            return Err(
                "ERR_M8_SERVICE_PREREQUISITE: operations audit revision mismatch".to_owned(),
            );
        }
        Ok((
            Self {
                store,
                revision,
                fence,
            },
            events,
        ))
    }
}

fn map_audit_store_error(error: StorageFailure) -> HostedOperationsError {
    match error {
        StorageFailure::Backend(_) => HostedOperationsError::AuditUnavailable,
        _ => HostedOperationsError::AuditUnavailable,
    }
}

impl<S: HostedStateStore> AuditAtomicCommitter for DurableAuditCommitter<S> {
    fn commit_mutation_with_audit(
        &mut self,
        mutation: &ScopedMutationFact,
        audit_event: &AuditEvent,
    ) -> Result<AuditCommitReceipt, HostedOperationsError> {
        let mut entry = Vec::new();
        put_u64(&mut entry, mutation.revision);
        let _ = put_b(&mut entry, &mutation.subject_digest);
        let _ = put_b(&mut entry, &mutation.effect_digest);
        let _ = put_b(&mut entry, audit_event.payload());
        let next_revision = self
            .revision
            .checked_add(1)
            .ok_or(HostedOperationsError::CapacityExceeded("audit revision"))?;
        let head = audit_journal_head(next_revision);
        let next_fence = self
            .fence
            .checked_add(1)
            .ok_or(HostedOperationsError::CapacityExceeded("audit fence"))?;
        let commit = self
            .store
            .append_journal(
                AUDIT_SUBJECT,
                self.revision,
                FenceToken::new(self.fence),
                FenceToken::new(next_fence),
                &head,
                &entry,
                audit_event.payload(),
                &[],
            )
            .map_err(map_audit_store_error)?;
        self.revision = commit.revision;
        self.fence = commit.fence.get();
        Ok(AuditCommitReceipt {
            commit_sequence: commit.revision,
        })
    }
}

fn operator_alias(operator: &[u8; 16], role_index: usize, backup: bool) -> [u8; 16] {
    let mut preimage = b"pqvcs/m8-service/oncall-alias/v1\0".to_vec();
    preimage.extend_from_slice(operator);
    preimage.extend_from_slice(&(role_index as u64).to_be_bytes());
    preimage.push(u8::from(backup));
    let digest = sha384(&preimage);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn parse_tls_scope(value: &Value) -> Result<WireScope, String> {
    let team = fixed_hex::<16>(value, "teamHex")?;
    let repository = fixed_hex::<16>(value, "repositoryHex")?;
    let authority = fixed_hex::<16>(value, "authorityJournalHex")?;
    let target_log = fixed_hex::<16>(value, "targetLogHex")?;
    let target = string(value, "target")?;
    WireScope::new(team, repository, authority, target_log, target)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid TLS peer scope".to_owned())
}

fn load_config(path: &Path) -> Result<(Value, PathBuf), String> {
    let bytes =
        fs::read(path).map_err(|_| "ERR_M8_SERVICE_CONFIG: cannot read config file".to_owned())?;
    if bytes.len() > 1024 * 1024 {
        return fail("ERR_M8_SERVICE_CONFIG", "config exceeds 1 MiB");
    }
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: malformed JSON".to_owned())?;
    if string(&value, "schema")? != CONFIG_SCHEMA {
        return fail("ERR_M8_SERVICE_CONFIG", "schema");
    }
    let base = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    Ok((value, base))
}

fn run(config_path: &Path) -> Result<(), String> {
    let (config, base) = load_config(config_path)?;
    let self_hosted_appliance = m8_service_ext::parse_deployment_mode(&config)?;
    if string(&config, "externalRoute")? != "none" {
        return fail("ERR_M8_SERVICE_BOUNDARY", "externalRoute must be none");
    }
    let bind: SocketAddr = string(&config, "bind")?
        .parse()
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: bind must be a numeric socket address".to_owned())?;
    if !self_hosted_appliance && !bind.ip().is_loopback() {
        return fail(
            "ERR_M8_SERVICE_BOUNDARY",
            "bind must be loopback in the M8 local boundary",
        );
    }
    let service_identity = string(&config, "serviceIdentity")?;

    let postgres = object(&config, "postgres")?;
    let connection_env = string(postgres, "connectionEnv")?;
    let connection = env::var(&connection_env).map_err(|_| {
        "ERR_M8_SERVICE_PREREQUISITE: PostgreSQL connection env is absent".to_owned()
    })?;
    let mut store_config = StoreConfig::new(connection)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid PostgreSQL configuration".to_owned())?;
    if let Some(root) = postgres.get("rootCertificatePem").and_then(Value::as_str) {
        store_config = store_config.with_root_certificate_pem(read_file(
            &base,
            root,
            "postgres.rootCertificatePem",
        )?);
    }

    let scope_values = array(&config, "scopes")?;
    if scope_values.is_empty() {
        return fail("ERR_M8_SERVICE_CONFIG", "at least one scope is required");
    }
    let mut configured_scopes = BTreeMap::new();
    for value in scope_values {
        let (wire, core) = parse_scope_pair(value)?;
        if configured_scopes.insert(wire, core).is_some() {
            return fail("ERR_M8_SERVICE_CONFIG", "duplicate scope");
        }
    }
    let primary_scope = configured_scopes
        .values()
        .next()
        .cloned()
        .ok_or_else(|| "ERR_M8_SERVICE_CONFIG: missing primary scope".to_owned())?;

    let store = PgHostedStore::new(store_config.clone(), primary_scope.clone())
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid hosted store scope".to_owned())?;
    let store_scope_digest = store.scope_key();
    if boolean(postgres, "installSchema")? {
        store.install_schema().map_err(|_| {
            "ERR_M8_SERVICE_PREREQUISITE: PostgreSQL schema install or conformance check".to_owned()
        })?;
    }
    let primary_store_scope_key = store_scope_digest;
    let control_plane =
        Arc::new(ControlPlaneService::open(store).map_err(|_| {
            "ERR_M8_SERVICE_PREREQUISITE: PostgreSQL control-plane open".to_owned()
        })?);

    let admission_config = object(&config, "admission")?;
    let terms = read_file(
        &base,
        &string(admission_config, "termsFile")?,
        "admission.termsFile",
    )?;
    let approval = read_file(
        &base,
        &string(admission_config, "approvalFile")?,
        "admission.approvalFile",
    )?;
    let pinned_approval_keys = load_pinned_approval_keys(&base, admission_config)?;
    let inputs = SignedRevisionInputs::decode_and_verify(&terms, &approval, &pinned_approval_keys)
        .map_err(|error| {
            format!(
                "ERR_M8_SERVICE_CONFIG: admission revision inputs {}",
                error.code()
            )
        })?;
    let domain = FixtureControlDomain::new(fixed_hex::<16>(admission_config, "fixtureDomainHex")?)
        .map_err(|error| format!("ERR_M8_SERVICE_CONFIG: fixture domain {}", error.code()))?;
    let admission = ScopedServiceAdmission::isolated_fixture_control(inputs.clone(), domain);
    let time = object(admission_config, "trustedTime")?;
    let trusted_time_hi_ms = integer(time, "hiMs")?;
    let trusted_time = TimeIntervalMs::new(integer(time, "loMs")?, trusted_time_hi_ms)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: trusted time interval".to_owned())?;
    let revoked_signer_keys = fixed_hex_array::<48>(
        array(admission_config, "revokedSignerKeyIdsHex")?,
        "revokedSignerKeyIdsHex[]",
    )?;
    let build_digest = if admission_config.get("buildDigestHex").is_some() {
        Some(fixed_hex::<48>(admission_config, "buildDigestHex")?)
    } else {
        None
    };
    let provider = ControlPlaneAdmissionProvider {
        service: Arc::clone(&control_plane),
        credential: ControlCredential::IsolatedFixture(domain),
        tenant_id: fixed_hex::<16>(admission_config, "tenantIdHex")?,
        terms_revision: inputs.revision(),
        terms_digest: inputs.terms_digest(),
        build_digest,
        trusted_time,
        revoked_signer_keys,
        configured_scopes: configured_scopes.clone(),
    };

    let tls = object(&config, "tls")?;
    let chain_paths = array(tls, "serviceCertificateChainDer")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| {
                    "ERR_M8_SERVICE_CONFIG: certificate chain entries must be paths".to_owned()
                })
                .and_then(|path| read_file(&base, path, "tls.serviceCertificateChainDer"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let key = read_file(
        &base,
        &string(tls, "servicePrivateKeyPkcs8Der")?,
        "tls.servicePrivateKeyPkcs8Der",
    )?;
    let service_material = TlsIdentityMaterial::from_der(chain_paths, key);
    let root_certs_der = array(tls, "rootCertificatesDer")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| {
                    "ERR_M8_SERVICE_CONFIG: root certificate entries must be paths".to_owned()
                })
                .and_then(|path| read_file(&base, path, "tls.rootCertificatesDer"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut pins = BTreeMap::new();
    let service_leaf_digests = fixed_hex_array::<48>(
        array(tls, "serviceLeafDigestsHex")?,
        "serviceLeafDigestsHex[]",
    )?;
    if service_leaf_digests.is_empty() {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "service must pin at least one leaf digest",
        );
    }
    let configured_leaf = service_material
        .cert_chain_der
        .first()
        .ok_or_else(|| "ERR_M8_SERVICE_CONFIG: service certificate chain is empty".to_owned())?;
    if !service_leaf_digests.contains(&pqvcs_hosted_net::tls::cert_digest(configured_leaf)) {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "service leaf digest pins do not include the configured leaf certificate",
        );
    }
    let mut framed_peers = Vec::new();
    for peer in array(tls, "peers")? {
        let identity = string(peer, "identity")?;
        let role = match string(peer, "role")?.as_str() {
            "client" => PeerRole::Client,
            "operator" => PeerRole::Operator,
            _ => return fail("ERR_M8_SERVICE_CONFIG", "peer role"),
        };
        let secret = read_file(&base, &string(peer, "secretFile")?, "tls peer secretFile")?;
        if secret.len() < 32 {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "peer secret must be at least 32 bytes",
            );
        }
        let mut credential = if role == PeerRole::Client {
            PeerCredential::client(identity.clone(), secret)
        } else {
            PeerCredential::operator(identity.clone(), secret)
        };
        if let Some(scopes) = peer.get("scopes").and_then(Value::as_array) {
            for scope_value in scopes {
                credential = credential.allow_scope(parse_tls_scope(scope_value)?);
            }
        }
        framed_peers.push(credential);
        let leaf_digests =
            fixed_hex_array::<48>(array(peer, "leafDigestsHex")?, "leafDigestsHex[]")?;
        if leaf_digests.is_empty() {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "peer must pin at least one leaf digest",
            );
        }
        if pins
            .insert(identity, PeerPin { role, leaf_digests })
            .is_some()
        {
            return fail("ERR_M8_SERVICE_CONFIG", "duplicate TLS peer identity");
        }
    }
    let revoked_leaf_digests = fixed_hex_array::<48>(
        array(tls, "revokedLeafDigestsHex")?,
        "revokedLeafDigestsHex[]",
    )?;
    let tls_config = TlsServiceConfig {
        bind,
        service_material,
        trust: TlsTrust {
            root_certs_der,
            pins,
            revoked_leaf_digests,
        },
        framed: ServiceConfig {
            bind,
            challenge_lifetime: Duration::from_millis(integer(tls, "challengeLifetimeMs")?),
            service_identity: service_identity.clone(),
            peers: framed_peers,
        },
    };

    let operations_config = object(&config, "operations")?;
    let audit_store = PgHostedStore::new(store_config.clone(), primary_scope.clone())
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid operations audit scope".to_owned())?;
    let reread_store = PgHostedStore::new(store_config.clone(), primary_scope.clone())
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid reread store scope".to_owned())?;
    let reread_scope = configured_scopes
        .keys()
        .next()
        .cloned()
        .ok_or_else(|| "ERR_M8_SERVICE_CONFIG: at least one scope is required".to_owned())?;
    let lifecycle_exit = Arc::new(
        m8_service_ext::w3_life_exit::LifecycleExitHandler::new(
            Arc::clone(&control_plane),
            store_config.clone(),
            configured_scopes.clone(),
            trusted_time,
        )
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: lifecycle/exit handler init".to_owned())?,
    );
    let (audit_committer, replayed_audit_events) = DurableAuditCommitter::open(audit_store)?;
    let spool_path = resolve_path(&base, &string(operations_config, "telemetrySpoolFile")?)?;
    let telemetry_sink = FileOperationsSink::open(
        &spool_path,
        integer(operations_config, "telemetryMaxBytes")?,
    )
    .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: telemetry spool open".to_owned())?;

    let operator_values = array(&config, "operators")?;
    let mut bindings = Vec::new();
    for value in operator_values {
        bindings.push(IndependentOperatorBinding {
            operator: fixed_hex::<16>(value, "operatorHex")?,
            process_identity: string(value, "processIdentity")?.into_bytes(),
            key_custody: fixed_hex::<16>(value, "keyCustodyHex")?,
            failure_domain: fixed_hex::<16>(value, "failureDomainHex")?,
        });
    }
    let operator_bindings = IndependentOperatorBindings::new(bindings.clone())
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: operator independence".to_owned())?;
    if bindings.len() < 2 {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "at least two independent operators are required for on-call backup coverage",
        );
    }
    let primary_operator = bindings[0].operator;
    let backup_operator = bindings[1].operator;
    let slots = IncidentRole::all()
        .into_iter()
        .enumerate()
        .map(|(index, role)| OnCallSlot {
            role,
            primary_alias: operator_alias(&primary_operator, index, false),
            backup_alias: operator_alias(&backup_operator, index, true),
            start_minute: 0,
            end_minute: 10_080,
        })
        .collect();
    let schedule = OnCallSchedule::new(slots)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: on-call schedule".to_owned())?;
    let mut operations = ServiceOperationsAdapter::new(
        audit_committer,
        Some(telemetry_sink),
        Default::default(),
        schedule,
    )
    .map_err(|_| "ERR_M8_SERVICE_CONFIG: operations adapter".to_owned())?;
    operations
        .replay_scoped_audit_events(&replayed_audit_events)
        .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: operations audit replay".to_owned())?;

    let recovery_config = object(&config, "recovery")?;
    let recovery_scope_digest = fixed_hex::<48>(recovery_config, "scopeDigestHex")?;
    validate_recovery_scope_key(recovery_scope_digest, primary_store_scope_key)?;
    let recovery = RecoveryCoordinator::new(
        recovery_scope_digest,
        fixed_hex::<48>(recovery_config, "incidentDigestHex")?,
        fixed_hex::<48>(recovery_config, "recoveryPlanDigestHex")?,
    )
    .map_err(|_| "ERR_M8_SERVICE_CONFIG: recovery coordinator".to_owned())?;

    // Compose transaction coordination, custody-before-ack, mandatory audit
    // commit and recovery boundaries onto the production mutation path. When the
    // optional local custody daemon is not configured the coordinator remains
    // absent and every mutation fails closed before the inner service can write.
    let mut transaction_coordinator: Option<ProductionTransactionCoordinator> = None;
    let mut gate_coordinates = DurableCoordinates::default();
    if let Some(backup_config) = config.get("backupCustody") {
        if !backup_config.is_object() {
            return fail("ERR_M8_SERVICE_CONFIG", "backupCustody must be an object");
        }
        let storage_dir = resolve_path(&base, &string(backup_config, "storageDir")?)?;
        let receipt_secret = read_file(
            &base,
            &string(backup_config, "receiptSecretFile")?,
            "backupCustody.receiptSecretFile",
        )?;
        let floor_secret = read_file(
            &base,
            &string(backup_config, "floorSecretFile")?,
            "backupCustody.floorSecretFile",
        )?;
        let recovery_key = read_file(
            &base,
            &string(backup_config, "recoveryKeyFile")?,
            "backupCustody.recoveryKeyFile",
        )?;
        let key_version = integer(backup_config, "recoveryKeyVersion")?;
        let floor_revision = integer(backup_config, "floorRevision")?;
        let floor_auth = HmacFloorAuth::new(&floor_secret)?;
        let separation = custody_separation(operator_values)?;
        let daemon = BackupCustodyDaemon::new(storage_dir, &receipt_secret)
            .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: backup custody daemon open".to_owned())?;
        let service = Arc::new(BackupCustodyService::new(daemon));
        seed_backup_custody(
            &service,
            &reread_scope,
            recovery_scope_digest,
            key_version,
            &recovery_key,
            &floor_auth,
            floor_revision,
        )?;
        let make_coverage =
            |recovery_store: PgHostedStore| -> Result<ProductionCustodyCoverage, String> {
                let verifier =
                    BackupCustodyReceiptVerifier::new(&receipt_secret).map_err(|_| {
                        "ERR_M8_SERVICE_PREREQUISITE: backup custody verifier".to_owned()
                    })?;
                let custodian = BackupCustodyCoverageCustodian::new(
                    Arc::clone(&service),
                    reread_scope.clone(),
                    service_identity.clone(),
                );
                Ok(CustodyBeforeAckCoverage {
                    scope: recovery_scope_digest,
                    recovery_store,
                    custodian,
                    floor_auth: HmacFloorAuth::new(&floor_secret)?,
                    keys: ScopedRecoveryKeyCustody::new(
                        recovery_scope_digest,
                        key_version,
                        &recovery_key,
                    )?,
                    receipt_verifier: verifier,
                    separation,
                    key_version,
                    floors: SafetyFloors::zero(),
                    last_acknowledgement: None,
                    last_covered_receipt: None,
                })
            };
        let control_recovery_store =
            PgHostedStore::new(store_config.clone(), primary_scope.clone()).map_err(|_| {
                "ERR_M8_SERVICE_CONFIG: invalid control-plane recovery journal scope".to_owned()
            })?;
        let control_transaction_store =
            PgHostedStore::new(store_config.clone(), primary_scope.clone()).map_err(|_| {
                "ERR_M8_SERVICE_CONFIG: invalid control-plane transaction store scope".to_owned()
            })?;
        let operations_audit = ControlPlaneOperationsAudit::new(
            store_scope_digest,
            trusted_time_hi_ms,
        )
        .map_err(|_| {
            "ERR_M8_SERVICE_CONFIG: invalid control-plane operations audit binding".to_owned()
        })?;
        control_plane
            .install_transaction_coordinator(
                control_transaction_store,
                make_coverage(control_recovery_store)?,
                operations_audit,
            )
            .map_err(|_| {
                "ERR_M8_SERVICE_PREREQUISITE: control-plane transaction coordinator".to_owned()
            })?;
        let lifecycle_recovery_store =
            PgHostedStore::new(store_config.clone(), primary_scope.clone()).map_err(|_| {
                "ERR_M8_SERVICE_CONFIG: invalid lifecycle recovery journal scope".to_owned()
            })?;
        let lifecycle_transaction_store =
            PgHostedStore::new(store_config.clone(), primary_scope.clone()).map_err(|_| {
                "ERR_M8_SERVICE_CONFIG: invalid lifecycle transaction store scope".to_owned()
            })?;
        let lifecycle_operations_audit =
            ControlPlaneOperationsAudit::new(store_scope_digest, trusted_time_hi_ms).map_err(
                |_| "ERR_M8_SERVICE_CONFIG: invalid lifecycle operations audit binding".to_owned(),
            )?;
        lifecycle_exit.install_transaction_coordinator(
            lifecycle_transaction_store,
            make_coverage(lifecycle_recovery_store)?,
            lifecycle_operations_audit,
        )?;
        let recovery_store = PgHostedStore::new(store_config.clone(), primary_scope.clone())
            .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid recovery journal scope".to_owned())?;
        let mut transaction_store = PgHostedStore::new(store_config.clone(), primary_scope.clone())
            .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid transaction store scope".to_owned())?;
        gate_coordinates = transaction_store
            .load(MUTATION_GATE_SUBJECT)
            .map_err(|_| {
                "ERR_M8_SERVICE_PREREQUISITE: mutation gate durable coordinate load".to_owned()
            })?
            .map(|snapshot| DurableCoordinates {
                revision: snapshot.revision,
                fence: snapshot.fence.get(),
            })
            .unwrap_or_default();
        transaction_coordinator = Some(TransactionCoordinator::new(
            transaction_store,
            make_coverage(recovery_store)?,
        ));
    }

    if transaction_coordinator.is_none() && config.get("bootstrapEnrollment").is_some() {
        return fail(
            "ERR_M8_SERVICE_PREREQUISITE",
            "bootstrap enrollment requires the configured custody transaction pipeline",
        );
    }

    let bootstrap_entries: Vec<&Value> = match config.get("bootstrapEnrollment") {
        None => Vec::new(),
        Some(value) if value.is_object() => vec![value],
        Some(value) if value.is_array() => {
            let items = value.as_array().expect("checked array");
            if items.iter().any(|item| !item.is_object()) {
                return fail(
                    "ERR_M8_SERVICE_CONFIG",
                    "bootstrapEnrollment entries must be objects",
                );
            }
            items.iter().collect()
        }
        Some(_) => {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "bootstrapEnrollment must be an object or array of objects",
            );
        }
    };
    for bootstrap in bootstrap_entries {
        let preview_file = string(bootstrap, "previewFile")?;
        let preview = read_file(&base, &preview_file, "bootstrapEnrollment.previewFile")?;
        let actor = string(bootstrap, "actor")?;
        let request_id = hex_bytes(bootstrap, "requestIdHex")?;
        let identities = array(bootstrap, "identities")?
            .iter()
            .map(|value| {
                value.as_str().map(str::to_owned).ok_or_else(|| {
                    "ERR_M8_SERVICE_CONFIG: bootstrap identity must be a string".to_owned()
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let identity_refs = identities.iter().map(String::as_str).collect::<Vec<_>>();
        let enrollment_preview = EnrollmentPreview::decode(&preview)
            .map_err(|_| "ERR_M8_SERVICE_CONFIG: bootstrap enrollment preview".to_owned())?;
        let bootstrap_wire = WireScope::new(
            enrollment_preview.scope.team_id,
            enrollment_preview.scope.repository.repository_id,
            enrollment_preview.scope.authority_journal_id,
            enrollment_preview.scope.target_log_id,
            String::from_utf8(enrollment_preview.scope.target.clone())
                .map_err(|_| "ERR_M8_SERVICE_CONFIG: bootstrap target is not UTF-8".to_owned())?,
        )
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: bootstrap scope".to_owned())?;
        if configured_scopes.get(&bootstrap_wire) != Some(&enrollment_preview.scope) {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "bootstrap enrollment scope is not an exact configured scope",
            );
        }
        let response = control_plane
            .enroll_bootstrap(&actor, request_id, &preview, &identity_refs)
            .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: bootstrap enrollment".to_owned())?;
        if !matches!(
            response.outcome.as_str(),
            "host-accepted" | "host-inert-retry"
        ) {
            return fail(
                "ERR_M8_SERVICE_PREREQUISITE",
                format!("bootstrap enrollment outcome {}", response.outcome),
            );
        }
    }
    let (_, enrolled_scopes) = control_plane
        .admission_state()
        .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: control-plane admission state".to_owned())?;
    ensure_configured_scopes_enrolled(&configured_scopes, &enrolled_scopes)?;

    let ops_dr_recovery = Arc::new(Mutex::new(recovery.clone()));
    let ops_dr_rollout = Arc::new(Mutex::new(
        pqvcs_hosted_service::recovery::CanaryRolloutController::new(),
    ));
    let audit_source_plane = Arc::clone(&control_plane);
    let audit_source_lifecycle = Arc::clone(&lifecycle_exit);
    let mutation_gate = ProductionMutationGate::<
        SharedControlPlane,
        DurableAuditCommitter,
        FileOperationsSink,
        PgHostedStore,
        ProductionCustodyCoverage,
    >::with_coordinates(
        SharedControlPlane {
            service: Arc::clone(&control_plane),
            lifecycle_exit,
            ops_dr_recovery,
            ops_dr_rollout,
            reread_store: Arc::new(Mutex::new(reread_store)),
            reread_scope,
        },
        store_scope_digest,
        trusted_time_hi_ms,
        operations,
        operator_bindings,
        recovery,
        transaction_coordinator,
        gate_coordinates,
    )
    .with_configured_scopes(&configured_scopes)
    .map_err(|_| "ERR_M8_SERVICE_CONFIG: mutation gate configured scopes".to_owned())?
    .with_inline_lifecycle_transactions()
    .with_audit_source(Arc::new(move || audit_source_plane.audit_chains()))
    .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: operations audit chain sync".to_owned())?
    .with_lifecycle_audit_source(Arc::new(move || audit_source_lifecycle.audit_chains()))
    .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: operations lifecycle audit chain sync".to_owned())?;

    let dispatcher = ProductionDispatcher::with_extractor(
        admission,
        provider,
        ControlPlaneScopeExtractor,
        mutation_gate,
    );

    let listener = EncryptedIntakeListener::bind(tls_config, dispatcher)
        .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: TLS listener bind".to_owned())?;
    listener
        .serve_until(&CancellationToken::new())
        .map_err(|_| "ERR_M8_SERVICE_RUNTIME: TLS listener".to_owned())
}

fn usage() -> String {
    "ERR_M8_SERVICE_ARGS: usage: pqvcs-m8-production-service --config <json>".to_owned()
}

pub fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let result = match args.as_slice() {
        [flag, path] if flag == "--config" => run(Path::new(path)),
        _ => Err(usage()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn ensure_configured_scopes_enrolled(
    configured_scopes: &BTreeMap<WireScope, CoreScope>,
    enrolled_scopes: &BTreeMap<WireScope, CoreScope>,
) -> Result<(), String> {
    for (wire, core) in configured_scopes {
        if enrolled_scopes.get(wire) != Some(core) {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "every configured scope must be pre-enrolled or enrolled via bootstrapEnrollment",
            );
        }
    }
    Ok(())
}
