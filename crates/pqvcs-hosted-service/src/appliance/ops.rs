//! Operator online workflows for `pqvcs-appliance`: policy publication, witness
//! recording, and offline-verifiable evidence export.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pqvcs_hosted_net::tls::{PeerPin, TlsClient, TlsIdentityMaterial, TlsTrust};
use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedScope as WireScope, HostedTransport,
    PeerCredential, PeerRole,
};
use pqvcs_kernel_primitives::crypto::{Profile, SecretKey};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::{HostedPolicyRelease, SignedRecord, StoredRecord};
use pqvcs_server_foundation::rec_codec::{put_b, put_n};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted::hosted_archive::decode_export_package;
use pqvcs_server_proofs::change_proof::sha384;
use pqvcs_wire::hosted_bundle::SignedEnrollmentBundle;
use serde_json::json;

use super::{
    create_dir, random_bytes, write_file, DEFAULT_TRUSTED_TIME_HI_MS, DEFAULT_TRUSTED_TIME_LO_MS,
};
use crate::decode_export_artifact;
use crate::operators::{OperatorNoteComponent, OperatorWitnessChallenge};

/// Loaded operator credentials used by `pqvcs-appliance` online commands.
#[derive(Debug, Clone)]
struct LoadedOperatorCredentials {
    peer_identity: String,
    peer_secret: Vec<u8>,
    client_cert_der: Vec<u8>,
    client_key_pkcs8_der: Vec<u8>,
}

fn load_operator_credentials(path: &Path) -> Result<LoadedOperatorCredentials, String> {
    let text = fs::read_to_string(path)
        .map_err(|err| format!("read credentials {}: {err}", path.display()))?;
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err("malformed credentials line".to_owned());
        };
        map.insert(k.trim().to_owned(), v.trim().to_owned());
    }
    let get = |k: &str| -> Result<&str, String> {
        map.get(k)
            .map(String::as_str)
            .ok_or_else(|| format!("missing credentials field {k}"))
    };
    if get("schema")? != "pqvcs/hosted-client-credentials/v1" {
        return Err("unsupported credentials schema".to_owned());
    }
    Ok(LoadedOperatorCredentials {
        peer_identity: get("identity")?.to_owned(),
        peer_secret: hex::decode(get("peer_secret_hex")?)
            .map_err(|_| "invalid peer_secret_hex".to_owned())?,
        client_cert_der: hex::decode(get("cert_chain_der_hex")?)
            .map_err(|_| "invalid cert_chain_der_hex".to_owned())?,
        client_key_pkcs8_der: hex::decode(get("private_key_pkcs8_der_hex")?)
            .map_err(|_| "invalid private_key_pkcs8_der_hex".to_owned())?,
    })
}

fn connect_operator_tls(
    endpoint: &str,
    server_identity: &str,
    server_leaf_digest: [u8; 48],
    ca_cert_der: Vec<u8>,
    creds: &LoadedOperatorCredentials,
) -> Result<TlsClient, String> {
    let addr = endpoint
        .to_socket_addrs()
        .map_err(|err| format!("resolve endpoint {endpoint}: {err}"))?
        .next()
        .ok_or_else(|| format!("endpoint {endpoint} resolved to no addresses"))?;
    let mut pins = BTreeMap::new();
    pins.insert(
        server_identity.to_owned(),
        PeerPin {
            role: PeerRole::Operator,
            leaf_digests: BTreeSet::from([server_leaf_digest]),
        },
    );
    let trust = TlsTrust {
        root_certs_der: vec![ca_cert_der],
        pins,
        revoked_leaf_digests: BTreeSet::new(),
    };
    let material = TlsIdentityMaterial::from_der(
        vec![creds.client_cert_der.clone()],
        creds.client_key_pkcs8_der.clone(),
    );
    let peer_cred =
        PeerCredential::operator(creds.peer_identity.clone(), creds.peer_secret.clone());
    TlsClient::new(addr, peer_cred, &material, trust, server_identity)
        .map_err(|err| format!("configure mTLS operator client: {err}"))
}

fn wire_scope_from_bundle(bundle: &SignedEnrollmentBundle) -> Result<WireScope, String> {
    let p = &bundle.payload;
    let repository_id = p
        .repository_id
        .ok_or_else(|| "enrollment bundle does not pin a repository_id".to_owned())?;
    let target = String::from_utf8(p.target.clone())
        .map_err(|_| "bundle target is not valid UTF-8".to_owned())?;
    WireScope::new(
        p.team_id,
        repository_id,
        p.authority_journal_id,
        p.target_log_id,
        target,
    )
    .map_err(|err| format!("invalid wire scope in bundle: {err}"))
}

/// Signs a `HostedPolicyRelease` using the publisher key and publishes it to the
/// running `pqvcs-m8-production-service` over mTLS.
pub fn publish_policy(
    bundle_path: &Path,
    operator_creds_path: &Path,
    publisher_secret_path: &Path,
    policy_bytes: Vec<u8>,
    epoch: u64,
    version: u64,
    endpoint_override: Option<&str>,
) -> Result<[u8; 48], String> {
    let bundle_text = fs::read_to_string(bundle_path)
        .map_err(|err| format!("read bundle {}: {err}", bundle_path.display()))?;
    let bundle = SignedEnrollmentBundle::decode_text(&bundle_text)
        .map_err(|err| format!("decode bundle: {err}"))?;
    let creds = load_operator_credentials(operator_creds_path)?;
    let repository_id = bundle
        .payload
        .repository_id
        .ok_or_else(|| "enrollment bundle does not pin a repository_id".to_owned())?;

    let sec_text = fs::read_to_string(publisher_secret_path)
        .map_err(|err| format!("read publisher secret key: {err}"))?;
    let (_secret, pair) = SecretKey::from_text_with_key_pair(&sec_text)
        .map_err(|err| format!("parse publisher secret key: {err}"))?;

    let policy_digest = sha384(&policy_bytes);
    let policy_id = sha384(b"pqvcs/appliance-policy-id/v1\0");
    let release = HostedPolicyRelease {
        team_id: bundle.payload.team_id.to_vec(),
        repository: repository_id.to_vec(),
        branch_or_target: bundle.payload.target.clone(),
        policy_id: policy_id.to_vec(),
        epoch,
        version,
        policy_digest: policy_digest.to_vec(),
        predecessor_policy_digest: Vec::new(),
        policy_bytes,
    };
    let signed = SignedRecord::sign(&release, &pair, Profile::Strict)
        .map_err(|err| format!("sign HostedPolicyRelease: {err}"))?;
    let stored = StoredRecord::from_signed(&signed);
    let payload = stored
        .encode()
        .map_err(|err| format!("encode HostedPolicyRelease: {err}"))?;

    let endpoint = endpoint_override.unwrap_or(&bundle.payload.endpoint);
    let client = connect_operator_tls(
        endpoint,
        &bundle.payload.service_identity,
        bundle.payload.service_leaf_digest,
        bundle.payload.ca_cert_der.clone(),
        &creds,
    )?;
    let scope = wire_scope_from_bundle(&bundle)?;
    let req_id = random_bytes::<16>()?.to_vec();
    let request = HostedRequest {
        scope,
        operation: "policy-publish".to_owned(),
        request_id: req_id,
        expected_revision: 0,
        payload,
    };
    let response = client
        .exchange(
            request,
            Deadline::after(Duration::from_secs(30)),
            &CancellationToken::new(),
        )
        .map_err(|err| format!("policy-publish transport error: {err}"))?;
    if !matches!(
        response.outcome.as_str(),
        "host-accepted" | "host-inert-retry"
    ) {
        return Err(format!("policy-publish rejected: {}", response.outcome));
    }
    Ok(policy_digest)
}

/// Sends a witness challenge to a running `witness_operator` daemon over mTLS
/// and returns the signed [`OperatorNoteComponent`].
#[allow(clippy::too_many_arguments)]
pub fn record_witness(
    bundle_path: &Path,
    operator_creds_path: &Path,
    witness_endpoint: &str,
    witness_identity: &str,
    witness_leaf_digest: [u8; 48],
    roster_digest: [u8; 48],
    epoch: u64,
    note_text: Vec<u8>,
) -> Result<OperatorNoteComponent, String> {
    let bundle_text = fs::read_to_string(bundle_path)
        .map_err(|err| format!("read bundle {}: {err}", bundle_path.display()))?;
    let bundle = SignedEnrollmentBundle::decode_text(&bundle_text)
        .map_err(|err| format!("decode bundle: {err}"))?;
    let creds = load_operator_credentials(operator_creds_path)?;

    let client = connect_operator_tls(
        witness_endpoint,
        witness_identity,
        witness_leaf_digest,
        bundle.payload.ca_cert_der.clone(),
        &creds,
    )?;
    let service_time = TimeIntervalMs::new(DEFAULT_TRUSTED_TIME_LO_MS, DEFAULT_TRUSTED_TIME_HI_MS)
        .map_err(|_| "invalid trusted time interval".to_owned())?;
    let challenge = OperatorWitnessChallenge {
        request_digest: sha384(&note_text),
        roster_epoch: epoch,
        roster_digest,
        note_text,
        strict_head_count: 0,
        service_time,
    };
    let payload = challenge
        .encode_vec()
        .map_err(|err| format!("encode witness challenge: {err}"))?;
    let scope = wire_scope_from_bundle(&bundle)?;
    let req_id = random_bytes::<16>()?.to_vec();
    let request = HostedRequest {
        scope,
        operation: "witness-submit".to_owned(),
        request_id: req_id,
        expected_revision: 0,
        payload,
    };
    let response = client
        .exchange(
            request,
            Deadline::after(Duration::from_secs(30)),
            &CancellationToken::new(),
        )
        .map_err(|err| format!("witness-submit transport error: {err}"))?;
    if !matches!(
        response.outcome.as_str(),
        "host-accepted" | "host-inert-retry"
    ) {
        return Err(format!("witness-submit rejected: {}", response.outcome));
    }
    OperatorNoteComponent::decode_vec(&response.result)
        .map_err(|err| format!("decode witness receipt: {err}"))
}

/// Summary of an offline-verifiable evidence export from the appliance.
#[derive(Debug, Clone)]
pub struct ExportSummary {
    /// Directory where exported files were written.
    pub out_dir: PathBuf,
    /// Export revision recorded by the service.
    pub export_revision: u64,
    /// Number of proof sets exported.
    pub proof_set_count: usize,
    /// Number of files written to `out_dir`.
    pub files_written: Vec<PathBuf>,
    /// SHA-384 digest of the export package.
    pub export_digest_hex: String,
}

/// Exports archived proofs and evidence objects from the running appliance over
/// mTLS and unpacks them into `out_dir` for offline verification (`ord proof verify`).
pub fn export_evidence(
    bundle_path: &Path,
    operator_creds_path: &Path,
    proof_ids: &[[u8; 48]],
    out_dir: &Path,
    endpoint_override: Option<&str>,
) -> Result<ExportSummary, String> {
    if proof_ids.is_empty() {
        return Err("at least one 48-byte proof ID is required for export".to_owned());
    }
    let bundle_text = fs::read_to_string(bundle_path)
        .map_err(|err| format!("read bundle {}: {err}", bundle_path.display()))?;
    let bundle = SignedEnrollmentBundle::decode_text(&bundle_text)
        .map_err(|err| format!("decode bundle: {err}"))?;
    let creds = load_operator_credentials(operator_creds_path)?;

    let endpoint = endpoint_override.unwrap_or(&bundle.payload.endpoint);
    let client = connect_operator_tls(
        endpoint,
        &bundle.payload.service_identity,
        bundle.payload.service_leaf_digest,
        bundle.payload.ca_cert_der.clone(),
        &creds,
    )?;

    let mut payload = Vec::new();
    put_n(&mut payload, proof_ids.len()).map_err(|_| "encode proof id count".to_owned())?;
    for id in proof_ids {
        put_b(&mut payload, id).map_err(|_| "encode proof id".to_owned())?;
    }

    let scope = wire_scope_from_bundle(&bundle)?;
    let req_id = random_bytes::<16>()?.to_vec();
    let request = HostedRequest {
        scope,
        operation: "export".to_owned(),
        request_id: req_id,
        expected_revision: 0,
        payload,
    };
    let response = client
        .exchange(
            request,
            Deadline::after(Duration::from_secs(30)),
            &CancellationToken::new(),
        )
        .map_err(|err| format!("export transport error: {err}"))?;
    if !matches!(
        response.outcome.as_str(),
        "host-accepted" | "host-inert-retry"
    ) {
        return Err(format!("export rejected: {}", response.outcome));
    }

    let artifact = decode_export_artifact(&response.result)
        .map_err(|err| format!("decode export artifact: {err}"))?;
    let decoded = decode_export_package(&artifact.bytes)
        .map_err(|err| format!("decode export package: {err:?}"))?;

    create_dir(out_dir, false)?;
    let mut files_written = Vec::new();

    // Write raw canonical export package
    let pkg_path = out_dir.join("export-package.bin");
    write_file(&pkg_path, &artifact.bytes, false)?;
    files_written.push(pkg_path);

    let mut manifest_sets = Vec::new();
    for proof_set in &decoded.proof_sets {
        let proof_id_hex = hex::encode(proof_set.proof_id);
        let set_dir = out_dir.join("proofs").join(&proof_id_hex);
        create_dir(&set_dir, false)?;
        let mut object_names = Vec::new();
        for obj in &proof_set.objects {
            let safe_name = Path::new(&obj.name)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("object.bin");
            let dest = set_dir.join(safe_name);
            write_file(&dest, &obj.bytes, false)?;
            files_written.push(dest);
            object_names.push(safe_name.to_owned());
        }
        manifest_sets.push(json!({
            "proofIdHex": proof_id_hex,
            "proofDigestHex": hex::encode(proof_set.proof_digest),
            "target": String::from_utf8_lossy(&proof_set.target),
            "evaluationTimeMs": proof_set.evaluation_time_ms,
            "objects": object_names,
        }));
    }

    let export_digest_hex = hex::encode(artifact.receipt.export_digest);
    let manifest = json!({
        "schema": "pqvcs/appliance-export-manifest/v1",
        "exportRevision": decoded.export_revision,
        "exportDigestHex": export_digest_hex,
        "aggregateBytes": artifact.receipt.aggregate_bytes,
        "objectCount": artifact.receipt.object_count,
        "proofSets": manifest_sets,
    });
    let manifest_path = out_dir.join("export-manifest.json");
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| format!("serialize export manifest: {err}"))?;
    write_file(&manifest_path, &manifest_bytes, false)?;
    files_written.push(manifest_path);

    Ok(ExportSummary {
        out_dir: out_dir.to_path_buf(),
        export_revision: decoded.export_revision,
        proof_set_count: decoded.proof_sets.len(),
        files_written,
        export_digest_hex,
    })
}
