//! GitHub OIDC ephemeral key attestation and verification
//! (`ordinality.oidc-attestation.v1`).
//!
//! In keyless CI mode, `actions/sign` generates an ephemeral key pair, requests
//! a GitHub OIDC JWT with `audience = "pqvcs-sign:<ephemeral_key_id>"`, and
//! calls `pqvcs-sign key attest-oidc` to write a signed attestation binding the
//! ephemeral post-quantum key to the OIDC JWT and an optional RFC 3161
//! timestamp token.
//!
//! Verification (`pqvcs-sign verify --oidc-repo <owner/name>`) supports both:
//! - Online HTTPS OIDC discovery (`<pinned_issuer>/.well-known/openid-configuration`
//!   -> `jwks_uri`) with atomic local caching under `<key_store>/oidc-cache/`
//!   and automatic refresh on key-ID (`kid`) rotation.
//! - Strictly offline verification (`--offline`, `--oidc-jwks`,
//!   `PQVCS_OIDC_JWKS_FILE`, or pre-populated `<key_store>/oidc-cache/` /
//!   `<key_store>/oidc-jwks.json`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel_primitives::clock::{Clock, SystemClock};
use pqvcs_kernel_primitives::crypto::jws::{verify_jws_es256, verify_jws_es384, verify_jws_rs256};
use pqvcs_kernel_primitives::crypto::{
    verify_signature, KeyId, Profile, PublicKey, SigAlgorithm, Signature,
};
use zeroize::Zeroizing;

use crate::base64::{decode_standard_whitespace, decode_url, encode_standard};
use crate::display::escape;
use crate::error::ToolError;
use crate::json::{self, Json};
use crate::json_parse::{parse_json, JsonValue};
use crate::keys::{
    create_temp, select_signer_with_env_and_mode, sync_dir, ProfileArg, SignerBackendArg,
};
pub(crate) use crate::oidc_jwks::{load_tsa_cert, JwksResolver};
use crate::oidc_jwks::{read_bounded_bytes, read_bounded_utf8};
use crate::output::{self, OutputMode};
use crate::rfc3161;
use crate::verify::parse_key_id;

/// Schema identifier for OIDC ephemeral-key attestations.
pub const OIDC_ATTESTATION_SCHEMA: &str = "ordinality.oidc-attestation.v1";
/// Default GitHub Actions OIDC issuer URL.
pub const DEFAULT_GITHUB_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";
/// Environment variable carrying the raw OIDC JWT for `key attest-oidc`.
pub const OIDC_TOKEN_VAR: &str = "PQVCS_OIDC_TOKEN";
/// Environment variable pointing to an offline OIDC JWKS JSON snapshot.
pub const OIDC_JWKS_FILE_VAR: &str = "PQVCS_OIDC_JWKS_FILE";
/// Environment variable pointing to a trusted RFC 3161 TSA certificate (PEM or DER).
pub const TSA_CERT_FILE_VAR: &str = "PQVCS_TSA_CERT_FILE";
/// Audience prefix binding an OIDC token to an ephemeral Key_ID.
pub const OIDC_AUDIENCE_PREFIX: &str = "pqvcs-sign:";
/// File suffix for per-signature OIDC attestation files.
pub const OIDC_ATTESTATION_SUFFIX: &str = ".oidc.json";
/// Fallback shared attestation filename inside a signature directory.
pub const OIDC_SHARED_ATTESTATION_NAME: &str = "oidc-attestation.json";
/// Subdirectory under the key store holding cached per-issuer JWKS files.
pub(crate) const OIDC_CACHE_DIR: &str = "oidc-cache";
/// Domain separation prefix for the ephemeral key's binding signature.
const OIDC_BINDING_DOMAIN_TAG: &[u8] = b"pqvcs/oidc-attestation/v1\0";
/// Maximum size of an attestation or JWKS file in bytes (128 KiB).
pub(crate) const MAX_OIDC_FILE_LEN: usize = 128 * 1024;
pub(crate) const OIDC_FILE_READ_CAP: u64 = 131_073;
/// Maximum clock skew allowance (seconds) when comparing signing_time to JWT validity window.
const JWT_TIME_SKEW_SECS: u64 = 300;

/// Flags for `pqvcs-sign key attest-oidc`.
#[derive(Debug, Args)]
pub struct AttestOidcArgs {
    /// Path to write the signed OIDC attestation JSON file.
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,
    /// Optional path to a DER-encoded RFC 3161 timestamp response/token to bind.
    #[arg(long, value_name = "PATH")]
    pub timestamp_token: Option<PathBuf>,
    /// Use the ephemeral key in this file instead of PQVCS_SIGNING_KEY.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// Signer backend to use (auto, software, os-keychain, pkcs11, cloud-kms).
    #[arg(long, value_enum, value_name = "BACKEND")]
    pub signer_backend: Option<SignerBackendArg>,
    /// Signer key URI (`keychain://...`, `pkcs11:...`, `kms://...`, `file://...`).
    #[arg(long, value_name = "URI")]
    pub key_uri: Option<String>,
    /// Optional PEM CA bundle for HTTPS KMS backends (or set PQVCS_CA_BUNDLE).
    #[arg(long, value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// The profile the ephemeral key must have.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
}

/// Verified OIDC identity extracted from an attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOidcAttestation {
    /// The attested ephemeral Key_ID.
    pub key_id: KeyId,
    /// Verified `iss` claim.
    pub issuer: String,
    /// Verified `repository` claim (if present).
    pub repository: Option<String>,
    /// Verified `sub` claim (if present).
    pub subject: Option<String>,
    /// Verified `workflow` or `job_workflow_ref` claim (if present).
    pub workflow: Option<String>,
    /// Verified `sha` claim (if present).
    pub sha: Option<String>,
    /// Verified `ref` claim (if present).
    pub git_ref: Option<String>,
    /// JWT issued-at / not-before timestamp in seconds (if present).
    pub not_before_secs: Option<u64>,
    /// JWT expiration timestamp in seconds (if present).
    pub expires_at_secs: Option<u64>,
    /// Whether an RFC 3161 timestamp token was bound.
    pub has_timestamp_token: bool,
    /// Verified RFC 3161 `TSTInfo.genTime` (seconds since Unix epoch), when
    /// verified against a trusted TSA certificate.
    pub verified_timestamp_secs: Option<u64>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedJwt {
    alg: String,
    kid: Option<String>,
    signing_input: Vec<u8>,
    signature: Vec<u8>,
    issuer: String,
    subject: Option<String>,
    audiences: Vec<String>,
    repository: Option<String>,
    workflow: Option<String>,
    sha: Option<String>,
    git_ref: Option<String>,
    iat: Option<u64>,
    nbf: Option<u64>,
    exp: Option<u64>,
}

#[derive(Debug, Clone)]
enum JwkKey {
    Rsa {
        kid: Option<String>,
        n: Vec<u8>,
        e: Vec<u8>,
    },
    Ec {
        kid: Option<String>,
        crv: String,
        x: Vec<u8>,
        y: Vec<u8>,
    },
}

/// Offline JWKS key set loaded from a local JSON file.
#[derive(Debug, Clone)]
pub struct OfflineJwks {
    keys: Vec<JwkKey>,
}

#[derive(Debug)]
pub(crate) enum JwtVerifyErr {
    UnknownKid(String),
    BadSignature(String),
}

impl JwtVerifyErr {
    fn into_message(self) -> String {
        match self {
            Self::UnknownKid(msg) | Self::BadSignature(msg) => msg,
        }
    }
}

impl OfflineJwks {
    /// Parses a JWKS JSON document (`{"keys": [...]}`).
    pub fn parse(text: &str) -> Result<Self, String> {
        let root = parse_json(text)?;
        let obj = root
            .as_object()
            .ok_or_else(|| "JWKS root must be a JSON object".to_owned())?;
        let keys_arr = obj
            .get("keys")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "JWKS missing keys array".to_owned())?;
        let mut keys = Vec::new();
        for item in keys_arr {
            let Some(kobj) = item.as_object() else {
                continue;
            };
            let Some(kty) = kobj.get("kty").and_then(JsonValue::as_str) else {
                continue;
            };
            let kid = kobj
                .get("kid")
                .and_then(JsonValue::as_str)
                .map(str::to_owned);
            match kty {
                "RSA" => {
                    let Some(n_b64) = kobj.get("n").and_then(JsonValue::as_str) else {
                        continue;
                    };
                    let Some(e_b64) = kobj.get("e").and_then(JsonValue::as_str) else {
                        continue;
                    };
                    let n = decode_url(n_b64).map_err(|e| format!("JWKS RSA n: {e}"))?;
                    let e = decode_url(e_b64).map_err(|e| format!("JWKS RSA e: {e}"))?;
                    keys.push(JwkKey::Rsa { kid, n, e });
                }
                "EC" => {
                    let Some(crv) = kobj.get("crv").and_then(JsonValue::as_str) else {
                        continue;
                    };
                    let Some(x_b64) = kobj.get("x").and_then(JsonValue::as_str) else {
                        continue;
                    };
                    let Some(y_b64) = kobj.get("y").and_then(JsonValue::as_str) else {
                        continue;
                    };
                    let x = decode_url(x_b64).map_err(|e| format!("JWKS EC x: {e}"))?;
                    let y = decode_url(y_b64).map_err(|e| format!("JWKS EC y: {e}"))?;
                    keys.push(JwkKey::Ec {
                        kid,
                        crv: crv.to_owned(),
                        x,
                        y,
                    });
                }
                _ => {}
            }
        }
        if keys.is_empty() {
            return Err("JWKS contains no supported RSA or EC keys".to_owned());
        }
        Ok(Self { keys })
    }

    pub(crate) fn verify_jwt_classified(&self, jwt: &ParsedJwt) -> Result<(), JwtVerifyErr> {
        let mut tried = false;
        for key in &self.keys {
            let key_kid = match key {
                JwkKey::Rsa { kid, .. } | JwkKey::Ec { kid, .. } => kid.as_deref(),
            };
            if let (Some(want), Some(have)) = (jwt.kid.as_deref(), key_kid)
                && want != have
            {
                continue;
            }
            let ok = match (jwt.alg.as_str(), key) {
                ("RS256", JwkKey::Rsa { n, e, .. }) => {
                    tried = true;
                    verify_jws_rs256(n, e, &jwt.signing_input, &jwt.signature).is_ok()
                }
                ("ES256", JwkKey::Ec { crv, x, y, .. }) if crv == "P-256" => {
                    tried = true;
                    verify_jws_es256(x, y, &jwt.signing_input, &jwt.signature).is_ok()
                }
                ("ES384", JwkKey::Ec { crv, x, y, .. }) if crv == "P-384" => {
                    tried = true;
                    verify_jws_es384(x, y, &jwt.signing_input, &jwt.signature).is_ok()
                }
                _ => false,
            };
            if ok {
                return Ok(());
            }
        }
        if !tried {
            return Err(JwtVerifyErr::UnknownKid(format!(
                "no matching JWKS key found for alg '{}' kid '{}'",
                jwt.alg,
                jwt.kid.as_deref().unwrap_or("(none)")
            )));
        }
        Err(JwtVerifyErr::BadSignature(
            "OIDC JWT signature verification failed against JWKS".to_owned(),
        ))
    }

    pub(crate) fn verify_jwt(&self, jwt: &ParsedJwt) -> Result<(), String> {
        self.verify_jwt_classified(jwt)
            .map_err(JwtVerifyErr::into_message)
    }
}

fn parse_jwt_compact(token: &str) -> Result<ParsedJwt, String> {
    let mut parts = token.trim().split('.');
    let header_b64 = parts.next().ok_or_else(|| "malformed JWT".to_owned())?;
    let payload_b64 = parts.next().ok_or_else(|| "malformed JWT".to_owned())?;
    let sig_b64 = parts.next().ok_or_else(|| "malformed JWT".to_owned())?;
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err("JWT must have exactly three dot-separated segments".to_owned());
    }
    let header_bytes = decode_url(header_b64).map_err(|e| format!("JWT header base64url: {e}"))?;
    let payload_bytes =
        decode_url(payload_b64).map_err(|e| format!("JWT payload base64url: {e}"))?;
    let signature = decode_url(sig_b64).map_err(|e| format!("JWT signature base64url: {e}"))?;

    let header_str =
        std::str::from_utf8(&header_bytes).map_err(|_| "JWT header is not UTF-8".to_owned())?;
    let payload_str =
        std::str::from_utf8(&payload_bytes).map_err(|_| "JWT payload is not UTF-8".to_owned())?;

    let header_val = parse_json(header_str).map_err(|e| format!("JWT header JSON: {e}"))?;
    let header_obj = header_val
        .as_object()
        .ok_or_else(|| "JWT header must be a JSON object".to_owned())?;
    let alg = header_obj
        .get("alg")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "JWT header missing alg".to_owned())?
        .to_owned();
    let kid = header_obj
        .get("kid")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);

    let payload_val = parse_json(payload_str).map_err(|e| format!("JWT payload JSON: {e}"))?;
    let payload_obj = payload_val
        .as_object()
        .ok_or_else(|| "JWT payload must be a JSON object".to_owned())?;
    let issuer = payload_obj
        .get("iss")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "JWT payload missing iss claim".to_owned())?
        .to_owned();
    let subject = payload_obj
        .get("sub")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let audiences = match payload_obj.get("aud") {
        Some(JsonValue::String(s)) => vec![s.clone()],
        Some(JsonValue::Array(items)) => items
            .iter()
            .filter_map(JsonValue::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    let repository = payload_obj
        .get("repository")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let workflow = payload_obj
        .get("job_workflow_ref")
        .or_else(|| payload_obj.get("workflow"))
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let sha = payload_obj
        .get("sha")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let git_ref = payload_obj
        .get("ref")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let iat = payload_obj.get("iat").and_then(JsonValue::as_u64);
    let nbf = payload_obj.get("nbf").and_then(JsonValue::as_u64);
    let exp = payload_obj.get("exp").and_then(JsonValue::as_u64);

    let mut signing_input = Vec::with_capacity(
        header_b64
            .len()
            .saturating_add(1)
            .saturating_add(payload_b64.len()),
    );
    signing_input.extend_from_slice(header_b64.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(payload_b64.as_bytes());

    Ok(ParsedJwt {
        alg,
        kid,
        signing_input,
        signature,
        issuer,
        subject,
        audiences,
        repository,
        workflow,
        sha,
        git_ref,
        iat,
        nbf,
        exp,
    })
}

fn push_len_bytes(out: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
}

fn binding_payload(
    ephemeral_key_id: &KeyId,
    oidc_token: &str,
    rfc3161_b64: Option<&str>,
    created_at_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(OIDC_BINDING_DOMAIN_TAG);
    push_len_bytes(&mut out, ephemeral_key_id.as_bytes());
    push_len_bytes(&mut out, oidc_token.as_bytes());
    push_len_bytes(&mut out, rfc3161_b64.unwrap_or("").as_bytes());
    out.extend_from_slice(&created_at_ms.to_be_bytes());
    out
}

/// Validates full ASN.1 DER CMS `SignedData` + `TSTInfo` structure of an RFC 3161 token.
fn validate_rfc3161_der(bytes: &[u8]) -> Result<(), String> {
    rfc3161::validate_rfc3161_der(bytes).map(|_| ())
}

/// Runs `pqvcs-sign key attest-oidc`: binds an ephemeral signing key to a
/// GitHub OIDC JWT supplied via `PQVCS_OIDC_TOKEN` and an optional RFC 3161
/// timestamp token.
pub fn attest_oidc_with_mode(args: &AttestOidcArgs, mode: OutputMode) -> Result<(), ToolError> {
    let raw_token = std::env::var(OIDC_TOKEN_VAR).map_err(|_| {
        ToolError::OidcVerification(format!(
            "{OIDC_TOKEN_VAR} is not set; supply the OIDC JWT via the environment"
        ))
    })?;
    let token = Zeroizing::new(raw_token.trim().to_owned());
    if token.is_empty() {
        return Err(ToolError::OidcVerification(format!(
            "{OIDC_TOKEN_VAR} is set but empty"
        )));
    }
    let parsed_jwt = parse_jwt_compact(&token).map_err(ToolError::OidcVerification)?;

    let selected = select_signer_with_env_and_mode(
        args.signer_backend,
        args.key_uri.as_deref(),
        args.key_file.as_deref(),
        args.ca_bundle.as_deref(),
        args.profile.map(Profile::from),
        |name| std::env::var_os(name),
        mode,
    )?;
    let key_id = selected.signer.key_id();
    let key_id_hex = hex::encode(key_id.as_bytes());
    let expected_aud = format!("{OIDC_AUDIENCE_PREFIX}{key_id_hex}");
    if !parsed_jwt.audiences.iter().any(|a| a == &expected_aud) {
        return Err(ToolError::OidcVerification(format!(
            "OIDC token audience does not bind this ephemeral key (expected '{expected_aud}')"
        )));
    }

    let rfc3161_b64 = match &args.timestamp_token {
        Some(path) => {
            let der = read_bounded_bytes(path, "RFC 3161 timestamp token")?;
            validate_rfc3161_der(&der).map_err(ToolError::OidcVerification)?;
            Some(encode_standard(&der))
        }
        None => None,
    };

    let created_at_ms = SystemClock.now();
    let payload = binding_payload(&key_id, &token, rfc3161_b64.as_deref(), created_at_ms);
    let binding_sig = selected.signer.sign(&payload)?;
    let pk = selected.signer.public_key();

    let claims_obj = Json::Object(vec![
        ("issuer", Json::text(&parsed_jwt.issuer)),
        ("subject", Json::opt_text(parsed_jwt.subject.as_deref())),
        (
            "audience",
            Json::Array(parsed_jwt.audiences.iter().map(Json::text).collect()),
        ),
        (
            "repository",
            Json::opt_text(parsed_jwt.repository.as_deref()),
        ),
        ("workflow", Json::opt_text(parsed_jwt.workflow.as_deref())),
        ("sha", Json::opt_text(parsed_jwt.sha.as_deref())),
        ("ref", Json::opt_text(parsed_jwt.git_ref.as_deref())),
        ("iat", parsed_jwt.iat.map_or(Json::Null, Json::Number)),
        ("exp", parsed_jwt.exp.map_or(Json::Null, Json::Number)),
    ]);

    let doc = Json::Object(vec![
        ("schema", Json::text(OIDC_ATTESTATION_SCHEMA)),
        ("ephemeral_key_id", Json::text(&key_id_hex)),
        ("ephemeral_algorithm", Json::text(escape(pk.alg().id()))),
        ("ephemeral_public_key", Json::text(hex::encode(pk.encode()))),
        ("oidc_token", Json::text(token.as_str())),
        ("claims", claims_obj),
        (
            "rfc3161_timestamp_token",
            Json::opt_text(rfc3161_b64.as_deref()),
        ),
        ("created_at_ms", Json::Number(created_at_ms)),
        (
            "binding_signature",
            Json::text(hex::encode(binding_sig.bytes())),
        ),
    ]);
    let mut rendered = doc.render();
    rendered.push('\n');

    let dir = args
        .out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|source| ToolError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    }
    let mut prefix = std::ffi::OsString::from(".");
    prefix.push(args.out.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(dir, &prefix, |p| {
        OpenOptions::new().write(true).create_new(true).open(p)
    });
    let mut file = file.map_err(|source| ToolError::Io {
        path: tmp.clone(),
        source,
    })?;
    if let Err(source) = file
        .write_all(rendered.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io { path: tmp, source });
    }
    drop(file);
    if let Err(source) = pqvcs_kernel_primitives::atomic_rename::rename_with_retry(&tmp, &args.out)
    {
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io {
            path: args.out.clone(),
            source,
        });
    }
    if let Err(source) = sync_dir(dir) {
        return Err(ToolError::PublicationUncertain {
            path: args.out.clone(),
            source,
        });
    }

    match mode {
        OutputMode::Human => {
            outln!("attested {key_id_hex}");
            outln!("issuer   {}", parsed_jwt.issuer);
            if let Some(repo) = &parsed_jwt.repository {
                outln!("repo     {repo}");
            }
            outln!("file     {}", args.out.display());
            Ok(())
        }
        OutputMode::Quiet => Ok(()),
        OutputMode::Json => {
            let data = Json::Object(vec![
                ("key_id", Json::text(key_id_hex)),
                ("issuer", Json::text(parsed_jwt.issuer)),
                ("repository", Json::opt_text(parsed_jwt.repository)),
                ("attestation", Json::text(args.out.display().to_string())),
                ("has_timestamp_token", Json::Bool(rfc3161_b64.is_some())),
            ]);
            output::write_raw_out(&json::success("key attest-oidc", data))
        }
    }
}

/// Resolves the OIDC attestation path for a signature file.
pub fn resolve_attestation_path(sig_path: &Path, explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    let mut per_sig = sig_path.as_os_str().to_os_string();
    per_sig.push(OIDC_ATTESTATION_SUFFIX);
    let per_sig_path = PathBuf::from(per_sig);
    if per_sig_path.is_file() {
        return per_sig_path;
    }
    if let Some(parent) = sig_path.parent() {
        let shared = parent.join(OIDC_SHARED_ATTESTATION_NAME);
        if shared.is_file() {
            return shared;
        }
    }
    per_sig_path
}

/// Verifies an offline OIDC attestation file against `jwks`, expected issuer,
/// and expected repository.
#[allow(dead_code)]
pub fn verify_oidc_attestation(
    path: &Path,
    jwks: &OfflineJwks,
    expected_issuer: &str,
    expected_repo: Option<&str>,
) -> Result<VerifiedOidcAttestation, ToolError> {
    let resolver = JwksResolver::from_offline_jwks(expected_issuer, jwks.clone());
    verify_oidc_attestation_with_resolver(path, &resolver, expected_issuer, expected_repo, None)
}

/// Verifies an OIDC attestation file using `resolver` (online HTTPS discovery
/// with caching or offline snapshot), expected issuer, expected repository, and
/// optional trusted RFC 3161 TSA certificate bytes.
pub fn verify_oidc_attestation_with_resolver(
    path: &Path,
    resolver: &JwksResolver,
    expected_issuer: &str,
    expected_repo: Option<&str>,
    tsa_cert_bytes: Option<&[u8]>,
) -> Result<VerifiedOidcAttestation, ToolError> {
    let text = read_bounded_utf8(path, "OIDC attestation")?;
    let root = parse_json(&text).map_err(|e| {
        ToolError::OidcVerification(format!("invalid attestation {}: {e}", path.display()))
    })?;
    let obj = root.as_object().ok_or_else(|| {
        ToolError::OidcVerification("attestation root must be an object".to_owned())
    })?;

    let schema = obj
        .get("schema")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::OidcVerification("attestation missing schema".to_owned()))?;
    if schema != OIDC_ATTESTATION_SCHEMA {
        return Err(ToolError::OidcVerification(format!(
            "unsupported attestation schema '{schema}'"
        )));
    }

    let key_id_str = obj
        .get("ephemeral_key_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::OidcVerification("attestation missing ephemeral_key_id".to_owned())
        })?;
    let key_id = parse_key_id(key_id_str).map_err(ToolError::OidcVerification)?;
    let alg_str = obj
        .get("ephemeral_algorithm")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::OidcVerification("attestation missing ephemeral_algorithm".to_owned())
        })?;
    let alg = SigAlgorithm::from_id(alg_str.as_bytes()).ok_or_else(|| {
        ToolError::OidcVerification(format!("unsupported ephemeral_algorithm '{alg_str}'"))
    })?;
    let pk_hex = obj
        .get("ephemeral_public_key")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::OidcVerification("attestation missing ephemeral_public_key".to_owned())
        })?;
    let pk_bytes = hex::decode(pk_hex).map_err(|_| {
        ToolError::OidcVerification("invalid hex in ephemeral_public_key".to_owned())
    })?;
    let pk = PublicKey::from_encoded(alg, &pk_bytes)
        .map_err(|_| ToolError::OidcVerification("invalid ephemeral public key".to_owned()))?;
    if pk.key_id() != key_id {
        return Err(ToolError::OidcVerification(
            "ephemeral_key_id does not match ephemeral_public_key".to_owned(),
        ));
    }

    let oidc_token = obj
        .get("oidc_token")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::OidcVerification("attestation missing oidc_token".to_owned()))?;
    let created_at_ms = obj
        .get("created_at_ms")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            ToolError::OidcVerification("attestation missing created_at_ms".to_owned())
        })?;
    let (rfc3161_b64, verified_timestamp_secs) = match obj.get("rfc3161_timestamp_token") {
        None | Some(JsonValue::Null) => {
            if tsa_cert_bytes.is_some() {
                return Err(ToolError::OidcVerification(
                    "--tsa-cert was specified but OIDC attestation contains no RFC 3161 timestamp token"
                        .to_owned(),
                ));
            }
            (None, None)
        }
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                ToolError::OidcVerification("rfc3161_timestamp_token must be a string".to_owned())
            })?;
            let der = decode_standard_whitespace(s)
                .map_err(|e| ToolError::OidcVerification(format!("rfc3161 base64: {e}")))?;
            validate_rfc3161_der(&der).map_err(ToolError::OidcVerification)?;
            let verified_secs = if let Some(cert_bytes) = tsa_cert_bytes {
                let verified_ts =
                    rfc3161::verify_rfc3161_timestamp(&der, oidc_token.as_bytes(), cert_bytes)
                        .map_err(ToolError::OidcVerification)?;
                Some(verified_ts.gen_time_secs)
            } else {
                None
            };
            (Some(s), verified_secs)
        }
    };
    let binding_sig_hex = obj
        .get("binding_signature")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::OidcVerification("attestation missing binding_signature".to_owned())
        })?;
    let binding_sig_bytes = hex::decode(binding_sig_hex)
        .map_err(|_| ToolError::OidcVerification("invalid hex in binding_signature".to_owned()))?;

    let payload = binding_payload(&key_id, oidc_token, rfc3161_b64, created_at_ms);
    let binding_sig = Signature::new(alg, binding_sig_bytes);
    verify_signature(&pk, &payload, &binding_sig).map_err(|e| {
        ToolError::OidcVerification(format!("ephemeral key binding signature invalid: {e}"))
    })?;

    let jwt = parse_jwt_compact(oidc_token).map_err(ToolError::OidcVerification)?;
    resolver.verify_jwt(&jwt)?;

    let expected_aud = format!("{OIDC_AUDIENCE_PREFIX}{}", hex::encode(key_id.as_bytes()));
    if !jwt.audiences.iter().any(|a| a == &expected_aud) {
        return Err(ToolError::OidcVerification(format!(
            "OIDC JWT audience does not bind ephemeral key {}",
            hex::encode(key_id.as_bytes())
        )));
    }
    if jwt.issuer.trim_end_matches('/') != expected_issuer.trim_end_matches('/') {
        return Err(ToolError::OidcVerification(format!(
            "OIDC issuer mismatch: expected '{expected_issuer}', got '{}'",
            jwt.issuer
        )));
    }
    if let Some(want_repo) = expected_repo {
        match jwt.repository.as_deref() {
            Some(have) if have == want_repo => {}
            Some(have) => {
                return Err(ToolError::OidcVerification(format!(
                    "OIDC repository mismatch: expected '{want_repo}', got '{have}'"
                )));
            }
            None => {
                return Err(ToolError::OidcVerification(format!(
                    "OIDC token is missing repository claim (expected '{want_repo}')"
                )));
            }
        }
    }
    let not_before = jwt.nbf.or(jwt.iat);
    if let (Some(nbf), Some(exp)) = (not_before, jwt.exp)
        && exp < nbf
    {
        return Err(ToolError::OidcVerification(
            "OIDC token has exp earlier than nbf/iat".to_owned(),
        ));
    }

    Ok(VerifiedOidcAttestation {
        key_id,
        issuer: jwt.issuer,
        repository: jwt.repository,
        subject: jwt.subject,
        workflow: jwt.workflow,
        sha: jwt.sha,
        git_ref: jwt.git_ref,
        not_before_secs: not_before,
        expires_at_secs: jwt.exp,
        has_timestamp_token: rfc3161_b64.is_some(),
        verified_timestamp_secs,
    })
}

/// Verifies that the artifact's `signing_time_ms` falls within the OIDC
/// token's validity window (with bounded clock skew).
pub fn check_signing_time_within_oidc_window(
    signing_time_ms: u64,
    attested: &VerifiedOidcAttestation,
) -> Result<(), ToolError> {
    check_witnessed_time_within_oidc_window(signing_time_ms, attested, "artifact signing_time")
}

/// Verifies that a witnessed timestamp (transparency log `integrated_time_ms`,
/// RFC 3161 `TSTInfo.genTime`, or artifact `signing_time`) falls within the
/// OIDC token's validity window `[nbf - 300s, exp + 300s]`.
pub fn check_witnessed_time_within_oidc_window(
    witnessed_time_ms: u64,
    attested: &VerifiedOidcAttestation,
    label: &str,
) -> Result<(), ToolError> {
    let witnessed_secs = witnessed_time_ms / 1000;
    if let Some(nbf) = attested.not_before_secs
        && witnessed_secs < nbf.saturating_sub(JWT_TIME_SKEW_SECS)
    {
        return Err(ToolError::OidcVerification(format!(
            "{label} precedes OIDC token validity window"
        )));
    }
    if let Some(exp) = attested.expires_at_secs
        && witnessed_secs > exp.saturating_add(JWT_TIME_SKEW_SECS)
    {
        return Err(ToolError::OidcVerification(format!(
            "{label} is after OIDC token expiration"
        )));
    }
    Ok(())
}
