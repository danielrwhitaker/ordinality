//! Transparency log client and offline Merkle inclusion proof verifier
//! (`ordinality.tlog-proof.v1`).
//!
//! Records canonical `.pqsig` statements in a transparency log without
//! re-signing artifacts, attaches post-quantum signed checkpoints and RFC 9162
//! Merkle inclusion proofs (`<FILE>.pqsig.tlog.json`), and verifies them
//! offline via `pqvcs_kernel_primitives::merkle::verify_inclusion`.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel_primitives::artifact::SignatureFile;
use pqvcs_kernel_primitives::crypto::{
    verify_signature, KeyId, PublicKey, SigAlgorithm, Signature,
};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::hash::HashAlgorithm;
use pqvcs_kernel_primitives::merkle::{leaf_hash, verify_inclusion};

use crate::base64::encode_standard;
use crate::display::escape;
use crate::error::ToolError;
use crate::https::https_post_json_utf8;
use crate::json::Json;
use crate::json_parse::{parse_json, JsonValue};
use crate::keys::{create_temp, sync_dir};
use crate::regular_file::open_regular_file;
use crate::verify::parse_key_id;

/// Schema identifier for transparency log proof sidecar files.
pub(crate) const TLOG_PROOF_SCHEMA: &str = "ordinality.tlog-proof.v1";
/// Environment variable specifying an HTTPS transparency log URL for `sign`.
pub(crate) const TLOG_URL_VAR: &str = "PQVCS_TLOG_URL";
/// Sidecar suffix for per-signature transparency log proof files.
pub(crate) const TLOG_PROOF_SUFFIX: &str = ".tlog.json";
/// Domain tag for transparency log leaf commitments.
const TLOG_LEAF_DOMAIN_TAG: &[u8] = b"pqvcs/tlog-leaf/v1\0";
/// Domain tag for signed transparency log checkpoints.
const TLOG_CHECKPOINT_DOMAIN_TAG: &[u8] = b"pqvcs/tlog-checkpoint/v1\0";
/// Maximum transparency log proof or HTTP response size (128 KiB).
const MAX_TLOG_PROOF_LEN: usize = 128 * 1024;
const TLOG_PROOF_READ_CAP: u64 = 131_073;

/// Verified transparency log inclusion proof and signed checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedTlogProof {
    /// Log origin identifier.
    pub origin: String,
    /// Zero-based leaf index in the transparency log.
    pub log_index: u64,
    /// Checkpoint tree size.
    pub tree_size: u64,
    /// Witnessed integration timestamp in milliseconds since Unix epoch.
    pub integrated_time_ms: u64,
    /// Checkpoint timestamp in milliseconds since Unix epoch.
    pub checkpoint_time_ms: u64,
    /// Hex-encoded checkpoint Merkle root hash.
    pub root_hash_hex: String,
    /// Transparency log operator Key_ID.
    pub log_key_id: KeyId,
}

/// Computes the canonical transparency log leaf payload binding `statement_bytes`
/// and `integrated_time_ms`.
pub fn tlog_leaf_payload(statement_bytes: &[u8], integrated_time_ms: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        TLOG_LEAF_DOMAIN_TAG
            .len()
            .saturating_add(4)
            .saturating_add(statement_bytes.len())
            .saturating_add(8),
    );
    out.extend_from_slice(TLOG_LEAF_DOMAIN_TAG);
    let len = u32::try_from(statement_bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(statement_bytes);
    out.extend_from_slice(&integrated_time_ms.to_be_bytes());
    out
}

/// Computes the canonical payload signed by a transparency log checkpoint key.
pub fn tlog_checkpoint_payload(
    origin: &str,
    tree_size: u64,
    hash_alg: HashAlgorithm,
    root_hash: &[u8],
    checkpoint_time_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(TLOG_CHECKPOINT_DOMAIN_TAG);
    push_len_bytes(&mut out, origin.as_bytes());
    out.extend_from_slice(&tree_size.to_be_bytes());
    push_len_bytes(&mut out, hash_alg.name().as_bytes());
    push_len_bytes(&mut out, root_hash);
    out.extend_from_slice(&checkpoint_time_ms.to_be_bytes());
    out
}

fn push_len_bytes(out: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
}

/// Resolves the transparency log proof path for `sig_path`:
/// returns `Some(path)` if `--tlog-proof` was passed or if `<sig_path>.tlog.json`
/// exists on disk.
pub(crate) fn resolve_tlog_proof_path(sig_path: &Path, explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    let mut sidecar = sig_path.as_os_str().to_os_string();
    sidecar.push(TLOG_PROOF_SUFFIX);
    let candidate = PathBuf::from(sidecar);
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

/// Returns the default sidecar path `<sig_path>.tlog.json`.
pub(crate) fn default_tlog_proof_path(sig_path: &Path) -> PathBuf {
    let mut sidecar = sig_path.as_os_str().to_os_string();
    sidecar.push(TLOG_PROOF_SUFFIX);
    PathBuf::from(sidecar)
}

/// Trust policy for transparency log checkpoint verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlogTrustMode {
    /// Offline verification: requires at least one pinned trust anchor
    /// (`--tlog-key` or a non-empty `--tlog-root`).
    RequirePinnedAnchor,
    /// Online HTTPS submission (`sign --tlog-url`): transport is authenticated
    /// by TLS to the caller-specified `--tlog-url`.
    AllowUnpinnedOnlineSubmission,
}

fn validate_tlog_trust_anchors<'a>(
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&'a str>,
    mode: TlogTrustMode,
) -> Result<Option<&'a str>, ToolError> {
    let pinned_root = match pinned_root_hex {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ToolError::TlogVerification(
                    "pinned --tlog-root must not be empty".to_owned(),
                ));
            }
            Some(trimmed)
        }
        None => None,
    };
    if mode == TlogTrustMode::RequirePinnedAnchor
        && pinned_log_key.is_none()
        && pinned_root.is_none()
    {
        return Err(ToolError::TlogVerification(
            "offline transparency log verification requires a pinned trust anchor (--tlog-key or --tlog-root)"
                .to_owned(),
        ));
    }
    Ok(pinned_root)
}

/// Submits a canonical `.pqsig` statement to an HTTPS transparency log endpoint
/// (`POST <tlog_url>/v1/entries`), verifies the returned inclusion proof and
/// checkpoint signature immediately, and returns the raw proof JSON and verified
/// metadata.
pub(crate) fn submit_statement_to_tlog(
    tlog_url: &str,
    sig_bytes: &[u8],
    ca_bundle: Option<&Path>,
) -> Result<(String, VerifiedTlogProof), ToolError> {
    let sig_file = SignatureFile::decode(sig_bytes)
        .map_err(|e| ToolError::TlogVerification(format!("cannot decode .pqsig: {e}")))?;
    let statement_id = sig_file
        .statement_id()
        .map_err(|e| ToolError::TlogVerification(format!("cannot compute statement_id: {e}")))?;
    let statement_b64 = encode_standard(&sig_file.signed.payload);
    let endpoint = format!("{}/v1/entries", tlog_url.trim_end_matches('/'));
    let req_json = Json::Object(vec![
        ("statement_id", Json::text(statement_id.to_string())),
        ("statement_b64", Json::text(statement_b64)),
    ])
    .render();
    let resp_json = https_post_json_utf8(&endpoint, &req_json, MAX_TLOG_PROOF_LEN, ca_bundle, None)
        .map_err(|e| ToolError::TlogVerification(format!("tlog submission failed: {e}")))?;
    let verified = verify_tlog_proof_json_with_mode(
        &resp_json,
        sig_bytes,
        None,
        None,
        TlogTrustMode::AllowUnpinnedOnlineSubmission,
    )?;
    Ok((resp_json, verified))
}

/// Atomically writes a transparency log proof JSON document to `out_path`.
pub(crate) fn write_tlog_proof_atomic(out_path: &Path, json_text: &str) -> Result<(), ToolError> {
    let dir = out_path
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
    prefix.push(out_path.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(dir, &prefix, |p| {
        OpenOptions::new().write(true).create_new(true).open(p)
    });
    let mut file = file.map_err(|source| ToolError::Io {
        path: tmp.clone(),
        source,
    })?;
    let mut rendered = json_text.trim_end().to_owned();
    rendered.push('\n');
    if let Err(source) = file
        .write_all(rendered.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io { path: tmp, source });
    }
    drop(file);
    if let Err(source) = pqvcs_kernel_primitives::atomic_rename::rename_with_retry(&tmp, out_path) {
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io {
            path: out_path.to_path_buf(),
            source,
        });
    }
    if let Err(source) = sync_dir(dir) {
        return Err(ToolError::PublicationUncertain {
            path: out_path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Reads and verifies a transparency log proof file offline against `sig_bytes`
/// and at least one pinned trust anchor (`pinned_log_key` or `pinned_root_hex`).
pub(crate) fn verify_tlog_proof_file(
    path: &Path,
    sig_bytes: &[u8],
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&str>,
) -> Result<VerifiedTlogProof, ToolError> {
    let pinned_root = validate_tlog_trust_anchors(
        pinned_log_key,
        pinned_root_hex,
        TlogTrustMode::RequirePinnedAnchor,
    )?;
    let mut file = open_regular_file(path).map_err(|e| match e {
        ToolError::NotRegularFile(p) => ToolError::TlogVerification(format!(
            "transparency log proof {} is not a regular file",
            p.display()
        )),
        ToolError::Io { path, source } => ToolError::TlogVerification(format!(
            "transparency log proof {}: {source}",
            path.display()
        )),
        other => other,
    })?;
    let mut bytes = Vec::new();
    Read::take(&mut file, TLOG_PROOF_READ_CAP)
        .read_to_end(&mut bytes)
        .map_err(|source| {
            ToolError::TlogVerification(format!(
                "transparency log proof {}: {source}",
                path.display()
            ))
        })?;
    if bytes.len() > MAX_TLOG_PROOF_LEN {
        return Err(ToolError::TlogVerification(format!(
            "transparency log proof {} is larger than 128 KiB",
            path.display()
        )));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        ToolError::TlogVerification(format!(
            "transparency log proof {} is not valid UTF-8",
            path.display()
        ))
    })?;
    verify_tlog_proof_json(&text, sig_bytes, pinned_log_key, pinned_root)
}

/// Verifies a `ordinality.tlog-proof.v1` JSON document offline against `sig_bytes`.
///
/// Requires at least one pinned trust anchor (`pinned_log_key` or non-empty
/// `pinned_root_hex`).
pub(crate) fn verify_tlog_proof_json(
    text: &str,
    sig_bytes: &[u8],
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&str>,
) -> Result<VerifiedTlogProof, ToolError> {
    verify_tlog_proof_json_with_mode(
        text,
        sig_bytes,
        pinned_log_key,
        pinned_root_hex,
        TlogTrustMode::RequirePinnedAnchor,
    )
}

fn verify_tlog_proof_json_with_mode(
    text: &str,
    sig_bytes: &[u8],
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&str>,
    mode: TlogTrustMode,
) -> Result<VerifiedTlogProof, ToolError> {
    let pinned_root_hex = validate_tlog_trust_anchors(pinned_log_key, pinned_root_hex, mode)?;
    let sig_file = SignatureFile::decode(sig_bytes)
        .map_err(|e| ToolError::TlogVerification(format!("cannot decode .pqsig: {e}")))?;
    let statement_id = sig_file
        .statement_id()
        .map_err(|e| ToolError::TlogVerification(format!("cannot compute statement_id: {e}")))?;
    let statement_bytes = &sig_file.signed.payload;

    let root = parse_json(text).map_err(|e| {
        ToolError::TlogVerification(format!("invalid transparency log proof JSON: {e}"))
    })?;
    let obj = root.as_object().ok_or_else(|| {
        ToolError::TlogVerification("transparency log proof root must be a JSON object".to_owned())
    })?;
    let schema = obj
        .get("schema")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("transparency log proof missing schema".to_owned())
        })?;
    if schema != TLOG_PROOF_SCHEMA {
        return Err(ToolError::TlogVerification(format!(
            "unsupported transparency log proof schema '{schema}'"
        )));
    }

    let proof_stmt_id = obj
        .get("statement_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("transparency log proof missing statement_id".to_owned())
        })?;
    if proof_stmt_id != statement_id.to_string() {
        return Err(ToolError::TlogVerification(
            "transparency log proof statement_id does not match .pqsig statement".to_owned(),
        ));
    }

    let log_index = obj
        .get("log_index")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            ToolError::TlogVerification("transparency log proof missing log_index".to_owned())
        })?;
    let integrated_time_ms = obj
        .get("integrated_time_ms")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            ToolError::TlogVerification(
                "transparency log proof missing integrated_time_ms".to_owned(),
            )
        })?;

    let hashes_arr = obj
        .get("inclusion_proof")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            ToolError::TlogVerification("transparency log proof missing inclusion_proof".to_owned())
        })?;
    let mut proof_hashes = Vec::with_capacity(hashes_arr.len());
    for item in hashes_arr {
        let h_hex = item.as_str().ok_or_else(|| {
            ToolError::TlogVerification("inclusion_proof entries must be hex strings".to_owned())
        })?;
        let h_bytes = hex::decode(h_hex).map_err(|_| {
            ToolError::TlogVerification("invalid hex in inclusion_proof".to_owned())
        })?;
        proof_hashes.push(h_bytes);
    }

    let cp = obj
        .get("checkpoint")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| {
            ToolError::TlogVerification("transparency log proof missing checkpoint".to_owned())
        })?;
    let origin = cp
        .get("origin")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::TlogVerification("checkpoint missing origin".to_owned()))?
        .to_owned();
    let tree_size = cp
        .get("tree_size")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| ToolError::TlogVerification("checkpoint missing tree_size".to_owned()))?;
    let hash_alg_str = cp
        .get("hash_algorithm")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("checkpoint missing hash_algorithm".to_owned())
        })?;
    let hash_alg = HashAlgorithm::from_name(hash_alg_str.as_bytes()).ok_or_else(|| {
        ToolError::TlogVerification(format!(
            "unsupported checkpoint hash_algorithm '{hash_alg_str}'"
        ))
    })?;
    let root_hash_hex = cp
        .get("root_hash")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::TlogVerification("checkpoint missing root_hash".to_owned()))?
        .to_ascii_lowercase();
    let root_hash = hex::decode(&root_hash_hex).map_err(|_| {
        ToolError::TlogVerification("invalid hex in checkpoint root_hash".to_owned())
    })?;
    let checkpoint_time_ms = cp
        .get("checkpoint_time_ms")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            ToolError::TlogVerification("checkpoint missing checkpoint_time_ms".to_owned())
        })?;
    let log_key_id_str = cp
        .get("log_key_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::TlogVerification("checkpoint missing log_key_id".to_owned()))?;
    let log_key_id = parse_key_id(log_key_id_str).map_err(ToolError::TlogVerification)?;
    let log_alg_str = cp
        .get("log_algorithm")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("checkpoint missing log_algorithm".to_owned())
        })?;
    let log_alg = SigAlgorithm::from_id(log_alg_str.as_bytes()).ok_or_else(|| {
        ToolError::TlogVerification(format!(
            "unsupported checkpoint log_algorithm '{log_alg_str}'"
        ))
    })?;
    let log_pk_hex = cp
        .get("log_public_key")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("checkpoint missing log_public_key".to_owned())
        })?;
    let log_pk_bytes = hex::decode(log_pk_hex).map_err(|_| {
        ToolError::TlogVerification("invalid hex in checkpoint log_public_key".to_owned())
    })?;
    let log_pk = PublicKey::from_encoded(log_alg, &log_pk_bytes)
        .map_err(|_| ToolError::TlogVerification("invalid checkpoint log_public_key".to_owned()))?;
    if log_pk.key_id() != log_key_id {
        return Err(ToolError::TlogVerification(
            "checkpoint log_key_id does not match log_public_key".to_owned(),
        ));
    }
    if let Some(want_key) = pinned_log_key
        && *want_key != log_key_id
    {
        return Err(ToolError::TlogVerification(format!(
            "checkpoint log_key_id {} does not match pinned --tlog-key {}",
            hex::encode(log_key_id.as_bytes()),
            hex::encode(want_key.as_bytes())
        )));
    }
    if let Some(want_root) = pinned_root_hex
        && !root_hash_hex.eq_ignore_ascii_case(want_root.trim())
    {
        return Err(ToolError::TlogVerification(
            "checkpoint root_hash does not match pinned --tlog-root".to_owned(),
        ));
    }
    let cp_sig_hex = cp
        .get("checkpoint_signature")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("checkpoint missing checkpoint_signature".to_owned())
        })?;
    let cp_sig_bytes = hex::decode(cp_sig_hex).map_err(|_| {
        ToolError::TlogVerification("invalid hex in checkpoint_signature".to_owned())
    })?;

    // Verify checkpoint signature.
    let cp_payload =
        tlog_checkpoint_payload(&origin, tree_size, hash_alg, &root_hash, checkpoint_time_ms);
    let cp_sig = Signature::new(log_alg, cp_sig_bytes);
    verify_signature(&log_pk, &cp_payload, &cp_sig).map_err(|e| {
        ToolError::TlogVerification(format!("checkpoint signature verification failed: {e}"))
    })?;

    // Verify RFC 9162 Merkle inclusion proof over canonical statement + integrated_time_ms.
    let leaf = tlog_leaf_payload(statement_bytes, integrated_time_ms);
    let lh = leaf_hash(hash_alg, &leaf);
    verify_inclusion(
        hash_alg,
        &lh,
        log_index,
        tree_size,
        &proof_hashes,
        &root_hash,
    )
    .map_err(|e| {
        ToolError::TlogVerification(format!("Merkle inclusion proof verification failed: {e}"))
    })?;

    Ok(VerifiedTlogProof {
        origin,
        log_index,
        tree_size,
        integrated_time_ms,
        checkpoint_time_ms,
        root_hash_hex,
        log_key_id,
    })
}

/// Renders a `ordinality.tlog-proof.v1` JSON document from its signed components
/// (used by tests and local log witnesses).
#[allow(clippy::too_many_arguments)]
pub fn render_tlog_proof_json(
    statement_id: &str,
    log_index: u64,
    integrated_time_ms: u64,
    inclusion_proof: &[Vec<u8>],
    origin: &str,
    tree_size: u64,
    hash_alg: HashAlgorithm,
    root_hash: &[u8],
    checkpoint_time_ms: u64,
    log_pk: &PublicKey,
    checkpoint_sig: &Signature,
) -> String {
    let checkpoint = Json::Object(vec![
        ("origin", Json::text(origin)),
        ("tree_size", Json::Number(tree_size)),
        ("hash_algorithm", Json::text(hash_alg.name())),
        ("root_hash", Json::text(hex::encode(root_hash))),
        ("checkpoint_time_ms", Json::Number(checkpoint_time_ms)),
        (
            "log_key_id",
            Json::text(hex::encode(log_pk.key_id().as_bytes())),
        ),
        ("log_algorithm", Json::text(escape(log_pk.alg().id()))),
        ("log_public_key", Json::text(hex::encode(log_pk.encode()))),
        (
            "checkpoint_signature",
            Json::text(hex::encode(checkpoint_sig.bytes())),
        ),
    ]);
    let doc = Json::Object(vec![
        ("schema", Json::text(TLOG_PROOF_SCHEMA)),
        ("statement_id", Json::text(statement_id)),
        ("log_index", Json::Number(log_index)),
        ("integrated_time_ms", Json::Number(integrated_time_ms)),
        (
            "inclusion_proof",
            Json::Array(
                inclusion_proof
                    .iter()
                    .map(|h| Json::text(hex::encode(h)))
                    .collect(),
            ),
        ),
        ("checkpoint", checkpoint),
    ]);
    doc.render()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_tlog_verification_requires_pinned_trust_anchor() {
        let err = verify_tlog_proof_json("{}", b"", None, None).unwrap_err();
        assert_eq!(err.stable_kind(), "tlog_verification_failed");
        assert!(err.to_string().contains("pinned trust anchor"), "{err}");

        let err_empty = verify_tlog_proof_json("{}", b"", None, Some("")).unwrap_err();
        assert_eq!(err_empty.stable_kind(), "tlog_verification_failed");
        assert!(err_empty.to_string().contains("--tlog-root"), "{err_empty}");

        let err_ws = verify_tlog_proof_json("{}", b"", None, Some("   \t\n")).unwrap_err();
        assert_eq!(err_ws.stable_kind(), "tlog_verification_failed");
        assert!(err_ws.to_string().contains("--tlog-root"), "{err_ws}");

        let err_file = verify_tlog_proof_file(Path::new("/nonexistent.tlog.json"), b"", None, None)
            .unwrap_err();
        assert_eq!(err_file.stable_kind(), "tlog_verification_failed");
        assert!(
            err_file.to_string().contains("pinned trust anchor"),
            "{err_file}"
        );
    }
}
