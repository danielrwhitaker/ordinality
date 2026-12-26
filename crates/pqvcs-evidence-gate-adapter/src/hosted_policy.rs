//! Strict JSON adapter for the M5 hosted-policy boundary.
//!
//! The boundary transport projection is `pqvcs/hosted-policy-adapter/v1` JSON.
//! It carries two canonical `pqvcs/storedrecord/v1` hex blobs: one signed
//! `HostedPolicyRelease` and one signed `HostedPolicyDecision`. The JSON is a
//! diagnostic/transport projection only; the signed canonical bytes are the
//! portable evidence. This module performs no network or filesystem access:
//! callers supply the response bytes and locally trusted public keys explicitly.

use pqvcs_kernel_primitives::crypto::PublicKey;
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::{
    HostedPolicyDecision, HostedPolicyRelease, Signable, SignedRecord, StoredRecord,
};
use pqvcs_wire::hosted_policy::{
    evaluate_hosted_policy_boundary, HostedPolicyBoundaryAcceptance, HostedPolicyDecisionFacts,
    HostedPolicyExpected, HostedPolicyReleaseFacts,
};
use serde_json::Value;

use crate::json_util::shape;
use crate::strict_json::{exact_keys, lowercase_hex_field, parse_strict_json};
use crate::AdapterError;

/// Exact schema identifier for the strict hosted-policy response projection.
pub const HOSTED_POLICY_ADAPTER_SCHEMA: &str = "pqvcs/hosted-policy-adapter/v1";
/// Maximum bytes of response JSON accepted by this adapter.
pub const MAX_HOSTED_POLICY_RESPONSE_JSON_BYTES: usize = 8 * 1_048_576;
/// Maximum JSON nesting depth accepted by the duplicate-key strictness scan.
pub const MAX_HOSTED_POLICY_JSON_DEPTH: usize = 64;
/// Maximum trusted public keys accepted for each artifact class in one evaluation.
pub const MAX_HOSTED_POLICY_TRUSTED_KEYS: usize = 64;

/// Separately pinned trust roots for the two signed artifact classes.
///
/// Release-signing authority and advisory decision-signing authority are
/// distinct inputs so a key trusted only for decisions cannot mint a policy
/// release. Deployments may pass the same key set twice when one publisher is
/// intentionally authoritative for both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostedPolicyTrustedKeys<'a> {
    /// Public keys authorized to sign the portable policy release.
    pub release: &'a [PublicKey],
    /// Public keys authorized to sign portable decision frames.
    pub decision: &'a [PublicKey],
}

/// Verified hosted-policy evidence returned across the adapter boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPolicyAdapterOutput {
    /// Sans-I/O acceptance summary.
    pub acceptance: HostedPolicyBoundaryAcceptance,
    /// Typed policy-release facts forwarded to local evaluation.
    pub release: HostedPolicyReleaseFacts,
    /// Typed policy-decision facts forwarded to local evaluation.
    pub decision: HostedPolicyDecisionFacts,
    /// Canonical stored signed release bytes exactly as supplied.
    pub release_record_bytes: Vec<u8>,
    /// Canonical stored signed decision bytes exactly as supplied.
    pub decision_record_bytes: Vec<u8>,
}

fn verified_stored<T: Signable>(
    stored_bytes: &[u8],
    trusted_keys: &[PublicKey],
    path: &str,
) -> Result<(SignedRecord<T>, T), AdapterError> {
    let stored = StoredRecord::decode(stored_bytes).map_err(|error| {
        shape(
            path,
            format!("stored record does not decode canonically: {error}"),
        )
    })?;
    let signed = stored
        .to_signed::<T>()
        .map_err(|error| shape(path, format!("signed payload does not decode: {error}")))?;
    let record = signed
        .decode_record()
        .map_err(|error| shape(path, format!("signed record fields do not decode: {error}")))?;
    let verified = trusted_keys
        .iter()
        .any(|key| signed.verify(key.profile(), key).is_ok());
    if !verified {
        return Err(shape(
            path,
            "signature is not valid under an authorized trusted public key",
        ));
    }
    Ok((signed, record))
}

/// Evaluates one strict hosted-policy response projection entirely offline.
///
/// `response_json` must already be in memory; this API intentionally has no
/// URL, client, service handle, cache path, clock or retention object. Trust is
/// explicit through `trusted_keys`, which must come from local configuration or
/// another independently authenticated source, with release and decision
/// authority pinned separately. The expected pins are supplied
/// by the local evaluation context so a response cannot choose its own scope.
pub fn evaluate_hosted_policy_response(
    response_json: &[u8],
    trusted_keys: HostedPolicyTrustedKeys<'_>,
    expected: &HostedPolicyExpected<'_>,
) -> Result<HostedPolicyAdapterOutput, AdapterError> {
    if response_json.len() > MAX_HOSTED_POLICY_RESPONSE_JSON_BYTES {
        return Err(shape(
            "hosted-policy response",
            "response exceeds adapter byte budget",
        ));
    }
    if trusted_keys.release.is_empty() || trusted_keys.decision.is_empty() {
        return Err(shape(
            "trusted keys",
            "release and decision trust sets must both be non-empty",
        ));
    }
    if trusted_keys.release.len() > MAX_HOSTED_POLICY_TRUSTED_KEYS
        || trusted_keys.decision.len() > MAX_HOSTED_POLICY_TRUSTED_KEYS
    {
        return Err(shape(
            "trusted keys",
            "trusted key sets exceed adapter budget",
        ));
    }
    let value = parse_strict_json(response_json, MAX_HOSTED_POLICY_JSON_DEPTH)?;
    exact_keys(
        &value,
        "hosted-policy response",
        &["schema", "localAcceptance", "release", "decision"],
    )?;
    let schema = value
        .get("schema")
        .and_then(Value::as_str)
        .ok_or_else(|| shape("schema", "missing string"))?;
    if schema != HOSTED_POLICY_ADAPTER_SCHEMA {
        return Err(shape("schema", "unsupported hosted-policy adapter schema"));
    }

    let local = value
        .get("localAcceptance")
        .ok_or_else(|| shape("localAcceptance", "missing object"))?;
    exact_keys(
        local,
        "localAcceptance",
        &["networkRequired", "retentionRequired"],
    )?;
    let network_required = crate::boolean(local, "localAcceptance", "networkRequired")?;
    let retention_required = crate::boolean(local, "localAcceptance", "retentionRequired")?;

    let release_value = value
        .get("release")
        .ok_or_else(|| shape("release", "missing object"))?;
    exact_keys(release_value, "release", &["storedRecordHex"])?;
    let release_bytes = lowercase_hex_field(release_value, "release", "storedRecordHex")?;
    let decision_value = value
        .get("decision")
        .ok_or_else(|| shape("decision", "missing object"))?;
    exact_keys(decision_value, "decision", &["storedRecordHex"])?;
    let decision_bytes = lowercase_hex_field(decision_value, "decision", "storedRecordHex")?;

    let (_signed_release, release_record) = verified_stored::<HostedPolicyRelease>(
        &release_bytes,
        trusted_keys.release,
        "release.storedRecordHex",
    )?;
    let (_signed_decision, decision_record) = verified_stored::<HostedPolicyDecision>(
        &decision_bytes,
        trusted_keys.decision,
        "decision.storedRecordHex",
    )?;

    let release = HostedPolicyReleaseFacts {
        team_id: release_record.team_id,
        repository: release_record.repository,
        branch_or_target: release_record.branch_or_target,
        policy_id: release_record.policy_id,
        epoch: release_record.epoch,
        version: release_record.version,
        policy_digest: release_record.policy_digest,
        predecessor_policy_digest: release_record.predecessor_policy_digest,
        policy_bytes: release_record.policy_bytes,
    };
    let decision = HostedPolicyDecisionFacts {
        repository: decision_record.repository,
        branch_or_target: decision_record.branch_or_target,
        policy_id: decision_record.policy_id,
        epoch: decision_record.epoch,
        version: decision_record.version,
        policy_digest: decision_record.policy_digest,
        proposal_digest: decision_record.proposal_digest,
        decision_frames: decision_record.decision_frames,
    };
    let acceptance = evaluate_hosted_policy_boundary(
        expected,
        &release,
        &decision,
        network_required,
        retention_required,
    )
    .map_err(AdapterError::HostedPolicy)?;

    Ok(HostedPolicyAdapterOutput {
        acceptance,
        release,
        decision,
        release_record_bytes: release_bytes,
        decision_record_bytes: decision_bytes,
    })
}
