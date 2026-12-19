//! Strict portable adapter contracts for M6 hosted operations.
//!
//! These versioned JSON messages are diagnostic control-plane projections. They
//! bind policy, witness, inventory and review metadata to exact scoped pins and
//! content digests. They are never canonical proof input: `.ocp` evidence bytes
//! remain `pqvcs/change-proof/v1` bytes and travel outside control JSON. This
//! module performs no network, filesystem, clock or process-global access.
//!
//! Contract summary:
//!
//! * every top-level object has an exact closed key set, a `schema` string
//!   ending in `/v1`, the same enrolled `scope` object, and a bounded `outcome`
//!   object using only the M6 hosted outcome tokens;
//! * `scope` pins team/repository/journal/target-log identifiers, exact target
//!   bytes, repository format `1`, hash algorithm `sha384`, and the strict M5
//!   signature profile;
//! * object bytes are content-addressed out-of-band artifacts. Descriptors pin
//!   a safe sorted relative name, closed type, exact length and plain SHA-384;
//!   control JSON never embeds `.ocp` proof bytes;
//! * policy messages pin policy ID/epoch/version/digest, the exact predecessor
//!   digest, one signed-release object and bounded signed-decision objects;
//! * witness messages pin policy, roster epoch/digest, exact publication head,
//!   tree size/root/origin, sorted affected strict heads and a closed
//!   evidence-object set containing exactly one signed publication note;
//! * inventory messages pin archive/export purpose, frozen revision, sorted
//!   selected proof IDs, each proof's own sorted object closure, labeled
//!   refusal reports and explicit verifier inputs. Export and archive fixture
//!   budgets are enforced before semantic use;
//! * review messages pin one subject by scoped ID, kind, proof-or-report
//!   digest shape, publication/policy/Git mapping, state, revision, assignee,
//!   first exception, and strictly increasing attributed events; and
//! * successful parsing is shape/pin validation only. It is not policy
//!   activation, witness quorum acceptance, proof acceptance, or review
//!   authorization. Existing M4/M5 verifiers and M5-5.2 cryptographic policy
//!   validation remain authoritative.

use std::collections::BTreeSet;

use pqvcs_server_core::change_proof::{sha384, PCC_MAX_BYTES, STRICT_PROFILE};
use pqvcs_server_core::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};
use pqvcs_server_core::witness_intake_reconciliation::MAX_ORIGIN_BYTES;
use serde_json::Value;

use crate::json_util::{count_u64, shape};
use crate::strict_json::{exact_keys, lowercase_hex_field, reject_duplicate_keys};
use crate::AdapterError;

/// Schema identifier for the portable policy-binding contract.
pub const POLICY_CONTRACT_SCHEMA: &str = "pqvcs/portable-policy-contract/v1";
/// Schema identifier for the portable witness-evidence contract.
pub const WITNESS_CONTRACT_SCHEMA: &str = "pqvcs/portable-witness-contract/v1";
/// Schema identifier for the portable archive/export inventory contract.
pub const INVENTORY_CONTRACT_SCHEMA: &str = "pqvcs/portable-inventory-contract/v1";
/// Schema identifier for the portable review-projection contract.
pub const REVIEW_CONTRACT_SCHEMA: &str = "pqvcs/portable-review-contract/v1";

/// Maximum bytes in any one M6 hosted control message.
pub const MAX_CONTROL_MESSAGE_BYTES: usize = 1_048_576;
/// Maximum diagnostic JSON nesting depth.
pub const MAX_CONTROL_JSON_DEPTH: usize = 32;
/// Maximum bytes in a bounded opaque identifier.
pub const MAX_IDENTIFIER_BYTES: usize = 128;
/// Maximum bytes in a repository target or ref.
pub const MAX_TARGET_BYTES: usize = 4_096;
/// Maximum bytes in a bounded diagnostic string.
pub const MAX_DIAGNOSTIC_TEXT_BYTES: usize = 4_096;
/// Maximum decision records referenced by a policy contract.
pub const MAX_POLICY_DECISIONS: usize = 256;
/// Maximum pinned witness operators inherited from reconciliation.
pub const MAX_ROSTER_OPERATORS: usize = 64;
/// Maximum tracked native witness heads inherited from reconciliation.
pub const MAX_TRACKED_WITNESS_HEADS: usize = 32;
/// Maximum object descriptors in a witness or inventory contract.
pub const MAX_OBJECT_DESCRIPTORS: usize = 4_096;
/// Maximum selected proofs in one export inventory.
pub const MAX_SELECTED_PROOFS_PER_EXPORT: usize = 32;
/// Maximum archive objects for one selected proof.
pub const MAX_ARCHIVE_OBJECTS_PER_PROOF: usize = 512;
/// Maximum bytes in one archive request inventory.
pub const MAX_ARCHIVE_REQUEST_BYTES: u64 = 16_777_216;
/// Maximum aggregate bytes in one export inventory.
pub const MAX_EXPORT_AGGREGATE_BYTES: u64 = 67_108_864;
/// Maximum object descriptors in one export inventory.
pub const MAX_EXPORT_OBJECTS: usize = 2_048;
/// Maximum object-root names in explicit verification inputs.
pub const MAX_OBJECT_ROOTS: usize = 512;
/// Maximum events retained for one review subject.
pub const MAX_REVIEW_EVENTS_PER_SUBJECT: usize = 256;

const DIGEST48_HEX_LEN: usize = 96;
const ROOT32_HEX_LEN: usize = 64;

/// Hosted operation outcome tokens frozen by the M6 fixture oracle. These are
/// diagnostic service outcomes only; they never replace M5 proof verdicts or
/// refusal codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortableOutcomeToken {
    /// Authenticated scoped operation completed durably.
    HostAccepted,
    /// Exact retry recovered the original outcome without a second mutation.
    HostInertRetry,
    /// Conflicting bytes or a lost generation/revision comparison.
    HostConflict,
    /// Caller, team, repository, role or grant is outside scope.
    HostDenyScope,
    /// Required evidence or dependency input is absent.
    HostIncomplete,
    /// Mutation durability cannot yet be determined; reconcile before retrying.
    HostIndeterminate,
    /// Controlled service or dependency unavailability.
    HostUnavailable,
    /// Requested hosted evidence is outside the disclosed retention window.
    HostRetentionExpired,
}

impl PortableOutcomeToken {
    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "host-accepted" => Self::HostAccepted,
            "host-inert-retry" => Self::HostInertRetry,
            "host-conflict" => Self::HostConflict,
            "host-deny-scope" => Self::HostDenyScope,
            "host-incomplete" => Self::HostIncomplete,
            "host-indeterminate" => Self::HostIndeterminate,
            "host-unavailable" => Self::HostUnavailable,
            "host-retention-expired" => Self::HostRetentionExpired,
            _ => return None,
        })
    }
}

/// Bounded outcome block carried by every portable hosted operation message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableOperationOutcome {
    /// Exact hosted outcome token.
    pub token: PortableOutcomeToken,
    /// Bounded opaque request identifier.
    pub request_id: Vec<u8>,
    /// Missing condition, empty when none is reported.
    pub missing_condition: String,
    /// One next action, empty when none is reported.
    pub next_action: String,
}

fn parse_outcome(value: &Value, path: &str) -> Result<PortableOperationOutcome, AdapterError> {
    exact_keys(
        value,
        path,
        &["missingCondition", "nextAction", "requestIdHex", "token"],
    )?;
    let token_text = text_field(value, path, "token", false)?;
    let token = PortableOutcomeToken::parse(&token_text)
        .ok_or_else(|| shape(path, "unsupported hosted outcome token"))?;
    let request_id = bounded_hex(value, path, "requestIdHex", MAX_IDENTIFIER_BYTES)?;
    if request_id.is_empty() {
        return Err(shape(path, "requestIdHex is empty"));
    }
    let missing_condition = text_field(value, path, "missingCondition", true)?;
    let next_action = text_field(value, path, "nextAction", true)?;
    if matches!(
        token,
        PortableOutcomeToken::HostAccepted | PortableOutcomeToken::HostInertRetry
    ) && (!missing_condition.is_empty() || !next_action.is_empty())
    {
        return Err(shape(
            path,
            "success-shaped hosted outcome cannot carry a missing-condition outcome",
        ));
    }
    Ok(PortableOperationOutcome {
        token,
        request_id,
        missing_condition,
        next_action,
    })
}

fn exact_len(bytes: Vec<u8>, len: usize, path: &str) -> Result<Vec<u8>, AdapterError> {
    if bytes.len() != len {
        return Err(shape(path, format!("expected exactly {len} bytes")));
    }
    Ok(bytes)
}

fn array16(bytes: Vec<u8>, path: &str) -> Result<[u8; 16], AdapterError> {
    let bytes = exact_len(bytes, 16, path)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn array32(bytes: Vec<u8>, path: &str) -> Result<[u8; 32], AdapterError> {
    let bytes = exact_len(bytes, 32, path)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn array48(bytes: Vec<u8>, path: &str) -> Result<[u8; 48], AdapterError> {
    let bytes = exact_len(bytes, 48, path)?;
    let mut out = [0u8; 48];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn hex_field(value: &Value, path: &str, key: &str) -> Result<Vec<u8>, AdapterError> {
    lowercase_hex_field(value, path, key)
}

fn bounded_hex(value: &Value, path: &str, key: &str, max: usize) -> Result<Vec<u8>, AdapterError> {
    let bytes = hex_field(value, path, key)?;
    if bytes.len() > max {
        return Err(shape(path, format!("field {key} exceeds {max} bytes")));
    }
    Ok(bytes)
}

fn id16_field(value: &Value, path: &str, key: &str) -> Result<[u8; 16], AdapterError> {
    let bytes = hex_field(value, path, key)?;
    array16(bytes, &format!("{path}.{key}"))
}

fn digest48_field(value: &Value, path: &str, key: &str) -> Result<[u8; 48], AdapterError> {
    let text = value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| shape(path, format!("missing string field {key}")))?;
    if text.len() != DIGEST48_HEX_LEN {
        return Err(shape(
            path,
            format!("field {key} is not a SHA-384 hex digest"),
        ));
    }
    array48(hex_field(value, path, key)?, &format!("{path}.{key}"))
}

fn nullable_hex(value: &Value, path: &str, key: &str) -> Result<Option<Vec<u8>>, AdapterError> {
    match value.get(key) {
        Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            if text.is_empty()
                || text.len() % 2 != 0
                || !text
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(shape(
                    path,
                    format!("field {key} is not lowercase even hex"),
                ));
            }
            let bytes = hex::decode(text)
                .map_err(|error| shape(path, format!("invalid hex field {key}: {error}")))?;
            if bytes.len() > MAX_IDENTIFIER_BYTES {
                return Err(shape(
                    path,
                    format!("field {key} exceeds identifier budget"),
                ));
            }
            Ok(Some(bytes))
        }
        _ => Err(shape(path, format!("missing nullable hex field {key}"))),
    }
}

fn text_field(
    value: &Value,
    path: &str,
    key: &str,
    allow_empty: bool,
) -> Result<String, AdapterError> {
    let text = value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| shape(path, format!("missing string field {key}")))?;
    if (!allow_empty && text.is_empty()) || text.len() > MAX_DIAGNOSTIC_TEXT_BYTES {
        return Err(shape(path, format!("field {key} violates text bounds")));
    }
    Ok(text.to_owned())
}

fn json_root(bytes: &[u8], label: &str) -> Result<Value, AdapterError> {
    if bytes.len() > MAX_CONTROL_MESSAGE_BYTES {
        return Err(shape(label, "control message exceeds byte budget"));
    }
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| shape(label, format!("invalid JSON: {error}")))?;
    reject_duplicate_keys(bytes, MAX_CONTROL_JSON_DEPTH)?;
    Ok(value)
}

fn digest_list(
    value: &Value,
    path: &str,
    key: &str,
    max: usize,
) -> Result<Vec<[u8; 48]>, AdapterError> {
    let items = value
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| shape(path, format!("missing array field {key}")))?;
    if items.len() > max {
        return Err(shape(path, format!("field {key} exceeds {max} items")));
    }
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let item_path = format!("{path}.{key}[{index}]");
        let text = item
            .as_str()
            .ok_or_else(|| shape(&item_path, "expected hex digest string"))?;
        if text.len() != DIGEST48_HEX_LEN
            || !text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(shape(&item_path, "expected SHA-384 lowercase hex digest"));
        }
        out.push(array48(
            hex::decode(text).map_err(|error| shape(&item_path, error))?,
            &item_path,
        )?);
    }
    if out.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(shape(
            path,
            format!("field {key} is not strictly ordered unique"),
        ));
    }
    Ok(out)
}

fn valid_portable_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 4_096 || !name.is_ascii() {
        return false;
    }
    let mut segments = bytes.split(|byte| *byte == b'/');
    for segment in &mut segments {
        if segment.is_empty()
            || segment == b"."
            || segment == b".."
            || segment.len() > 255
            || !segment
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b'-'))
        {
            return false;
        }
    }
    true
}

/// Exact scoped repository and tenant pins carried by every M6 contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableScope {
    /// Opaque hosted tenant identifier bytes.
    pub team_id: Vec<u8>,
    /// Exact Ordinality repository ID.
    pub repository_id: [u8; 16],
    /// Exact authority journal ID.
    pub authority_journal_id: [u8; 16],
    /// Exact target log ID.
    pub target_log_id: [u8; 16],
    /// Exact canonical branch or target bytes.
    pub target: Vec<u8>,
}

fn parse_scope(value: &Value, path: &str) -> Result<PortableScope, AdapterError> {
    exact_keys(
        value,
        path,
        &[
            "authorityJournalIdHex",
            "hashAlgorithm",
            "repositoryFormat",
            "repositoryIdHex",
            "signatureProfile",
            "targetHex",
            "targetLogIdHex",
            "teamIdHex",
        ],
    )?;
    if count_u64(value, path, "repositoryFormat")? != 1 {
        return Err(shape(path, "unsupported repository format pin"));
    }
    if text_field(value, path, "hashAlgorithm", false)? != "sha384" {
        return Err(shape(path, "unsupported repository hash algorithm pin"));
    }
    if text_field(value, path, "signatureProfile", false)?.as_bytes() != STRICT_PROFILE {
        return Err(shape(path, "unsupported signature profile pin"));
    }
    let team_id = bounded_hex(value, path, "teamIdHex", MAX_IDENTIFIER_BYTES)?;
    if team_id.is_empty() {
        return Err(shape(path, "teamIdHex is empty"));
    }
    let target = bounded_hex(value, path, "targetHex", MAX_TARGET_BYTES)?;
    if target.is_empty() {
        return Err(shape(path, "targetHex is empty"));
    }
    Ok(PortableScope {
        team_id,
        repository_id: id16_field(value, path, "repositoryIdHex")?,
        authority_journal_id: id16_field(value, path, "authorityJournalIdHex")?,
        target_log_id: id16_field(value, path, "targetLogIdHex")?,
        target,
    })
}

fn require_scope(actual: &PortableScope, expected: &PortableScope) -> Result<(), AdapterError> {
    if actual != expected {
        return Err(shape(
            "scope",
            "scope does not match caller-pinned enrollment",
        ));
    }
    Ok(())
}

/// Exact policy identity, epoch/version and digest pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortablePolicyPin {
    /// Stable policy identity.
    pub policy_id: [u8; 48],
    /// Policy epoch.
    pub epoch: u64,
    /// Policy version within the epoch.
    pub version: u64,
    /// Canonical digest of exact policy bytes.
    pub digest: [u8; 48],
}

fn parse_policy_pin(value: &Value, path: &str) -> Result<PortablePolicyPin, AdapterError> {
    exact_keys(value, path, &["digestHex", "epoch", "idHex", "version"])?;
    Ok(PortablePolicyPin {
        policy_id: digest48_field(value, path, "idHex")?,
        epoch: count_u64(value, path, "epoch")?,
        version: count_u64(value, path, "version")?,
        digest: digest48_field(value, path, "digestHex")?,
    })
}

fn require_policy(
    actual: &PortablePolicyPin,
    expected: &PortablePolicyPin,
) -> Result<(), AdapterError> {
    if actual != expected {
        return Err(shape("policy", "policy pin mismatch"));
    }
    Ok(())
}

/// Exact witness roster pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortableRosterPin {
    /// Digest of pinned roster bytes.
    pub digest: [u8; 48],
    /// Roster epoch.
    pub epoch: u64,
}

fn parse_roster_pin(value: &Value, path: &str) -> Result<PortableRosterPin, AdapterError> {
    exact_keys(value, path, &["digestHex", "epoch"])?;
    Ok(PortableRosterPin {
        digest: digest48_field(value, path, "digestHex")?,
        epoch: count_u64(value, path, "epoch")?,
    })
}

/// Exact publication pin used for witness evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortablePublicationPin {
    /// Publication head object digest.
    pub head: [u8; 48],
    /// Publication tree size.
    pub tree_size: u64,
    /// RFC 9162 SHA-256 publication root.
    pub root: [u8; 32],
    /// Exact isolated publication origin.
    pub origin: Vec<u8>,
}

fn parse_publication_pin(
    value: &Value,
    path: &str,
) -> Result<PortablePublicationPin, AdapterError> {
    exact_keys(
        value,
        path,
        &["headHex", "originHex", "rootHex", "treeSize"],
    )?;
    let root_bytes = hex_field(value, path, "rootHex")?;
    if root_bytes.len() * 2 != ROOT32_HEX_LEN {
        return Err(shape(path, "rootHex is not a SHA-256 hex digest"));
    }
    let origin = bounded_hex(value, path, "originHex", MAX_ORIGIN_BYTES)?;
    if origin.is_empty() {
        return Err(shape(path, "originHex is empty"));
    }
    Ok(PortablePublicationPin {
        head: digest48_field(value, path, "headHex")?,
        tree_size: count_u64(value, path, "treeSize")?,
        root: array32(root_bytes, &format!("{path}.rootHex"))?,
        origin,
    })
}

/// Portable evidence-object type labels. These are transport types only; they
/// do not join the canonical M4/M5 proof grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PortableObjectKind {
    /// Canonical `.ocp` proof bytes.
    Proof,
    /// Canonical policy bytes.
    Policy,
    /// Signed hosted-policy release record.
    PolicyRelease,
    /// Signed hosted-policy decision record.
    PolicyDecision,
    /// Signed Agent Change Warrant bytes.
    Warrant,
    /// Publisher signed publication note.
    SignedPublicationNote,
    /// Operator witness-note evidence.
    WitnessNote,
    /// Strict per-head witness evidence.
    WitnessStrictEvidence,
    /// Witness chain-link evidence.
    WitnessChainLink,
    /// Pinned witness roster bytes.
    WitnessRoster,
    /// Observed Git mapping evidence.
    GitMapping,
    /// Other content-addressed proof dependency.
    Dependency,
    /// Labeled refusal report, outside the accepted-proof store.
    RefusalReport,
}

impl PortableObjectKind {
    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "proof" => Self::Proof,
            "policy" => Self::Policy,
            "policy-release" => Self::PolicyRelease,
            "policy-decision" => Self::PolicyDecision,
            "warrant" => Self::Warrant,
            "signed-publication-note" => Self::SignedPublicationNote,
            "witness-note" => Self::WitnessNote,
            "witness-strict-evidence" => Self::WitnessStrictEvidence,
            "witness-chain-link" => Self::WitnessChainLink,
            "witness-roster" => Self::WitnessRoster,
            "git-mapping" => Self::GitMapping,
            "dependency" => Self::Dependency,
            "refusal-report" => Self::RefusalReport,
            _ => return None,
        })
    }
}

/// Content digest, length, type and safe relative name of one out-of-band object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableObjectDescriptor {
    /// Safe relative export/inventory name.
    pub name: String,
    /// Portable object type.
    pub kind: PortableObjectKind,
    /// Exact byte length.
    pub byte_length: u64,
    /// Plain SHA-384 digest of exact object bytes.
    pub sha384: [u8; 48],
}

fn parse_object_descriptor(
    value: &Value,
    path: &str,
) -> Result<PortableObjectDescriptor, AdapterError> {
    exact_keys(value, path, &["byteLength", "kind", "name", "sha384Hex"])?;
    let name = text_field(value, path, "name", false)?;
    if !valid_portable_name(&name) {
        return Err(shape(path, "name is not a safe bounded relative path"));
    }
    let kind_text = text_field(value, path, "kind", false)?;
    let kind = PortableObjectKind::parse(&kind_text)
        .ok_or_else(|| shape(path, format!("unsupported object kind {kind_text}")))?;
    Ok(PortableObjectDescriptor {
        name,
        kind,
        byte_length: count_u64(value, path, "byteLength")?,
        sha384: digest48_field(value, path, "sha384Hex")?,
    })
}

fn parse_object_list(
    value: &Value,
    path: &str,
    key: &str,
    max: usize,
) -> Result<Vec<PortableObjectDescriptor>, AdapterError> {
    let items = value
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| shape(path, format!("missing array field {key}")))?;
    if items.len() > max {
        return Err(shape(path, format!("field {key} exceeds {max} items")));
    }
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        out.push(parse_object_descriptor(
            item,
            &format!("{path}.{key}[{index}]"),
        )?);
    }
    if out
        .windows(2)
        .any(|pair| pair[0].name.as_bytes() >= pair[1].name.as_bytes())
    {
        return Err(shape(
            path,
            format!("field {key} is not strictly ordered by unique name"),
        ));
    }
    Ok(out)
}

/// Expected caller pins for one portable policy contract.
#[derive(Debug, Clone, Copy)]
pub struct PortablePolicyExpectation<'a> {
    /// Enrolled scope.
    pub scope: &'a PortableScope,
    /// Exact policy pin.
    pub policy: &'a PortablePolicyPin,
    /// Empty for epoch zero, otherwise exact predecessor policy digest.
    pub predecessor_policy_digest: &'a [u8],
}

/// Decoded portable policy-binding contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortablePolicyContract {
    /// Enrolled scope.
    pub scope: PortableScope,
    /// Hosted operation outcome.
    pub outcome: PortableOperationOutcome,
    /// Exact policy pin.
    pub policy: PortablePolicyPin,
    /// Empty for epoch zero, otherwise exact predecessor policy digest.
    pub predecessor_policy_digest: Vec<u8>,
    /// Signed release object descriptor.
    pub release: PortableObjectDescriptor,
    /// Signed decision object descriptors in sorted unique-name order.
    pub decisions: Vec<PortableObjectDescriptor>,
}

/// Parses and validates one portable policy contract against caller pins.
pub fn parse_policy_contract(
    bytes: &[u8],
    expected: &PortablePolicyExpectation<'_>,
) -> Result<PortablePolicyContract, AdapterError> {
    let value = json_root(bytes, "policy contract")?;
    exact_keys(
        &value,
        "policy contract",
        &[
            "schema",
            "scope",
            "outcome",
            "policy",
            "predecessorPolicyDigestHex",
            "release",
            "decisions",
        ],
    )?;
    if text_field(&value, "policy contract", "schema", false)? != POLICY_CONTRACT_SCHEMA {
        return Err(shape(
            "schema",
            "unsupported portable policy contract schema",
        ));
    }
    let scope_value = value
        .get("scope")
        .ok_or_else(|| shape("scope", "missing object"))?;
    let scope = parse_scope(scope_value, "scope")?;
    require_scope(&scope, expected.scope)?;
    let outcome = parse_outcome(
        value
            .get("outcome")
            .ok_or_else(|| shape("outcome", "missing object"))?,
        "outcome",
    )?;
    let policy_value = value
        .get("policy")
        .ok_or_else(|| shape("policy", "missing object"))?;
    let policy = parse_policy_pin(policy_value, "policy")?;
    require_policy(&policy, expected.policy)?;
    let predecessor = hex_field(&value, "policy contract", "predecessorPolicyDigestHex")?;
    if predecessor != expected.predecessor_policy_digest
        || (!predecessor.is_empty() && predecessor.len() != 48)
        || (policy.epoch == 0 && !predecessor.is_empty())
        || (policy.epoch != 0 && predecessor.len() != 48)
    {
        return Err(shape(
            "predecessorPolicyDigestHex",
            "predecessor policy pin mismatch",
        ));
    }
    let release_value = value
        .get("release")
        .ok_or_else(|| shape("release", "missing object"))?;
    let release = parse_object_descriptor(release_value, "release")?;
    if release.kind != PortableObjectKind::PolicyRelease {
        return Err(shape("release", "release object has wrong kind"));
    }
    let decisions =
        parse_object_list(&value, "policy contract", "decisions", MAX_POLICY_DECISIONS)?;
    if decisions
        .iter()
        .any(|item| item.kind != PortableObjectKind::PolicyDecision)
    {
        return Err(shape("decisions", "decision object has wrong kind"));
    }
    Ok(PortablePolicyContract {
        scope,
        outcome,
        policy,
        predecessor_policy_digest: predecessor,
        release,
        decisions,
    })
}

/// Witness request/receipt state projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortableWitnessState {
    /// Awaiting required observations.
    Pending,
    /// Evidence exists but is behind the exact publication.
    Lagging,
    /// Contradictory observations are preserved for operator review.
    Conflicting,
    /// The request was refused.
    Refused,
    /// Portable evidence is complete for historical replay.
    Complete,
}

impl PortableWitnessState {
    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "pending" => Self::Pending,
            "lagging" => Self::Lagging,
            "conflicting" => Self::Conflicting,
            "refused" => Self::Refused,
            "complete" => Self::Complete,
            _ => return None,
        })
    }
}

/// Expected caller pins for a portable witness contract.
#[derive(Debug, Clone, Copy)]
pub struct PortableWitnessExpectation<'a> {
    /// Enrolled scope.
    pub scope: &'a PortableScope,
    /// Exact policy pin.
    pub policy: &'a PortablePolicyPin,
    /// Exact roster pin.
    pub roster: &'a PortableRosterPin,
    /// Exact publication pin.
    pub publication: &'a PortablePublicationPin,
}

/// Decoded portable witness contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableWitnessContract {
    /// Enrolled scope.
    pub scope: PortableScope,
    /// Hosted operation outcome.
    pub outcome: PortableOperationOutcome,
    /// Witness state projection.
    pub state: PortableWitnessState,
    /// Exact policy pin.
    pub policy: PortablePolicyPin,
    /// Exact roster pin.
    pub roster: PortableRosterPin,
    /// Exact publication pin.
    pub publication: PortablePublicationPin,
    /// Strictly ordered affected native head payload digests.
    pub strict_heads: Vec<[u8; 48]>,
    /// Evidence object descriptors in sorted unique-name order.
    pub evidence: Vec<PortableObjectDescriptor>,
}

/// Parses and validates one portable witness contract against caller pins.
pub fn parse_witness_contract(
    bytes: &[u8],
    expected: &PortableWitnessExpectation<'_>,
) -> Result<PortableWitnessContract, AdapterError> {
    let value = json_root(bytes, "witness contract")?;
    exact_keys(
        &value,
        "witness contract",
        &[
            "schema",
            "scope",
            "outcome",
            "state",
            "policy",
            "roster",
            "publication",
            "strictHeadsHex",
            "evidence",
        ],
    )?;
    if text_field(&value, "witness contract", "schema", false)? != WITNESS_CONTRACT_SCHEMA {
        return Err(shape(
            "schema",
            "unsupported portable witness contract schema",
        ));
    }
    let scope = parse_scope(
        value
            .get("scope")
            .ok_or_else(|| shape("scope", "missing object"))?,
        "scope",
    )?;
    require_scope(&scope, expected.scope)?;
    let outcome = parse_outcome(
        value
            .get("outcome")
            .ok_or_else(|| shape("outcome", "missing object"))?,
        "outcome",
    )?;
    let state_text = text_field(&value, "witness contract", "state", false)?;
    let state = PortableWitnessState::parse(&state_text)
        .ok_or_else(|| shape("state", "unsupported witness state"))?;
    let policy = parse_policy_pin(
        value
            .get("policy")
            .ok_or_else(|| shape("policy", "missing object"))?,
        "policy",
    )?;
    require_policy(&policy, expected.policy)?;
    let roster = parse_roster_pin(
        value
            .get("roster")
            .ok_or_else(|| shape("roster", "missing object"))?,
        "roster",
    )?;
    if roster != *expected.roster {
        return Err(shape("roster", "roster pin mismatch"));
    }
    let publication = parse_publication_pin(
        value
            .get("publication")
            .ok_or_else(|| shape("publication", "missing object"))?,
        "publication",
    )?;
    if &publication != expected.publication {
        return Err(shape("publication", "publication pin mismatch"));
    }
    let strict_heads = digest_list(
        &value,
        "witness contract",
        "strictHeadsHex",
        MAX_TRACKED_WITNESS_HEADS,
    )?;
    let evidence = parse_object_list(
        &value,
        "witness contract",
        "evidence",
        MAX_OBJECT_DESCRIPTORS,
    )?;
    if evidence
        .iter()
        .filter(|item| item.kind == PortableObjectKind::SignedPublicationNote)
        .count()
        != 1
    {
        return Err(shape(
            "evidence",
            "exactly one signed publication note descriptor is required",
        ));
    }
    if evidence.iter().any(|item| {
        !matches!(
            item.kind,
            PortableObjectKind::SignedPublicationNote
                | PortableObjectKind::WitnessNote
                | PortableObjectKind::WitnessStrictEvidence
                | PortableObjectKind::WitnessChainLink
                | PortableObjectKind::WitnessRoster
        )
    }) {
        return Err(shape("evidence", "object kind is not witness evidence"));
    }
    if state == PortableWitnessState::Complete
        && (!outcome.missing_condition.is_empty() || !outcome.next_action.is_empty())
    {
        return Err(shape(
            "witness contract",
            "complete receipt cannot carry a missing-condition outcome",
        ));
    }
    Ok(PortableWitnessContract {
        scope,
        outcome,
        state,
        policy,
        roster,
        publication,
        strict_heads,
        evidence,
    })
}

/// Archive or export inventory purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortableInventoryPurpose {
    /// Selected proof-set archive intake.
    Archive,
    /// Frozen portable export.
    Export,
}

impl PortableInventoryPurpose {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "archive" => Some(Self::Archive),
            "export" => Some(Self::Export),
            _ => None,
        }
    }
}

/// Proof identity carried by an inventory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortableProofPin {
    /// Plain SHA-384 content ID of exact `.ocp` bytes.
    pub proof_id: [u8; 48],
    /// M5 canonical transport digest inside the proof envelope.
    pub proof_digest: [u8; 48],
    /// Exact proof byte length.
    pub byte_length: u64,
}

/// One selected proof and its complete portable object closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableInventoryProof {
    /// Original proof identity and M5 transport digest.
    pub pin: PortableProofPin,
    /// Safe relative name of the canonical `.ocp` object.
    pub object_name: String,
    /// Sorted unique object closure for exactly this proof.
    pub objects: Vec<PortableObjectDescriptor>,
}

fn parse_proof_entry(value: &Value, path: &str) -> Result<PortableInventoryProof, AdapterError> {
    exact_keys(
        value,
        path,
        &[
            "byteLength",
            "objectName",
            "objects",
            "proofDigestHex",
            "proofIdHex",
        ],
    )?;
    let object_name = text_field(value, path, "objectName", false)?;
    if !valid_portable_name(&object_name) {
        return Err(shape(
            path,
            "objectName is not a safe bounded relative path",
        ));
    }
    let pin = PortableProofPin {
        proof_id: digest48_field(value, path, "proofIdHex")?,
        proof_digest: digest48_field(value, path, "proofDigestHex")?,
        byte_length: count_u64(value, path, "byteLength")?,
    };
    let objects = parse_object_list(value, path, "objects", MAX_ARCHIVE_OBJECTS_PER_PROOF)?;
    let Some(proof_object) = objects.iter().find(|object| object.name == object_name) else {
        return Err(shape(
            path,
            "proof object is missing from its object closure",
        ));
    };
    if proof_object.kind != PortableObjectKind::Proof
        || proof_object.byte_length != pin.byte_length
        || proof_object.sha384 != pin.proof_id
    {
        return Err(shape(
            path,
            "proof object descriptor does not match proof pin",
        ));
    }
    Ok(PortableInventoryProof {
        pin,
        object_name,
        objects,
    })
}

/// Explicit inputs required to reproduce a verifier run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableVerificationInputs {
    /// Explicit evaluation time in milliseconds, when the original run required one.
    pub evaluation_time_ms: Option<u64>,
    /// Strictly ordered safe relative object-root names.
    pub object_roots: Vec<String>,
}

fn parse_verification_inputs(
    value: &Value,
    path: &str,
) -> Result<PortableVerificationInputs, AdapterError> {
    exact_keys(value, path, &["evaluationTimeMs", "objectRoots"])?;
    let evaluation_time_ms = match value.get("evaluationTimeMs") {
        Some(Value::Null) => None,
        Some(Value::Number(number)) => number.as_u64(),
        _ => None,
    };
    if evaluation_time_ms.is_none() && !matches!(value.get("evaluationTimeMs"), Some(Value::Null)) {
        return Err(shape(
            path,
            "evaluationTimeMs must be null or a nonnegative integer",
        ));
    }
    let roots_value = value
        .get("objectRoots")
        .and_then(Value::as_array)
        .ok_or_else(|| shape(path, "missing array field objectRoots"))?;
    if roots_value.len() > MAX_OBJECT_ROOTS {
        return Err(shape(path, "objectRoots exceeds budget"));
    }
    let mut object_roots = Vec::with_capacity(roots_value.len());
    for (index, item) in roots_value.iter().enumerate() {
        let root = item
            .as_str()
            .ok_or_else(|| shape(path, format!("objectRoots[{index}] is not a string")))?;
        if !valid_portable_name(root) {
            return Err(shape(
                path,
                format!("objectRoots[{index}] is not a safe relative path"),
            ));
        }
        object_roots.push(root.to_owned());
    }
    if object_roots
        .windows(2)
        .any(|pair| pair[0].as_bytes() >= pair[1].as_bytes())
    {
        return Err(shape(path, "objectRoots is not strictly ordered unique"));
    }
    Ok(PortableVerificationInputs {
        evaluation_time_ms,
        object_roots,
    })
}

/// Expected caller pins for one portable inventory contract.
#[derive(Debug, Clone)]
pub struct PortableInventoryExpectation<'a> {
    /// Enrolled scope.
    pub scope: &'a PortableScope,
    /// Expected purpose.
    pub purpose: PortableInventoryPurpose,
    /// Expected frozen inventory revision.
    pub inventory_revision: u64,
    /// Expected ordered selected proof content IDs.
    pub proof_ids: &'a [[u8; 48]],
}

/// Decoded portable inventory contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableInventoryContract {
    /// Enrolled scope.
    pub scope: PortableScope,
    /// Hosted operation outcome.
    pub outcome: PortableOperationOutcome,
    /// Archive or export purpose.
    pub purpose: PortableInventoryPurpose,
    /// Frozen inventory revision.
    pub inventory_revision: u64,
    /// Selected proofs, each with its complete sorted object closure.
    pub proofs: Vec<PortableInventoryProof>,
    /// Labeled refusal-report object descriptors.
    pub reports: Vec<PortableObjectDescriptor>,
    /// Explicit verifier reproduction inputs.
    pub verification_inputs: PortableVerificationInputs,
}

/// Parses and validates one portable inventory contract against caller pins.
pub fn parse_inventory_contract(
    bytes: &[u8],
    expected: &PortableInventoryExpectation<'_>,
) -> Result<PortableInventoryContract, AdapterError> {
    let value = json_root(bytes, "inventory contract")?;
    exact_keys(
        &value,
        "inventory contract",
        &[
            "schema",
            "scope",
            "outcome",
            "purpose",
            "inventoryRevision",
            "proofs",
            "reports",
            "verificationInputs",
        ],
    )?;
    if text_field(&value, "inventory contract", "schema", false)? != INVENTORY_CONTRACT_SCHEMA {
        return Err(shape(
            "schema",
            "unsupported portable inventory contract schema",
        ));
    }
    let scope = parse_scope(
        value
            .get("scope")
            .ok_or_else(|| shape("scope", "missing object"))?,
        "scope",
    )?;
    require_scope(&scope, expected.scope)?;
    let outcome = parse_outcome(
        value
            .get("outcome")
            .ok_or_else(|| shape("outcome", "missing object"))?,
        "outcome",
    )?;
    let purpose_text = text_field(&value, "inventory contract", "purpose", false)?;
    let purpose = PortableInventoryPurpose::parse(&purpose_text)
        .ok_or_else(|| shape("purpose", "unsupported inventory purpose"))?;
    if purpose != expected.purpose {
        return Err(shape("purpose", "inventory purpose pin mismatch"));
    }
    let inventory_revision = count_u64(&value, "inventory contract", "inventoryRevision")?;
    if inventory_revision != expected.inventory_revision {
        return Err(shape(
            "inventoryRevision",
            "inventory revision pin mismatch",
        ));
    }
    let proof_values = value
        .get("proofs")
        .and_then(Value::as_array)
        .ok_or_else(|| shape("inventory contract", "missing array field proofs"))?;
    if proof_values.len() > MAX_SELECTED_PROOFS_PER_EXPORT {
        return Err(shape(
            "proofs",
            "selected proof count exceeds export budget",
        ));
    }
    let mut proofs = Vec::with_capacity(proof_values.len());
    for (index, item) in proof_values.iter().enumerate() {
        proofs.push(parse_proof_entry(item, &format!("proofs[{index}]"))?);
    }
    if proofs
        .windows(2)
        .any(|pair| pair[0].pin.proof_id >= pair[1].pin.proof_id)
    {
        return Err(shape(
            "proofs",
            "proofs are not strictly ordered by proof ID",
        ));
    }
    if proofs
        .iter()
        .map(|proof| proof.pin.proof_id)
        .ne(expected.proof_ids.iter().copied())
    {
        return Err(shape(
            "proofs",
            "selected proof pins do not match caller selection",
        ));
    }
    let reports = parse_object_list(
        &value,
        "inventory contract",
        "reports",
        MAX_SELECTED_PROOFS_PER_EXPORT,
    )?;
    if reports
        .iter()
        .any(|item| item.kind != PortableObjectKind::RefusalReport)
    {
        return Err(shape("reports", "report object has wrong kind"));
    }
    let mut export_names = BTreeSet::new();
    for proof in &proofs {
        for object in &proof.objects {
            if !export_names.insert(object.name.as_str()) {
                return Err(shape(
                    "proofs",
                    "object name conflicts across the frozen export inventory",
                ));
            }
        }
    }
    for report in &reports {
        if !export_names.insert(report.name.as_str()) {
            return Err(shape(
                "reports",
                "report name conflicts with the frozen export inventory",
            ));
        }
    }
    let aggregate_bytes = reports
        .iter()
        .try_fold(0u64, |total, report| total.checked_add(report.byte_length));
    let Some(mut aggregate_bytes) = aggregate_bytes else {
        return Err(shape("reports", "aggregate byte length overflows"));
    };
    for proof in &proofs {
        for object in &proof.objects {
            let Some(next) = aggregate_bytes.checked_add(object.byte_length) else {
                return Err(shape("proofs", "aggregate byte length overflows"));
            };
            aggregate_bytes = next;
        }
    }
    let object_count = proofs.iter().try_fold(reports.len(), |total, proof| {
        total.checked_add(proof.objects.len())
    });
    let Some(object_count) = object_count else {
        return Err(shape("proofs", "aggregate object count overflows"));
    };
    match purpose {
        PortableInventoryPurpose::Archive => {
            if aggregate_bytes > MAX_ARCHIVE_REQUEST_BYTES {
                return Err(shape("proofs", "archive inventory exceeds fixture budget"));
            }
        }
        PortableInventoryPurpose::Export => {
            if object_count > MAX_EXPORT_OBJECTS || aggregate_bytes > MAX_EXPORT_AGGREGATE_BYTES {
                return Err(shape("proofs", "export inventory exceeds fixture budget"));
            }
        }
    }
    let verification_inputs = parse_verification_inputs(
        value
            .get("verificationInputs")
            .ok_or_else(|| shape("verificationInputs", "missing object"))?,
        "verificationInputs",
    )?;
    Ok(PortableInventoryContract {
        scope,
        outcome,
        purpose,
        inventory_revision,
        proofs,
        reports,
        verification_inputs,
    })
}

/// Review subject kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortableReviewSubjectKind {
    /// Accepted proof bytes are available through the authorized export path.
    AcceptedProof,
    /// Labeled refusal report outside the accepted-proof store.
    RefusalReport,
    /// Evidence exists but is incomplete.
    IncompleteEvidence,
}

impl PortableReviewSubjectKind {
    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "accepted-proof" => Self::AcceptedProof,
            "refusal-report" => Self::RefusalReport,
            "incomplete-evidence" => Self::IncompleteEvidence,
            _ => return None,
        })
    }
}

/// Review state projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortableReviewState {
    /// Not assigned.
    Unassigned,
    /// Claimed by a reviewer.
    Claimed,
    /// Follow-up requested.
    FollowUp,
    /// Marked reviewed.
    Reviewed,
    /// Superseded by a replacement head.
    Superseded,
}

impl PortableReviewState {
    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "unassigned" => Self::Unassigned,
            "claimed" => Self::Claimed,
            "follow-up" => Self::FollowUp,
            "reviewed" => Self::Reviewed,
            "superseded" => Self::Superseded,
            _ => return None,
        })
    }
}

/// Observed Git mapping projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableGitMapping {
    /// Exact target/ref bytes.
    pub reference: Vec<u8>,
    /// Observed commit ID bytes.
    pub commit: Vec<u8>,
    /// Observed tree ID bytes.
    pub tree: Vec<u8>,
    /// Digest of the exact mapping record.
    pub mapping_digest: [u8; 48],
}

fn parse_git_mapping(value: &Value, path: &str) -> Result<PortableGitMapping, AdapterError> {
    exact_keys(
        value,
        path,
        &["commitHex", "mappingDigestHex", "refHex", "treeHex"],
    )?;
    let reference = bounded_hex(value, path, "refHex", MAX_TARGET_BYTES)?;
    let commit = bounded_hex(value, path, "commitHex", 64)?;
    let tree = bounded_hex(value, path, "treeHex", 64)?;
    if reference.is_empty() || commit.is_empty() || tree.is_empty() {
        return Err(shape(path, "git mapping contains an empty pin"));
    }
    Ok(PortableGitMapping {
        reference,
        commit,
        tree,
        mapping_digest: digest48_field(value, path, "mappingDigestHex")?,
    })
}

/// First exception projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableException {
    /// Stable refusal or service code.
    pub code: String,
    /// Stable field/position.
    pub field: String,
    /// One next action.
    pub next_action: String,
}

fn parse_exception(value: &Value, path: &str) -> Result<PortableException, AdapterError> {
    exact_keys(value, path, &["code", "field", "nextAction"])?;
    Ok(PortableException {
        code: text_field(value, path, "code", false)?,
        field: text_field(value, path, "field", true)?,
        next_action: text_field(value, path, "nextAction", true)?,
    })
}

/// Review subject projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableReviewSubject {
    /// Scoped review subject identifier.
    pub subject_id: Vec<u8>,
    /// Accepted proof, refusal report, or incomplete evidence.
    pub kind: PortableReviewSubjectKind,
    /// Canonical proof transport digest when a proof subject exists.
    pub proof_digest: Option<Vec<u8>>,
    /// Digest of a labeled refusal report when present.
    pub report_digest: Option<Vec<u8>>,
    /// Exact publication head digest.
    pub publication_head: [u8; 48],
    /// Exact policy pin.
    pub policy: PortablePolicyPin,
    /// Observed Git mapping.
    pub git_mapping: PortableGitMapping,
    /// Current review projection state.
    pub state: PortableReviewState,
    /// Current compare-and-update review revision.
    pub review_revision: u64,
    /// Current assignee principal bytes, when assigned.
    pub assignee: Option<Vec<u8>>,
    /// First exception and next action, when present.
    pub first_exception: Option<PortableException>,
}

fn parse_review_subject(value: &Value, path: &str) -> Result<PortableReviewSubject, AdapterError> {
    exact_keys(
        value,
        path,
        &[
            "assigneeHex",
            "firstException",
            "gitMapping",
            "kind",
            "policy",
            "proofDigestHex",
            "publicationHeadHex",
            "reportDigestHex",
            "reviewRevision",
            "state",
            "subjectIdHex",
        ],
    )?;
    let subject_id = bounded_hex(value, path, "subjectIdHex", MAX_IDENTIFIER_BYTES)?;
    if subject_id.is_empty() {
        return Err(shape(path, "subjectIdHex is empty"));
    }
    let kind_text = text_field(value, path, "kind", false)?;
    let kind = PortableReviewSubjectKind::parse(&kind_text)
        .ok_or_else(|| shape(path, "unsupported review subject kind"))?;
    let proof_digest = nullable_hex(value, path, "proofDigestHex")?;
    let report_digest = nullable_hex(value, path, "reportDigestHex")?;
    if let Some(digest) = &proof_digest {
        if digest.len() != 48 {
            return Err(shape(path, "proofDigestHex is not a SHA-384 digest"));
        }
    }
    if let Some(digest) = &report_digest {
        if digest.len() != 48 {
            return Err(shape(path, "reportDigestHex is not a SHA-384 digest"));
        }
    }
    match kind {
        PortableReviewSubjectKind::AcceptedProof
        | PortableReviewSubjectKind::IncompleteEvidence
            if proof_digest.is_none() || report_digest.is_some() =>
        {
            return Err(shape(path, "proof subject kind and digest shape conflict"))
        }
        PortableReviewSubjectKind::RefusalReport
            if report_digest.is_none() || proof_digest.is_some() =>
        {
            return Err(shape(
                path,
                "refusal report cannot have a success-shaped proof digest",
            ))
        }
        _ => {}
    }
    let state_text = text_field(value, path, "state", false)?;
    let state = PortableReviewState::parse(&state_text)
        .ok_or_else(|| shape(path, "unsupported review state"))?;
    let first_exception = match value.get("firstException") {
        Some(Value::Null) => None,
        Some(exception) => Some(parse_exception(
            exception,
            &format!("{path}.firstException"),
        )?),
        None => return Err(shape(path, "missing firstException")),
    };
    Ok(PortableReviewSubject {
        subject_id,
        kind,
        proof_digest,
        report_digest,
        publication_head: digest48_field(value, path, "publicationHeadHex")?,
        policy: parse_policy_pin(
            value
                .get("policy")
                .ok_or_else(|| shape(path, "missing policy object"))?,
            &format!("{path}.policy"),
        )?,
        git_mapping: parse_git_mapping(
            value
                .get("gitMapping")
                .ok_or_else(|| shape(path, "missing gitMapping object"))?,
            &format!("{path}.gitMapping"),
        )?,
        state,
        review_revision: count_u64(value, path, "reviewRevision")?,
        assignee: nullable_hex(value, path, "assigneeHex")?,
        first_exception,
    })
}

/// Review event action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortableReviewAction {
    /// Claim a subject.
    Claim,
    /// Request follow-up.
    FollowUp,
    /// Hand off to another reviewer.
    Handoff,
    /// Mark reviewed.
    Reviewed,
    /// Mark superseded by a replacement head.
    Superseded,
}

impl PortableReviewAction {
    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "claim" => Self::Claim,
            "follow-up" => Self::FollowUp,
            "handoff" => Self::Handoff,
            "reviewed" => Self::Reviewed,
            "superseded" => Self::Superseded,
            _ => return None,
        })
    }
}

/// One attributed review event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableReviewEvent {
    /// Event action.
    pub action: PortableReviewAction,
    /// Actor principal bytes.
    pub actor: Vec<u8>,
    /// Assignee principal bytes for claim/handoff, otherwise absent.
    pub assignee: Option<Vec<u8>>,
    /// Event revision.
    pub revision: u64,
    /// Logical service time in milliseconds.
    pub service_time_ms: u64,
}

fn parse_review_event(value: &Value, path: &str) -> Result<PortableReviewEvent, AdapterError> {
    exact_keys(
        value,
        path,
        &[
            "action",
            "actorHex",
            "assigneeHex",
            "revision",
            "serviceTimeMs",
        ],
    )?;
    let action_text = text_field(value, path, "action", false)?;
    let action = PortableReviewAction::parse(&action_text)
        .ok_or_else(|| shape(path, "unsupported review action"))?;
    let actor = bounded_hex(value, path, "actorHex", MAX_IDENTIFIER_BYTES)?;
    if actor.is_empty() {
        return Err(shape(path, "actorHex is empty"));
    }
    Ok(PortableReviewEvent {
        action,
        actor,
        assignee: nullable_hex(value, path, "assigneeHex")?,
        revision: count_u64(value, path, "revision")?,
        service_time_ms: count_u64(value, path, "serviceTimeMs")?,
    })
}

/// Expected caller pins for one portable review contract.
#[derive(Debug, Clone, Copy)]
pub struct PortableReviewExpectation<'a> {
    /// Enrolled scope.
    pub scope: &'a PortableScope,
    /// Exact review subject ID.
    pub subject_id: &'a [u8],
    /// Exact policy pin.
    pub policy: &'a PortablePolicyPin,
}

/// Decoded portable review contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableReviewContract {
    /// Enrolled scope.
    pub scope: PortableScope,
    /// Hosted operation outcome.
    pub outcome: PortableOperationOutcome,
    /// Review subject.
    pub subject: PortableReviewSubject,
    /// Ordered attributed events.
    pub events: Vec<PortableReviewEvent>,
}

/// Parses and validates one portable review contract against caller pins.
pub fn parse_review_contract(
    bytes: &[u8],
    expected: &PortableReviewExpectation<'_>,
) -> Result<PortableReviewContract, AdapterError> {
    let value = json_root(bytes, "review contract")?;
    exact_keys(
        &value,
        "review contract",
        &["schema", "scope", "outcome", "subject", "events"],
    )?;
    if text_field(&value, "review contract", "schema", false)? != REVIEW_CONTRACT_SCHEMA {
        return Err(shape(
            "schema",
            "unsupported portable review contract schema",
        ));
    }
    let scope = parse_scope(
        value
            .get("scope")
            .ok_or_else(|| shape("scope", "missing object"))?,
        "scope",
    )?;
    require_scope(&scope, expected.scope)?;
    let outcome = parse_outcome(
        value
            .get("outcome")
            .ok_or_else(|| shape("outcome", "missing object"))?,
        "outcome",
    )?;
    let subject = parse_review_subject(
        value
            .get("subject")
            .ok_or_else(|| shape("subject", "missing object"))?,
        "subject",
    )?;
    if subject.subject_id != expected.subject_id {
        return Err(shape("subject", "review subject pin mismatch"));
    }
    require_policy(&subject.policy, expected.policy)?;
    let event_values = value
        .get("events")
        .and_then(Value::as_array)
        .ok_or_else(|| shape("review contract", "missing array field events"))?;
    if event_values.len() > MAX_REVIEW_EVENTS_PER_SUBJECT {
        return Err(shape("events", "review event count exceeds subject budget"));
    }
    let mut events = Vec::with_capacity(event_values.len());
    for (index, item) in event_values.iter().enumerate() {
        events.push(parse_review_event(item, &format!("events[{index}]"))?);
    }
    if events
        .windows(2)
        .any(|pair| pair[0].revision >= pair[1].revision)
    {
        return Err(shape(
            "events",
            "review event revisions are not strictly increasing",
        ));
    }
    if let Some(last) = events.last() {
        if last.revision != subject.review_revision {
            return Err(shape(
                "events",
                "last event revision does not match subject revision",
            ));
        }
    } else if subject.review_revision != 0 {
        return Err(shape(
            "subject",
            "nonzero review revision requires event history",
        ));
    }
    Ok(PortableReviewContract {
        scope,
        outcome,
        subject,
        events,
    })
}

/// Validated structural facts about canonical `.ocp` proof bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortableProofArtifact {
    /// Plain SHA-384 content ID of exact bytes.
    pub proof_id: [u8; 48],
    /// M5 canonical transport digest from the decoded envelope.
    pub proof_digest: [u8; 48],
    /// Exact byte length.
    pub byte_length: u64,
}

/// Validates one out-of-band inventory object against its portable descriptor.
/// For `.ocp` objects this also requires the canonical self-contained proof
/// envelope structure. Success is transport/pin validation only, never a proof
/// verdict.
pub fn validate_portable_object_bytes(
    bytes: &[u8],
    descriptor: &PortableObjectDescriptor,
) -> Result<(), AdapterError> {
    let byte_length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if byte_length != descriptor.byte_length {
        return Err(shape(
            "object bytes",
            "object byte length does not match inventory descriptor",
        ));
    }
    if sha384(bytes) != descriptor.sha384 {
        return Err(shape(
            "object bytes",
            "object digest does not match inventory descriptor",
        ));
    }
    if descriptor.kind == PortableObjectKind::Proof {
        let mut source = SliceBundleBytes::new(bytes);
        read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).map_err(
            |error| {
                shape(
                    "object bytes",
                    format!("proof object is not canonical proof bytes: {error}"),
                )
            },
        )?;
    }
    Ok(())
}

/// Validates canonical proof bytes supplied outside control JSON and compares
/// both caller-pinned digests. Diagnostic JSON projections are rejected before
/// semantic evaluation. Success means structural canonical input and exact pins,
/// never proof acceptance; the M5 verifier still decides the verdict offline.
pub fn validate_proof_artifact(
    bytes: &[u8],
    expected_proof_id: &[u8; 48],
    expected_proof_digest: &[u8; 48],
) -> Result<PortableProofArtifact, AdapterError> {
    if bytes.len() > PCC_MAX_BYTES {
        return Err(shape("proof bytes", "proof input exceeds M5 byte ceiling"));
    }
    let trimmed = bytes
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\n' | b'\r' | b'\t'));
    if trimmed.is_some_and(|index| bytes[index] == b'{') {
        return Err(shape(
            "proof bytes",
            "JSON projection presented as canonical proof bytes",
        ));
    }
    let mut source = SliceBundleBytes::new(bytes);
    let index = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
        .map_err(|error| shape("proof bytes", format!("not canonical proof bytes: {error}")))?;
    let proof_id = sha384(bytes);
    if &proof_id != expected_proof_id {
        return Err(shape("proof bytes", "proof content ID pin mismatch"));
    }
    if index.envelope.transport_digest != *expected_proof_digest {
        return Err(shape("proof bytes", "proof transport digest pin mismatch"));
    }
    Ok(PortableProofArtifact {
        proof_id,
        proof_digest: index.envelope.transport_digest,
        byte_length: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
    })
}
