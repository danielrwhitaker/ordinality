//! Rust-to-JSON conformance gate for M4 wire specifications and standalone-format artifacts.
//!
//! Parses `docs/m4/approved-wire-table.json` and
//! `docs/m4/standalone-format/{error-mapping,proof-sections,registry}.json` and asserts
//! exact agreement with Rust `DomainError`, `RefusalReason`, `ConflictKind`,
//! `ActivationRefusal`, `SigError`, Section 7 `ColdTrustError` prefixes,
//! `MAX_TREE_PROOF_NODES`, `MAX_CONSISTENCY_PROOF_NODES`, and
//! `rootdigest_v2::MAX_PAYLOAD_BYTES`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use pqvcs_kernel_primitives::error::SigError;
use pqvcs_server_error::{ConflictKind, DomainError, RefusalReason};
use pqvcs_server_identity::rootdigest_v2;
use pqvcs_server_proofs::bootstrap_validator::BootstrapError;
use pqvcs_server_proofs::cold_trust::ColdTrustError;
use pqvcs_server_proofs::note_time::{MAX_CONSISTENCY_PROOF_NODES, MAX_TREE_PROOF_NODES};
use pqvcs_server_qualification::conformance_index::ActivationRefusal;
use serde_json::Value;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve repository root")
}

fn read_json(rel_path: &str) -> Value {
    let path = repo_root().join(rel_path);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|err| panic!("failed to parse JSON {}: {err}", path.display()))
}

fn domain_error_variant_name(err: &DomainError) -> &'static str {
    match err {
        DomainError::Busy => "Busy",
        DomainError::Cancelled => "Cancelled",
        DomainError::Timeout => "Timeout",
        DomainError::Refused(_) => "Refused",
        DomainError::Conflict(_) => "Conflict",
        DomainError::Storage(_) => "Storage",
        DomainError::Sign(_) => "Sign",
    }
}

fn all_domain_error_variants() -> BTreeSet<&'static str> {
    use pqvcs_server_error::{SignFailure, StorageFailure};

    let samples = [
        DomainError::Busy,
        DomainError::Cancelled,
        DomainError::Timeout,
        DomainError::Refused(RefusalReason::MalformedInput),
        DomainError::Conflict(ConflictKind::TokenPayloadMismatch),
        DomainError::Storage(StorageFailure::NotFound),
        DomainError::Sign(SignFailure::Exhausted),
    ];
    let set: BTreeSet<&'static str> = samples.iter().map(domain_error_variant_name).collect();
    assert_eq!(set.len(), 7, "DomainError must have exactly 7 variants");
    set
}

fn refusal_reason_variant_name(reason: RefusalReason) -> &'static str {
    match reason {
        RefusalReason::MalformedInput => "MalformedInput",
        RefusalReason::IncompleteEvidence => "IncompleteEvidence",
        RefusalReason::AuthorityDomainMismatch => "AuthorityDomainMismatch",
        RefusalReason::RepoLogMismatch => "RepoLogMismatch",
        RefusalReason::LogIdMismatch => "LogIdMismatch",
        RefusalReason::LogKindMismatch => "LogKindMismatch",
        RefusalReason::GenesisPinMismatch => "GenesisPinMismatch",
        RefusalReason::AuthorityEraMismatch => "AuthorityEraMismatch",
        RefusalReason::ProfileSetMismatch => "ProfileSetMismatch",
        RefusalReason::EmptyProfileSet => "EmptyProfileSet",
        RefusalReason::UnknownLog => "UnknownLog",
        RefusalReason::UnknownOperation => "UnknownOperation",
        RefusalReason::DuplicateCompletion => "DuplicateCompletion",
        RefusalReason::EffectOutcomeMismatch => "EffectOutcomeMismatch",
        RefusalReason::ConflictingRequestId => "ConflictingRequestId",
        RefusalReason::UnknownOutcomeRetry => "UnknownOutcomeRetry",
        RefusalReason::InFlightConflict => "InFlightConflict",
        RefusalReason::SignArbitraryPayload => "SignArbitraryPayload",
        RefusalReason::ReservedTimeTier => "ReservedTimeTier",
        RefusalReason::OutputOnlyTimeTierSigned => "OutputOnlyTimeTierSigned",
        RefusalReason::WallTimeOnHistoricalReplay => "WallTimeOnHistoricalReplay",
        RefusalReason::InvalidStoragePath => "InvalidStoragePath",
        RefusalReason::BoundExceeded => "BoundExceeded",
        RefusalReason::SchedulerTimeRegression => "SchedulerTimeRegression",
        RefusalReason::UnconfiguredAdapter => "UnconfiguredAdapter",
        RefusalReason::StrictHardwareRequired => "StrictHardwareRequired",
        RefusalReason::MalformedSecret => "MalformedSecret",
        RefusalReason::InvalidSignaturePackage => "InvalidSignaturePackage",
        RefusalReason::CapabilityUnavailable => "CapabilityUnavailable",
        RefusalReason::LegacyAuthorityWrite => "LegacyAuthorityWrite",
        RefusalReason::LegacyGracePeriodWrite => "LegacyGracePeriodWrite",
        RefusalReason::MissingV2ProofOfPossession => "MissingV2ProofOfPossession",
        RefusalReason::MissingV2Grant => "MissingV2Grant",
        RefusalReason::MissingMigrationApproval => "MissingMigrationApproval",
        RefusalReason::UndatedLegacyKey => "UndatedLegacyKey",
        RefusalReason::LegacyLocalGrant => "LegacyLocalGrant",
    }
}

fn all_refusal_reason_variants() -> BTreeSet<&'static str> {
    let samples = [
        RefusalReason::MalformedInput,
        RefusalReason::IncompleteEvidence,
        RefusalReason::AuthorityDomainMismatch,
        RefusalReason::RepoLogMismatch,
        RefusalReason::LogIdMismatch,
        RefusalReason::LogKindMismatch,
        RefusalReason::GenesisPinMismatch,
        RefusalReason::AuthorityEraMismatch,
        RefusalReason::ProfileSetMismatch,
        RefusalReason::EmptyProfileSet,
        RefusalReason::UnknownLog,
        RefusalReason::UnknownOperation,
        RefusalReason::DuplicateCompletion,
        RefusalReason::EffectOutcomeMismatch,
        RefusalReason::ConflictingRequestId,
        RefusalReason::UnknownOutcomeRetry,
        RefusalReason::InFlightConflict,
        RefusalReason::SignArbitraryPayload,
        RefusalReason::ReservedTimeTier,
        RefusalReason::OutputOnlyTimeTierSigned,
        RefusalReason::WallTimeOnHistoricalReplay,
        RefusalReason::InvalidStoragePath,
        RefusalReason::BoundExceeded,
        RefusalReason::SchedulerTimeRegression,
        RefusalReason::UnconfiguredAdapter,
        RefusalReason::StrictHardwareRequired,
        RefusalReason::MalformedSecret,
        RefusalReason::InvalidSignaturePackage,
        RefusalReason::CapabilityUnavailable,
        RefusalReason::LegacyAuthorityWrite,
        RefusalReason::LegacyGracePeriodWrite,
        RefusalReason::MissingV2ProofOfPossession,
        RefusalReason::MissingV2Grant,
        RefusalReason::MissingMigrationApproval,
        RefusalReason::UndatedLegacyKey,
        RefusalReason::LegacyLocalGrant,
    ];
    samples
        .into_iter()
        .map(refusal_reason_variant_name)
        .collect()
}

fn conflict_kind_variant_name(kind: ConflictKind) -> &'static str {
    match kind {
        ConflictKind::TokenPayloadMismatch => "TokenPayloadMismatch",
        ConflictKind::StaleMergeResolution => "StaleMergeResolution",
    }
}

fn all_conflict_kind_variants() -> BTreeSet<&'static str> {
    [
        ConflictKind::TokenPayloadMismatch,
        ConflictKind::StaleMergeResolution,
    ]
    .into_iter()
    .map(conflict_kind_variant_name)
    .collect()
}

fn activation_refusal_variant_name(refusal: ActivationRefusal) -> &'static str {
    match refusal {
        ActivationRefusal::DisabledCapability => "DisabledCapability",
        ActivationRefusal::ReservedValue => "ReservedValue",
        ActivationRefusal::UnallocatedName => "UnallocatedName",
        ActivationRefusal::InactiveBranch => "InactiveBranch",
        ActivationRefusal::LegacyAuthorityWrite => "LegacyAuthorityWrite",
    }
}

fn all_activation_refusal_variants() -> BTreeSet<&'static str> {
    let samples = [
        (
            ActivationRefusal::DisabledCapability,
            RefusalReason::CapabilityUnavailable,
        ),
        (
            ActivationRefusal::ReservedValue,
            RefusalReason::CapabilityUnavailable,
        ),
        (
            ActivationRefusal::UnallocatedName,
            RefusalReason::MalformedInput,
        ),
        (
            ActivationRefusal::InactiveBranch,
            RefusalReason::CapabilityUnavailable,
        ),
        (
            ActivationRefusal::LegacyAuthorityWrite,
            RefusalReason::LegacyAuthorityWrite,
        ),
    ];
    for (refusal, expected_reason) in samples {
        assert_eq!(
            refusal.refusal_reason(),
            expected_reason,
            "ActivationRefusal::{:?} refusal_reason() mapping drifted",
            refusal
        );
    }
    samples
        .into_iter()
        .map(|(refusal, _)| activation_refusal_variant_name(refusal))
        .collect()
}

fn sig_error_variant_name(err: &SigError) -> &'static str {
    match err {
        SigError::Malformed => "Malformed",
        SigError::AlgorithmMismatch => "AlgorithmMismatch",
        SigError::KeyIdMismatch => "KeyIdMismatch",
        SigError::MlDsaFailed => "MlDsaFailed",
        SigError::EcdsaFailed => "EcdsaFailed",
        SigError::StrictFailed => "StrictFailed",
    }
}

fn all_sig_error_variants() -> BTreeSet<&'static str> {
    let samples = [
        SigError::Malformed,
        SigError::AlgorithmMismatch,
        SigError::KeyIdMismatch,
        SigError::MlDsaFailed,
        SigError::EcdsaFailed,
        SigError::StrictFailed,
    ];
    samples.iter().map(sig_error_variant_name).collect()
}

fn section7_cold_trust_error_codes() -> Vec<&'static str> {
    let samples = [
        ColdTrustError::Bootstrap(BootstrapError::RootSignature),
        ColdTrustError::Bootstrap(BootstrapError::NotFirstBinding),
        ColdTrustError::Bootstrap(BootstrapError::OwnerMismatch),
        ColdTrustError::Bootstrap(BootstrapError::PolicyEpochMismatch),
        ColdTrustError::Bootstrap(BootstrapError::MissingThreshold),
        ColdTrustError::MissingOccurrence { seq: 0 },
        ColdTrustError::DuplicateOccurrence { seq: 0 },
        ColdTrustError::UnusedOccurrence { seq: 0 },
        ColdTrustError::ScopeMismatch {
            field: "domain",
            offset: 0,
        },
        ColdTrustError::RootPinMismatch,
        ColdTrustError::NativeHashMismatch,
    ];
    samples.iter().map(ColdTrustError::code).collect()
}

fn extract_qualified_variants(text: &str, type_name: &str) -> Vec<String> {
    let prefix = format!("{type_name}::");
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find(&prefix) {
        let after = &rest[pos + prefix.len()..];
        let variant: String = after
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            .collect();
        if !variant.is_empty() {
            out.push(variant);
        }
        rest = after;
    }
    out
}

fn format_with_commas(value: usize) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (idx, ch) in digits.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn validate_error_mappings(wire_table: &Value, error_map: &Value) -> Result<(), String> {
    let wire_errors = wire_table["errors"]
        .as_array()
        .ok_or("approved-wire-table.json missing errors array")?;
    let map_errors = error_map["canonicalErrors"]
        .as_array()
        .ok_or("error-mapping.json missing canonicalErrors array")?;
    if wire_errors != map_errors {
        return Err(
            "approved-wire-table.json errors differ from error-mapping.json canonicalErrors"
                .to_string(),
        );
    }

    let domain_variants = all_domain_error_variants();
    let refusal_variants = all_refusal_reason_variants();
    let conflict_variants = all_conflict_kind_variants();
    let activation_variants = all_activation_refusal_variants();
    let sig_variants = all_sig_error_variants();

    let mut saw_sig_row = false;
    for row in map_errors {
        let name = row["name"]
            .as_str()
            .ok_or("canonicalErrors row missing string name")?;
        let when = row["when"]
            .as_str()
            .ok_or_else(|| format!("canonicalErrors row {name} missing string when"))?;
        let domain_error = row["domain_error"]
            .as_str()
            .ok_or_else(|| format!("canonicalErrors row {name} missing string domain_error"))?;

        let referenced_domain = extract_qualified_variants(domain_error, "DomainError");
        if referenced_domain.is_empty() {
            return Err(format!(
                "canonicalErrors row `{name}` domain_error `{domain_error}` must reference a real DomainError::* variant"
            ));
        }

        for (ty, valid_set) in [
            ("DomainError", &domain_variants),
            ("RefusalReason", &refusal_variants),
            ("ConflictKind", &conflict_variants),
            ("ActivationRefusal", &activation_variants),
            ("SigError", &sig_variants),
        ] {
            for field_text in [when, domain_error] {
                for variant in extract_qualified_variants(field_text, ty) {
                    if !valid_set.contains(variant.as_str()) {
                        return Err(format!(
                            "canonicalErrors row `{name}` references non-existent {ty}::{variant}"
                        ));
                    }
                }
            }
        }

        if name.contains("EcdsaFailed")
            || name.contains("MlDsaFailed")
            || name.contains("StrictFailed")
            || name.contains("HssFailed")
        {
            saw_sig_row = true;
            if name.contains("HssFailed") || domain_error.contains("HssFailed") {
                return Err(format!(
                    "signature error row `{name}` must not reference removed SigError::HssFailed"
                ));
            }
            for expected in ["EcdsaFailed", "MlDsaFailed", "StrictFailed"] {
                if !sig_variants.contains(expected) {
                    return Err(format!("Rust SigError missing expected variant {expected}"));
                }
                if !name.contains(expected) {
                    return Err(format!(
                        "signature error row `{name}` missing SigError::{expected}"
                    ));
                }
                let qualified = format!("SigError::{expected}");
                if !domain_error.contains(&qualified) {
                    return Err(format!(
                        "signature error row `{name}` domain_error missing `{qualified}`"
                    ));
                }
            }
        }
    }

    if !saw_sig_row {
        return Err("canonicalErrors missing signature verification error row".to_string());
    }

    let namespaces = error_map["proofErrorNamespaces"]
        .as_array()
        .ok_or("error-mapping.json missing proofErrorNamespaces array")?;
    let prefixes: BTreeSet<&str> = namespaces
        .iter()
        .filter_map(|entry| entry["prefix"].as_str())
        .collect();

    for expected_prefix in ["ERR_BOOTSTRAP_", "ERR_COLD_TRUST_"] {
        if !prefixes.contains(expected_prefix) {
            return Err(format!(
                "error-mapping.json proofErrorNamespaces missing Section 7 prefix `{expected_prefix}`"
            ));
        }
    }

    for code in section7_cold_trust_error_codes() {
        if !prefixes.iter().any(|prefix| code.starts_with(prefix)) {
            return Err(format!(
                "ColdTrustError code `{code}` has no matching prefix in error-mapping.json proofErrorNamespaces"
            ));
        }
    }

    Ok(())
}

fn validate_proof_and_wire_bounds(
    wire_table: &Value,
    proof_sections: &Value,
    registry: &Value,
) -> Result<(), String> {
    let capsule = proof_sections["capsule"]
        .as_object()
        .ok_or("proof-sections.json missing capsule object")?;

    let max_inclusion = capsule
        .get("maxInclusionProofNodes")
        .and_then(Value::as_u64)
        .ok_or("proof-sections.json capsule missing numeric maxInclusionProofNodes")?;
    if max_inclusion != MAX_TREE_PROOF_NODES as u64 {
        return Err(format!(
            "proof-sections.json maxInclusionProofNodes ({max_inclusion}) != Rust MAX_TREE_PROOF_NODES ({MAX_TREE_PROOF_NODES})"
        ));
    }

    let max_consistency = capsule
        .get("maxConsistencyProofNodes")
        .and_then(Value::as_u64)
        .ok_or("proof-sections.json capsule missing numeric maxConsistencyProofNodes")?;
    if max_consistency != MAX_CONSISTENCY_PROOF_NODES as u64 {
        return Err(format!(
            "proof-sections.json maxConsistencyProofNodes ({max_consistency}) != Rust MAX_CONSISTENCY_PROOF_NODES ({MAX_CONSISTENCY_PROOF_NODES})"
        ));
    }

    if wire_table["bounds"] != registry["bounds"] {
        return Err(
            "approved-wire-table.json bounds differ from standalone-format/registry.json bounds"
                .to_string(),
        );
    }

    let bounds = registry["bounds"]
        .as_array()
        .ok_or("registry.json missing bounds array")?;
    let find_bound = |id: &str| -> Result<&Value, String> {
        bounds
            .iter()
            .find(|row| row["id"].as_str() == Some(id))
            .ok_or_else(|| format!("registry.json bounds missing `{id}`"))
    };

    let rootdigest_limit = format_with_commas(rootdigest_v2::MAX_PAYLOAD_BYTES);
    let w1 = find_bound("W1")?;
    let w1_text = format!(
        "{} {}",
        w1["applies_to"].as_str().unwrap_or(""),
        w1["bound"].as_str().unwrap_or("")
    );
    if !w1_text.contains("rootdigest/v2") || !w1_text.contains(&rootdigest_limit) {
        return Err(format!(
            "registry.json W1 must state rootdigest/v2 payload limit `{rootdigest_limit}` (matching rootdigest_v2::MAX_PAYLOAD_BYTES)"
        ));
    }

    let w2 = find_bound("W2")?;
    let w2_text = format!(
        "{} {}",
        w2["applies_to"].as_str().unwrap_or(""),
        w2["bound"].as_str().unwrap_or("")
    );
    if !w2_text.contains("rootdigest/v2") || !w2_text.contains(&rootdigest_limit) {
        return Err(format!(
            "registry.json W2 must document rootdigest/v2 `{rootdigest_limit}` payload exception"
        ));
    }

    let w7 = find_bound("W7")?;
    let w7_bound = w7["bound"].as_str().unwrap_or("");
    let inclusion_needle = format!("<= {MAX_TREE_PROOF_NODES} nodes");
    let consistency_needle = format!("<= {MAX_CONSISTENCY_PROOF_NODES} nodes");
    if !w7_bound.contains(&inclusion_needle) || !w7_bound.contains(&consistency_needle) {
        return Err(format!(
            "registry.json W7 bound `{w7_bound}` must state both `{inclusion_needle}` and `{consistency_needle}`"
        ));
    }

    Ok(())
}

#[test]
fn m4_wire_specs_match_rust_errors_namespaces_and_bounds() {
    let wire_table = read_json("docs/m4/approved-wire-table.json");
    let error_map = read_json("docs/m4/standalone-format/error-mapping.json");
    let proof_sections = read_json("docs/m4/standalone-format/proof-sections.json");
    let registry = read_json("docs/m4/standalone-format/registry.json");

    if let Err(err) = validate_error_mappings(&wire_table, &error_map) {
        panic!("M4 error mapping conformance failure: {err}");
    }
    if let Err(err) = validate_proof_and_wire_bounds(&wire_table, &proof_sections, &registry) {
        panic!("M4 wire/proof bounds conformance failure: {err}");
    }
}

#[test]
fn drift_unknown_domain_error_or_refusal_reason_fails() {
    let mut wire_table = read_json("docs/m4/approved-wire-table.json");
    let mut error_map = read_json("docs/m4/standalone-format/error-mapping.json");

    wire_table["errors"][0]["domain_error"] = Value::String("DomainError::BogusVariant".into());
    error_map["canonicalErrors"][0]["domain_error"] =
        Value::String("DomainError::BogusVariant".into());
    let err = validate_error_mappings(&wire_table, &error_map)
        .expect_err("unknown DomainError variant must fail conformance");
    assert!(err.contains("DomainError::BogusVariant"), "got: {err}");

    wire_table["errors"][0]["domain_error"] =
        Value::String("DomainError::Refused(RefusalReason::RemovedReason)".into());
    error_map["canonicalErrors"][0]["domain_error"] =
        Value::String("DomainError::Refused(RefusalReason::RemovedReason)".into());
    let err = validate_error_mappings(&wire_table, &error_map)
        .expect_err("unknown RefusalReason variant must fail conformance");
    assert!(err.contains("RefusalReason::RemovedReason"), "got: {err}");
}

#[test]
fn drift_hss_failed_or_missing_strict_failed_fails() {
    let mut wire_table = read_json("docs/m4/approved-wire-table.json");
    let mut error_map = read_json("docs/m4/standalone-format/error-mapping.json");

    let last = wire_table["errors"].as_array().unwrap().len() - 1;
    wire_table["errors"][last]["name"] =
        Value::String("EcdsaFailed / HssFailed / MlDsaFailed".into());
    error_map["canonicalErrors"][last]["name"] =
        Value::String("EcdsaFailed / HssFailed / MlDsaFailed".into());

    let err = validate_error_mappings(&wire_table, &error_map)
        .expect_err("reintroducing HssFailed must fail conformance");
    assert!(err.contains("HssFailed"), "got: {err}");
}

#[test]
fn drift_missing_section7_cold_trust_namespace_fails() {
    let wire_table = read_json("docs/m4/approved-wire-table.json");
    let mut error_map = read_json("docs/m4/standalone-format/error-mapping.json");

    let filtered: Vec<Value> = error_map["proofErrorNamespaces"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["prefix"].as_str() != Some("ERR_COLD_TRUST_"))
        .cloned()
        .collect();
    error_map["proofErrorNamespaces"] = Value::Array(filtered);

    let err = validate_error_mappings(&wire_table, &error_map)
        .expect_err("omitting Section 7 ERR_COLD_TRUST_ namespace must fail conformance");
    assert!(err.contains("ERR_COLD_TRUST_"), "got: {err}");
}

#[test]
fn drift_consistency_proof_or_rootdigest_bound_mismatch_fails() {
    let wire_table = read_json("docs/m4/approved-wire-table.json");
    let mut proof_sections = read_json("docs/m4/standalone-format/proof-sections.json");
    let mut registry = read_json("docs/m4/standalone-format/registry.json");

    proof_sections["capsule"]["maxConsistencyProofNodes"] = Value::from(64);
    let err = validate_proof_and_wire_bounds(&wire_table, &proof_sections, &registry)
        .expect_err("stale 64-node consistency proof cap must fail conformance");
    assert!(err.contains("maxConsistencyProofNodes"), "got: {err}");

    let proof_sections = read_json("docs/m4/standalone-format/proof-sections.json");
    let mut drifted_wire = wire_table.clone();
    drifted_wire["bounds"][1]["bound"] = Value::String("<= 262,144 bytes".into());
    registry["bounds"][1]["bound"] = Value::String("<= 262,144 bytes".into());
    let err = validate_proof_and_wire_bounds(&drifted_wire, &proof_sections, &registry)
        .expect_err("missing rootdigest/v2 exception in W2 must fail conformance");
    assert!(err.contains("W2"), "got: {err}");
}
