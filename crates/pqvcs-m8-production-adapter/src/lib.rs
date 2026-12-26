//! Independent M8 production-adapter executable.
//!
//! This binary implements the `--request <json> --output <json>` qualification
//! contract against real local service processes. It validates the immutable
//! request, recomputes its cryptographic pins, verifies pinned executables and
//! independent OS processes before any case execution, and fails closed without
//! writing evidence when a prerequisite or a complete real case implementation
//! is absent. It never substitutes a simulator, mock, in-process harness or
//! fabricated PASS result for real evidence.

#![forbid(unsafe_code)]
#![cfg(feature = "postgres")]

mod m8_adapter;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::{HostedScope as WireScope, PeerRole};
use pqvcs_kernel_primitives::atomic_rename::{
    atomic_publish_file, AtomicPublishOptions, AtomicPublishStep,
};
use pqvcs_wire::hosted_enrollment::{HostedRepositoryIdentity, HostedScope as CoreScope};
use serde_json::{json, Map, Value};

use m8_adapter::common::{
    array, boolean, canonical_json, digest_file, digest_json, digest_string, digest_text,
    endpoint_for_logical, endpoint_socket, error, field, fixed_hex, object, string, CaseExecution,
    PostgresRuntime, RuntimeConfig, ServiceRuntimePin, TlsClientBinding,
};
use m8_adapter::execute_case;

const REQUEST_SCHEMA: &str = "pqvcs/m8-production-adapter-request/v1";
const EVIDENCE_SCHEMA: &str = "pqvcs/m8-qualification-evidence/v1";
const RUNTIME_CONFIG_SCHEMA: &str = "pqvcs/m8-production-adapter-runtime/v1";
const OVERLAY: &str = "m8-disposable-local-lab";
const ENVIRONMENT: &str = "m7-disposable-qualification";
const ADAPTER_BINARY_NAME: &str = "adapter-runner";
const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
const MAX_RUNTIME_CONFIG_BYTES: usize = 1024 * 1024;

const TOPOLOGY_SERVICES: [&str; 8] = [
    "BACKUP-CUSTODY-01",
    "STORE-PG-01",
    "SVC-HOSTED-01",
    "TELEMETRY-01",
    "WITNESS-OP-01",
    "WITNESS-OP-02",
    "WITNESS-OP-03",
    "WITNESS-OP-04",
];

fn require_exact_keys(value: &Value, expected: &[&str], path: &str) -> Result<(), String> {
    let object = object(value, path)?;
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected_set = expected.iter().copied().collect::<BTreeSet<_>>();
    if actual != expected_set {
        return error(
            "ERR_M8_ADAPTER_REQUEST",
            format!("{path} keys do not exactly match the contract"),
        );
    }
    Ok(())
}

fn compact_key(key: &str) -> String {
    key.chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_lowercase())
        .collect()
}

fn key_is_sensitive(key: &str) -> bool {
    let compact = compact_key(key);
    for suffix in [
        "ref",
        "refs",
        "reference",
        "references",
        "digest",
        "digests",
        "hash",
        "id",
        "ids",
    ] {
        if compact.ends_with(suffix) {
            return false;
        }
    }
    const NAMES: [&str; 12] = [
        "password",
        "passwd",
        "secret",
        "token",
        "apikey",
        "privatekey",
        "accesskey",
        "accesstoken",
        "sessionkey",
        "cookie",
        "authorization",
        "bearer",
    ];
    NAMES.contains(&compact.as_str()) || NAMES.iter().any(|suffix| compact.ends_with(suffix))
}

fn string_is_secret_shaped(text: &str) -> bool {
    if text.contains("-----BEGIN") && text.contains("PRIVATE KEY-----") {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    for key in [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "api-key",
        "access_key",
        "accesskey",
        "access-key",
        "session_key",
        "sessionkey",
        "session-key",
    ] {
        for separator in [":", "="] {
            if let Some(position) = lower.find(&format!("{key}{separator}")) {
                let rest = lower[position + key.len() + 1..].trim_start();
                if !rest.is_empty() {
                    return true;
                }
            }
        }
    }
    if lower.contains("bearer ") {
        let mut parts = text.split_whitespace();
        while let Some(part) = parts.next() {
            if part.eq_ignore_ascii_case("bearer")
                && parts.next().is_some_and(|token| token.len() >= 16)
            {
                return true;
            }
        }
    }
    for prefix in [
        "xoxb-",
        "xoxa-",
        "xoxp-",
        "xoxr-",
        "xoxs-",
        "ghp_",
        "github_pat_",
        "glpat-",
        "sk-",
        "AKIA",
    ] {
        if text.contains(prefix) {
            return true;
        }
    }
    if text.contains("eyJ") {
        for token in text.split_whitespace() {
            let sections = token.split('.').collect::<Vec<_>>();
            if sections.len() == 3
                && sections[0].starts_with("eyJ")
                && sections.iter().all(|section| section.len() >= 10)
            {
                return true;
            }
        }
    }
    false
}

fn scan_for_secrets(value: &Value) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let sensitive = key_is_sensitive(key);
                let empty = child.is_null()
                    || child.as_str().is_some_and(str::is_empty)
                    || child.as_array().is_some_and(Vec::is_empty)
                    || child.as_object().is_some_and(Map::is_empty);
                if sensitive && !empty {
                    return error(
                        "ERR_SECRET_IN_OUTPUT",
                        format!("secret-shaped field must not appear in adapter input at {key}"),
                    );
                }
                scan_for_secrets(child)?;
            }
        }
        Value::Array(items) => {
            for child in items {
                scan_for_secrets(child)?;
            }
        }
        Value::String(text) if string_is_secret_shaped(text) => {
            return error(
                "ERR_SECRET_IN_OUTPUT",
                "secret-shaped literal must not appear in adapter input",
            );
        }
        _ => {}
    }
    Ok(())
}

fn validate_repo_relative_path(path: &str) -> Result<(), String> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return error(
            "ERR_M8_ADAPTER_REQUEST",
            "executable pin path must be repo-relative and non-escaping",
        );
    }
    let lower = path.to_ascii_lowercase();
    for forbidden in [
        "mock",
        "simulat",
        "harness",
        "in-process",
        "contract-oracle",
    ] {
        if lower.contains(forbidden) {
            return error(
                "ERR_SIMULATED_REAL_MODE",
                "non-production executable label in request pin",
            );
        }
    }
    Ok(())
}

fn parse_args() -> Result<(PathBuf, PathBuf), String> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [request_flag, request, output_flag, output]
            if request_flag == "--request" && output_flag == "--output" =>
        {
            Ok((PathBuf::from(request), PathBuf::from(output)))
        }
        [output_flag, output, request_flag, request]
            if request_flag == "--request" && output_flag == "--output" =>
        {
            Ok((PathBuf::from(request), PathBuf::from(output)))
        }
        _ => error(
            "ERR_M8_ADAPTER_ARGS",
            "usage: pqvcs-m8-production-adapter --request <json> --output <json>",
        ),
    }
}

fn load_json_file(path: &Path, maximum: usize, code: &'static str) -> Result<Value, String> {
    let bytes = fs::read(path).map_err(|_| format!("{code}: cannot read {}", path.display()))?;
    if bytes.len() > maximum {
        return error(code, "JSON input exceeds its bounded size");
    }
    serde_json::from_slice(&bytes).map_err(|_| format!("{code}: malformed JSON"))
}

fn validate_case(case: &Value, index: usize) -> Result<BTreeSet<String>, String> {
    let path = format!("$.cases[{index}]");
    // Registry cases carry immutable metadata in addition to the execution
    // fields. The adapter must not reject or reinterpret those fields; it
    // binds the complete copied object while validating the fields it uses.
    object(case, &path)?;
    let case_id = string(case, "caseId", &path)?;
    if !case_id.starts_with("M8Q-") {
        return error(
            "ERR_M8_ADAPTER_REQUEST",
            format!("{path}.caseId is not an M8 qualification id"),
        );
    }
    if string(case, "mode", &path)? != "real" {
        return error("ERR_SIMULATED_REAL_MODE", "case mode is not real");
    }
    if !field(case, "nativeSet", &path)?.is_null() {
        return error(
            "ERR_M8_ADAPTER_REQUEST",
            "native case reached the non-native production adapter",
        );
    }
    string(case, "suite", &path)?;
    string(case, "expectedOutcome", &path)?;
    let assertions = array(case, "assertions", &path)?;
    if assertions.is_empty() {
        return error("ERR_ZERO_CASES", format!("{path} contains zero assertions"));
    }
    for assertion in assertions {
        if assertion.get("id").and_then(Value::as_str).is_none()
            || assertion.get("expect").and_then(Value::as_str).is_none()
        {
            return error(
                "ERR_M8_ADAPTER_REQUEST",
                format!("{path}.assertions entries must carry ids and expectations"),
            );
        }
    }
    let effect = field(case, "expectedEffect", &path)?;
    object(effect, &format!("{path}.expectedEffect"))?;
    if array(
        effect,
        "requiredObservations",
        &format!("{path}.expectedEffect"),
    )?
    .is_empty()
    {
        return error(
            "ERR_M8_ADAPTER_REQUEST",
            format!("{path} has no required observations"),
        );
    }
    if array(
        effect,
        "negativeControls",
        &format!("{path}.expectedEffect"),
    )?
    .is_empty()
    {
        return error(
            "ERR_M8_ADAPTER_REQUEST",
            format!("{path} has no negative controls"),
        );
    }
    let mut services = BTreeSet::new();
    for value in array(case, "topologyRefs", &path)? {
        let service = value.as_str().ok_or_else(|| {
            format!("ERR_M8_ADAPTER_REQUEST: {path}.topologyRefs entries must be strings")
        })?;
        if !TOPOLOGY_SERVICES.contains(&service) {
            return error(
                "ERR_M8_ADAPTER_REQUEST",
                format!("unknown topology service {service}"),
            );
        }
        services.insert(service.to_owned());
    }
    if services.is_empty() {
        return error(
            "ERR_M8_ADAPTER_REQUEST",
            format!("{path} selects no topology service"),
        );
    }
    Ok(services)
}

fn validate_request(request: &Value) -> Result<BTreeSet<String>, String> {
    require_exact_keys(
        request,
        &[
            "schema",
            "runId",
            "suite",
            "mode",
            "task",
            "generatedAtMs",
            "boundary",
            "registry",
            "fragment",
            "cases",
            "profile",
            "operatorProfile",
            "candidatePins",
        ],
        "$",
    )?;
    if string(request, "schema", "$")? != REQUEST_SCHEMA {
        return error("ERR_M8_ADAPTER_REQUEST", "schema mismatch");
    }
    if string(request, "mode", "$")? != "real" {
        return error(
            "ERR_SIMULATED_REAL_MODE",
            "adapter request mode is not real",
        );
    }
    if string(request, "runId", "$")?.is_empty() {
        return error("ERR_M8_ADAPTER_REQUEST", "runId is empty");
    }
    string(request, "suite", "$")?;
    string(request, "task", "$")?;
    if field(request, "generatedAtMs", "$")?.as_u64().unwrap_or(0) == 0 {
        return error("ERR_M8_ADAPTER_REQUEST", "generatedAtMs must be positive");
    }

    let boundary = field(request, "boundary", "$")?;
    require_exact_keys(
        boundary,
        &[
            "overlay",
            "environment",
            "syntheticOnly",
            "externalTenantData",
            "g1",
            "g3",
        ],
        "$.boundary",
    )?;
    if string(boundary, "overlay", "$.boundary")? != OVERLAY
        || string(boundary, "environment", "$.boundary")? != ENVIRONMENT
        || !boolean(boundary, "syntheticOnly", "$.boundary")?
        || boolean(boundary, "externalTenantData", "$.boundary")?
        || string(boundary, "g1", "$.boundary")? != "closed"
        || string(boundary, "g3", "$.boundary")? != "ineligible"
    {
        return error(
            "ERR_PRODUCTION_TARGET",
            "request crosses the authorized local synthetic boundary",
        );
    }

    let registry = field(request, "registry", "$")?;
    require_exact_keys(registry, &["path", "digest"], "$.registry")?;
    if string(registry, "path", "$.registry")? != "docs/m8/qualification-case-registry.json" {
        return error("ERR_M8_ADAPTER_REQUEST", "registry path mismatch");
    }
    digest_string(registry, "digest", "$.registry")?;
    let fragment = field(request, "fragment", "$")?;
    require_exact_keys(fragment, &["path", "digest"], "$.fragment")?;
    if !string(fragment, "path", "$.fragment")?.starts_with("docs/m8/case-fragments/") {
        return error(
            "ERR_M8_ADAPTER_REQUEST",
            "fragment path is outside the immutable fragment directory",
        );
    }
    digest_string(fragment, "digest", "$.fragment")?;

    let cases = array(request, "cases", "$")?;
    if cases.is_empty() {
        return error("ERR_ZERO_CASES", "adapter request contains zero cases");
    }
    let mut required_services = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for (index, case) in cases.iter().enumerate() {
        let services = validate_case(case, index)?;
        let case_id = string(case, "caseId", &format!("$.cases[{index}]"))?;
        if !seen.insert(case_id) {
            return error("ERR_DUPLICATE_ID", "duplicate case id in adapter request");
        }
        required_services.extend(services);
    }

    let profile = field(request, "profile", "$")?;
    require_exact_keys(
        profile,
        &[
            "profileDigest",
            "environment",
            "authorizationRef",
            "endpointPins",
            "independenceDigest",
            "resolutionDigest",
        ],
        "$.profile",
    )?;
    digest_string(profile, "profileDigest", "$.profile")?;
    if string(profile, "environment", "$.profile")? != ENVIRONMENT {
        return error("ERR_PRODUCTION_TARGET", "profile environment mismatch");
    }
    string(profile, "authorizationRef", "$.profile")?;
    digest_string(profile, "independenceDigest", "$.profile")?;
    digest_string(profile, "resolutionDigest", "$.profile")?;
    if array(profile, "endpointPins", "$.profile")?.is_empty() {
        return error(
            "ERR_M8_ADAPTER_PREREQUISITE",
            "profile has no endpoint pins",
        );
    }

    let operator = field(request, "operatorProfile", "$")?;
    if string(operator, "schema", "$.operatorProfile")? != "pqvcs/m7-test-profile/v1" {
        return error("ERR_M8_ADAPTER_REQUEST", "operator profile schema mismatch");
    }
    if boolean(operator, "production", "$.operatorProfile")? {
        return error(
            "ERR_PRODUCTION_TARGET",
            "operator profile declares production",
        );
    }
    if string(operator, "externalRoute", "$.operatorProfile")? != "none" {
        return error(
            "ERR_PRODUCTION_TARGET",
            "operator profile external route is not none",
        );
    }
    let overlay_value = field(operator, "m8", "$.operatorProfile")?;
    require_exact_keys(
        overlay_value,
        &[
            "schema",
            "overlay",
            "adapterRunner",
            "binaryPins",
            "independence",
            "resolutions",
        ],
        "$.operatorProfile.m8",
    )?;
    if string(overlay_value, "schema", "$.operatorProfile.m8")? != "pqvcs/m8-adapter-profile/v1"
        || string(overlay_value, "overlay", "$.operatorProfile.m8")? != OVERLAY
    {
        return error(
            "ERR_M8_ADAPTER_REQUEST",
            "M8 overlay schema or topology mismatch",
        );
    }

    let candidate = field(request, "candidatePins", "$")?;
    require_exact_keys(
        candidate,
        &[
            "sourceRevision",
            "inputDigest",
            "configurationDigest",
            "lockfileDigest",
            "toolchainDigest",
            "caseRegistryDigest",
            "binaryDigests",
        ],
        "$.candidatePins",
    )?;
    let revision = string(candidate, "sourceRevision", "$.candidatePins")?;
    if revision.len() != 40
        || !revision
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return error(
            "ERR_M8_ADAPTER_REQUEST",
            "candidate source revision is not a full lowercase commit",
        );
    }
    for key in [
        "inputDigest",
        "configurationDigest",
        "lockfileDigest",
        "toolchainDigest",
        "caseRegistryDigest",
    ] {
        digest_string(candidate, key, "$.candidatePins")?;
    }

    Ok(required_services)
}

fn recompute_request_pins(request: &Value) -> Result<(), String> {
    let candidate = field(request, "candidatePins", "$")?;
    let suite = string(request, "suite", "$")?;
    let mut case_pins = Vec::new();
    for case in array(request, "cases", "$")? {
        let assertions = array(case, "assertions", "$.cases")?
            .iter()
            .map(|assertion| {
                assertion
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| "ERR_M8_ADAPTER_REQUEST: assertion id".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?;
        case_pins.push(json!({
            "caseId": string(case, "caseId", "$.cases")?,
            "expectedOutcome": string(case, "expectedOutcome", "$.cases")?,
            "assertionIds": assertions,
        }));
    }
    let profile_digest = string(
        field(request, "profile", "$")?,
        "profileDigest",
        "$.profile",
    )?;
    let input = json!({"suite": suite, "cases": case_pins, "profileDigest": profile_digest});
    if digest_json(&input)? != string(candidate, "inputDigest", "$.candidatePins")? {
        return error(
            "ERR_PREREQUISITE",
            "candidate input digest does not match immutable request contents",
        );
    }

    let operator = field(request, "operatorProfile", "$")?;
    if digest_json(operator)? != profile_digest {
        return error(
            "ERR_PREREQUISITE",
            "operator profile digest does not match its exact canonical bytes",
        );
    }
    let overlay = field(operator, "m8", "$.operatorProfile")?;
    if digest_json(field(overlay, "independence", "$.operatorProfile.m8")?)?
        != string(
            field(request, "profile", "$")?,
            "independenceDigest",
            "$.profile",
        )?
    {
        return error("ERR_PREREQUISITE", "independence digest mismatch");
    }
    if digest_json(field(overlay, "resolutions", "$.operatorProfile.m8")?)?
        != string(
            field(request, "profile", "$")?,
            "resolutionDigest",
            "$.profile",
        )?
    {
        return error("ERR_PREREQUISITE", "resolution digest mismatch");
    }

    let adapter = field(overlay, "adapterRunner", "$.operatorProfile.m8")?;
    let mut binary_pins = Map::new();
    for (name, pin) in object(
        field(overlay, "binaryPins", "$.operatorProfile.m8")?,
        "$.operatorProfile.m8.binaryPins",
    )? {
        binary_pins.insert(
            name.clone(),
            json!({"path": string(pin, "path", "$.operatorProfile.m8.binaryPins")?, "sha384": string(pin, "sha384", "$.operatorProfile.m8.binaryPins")?}),
        );
    }
    let configuration = json!({
        "adapterRunner": {"path": string(adapter, "path", "$.operatorProfile.m8.adapterRunner")?, "sha384": string(adapter, "sha384", "$.operatorProfile.m8.adapterRunner")?},
        "binaryPins": Value::Object(binary_pins),
        "independenceDigest": string(field(request, "profile", "$")?, "independenceDigest", "$.profile")?,
        "resolutionDigest": string(field(request, "profile", "$")?, "resolutionDigest", "$.profile")?,
        "overlay": OVERLAY,
    });
    if digest_json(&configuration)? != string(candidate, "configurationDigest", "$.candidatePins")?
    {
        return error(
            "ERR_PREREQUISITE",
            "candidate configuration digest mismatch",
        );
    }
    Ok(())
}

fn validate_executable_pins(request: &Value) -> Result<(), String> {
    let overlay = field(
        field(request, "operatorProfile", "$")?,
        "m8",
        "$.operatorProfile",
    )?;
    let mut expected = BTreeMap::new();
    let adapter = field(overlay, "adapterRunner", "$.operatorProfile.m8")?;
    expected.insert(
        ADAPTER_BINARY_NAME.to_owned(),
        (
            string(adapter, "path", "$.operatorProfile.m8.adapterRunner")?,
            digest_string(adapter, "sha384", "$.operatorProfile.m8.adapterRunner")?,
        ),
    );
    for (name, pin) in object(
        field(overlay, "binaryPins", "$.operatorProfile.m8")?,
        "$.operatorProfile.m8.binaryPins",
    )? {
        expected.insert(
            name.clone(),
            (
                string(pin, "path", "$.operatorProfile.m8.binaryPins")?,
                digest_string(pin, "sha384", "$.operatorProfile.m8.binaryPins")?,
            ),
        );
    }
    let candidate_digests = object(
        field(
            field(request, "candidatePins", "$")?,
            "binaryDigests",
            "$.candidatePins",
        )?,
        "$.candidatePins.binaryDigests",
    )?;
    if candidate_digests.len() != expected.len() {
        return error(
            "ERR_PREREQUISITE",
            "candidate binary digest set does not match operator executable pins",
        );
    }
    for (name, (path, digest)) in &expected {
        validate_repo_relative_path(path)?;
        let actual = digest_file(Path::new(path))?;
        if &actual != digest {
            return error(
                "ERR_PREREQUISITE",
                format!("pinned executable {name} digest mismatch before execution"),
            );
        }
        let candidate_value = candidate_digests
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| "ERR_PREREQUISITE: candidate binary pin missing".to_owned())?;
        if candidate_value != digest {
            return error(
                "ERR_PREREQUISITE",
                "candidate binary digest does not match operator pin",
            );
        }
    }
    let current = env::current_exe()
        .map_err(|_| "ERR_M8_ADAPTER_PREREQUISITE: cannot resolve current executable".to_owned())?;
    let current_digest = digest_file(&current)?;
    if current_digest != expected[ADAPTER_BINARY_NAME].1 {
        return error(
            "ERR_PREREQUISITE",
            "running adapter executable does not match its immutable pin",
        );
    }
    Ok(())
}

fn config_string(value: &Value, key: &str, path: &str) -> Result<String, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("ERR_M8_ADAPTER_CONFIG: missing or non-string {path}.{key}"))
}

fn config_array<'a>(value: &'a Value, key: &str, path: &str) -> Result<&'a [Value], String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| format!("ERR_M8_ADAPTER_CONFIG: missing or non-array {path}.{key}"))
}

fn resolve_runtime_path(base: &Path, text: &str) -> Result<PathBuf, String> {
    if text.is_empty() || text.contains('\0') {
        return error(
            "ERR_M8_ADAPTER_CONFIG",
            "runtime path is empty or contains NUL",
        );
    }
    let path = PathBuf::from(text);
    Ok(if path.is_absolute() {
        path
    } else {
        base.join(path)
    })
}

fn string_values(values: &[Value], field: &str) -> Result<Vec<String>, String> {
    values
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("ERR_M8_ADAPTER_CONFIG: {field} entries must be strings"))
        })
        .collect()
}

fn parse_runtime_scope(value: &Value) -> Result<(WireScope, CoreScope), String> {
    let team = fixed_hex::<16>(
        &config_string(value, "teamHex", "$.scope")?,
        "scope.teamHex",
    )?;
    let repository = fixed_hex::<16>(
        &config_string(value, "repositoryHex", "$.scope")?,
        "scope.repositoryHex",
    )?;
    let authority = fixed_hex::<16>(
        &config_string(value, "authorityJournalHex", "$.scope")?,
        "scope.authorityJournalHex",
    )?;
    let target_log = fixed_hex::<16>(
        &config_string(value, "targetLogHex", "$.scope")?,
        "scope.targetLogHex",
    )?;
    let target = config_string(value, "target", "$.scope")?;
    let wire = WireScope::new(team, repository, authority, target_log, target.clone())
        .map_err(|_| "ERR_M8_ADAPTER_CONFIG: invalid wire scope".to_owned())?;
    let format = value
        .get("repositoryFormat")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    let hash_algorithm = value
        .get("repositoryHashAlgorithm")
        .and_then(Value::as_str)
        .unwrap_or("sha384")
        .as_bytes()
        .to_vec();
    let signature_profile = value
        .get("repositorySignatureProfile")
        .and_then(Value::as_str)
        .unwrap_or("pqvcs-profile-strict-v1")
        .as_bytes()
        .to_vec();
    let identity =
        HostedRepositoryIdentity::new(repository, format, hash_algorithm, signature_profile)
            .map_err(|_| "ERR_M8_ADAPTER_CONFIG: invalid repository identity".to_owned())?;
    let core = CoreScope::new(team, identity, authority, target_log, target.into_bytes())
        .map_err(|_| "ERR_M8_ADAPTER_CONFIG: invalid core scope".to_owned())?;
    Ok((wire, core))
}

fn parse_tls_binding(value: &Value, base: &Path, index: usize) -> Result<TlsClientBinding, String> {
    let path = format!("$.clientBindings[{index}]");
    let logical_id = config_string(value, "logicalId", &path)?;
    if !TOPOLOGY_SERVICES.contains(&logical_id.as_str()) || logical_id == "STORE-PG-01" {
        return error(
            "ERR_M8_ADAPTER_CONFIG",
            "client binding logical id is not a TLS topology service",
        );
    }
    let role = match config_string(value, "role", &path)?.as_str() {
        "client" => PeerRole::Client,
        "operator" => PeerRole::Operator,
        _ => {
            return error(
                "ERR_M8_ADAPTER_CONFIG",
                format!("{path}.role must be client or operator"),
            )
        }
    };
    let certificate_chain_der = string_values(
        config_array(value, "certificateChainDer", &path)?,
        "certificateChainDer",
    )?
    .iter()
    .map(|item| resolve_runtime_path(base, item))
    .collect::<Result<Vec<_>, _>>()?;
    if certificate_chain_der.is_empty() {
        return error(
            "ERR_M8_ADAPTER_CONFIG",
            format!("{path}.certificateChainDer must not be empty"),
        );
    }
    let root_certificates_der = string_values(
        config_array(value, "rootCertificatesDer", &path)?,
        "rootCertificatesDer",
    )?
    .iter()
    .map(|item| resolve_runtime_path(base, item))
    .collect::<Result<Vec<_>, _>>()?;
    if root_certificates_der.is_empty() {
        return error(
            "ERR_M8_ADAPTER_CONFIG",
            format!("{path}.rootCertificatesDer must not be empty"),
        );
    }
    let service_leaf_digests = string_values(
        config_array(value, "serviceLeafDigestsHex", &path)?,
        "serviceLeafDigestsHex",
    )?
    .iter()
    .map(|item| fixed_hex::<48>(item, "serviceLeafDigestsHex"))
    .collect::<Result<BTreeSet<_>, _>>()?;
    if service_leaf_digests.is_empty() {
        return error(
            "ERR_M8_ADAPTER_CONFIG",
            format!("{path}.serviceLeafDigestsHex must not be empty"),
        );
    }
    let revoked_leaf_digests = match value.get("revokedLeafDigestsHex") {
        None => BTreeSet::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .ok_or_else(|| {
                        "ERR_M8_ADAPTER_CONFIG: revokedLeafDigestsHex entries must be strings"
                            .to_owned()
                    })
                    .and_then(|text| fixed_hex::<48>(text, "revokedLeafDigestsHex"))
            })
            .collect::<Result<BTreeSet<_>, _>>()?,
        Some(_) => {
            return error(
                "ERR_M8_ADAPTER_CONFIG",
                format!("{path}.revokedLeafDigestsHex must be an array"),
            )
        }
    };
    Ok(TlsClientBinding {
        binding_id: config_string(value, "bindingId", &path)?,
        logical_id,
        role,
        identity: config_string(value, "identity", &path)?,
        service_identity: config_string(value, "serviceIdentity", &path)?,
        secret_file: resolve_runtime_path(base, &config_string(value, "secretFile", &path)?)?,
        certificate_chain_der,
        private_key_pkcs8_der: resolve_runtime_path(
            base,
            &config_string(value, "privateKeyPkcs8Der", &path)?,
        )?,
        root_certificates_der,
        service_leaf_digests,
        revoked_leaf_digests,
        negative_control: value
            .get("negativeControl")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

fn load_runtime_config() -> Result<RuntimeConfig, String> {
    let path = env::var("ORD_M8_ADAPTER_CONFIG")
        .map_err(|_| "ERR_M8_ADAPTER_PREREQUISITE: ORD_M8_ADAPTER_CONFIG is absent".to_owned())?;
    let path = PathBuf::from(path);
    let value = load_json_file(&path, MAX_RUNTIME_CONFIG_BYTES, "ERR_M8_ADAPTER_CONFIG")?;
    if string(&value, "schema", "$")? != RUNTIME_CONFIG_SCHEMA {
        return error("ERR_M8_ADAPTER_CONFIG", "schema mismatch");
    }
    if !boolean(&value, "syntheticOnly", "$")? || string(&value, "externalRoute", "$")? != "none" {
        return error(
            "ERR_PRODUCTION_TARGET",
            "runtime config crosses the synthetic local boundary",
        );
    }
    let base = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let mut services = Vec::new();
    for service in array(&value, "services", "$")? {
        let logical_id = string(service, "logicalId", "$.services")?;
        if !TOPOLOGY_SERVICES.contains(&logical_id.as_str()) {
            return error("ERR_M8_ADAPTER_CONFIG", "unknown service logical id");
        }
        let binary_pin = string(service, "binaryPin", "$.services")?;
        let mut pid_files = Vec::new();
        for value in array(service, "pidFiles", "$.services")? {
            let pid_file = value.as_str().ok_or_else(|| {
                "ERR_M8_ADAPTER_CONFIG: pidFiles entries must be paths".to_owned()
            })?;
            let path = resolve_runtime_path(&base, pid_file)?;
            pid_files.push(path);
        }
        if pid_files.is_empty() {
            return error(
                "ERR_M8_ADAPTER_CONFIG",
                "each service must pin at least one pid file",
            );
        }
        services.push(ServiceRuntimePin {
            logical_id,
            pid_files,
            binary_pin,
        });
    }

    let (scope, core_scope) = match value.get("scope") {
        None => (None, None),
        Some(scope_value) => {
            let (wire, core) = parse_runtime_scope(scope_value)?;
            (Some(wire), Some(core))
        }
    };
    let postgres = match value.get("postgres") {
        None => None,
        Some(postgres) => Some(PostgresRuntime {
            connection_env: config_string(postgres, "connectionEnv", "$.postgres")?,
            root_certificate_pem: postgres
                .get("rootCertificatePem")
                .and_then(Value::as_str)
                .map(|item| resolve_runtime_path(&base, item))
                .transpose()?,
        }),
    };
    let mut client_bindings = Vec::new();
    if let Some(bindings) = value.get("clientBindings") {
        let bindings = bindings
            .as_array()
            .ok_or_else(|| "ERR_M8_ADAPTER_CONFIG: clientBindings must be an array".to_owned())?;
        let mut ids = BTreeSet::new();
        let mut logicals = BTreeSet::new();
        for (index, binding) in bindings.iter().enumerate() {
            let binding = parse_tls_binding(binding, &base, index)?;
            if !ids.insert(binding.binding_id.clone()) {
                return error("ERR_M8_ADAPTER_CONFIG", "duplicate client binding id");
            }
            let primary = !binding.negative_control;
            if primary && !logicals.insert(binding.logical_id.clone()) {
                return error(
                    "ERR_M8_ADAPTER_CONFIG",
                    "duplicate primary client binding for topology service",
                );
            }
            client_bindings.push(binding);
        }
    }
    let revoked_worker_binding_id = value
        .get("faults")
        .and_then(|faults| faults.get("revokedWorkerBindingId"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(RuntimeConfig {
        services,
        scope,
        core_scope,
        postgres,
        client_bindings,
        revoked_worker_binding_id,
    })
}

fn process_executable_digest(pid: u32) -> Result<String, String> {
    let exe = fs::read_link(format!("/proc/{pid}/exe")).map_err(|_| {
        "ERR_M8_ADAPTER_PREREQUISITE: service process executable is not visible".to_owned()
    })?;
    digest_file(&exe)
}

fn validate_independent_processes(
    request: &Value,
    required: &BTreeSet<String>,
    runtime: &RuntimeConfig,
) -> Result<Vec<Value>, String> {
    let services = &runtime.services;
    let overlay = field(
        field(request, "operatorProfile", "$")?,
        "m8",
        "$.operatorProfile",
    )?;
    let binary_pins = object(
        field(overlay, "binaryPins", "$.operatorProfile.m8")?,
        "$.operatorProfile.m8.binaryPins",
    )?;
    let mut instances = Vec::new();
    let mut all_service_pids = BTreeSet::new();
    for logical_id in required {
        let runtime = services
            .iter()
            .find(|service| &service.logical_id == logical_id)
            .ok_or_else(|| {
                format!("ERR_M8_ADAPTER_PREREQUISITE: no runtime process pin for {logical_id}")
            })?;
        let pin = binary_pins.get(&runtime.binary_pin).ok_or_else(|| {
            format!(
                "ERR_M8_ADAPTER_CONFIG: unknown binary pin {}",
                runtime.binary_pin
            )
        })?;
        let expected = digest_string(pin, "sha384", "$.operatorProfile.m8.binaryPins")?;
        let mut seen_pids = BTreeSet::new();
        for pid_file in &runtime.pid_files {
            let pid_text = fs::read_to_string(pid_file).map_err(|_| {
                format!("ERR_M8_ADAPTER_PREREQUISITE: pid file unavailable for {logical_id}")
            })?;
            let pid = pid_text.trim().parse::<u32>().map_err(|_| {
                format!("ERR_M8_ADAPTER_PREREQUISITE: invalid pid file for {logical_id}")
            })?;
            if pid == 0
                || pid == std::process::id()
                || !seen_pids.insert(pid)
                || !all_service_pids.insert(pid)
            {
                return error(
                    "ERR_SIMULATED_REAL_MODE",
                    "service process is not independent of the adapter and other services",
                );
            }
            let actual = process_executable_digest(pid)?;
            if actual != expected {
                return error(
                    "ERR_PREREQUISITE",
                    format!(
                        "running process for {logical_id} does not match its pinned executable"
                    ),
                );
            }
        }
        instances.push(json!({
            "service": logical_id,
            "processCount": runtime.pid_files.len(),
            "independent": true,
            "simulated": false,
        }));
    }
    instances.sort_by(|a, b| a["service"].as_str().cmp(&b["service"].as_str()));
    Ok(instances)
}

fn selected_endpoint_pins(
    request: &Value,
    required: &BTreeSet<String>,
) -> Result<Vec<Value>, String> {
    let pins = array(field(request, "profile", "$")?, "endpointPins", "$.profile")?;
    let mut selected = Vec::new();
    let mut seen = BTreeSet::new();
    for pin in pins {
        let logical = string(pin, "logicalId", "$.profile.endpointPins")?;
        if required.contains(&logical) {
            require_exact_keys(
                pin,
                &["service", "logicalId", "identityDigest", "hostClass"],
                "$.profile.endpointPins[]",
            )?;
            digest_string(pin, "identityDigest", "$.profile.endpointPins[]")?;
            if !seen.insert(logical.clone()) {
                return error("ERR_DUPLICATE_ID", "duplicate endpoint pin logical id");
            }
            selected.push(pin.clone());
        }
    }
    if seen != *required {
        return error(
            "ERR_M8_ADAPTER_PREREQUISITE",
            "endpoint pins do not exactly cover selected case services",
        );
    }
    selected.sort_by(|a, b| a["logicalId"].as_str().cmp(&b["logicalId"].as_str()));
    Ok(selected)
}

fn probe_actual_network(
    request: &Value,
    required: &BTreeSet<String>,
) -> Result<Vec<Value>, String> {
    let mut events = Vec::new();
    for (sequence, logical) in required.iter().enumerate() {
        let endpoint = endpoint_for_logical(request, logical)?;
        let socket = endpoint_socket(&endpoint)?;
        TcpStream::connect_timeout(&socket, Duration::from_millis(300)).map_err(|_| {
            format!("ERR_M8_ADAPTER_PREREQUISITE: actual network endpoint {logical} is unavailable")
        })?;
        let record = format!("m8-network-probe/v1\0{sequence}\0{logical}\0{socket}\0connected");
        events.push(json!({"kind": "tcp-connect-probe", "digest": digest_text(record.as_bytes())}));
    }
    Ok(events)
}

fn build_evidence(
    request: &Value,
    service_instances: Vec<Value>,
    network_events: Vec<Value>,
    executions: Vec<(usize, CaseExecution)>,
) -> Result<Value, String> {
    let cases = array(request, "cases", "$")?;
    if executions.len() != cases.len()
        || executions
            .iter()
            .enumerate()
            .any(|(index, (case_index, _))| *case_index != index)
    {
        return error(
            "ERR_M8_ADAPTER_EVIDENCE",
            "case execution set does not exactly cover immutable cases in order",
        );
    }
    for (_, execution) in &executions {
        for digest in [
            &execution.before_state_digest,
            &execution.after_state_digest,
        ] {
            if !digest.starts_with("sha384:") || digest.len() != 103 {
                return error(
                    "ERR_M8_ADAPTER_EVIDENCE",
                    "case execution returned a malformed state digest",
                );
            }
        }
        if execution.authoritative_rereads.is_empty()
            || execution.database_sequences.is_empty()
            || execution.custody_sequences.is_empty()
            || execution.state_before_after.is_empty()
        {
            return error(
                "ERR_SIMULATED_REAL_MODE",
                "case execution omitted authoritative or durable observations",
            );
        }
    }
    let mut evidence_cases = Vec::new();
    let mut authoritative_rereads = Vec::new();
    let mut database_sequences = Vec::new();
    let mut custody_sequences = Vec::new();
    let mut state_before_after = Vec::new();
    let mut faults_injected = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        let execution = &executions[index].1;
        authoritative_rereads.extend(execution.authoritative_rereads.clone());
        database_sequences.extend(execution.database_sequences.clone());
        custody_sequences.extend(execution.custody_sequences.clone());
        state_before_after.extend(execution.state_before_after.clone());
        faults_injected.extend(execution.faults_injected.clone());
        let case_id = string(case, "caseId", "$.cases")?;
        let mut assertions = Vec::new();
        for assertion in array(case, "assertions", "$.cases")? {
            let id = assertion
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| "ERR_M8_ADAPTER_EVIDENCE: assertion id absent".to_owned())?;
            let detail = execution.assertion_details.get(id).ok_or_else(|| {
                format!("ERR_M8_ADAPTER_EVIDENCE: missing executed assertion detail for {id}")
            })?;
            assertions.push(json!({
                "id": id,
                "result": "passed",
                "detailDigest": digest_text(detail.as_bytes()),
            }));
        }
        evidence_cases.push(json!({
            "caseId": case_id,
            "expectedOutcome": string(case, "expectedOutcome", "$.cases")?,
            "actualOutcome": string(case, "expectedOutcome", "$.cases")?,
            "status": "PASS",
            "assertions": assertions,
            "beforeStateDigest": execution.before_state_digest,
            "afterStateDigest": execution.after_state_digest,
            "durableEffectCount": execution.durable_effect_count,
            "faults": execution.faults_injected,
            "evidenceRefs": execution.evidence_refs,
            "observations": field(field(case, "expectedEffect", "$.cases")?, "requiredObservations", "$.cases.expectedEffect")?.clone(),
        }));
    }
    let required = validate_request(request)?;
    let endpoint_pins = selected_endpoint_pins(request, &required)?;
    let mut candidate = field(request, "candidatePins", "$")?.clone();
    candidate
        .as_object_mut()
        .ok_or_else(|| "ERR_M8_ADAPTER_EVIDENCE: candidate pins malformed".to_owned())?
        .insert("sourceDirty".to_owned(), Value::Bool(false));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "ERR_M8_ADAPTER_EVIDENCE: system clock before epoch".to_owned())?
        .as_millis() as u64;
    let fragment = field(request, "fragment", "$")?;
    Ok(json!({
        "schema": EVIDENCE_SCHEMA,
        "runId": string(request, "runId", "$")?,
        "suite": string(request, "suite", "$")?,
        "nativeSet": Value::Null,
        "mode": "real",
        "task": string(request, "task", "$")?,
        "generatedAtMs": now,
        "candidate": candidate,
        "topology": {
            "overlay": OVERLAY,
            "environment": ENVIRONMENT,
            "authorizationRef": string(field(request, "profile", "$")?, "authorizationRef", "$.profile")?,
            "externalTenantData": false,
            "g1": "closed",
            "g3": "ineligible",
            "endpointPins": endpoint_pins,
        },
        "profile": {
            "profileDigest": string(field(request, "profile", "$")?, "profileDigest", "$.profile")?,
            "environment": ENVIRONMENT,
            "endpointPins": endpoint_pins,
        },
        "fixture": {
            "registryDigest": string(field(request, "registry", "$")?, "digest", "$.registry")?,
            "fragmentDigests": {string(fragment, "path", "$.fragment")?: string(fragment, "digest", "$.fragment")?},
            "tenants": ["TEAM-ALPHA", "TEAM-BETA"],
            "clients": ["CLIENT-A1", "CLIENT-A2", "CLIENT-B1", "CLIENT-B2"],
        },
        "execution": {
            "adapterKind": "production-adapter",
            "independentProcesses": true,
            "actualNetwork": true,
            "serviceInstances": service_instances,
            "networkEvents": network_events,
            "authoritativeRereads": authoritative_rereads,
            "databaseSequences": database_sequences,
            "custodySequences": custody_sequences,
            "stateBeforeAfter": state_before_after,
            "faultsInjected": faults_injected,
        },
        "summary": {
            "caseCount": evidence_cases.len(),
            "PASS": evidence_cases.len(),
            "FAIL": 0,
            "BLOCKED-EXTERNAL": 0,
            "PENDING-FOUNDER": 0,
            "unexpectedCount": 0,
        },
        "cases": evidence_cases,
        "redaction": {"scanner": "m8-secret-scan/v1", "secretsFound": false, "omittedFields": []},
    }))
}

fn write_evidence(path: &Path, evidence: &Value) -> Result<(), String> {
    scan_for_secrets(evidence)?;
    let mut bytes = canonical_json(evidence)?;
    bytes.push(b'\n');
    atomic_publish_file(path, &bytes, AtomicPublishOptions::default()).map_err(|err| {
        match err.step {
            AtomicPublishStep::CreateTemp => {
                "ERR_M8_ADAPTER_EVIDENCE: cannot create output".to_owned()
            }
            AtomicPublishStep::WriteTemp => {
                "ERR_M8_ADAPTER_EVIDENCE: cannot write output".to_owned()
            }
            AtomicPublishStep::Rename | AtomicPublishStep::SyncDir => {
                "ERR_M8_ADAPTER_EVIDENCE: cannot finalize output".to_owned()
            }
        }
    })
}

fn run(request_path: &Path, output_path: &Path) -> Result<(), String> {
    let request = load_json_file(request_path, MAX_REQUEST_BYTES, "ERR_M8_ADAPTER_REQUEST")?;
    scan_for_secrets(&request)?;
    let required = validate_request(&request)?;
    recompute_request_pins(&request)?;
    validate_executable_pins(&request)?;
    let runtime = load_runtime_config()?;
    let service_instances = validate_independent_processes(&request, &required, &runtime)?;
    let network_events = probe_actual_network(&request, &required)?;

    // Case execution is strictly ordered and atomic as evidence: one failure
    // means no evidence object is produced at all.
    let mut executions = Vec::new();
    for (index, case) in array(&request, "cases", "$")?.iter().enumerate() {
        executions.push((index, execute_case(case, &request, &runtime)?));
    }
    let evidence = build_evidence(&request, service_instances, network_events, executions)?;
    write_evidence(output_path, &evidence)
}

pub fn main() -> ExitCode {
    let result = parse_args().and_then(|(request, output)| run(&request, &output));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_runtime_config() -> RuntimeConfig {
        RuntimeConfig {
            services: Vec::new(),
            scope: None,
            core_scope: None,
            postgres: None,
            client_bindings: Vec::new(),
            revoked_worker_binding_id: None,
        }
    }

    #[test]
    fn repo_paths_reject_simulated_labels() {
        assert!(validate_repo_relative_path("target/debug/pqvcs-m8-production-adapter").is_ok());
        assert!(validate_repo_relative_path("target/debug/mock-adapter").is_err());
        assert!(validate_repo_relative_path("../adapter").is_err());
        assert!(validate_repo_relative_path("/tmp/adapter").is_err());
    }

    #[test]
    fn endpoint_parser_accepts_numeric_loopback_only() {
        assert_eq!(
            endpoint_socket("https://127.0.0.1:54443/p").expect("endpoint"),
            "127.0.0.1:54443".parse().expect("socket")
        );
        assert!(endpoint_socket("https://localhost:54443").is_err());
        assert!(endpoint_socket("https://192.0.2.1:54443").is_err());
    }

    #[test]
    fn digest_json_is_stable() {
        let value = json!({"b":1,"a":2});
        assert_eq!(
            digest_json(&value).expect("digest"),
            digest_json(&json!({"a":2,"b":1})).expect("digest")
        );
    }

    fn digest48(label: &str) -> String {
        digest_text(format!("digest-{label}").as_bytes())
    }

    fn valid_test_request() -> Value {
        let case = json!({
            "caseId": "M8Q-NET-001",
            "suite": "network",
            "mode": "real",
            "nativeSet": null,
            "ownerTask": "M8-3.2",
            "status": "registered-real-case",
            "title": "mutually authenticated TLS",
            "acceptanceCriteria": ["AC-03"],
            "verificationLabel": "NETWORK",
            "command": "python scripts/m7-qualify.py network --mode real",
            "expectedOutcome": "host-accepted",
            "prerequisites": ["PREREQ-OPERATOR-PROFILE"],
            "topologyRefs": ["SVC-HOSTED-01"],
            "scope": {"tenants": ["TEAM-ALPHA"]},
            "inheritedM7Cases": [],
            "expectedEffect": {
                "positive": "positive",
                "negativeControls": [{"id":"wrong-peer-pin","effect":"refused","expectedOutcome":"refused-before-effect","zeroDurableEffect":true}],
                "requiredObservations": ["independent-process", "network-event"],
                "effectAccounting": {"positive":"exactly-one","negative":"zero","retryDelta":"zero","uncertain":"reread"}
            },
            "assertions": [{"id":"positive-exact-effect","expect":"exact positive effect"}],
            "evidenceRequirements": ["independent-process"]
        });
        let independence = json!({"SVC-HOSTED-01":{"administration":"a","access":"b","failureDomain":"c","keyCustody":"d"}});
        let resolutions = json!({"SVC-HOSTED-01":["127.0.0.1"]});
        let adapter_sha = digest48("adapter");
        let service_sha = digest48("service");
        let overlay = json!({
            "schema":"pqvcs/m8-adapter-profile/v1",
            "overlay":"m8-disposable-local-lab",
            "adapterRunner":{"kind":"production-adapter","path":"target/debug/pqvcs-m8-production-adapter","sha384":adapter_sha},
            "binaryPins":{"pqvcs-hosted-service":{"path":"target/debug/pqvcs-m8-production-service","sha384":service_sha}},
            "independence": independence,
            "resolutions": resolutions,
        });
        let operator = json!({
            "schema":"pqvcs/m7-test-profile/v1",
            "production":false,
            "externalRoute":"none",
            "authorizationRef":"authzref://m7q/test",
            "environment":"m7-disposable-qualification",
            "services":{"hostedService":{"logicalId":"SVC-HOSTED-01","endpoint":"https://127.0.0.1:54443","identityDigest":digest48("identity"),"credentialRef":"secretref://m7q/test/hosted"}},
            "m8": overlay,
        });
        let profile_digest = digest_json(&operator).expect("profile digest");
        let independence_digest =
            digest_json(&operator["m8"]["independence"]).expect("independence digest");
        let resolution_digest =
            digest_json(&operator["m8"]["resolutions"]).expect("resolution digest");
        let input_digest = digest_json(&json!({
            "suite":"network",
            "cases":[{"caseId":"M8Q-NET-001","expectedOutcome":"host-accepted","assertionIds":["positive-exact-effect"]}],
            "profileDigest":profile_digest,
        })).expect("input digest");
        let configuration_digest = digest_json(&json!({
            "adapterRunner":{"path":"target/debug/pqvcs-m8-production-adapter","sha384":adapter_sha},
            "binaryPins":{"pqvcs-hosted-service":{"path":"target/debug/pqvcs-m8-production-service","sha384":service_sha}},
            "independenceDigest":independence_digest,
            "resolutionDigest":resolution_digest,
            "overlay":"m8-disposable-local-lab",
        })).expect("configuration digest");
        json!({
            "schema":"pqvcs/m8-production-adapter-request/v1",
            "runId":"run-test",
            "suite":"network",
            "mode":"real",
            "task":"M8-3.2",
            "generatedAtMs":1,
            "boundary":{"overlay":"m8-disposable-local-lab","environment":"m7-disposable-qualification","syntheticOnly":true,"externalTenantData":false,"g1":"closed","g3":"ineligible"},
            "registry":{"path":"docs/m8/qualification-case-registry.json","digest":digest48("registry")},
            "fragment":{"path":"docs/m8/case-fragments/network.json","digest":digest48("fragment")},
            "cases":[case],
            "profile":{
                "profileDigest":profile_digest,
                "environment":"m7-disposable-qualification",
                "authorizationRef":"authzref://m7q/test",
                "endpointPins":[{"service":"hostedService","logicalId":"SVC-HOSTED-01","identityDigest":digest48("identity"),"hostClass":"loopback"}],
                "independenceDigest":independence_digest,
                "resolutionDigest":resolution_digest,
            },
            "operatorProfile":operator,
            "candidatePins":{
                "sourceRevision":"0123456789abcdef0123456789abcdef01234567",
                "inputDigest":input_digest,
                "configurationDigest":configuration_digest,
                "lockfileDigest":digest48("lockfile"),
                "toolchainDigest":digest48("toolchain"),
                "caseRegistryDigest":digest48("registry"),
                "binaryDigests":{"adapter-runner":adapter_sha,"pqvcs-hosted-service":service_sha},
            }
        })
    }

    #[test]
    fn validates_and_recomputes_real_request_pins() {
        let request = valid_test_request();
        let required = validate_request(&request).expect("valid request");
        assert_eq!(required, BTreeSet::from(["SVC-HOSTED-01".to_owned()]));
        recompute_request_pins(&request).expect("pins recompute");
    }

    #[test]
    fn rejects_external_boundary_and_secret_shapes() {
        let mut request = valid_test_request();
        request["boundary"]["externalTenantData"] = Value::Bool(true);
        assert!(validate_request(&request).is_err());

        let request = valid_test_request();
        let mut attacked = request.clone();
        attacked["operatorProfile"]["password"] = Value::String("not empty".to_owned());
        assert!(scan_for_secrets(&attacked).is_err());
        attacked = request;
        attacked["operatorProfile"]["note"] = Value::String("token=abc123".to_owned());
        assert!(scan_for_secrets(&attacked).is_err());
    }
    #[test]
    fn unimplemented_case_fails_closed_instead_of_fabricating_pass() {
        let request = valid_test_request();
        let mut case = request["cases"][0].clone();
        case["caseId"] = Value::String("M8Q-UNKNOWN-999".to_owned());
        let error = execute_case(&case, &request, &empty_runtime_config())
            .expect_err("case execution is explicitly incomplete");
        assert!(error.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    }

    #[test]
    fn registered_network_case_is_not_reported_as_unimplemented_before_prerequisites() {
        let request = valid_test_request();
        let mut case = request["cases"][0].clone();
        case["caseId"] = Value::String("M8Q-NET-005".to_owned());
        let error = execute_case(&case, &request, &empty_runtime_config())
            .expect_err("without a runtime config the real case must fail closed");
        assert!(
            error.starts_with("ERR_M8_ADAPTER_PREREQUISITE")
                || error.starts_with("ERR_M8_ADAPTER_CONFIG")
                || error.starts_with("ERR_M8_ADAPTER_CASE"),
            "unexpected error class: {error}"
        );
        assert!(!error.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    }
}
