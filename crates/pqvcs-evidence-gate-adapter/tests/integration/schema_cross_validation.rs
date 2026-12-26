//! Cross-language validation between `pqvcs-evidence-gate-adapter` canonical
//! Rust JSON fixtures and all seven Draft 2020-12 JSON Schemas under `artifacts/`.

#![forbid(unsafe_code)]

use crate::common;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use pqvcs_evidence_gate_adapter::contract_vector::verify_checkpoint_packet;
use pqvcs_evidence_gate_adapter::final_unresolved_register::verify_final_unresolved_register_packet;
use pqvcs_evidence_gate_adapter::independent_acceptance::verify_independent_acceptance_packet;
use pqvcs_evidence_gate_adapter::m5_handoff::verify_m5_handoff_packet;
use pqvcs_evidence_gate_adapter::public_release::verify_public_release_packet;
use pqvcs_evidence_gate_adapter::verifier_admission::verify_verifier_admission_packet;
use pqvcs_evidence_gate_adapter::{verify_artifact_dir, AdapterError};
use pqvcs_server_qualification::public_release_gate::PublicReleaseError;
use serde_json::{json, Value};

use common::{
    contract_vector_valid_packet, evidence_gate_platform_packet, final_unresolved_valid_packet,
    independent_acceptance_valid_packet, m5_handoff_valid_packet, public_release_closed_packet,
    public_release_pending_packet, verifier_admission_valid_packet, COMMIT, TREE,
};

const CONTRACT_VECTOR_SCHEMA: &str =
    "artifacts/contract-vector-checkpoint/contract-vector-checkpoint.schema.json";
const PLATFORM_ARTIFACT_SCHEMA: &str = "artifacts/evidence-gate/platform-artifact.schema.json";
const FINAL_UNRESOLVED_SCHEMA: &str =
    "artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json";
const INDEPENDENT_ACCEPTANCE_SCHEMA: &str =
    "artifacts/independent-acceptance/independent-acceptance-packet.schema.json";
const M5_HANDOFF_SCHEMA: &str = "artifacts/m5-handoff/m5-handoff-packet.schema.json";
const PUBLIC_RELEASE_SCHEMA: &str =
    "artifacts/public-release-gate/public-release-packet.schema.json";
const VERIFIER_ADMISSION_SCHEMA: &str =
    "artifacts/verifier-admission-checkpoint/verifier-admission-packet.schema.json";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn find_python3() -> &'static str {
    static PYTHON3: OnceLock<String> = OnceLock::new();
    PYTHON3
        .get_or_init(|| {
            for candidate in ["python3", "python"] {
                if let Ok(output) = Command::new(candidate).arg("--version").output()
                    && output.status.success()
                {
                    let version = format!(
                        "{}{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    );
                    if version.starts_with("Python 3.") {
                        return candidate.to_owned();
                    }
                }
            }
            panic!("Python 3 interpreter not found on PATH for offline schema cross-validation");
        })
        .as_str()
}

fn unique_temp_path(label: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "pqvcs-schema-xval-{label}-{}-{seq}.json",
        std::process::id()
    ))
}

struct BatchValidationResult {
    ok: bool,
    errors: Vec<String>,
}

fn run_schema_validator_batch(requests: &[(&str, &Value)]) -> Vec<BatchValidationResult> {
    let root = repo_root();
    let validator = root.join("scripts/validate_artifact_schemas.py");
    let python = find_python3();

    let mut stdin_payload = String::new();
    for (schema_rel, instance) in requests {
        let schema = root.join(schema_rel);
        let line = serde_json::to_string(&json!({
            "schema": schema.to_string_lossy(),
            "instance": instance,
        }))
        .expect("failed to serialize schema batch request");
        stdin_payload.push_str(&line);
        stdin_payload.push('\n');
    }

    let mut child = Command::new(python)
        .arg("-S")
        .arg(&validator)
        .arg("--batch")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to invoke scripts/validate_artifact_schemas.py --batch");

    let stdin = child.stdin.take().expect("batch stdin pipe");
    let output = std::thread::scope(|s| {
        let writer = s.spawn(move || {
            let mut stdin = stdin;
            stdin
                .write_all(stdin_payload.as_bytes())
                .expect("failed to write batch requests to validator stdin");
        });
        let output = child
            .wait_with_output()
            .expect("failed to wait for scripts/validate_artifact_schemas.py --batch");
        writer.join().expect("stdin writer thread panicked");
        output
    });

    assert!(
        output.status.success(),
        "scripts/validate_artifact_schemas.py --batch failed ({}):\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let results: Vec<BatchValidationResult> = stdout
        .lines()
        .map(|line| {
            let parsed: Value = serde_json::from_str(line).unwrap_or_else(|e| {
                panic!("invalid JSON line from batch validator: {e}: {line:?}")
            });
            let ok = parsed["ok"]
                .as_bool()
                .unwrap_or_else(|| panic!("missing boolean 'ok' in batch result: {parsed}"));
            let errors = parsed["errors"]
                .as_array()
                .unwrap_or_else(|| panic!("missing array 'errors' in batch result: {parsed}"))
                .iter()
                .map(|v| {
                    v.as_str()
                        .unwrap_or_else(|| {
                            panic!("non-string error entry in batch result: {parsed}")
                        })
                        .to_owned()
                })
                .collect();
            BatchValidationResult { ok, errors }
        })
        .collect();

    assert_eq!(
        results.len(),
        requests.len(),
        "batch validator returned {} results for {} requests",
        results.len(),
        requests.len()
    );
    results
}

fn verify_evidence_gate_single(path: &Path) -> Result<(), AdapterError> {
    static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);
    let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("pqvcs-schema-xval-eg-{}-{seq}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let linux_bytes = fs::read(path).unwrap();
    fs::write(dir.join("linux.json"), linux_bytes).unwrap();
    fs::write(
        dir.join("windows.json"),
        serde_json::to_vec_pretty(&evidence_gate_platform_packet("windows")).unwrap(),
    )
    .unwrap();
    let result = verify_artifact_dir(&dir, COMMIT, TREE).map(|_| ());
    let _ = fs::remove_file(dir.join("linux.json"));
    let _ = fs::remove_file(dir.join("windows.json"));
    let _ = fs::remove_dir(&dir);
    result
}

#[test]
fn all_seven_rust_verified_fixtures_validate_against_artifact_schemas() {
    let mut batch_checks: Vec<(String, &str, Value)> = Vec::with_capacity(9);

    // 1. evidence-gate/platform-artifact (both linux and windows)
    for platform in ["linux", "windows"] {
        let pkt = evidence_gate_platform_packet(platform);
        let path = unique_temp_path(&format!("platform-{platform}"));
        fs::write(&path, serde_json::to_vec_pretty(&pkt).unwrap()).unwrap();
        if platform == "linux" {
            verify_evidence_gate_single(&path).expect("Rust adapter accepts evidence-gate fixture");
        }
        let _ = fs::remove_file(&path);
        batch_checks.push((
            format!("platform-{platform}"),
            PLATFORM_ARTIFACT_SCHEMA,
            pkt,
        ));
    }

    // 2. contract-vector-checkpoint
    let cv_pkt = contract_vector_valid_packet();
    let p_cv = unique_temp_path("contract-vector");
    fs::write(&p_cv, serde_json::to_vec_pretty(&cv_pkt).unwrap()).unwrap();
    verify_checkpoint_packet(&p_cv, COMMIT, TREE)
        .expect("Rust adapter accepts contract-vector fixture");
    let _ = fs::remove_file(&p_cv);
    batch_checks.push(("contract-vector".to_owned(), CONTRACT_VECTOR_SCHEMA, cv_pkt));

    // 3. final-unresolved-items-register
    let fur_pkt = final_unresolved_valid_packet();
    let p_fur = unique_temp_path("final-unresolved");
    fs::write(&p_fur, serde_json::to_vec_pretty(&fur_pkt).unwrap()).unwrap();
    verify_final_unresolved_register_packet(&p_fur, COMMIT, TREE)
        .expect("Rust adapter accepts final-unresolved-register fixture");
    let _ = fs::remove_file(&p_fur);
    batch_checks.push((
        "final-unresolved".to_owned(),
        FINAL_UNRESOLVED_SCHEMA,
        fur_pkt,
    ));

    // 4. independent-acceptance
    let ia_pkt = independent_acceptance_valid_packet();
    let p_ia = unique_temp_path("independent-acceptance");
    fs::write(&p_ia, serde_json::to_vec_pretty(&ia_pkt).unwrap()).unwrap();
    verify_independent_acceptance_packet(&p_ia, COMMIT, TREE)
        .expect("Rust adapter accepts independent-acceptance fixture");
    let _ = fs::remove_file(&p_ia);
    batch_checks.push((
        "independent-acceptance".to_owned(),
        INDEPENDENT_ACCEPTANCE_SCHEMA,
        ia_pkt,
    ));

    // 5. m5-handoff
    let m5_pkt = m5_handoff_valid_packet();
    let p_m5 = unique_temp_path("m5-handoff");
    fs::write(&p_m5, serde_json::to_vec_pretty(&m5_pkt).unwrap()).unwrap();
    verify_m5_handoff_packet(&p_m5, COMMIT, TREE).expect("Rust adapter accepts m5-handoff fixture");
    let _ = fs::remove_file(&p_m5);
    batch_checks.push(("m5-handoff".to_owned(), M5_HANDOFF_SCHEMA, m5_pkt));

    // 6. public-release-gate (both closed and pending variants)
    let pr_closed_pkt = public_release_closed_packet();
    let p_pr_closed = unique_temp_path("public-release-closed");
    fs::write(
        &p_pr_closed,
        serde_json::to_vec_pretty(&pr_closed_pkt).unwrap(),
    )
    .unwrap();
    verify_public_release_packet(&p_pr_closed, COMMIT, TREE)
        .expect("Rust adapter accepts public-release closed fixture");
    let _ = fs::remove_file(&p_pr_closed);
    batch_checks.push((
        "public-release-closed".to_owned(),
        PUBLIC_RELEASE_SCHEMA,
        pr_closed_pkt,
    ));

    let pr_pending_pkt = public_release_pending_packet();
    let p_pr_pending = unique_temp_path("public-release-pending");
    fs::write(
        &p_pr_pending,
        serde_json::to_vec_pretty(&pr_pending_pkt).unwrap(),
    )
    .unwrap();
    let pending_err = verify_public_release_packet(&p_pr_pending, COMMIT, TREE).unwrap_err();
    assert!(
        matches!(
            pending_err,
            AdapterError::PublicReleaseGate(PublicReleaseError::Incomplete(ref report))
                if report.is_only_external_pending()
        ),
        "expected external-pending public-release report, got {pending_err:?}"
    );
    let _ = fs::remove_file(&p_pr_pending);
    batch_checks.push((
        "public-release-pending".to_owned(),
        PUBLIC_RELEASE_SCHEMA,
        pr_pending_pkt,
    ));

    // 7. verifier-admission-checkpoint
    let va_pkt = verifier_admission_valid_packet();
    let p_va = unique_temp_path("verifier-admission");
    fs::write(&p_va, serde_json::to_vec_pretty(&va_pkt).unwrap()).unwrap();
    verify_verifier_admission_packet(&p_va, COMMIT, TREE)
        .expect("Rust adapter accepts verifier-admission fixture");
    let _ = fs::remove_file(&p_va);
    batch_checks.push((
        "verifier-admission".to_owned(),
        VERIFIER_ADMISSION_SCHEMA,
        va_pkt,
    ));

    let requests: Vec<(&str, &Value)> = batch_checks
        .iter()
        .map(|(_, schema_rel, payload)| (*schema_rel, payload))
        .collect();
    let results = run_schema_validator_batch(&requests);
    for ((label, schema_rel, _), result) in batch_checks.iter().zip(results) {
        assert!(
            result.ok,
            "schema {schema_rel} rejected Rust-verified payload {label}:\n{}",
            result.errors.join("\n")
        );
    }
}

type PacketBuilder = fn() -> Value;
type PacketVerifier = fn(&Path) -> Result<(), AdapterError>;
type PacketMutator = fn(&mut Value);

#[test]
fn all_seven_schemas_and_rust_adapters_reject_required_field_and_enum_drift() {
    let cases: [(&str, &str, PacketBuilder, PacketVerifier, PacketMutator); 7] = [
        (
            "contract-vector",
            CONTRACT_VECTOR_SCHEMA,
            contract_vector_valid_packet,
            |p| verify_checkpoint_packet(p, COMMIT, TREE).map(|_| ()),
            |v| v["split_review"]["decision"] = json!("rubber-stamped"),
        ),
        (
            "evidence-gate",
            PLATFORM_ARTIFACT_SCHEMA,
            || evidence_gate_platform_packet("linux"),
            verify_evidence_gate_single,
            |v| v["platform"] = json!("macos"),
        ),
        (
            "final-unresolved",
            FINAL_UNRESOLVED_SCHEMA,
            final_unresolved_valid_packet,
            |p| verify_final_unresolved_register_packet(p, COMMIT, TREE).map(|_| ()),
            |v| v["register"]["items"][0]["status"] = json!("closed"),
        ),
        (
            "independent-acceptance",
            INDEPENDENT_ACCEPTANCE_SCHEMA,
            independent_acceptance_valid_packet,
            |p| verify_independent_acceptance_packet(p, COMMIT, TREE).map(|_| ()),
            |v| v["release_abstention"]["distribution"] = json!("public"),
        ),
        (
            "m5-handoff",
            M5_HANDOFF_SCHEMA,
            m5_handoff_valid_packet,
            |p| verify_m5_handoff_packet(p, COMMIT, TREE).map(|_| ()),
            |v| v["experiment1_rows"][0]["algorithm"] = json!("rsa-2048"),
        ),
        (
            "public-release",
            PUBLIC_RELEASE_SCHEMA,
            public_release_closed_packet,
            |p| verify_public_release_packet(p, COMMIT, TREE).map(|_| ()),
            |v| v["signoffs"][0]["kind"] = json!("self-approval"),
        ),
        (
            "verifier-admission",
            VERIFIER_ADMISSION_SCHEMA,
            verifier_admission_valid_packet,
            |p| verify_verifier_admission_packet(p, COMMIT, TREE).map(|_| ()),
            |v| v["cases"][0]["positive"]["platform"] = json!("solaris"),
        ),
    ];

    let mut batch_checks: Vec<(String, &str, Value, &str)> = Vec::with_capacity(cases.len() * 2);

    for (name, schema_rel, build, verify, mutate_enum) in cases {
        // Required field drift: remove `freeze`.
        let mut missing_freeze = build();
        missing_freeze.as_object_mut().unwrap().remove("freeze");
        let missing_path = unique_temp_path(&format!("{name}-missing-freeze"));
        fs::write(
            &missing_path,
            serde_json::to_vec_pretty(&missing_freeze).unwrap(),
        )
        .unwrap();
        let rust_err = verify(&missing_path).unwrap_err();
        assert!(
            matches!(rust_err, AdapterError::Shape(_)),
            "{name}: missing freeze must fail as AdapterError::Shape, got {rust_err:?}"
        );
        let _ = fs::remove_file(&missing_path);
        batch_checks.push((
            format!("{name}-missing-freeze"),
            schema_rel,
            missing_freeze,
            "missing required property 'freeze'",
        ));

        // Enum/const drift.
        let mut drifted = build();
        mutate_enum(&mut drifted);
        let drift_path = unique_temp_path(&format!("{name}-enum-drift"));
        fs::write(&drift_path, serde_json::to_vec_pretty(&drifted).unwrap()).unwrap();
        assert!(
            verify(&drift_path).is_err(),
            "{name}: Rust adapter must reject enum/const drift"
        );
        let _ = fs::remove_file(&drift_path);
        batch_checks.push((
            format!("{name}-enum-drift"),
            schema_rel,
            drifted,
            "validation error:",
        ));
    }

    let requests: Vec<(&str, &Value)> = batch_checks
        .iter()
        .map(|(_, schema_rel, payload, _)| (*schema_rel, payload))
        .collect();
    let results = run_schema_validator_batch(&requests);
    for ((label, schema_rel, _, expected_substring), result) in batch_checks.iter().zip(results) {
        assert!(
            !result.ok,
            "schema {schema_rel} unexpectedly accepted mutated payload {label}"
        );
        let errors_joined = result.errors.join("\n");
        assert!(
            errors_joined.contains(expected_substring),
            "schema {schema_rel} errors for {label} did not contain {expected_substring:?}:\n{errors_joined}"
        );
    }
}
