//! M6-4.2 internal/synthetic pilot walkthrough and redacted G2 evidence.
//!
//! The pilot uses a real `ord agent` run in a disposable colocated Git
//! repository: one in-scope agent change is accepted, then the same run's
//! positive warrant is reused for an out-of-scope change and refused before
//! mutation. The accepted proof is composed through the synthetic hosted
//! policy, witness, archive, review, cancellation and export reducers, after
//! which the export is verified by real `ord proof verify` subprocesses in a
//! read-only directory with network access removed where the platform supports
//! it. The test writes a redacted diagnostic JSON bundle under `target/`; it is
//! not canonical proof input and contains no keys or tenant data.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Instant;

use pqvcs_server_hosted::hosted_archive::{
    decode_export_package, preview_proof_set, ArchiveObjectInput, ArchiveObjectKind,
    HostedArchiveService, ProofSetInput,
};
use pqvcs_server_hosted::hosted_review::{
    FailureProjection, HostedReviewError, IngestOutcome, ProofIngest, QueueFilter, QueueOutcome,
    RefusalReportSubmission, SharedExceptionQueue,
};
use pqvcs_server_hosted::hosted_scope::{HostOutcome, HostedCaller};
use pqvcs_server_proofs::change_proof::{sha384, RecordKind};
use pqvcs_server_sim::SimArchiveStore;
use pqvcs_server_sim_test_support::{
    encoding::hex,
    hosted::{python_executable, run_git},
    m6_signed_proof::{load_repo_signer_keys, trust_anchors_from_signer_keys},
    test_keys::{load_key_pair, TEST_ONLY_DEFAULT_PUBLISHER_KEY},
};
use pqvcs_wire::hosted_enrollment::{LocalEnrollmentPin, SyncHealth};
use serde_json::{json, Value};

use super::m6_export::{
    archive_objects_for_proof, inventory_mismatches, make_read_only, materialize_export,
    ord_binary, snapshot, verify_in_isolated, ProducedProof, TestDir,
};
use super::m6_journey::{
    activate, enroll_alpha_beta, preview, prompt_count, proof_bytes_field, request, review_policy,
    scope_from_proof, service_projection, signed_policy_release, ADMIN_A, CLIENT_A1, CLIENT_A2,
    CLIENT_B1, SVC_ARCHIVE_INTAKE_MS, SVC_CANCEL_MS, SVC_REVIEW_MS,
};
use super::m6_witness::positive_receipt_for_journey;
use crate::m6_cache::{
    alter_first_object_root_file, copy_tree, load_or_produce_pilot_production_in, m6_cache_dir,
    ord_binary_sha384_hex, remove_first_object_root_file, warrant_eval_time, PilotProduction,
};

const ALLOWED_PATH: &str = "demo/allowed.txt";
const OUT_OF_SCOPE_PATH: &str = "demo/out-of-scope.txt";

const AGENT_HELPER: &str = r#"import json
import os
import subprocess
import sys
from pathlib import Path


def write_change(root, relative, text):
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8", newline="\n")


def write_capture(path, proc):
    payload = proc.stdout if proc.stdout.strip() else proc.stderr
    Path(path).write_bytes(payload)


def main():
    ord_bin = sys.argv[1]
    positive_capture = sys.argv[2]
    negative_capture = sys.argv[3]
    root = Path.cwd()

    write_change(root, "demo/allowed.txt", "accepted Ordinality M6 pilot change\n")
    issued_warrant = Path(positive_capture).parent / "issued-positive.acw"
    human_env = dict(os.environ)
    run_id = human_env.pop("ORD_AGENT_RUN")
    human_env.pop("ORD_AGENT_KEY", None)
    issue = subprocess.run(
        [ord_bin, "proof", "warrant", "--run", run_id, "--output", str(issued_warrant)],
        cwd=root,
        env=human_env,
        capture_output=True,
    )
    if issue.returncode != 0:
        write_capture(positive_capture, issue)
        sys.stdout.buffer.write(issue.stdout)
        sys.stderr.buffer.write(issue.stderr)
        return issue.returncode

    positive = subprocess.run(
        [ord_bin, "proof", "create", "--json", "--warrant", str(issued_warrant)],
        cwd=root,
        capture_output=True,
    )
    write_capture(positive_capture, positive)
    sys.stdout.buffer.write(positive.stdout)
    sys.stderr.buffer.write(positive.stderr)
    if positive.returncode != 0:
        return positive.returncode
    try:
        positive_json = json.loads(positive.stdout.decode("utf-8"))
        warrant = positive_json["data"]["warrant_path"]
    except (json.JSONDecodeError, UnicodeDecodeError, KeyError, TypeError):
        return 70

    write_change(root, "demo/out-of-scope.txt", "refused Ordinality M6 pilot change\n")
    negative = subprocess.run(
        [ord_bin, "proof", "create", "--json", "--warrant", warrant],
        cwd=root,
        capture_output=True,
    )
    try:
        (root / "demo/out-of-scope.txt").unlink()
    except FileNotFoundError:
        pass
    write_capture(negative_capture, negative)
    sys.stdout.buffer.write(negative.stdout)
    sys.stderr.buffer.write(negative.stderr)
    return negative.returncode


if __name__ == "__main__":
    raise SystemExit(main())
"#;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn ord_in(work: &Path, keys: &Path, sign_keys: &Path, args: &[&str]) -> Output {
    pqvcs_server_sim_test_support::hosted::ord_in(&ord_binary(), work, keys, sign_keys, args)
}

fn json_field<'a>(value: &'a Value, field: &str) -> &'a Value {
    value
        .get(field)
        .unwrap_or_else(|| panic!("missing JSON field {field}"))
}

fn negative_replay_variant(
    source: &Path,
    name: &str,
    mutate: fn(&Path),
    object_root: bool,
) -> Value {
    let variant = TestDir::new(name);
    copy_tree(source, variant.path());
    mutate(variant.path());
    make_read_only(variant.path());
    let before = snapshot(variant.path());
    let signers = variant.path().join("signers");
    let (output, isolation, command) = verify_in_isolated(variant.path(), object_root, &signers);
    assert_ne!(
        output.status.code(),
        Some(0),
        "{name} unexpectedly verified: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        snapshot(variant.path()),
        before,
        "{name} negative verification wrote bytes"
    );
    json!({
        "exit_code": output.status.code(),
        "stdout_sha384": hex(&sha384(&output.stdout)),
        "stderr_sha384": hex(&sha384(&output.stderr)),
        "network_isolation": isolation,
        "zero_writes": true,
        "command": command,
    })
}

fn json_string(value: &Value, field: &str) -> String {
    json_field(value, field)
        .as_str()
        .unwrap_or_else(|| panic!("JSON field {field} is not a string"))
        .to_owned()
}

fn first_string(value: &Value, field: &str) -> String {
    json_field(value, field)
        .as_array()
        .and_then(|items| items.first())
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("JSON field {field} is not a non-empty string array"))
        .to_owned()
}

fn produce_agent_pilot_proof() -> PilotProduction {
    let ord_digest = ord_binary_sha384_hex();
    let helper_digest = hex(&sha384(AGENT_HELPER.as_bytes()));
    load_or_produce_pilot_production_in(&m6_cache_dir(), &ord_digest, &helper_digest, || {
        let dir = TestDir::new("pilot-producer");
        let repo = dir.path().join("repo");
        let keys = dir.path().join("device-keys");
        let sign_keys = dir.path().join("sign-keys");
        for path in [&repo, &keys, &sign_keys] {
            fs::create_dir_all(path).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&keys, &sign_keys] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
            }
        }

        run_git(&repo, &["init", "--quiet", "--template=", "-b", "main"]);
        run_git(&repo, &["config", "user.name", "Ordinality M6 Pilot"]);
        run_git(&repo, &["config", "user.email", "m6-pilot@ord.invalid"]);
        let init = ord_in(&repo, &keys, &sign_keys, &["init", "--git"]);
        assert!(
            init.status.success(),
            "ord init --git failed: {}{}",
            String::from_utf8_lossy(&init.stdout),
            String::from_utf8_lossy(&init.stderr)
        );

        let helper = dir.path().join("agent_action.py");
        let positive_capture = dir.path().join("positive-proof-create.json");
        let negative_capture = dir.path().join("negative-proof-create.json");
        fs::write(&helper, AGENT_HELPER).unwrap();
        let python = python_executable();
        let mut agent_command = Command::new(ord_binary());
        agent_command
            .args(["agent", "--name", "m6-pilot", "--"])
            .arg(&python)
            .arg(&helper)
            .arg(ord_binary())
            .arg(&positive_capture)
            .arg(&negative_capture)
            .current_dir(&repo)
            .env("PQVCS_KEY_DIR", &keys)
            .env("PQVCS_SIGN_KEY_DIR", &sign_keys)
            .env_remove("ORD_AGENT_RUN")
            .env_remove("ORD_AGENT_KEY");
        let agent = agent_command.output().expect("run pilot agent");
        let agent_wrapper_exit_code = agent.status.code().unwrap_or(1);
        assert_eq!(
            agent_wrapper_exit_code,
            1,
            "the same-run out-of-scope proof create must be refused: {}{}",
            String::from_utf8_lossy(&agent.stdout),
            String::from_utf8_lossy(&agent.stderr)
        );

        let create_stdout = fs::read(&positive_capture).expect("positive create capture");
        let refusal_bytes = fs::read(&negative_capture).expect("negative refusal capture");
        let positive_create: Value =
            serde_json::from_slice(&create_stdout).expect("positive create JSON");
        assert_eq!(
            positive_create.get("schema").and_then(Value::as_str),
            Some("ordinality.cli.v1")
        );
        assert_eq!(
            positive_create.get("ok").and_then(Value::as_bool),
            Some(true)
        );
        let positive_data = positive_create.get("data").expect("positive create data");
        assert_eq!(
            positive_data.get("accepted").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            positive_data.get("code").and_then(Value::as_str),
            Some("OK")
        );
        assert!(positive_data
            .get("warrant_path")
            .and_then(Value::as_str)
            .is_some_and(|path| path.starts_with(".ord/proofs/warrants/")));

        let refusal: Value = serde_json::from_slice(&refusal_bytes).expect("refusal JSON");
        assert_eq!(
            refusal.get("schema").and_then(Value::as_str),
            Some("ordinality.cli.v1")
        );
        assert_eq!(refusal.get("ok").and_then(Value::as_bool), Some(false));
        let refusal_error = refusal.get("error").expect("refusal error");
        assert_eq!(
            refusal_error.get("kind").and_then(Value::as_str),
            Some("proof_refused")
        );
        assert_eq!(
            refusal_error.get("accepted").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            refusal_error.get("code").and_then(Value::as_str),
            Some("ERR_ACW_SCOPE")
        );
        assert_eq!(
            refusal_error.get("field").and_then(Value::as_str),
            Some("warrant.paths")
        );
        assert_eq!(
            refusal_error.get("path").and_then(Value::as_str),
            Some(OUT_OF_SCOPE_PATH)
        );
        assert!(refusal_error.get("proof_path").is_none());
        assert!(refusal_error.get("proof_digest").is_none());

        let proof_relative = json_string(positive_data, "proof_path");
        let proof_path = repo.join(&proof_relative);
        let proof_bytes = fs::read(&proof_path).expect("read positive proof");
        let verify_dir = dir.path().join("verify-fresh");
        fs::create_dir_all(&verify_dir).unwrap();
        let proof_input = proof_path.to_string_lossy().into_owned();
        let signers_input = repo.join(".ord/signers").to_string_lossy().into_owned();
        let eval_time = warrant_eval_time(&proof_bytes).unwrap_or_else(|| "0".to_owned());
        let original_verify = ord_in(
            &verify_dir,
            &keys,
            &sign_keys,
            &[
                "proof",
                "verify",
                &proof_input,
                "--trust-anchors",
                &signers_input,
                "--evaluation-time",
                &eval_time,
                "--json",
            ],
        );
        assert!(
            original_verify.status.success(),
            "original ord proof verify failed: {}{}",
            String::from_utf8_lossy(&original_verify.stdout),
            String::from_utf8_lossy(&original_verify.stderr)
        );
        let verify_exit_code = original_verify.status.code().unwrap_or(1);
        let objects = archive_objects_for_proof(&repo, &proof_bytes);
        let signer_keys = load_repo_signer_keys(&repo);
        let trust_anchors =
            trust_anchors_from_signer_keys(&signer_keys, true).expect("trust anchors");
        let signer_files = super::m6_export::collect_signer_files(&repo);

        let mut stderr_bytes = init.stderr;
        stderr_bytes.extend_from_slice(&agent.stderr);
        stderr_bytes.extend_from_slice(&original_verify.stderr);
        (
            PilotProduction {
                produced: ProducedProof {
                    proof_bytes,
                    objects,
                    trust_anchors,
                    signer_files,
                    original_verify_stdout: original_verify.stdout,
                    create_stdout,
                    stderr_bytes,
                    ord_invocations: 5,
                },
                positive_create,
                refusal,
                refusal_bytes,
                agent_wrapper_exit_code,
                negative_exit_code: agent_wrapper_exit_code,
                verify_exit_code,
            },
            signer_keys,
        )
    })
}

struct IsolatedVerification {
    output: Output,
    isolation: String,
    command: String,
}

fn disconnected_verify_in(
    directory: &Path,
    object_root: bool,
    signers: &Path,
) -> IsolatedVerification {
    let (output, isolation, command) = verify_in_isolated(directory, object_root, signers);
    IsolatedVerification {
        output,
        isolation,
        command,
    }
}

fn write_evidence(evidence: &Value) -> PathBuf {
    let path = workspace_root().join("target/m6-pilot-evidence.json");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(
        &path,
        serde_json::to_vec_pretty(evidence).expect("evidence JSON"),
    )
    .expect("write pilot evidence");
    path
}

#[test]
fn m6_pilot_internal_synthetic_walkthrough_records_g2_evidence() {
    let pilot = produce_agent_pilot_proof();
    assert_eq!(prompt_count(&pilot.produced.stderr_bytes), 0);

    let alpha = scope_from_proof(&pilot.produced.proof_bytes, 1);
    let mut beta = alpha.clone();
    beta.team_id = [2; 16];
    let publisher_key = load_key_pair(TEST_ONLY_DEFAULT_PUBLISHER_KEY);
    let trusted_publisher = *publisher_key.key_id().as_bytes();
    let mut scopes = enroll_alpha_beta(&alpha, &beta, trusted_publisher);
    let alpha_admin = HostedCaller::enrolled(alpha.team_id, ADMIN_A);
    let alpha_a1 = HostedCaller::enrolled(alpha.team_id, CLIENT_A1);
    let alpha_a2 = HostedCaller::enrolled(alpha.team_id, CLIENT_A2);
    let beta_b1 = HostedCaller::enrolled(beta.team_id, CLIENT_B1);

    let release = signed_policy_release(&alpha, &pilot.produced.proof_bytes, &publisher_key);
    let published = scopes
        .publish_policy(
            alpha_a1,
            &alpha,
            &request("pilot-publish-policy"),
            release.clone(),
        )
        .expect("policy publication evaluates");
    assert!(matches!(published, HostOutcome::Accepted(_)));
    for caller in [alpha_a1, alpha_a2] {
        match scopes.read_policy(caller, &alpha) {
            HostOutcome::Accepted(fetched) => assert_eq!(fetched.bytes, release.bytes),
            other => panic!("alpha policy sync failed: {}", other.token()),
        }
    }
    assert!(matches!(
        scopes.read_policy(beta_b1, &alpha),
        HostOutcome::DenyScope
    ));

    let alpha_preview = preview(&alpha, trusted_publisher);
    let preview_digest = alpha_preview.digest().expect("preview digest");
    let mut local_a1 = LocalEnrollmentPin::approve(alpha_preview.clone(), preview_digest)
        .expect("local alpha1 enrollment");
    let mut local_a2 = LocalEnrollmentPin::approve(alpha_preview, preview_digest)
        .expect("local alpha2 enrollment");
    for local in [&mut local_a1, &mut local_a2] {
        activate(local, &release, trusted_publisher);
        local.record_sync_health(SyncHealth::Synced);
    }
    assert_eq!(local_a1.active_policy, local_a2.active_policy);

    let witness_control = scopes
        .submit_witness_request(
            alpha_a1,
            &alpha,
            &request("pilot-witness-control"),
            b"pilot-witness-request",
        )
        .expect("witness control evaluates");
    assert!(matches!(witness_control, HostOutcome::Accepted(_)));
    let (witness_request, witness_report, witness_receipt, witness_receipt_bytes) =
        positive_receipt_for_journey();
    assert_eq!(
        witness_request.publication.tree_size,
        witness_report.tree_size
    );
    assert_eq!(witness_receipt.operators.len(), 3);

    let mut archive_objects = pilot.produced.objects.clone();
    archive_objects.push(ArchiveObjectInput {
        name: "evidence/hosted-witness-receipt.bin".to_owned(),
        kind: ArchiveObjectKind::WitnessEvidence,
        class: pqvcs_wire::hosted_enrollment::EvidenceClass::WitnessEvidence,
        object_id: sha384(&witness_receipt_bytes),
        bytes: witness_receipt_bytes.clone(),
        in_declared_closure: false,
    });
    archive_objects.sort_by(|left, right| left.name.cmp(&right.name));
    let proof_input = ProofSetInput {
        scope: alpha.clone(),
        target: alpha.target.clone(),
        proof_name: "change.ocp".to_owned(),
        proof_bytes: pilot.produced.proof_bytes.clone(),
        objects: archive_objects,
        evaluation_time_ms: None,
        object_roots: vec!["objects".to_owned()],
    };
    let disclosure = preview_proof_set(&proof_input).expect("archive disclosure");
    assert!(disclosure
        .items
        .iter()
        .any(|item| item.name == "evidence/hosted-witness-receipt.bin"));

    let mut archive = HostedArchiveService::new();
    let mut archive_store = SimArchiveStore::new();
    scopes
        .set_proof_trust_anchors(&alpha, pilot.produced.trust_anchors.clone())
        .expect("register pilot proof trust anchors");
    let warrant_not_before = pqvcs_server_proofs::change_proof::decode(&pilot.produced.proof_bytes)
        .expect("pilot proof decodes")
        .record(RecordKind::Warrant)
        .and_then(|record| record.uint(19))
        .expect("pilot warrant notBefore");
    let pilot_intake_ms = warrant_not_before.max(SVC_ARCHIVE_INTAKE_MS);
    let pilot_review_ms = pilot_intake_ms.max(SVC_REVIEW_MS);
    let pilot_cancel_ms = pilot_intake_ms + (SVC_CANCEL_MS - SVC_ARCHIVE_INTAKE_MS);
    let retained = archive
        .retain_proof_set(
            alpha_a1,
            &request("pilot-retain-proof"),
            &proof_input,
            pilot_intake_ms,
            &scopes,
            &mut archive_store,
        )
        .expect("archive retention evaluates");
    let HostOutcome::Accepted(archive_receipt) = retained else {
        panic!("archive retention must be accepted: {retained:?}");
    };

    let mut queue = SharedExceptionQueue::new();
    queue
        .set_trust_anchors(alpha.clone(), pilot.produced.trust_anchors.clone())
        .expect("register pilot queue trust anchors");
    let proof_ingest = ProofIngest::new(
        b"pilot-proof-delivery".to_vec(),
        pilot.produced.proof_bytes.clone(),
        service_projection(),
        pilot_review_ms,
    )
    .expect("proof ingest input");
    let accepted_subject = match queue
        .ingest_proof(&alpha, &proof_ingest)
        .expect("accepted proof ingests")
    {
        IngestOutcome::NewSubject { subject_id, .. } => subject_id,
        IngestOutcome::Duplicate { .. } => panic!("first proof delivery must be new"),
    };
    let accepted_item = queue
        .get(&alpha, accepted_subject)
        .expect("accepted queue item");
    let trace = accepted_item
        .proof_trace
        .as_ref()
        .expect("accepted proof trace");
    assert!(trace.warrant.present, "pilot proof must be an agent proof");
    assert!(trace
        .changed_paths
        .iter()
        .any(|path| path == ALLOWED_PATH.as_bytes()));
    assert_eq!(trace.git.reference, b"refs/heads/main".to_vec());
    assert!(
        !trace.git.after_git_commit.is_empty(),
        "the colocated proof must carry a post-export commit binding"
    );
    assert!(
        !trace.git.git_tree.is_empty(),
        "the colocated proof must carry an exported tree binding"
    );
    assert_ne!(
        trace.git.mapping_record, [0; 48],
        "the colocated proof must carry a mapping-record binding"
    );
    let proof_digest_text = format!("sha384:{}", hex(&trace.proof_digest));
    assert_eq!(
        pilot
            .positive_create
            .get("data")
            .and_then(|data| data.get("proof_digest"))
            .and_then(Value::as_str),
        Some(proof_digest_text.as_str())
    );

    let refusal_error = pilot.refusal.get("error").expect("refusal error");
    let report = RefusalReportSubmission::new(
        b"pilot-report-a-scope".to_vec(),
        pilot.refusal_bytes.clone(),
        proof_bytes_field(&pilot.produced.proof_bytes, RecordKind::Proposal, 7),
        proof_bytes_field(&pilot.produced.proof_bytes, RecordKind::Proposal, 8),
        alpha.target.clone(),
        review_policy(&pilot.produced.proof_bytes),
        FailureProjection::new(
            json_string(refusal_error, "code").into_bytes(),
            json_string(refusal_error, "field").into_bytes(),
            first_string(refusal_error, "expected_scope").into_bytes(),
            json_string(refusal_error, "path").into_bytes(),
            json_string(refusal_error, "next_action").into_bytes(),
            b"real ord proof create refusal inside the synthetic agent run".to_vec(),
        )
        .expect("failure projection"),
        vec![OUT_OF_SCOPE_PATH.as_bytes().to_vec()],
        service_projection(),
        pilot_review_ms + 10,
    )
    .expect("report input");
    let report_subject = match queue
        .ingest_refusal_report(&alpha, &report)
        .expect("report ingests")
    {
        IngestOutcome::NewSubject { subject_id, .. } => subject_id,
        IngestOutcome::Duplicate { .. } => panic!("first refusal report must be new"),
    };

    let identify_started = Instant::now();
    let refused_rows = queue.list(
        &alpha,
        &QueueFilter {
            outcome: Some(QueueOutcome::Refused),
            ..QueueFilter::default()
        },
    );
    assert_eq!(refused_rows.len(), 1);
    assert_eq!(refused_rows[0].subject_id, report_subject);
    let identified_report = queue
        .get(&alpha, report_subject)
        .expect("identified report");
    let identify_elapsed_ms = identify_started.elapsed().as_secs_f64() * 1_000.0;
    let failure = identified_report
        .failure
        .as_ref()
        .expect("report failure projection");
    assert_eq!(failure.code, b"ERR_ACW_SCOPE".to_vec());
    assert_eq!(failure.first_uncovered_path, OUT_OF_SCOPE_PATH.as_bytes());
    assert_eq!(identified_report.summary.proof_digest, None);
    assert!(matches!(
        queue.accepted_artifact(&alpha, report_subject),
        Err(HostedReviewError::NoAcceptedArtifact)
    ));
    assert_eq!(
        queue.refusal_report_bytes(&alpha, report_subject),
        Ok(pilot.refusal_bytes.clone())
    );

    assert_eq!(
        queue.claim(
            &alpha,
            report_subject,
            b"reviewer-a1",
            0,
            pilot_review_ms + 20
        ),
        Ok(1)
    );
    assert_eq!(
        queue.hand_off(
            &alpha,
            report_subject,
            b"reviewer-a1",
            1,
            pilot_review_ms + 30,
            b"reviewer-a2",
            b"pilot exception handoff",
        ),
        Ok(2)
    );
    let stale = queue
        .mark_reviewed(
            &alpha,
            report_subject,
            b"reviewer-a1",
            1,
            pilot_review_ms + 40,
            b"stale pilot update",
        )
        .expect_err("stale reviewer update must fail closed");
    assert_eq!(
        stale,
        HostedReviewError::RevisionConflict {
            expected_revision: 1,
            current_revision: 2,
        }
    );
    assert_eq!(
        queue.mark_reviewed(
            &alpha,
            report_subject,
            b"reviewer-a2",
            2,
            pilot_review_ms + 50,
            b"pilot exception understood",
        ),
        Ok(3)
    );
    let reviewed_report = queue.get(&alpha, report_subject).expect("reviewed report");
    assert_eq!(reviewed_report.summary.revision, 3);
    assert_eq!(reviewed_report.audit.len(), 4);
    assert_eq!(reviewed_report.audit[2].result.token(), "host-conflict");

    let beta_export = archive.create_export(
        beta_b1,
        &request("pilot-beta-export-denied"),
        &alpha,
        &BTreeSet::from([archive_receipt.proof_id]),
        pilot_intake_ms,
        &scopes,
        &mut archive_store,
    );
    assert!(matches!(beta_export, Ok(HostOutcome::DenyScope)));

    let selected = BTreeSet::from([archive_receipt.proof_id]);
    let export_request = request("pilot-export-before-cancellation");
    let exported = archive
        .create_export(
            alpha_a2,
            &export_request,
            &alpha,
            &selected,
            SVC_CANCEL_MS - 1,
            &scopes,
            &mut archive_store,
        )
        .expect("pre-cancellation export evaluates");
    let HostOutcome::Accepted(export_artifact) = exported else {
        panic!("pre-cancellation export must be accepted: {exported:?}");
    };

    let cancelled = archive
        .cancel_service(alpha_admin, &alpha, pilot_cancel_ms, &scopes)
        .expect("cancellation evaluates");
    let HostOutcome::Accepted(cancellation) = cancelled else {
        panic!("cancellation must be accepted: {cancelled:?}");
    };
    let post_cancel_create = archive
        .create_export(
            alpha_a2,
            &request("pilot-new-export-after-cancellation"),
            &alpha,
            &selected,
            cancellation.export_cutoff_ms,
            &scopes,
            &mut archive_store,
        )
        .expect("post-cancellation export evaluates");
    assert!(matches!(post_cancel_create, HostOutcome::DenyScope));
    let cutoff_download = archive.download_export(
        alpha_a2,
        &alpha,
        &export_request,
        cancellation.export_cutoff_ms,
        &scopes,
        &mut archive_store,
    );
    let HostOutcome::InertRetry(downloaded_at_cutoff) = cutoff_download else {
        panic!("frozen export at cutoff must download: {cutoff_download:?}");
    };
    assert_eq!(downloaded_at_cutoff.bytes, export_artifact.bytes);
    let late_export = archive
        .create_export(
            alpha_a2,
            &request("pilot-export-after-cutoff"),
            &alpha,
            &selected,
            cancellation.export_cutoff_ms + 1,
            &scopes,
            &mut archive_store,
        )
        .expect("late export evaluates");
    assert!(matches!(late_export, HostOutcome::DenyScope));
    let late_download = archive.download_export(
        alpha_a2,
        &alpha,
        &export_request,
        cancellation.export_cutoff_ms + 1,
        &scopes,
        &mut archive_store,
    );
    assert!(matches!(late_download, HostOutcome::DenyScope));

    let decoded = decode_export_package(&export_artifact.bytes).expect("export decodes");
    assert_eq!(decoded.proof_sets.len(), 1);
    let exported_proof = decoded.proof_sets[0]
        .objects
        .iter()
        .find(|object| object.kind == ArchiveObjectKind::Proof && object.name == "change.ocp")
        .expect("exported proof object");
    assert_eq!(exported_proof.bytes, pilot.produced.proof_bytes);
    assert_eq!(exported_proof.object_id, archive_receipt.proof_id);
    assert!(decoded.proof_sets[0].objects.iter().any(|object| {
        object.name == "evidence/hosted-witness-receipt.bin"
            && object.bytes == witness_receipt_bytes
    }));

    let replay = TestDir::new("pilot-disconnected-replay");
    materialize_export(&export_artifact, replay.path());
    let mismatches = inventory_mismatches(&export_artifact, replay.path());
    assert!(
        mismatches.is_empty(),
        "inventory mismatches: {mismatches:?}"
    );
    let signers = replay.path().join("signers");
    super::m6_export::write_signer_files(&pilot.produced.signer_files, &signers);
    make_read_only(replay.path());
    let before = snapshot(replay.path());
    let replay_path = replay.path();
    let signers_path = signers.as_path();
    let (self_contained, with_objects, missing_proof, missing_object, altered_object) =
        std::thread::scope(|scope| {
            let self_contained_handle =
                scope.spawn(|| disconnected_verify_in(replay_path, false, signers_path));
            let with_objects_handle =
                scope.spawn(|| disconnected_verify_in(replay_path, true, signers_path));
            let missing_proof_handle = scope.spawn(|| {
                negative_replay_variant(
                    replay_path,
                    "pilot-replay-missing-proof",
                    |directory| fs::remove_file(directory.join("change.ocp")).unwrap(),
                    false,
                )
            });
            let missing_object_handle = scope.spawn(|| {
                negative_replay_variant(
                    replay_path,
                    "pilot-replay-missing-object",
                    remove_first_object_root_file,
                    true,
                )
            });
            let altered_object_handle = scope.spawn(|| {
                negative_replay_variant(
                    replay_path,
                    "pilot-replay-altered-object",
                    alter_first_object_root_file,
                    true,
                )
            });
            (
                self_contained_handle
                    .join()
                    .expect("self-contained replay thread"),
                with_objects_handle
                    .join()
                    .expect("object-root replay thread"),
                missing_proof_handle
                    .join()
                    .expect("missing-proof replay thread"),
                missing_object_handle
                    .join()
                    .expect("missing-object replay thread"),
                altered_object_handle
                    .join()
                    .expect("altered-object replay thread"),
            )
        });
    for label in [&self_contained.isolation, &with_objects.isolation] {
        assert!(!label.is_empty());
        assert_ne!(label, "process-environment-only-no-network-namespace");
    }
    for output in [&self_contained.output, &with_objects.output] {
        assert_eq!(
            output.status.code(),
            Some(0),
            "disconnected verifier failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(self_contained.output.stdout, with_objects.output.stdout);
    assert_eq!(
        with_objects.output.stdout,
        pilot.produced.original_verify_stdout
    );
    let after = snapshot(replay.path());
    assert_eq!(after, before, "offline verification wrote bytes");

    let audit_events = reviewed_report
        .audit
        .iter()
        .map(|event| {
            json!({
                "revision": event.revision,
                "actor": text(&event.actor),
                "assignee": event.assignee.as_ref().map(|assignee| text(assignee)),
                "operation": event.operation.token(),
                "result": event.result.token(),
                "logical_time_ms": event.logical_time_ms,
            })
        })
        .collect::<Vec<_>>();
    let zero_writes = after == before;
    let json_matches_original = with_objects.output.stdout == pilot.produced.original_verify_stdout;
    let evidence = json!({
        "schema": "pqvcs/m6-pilot-evidence/v1",
        "status": "pending-founder-g2-decision",
        "data_classes": ["internal-synthetic"],
        "hard_gate": "no external tenant data admitted; formal custody, retention, export-window, and incident-owner terms are required before any external tenant data",
        "accepted_change_explanation": {
            "proof_digest": hex(&trace.proof_digest),
            "proof_id_sha384": hex(&trace.proof_id),
            "capsule_digest": hex(&trace.capsule_digest),
            "changed_paths": trace.changed_paths.iter().map(|path| text(path)).collect::<Vec<_>>(),
            "policy_pin": {
                "policy_id": hex(&trace.policy.pin.policy_id),
                "epoch": trace.policy.pin.epoch,
                "version": trace.policy.pin.version,
                "digest": hex(&trace.policy.pin.digest),
                "hosted_release_digest": hex(&release.digest),
            },
            "warrant": {
                "present": trace.warrant.present,
                "warrant_id": trace.warrant.warrant_id.map(|id| hex(&id)),
                "action": text(&trace.warrant.action),
                "allowed_paths": trace.warrant.allowed_paths.iter().map(|path| text(path)).collect::<Vec<_>>(),
            },
            "witness_receipt": {
                "receipt_digest": hex(&witness_receipt.receipt_digest),
                "request_digest": hex(&witness_receipt.request_digest),
                "policy_digest": hex(&witness_receipt.policy.digest),
                "roster_digest": hex(&witness_receipt.roster.digest),
                "operator_count": witness_receipt.operators.len(),
                "operators": witness_receipt.operators.iter().map(|operator| hex(operator)).collect::<Vec<_>>(),
                "signed_note_sha384": hex(&sha384(&witness_receipt.signed_note)),
                "archive_object": "evidence/hosted-witness-receipt.bin",
                "proof_witness_required": trace.witness.required,
                "proof_witness_result_count": trace.witness.result_count,
                "binding_note": "durable synthetic hosted-witness receipt retained beside the proof in the same export; the ord-generated proof itself does not embed this hosted receipt",
            },
            "git_mapping": {
                "reference": text(&trace.git.reference),
                "before_git_head": hex(&trace.git.before_git_head),
                "after_git_commit": hex(&trace.git.after_git_commit),
                "git_tree": hex(&trace.git.git_tree),
                "mapping_record_digest": hex(&trace.git.mapping_record),
                "ordinal_head": hex(&trace.git.ordinal_head),
                "post_export_commit_binding_present": !trace.git.after_git_commit.is_empty(),
                "mapping_record_binding_present": trace.git.mapping_record != [0; 48],
                "binding_note": "the colocated proof carries post-export commit/tree/mapping-record bindings verified from the local Git bridge; the remaining binding limit is that the durable hosted witness receipt is adjacent export evidence rather than embedded in the ord-generated proof",
            },
        },
        "refused_path": {
            "code": json_string(refusal_error, "code"),
            "field": json_string(refusal_error, "field"),
            "path": json_string(refusal_error, "path"),
            "expected_scope": json_field(refusal_error, "expected_scope").clone(),
            "next_action": json_string(refusal_error, "next_action"),
            "report_sha384": hex(&sha384(&pilot.refusal_bytes)),
            "report_subject_id": hex(&report_subject),
            "report_proof_digest": reviewed_report.summary.proof_digest.map(|digest| hex(&digest)),
            "accepted_artifact_lookup": "NoAcceptedArtifact",
            "negative_exit_code": pilot.negative_exit_code,
        },
        "review_handoff": {
            "subject_id": hex(&report_subject),
            "final_revision": reviewed_report.summary.revision,
            "stale_update_rejection": {
                "error": "RevisionConflict",
                "expected_revision": 1,
                "current_revision": 2,
            },
            "audit_events": audit_events,
        },
        "cancellation_export_offline_replay": {
            "cancelled_at_ms": cancellation.cancelled_at_ms,
            "export_cutoff_ms": cancellation.export_cutoff_ms,
            "cutoff_download": "host-inert-retry",
            "after_cancel_create": "host-deny-scope",
            "after_cutoff_download": "host-deny-scope",
            "export_revision": export_artifact.receipt.export_revision,
            "export_digest": hex(&export_artifact.receipt.export_digest),
            "inventory_mismatches": mismatches,
            "zero_writes": zero_writes,
            "json_matches_original": json_matches_original,
            "self_contained": {
                "exit_code": self_contained.output.status.code(),
                "stdout_sha384": hex(&sha384(&self_contained.output.stdout)),
                "network_isolation": self_contained.isolation,
            },
            "object_root": {
                "exit_code": with_objects.output.status.code(),
                "stdout_sha384": hex(&sha384(&with_objects.output.stdout)),
                "network_isolation": with_objects.isolation,
            },
            "tamper_rejection": {
                "missing_proof": missing_proof,
                "missing_object": missing_object,
                "altered_object": altered_object,
            },
        },
        "metrics": {
            "extra_local_prompts": prompt_count(&pilot.produced.stderr_bytes),
            "exception_identification": {
                "automated_queue_lookup_elapsed_ms": identify_elapsed_ms,
                "basis": "automated projection lookup after report ingestion; not a human reading-time estimate",
            },
            "setup_burden": {
                "ord_invocations_for_proof_and_refusal": pilot.produced.ord_invocations,
                "hosted_account_or_daemon_required": false,
                "setup_steps": [
                    "git init plus local user config in a disposable synthetic repository",
                    "ord init --git with disposable key directories",
                    "one ord agent wrapper producing one accepted proof and one refused proof-create attempt",
                    "in-process synthetic hosted policy, witness, archive, review, cancellation, and export reducers",
                ],
                "notes": "setup is reproducible but currently requires test-harness composition rather than a single productized hosted pilot command",
            },
            "offline_replay_without_host": {
                "worked_cleanly": zero_writes && json_matches_original && with_objects.output.status.code() == Some(0),
                "assessment": "the frozen export replayed byte-identically after cancellation in disconnected read-only verifier processes; the host was not needed for verification",
                "witness_binding_limit": "the durable witness receipt is real reducer evidence retained beside the proof, but the ord-generated proof does not cryptographically embed that hosted receipt",
            },
        },
        "commands": [
            {"command": "ord init --git", "exit_code": 0},
            {"command": "ord agent --name m6-pilot -- python agent_action.py <ord> <positive-capture> <negative-capture>", "exit_code": pilot.agent_wrapper_exit_code, "note": "expected non-zero because the second child proof create is refused"},
            {"command": "ord proof create --json (inside agent run, in-scope)", "exit_code": 0},
            {"command": "ord proof create --json --warrant <positive-warrant> (inside same agent run, out-of-scope)", "exit_code": pilot.negative_exit_code},
            {"command": "ord proof verify <proof> --json", "exit_code": pilot.verify_exit_code},
            {"command": self_contained.command, "exit_code": self_contained.output.status.code()},
            {"command": with_objects.command, "exit_code": with_objects.output.status.code()},
        ],
    });
    let evidence_path = write_evidence(&evidence);
    println!("m6 pilot evidence written to {}", evidence_path.display());
}
