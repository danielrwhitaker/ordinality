//! M6-4.1 complete hosted exit-path rehearsal.
//!
//! This scenario composes the independently verified M6 operations in one
//! synthetic tenant journey, then disconnects and replays the exported proof
//! with the real `ord proof verify` binary in a read-only directory.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::{HostedPolicyRelease, Signable, SignedRecord, StoredRecord};
use pqvcs_server_hosted::hosted_archive::{
    decode_export_package, preview_proof_set, ArchiveObjectInput, ArchiveObjectKind,
    HostedArchiveService, ProofSetInput,
};
use pqvcs_server_hosted::hosted_review::{
    FailureProjection, HostedReviewError, IngestOutcome, ProofIngest, QueueItemKind, QueueOutcome,
    RefusalReportSubmission, ReviewPolicyPin, ReviewState, ServiceProjection, SharedExceptionQueue,
};
use pqvcs_server_hosted::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService, ScopedPolicyRelease,
};
use pqvcs_server_proofs::change_proof::{
    canonical_policy_digest, decode, sha384, ProofEnvelope, RecordKind,
};
use pqvcs_server_sim::SimArchiveStore;
use pqvcs_server_sim_test_support::test_keys::{load_key_pair, TEST_ONLY_DEFAULT_PUBLISHER_KEY};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    LocalEnrollmentPin, RetentionTerms, SyncHealth, TransferChoices, TransferKind,
};
use pqvcs_wire::hosted_policy::{
    evaluate_policy_activation, AuthenticatedPolicyRelease, HostedPolicyReleaseFacts,
    PolicyActivationDecision, PolicyActivationPins,
};
use serde_json::{json, Map, Value};

use super::m6_cache::{
    file_sha384_hex, load_or_run_local_baseline_in, m6_cache_dir, ord_binary_sha384_hex,
    LocalBaselineCacheInputs, LOCAL_BASELINE_SUMMARY_FILE,
};
use super::m6_export::{
    cached_real_proof, inventory_mismatches, make_read_only, materialize_export,
    offline_runner_setting, ord_binary, snapshot, verify_in, write_signer_files, ProducedProof,
    TestDir,
};
use super::m6_witness::positive_receipt_for_journey;

pub(crate) const ADMIN_A: [u8; 16] = [10; 16];
pub(crate) const CLIENT_A1: [u8; 16] = [11; 16];
pub(crate) const CLIENT_A2: [u8; 16] = [12; 16];
pub(crate) const CLIENT_B1: [u8; 16] = [21; 16];
pub(crate) const RETENTION_MS: u64 = 1_209_600_000;
pub(crate) const CANCELLATION_EXPORT_MS: u64 = 604_800_000;
pub(crate) const SVC_ARCHIVE_INTAKE_MS: u64 = 10_000;
pub(crate) const SVC_REVIEW_MS: u64 = 15_000;
pub(crate) const SVC_CANCEL_MS: u64 = 20_000;

pub(crate) fn arr16(bytes: &[u8]) -> [u8; 16] {
    bytes.try_into().expect("16-byte identifier")
}

pub(crate) fn arr48(bytes: &[u8]) -> [u8; 48] {
    bytes.try_into().expect("48-byte digest")
}

pub(crate) fn envelope(proof_bytes: &[u8]) -> ProofEnvelope {
    decode(proof_bytes).expect("journey proof decodes")
}

pub(crate) fn scope_from_proof(proof_bytes: &[u8], team: u8) -> HostedScope {
    let envelope = envelope(proof_bytes);
    let header = envelope.record(RecordKind::Header).expect("header");
    let repository = envelope.record(RecordKind::Repository).expect("repository");
    let publication = envelope
        .record(RecordKind::Publication)
        .expect("publication");
    let identity = HostedRepositoryIdentity::new(
        arr16(repository.bytes(2).expect("repository id")),
        header.uint(4).expect("format"),
        header.bytes(5).expect("hash algorithm").to_vec(),
        header.bytes(6).expect("signature profile").to_vec(),
    )
    .expect("repository identity");
    HostedScope::new(
        [team; 16],
        identity,
        arr16(repository.bytes(3).expect("authority journal")),
        arr16(repository.bytes(4).expect("target log")),
        publication.bytes(2).expect("publication target").to_vec(),
    )
    .expect("hosted scope")
}

pub(crate) fn request(text: &str) -> HostedRequestId {
    HostedRequestId::new(text.as_bytes().to_vec()).expect("request id")
}

pub(crate) fn all_evidence() -> BTreeSet<EvidenceClass> {
    BTreeSet::from([
        EvidenceClass::EnrollmentMetadata,
        EvidenceClass::PolicyReleases,
        EvidenceClass::AcceptedProofBytes,
        EvidenceClass::AcwEvidence,
        EvidenceClass::WitnessEvidence,
        EvidenceClass::DependencyObjects,
        EvidenceClass::RefusalReports,
        EvidenceClass::GitMappingObservations,
        EvidenceClass::ReviewEvents,
        EvidenceClass::ServiceAuditMetadata,
    ])
}

pub(crate) fn all_grants() -> BTreeSet<HostedGrant> {
    BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::PolicyPublisher,
        HostedGrant::WitnessSubmitter,
        HostedGrant::EvidenceWriter,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
        HostedGrant::Reviewer,
        HostedGrant::RetentionAdministrator,
        HostedGrant::AuditReader,
    ])
}

pub(crate) fn preview(scope: &HostedScope, trusted_publisher: [u8; 48]) -> EnrollmentPreview {
    EnrollmentPreview::new(
        scope.clone(),
        trusted_publisher,
        all_grants(),
        TransferChoices::none()
            .with(TransferKind::PolicyDistribution)
            .with(TransferKind::WitnessOperations)
            .with(TransferKind::EvidenceRetention)
            .with(TransferKind::ReviewSharing),
        all_evidence(),
        RetentionTerms {
            retention_ms: RETENTION_MS,
            cancellation_export_ms: CANCELLATION_EXPORT_MS,
        },
        [42; 48],
    )
    .expect("enrollment preview")
}

pub(crate) fn signed_stored<T: Signable>(record: &T, key: &KeyPair) -> Vec<u8> {
    let signed = SignedRecord::sign(record, key, Profile::Default).expect("sign release");
    StoredRecord::from_signed(&signed)
        .encode()
        .expect("stored release")
}

pub(crate) fn proof_policy_parts(proof_bytes: &[u8]) -> ([u8; 48], u64, u64, Vec<u8>, [u8; 48]) {
    let envelope = envelope(proof_bytes);
    let policy = envelope.record(RecordKind::Policy).expect("policy");
    let policy_bytes = policy.bytes(4).expect("inline policy bytes").to_vec();
    let digest = arr48(policy.bytes(7).expect("policy digest"));
    assert_eq!(digest, canonical_policy_digest(&policy_bytes));
    (
        arr48(policy.bytes(1).expect("policy id")),
        policy.uint(2).expect("policy epoch"),
        policy.uint(3).expect("policy version"),
        policy_bytes,
        digest,
    )
}

pub(crate) fn signed_policy_release(
    scope: &HostedScope,
    proof_bytes: &[u8],
    key: &KeyPair,
) -> ScopedPolicyRelease {
    let (policy_id, epoch, version, policy_bytes, digest) = proof_policy_parts(proof_bytes);
    assert_eq!(
        epoch, 0,
        "the synthetic journey uses the genesis policy epoch"
    );
    let record = HostedPolicyRelease {
        team_id: scope.team_id.to_vec(),
        repository: scope.repository.repository_id.to_vec(),
        branch_or_target: scope.target.clone(),
        policy_id: policy_id.to_vec(),
        epoch,
        version,
        policy_digest: digest.to_vec(),
        predecessor_policy_digest: Vec::new(),
        policy_bytes: policy_bytes.clone(),
    };
    let bytes = signed_stored(&record, key);
    ScopedPolicyRelease {
        scope: scope.clone(),
        team_id: scope.team_id,
        repository: scope.repository.repository_id,
        branch_or_target: scope.target.clone(),
        policy_id,
        epoch,
        version,
        digest,
        predecessor_policy_digest: None,
        policy_bytes,
        signer_key_id: *key.key_id().as_bytes(),
        bytes,
    }
}

pub(crate) fn release_facts(release: &ScopedPolicyRelease) -> HostedPolicyReleaseFacts {
    HostedPolicyReleaseFacts {
        team_id: release.team_id.to_vec(),
        repository: release.repository.to_vec(),
        branch_or_target: release.branch_or_target.clone(),
        policy_id: release.policy_id.to_vec(),
        epoch: release.epoch,
        version: release.version,
        policy_digest: release.digest.to_vec(),
        predecessor_policy_digest: Vec::new(),
        policy_bytes: release.policy_bytes.clone(),
    }
}

pub(crate) fn activate(
    local: &mut LocalEnrollmentPin,
    release: &ScopedPolicyRelease,
    trusted_publisher: [u8; 48],
) -> PolicyActivationDecision {
    let facts = release_facts(release);
    let decision = evaluate_policy_activation(
        &PolicyActivationPins {
            team_id: local.preview.scope.team_id,
            repository: local.preview.scope.repository.repository_id,
            branch_or_target: &local.preview.scope.target,
            trusted_policy_publisher: trusted_publisher,
            active_policy: local.active_policy,
        },
        AuthenticatedPolicyRelease {
            signer_key_id: release.signer_key_id,
            facts: &facts,
        },
    )
    .expect("activation decision");
    if let PolicyActivationDecision::Activate(pin) = decision {
        local.activate_policy(pin).expect("activate policy");
    }
    decision
}

pub(crate) fn evidence_projection(output: &[u8]) -> Value {
    let value: Value = serde_json::from_slice(output).expect("ord JSON output");
    let payload = value.get("data").unwrap_or(&value);
    let evidence = payload
        .get("evidence")
        .and_then(Value::as_object)
        .expect("evidence object");
    let mut categories = Map::new();
    for (name, item) in evidence {
        categories.insert(
            name.clone(),
            json!({
                "status": item.get("status"),
                "present": item.get("present"),
                "absence": item.get("absence"),
            }),
        );
    }
    json!({
        "schema": value.get("schema"),
        "accepted": payload.get("accepted"),
        "code": payload.get("code"),
        "evidence": categories,
    })
}

pub(crate) fn prompt_count(stderr: &[u8]) -> usize {
    String::from_utf8_lossy(stderr)
        .lines()
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("prompt")
                || lower.contains("[y/n]")
                || lower.contains("press enter")
                || lower.contains("continue?")
                || lower.contains("type yes")
        })
        .count()
}

pub(crate) fn local_trace(produced: &ProducedProof) -> Value {
    json!({
        "ord_invocations": produced.ord_invocations,
        "interactive_prompts": prompt_count(&produced.stderr_bytes),
        "create": evidence_projection(&produced.create_stdout),
        "verify": evidence_projection(&produced.original_verify_stdout),
    })
}

fn workspace_root() -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn assert_baseline_summary(summary: &Value) {
    assert_eq!(summary["passed"], true);
    assert_eq!(summary["hosted_configuration"], "none");
    assert_eq!(summary["scenarios"].as_array().map_or(0, Vec::len), 4);
    assert_eq!(summary["same_run_scope_refusal"]["code"], "ERR_ACW_SCOPE");
    assert_eq!(summary["same_run_scope_refusal"]["offline_identical"], true);
    assert!(
        summary["offline_isolation"]
            .as_str()
            .is_some_and(|label| label != "unavailable" && !label.is_empty()),
        "local baseline did not record strong offline isolation: {summary}"
    );
}

fn run_local_baseline(directory: &TestDir) -> Value {
    let archive = directory.path().join("baseline-archive");
    let root = workspace_root();
    let local_baseline_script = root.join("docs/m6/local_baseline.py");
    let demo_contract_script = root.join("docs/m5/demo_contract.py");
    let harness_common_script = root.join("docs/harness_common.py");
    let ord_digest = ord_binary_sha384_hex();
    let local_baseline_digest = file_sha384_hex(&local_baseline_script);
    let demo_contract_digest = file_sha384_hex(&demo_contract_script);
    let harness_common_digest = file_sha384_hex(&harness_common_script);
    let offline_runner = offline_runner_setting();
    let inputs = LocalBaselineCacheInputs {
        ord_sha384: &ord_digest,
        local_baseline_py_sha384: &local_baseline_digest,
        demo_contract_py_sha384: &demo_contract_digest,
        harness_common_py_sha384: &harness_common_digest,
        offline_runner: offline_runner.as_deref(),
    };
    let summary = load_or_run_local_baseline_in(&m6_cache_dir(), &archive, &inputs, || {
        let python = std::env::var("PYTHON").unwrap_or_else(|_| {
            if cfg!(windows) {
                "python".to_owned()
            } else {
                "python3".to_owned()
            }
        });
        let mut pythonpath = vec![root.clone()];
        if let Some(existing) = std::env::var_os("PYTHONPATH") {
            pythonpath.extend(std::env::split_paths(&existing));
        }
        let joined_pythonpath = std::env::join_paths(pythonpath).expect("join PYTHONPATH");
        let mut command = Command::new(python);
        command
            .env("PYTHONPATH", joined_pythonpath)
            .arg(&local_baseline_script)
            .arg("--ord")
            .arg(ord_binary())
            .arg("--ord-sha384")
            .arg(&ord_digest)
            .arg("--json")
            .arg("--archive-dir")
            .arg(&archive);
        if let Some(runner) = offline_runner.as_deref() {
            command.arg("--offline-runner").arg(runner);
        }
        let output = command.output().expect("run local baseline");
        assert!(
            output.status.success(),
            "local baseline failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let summary: Value = serde_json::from_slice(&output.stdout).expect("baseline JSON");
        assert_baseline_summary(&summary);
        let summary_path = archive.join(LOCAL_BASELINE_SUMMARY_FILE);
        let summary_bytes = std::fs::read(&summary_path).unwrap_or_else(|error| {
            panic!(
                "missing baseline archive summary {}: {error}",
                summary_path.display()
            )
        });
        (summary, summary_bytes)
    });
    assert_baseline_summary(&summary);
    assert!(archive.join(LOCAL_BASELINE_SUMMARY_FILE).is_file());
    json!({
        "passed": summary["passed"],
        "hosted_configuration": summary["hosted_configuration"],
        "scenario_count": summary["scenarios"].as_array().map_or(0, Vec::len),
        "offline_identical": summary["offline_identical"],
        "offline_isolation": summary["offline_isolation"],
        "refusal_code": summary["same_run_scope_refusal"]["code"],
        "zero_mutations": summary["same_run_scope_refusal"]["zero_mutations"],
    })
}

pub(crate) fn proof_bytes_field(proof_bytes: &[u8], kind: RecordKind, field: u64) -> Vec<u8> {
    envelope(proof_bytes)
        .record(kind)
        .and_then(|record| record.bytes(field))
        .expect("proof byte field")
        .to_vec()
}

pub(crate) fn review_policy(proof_bytes: &[u8]) -> ReviewPolicyPin {
    let (policy_id, epoch, version, _, digest) = proof_policy_parts(proof_bytes);
    ReviewPolicyPin::new(policy_id, epoch, version, digest).expect("review policy")
}

pub(crate) fn service_projection() -> ServiceProjection {
    ServiceProjection::new(
        b"archived".to_vec(),
        b"witness-receipt-durable".to_vec(),
        b"policy-current".to_vec(),
    )
    .expect("service projection")
}

pub(crate) fn enroll_alpha_beta(
    alpha: &HostedScope,
    beta: &HostedScope,
    trusted_publisher: [u8; 48],
) -> HostedScopeService {
    let mut service = HostedScopeService::new();
    for (name, scope, admin, client) in [
        ("alpha", alpha, ADMIN_A, CLIENT_A1),
        ("beta", beta, [20; 16], CLIENT_B1),
    ] {
        let enrolled = service
            .enroll(
                &request(&format!("{name}-enroll")),
                preview(scope, trusted_publisher),
                vec![
                    (
                        admin,
                        BTreeSet::from([
                            HostedGrant::EnrolledReader,
                            HostedGrant::RetentionAdministrator,
                            HostedGrant::AuditReader,
                        ]),
                    ),
                    (client, all_grants()),
                    (
                        if name == "alpha" { CLIENT_A2 } else { [22; 16] },
                        BTreeSet::from([
                            HostedGrant::EnrolledReader,
                            HostedGrant::EvidenceReader,
                            HostedGrant::Exporter,
                            HostedGrant::Reviewer,
                        ]),
                    ),
                ],
            )
            .expect("enrollment evaluates");
        assert!(matches!(enrolled, HostOutcome::Accepted(_)));
    }
    service
}

#[test]
fn m6_journey_complete_exit_path_rehearsal() {
    let baseline_dir = TestDir::new("journey-baseline");
    let baseline_trace = run_local_baseline(&baseline_dir);
    assert_eq!(baseline_trace["hosted_configuration"], "none");
    assert_eq!(baseline_trace["refusal_code"], "ERR_ACW_SCOPE");

    let unenrolled = cached_real_proof();
    let unenrolled_trace = local_trace(unenrolled);
    assert_eq!(unenrolled_trace["interactive_prompts"], 0);
    assert_eq!(unenrolled_trace["verify"]["accepted"], true);

    let alpha = scope_from_proof(&unenrolled.proof_bytes, 1);
    let mut beta = alpha.clone();
    beta.team_id = [2; 16];
    let publisher_key = load_key_pair(TEST_ONLY_DEFAULT_PUBLISHER_KEY);
    let trusted_publisher = *publisher_key.key_id().as_bytes();
    let mut scopes = enroll_alpha_beta(&alpha, &beta, trusted_publisher);
    let alpha_admin = HostedCaller::enrolled(alpha.team_id, ADMIN_A);
    let alpha_a1 = HostedCaller::enrolled(alpha.team_id, CLIENT_A1);
    let alpha_a2 = HostedCaller::enrolled(alpha.team_id, CLIENT_A2);
    let beta_b1 = HostedCaller::enrolled(beta.team_id, CLIENT_B1);

    let release = signed_policy_release(&alpha, &unenrolled.proof_bytes, &publisher_key);
    let published = scopes
        .publish_policy(
            alpha_a1,
            &alpha,
            &request("journey-publish-policy"),
            release.clone(),
        )
        .expect("policy publication evaluates");
    assert!(matches!(published, HostOutcome::Accepted(_)));
    for caller in [alpha_a1, alpha_a2] {
        let fetched = scopes.read_policy(caller, &alpha);
        match fetched {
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
    assert_eq!(
        local_a1
            .active_policy
            .map(|pin| (pin.policy_id, pin.epoch, pin.digest)),
        Some((release.policy_id, release.epoch, release.digest))
    );

    let witness_control = scopes
        .submit_witness_request(
            alpha_a1,
            &alpha,
            &request("journey-witness-control"),
            b"journey-witness-request",
        )
        .expect("witness control evaluates");
    assert!(matches!(witness_control, HostOutcome::Accepted(_)));
    assert!(matches!(
        scopes
            .submit_witness_request(
                beta_b1,
                &alpha,
                &request("journey-beta-witness-denied"),
                b"cross-team",
            )
            .expect("cross-team witness evaluates"),
        HostOutcome::DenyScope
    ));
    let (witness_request, witness_report, witness_receipt, witness_receipt_bytes) =
        positive_receipt_for_journey();
    assert_eq!(
        witness_request.publication.tree_size,
        witness_report.tree_size
    );
    assert_eq!(witness_receipt.operators.len(), 3);
    assert_eq!(
        witness_receipt.encode_vec().expect("receipt bytes"),
        witness_receipt_bytes
    );

    let mut archive_objects = unenrolled.objects.clone();
    archive_objects.push(ArchiveObjectInput {
        name: "evidence/hosted-witness-receipt.bin".to_owned(),
        kind: ArchiveObjectKind::WitnessEvidence,
        class: EvidenceClass::WitnessEvidence,
        object_id: sha384(&witness_receipt_bytes),
        bytes: witness_receipt_bytes.clone(),
        in_declared_closure: false,
    });
    archive_objects.sort_by(|left, right| left.name.cmp(&right.name));
    let proof_input = ProofSetInput {
        scope: alpha.clone(),
        target: alpha.target.clone(),
        proof_name: "change.ocp".to_owned(),
        proof_bytes: unenrolled.proof_bytes.clone(),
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
        .set_proof_trust_anchors(&alpha, unenrolled.trust_anchors.clone())
        .expect("register journey proof trust anchors");
    let retained = archive
        .retain_proof_set(
            alpha_a1,
            &request("journey-retain-proof"),
            &proof_input,
            SVC_ARCHIVE_INTAKE_MS,
            &scopes,
            &mut archive_store,
        )
        .expect("archive retention evaluates");
    let HostOutcome::Accepted(archive_receipt) = retained else {
        panic!("archive retention must be accepted: {retained:?}");
    };
    assert_eq!(archive_receipt.proof_id, sha384(&unenrolled.proof_bytes));
    assert!(archive_store.counts().publish > 0);

    let mut queue = SharedExceptionQueue::new();
    queue
        .set_trust_anchors(alpha.clone(), unenrolled.trust_anchors.clone())
        .expect("register journey queue trust anchors");
    let proof_ingest = ProofIngest::new(
        b"journey-proof-delivery".to_vec(),
        unenrolled.proof_bytes.clone(),
        service_projection(),
        SVC_REVIEW_MS,
    )
    .expect("proof ingest input");
    let accepted_subject = match queue
        .ingest_proof(&alpha, &proof_ingest)
        .expect("accepted proof ingests")
    {
        IngestOutcome::NewSubject { subject_id, .. } => subject_id,
        IngestOutcome::Duplicate { .. } => panic!("first proof delivery must be new"),
    };
    assert!(matches!(
        queue.ingest_proof(&alpha, &proof_ingest).expect("duplicate ingests"),
        IngestOutcome::Duplicate {
            subject_id,
            duplicate_count: 1,
        } if subject_id == accepted_subject
    ));

    let report_bytes = b"REPORT-A-SCOPE: ERR_ACW_SCOPE demo/out-of-scope.txt".to_vec();
    let report = RefusalReportSubmission::new(
        b"journey-report-a-scope".to_vec(),
        report_bytes.clone(),
        b"journey-run-report-a-scope".to_vec(),
        proof_bytes_field(&unenrolled.proof_bytes, RecordKind::Proposal, 8),
        alpha.target.clone(),
        review_policy(&unenrolled.proof_bytes),
        FailureProjection::new(
            b"ERR_ACW_SCOPE".to_vec(),
            b"demo/out-of-scope.txt".to_vec(),
            b"demo/allowed.txt".to_vec(),
            b"demo/out-of-scope.txt".to_vec(),
            b"narrow the change or request appropriate authority".to_vec(),
            b"journey local refusal report".to_vec(),
        )
        .expect("failure projection"),
        vec![b"demo/out-of-scope.txt".to_vec()],
        service_projection(),
        SVC_REVIEW_MS + 10,
    )
    .expect("report input");
    let report_subject = match queue
        .ingest_refusal_report(&alpha, &report)
        .expect("report ingests")
    {
        IngestOutcome::NewSubject { subject_id, .. } => subject_id,
        IngestOutcome::Duplicate { .. } => panic!("first refusal report must be new"),
    };
    assert_eq!(
        queue.claim(
            &alpha,
            report_subject,
            b"reviewer-a1",
            0,
            SVC_REVIEW_MS + 20
        ),
        Ok(1)
    );
    assert_eq!(
        queue.hand_off(
            &alpha,
            report_subject,
            b"reviewer-a1",
            1,
            SVC_REVIEW_MS + 30,
            b"reviewer-a2",
            b"trace the exception to retained evidence",
        ),
        Ok(2)
    );
    assert_eq!(
        queue.mark_reviewed(
            &alpha,
            report_subject,
            b"reviewer-a2",
            2,
            SVC_REVIEW_MS + 40,
            b"exception understood; no accepted artifact exists",
        ),
        Ok(3)
    );
    let reviewed_report = queue
        .get(&alpha, report_subject)
        .expect("report projection");
    assert_eq!(reviewed_report.summary.review_state, ReviewState::Reviewed);
    assert_eq!(reviewed_report.summary.kind, QueueItemKind::RefusalReport);
    assert_eq!(reviewed_report.summary.outcome, QueueOutcome::Refused);
    assert!(matches!(
        queue.accepted_artifact(&alpha, report_subject),
        Err(HostedReviewError::NoAcceptedArtifact)
    ));
    assert_eq!(
        queue.refusal_report_bytes(&alpha, report_subject),
        Ok(report_bytes)
    );
    let accepted_from_queue = queue
        .accepted_artifact(&alpha, accepted_subject)
        .expect("accepted artifact");
    assert_eq!(accepted_from_queue, unenrolled.proof_bytes);

    let beta_export = archive.create_export(
        beta_b1,
        &request("journey-beta-export-denied"),
        &alpha,
        &BTreeSet::from([archive_receipt.proof_id]),
        SVC_ARCHIVE_INTAKE_MS,
        &scopes,
        &mut archive_store,
    );
    assert!(matches!(beta_export, Ok(HostOutcome::DenyScope)));

    let selected = BTreeSet::from([archive_receipt.proof_id]);
    let export_request = request("journey-export-before-cancellation");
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
        .cancel_service(alpha_admin, &alpha, SVC_CANCEL_MS, &scopes)
        .expect("cancellation evaluates");
    let HostOutcome::Accepted(cancellation) = cancelled else {
        panic!("cancellation must be accepted: {cancelled:?}");
    };
    assert_eq!(
        cancellation.export_cutoff_ms,
        SVC_CANCEL_MS + CANCELLATION_EXPORT_MS
    );
    let post_cancel_create = archive
        .create_export(
            alpha_a2,
            &request("journey-new-export-after-cancellation"),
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
            &request("journey-export-after-cutoff"),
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
    assert_eq!(exported_proof.bytes, accepted_from_queue);
    assert_eq!(exported_proof.object_id, archive_receipt.proof_id);
    assert!(decoded.proof_sets[0]
        .objects
        .iter()
        .any(
            |object| object.name == "evidence/hosted-witness-receipt.bin"
                && object.bytes == witness_receipt_bytes
        ));

    let replay = TestDir::new("journey-disconnected-replay");
    materialize_export(&export_artifact, replay.path());
    assert!(inventory_mismatches(&export_artifact, replay.path()).is_empty());
    let signers = replay.path().join("signers");
    write_signer_files(&unenrolled.signer_files, &signers);
    make_read_only(replay.path());
    let before = snapshot(replay.path());
    let replay_path = replay.path();
    let signers_path = signers.as_path();
    let (self_contained, with_objects) = std::thread::scope(|scope| {
        let self_contained_handle = scope.spawn(|| verify_in(replay_path, false, signers_path));
        let with_objects_handle = scope.spawn(|| verify_in(replay_path, true, signers_path));
        (
            self_contained_handle
                .join()
                .expect("self-contained replay thread"),
            with_objects_handle
                .join()
                .expect("object-root replay thread"),
        )
    });
    for output in [&self_contained, &with_objects] {
        assert_eq!(
            output.status.code(),
            Some(0),
            "disconnected verifier failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(self_contained.stdout, with_objects.stdout);
    assert_eq!(with_objects.stdout, unenrolled.original_verify_stdout);
    assert_eq!(
        snapshot(replay.path()),
        before,
        "offline verification wrote bytes"
    );

    let outage = cached_real_proof();
    let outage_trace = local_trace(outage);
    assert_eq!(outage_trace, unenrolled_trace);
    assert_eq!(
        evidence_projection(&with_objects.stdout),
        unenrolled_trace["verify"]
    );
    assert_eq!(
        outage_trace["ord_invocations"],
        unenrolled_trace["ord_invocations"]
    );
    assert_eq!(outage_trace["interactive_prompts"], 0);
    assert_eq!(outage_trace["verify"]["code"], "OK");
}
