use crate::test_fixtures::{freeze, COMMIT};
use pqvcs_server_qualification::decoder_corpus::m4_decoder_corpus_ref;
use pqvcs_server_qualification::evidence_gate::canonical_mutation_cases;
use pqvcs_server_qualification::evidence_gate::{
    evaluate_gate, evaluate_platform, EvidenceGateError, EvidenceGateIncomplete, FuzzFact,
    GateVerification, HostPlatform, LaneFact, LintFact, MutationArchive, MutationOutcome,
    NegativeCapabilityFact, PlatformEvidence, PlatformVerification, SelectorLane,
    GATE_SCHEMA_VERSION, MUTATION_ARCHIVE_SCHEMA_VERSION, PLATFORM_SCHEMA_VERSION,
};
// Feature: m4-server-core, Property AT-C19/AT-C20: evidence-only exact-freeze closure and refusal mutants
const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
fn lanes() -> Vec<LaneFact<'static>> {
    SelectorLane::all()
        .into_iter()
        .map(|lane| LaneFact {
            lane,
            listed: 7,
            executed: 7,
            passed: 7,
            comparison: "exact-pass",
            artifact_sha256: SHA,
        })
        .collect()
}
fn fuzz() -> Vec<FuzzFact<'static>> {
    m4_decoder_corpus_ref()
        .unwrap()
        .targets()
        .map(|(_, t)| FuzzFact {
            fuzz_target: t.fuzz_target,
            compiled: true,
            smoke_cases: 2,
            artifact_sha256: SHA,
        })
        .collect()
}
fn mutations() -> Vec<MutationOutcome<'static>> {
    canonical_mutation_cases()
        .iter()
        .map(|case| MutationOutcome {
            case_id: case.as_str(),
            detected: true,
            artifact_sha256: SHA,
        })
        .collect()
}
fn artifact(platform: HostPlatform) -> PlatformEvidence<'static> {
    PlatformEvidence {
        schema_version: PLATFORM_SCHEMA_VERSION,
        platform,
        freeze: freeze(),
        lanes: Box::leak(lanes().into_boxed_slice()),
        fault_feature_lint: LintFact { command: "cargo clippy --locked -p pqvcs-cli --all-targets --features fault-injection -- -D warnings", exit_code: 0, artifact_sha256: SHA },
        production_negative_capability: NegativeCapabilityFact {
            feature_refusals: 1,
            startup_refusals: 1,
            artifact_sha256: SHA,
        },
        fuzz_targets: Box::leak(fuzz().into_boxed_slice()),
        mutation_archive: MutationArchive { schema_version: MUTATION_ARCHIVE_SCHEMA_VERSION, archive_sha256: SHA, outcomes: Box::leak(mutations().into_boxed_slice()) },
    }
}
fn gate_report(result: Result<GateVerification, EvidenceGateError>) -> EvidenceGateIncomplete {
    match result {
        Err(EvidenceGateError::Incomplete(r)) => *r,
        Ok(_) => panic!("evidence gate mutant unexpectedly passed"),
    }
}
fn platform_report(
    result: Result<PlatformVerification, EvidenceGateError>,
) -> EvidenceGateIncomplete {
    match result {
        Err(EvidenceGateError::Incomplete(r)) => *r,
        Ok(_) => panic!("platform evidence mutant unexpectedly passed"),
    }
}

#[test]
fn exact_linux_windows_evidence_passes() {
    let artifacts = [
        artifact(HostPlatform::Linux),
        artifact(HostPlatform::Windows),
    ];
    let verified = evaluate_gate(GATE_SCHEMA_VERSION, freeze(), &artifacts).unwrap();
    assert_eq!(verified.hosts, 2);
    assert_eq!(verified.lanes, 12);
    assert!(verified.tests > 0);
    assert_eq!(
        verified.fuzz_targets,
        m4_decoder_corpus_ref().unwrap().len() * 2
    );
    assert!(verified.mutations > 0);
}

#[test]
fn missing_duplicate_and_wrong_freeze_hosts_are_refused() {
    let artifacts = [artifact(HostPlatform::Windows)];
    let report = gate_report(evaluate_gate(GATE_SCHEMA_VERSION, freeze(), &artifacts));
    assert_eq!(report.missing_hosts, vec!["linux"]);
    let artifacts = [
        artifact(HostPlatform::Windows),
        artifact(HostPlatform::Windows),
    ];
    let report = gate_report(evaluate_gate(GATE_SCHEMA_VERSION, freeze(), &artifacts));
    assert_eq!(report.duplicate_hosts, vec!["windows"]);
    let mut linux = artifact(HostPlatform::Linux);
    linux.freeze.tree = COMMIT;
    let report = platform_report(evaluate_platform(freeze(), &linux));
    assert_eq!(report.wrong_freeze_hosts, vec!["linux"]);
}

#[test]
fn empty_mismatched_missing_lane_and_bad_lint_are_refused() {
    let mut host = artifact(HostPlatform::Linux);
    let mut altered = lanes();
    altered[0].listed = 0;
    altered[1].executed = 6;
    altered[2].comparison = "exit-status-only";
    altered.pop();
    host.lanes = Box::leak(altered.into_boxed_slice());
    host.fault_feature_lint.exit_code = 1;
    host.fault_feature_lint.artifact_sha256 = "abc";
    host.production_negative_capability.startup_refusals = 0;
    let report = platform_report(evaluate_platform(freeze(), &host));
    assert!(report
        .empty_lane_sets
        .iter()
        .any(|x| x.contains("inventory")));
    assert!(report
        .lane_count_mismatches
        .iter()
        .any(|x| x.contains("default")));
    assert!(report
        .lane_count_mismatches
        .iter()
        .any(|x| x.contains("lane-comparison")));
    assert!(report
        .missing_lanes
        .iter()
        .any(|x| x.contains("production-refusals")));
    assert_eq!(report.lint_failures.len(), 1);
    assert_eq!(report.negative_capability_failures.len(), 1);
    assert!(report
        .invalid_artifact_digests
        .iter()
        .any(|x| x.contains("lint-archive")));
}

#[test]
fn fault_lint_command_identity_requires_the_supported_invocation() {
    let base = artifact(HostPlatform::Linux);
    for command in [
        "cargo clippy --locked -p pqvcs-cli --all-targets --features fault-injection -- -D warnings",
        "cargo clippy --config build.rustc-wrapper='' --locked -p pqvcs-cli --all-targets --features fault-injection -- -D warnings",
    ] {
        let mut host = base.clone();
        host.fault_feature_lint.command = command;
        assert!(evaluate_platform(freeze(), &host).is_ok());
    }

    for command in [
        "echo --features fault-injection -D warnings",
        "cargo clippy --locked -p pqvcs-cli --all-targets --features fault-injection-disabled -- -D warnings",
        "cargo clippy --locked -p pqvcs-cli --all-targets --features fault-injection --features extra -- -D warnings",
    ] {
        let mut host = base.clone();
        host.fault_feature_lint.command = command;
        let report = platform_report(evaluate_platform(freeze(), &host));
        assert_eq!(report.lint_failures.len(), 1);
    }
}

#[test]
fn fuzz_closure_compile_and_smoke_mutants_are_refused() {
    let mut host = artifact(HostPlatform::Linux);
    let mut rows = fuzz();
    rows[0].compiled = false;
    rows[1].smoke_cases = 0;
    rows.pop();
    rows.push(FuzzFact {
        fuzz_target: "fuzz_decode_no_such_target",
        compiled: true,
        smoke_cases: 1,
        artifact_sha256: SHA,
    });
    host.fuzz_targets = Box::leak(rows.into_boxed_slice());
    let report = platform_report(evaluate_platform(freeze(), &host));
    assert_eq!(report.fuzz_smoke_failures.len(), 2);
    assert!(!report.missing_fuzz_targets.is_empty());
    assert!(report
        .invalid_fuzz_targets
        .iter()
        .any(|x| x.contains("no_such_target")));
}

#[test]
fn mutation_closure_detection_and_schema_mutants_are_refused() {
    let mut host = artifact(HostPlatform::Windows);
    let mut rows = mutations();
    rows[0].detected = false;
    rows.pop();
    rows.push(MutationOutcome {
        case_id: "not-a-feature/not-a-case",
        detected: true,
        artifact_sha256: SHA,
    });
    host.mutation_archive.outcomes = Box::leak(rows.into_boxed_slice());
    let report = platform_report(evaluate_platform(freeze(), &host));
    assert_eq!(report.undetected_mutations.len(), 1);
    assert!(!report.missing_mutation_cases.is_empty());
    assert!(report
        .invalid_mutation_cases
        .iter()
        .any(|x| x.contains("not-a-feature")));
    host.mutation_archive.schema_version = "m4-mutation-outcomes/v0";
    let report = platform_report(evaluate_platform(freeze(), &host));
    assert!(!report.invalid_mutation_archive.is_empty());
}
