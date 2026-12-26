use std::collections::BTreeMap;
use std::ffi::OsStr;

use pqvcs_server_qualification::feature_qualification::{FeatureSelection, PackageScope};

use super::*;

fn success_exit_status() -> ExitStatus {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        ExitStatus::from_raw(0)
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::ExitStatusExt;
        ExitStatus::from_raw(0)
    }
}

#[test]
fn list_parser_keeps_only_exact_filter_matches_and_ignored_state() {
    let input = r#"{"test-count":4,"rust-suites":{"pkg":{"package-name":"pqvcs-server-core","binary-name":"pqvcs_server_core","testcases":{"module::selected":{"ignored":false,"filter-match":{"status":"matches"}},"module::ignored":{"ignored":true,"filter-match":{"status":"matches"}},"module::unrelated_ignored":{"ignored":true,"filter-match":{"status":"mismatch","reason":"expression"}},"module::not_selected":{"ignored":false,"filter-match":{"status":"mismatch","reason":"expression"}}}}}}"#;
    let parsed = parse_test_list(input).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(
        parsed[0].test_id,
        "pqvcs-server-core::pqvcs_server_core$module::ignored"
    );
    assert!(parsed[0].ignored);
    assert_eq!(
        parsed[1].test_id,
        "pqvcs-server-core::pqvcs_server_core$module::selected"
    );
    assert!(!parsed[1].ignored);
    assert!(!parsed
        .iter()
        .any(|test| test.test_id.ends_with("unrelated_ignored")));
}

#[test]
fn list_parser_refuses_count_mismatch_and_missing_filter_metadata() {
    let missing_filter = r#"{"test-count":1,"rust-suites":{"pkg":{"package-name":"pkg","binary-name":"bin","testcases":{"a::b":{"ignored":false}}}}}"#;
    assert!(parse_test_list(missing_filter).is_err());
    let wrong_count = r#"{"test-count":2,"rust-suites":{"pkg":{"package-name":"pkg","binary-name":"bin","testcases":{"a::b":{"ignored":false,"filter-match":{"status":"matches"}}}}}"#;
    assert!(parse_test_list(wrong_count).is_err());
}

#[test]
fn execution_parser_accepts_canonical_ids_and_terminal_states() {
    let input = concat!(
        "{\"type\":\"suite\",\"event\":\"started\",\"test_count\":2}\n",
        "{\"type\":\"test\",\"event\":\"started\",\"name\":\"pkg::bin$a::one\"}\n",
        "{\"type\":\"test\",\"event\":\"ok\",\"name\":\"pkg::bin$a::one\"}\n",
        "{\"type\":\"test\",\"event\":\"failed\",\"name\":\"pkg::bin$a::two\"}\n",
        "{\"type\":\"test\",\"event\":\"ignored\",\"name\":\"pkg::bin$a::three\"}\n"
    );
    let parsed = parse_execution_results(input).unwrap();
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].test_id, "pkg::bin$a::one");
    assert_eq!(parsed[0].status, OutcomeStatus::Passed);
    assert_eq!(parsed[1].test_id, "pkg::bin$a::three");
    assert_eq!(parsed[1].status, OutcomeStatus::Skipped);
    assert_eq!(parsed[2].status, OutcomeStatus::Failed);
}

#[test]
fn execution_parser_refuses_unknown_terminal_events() {
    let input = "{\"type\":\"test\",\"event\":\"cancelled\",\"name\":\"pkg::bin$a::one\"}\n";
    assert!(parse_execution_results(input).is_err());
}

#[test]
fn ignored_started_without_terminal_gets_exactly_one_skipped_outcome() {
    let listing = vec![
        OwnedListedTest {
            test_id: "pkg::bin$a::ignored".to_owned(),
            ignored: true,
        },
        OwnedListedTest {
            test_id: "pkg::bin$a::selected".to_owned(),
            ignored: false,
        },
    ];
    let input = concat!(
        "{\"type\":\"test\",\"event\":\"started\",\"name\":\"pkg::bin$a::ignored\"}\n",
        "{\"type\":\"test\",\"event\":\"started\",\"name\":\"pkg::bin$a::selected\"}\n",
        "{\"type\":\"test\",\"event\":\"ok\",\"name\":\"pkg::bin$a::selected\"}\n",
        "{\"type\":\"test\",\"event\":\"ignored\",\"name\":\"pkg::bin$a::unrelated_ignored\"}\n"
    );
    let outcomes = complete_ignored_outcomes(&listing, parse_execution_events(input).unwrap());
    assert_eq!(outcomes.len(), 2);
    assert!(!outcomes
        .iter()
        .any(|outcome| outcome.test_id == "pkg::bin$a::unrelated_ignored"));
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| outcome.test_id == "pkg::bin$a::ignored")
            .count(),
        1
    );
    assert_eq!(
        outcomes
            .iter()
            .find(|outcome| outcome.test_id == "pkg::bin$a::ignored")
            .map(|outcome| outcome.status),
        Some(OutcomeStatus::Skipped)
    );
    assert_eq!(
        outcomes
            .iter()
            .find(|outcome| outcome.test_id == "pkg::bin$a::selected")
            .map(|outcome| outcome.status),
        Some(OutcomeStatus::Passed)
    );
}

#[test]
fn ignored_terminal_outcome_is_not_duplicated() {
    let listing = vec![OwnedListedTest {
        test_id: "pkg::bin$a::ignored".to_owned(),
        ignored: true,
    }];
    let input = concat!(
        "{\"type\":\"test\",\"event\":\"started\",\"name\":\"pkg::bin$a::ignored\"}\n",
        "{\"type\":\"test\",\"event\":\"ignored\",\"name\":\"pkg::bin$a::ignored\"}\n"
    );
    let outcomes = complete_ignored_outcomes(&listing, parse_execution_events(input).unwrap());
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].status, OutcomeStatus::Skipped);
}

#[test]
fn cargo_args_accept_only_the_rustc_wrapper_override() {
    assert!(validate_cargo_args(&[]).is_ok());
    assert!(
        validate_cargo_args(&["--config".to_owned(), RUSTC_WRAPPER_OVERRIDE.to_owned(),]).is_ok()
    );
    for args in [
        vec!["--config=build.rustc-wrapper=''".to_owned()],
        vec!["--target-dir".to_owned(), "other".to_owned()],
        vec![
            "--config".to_owned(),
            RUSTC_WRAPPER_OVERRIDE.to_owned(),
            "--offline".to_owned(),
        ],
    ] {
        assert!(matches!(
            validate_cargo_args(&args),
            Err(AdapterError::UnsupportedCargoArgs)
        ));
    }
}

#[test]
fn command_failure_display_includes_selector_and_diagnostic() {
    let error = AdapterError::CommandFailed {
        phase: "test run",
        context: "default-workspace selector default()".to_owned(),
        status: "exit status: 1".to_owned(),
        diagnostic: "stderr:\narchive missing".to_owned(),
    };
    let rendered = error.to_string();
    assert!(rendered.contains("default-workspace selector default()"));
    assert!(rendered.contains("archive missing"));
}

#[test]
fn direct_commands_pin_flags_ignore_modes_and_ci_profile() {
    let cargo_args = vec!["--config".to_owned(), RUSTC_WRAPPER_OVERRIDE.to_owned()];
    let selector = "default()";

    let list = list_command(
        RunKind::DefaultWorkspace,
        PackageScope::Workspace,
        FeatureSelection::Default,
        selector,
        &cargo_args,
    );
    assert_eq!(list[0], "nextest");
    assert_eq!(list[1], "list");
    assert!(list.iter().any(|arg| arg == "--locked"));
    assert!(list.iter().any(|arg| arg == "--workspace"));
    assert!(!list.iter().any(|arg| arg == "--lib"));
    assert!(!list.iter().any(|arg| arg == "--test"));
    assert!(!list.iter().any(|arg| arg == "--target-dir"));
    assert!(!list.iter().any(|arg| arg == "--archive-file"));
    assert!(!list.iter().any(|arg| arg == "--extract-to"));
    assert!(!list.iter().any(|arg| arg == "--profile"));
    assert!(list
        .windows(2)
        .any(|window| window[0] == "--config" && window[1] == RUSTC_WRAPPER_OVERRIDE));
    assert!(list
        .windows(2)
        .any(|window| window[0] == "--run-ignored" && window[1] == "all"));

    let run_local = run_command(
        RunKind::DefaultWorkspace,
        PackageScope::Workspace,
        FeatureSelection::Default,
        selector,
        &cargo_args,
        false,
    );
    assert_eq!(run_local[0], "nextest");
    assert_eq!(run_local[1], "run");
    assert!(run_local.iter().any(|arg| arg == "--locked"));
    assert!(run_local.iter().any(|arg| arg == "--workspace"));
    assert!(!run_local.iter().any(|arg| arg == "--lib"));
    assert!(!run_local.iter().any(|arg| arg == "--test"));
    assert!(!run_local.iter().any(|arg| arg == "--target-dir"));
    assert!(!run_local.iter().any(|arg| arg == "--archive-file"));
    assert!(!run_local.iter().any(|arg| arg == "--extract-to"));
    assert!(!run_local.iter().any(|arg| arg == "--profile"));
    assert!(run_local
        .windows(2)
        .any(|window| window[0] == "--config" && window[1] == RUSTC_WRAPPER_OVERRIDE));
    assert!(run_local
        .windows(2)
        .any(|window| window[0] == "--run-ignored" && window[1] == "default"));
    assert!(run_local
        .windows(2)
        .any(|window| window[0] == "--retries" && window[1] == "0"));
    assert!(run_local.iter().any(|arg| arg == "--no-fail-fast"));

    let run_ci = run_command(
        RunKind::DefaultWorkspace,
        PackageScope::Workspace,
        FeatureSelection::Default,
        selector,
        &cargo_args,
        true,
    );
    assert!(run_ci
        .windows(2)
        .any(|window| window[0] == "--profile" && window[1] == "ci"));
    assert!(lane_run_env(RunKind::DefaultWorkspace, true).is_empty());
    assert!(lane_run_env(RunKind::NoDefaultBackend, true).is_empty());
    assert!(lane_run_env(RunKind::ProductionRefusals, true).is_empty());

    let fault_run_local = run_command(
        RunKind::FaultInjection,
        PackageScope::Packages(&["pqvcs-cli-fault-tests"]),
        FeatureSelection::Enabled("fault-injection"),
        selector,
        &cargo_args,
        false,
    );
    assert!(!fault_run_local.iter().any(|arg| arg == "--profile"));
    assert!(lane_run_env(RunKind::FaultInjection, false).is_empty());

    let fault_run_ci = run_command(
        RunKind::FaultInjection,
        PackageScope::Packages(&["pqvcs-cli-fault-tests"]),
        FeatureSelection::Enabled("fault-injection"),
        selector,
        &cargo_args,
        true,
    );
    assert!(fault_run_ci
        .windows(2)
        .any(|window| window[0] == "--profile" && window[1] == "ci-fault"));
    assert!(!fault_run_ci
        .windows(2)
        .any(|window| window[0] == "--profile" && window[1] == "ci"));
    assert_eq!(
        lane_run_env_with_override(RunKind::FaultInjection, true, None),
        &[("ORD_TEST_WORKERS", "2")]
    );
    assert_eq!(
        lane_run_env(RunKind::FaultInjection, true),
        lane_run_env_with_override(
            RunKind::FaultInjection,
            true,
            std::env::var_os("ORD_TEST_WORKERS").as_deref(),
        )
    );
}

#[test]
fn lane_run_env_with_override_sets_fault_default_and_preserves_caller_override() {
    // Non-CI and non-fault lanes never inject ORD_TEST_WORKERS.
    assert!(lane_run_env_with_override(RunKind::FaultInjection, false, None).is_empty());
    assert!(lane_run_env_with_override(RunKind::DefaultWorkspace, true, None).is_empty());
    assert!(lane_run_env_with_override(RunKind::NoDefaultBackend, true, None).is_empty());
    assert!(lane_run_env_with_override(RunKind::ProductionRefusals, true, None).is_empty());

    // CI fault lane defaults to bounded 2 workers when unset or invalid.
    assert_eq!(
        lane_run_env_with_override(RunKind::FaultInjection, true, None),
        &[("ORD_TEST_WORKERS", "2")]
    );
    for invalid in ["", "   ", "0", "invalid", "-2"] {
        assert_eq!(
            lane_run_env_with_override(RunKind::FaultInjection, true, Some(OsStr::new(invalid))),
            &[("ORD_TEST_WORKERS", "2")],
            "expected bounded default for invalid override {invalid:?}"
        );
    }

    // Explicit positive caller overrides are preserved (no env overwrite).
    for valid in ["1", "2", "4", " 3 "] {
        assert!(
            lane_run_env_with_override(RunKind::FaultInjection, true, Some(OsStr::new(valid)))
                .is_empty(),
            "expected caller override {valid:?} to be preserved"
        );
    }
}

fn selector_tests(selector: &str) -> Vec<&'static str> {
    use pqvcs_server_qualification::feature_qualification::{
        production_refusal_selector, DEFAULT_SELECTOR, FAULT_INJECTION_SELECTOR,
        NO_DEFAULT_BACKEND_SELECTOR, PRODUCTION_REFUSAL_TESTS,
    };

    if selector == DEFAULT_SELECTOR {
        vec!["pqvcs-server-core::pqvcs_server_core$feature_qualification_adapter_tests::default_selected"]
    } else if selector == NO_DEFAULT_BACKEND_SELECTOR {
        vec!["pqvcs-kernel::pqvcs_kernel$backend_tests::selected"]
    } else if selector == FAULT_INJECTION_SELECTOR {
        vec!["pqvcs-cli-fault-tests::fault_integration$prop_checkout_safety::selected"]
    } else if selector == production_refusal_selector() {
        PRODUCTION_REFUSAL_TESTS
            .iter()
            .map(|test| test.test_id)
            .collect()
    } else {
        panic!("unexpected selector {selector}")
    }
}

fn list_json(test_ids: &[&str]) -> String {
    let mut grouped = BTreeMap::<(&str, &str), Vec<&str>>::new();
    for test_id in test_ids {
        let (binary_part, selector) = test_id.split_once('$').unwrap();
        let (package, binary) = binary_part.split_once("::").unwrap();
        grouped.entry((package, binary)).or_default().push(selector);
    }

    let mut suites = serde_json::Map::new();
    for ((package, binary), selectors) in grouped {
        let mut testcases = serde_json::Map::new();
        for selector in selectors {
            testcases.insert(
                selector.to_owned(),
                serde_json::json!({
                    "ignored": false,
                    "filter-match": {"status": "matches"}
                }),
            );
        }
        suites.insert(
            format!("{package}/{binary}"),
            serde_json::json!({
                "package-name": package,
                "binary-name": binary,
                "testcases": testcases,
            }),
        );
    }
    serde_json::json!({
        "test-count": test_ids.len(),
        "rust-suites": suites,
    })
    .to_string()
}

fn execution_json(test_ids: &[&str]) -> String {
    let mut output = String::new();
    for test_id in test_ids {
        output.push_str(&format!(
            "{{\"type\":\"test\",\"event\":\"started\",\"name\":\"{test_id}\"}}\n{{\"type\":\"test\",\"event\":\"ok\",\"name\":\"{test_id}\"}}\n"
        ));
    }
    output
}

struct MockCall {
    args: Vec<String>,
    env: Vec<(String, String)>,
}

fn run_mock_verification(
    cargo_args: &[String],
    ci_profile: bool,
) -> (QualificationVerification, Vec<MockCall>) {
    let status = success_exit_status();
    let mut calls = Vec::new();
    let mut runner = |args: Vec<OsString>, libtest_json: bool, extra_env: &[(&str, &str)]| {
        let strings: Vec<String> = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        let env: Vec<(String, String)> = extra_env
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        calls.push(MockCall {
            args: strings.clone(),
            env,
        });
        let stdout = match strings.get(1).map(String::as_str) {
            Some("list") | Some("run") => {
                assert_eq!(libtest_json, strings[1] == "run");
                let selector = strings
                    .windows(2)
                    .find(|window| window[0] == "-E")
                    .map(|window| window[1].as_str())
                    .expect("list/run selector");
                let tests = selector_tests(selector);
                if strings[1] == "list" {
                    list_json(&tests)
                } else {
                    execution_json(&tests)
                }
            }
            other => panic!("unexpected cargo-nextest command {other:?}"),
        };
        Ok(Output {
            status,
            stdout: stdout.into_bytes(),
            stderr: Vec::new(),
        })
    };

    let verification = verify_execution_with_runner(cargo_args, ci_profile, &mut runner).unwrap();
    drop(runner);
    (verification, calls)
}

#[test]
fn direct_workspace_runs_execute_sequential_phases_without_archives() {
    let cargo_args = vec!["--config".to_owned(), RUSTC_WRAPPER_OVERRIDE.to_owned()];
    let (verification, calls) = run_mock_verification(&cargo_args, false);

    assert_eq!(verification.runs, 4);
    assert_eq!(verification.selectors, 14);
    assert_eq!(verification.executable_tests, 14);
    assert_eq!(verification.ignored_tests, 0);
    assert_eq!(verification.feature_refusals, 9);
    assert_eq!(verification.startup_refusals, 2);

    let commands: Vec<&str> = calls.iter().map(|call| call.args[1].as_str()).collect();
    assert_eq!(
        commands,
        ["list", "run", "list", "run", "list", "run", "list", "run"]
    );

    for call in &calls {
        assert!(
            call.env.is_empty(),
            "unexpected env overrides in local run: {:?}",
            call.env
        );
        let call = &call.args;
        assert_ne!(call[1], "archive");
        assert!(call.iter().any(|arg| arg == "--locked"));
        assert!(!call.iter().any(|arg| arg == "--archive-file"));
        assert!(!call.iter().any(|arg| arg == "--extract-to"));
        assert!(!call.iter().any(|arg| arg == "--target-dir"));
        assert!(!call.iter().any(|arg| arg == "--profile"));
        assert!(call
            .windows(2)
            .any(|window| window[0] == "--config" && window[1] == RUSTC_WRAPPER_OVERRIDE));
    }

    // Phase 1: DefaultWorkspace and ProductionRefusals share default workspace features.
    for call in &calls[0..4] {
        let call = &call.args;
        assert!(call.iter().any(|arg| arg == "--workspace"));
        assert!(!call.iter().any(|arg| arg == "--no-default-features"));
        assert!(!call.iter().any(|arg| arg == "--features"));
        assert!(!call.iter().any(|arg| arg == "--lib"));
        assert!(!call.iter().any(|arg| arg == "--test"));
    }
    // Phase 2: NoDefaultBackend.
    for call in &calls[4..6] {
        let call = &call.args;
        assert!(!call.iter().any(|arg| arg == "--workspace"));
        assert!(call.iter().any(|arg| arg == "--no-default-features"));
        assert!(call
            .windows(2)
            .any(|window| window[0] == "-p" && window[1] == "pqvcs-kernel"));
        assert!(call.iter().any(|arg| arg == "--lib"));
        // Every interim backend test binary must be explicitly selected.
        for target in ["integration", "unit_backend", "backend_integration"] {
            assert!(call
                .windows(2)
                .any(|window| window[0] == "--test" && window[1] == target));
        }
    }
    // Phase 3: FaultInjection.
    for call in &calls[6..8] {
        let call = &call.args;
        assert!(!call.iter().any(|arg| arg == "--workspace"));
        assert!(call
            .windows(2)
            .any(|window| window[0] == "-p" && window[1] == "pqvcs-cli-fault-tests"));
        assert!(call
            .windows(2)
            .any(|window| window[0] == "--features" && window[1] == "fault-injection"));
        assert!(!call.iter().any(|arg| arg == "--lib"));
        assert!(call
            .windows(2)
            .any(|window| window[0] == "--test" && window[1] == "fault_integration"));
        assert!(!call
            .windows(2)
            .any(|window| window[0] == "--test" && window[1] == "integration"));
    }
}

#[test]
fn ci_profile_is_propagated_only_to_nextest_run_invocations() {
    let (_verification, calls) = run_mock_verification(&[], true);
    assert_eq!(calls.len(), 8);
    let mut fault_runs = 0;
    let mut standard_runs = 0;
    for call in &calls {
        let profile = call
            .args
            .windows(2)
            .find(|window| window[0] == "--profile")
            .map(|window| window[1].as_str());
        let is_fault_lane = call
            .args
            .windows(2)
            .any(|window| window[0] == "--test" && window[1] == "fault_integration");
        if call.args[1] == "run" {
            if is_fault_lane {
                fault_runs += 1;
                assert_eq!(
                    profile,
                    Some("ci-fault"),
                    "expected --profile ci-fault in {:?}",
                    call.args
                );
                let expected_env: Vec<(String, String)> =
                    lane_run_env(RunKind::FaultInjection, true)
                        .iter()
                        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                        .collect();
                assert_eq!(
                    call.env, expected_env,
                    "expected fault-lane worker env to match lane_run_env"
                );
            } else {
                standard_runs += 1;
                assert_eq!(
                    profile,
                    Some("ci"),
                    "expected --profile ci in {:?}",
                    call.args
                );
                assert!(
                    call.env.is_empty(),
                    "unexpected env overrides in non-fault run {:?}",
                    call.env
                );
            }
        } else {
            assert_eq!(profile, None, "unexpected --profile in {:?}", call.args);
            assert!(
                call.env.is_empty(),
                "unexpected env overrides in list call {:?}",
                call.env
            );
        }
    }
    assert_eq!(fault_runs, 1);
    assert_eq!(standard_runs, 3);
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn temp_evidence_dir(name: &str) -> PathBuf {
    let unique = format!(
        "pqvcs-fqa-test-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_parser_supports_default_single_lane_and_verify_modes() {
    assert_eq!(
        parse_cli_args(&[]).unwrap(),
        CliCommand::VerifyAll {
            cargo_args: Vec::new()
        }
    );
    assert_eq!(
        parse_cli_args(&strings(&[
            "--lane",
            "DefaultWorkspace",
            "--archive-file",
            "/tmp/archive.tar.zst",
            "--partition",
            "count:2/4",
            "--write-evidence",
            "/tmp/evidence",
        ]))
        .unwrap(),
        CliCommand::WriteLaneEvidence {
            lane: RunKind::DefaultWorkspace,
            archive_file: Some(PathBuf::from("/tmp/archive.tar.zst")),
            extract_to: None,
            extracted_archive_dir: None,
            test_list_json: None,
            partition: Some(PartitionSpec {
                strategy: PartitionStrategy::Count,
                index: 2,
                total: 4,
            }),
            shard_weights: None,
            evidence_dir: PathBuf::from("/tmp/evidence"),
            cargo_args: Vec::new(),
        }
    );
    assert_eq!(
        parse_cli_args(&strings(&[
            "--lane",
            "DefaultWorkspace",
            "--archive-file",
            "/tmp/archive.tar.zst",
            "--extract-to",
            "/tmp/extracted",
            "--test-list-json",
            "/tmp/list.json",
            "--partition",
            "count:1/4",
            "--write-evidence",
            "/tmp/evidence",
        ]))
        .unwrap(),
        CliCommand::WriteLaneEvidence {
            lane: RunKind::DefaultWorkspace,
            archive_file: Some(PathBuf::from("/tmp/archive.tar.zst")),
            extract_to: Some(PathBuf::from("/tmp/extracted")),
            extracted_archive_dir: None,
            test_list_json: Some(PathBuf::from("/tmp/list.json")),
            partition: Some(PartitionSpec {
                strategy: PartitionStrategy::Count,
                index: 1,
                total: 4,
            }),
            shard_weights: None,
            evidence_dir: PathBuf::from("/tmp/evidence"),
            cargo_args: Vec::new(),
        }
    );
    assert_eq!(
        parse_cli_args(&strings(&[
            "--lane=ProductionRefusals",
            "--extracted-archive-dir=/tmp/extracted",
            "--test-list-json=/tmp/list.json",
            "--write-evidence=/tmp/evidence",
        ]))
        .unwrap(),
        CliCommand::WriteLaneEvidence {
            lane: RunKind::ProductionRefusals,
            archive_file: None,
            extract_to: None,
            extracted_archive_dir: Some(PathBuf::from("/tmp/extracted")),
            test_list_json: Some(PathBuf::from("/tmp/list.json")),
            partition: None,
            shard_weights: None,
            evidence_dir: PathBuf::from("/tmp/evidence"),
            cargo_args: Vec::new(),
        }
    );
    assert_eq!(
        parse_cli_args(&strings(&[
            "--lane=no-default-backend",
            "--write-evidence=/tmp/evidence",
            "--config",
            RUSTC_WRAPPER_OVERRIDE,
        ]))
        .unwrap(),
        CliCommand::WriteLaneEvidence {
            lane: RunKind::NoDefaultBackend,
            archive_file: None,
            extract_to: None,
            extracted_archive_dir: None,
            test_list_json: None,
            partition: None,
            shard_weights: None,
            evidence_dir: PathBuf::from("/tmp/evidence"),
            cargo_args: strings(&["--config", RUSTC_WRAPPER_OVERRIDE]),
        }
    );
    assert_eq!(
        parse_cli_args(&strings(&["--verify-evidence", "/tmp/evidence"])).unwrap(),
        CliCommand::VerifyEvidenceDir {
            evidence_dir: PathBuf::from("/tmp/evidence"),
        }
    );
}

#[test]
fn cli_parser_refuses_invalid_flag_combinations_and_partitions() {
    for bad in [
        strings(&["--lane", "DefaultWorkspace"]),
        strings(&["--write-evidence", "/tmp/evidence"]),
        strings(&[
            "--lane",
            "NoDefaultBackend",
            "--archive-file",
            "/tmp/a.tar.zst",
            "--write-evidence",
            "/tmp/evidence",
        ]),
        strings(&[
            "--lane",
            "FaultInjection",
            "--archive-file",
            "/tmp/a.tar.zst",
            "--write-evidence",
            "/tmp/evidence",
        ]),
        strings(&[
            "--lane",
            "ProductionRefusals",
            "--partition",
            "count:1/4",
            "--write-evidence",
            "/tmp/evidence",
        ]),
        strings(&[
            "--lane",
            "DefaultWorkspace",
            "--partition",
            "count:0/4",
            "--write-evidence",
            "/tmp/evidence",
        ]),
        strings(&[
            "--lane",
            "DefaultWorkspace",
            "--partition",
            "count:5/4",
            "--write-evidence",
            "/tmp/evidence",
        ]),
        strings(&[
            "--lane",
            "DefaultWorkspace",
            "--partition",
            "unknown:1/4",
            "--write-evidence",
            "/tmp/evidence",
        ]),
        strings(&[
            "--verify-evidence",
            "/tmp/evidence",
            "--lane",
            "DefaultWorkspace",
        ]),
        strings(&[
            "--lane",
            "DefaultWorkspace",
            "--archive-file",
            "/tmp/a.tar.zst",
            "--write-evidence",
            "/tmp/evidence",
            "--config",
            RUSTC_WRAPPER_OVERRIDE,
        ]),
        strings(&[
            "--lane",
            "DefaultWorkspace",
            "--archive-file",
            "/tmp/a.tar.zst",
            "--extracted-archive-dir",
            "/tmp/extracted",
            "--write-evidence",
            "/tmp/evidence",
        ]),
        strings(&[
            "--lane",
            "ProductionRefusals",
            "--extracted-archive-dir",
            "/tmp/extracted",
            "--write-evidence",
            "/tmp/evidence",
            "--config",
            RUSTC_WRAPPER_OVERRIDE,
        ]),
        strings(&[
            "--lane",
            "NoDefaultBackend",
            "--extracted-archive-dir",
            "/tmp/extracted",
            "--write-evidence",
            "/tmp/evidence",
        ]),
        strings(&[
            "--lane",
            "DefaultWorkspace",
            "--extract-to",
            "/tmp/extracted",
            "--write-evidence",
            "/tmp/evidence",
        ]),
        strings(&[
            "--verify-evidence",
            "/tmp/evidence",
            "--extracted-archive-dir",
            "/tmp/extracted",
        ]),
        strings(&[
            "--verify-evidence",
            "/tmp/evidence",
            "--test-list-json",
            "/tmp/list.json",
        ]),
        strings(&["--test-list-json", "/tmp/list.json"]),
        strings(&[
            "--lane",
            "DefaultWorkspace",
            "--test-list-json=",
            "--write-evidence",
            "/tmp/evidence",
        ]),
        strings(&[
            "--lane",
            "DefaultWorkspace",
            "--test-list-json",
            "/tmp/a.json",
            "--test-list-json",
            "/tmp/b.json",
            "--write-evidence",
            "/tmp/evidence",
        ]),
    ] {
        assert!(
            matches!(parse_cli_args(&bad), Err(AdapterError::InvalidArgs(_))),
            "expected InvalidArgs for {bad:?}"
        );
    }
}

#[test]
fn archive_and_partition_commands_remap_workspace_and_scope_partition_to_run() {
    let archive = Path::new("/tmp/linux-nextest-archive.tar.zst");
    let extract_dir = Path::new("/tmp/extracted-archive");
    let workspace = Path::new("/workspace");
    let partition = PartitionSpec {
        strategy: PartitionStrategy::Count,
        index: 3,
        total: 4,
    };

    let extract_source = ArchiveSource::Extract {
        archive_file: archive,
        extract_to: extract_dir,
        workspace_root: workspace,
    };
    let list = list_command_with_archive(
        RunKind::DefaultWorkspace,
        PackageScope::Workspace,
        FeatureSelection::Default,
        "default()",
        &[],
        Some(extract_source),
    );
    assert!(list
        .windows(2)
        .any(|w| w[0] == "--archive-file" && w[1] == archive));
    assert!(list
        .windows(2)
        .any(|w| w[0] == "--extract-to" && w[1] == extract_dir));
    assert!(list
        .windows(2)
        .any(|w| w[0] == "--workspace-remap" && w[1] == workspace));
    assert!(!list.iter().any(|arg| arg == "--locked"));
    assert!(!list.iter().any(|arg| arg == "--workspace"));
    assert!(!list.iter().any(|arg| arg == "--partition"));

    let reused_source = extract_source.into_reused();
    let expected_cargo_meta = extract_dir.join("target/nextest/cargo-metadata.json");
    let expected_bin_meta = extract_dir.join("target/nextest/binaries-metadata.json");
    let expected_target_dir = extract_dir.join("target");

    let reused_list = list_command_with_archive(
        RunKind::ProductionRefusals,
        PackageScope::Workspace,
        FeatureSelection::Default,
        "default()",
        &[],
        Some(reused_source),
    );
    assert!(!reused_list.iter().any(|arg| arg == "--archive-file"));
    assert!(!reused_list.iter().any(|arg| arg == "--extract-to"));
    assert!(reused_list
        .windows(2)
        .any(|w| w[0] == "--cargo-metadata" && w[1] == expected_cargo_meta));
    assert!(reused_list
        .windows(2)
        .any(|w| w[0] == "--binaries-metadata" && w[1] == expected_bin_meta));
    assert!(reused_list
        .windows(2)
        .any(|w| w[0] == "--target-dir-remap" && w[1] == expected_target_dir));
    assert!(reused_list
        .windows(2)
        .any(|w| w[0] == "--workspace-remap" && w[1] == workspace));
    assert!(!reused_list.iter().any(|arg| arg == "--locked"));

    let run = run_command_with_options(
        RunKind::DefaultWorkspace,
        PackageScope::Workspace,
        FeatureSelection::Default,
        "default()",
        &[],
        true,
        Some(reused_source),
        Some(partition),
    );
    assert!(run.windows(2).any(|w| w[0] == "--profile" && w[1] == "ci"));
    assert!(!run.iter().any(|arg| arg == "--archive-file"));
    assert!(!run.iter().any(|arg| arg == "--extract-to"));
    assert!(run
        .windows(2)
        .any(|w| w[0] == "--cargo-metadata" && w[1] == expected_cargo_meta));
    assert!(run
        .windows(2)
        .any(|w| w[0] == "--binaries-metadata" && w[1] == expected_bin_meta));
    assert!(run
        .windows(2)
        .any(|w| w[0] == "--target-dir-remap" && w[1] == expected_target_dir));
    assert!(run
        .windows(2)
        .any(|w| w[0] == "--workspace-remap" && w[1] == workspace));
    assert!(run
        .windows(2)
        .any(|w| w[0] == "--partition" && w[1] == "count:3/4"));
    assert!(!run.iter().any(|arg| arg == "--locked"));
    assert!(!run.iter().any(|arg| arg == "--workspace"));
}

#[test]
fn archive_lane_extracts_on_list_and_reuses_metadata_on_run() {
    let dir = temp_evidence_dir("extract-once");
    let status = success_exit_status();
    let entries = [("pqvcs-server-core::pqvcs_server_core$sharded::t1", false)];
    let mut seen_cmds: Vec<Vec<String>> = Vec::new();
    let mut runner = |args: Vec<OsString>, libtest_json: bool, extra_env: &[(&str, &str)]| {
        assert!(extra_env.is_empty());
        let cmd: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let stdout = if cmd[1] == "list" {
            assert!(!libtest_json);
            list_json_with_ignored(&entries)
        } else {
            assert!(libtest_json);
            execution_json(&[entries[0].0])
        };
        seen_cmds.push(cmd);
        Ok(Output {
            status,
            stdout: stdout.into_bytes(),
            stderr: Vec::new(),
        })
    };

    let archive = ArchiveSource::Extract {
        archive_file: Path::new("/tmp/a.tar.zst"),
        extract_to: Path::new("/tmp/extracted"),
        workspace_root: Path::new("/workspace"),
    };
    let summary = write_lane_evidence_with_runner(
        RunKind::DefaultWorkspace,
        Some(archive),
        None,
        Some(PartitionSpec {
            strategy: PartitionStrategy::Count,
            index: 1,
            total: 4,
        }),
        &dir,
        &[],
        true,
        &mut runner,
    )
    .unwrap();
    assert!(summary.output_path.exists());
    assert_eq!(seen_cmds.len(), 2);

    let list_cmd = &seen_cmds[0];
    assert_eq!(list_cmd[1], "list");
    assert!(list_cmd
        .windows(2)
        .any(|w| w[0] == "--archive-file" && w[1] == "/tmp/a.tar.zst"));
    assert!(list_cmd
        .windows(2)
        .any(|w| w[0] == "--extract-to" && w[1] == "/tmp/extracted"));

    let run_cmd = &seen_cmds[1];
    assert_eq!(run_cmd[1], "run");
    assert!(!run_cmd.iter().any(|arg| arg == "--archive-file"));
    assert!(!run_cmd.iter().any(|arg| arg == "--extract-to"));
    assert!(run_cmd.iter().any(|arg| arg == "--cargo-metadata"));
    assert!(run_cmd.iter().any(|arg| arg == "--binaries-metadata"));
    assert!(run_cmd.iter().any(|arg| arg == "--target-dir-remap"));
    assert!(run_cmd
        .windows(2)
        .any(|w| w[0] == "--workspace-remap" && w[1] == "/workspace"));

    let _ = fs::remove_dir_all(&dir);
}

fn list_json_with_ignored(entries: &[(&str, bool)]) -> String {
    let mut grouped = BTreeMap::<(&str, &str), Vec<(&str, bool)>>::new();
    for (test_id, ignored) in entries {
        let (binary_part, selector) = test_id.split_once('$').unwrap();
        let (package, binary) = binary_part.split_once("::").unwrap();
        grouped
            .entry((package, binary))
            .or_default()
            .push((selector, *ignored));
    }
    let mut suites = serde_json::Map::new();
    for ((package, binary), selectors) in grouped {
        let mut testcases = serde_json::Map::new();
        for (selector, ignored) in selectors {
            testcases.insert(
                selector.to_owned(),
                serde_json::json!({
                    "ignored": ignored,
                    "filter-match": {"status": "matches"}
                }),
            );
        }
        suites.insert(
            format!("{package}/{binary}"),
            serde_json::json!({
                "package-name": package,
                "binary-name": binary,
                "testcases": testcases,
            }),
        );
    }
    serde_json::json!({
        "test-count": entries.len(),
        "rust-suites": suites,
    })
    .to_string()
}

fn emit_full_sharded_evidence(dir: &Path) {
    let status = success_exit_status();

    let default_entries = [
        ("pqvcs-server-core::pqvcs_server_core$sharded::t1", false),
        ("pqvcs-server-core::pqvcs_server_core$sharded::t2", false),
        ("pqvcs-server-core::pqvcs_server_core$sharded::t3", false),
        ("pqvcs-server-core::pqvcs_server_core$sharded::t4", false),
        (
            "pqvcs-server-core::pqvcs_server_core$sharded::ignored_t5",
            true,
        ),
    ];

    for shard_index in 1..=4u32 {
        let mut runner = |args: Vec<OsString>, libtest_json: bool, extra_env: &[(&str, &str)]| {
            assert!(extra_env.is_empty());
            let cmd: Vec<String> = args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            let stdout = if cmd[1] == "list" {
                assert!(!libtest_json);
                list_json_with_ignored(&default_entries)
            } else {
                assert!(libtest_json);
                let mut out = execution_json(&[default_entries[(shard_index - 1) as usize].0]);
                if shard_index == 4 {
                    // Compile-time ignored test started without terminal event on shard 4.
                    out.push_str(&format!(
                        "{{\"type\":\"test\",\"event\":\"started\",\"name\":\"{}\"}}\n",
                        default_entries[4].0
                    ));
                }
                out
            };
            Ok(Output {
                status,
                stdout: stdout.into_bytes(),
                stderr: Vec::new(),
            })
        };
        let summary = write_lane_evidence_with_runner(
            RunKind::DefaultWorkspace,
            Some(ArchiveSource::Extract {
                archive_file: Path::new("/tmp/a.tar.zst"),
                extract_to: Path::new("/tmp/extracted"),
                workspace_root: Path::new("/workspace"),
            }),
            None,
            Some(PartitionSpec {
                strategy: PartitionStrategy::Count,
                index: shard_index,
                total: 4,
            }),
            dir,
            &[],
            true,
            &mut runner,
        )
        .unwrap();
        assert_eq!(summary.listed_tests, 5);
        assert_eq!(summary.outcomes, 1);
        assert!(summary.output_path.exists());
    }

    for lane in [
        RunKind::ProductionRefusals,
        RunKind::NoDefaultBackend,
        RunKind::FaultInjection,
    ] {
        let mut runner = |args: Vec<OsString>, _libtest_json: bool, extra_env: &[(&str, &str)]| {
            let cmd: Vec<String> = args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            if cmd[1] == "run" && lane == RunKind::FaultInjection {
                assert_eq!(extra_env, lane_run_env(RunKind::FaultInjection, true));
            } else {
                assert!(extra_env.is_empty());
            }
            let selector = cmd
                .windows(2)
                .find(|w| w[0] == "-E")
                .map(|w| w[1].as_str())
                .unwrap();
            let tests = selector_tests(selector);
            let stdout = if cmd[1] == "list" {
                list_json(&tests)
            } else {
                execution_json(&tests)
            };
            Ok(Output {
                status,
                stdout: stdout.into_bytes(),
                stderr: Vec::new(),
            })
        };
        let archive = if lane == RunKind::ProductionRefusals {
            Some(ArchiveSource::Extracted {
                extracted_dir: Path::new("/tmp/extracted"),
                workspace_root: Path::new("/workspace"),
            })
        } else {
            None
        };
        let summary =
            write_lane_evidence_with_runner(lane, archive, None, None, dir, &[], true, &mut runner)
                .unwrap();
        assert!(summary.output_path.exists());
    }
}

#[test]
fn sharded_default_workspace_and_secondary_lanes_verify_end_to_end() {
    let dir = temp_evidence_dir("valid-sharded");
    emit_full_sharded_evidence(&dir);

    let verified = verify_evidence_dir(&dir).unwrap();
    assert_eq!(verified.runs, 4);
    assert_eq!(verified.selectors, 18);
    assert_eq!(verified.executable_tests, 17);
    assert_eq!(verified.ignored_tests, 1);
    assert_eq!(verified.feature_refusals, 9);
    assert_eq!(verified.startup_refusals, 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_evidence_refuses_missing_shard_file() {
    let dir = temp_evidence_dir("missing-shard");
    emit_full_sharded_evidence(&dir);
    fs::remove_file(dir.join("default-workspace-shard-3-of-4.json")).unwrap();

    let err = verify_evidence_dir(&dir).unwrap_err();
    assert!(
        err.to_string().contains("missing shard 3 of 4"),
        "unexpected error: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_evidence_refuses_missing_outcome_duplicate_outcome_and_unlisted_test() {
    // 1. Missing outcome from shard 2.
    let dir = temp_evidence_dir("missing-outcome");
    emit_full_sharded_evidence(&dir);
    let shard2_path = dir.join("default-workspace-shard-2-of-4.json");
    let mut shard2: Value =
        serde_json::from_str(&fs::read_to_string(&shard2_path).unwrap()).unwrap();
    shard2["outcomes"] = json!([]);
    fs::write(&shard2_path, serde_json::to_vec_pretty(&shard2).unwrap()).unwrap();
    let err = verify_evidence_dir(&dir).unwrap_err();
    assert!(
        matches!(err, AdapterError::Qualification(_))
            && err.to_string().contains("missing_outcomes=1"),
        "unexpected error: {err}"
    );
    let _ = fs::remove_dir_all(&dir);

    // 2. Duplicate outcome across shard 1 and shard 2.
    let dir = temp_evidence_dir("duplicate-outcome");
    emit_full_sharded_evidence(&dir);
    let shard2_path = dir.join("default-workspace-shard-2-of-4.json");
    let mut shard2: Value =
        serde_json::from_str(&fs::read_to_string(&shard2_path).unwrap()).unwrap();
    shard2["outcomes"].as_array_mut().unwrap().push(json!({
        "test_id": "pqvcs-server-core::pqvcs_server_core$sharded::t1",
        "status": "passed",
    }));
    fs::write(&shard2_path, serde_json::to_vec_pretty(&shard2).unwrap()).unwrap();
    let err = verify_evidence_dir(&dir).unwrap_err();
    assert!(
        matches!(err, AdapterError::Qualification(_))
            && err.to_string().contains("duplicate_outcomes=1"),
        "unexpected error: {err}"
    );
    let _ = fs::remove_dir_all(&dir);

    // 3. Unlisted outcome in shard 1.
    let dir = temp_evidence_dir("unlisted-outcome");
    emit_full_sharded_evidence(&dir);
    let shard1_path = dir.join("default-workspace-shard-1-of-4.json");
    let mut shard1: Value =
        serde_json::from_str(&fs::read_to_string(&shard1_path).unwrap()).unwrap();
    shard1["outcomes"].as_array_mut().unwrap().push(json!({
        "test_id": "pqvcs-server-core::pqvcs_server_core$sharded::phantom",
        "status": "passed",
    }));
    fs::write(&shard1_path, serde_json::to_vec_pretty(&shard1).unwrap()).unwrap();
    let err = verify_evidence_dir(&dir).unwrap_err();
    assert!(
        matches!(err, AdapterError::Qualification(_))
            && err.to_string().contains("unlisted_outcomes=1"),
        "unexpected error: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_evidence_refuses_corrupted_json_and_nonzero_exit_status() {
    let dir = temp_evidence_dir("corrupt-json");
    emit_full_sharded_evidence(&dir);
    fs::write(dir.join("corrupt.json"), b"{not valid json").unwrap();
    let err = verify_evidence_dir(&dir).unwrap_err();
    assert!(matches!(err, AdapterError::Evidence { .. }));
    let _ = fs::remove_dir_all(&dir);

    let dir = temp_evidence_dir("nonzero-exit");
    emit_full_sharded_evidence(&dir);
    let shard1_path = dir.join("default-workspace-shard-1-of-4.json");
    let mut shard1: Value =
        serde_json::from_str(&fs::read_to_string(&shard1_path).unwrap()).unwrap();
    shard1["exit_success"] = json!(false);
    shard1["exit_status"] = json!("exit status: 100");
    fs::write(&shard1_path, serde_json::to_vec_pretty(&shard1).unwrap()).unwrap();
    let err = verify_evidence_dir(&dir).unwrap_err();
    assert!(matches!(err, AdapterError::CommandFailed { .. }));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sharded_compile_time_ignored_skips_collapse_across_shards_while_preserving_faults() {
    let ignored_id = "pqvcs-server-core::pqvcs_server_core$sharded::ignored_t5";

    // 1. All 4 shards emit `skipped` for a compile-time `#[ignore]` test
    // (matching real `cargo nextest run --partition count:<k>/4 --run-ignored default`).
    let dir = temp_evidence_dir("ignored-all-shards");
    emit_full_sharded_evidence(&dir);
    for shard_index in 1..=4u32 {
        let shard_path = dir.join(format!("default-workspace-shard-{shard_index}-of-4.json"));
        let mut shard: Value =
            serde_json::from_str(&fs::read_to_string(&shard_path).unwrap()).unwrap();
        shard["outcomes"].as_array_mut().unwrap().push(json!({
            "test_id": ignored_id,
            "status": "skipped",
        }));
        shard["started_test_ids"]
            .as_array_mut()
            .unwrap()
            .push(json!(ignored_id));
        fs::write(&shard_path, serde_json::to_vec_pretty(&shard).unwrap()).unwrap();
    }
    let verified = verify_evidence_dir(&dir).unwrap();
    assert_eq!(verified.runs, 4);
    assert_eq!(verified.ignored_tests, 1);
    assert_eq!(verified.executable_tests, 17);

    // 2. If a shard reports `passed` for the compile-time ignored test while
    // other shards report `skipped`, promotion must still be refused.
    let shard2_path = dir.join("default-workspace-shard-2-of-4.json");
    let mut shard2: Value =
        serde_json::from_str(&fs::read_to_string(&shard2_path).unwrap()).unwrap();
    shard2["outcomes"].as_array_mut().unwrap().push(json!({
        "test_id": ignored_id,
        "status": "passed",
    }));
    fs::write(&shard2_path, serde_json::to_vec_pretty(&shard2).unwrap()).unwrap();
    let err = verify_evidence_dir(&dir).unwrap_err();
    assert!(
        matches!(err, AdapterError::Qualification(_))
            && err.to_string().contains("duplicate_outcomes=1"),
        "unexpected error: {err}"
    );
    let _ = fs::remove_dir_all(&dir);

    // 3. Duplicate `skipped` for the compile-time ignored test within a single
    // shard must still be refused.
    let dir = temp_evidence_dir("ignored-dup-in-shard");
    emit_full_sharded_evidence(&dir);
    let shard1_path = dir.join("default-workspace-shard-1-of-4.json");
    let mut shard1: Value =
        serde_json::from_str(&fs::read_to_string(&shard1_path).unwrap()).unwrap();
    for _ in 0..2 {
        shard1["outcomes"].as_array_mut().unwrap().push(json!({
            "test_id": ignored_id,
            "status": "skipped",
        }));
    }
    fs::write(&shard1_path, serde_json::to_vec_pretty(&shard1).unwrap()).unwrap();
    let err = verify_evidence_dir(&dir).unwrap_err();
    assert!(
        matches!(err, AdapterError::Qualification(_))
            && err.to_string().contains("duplicate_outcomes=1"),
        "unexpected error: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

fn write_archive_binaries_metadata(extracted_dir: &Path, test_ids: &[&str]) {
    let mut rust_binaries = serde_json::Map::new();
    for test_id in test_ids {
        let (binary_part, _) = test_id.split_once('$').unwrap();
        let (package, binary) = binary_part.split_once("::").unwrap();
        let binary_id = format!("{package}/{binary}");
        rust_binaries.insert(
            binary_id.clone(),
            json!({
                "binary-id": binary_id,
                "binary-name": binary,
                "package-id": format!("{package} 0.1.0"),
            }),
        );
    }
    let nextest_dir = extracted_dir.join("target").join("nextest");
    fs::create_dir_all(&nextest_dir).unwrap();
    fs::write(
        nextest_dir.join("binaries-metadata.json"),
        serde_json::to_vec_pretty(&json!({
            "rust-binaries": rust_binaries,
        }))
        .unwrap(),
    )
    .unwrap();
}

#[test]
fn precomputed_test_list_skips_nextest_list_and_extracts_archive_on_run() {
    let dir = temp_evidence_dir("precomputed-reuse");
    let extract_dir = dir.join("extracted");
    let list_path = dir.join("default-list.json");
    let entries = [("pqvcs-server-core::pqvcs_server_core$sharded::t1", false)];
    fs::write(&list_path, list_json_with_ignored(&entries)).unwrap();

    let status = success_exit_status();
    let mut seen_cmds: Vec<Vec<String>> = Vec::new();
    let mut runner = |args: Vec<OsString>, libtest_json: bool, extra_env: &[(&str, &str)]| {
        let cmd: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            cmd[1], "run",
            "cargo nextest list must not be spawned when --test-list-json is provided"
        );
        assert!(libtest_json);
        assert!(extra_env.is_empty());
        // Simulate archive extraction performed by `nextest run --archive-file --extract-to`.
        write_archive_binaries_metadata(&extract_dir, &[entries[0].0]);
        seen_cmds.push(cmd);
        Ok(Output {
            status,
            stdout: execution_json(&[entries[0].0]).into_bytes(),
            stderr: Vec::new(),
        })
    };

    let archive = ArchiveSource::Extract {
        archive_file: Path::new("/tmp/a.tar.zst"),
        extract_to: &extract_dir,
        workspace_root: Path::new("/workspace"),
    };
    let summary = write_lane_evidence_with_runner(
        RunKind::DefaultWorkspace,
        Some(archive),
        Some(&list_path),
        Some(PartitionSpec {
            strategy: PartitionStrategy::Count,
            index: 1,
            total: 4,
        }),
        &dir,
        &[],
        true,
        &mut runner,
    )
    .unwrap();
    assert_eq!(summary.listed_tests, 1);
    assert_eq!(summary.outcomes, 1);
    assert_eq!(seen_cmds.len(), 1);
    let run_cmd = &seen_cmds[0];
    assert!(run_cmd
        .windows(2)
        .any(|w| w[0] == "--archive-file" && w[1] == "/tmp/a.tar.zst"));
    assert!(run_cmd
        .windows(2)
        .any(|w| w[0] == "--extract-to" && w[1] == extract_dir.to_string_lossy()));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn precomputed_default_list_projects_exact_production_refusals_without_listing() {
    use pqvcs_server_qualification::feature_qualification::PRODUCTION_REFUSAL_TESTS;

    let dir = temp_evidence_dir("precomputed-refusals");
    let extract_dir = dir.join("extracted");
    let list_path = dir.join("workspace-list.json");
    let mut all_tests: Vec<&str> = PRODUCTION_REFUSAL_TESTS
        .iter()
        .map(|test| test.test_id)
        .collect();
    all_tests.push("pqvcs-server-core::pqvcs_server_core$extra::other_default_test");
    fs::write(&list_path, list_json(&all_tests)).unwrap();
    write_archive_binaries_metadata(&extract_dir, &all_tests);

    let status = success_exit_status();
    let pinned_ids: Vec<&str> = PRODUCTION_REFUSAL_TESTS
        .iter()
        .map(|test| test.test_id)
        .collect();
    let mut seen_cmds: Vec<Vec<String>> = Vec::new();
    let mut runner = |args: Vec<OsString>, libtest_json: bool, extra_env: &[(&str, &str)]| {
        let cmd: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(cmd[1], "run");
        assert!(libtest_json);
        assert!(extra_env.is_empty());
        seen_cmds.push(cmd);
        Ok(Output {
            status,
            stdout: execution_json(&pinned_ids).into_bytes(),
            stderr: Vec::new(),
        })
    };

    let summary = write_lane_evidence_with_runner(
        RunKind::ProductionRefusals,
        Some(ArchiveSource::Extracted {
            extracted_dir: &extract_dir,
            workspace_root: Path::new("/workspace"),
        }),
        Some(&list_path),
        None,
        &dir,
        &[],
        true,
        &mut runner,
    )
    .unwrap();
    assert_eq!(seen_cmds.len(), 1);
    assert_eq!(summary.listed_tests, PRODUCTION_REFUSAL_TESTS.len());
    assert_eq!(summary.outcomes, PRODUCTION_REFUSAL_TESTS.len());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn precomputed_test_list_fails_closed_on_missing_malformed_or_mismatched_inputs() {
    let dir = temp_evidence_dir("precomputed-errors");
    let extract_dir = dir.join("extracted");
    let mut runner = |_args: Vec<OsString>,
                      _libtest_json: bool,
                      _extra_env: &[(&str, &str)]|
     -> Result<Output, AdapterError> {
        panic!("runner must not be called when precomputed list validation fails before run");
    };

    // 1. Missing file.
    let missing = dir.join("does-not-exist.json");
    let err = write_lane_evidence_with_runner(
        RunKind::DefaultWorkspace,
        None,
        Some(&missing),
        None,
        &dir,
        &[],
        false,
        &mut runner,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AdapterError::Evidence {
            stream: "test-list",
            ..
        }
    ));

    // 2. Malformed JSON.
    let malformed = dir.join("malformed.json");
    fs::write(&malformed, b"{bad json").unwrap();
    let err = write_lane_evidence_with_runner(
        RunKind::DefaultWorkspace,
        None,
        Some(&malformed),
        None,
        &dir,
        &[],
        false,
        &mut runner,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AdapterError::Evidence {
            stream: "test-list",
            ..
        }
    ));

    // 3. Pre-filtered subset list (has filter-match mismatch) rejected for DefaultWorkspace.
    let subset = dir.join("subset.json");
    fs::write(
        &subset,
        r#"{"test-count":2,"rust-suites":{"pqvcs-server-core/pqvcs_server_core":{"package-name":"pqvcs-server-core","binary-name":"pqvcs_server_core","testcases":{"a::one":{"ignored":false,"filter-match":{"status":"matches"}},"a::two":{"ignored":false,"filter-match":{"status":"mismatch","reason":"expression"}}}}}}"#,
    )
    .unwrap();
    let err = write_lane_evidence_with_runner(
        RunKind::DefaultWorkspace,
        None,
        Some(&subset),
        None,
        &dir,
        &[],
        false,
        &mut runner,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AdapterError::Evidence {
            stream: "test-list",
            ..
        }
    ));

    // 4. Default list missing pinned production-refusal tests rejected for ProductionRefusals.
    let missing_refusals = dir.join("missing-refusals.json");
    fs::write(
        &missing_refusals,
        list_json(&["pqvcs-server-core::pqvcs_server_core$a::one"]),
    )
    .unwrap();
    let err = write_lane_evidence_with_runner(
        RunKind::ProductionRefusals,
        None,
        Some(&missing_refusals),
        None,
        &dir,
        &[],
        false,
        &mut runner,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AdapterError::Evidence {
            stream: "test-list",
            ..
        }
    ));

    // 5. Archive binaries-metadata mismatch rejected before running tests.
    let valid_default = dir.join("valid-default.json");
    fs::write(
        &valid_default,
        list_json(&["pqvcs-server-core::pqvcs_server_core$a::one"]),
    )
    .unwrap();
    write_archive_binaries_metadata(&extract_dir, &["pqvcs-kernel::pqvcs_kernel$other::test"]);
    let err = write_lane_evidence_with_runner(
        RunKind::DefaultWorkspace,
        Some(ArchiveSource::Extracted {
            extracted_dir: &extract_dir,
            workspace_root: Path::new("/workspace"),
        }),
        Some(&valid_default),
        None,
        &dir,
        &[],
        false,
        &mut runner,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AdapterError::Evidence {
            stream: "test-list",
            ..
        }
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn nextest_program_uses_cargo_nextest_directly_for_archive_runs() {
    let nextest_run = vec![OsString::from("nextest"), OsString::from("run")];
    let nextest_list = vec![OsString::from("nextest"), OsString::from("list")];
    let other_cmd = vec![OsString::from("metadata")];

    assert_eq!(nextest_program(true, &nextest_run), "cargo-nextest");
    assert_eq!(nextest_program(true, &nextest_list), "cargo-nextest");
    assert_eq!(nextest_program(true, &other_cmd), "cargo");
    assert_eq!(nextest_program(false, &nextest_run), "cargo");
    assert_eq!(nextest_program(false, &nextest_list), "cargo");
}

#[test]
fn sharded_default_workspace_includes_build_firewall_in_balanced_plan_and_verifies_evidence() {
    let dir = temp_evidence_dir("unpinned-firewall-sharded");
    let extract_dir = dir.join("extracted");
    let status = success_exit_status();

    let shard_tests = [
        "pqvcs-server-core::pqvcs_server_core$sharded::t1",
        "pqvcs-server-core::pqvcs_server_core$sharded::t2",
        "pqvcs-server-core::pqvcs_server_core$sharded::t3",
        "pqvcs-server-core::pqvcs_server_core$sharded::t4",
    ];
    let firewall_tests = [
        "pqvcs-build-firewall::pqvcs_build_firewall$tests::at_c20_offline_graph",
        "pqvcs-build-firewall::pqvcs_build_firewall$tests::approved_graph_matches",
    ];
    let all_default_entries = [
        (shard_tests[0], false),
        (shard_tests[1], false),
        (shard_tests[2], false),
        (shard_tests[3], false),
        (firewall_tests[0], false),
        (firewall_tests[1], false),
        (
            "pqvcs-server-core::pqvcs_server_core$sharded::ignored_t5",
            true,
        ),
    ];

    for shard_index in 1..=4u32 {
        let mut seen_run_cmds: Vec<Vec<String>> = Vec::new();
        let mut runner = |args: Vec<OsString>, libtest_json: bool, extra_env: &[(&str, &str)]| {
            assert!(extra_env.is_empty());
            let cmd: Vec<String> = args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            let stdout = if cmd[1] == "list" {
                assert!(!libtest_json);
                list_json_with_ignored(&all_default_entries)
            } else {
                assert!(libtest_json);
                let selector = cmd
                    .windows(2)
                    .find(|w| w[0] == "-E")
                    .map(|w| w[1].as_str())
                    .unwrap();
                seen_run_cmds.push(cmd.clone());
                assert!(
                    !selector.contains("pqvcs-build-firewall"),
                    "pqvcs-build-firewall must not be excluded or pinned to shard 1: {selector}"
                );
                assert!(cmd
                    .windows(2)
                    .any(|w| w[0] == "--partition" && w[1] == format!("hash:{shard_index}/4")));
                let mut ran = vec![shard_tests[(shard_index - 1) as usize]];
                if shard_index == 2 {
                    ran.push(firewall_tests[0]);
                } else if shard_index == 3 {
                    ran.push(firewall_tests[1]);
                }
                let mut out = execution_json(&ran);
                out.push_str(
                    "{\"type\":\"test\",\"event\":\"started\",\"name\":\"pqvcs-server-core::pqvcs_server_core$sharded::ignored_t5\"}\n\
                     {\"type\":\"test\",\"event\":\"ignored\",\"name\":\"pqvcs-server-core::pqvcs_server_core$sharded::ignored_t5\"}\n",
                );
                out
            };
            Ok(Output {
                status,
                stdout: stdout.into_bytes(),
                stderr: Vec::new(),
            })
        };

        let summary = write_lane_evidence_with_runner(
            RunKind::DefaultWorkspace,
            Some(ArchiveSource::Extract {
                archive_file: Path::new("/tmp/linux-nextest-archive.tar.zst"),
                extract_to: &extract_dir,
                workspace_root: Path::new("/workspace"),
            }),
            None,
            Some(PartitionSpec {
                strategy: PartitionStrategy::Hash,
                index: shard_index,
                total: 4,
            }),
            &dir,
            &[],
            true,
            &mut runner,
        )
        .unwrap();

        assert_eq!(summary.listed_tests, all_default_entries.len());
        assert_eq!(
            seen_run_cmds.len(),
            1,
            "all shards (including shard 1) should run a single partitioned pass"
        );
    }

    for lane in [
        RunKind::ProductionRefusals,
        RunKind::NoDefaultBackend,
        RunKind::FaultInjection,
    ] {
        let mut runner = |args: Vec<OsString>, _libtest_json: bool, _extra_env: &[(&str, &str)]| {
            let cmd: Vec<String> = args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            let selector = cmd
                .windows(2)
                .find(|w| w[0] == "-E")
                .map(|w| w[1].as_str())
                .unwrap();
            let tests = selector_tests(selector);
            let stdout = if cmd[1] == "list" {
                list_json(&tests)
            } else {
                execution_json(&tests)
            };
            Ok(Output {
                status,
                stdout: stdout.into_bytes(),
                stderr: Vec::new(),
            })
        };
        write_lane_evidence_with_runner(lane, None, None, None, &dir, &[], true, &mut runner)
            .unwrap();
    }

    let verified = verify_evidence_dir(&dir).unwrap();
    assert_eq!(verified.runs, 4);
    assert_eq!(verified.selectors, 20);
    assert_eq!(verified.executable_tests, 19);
    assert_eq!(verified.ignored_tests, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hash_partition_cli_parsing_and_nextest_arg_rendering() {
    let parsed = parse_cli_args(&strings(&[
        "--lane",
        "DefaultWorkspace",
        "--archive-file",
        "/tmp/archive.tar.zst",
        "--partition",
        "hash:3/4",
        "--write-evidence",
        "/tmp/evidence",
    ]))
    .unwrap();
    let expected_spec = PartitionSpec {
        strategy: PartitionStrategy::Hash,
        index: 3,
        total: 4,
    };
    assert_eq!(
        parsed,
        CliCommand::WriteLaneEvidence {
            lane: RunKind::DefaultWorkspace,
            archive_file: Some(PathBuf::from("/tmp/archive.tar.zst")),
            extract_to: None,
            extracted_archive_dir: None,
            test_list_json: None,
            partition: Some(expected_spec),
            shard_weights: None,
            evidence_dir: PathBuf::from("/tmp/evidence"),
            cargo_args: Vec::new(),
        }
    );
    assert_eq!(expected_spec.as_arg(), "hash:3/4");
    assert_eq!(
        PartitionSpec::parse("count:2/4").unwrap().as_arg(),
        "count:2/4"
    );

    let run = run_command_with_options(
        RunKind::DefaultWorkspace,
        PackageScope::Workspace,
        FeatureSelection::Default,
        "default()",
        &[],
        true,
        None,
        Some(expected_spec),
    );
    assert!(run
        .windows(2)
        .any(|w| w[0] == "--partition" && w[1] == "hash:3/4"));
}

#[test]
fn lane_evidence_roundtrips_hash_strategy_and_defaults_missing_strategy_to_count() {
    let recorded = RecordedLaneEvidence {
        kind: RunKind::DefaultWorkspace,
        selector: "default()".to_owned(),
        partition: Some(PartitionSpec {
            strategy: PartitionStrategy::Hash,
            index: 2,
            total: 4,
        }),
        exit_success: true,
        exit_status: "exit status: 0".to_owned(),
        diagnostic: String::new(),
        listing: vec![OwnedListedTest {
            test_id: "pqvcs-kernel::pqvcs_kernel$t1".to_owned(),
            ignored: false,
        }],
        events: ExecutionEvents {
            outcomes: vec![OwnedOutcome {
                test_id: "pqvcs-kernel::pqvcs_kernel$t1".to_owned(),
                status: OutcomeStatus::Passed,
            }],
            started_test_ids: BTreeSet::from(["pqvcs-kernel::pqvcs_kernel$t1".to_owned()]),
        },
    };
    let bytes = serialize_lane_evidence(&recorded).unwrap();
    let json_text = String::from_utf8(bytes).unwrap();
    let mut parsed_json: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed_json["partition"]["strategy"], "hash");

    let roundtripped = parse_lane_evidence(&json_text, Path::new("hash.json")).unwrap();
    assert_eq!(roundtripped.partition, recorded.partition);

    // Backward compatibility: legacy evidence without "strategy" defaults to Count.
    parsed_json["partition"]
        .as_object_mut()
        .unwrap()
        .remove("strategy");
    let legacy_text = serde_json::to_string(&parsed_json).unwrap();
    let legacy = parse_lane_evidence(&legacy_text, Path::new("legacy.json")).unwrap();
    assert_eq!(
        legacy.partition,
        Some(PartitionSpec {
            strategy: PartitionStrategy::Count,
            index: 2,
            total: 4,
        })
    );

    // Weighted strategy must roundtrip cleanly.
    parsed_json["partition"]["strategy"] = Value::String("weighted".to_owned());
    let weighted_text = serde_json::to_string(&parsed_json).unwrap();
    let weighted = parse_lane_evidence(&weighted_text, Path::new("weighted.json")).unwrap();
    assert_eq!(
        weighted.partition,
        Some(PartitionSpec {
            strategy: PartitionStrategy::Weighted,
            index: 2,
            total: 4,
        })
    );

    // Unknown strategy must be rejected.
    parsed_json["partition"]["strategy"] = Value::String("unknown".to_owned());
    let bad_text = serde_json::to_string(&parsed_json).unwrap();
    let err = parse_lane_evidence(&bad_text, Path::new("bad.json")).unwrap_err();
    assert!(matches!(
        err,
        AdapterError::Evidence {
            stream: "lane-evidence",
            ..
        }
    ));
}

#[test]
fn verify_evidence_dir_rejects_mixed_partition_strategies_across_shards() {
    let dir = temp_evidence_dir("mixed-strategy");
    let base_record = |strategy: PartitionStrategy, index: u32| RecordedLaneEvidence {
        kind: RunKind::DefaultWorkspace,
        selector: "default()".to_owned(),
        partition: Some(PartitionSpec {
            strategy,
            index,
            total: 2,
        }),
        exit_success: true,
        exit_status: "exit status: 0".to_owned(),
        diagnostic: String::new(),
        listing: vec![
            OwnedListedTest {
                test_id: "pqvcs-kernel::pqvcs_kernel$t1".to_owned(),
                ignored: false,
            },
            OwnedListedTest {
                test_id: "pqvcs-kernel::pqvcs_kernel$t2".to_owned(),
                ignored: false,
            },
        ],
        events: ExecutionEvents {
            outcomes: vec![OwnedOutcome {
                test_id: format!("pqvcs-kernel::pqvcs_kernel$t{index}"),
                status: OutcomeStatus::Passed,
            }],
            started_test_ids: BTreeSet::from([format!("pqvcs-kernel::pqvcs_kernel$t{index}")]),
        },
    };

    let shard1 = serialize_lane_evidence(&base_record(PartitionStrategy::Hash, 1)).unwrap();
    let shard2 = serialize_lane_evidence(&base_record(PartitionStrategy::Count, 2)).unwrap();
    fs::write(dir.join("default-workspace-shard-1-of-2.json"), shard1).unwrap();
    fs::write(dir.join("default-workspace-shard-2-of-2.json"), shard2).unwrap();

    let err = verify_evidence_dir(&dir).unwrap_err();
    assert!(
        matches!(
            &err,
            AdapterError::Evidence {
                stream: "partition",
                detail,
            } if detail.contains("shard strategy mismatch")
        ),
        "expected shard strategy mismatch error, got {err:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}
