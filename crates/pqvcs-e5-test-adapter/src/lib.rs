//! Runner-side adapter for the sans-I/O E5 qualified-test inventory.
//!
//! The adapter owns process effects that `pqvcs-server-core` deliberately does
//! not: it lists and runs `pqvcs-server-core` tests via `cargo nextest`, parses
//! the machine-readable evidence, and passes the evidence to the core
//! comparator.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::process::Output;

use pqvcs_nextest_adapter_common::{
    decode_utf8, os_args, parse_test_events, parse_test_list as parse_nextest_list,
    run_cargo as run_cargo_process, TestEventKind,
};
use pqvcs_server_qualification::e5_test_inventory::{
    m4_e5_test_inventory, ExecutionError, ExecutionVerification, FeatureInventory, InventoryError,
    TestExecution, TestStatus, EXECUTION_SCHEMA_VERSION,
};

const PACKAGES: &[&str] = &["pqvcs-server-core", "pqvcs-server-qualification"];

fn is_expected_binary(binary: &str) -> bool {
    PACKAGES.iter().any(|package| {
        binary
            .strip_prefix(package)
            .is_some_and(|rest| rest.starts_with("::"))
    })
}

fn package_filter() -> String {
    PACKAGES
        .iter()
        .map(|package| format!("package({package})"))
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Execution scope and filter options for the E5 test adapter.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExecutionOptions {
    /// Pass `--workspace` instead of `-p pqvcs-server-core` to `cargo nextest`
    /// so callers sharing a workspace build keep feature-unification
    /// fingerprints aligned.
    pub workspace_build: bool,
    /// Keep `cargo nextest list` unfiltered across `pqvcs-server-core`, but
    /// narrow `cargo nextest run` to the E5 inventory module prefixes.
    pub e5_only: bool,
    /// Optional nextest profile name to pass via `--profile <name>` to
    /// `cargo nextest run`. When `None`, `verify_execution_with_options` falls
    /// back to `NEXTEST_PROFILE` if non-empty, or `"ci"` when `CI` is non-empty.
    pub nextest_profile: Option<String>,
}

/// Parse adapter flags (`--workspace-build`, `--e5-only`, `--profile <name>`,
/// `--profile=<name>`) and return the remaining arguments to forward to
/// `cargo nextest`.
///
/// Any arguments after a literal `--` delimiter are forwarded verbatim to Cargo.
pub fn parse_cli_args(args: &[String]) -> Result<(ExecutionOptions, Vec<String>), AdapterError> {
    let mut options = ExecutionOptions::default();
    let mut cargo_args = Vec::new();
    let mut passthrough = false;
    let mut iter = args.iter();

    while let Some(arg) = iter.next() {
        if passthrough {
            cargo_args.push(arg.clone());
            continue;
        }
        match arg.as_str() {
            "--workspace-build" => options.workspace_build = true,
            "--e5-only" => options.e5_only = true,
            "--profile" => {
                let value = iter.next().ok_or_else(|| {
                    AdapterError::InvalidArgs("--profile requires a profile name".to_owned())
                })?;
                if value.is_empty() || value.starts_with('-') {
                    return Err(AdapterError::InvalidArgs(format!(
                        "--profile requires a valid profile name, got {value:?}"
                    )));
                }
                options.nextest_profile = Some(value.clone());
            }
            "--" => passthrough = true,
            _ => {
                if let Some(value) = arg.strip_prefix("--profile=") {
                    if value.is_empty() || value.starts_with('-') {
                        return Err(AdapterError::InvalidArgs(format!(
                            "--profile= requires a valid profile name, got {value:?}"
                        )));
                    }
                    options.nextest_profile = Some(value.to_owned());
                } else {
                    cargo_args.push(arg.clone());
                }
            }
        }
    }

    Ok((options, cargo_args))
}

/// Resolve the effective nextest profile from explicit options and environment
/// values (`NEXTEST_PROFILE`, then `CI`).
pub fn resolve_nextest_profile(
    explicit: Option<&str>,
    nextest_profile_env: Option<&str>,
    ci_env: Option<&str>,
) -> Option<String> {
    if let Some(profile) = explicit.filter(|value| !value.is_empty()) {
        return Some(profile.to_owned());
    }
    if let Some(profile) = nextest_profile_env.filter(|value| !value.is_empty()) {
        return Some(profile.to_owned());
    }
    if ci_env.is_some_and(|value| !value.is_empty()) {
        return Some("ci".to_owned());
    }
    None
}

fn resolve_nextest_profile_from_env(explicit: Option<&str>) -> Option<String> {
    let nextest_profile_env = std::env::var("NEXTEST_PROFILE").ok();
    let ci_env = std::env::var_os("CI").filter(|value| !value.is_empty());
    resolve_nextest_profile(
        explicit,
        nextest_profile_env.as_deref(),
        ci_env.as_ref().map(|_| "1"),
    )
}

/// One parsed final test execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedExecution {
    /// Exact module-qualified Rust test selector.
    pub selector: String,
    /// Final execution state.
    pub status: TestStatus,
}

/// Adapter failure before or during execution comparison.
#[derive(Debug)]
pub enum AdapterError {
    /// Invalid adapter CLI arguments.
    InvalidArgs(String),
    /// Launching a cargo/nextest subprocess failed.
    Io {
        /// Operation being performed.
        action: &'static str,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// A cargo/nextest process exited unsuccessfully.
    CommandFailed {
        /// Command phase.
        phase: &'static str,
        /// Process exit status.
        status: String,
    },
    /// Machine-readable evidence was malformed.
    Evidence {
        /// Evidence phase.
        phase: &'static str,
        /// Detailed parse/shape error.
        detail: String,
    },
    /// The canonical inventory did not compile.
    Inventory(InventoryError),
    /// Actual evidence did not satisfy the comparator.
    Execution(ExecutionError),
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgs(detail) => {
                write!(f, "E5 test adapter invalid arguments: {detail}")
            }
            Self::Io { action, source } => {
                write!(f, "E5 test adapter I/O error during {action}: {source}")
            }
            Self::CommandFailed { phase, status } => {
                write!(f, "E5 test adapter command failed during {phase}: {status}")
            }
            Self::Evidence { phase, detail } => {
                write!(f, "E5 test adapter malformed {phase} evidence: {detail}")
            }
            Self::Inventory(error) => write!(f, "{error}"),
            Self::Execution(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for AdapterError {}

impl From<InventoryError> for AdapterError {
    fn from(error: InventoryError) -> Self {
        Self::Inventory(error)
    }
}

impl From<ExecutionError> for AdapterError {
    fn from(error: ExecutionError) -> Self {
        Self::Execution(error)
    }
}

fn run_cargo(args: Vec<OsString>, libtest_json: bool) -> Result<Output, AdapterError> {
    run_cargo_process(args, libtest_json).map_err(|source| AdapterError::Io {
        action: "cargo process launch",
        source,
    })
}

fn require_success(output: &Output, phase: &'static str) -> Result<(), AdapterError> {
    if output.status.success() {
        Ok(())
    } else {
        Err(AdapterError::CommandFailed {
            phase,
            status: output.status.to_string(),
        })
    }
}

fn evidence_error(phase: &'static str, detail: impl Into<String>) -> AdapterError {
    AdapterError::Evidence {
        phase,
        detail: detail.into(),
    }
}

/// Parse `cargo nextest list --message-format json` output into exact
/// `pqvcs-server-core` test selectors.
pub fn parse_test_list(input: &str) -> Result<Vec<String>, AdapterError> {
    let suites = parse_nextest_list(input).map_err(|detail| evidence_error("test-list", detail))?;

    let mut tests = Vec::new();
    let mut matched_packages = BTreeSet::new();
    for suite in suites {
        if let Some(&expected_package) = PACKAGES.iter().find(|&&pkg| pkg == suite.package_name) {
            matched_packages.insert(expected_package);
            tests.extend(suite.testcases.into_iter().map(|tc| tc.selector));
        }
    }
    for &package in PACKAGES {
        if !matched_packages.contains(package) {
            return Err(evidence_error(
                "test-list",
                format!("no rust-suites entry for package {package}"),
            ));
        }
    }
    Ok(tests)
}

/// Parse final per-test events from nextest `libtest-json-plus` output.
pub fn parse_execution_results(input: &str) -> Result<Vec<ParsedExecution>, AdapterError> {
    let events = parse_test_events(input).map_err(|detail| evidence_error("execution", detail))?;
    let mut executions = Vec::new();
    for event in events {
        let status = match event.kind {
            TestEventKind::Started => continue,
            TestEventKind::Ok => TestStatus::Passed,
            TestEventKind::Failed | TestEventKind::Timeout => TestStatus::Failed,
            TestEventKind::Ignored => TestStatus::Skipped,
        };
        let name = event.name.as_deref().ok_or_else(|| {
            evidence_error(
                "execution",
                format!("line {}: missing name", event.line_number),
            )
        })?;
        let (binary, selector) = name.split_once('$').ok_or_else(|| {
            evidence_error(
                "execution",
                format!(
                    "line {}: name lacks nextest binary separator",
                    event.line_number
                ),
            )
        })?;
        if !is_expected_binary(binary) {
            return Err(evidence_error(
                "execution",
                format!(
                    "line {}: unexpected test binary {binary}",
                    event.line_number
                ),
            ));
        }
        executions.push(ParsedExecution {
            selector: selector.to_owned(),
            status,
        });
    }
    Ok(executions)
}

/// Build the `cargo` argument vector for `cargo nextest list`.
///
/// The listing command always keeps `--ignore-default-filter` unfiltered so
/// `compare_execution` still catches any uninventoried test added to an E5
/// module.
pub fn build_list_args(options: &ExecutionOptions, cargo_args: &[String]) -> Vec<OsString> {
    let mut list_args = os_args(&["nextest", "list", "--locked"]);
    if options.workspace_build {
        list_args.push(OsString::from("--workspace"));
    } else {
        for package in PACKAGES {
            list_args.extend(os_args(&["-p", package]));
        }
    }
    list_args.extend(os_args(&[
        "--ignore-default-filter",
        "--message-format",
        "json",
    ]));
    list_args.extend(cargo_args.iter().map(OsString::from));
    list_args
}

/// Build the nextest filterset expression for `cargo nextest run`.
///
/// When `options.e5_only` is false, all tests in `pqvcs-server-core` are
/// selected. When `options.e5_only` is true, selection narrows to the union of
/// the module prefixes declared in `inventory.features()` within
/// `pqvcs-server-core`.
pub fn build_run_filter(options: &ExecutionOptions, inventory: &FeatureInventory) -> String {
    let packages = package_filter();
    if !options.e5_only {
        return packages;
    }
    let mut seen = BTreeSet::new();
    let mut clauses = Vec::new();
    for (_, feature) in inventory.features() {
        if seen.insert(feature.module) {
            clauses.push(format!("test(/^{}::/)", feature.module));
        }
    }
    if clauses.is_empty() {
        packages
    } else {
        format!("({packages}) & ({})", clauses.join(" | "))
    }
}

/// Build the `cargo` argument vector for `cargo nextest run`.
pub fn build_run_args(
    options: &ExecutionOptions,
    inventory: &FeatureInventory,
    cargo_args: &[String],
) -> Vec<OsString> {
    let mut run_args = os_args(&["nextest", "run", "--locked"]);
    if let Some(profile) = options
        .nextest_profile
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        run_args.push(OsString::from("--profile"));
        run_args.push(OsString::from(profile));
    }
    if options.workspace_build {
        run_args.push(OsString::from("--workspace"));
    } else {
        for package in PACKAGES {
            run_args.extend(os_args(&["-p", package]));
        }
    }
    let filter = build_run_filter(options, inventory);
    run_args.extend(os_args(&["--ignore-default-filter", "-E"]));
    run_args.push(OsString::from(filter));
    run_args.extend(os_args(&[
        "--retries",
        "0",
        "--no-fail-fast",
        "--message-format",
        "libtest-json-plus",
        "--message-format-version",
        "0.1",
    ]));
    run_args.extend(cargo_args.iter().map(OsString::from));
    run_args
}

/// List, run and compare `pqvcs-server-core` test evidence with explicit
/// build-scope and filter options.
///
/// `cargo_args` are forwarded to both `nextest list` and `nextest run` so
/// check scripts' `--config` and `--features` flags keep build fingerprints
/// aligned.
pub fn verify_execution_with_options(
    options: &ExecutionOptions,
    cargo_args: &[String],
) -> Result<ExecutionVerification, AdapterError> {
    let inventory = m4_e5_test_inventory()?;
    let mut effective_options = options.clone();
    effective_options.nextest_profile =
        resolve_nextest_profile_from_env(options.nextest_profile.as_deref());

    let list_args = build_list_args(&effective_options, cargo_args);
    let list_output = run_cargo(list_args, false)?;
    require_success(&list_output, "test list")?;
    let list_json =
        decode_utf8(list_output.stdout).map_err(|detail| evidence_error("test-list", detail))?;
    let listing = parse_test_list(&list_json)?;

    let run_args = build_run_args(&effective_options, &inventory, cargo_args);
    let run_output = run_cargo(run_args, true)?;
    let run_status = run_output.status;
    let run_json =
        decode_utf8(run_output.stdout).map_err(|detail| evidence_error("execution", detail))?;
    let parsed = parse_execution_results(&run_json)?;

    let listing_refs: Vec<&str> = listing.iter().map(String::as_str).collect();
    let executions: Vec<TestExecution<'_>> = parsed
        .iter()
        .map(|execution| TestExecution {
            selector: execution.selector.as_str(),
            status: execution.status,
        })
        .collect();
    let verification =
        inventory.compare_execution(EXECUTION_SCHEMA_VERSION, &listing_refs, &executions)?;
    if !run_status.success() {
        return Err(AdapterError::CommandFailed {
            phase: "test run",
            status: run_status.to_string(),
        });
    }
    Ok(verification)
}

/// List, run and compare `pqvcs-server-core` test evidence using the default
/// package-scoped options (`-p pqvcs-server-core`, all `pqvcs-server-core`
/// tests).
pub fn verify_execution(cargo_args: &[String]) -> Result<ExecutionVerification, AdapterError> {
    verify_execution_with_options(&ExecutionOptions::default(), cargo_args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    fn as_str_vec(args: &[OsString]) -> Vec<String> {
        args.iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn parse_cli_args_defaults_to_package_scope_and_all_server_core_tests() {
        let (options, cargo_args) = parse_cli_args(&[]).unwrap();
        assert_eq!(
            options,
            ExecutionOptions {
                workspace_build: false,
                e5_only: false,
                nextest_profile: None,
            }
        );
        assert!(cargo_args.is_empty());
    }

    #[test]
    fn parse_cli_args_extracts_adapter_flags_and_preserves_cargo_args() {
        let input = strings(&[
            "--workspace-build",
            "--e5-only",
            "--profile",
            "ci",
            "--config",
            "build.rustc-wrapper=''",
            "--features",
            "pqvcs-kernel/mldsa-context",
        ]);
        let (options, cargo_args) = parse_cli_args(&input).unwrap();
        assert_eq!(
            options,
            ExecutionOptions {
                workspace_build: true,
                e5_only: true,
                nextest_profile: Some("ci".to_owned()),
            }
        );
        assert_eq!(
            cargo_args,
            strings(&[
                "--config",
                "build.rustc-wrapper=''",
                "--features",
                "pqvcs-kernel/mldsa-context",
            ])
        );
    }

    #[test]
    fn parse_cli_args_parses_equals_profile_flag() {
        let input = strings(&["--profile=ci", "--features", "pqvcs-kernel/mldsa-context"]);
        let (options, cargo_args) = parse_cli_args(&input).unwrap();
        assert_eq!(
            options,
            ExecutionOptions {
                workspace_build: false,
                e5_only: false,
                nextest_profile: Some("ci".to_owned()),
            }
        );
        assert_eq!(
            cargo_args,
            strings(&["--features", "pqvcs-kernel/mldsa-context"])
        );
    }

    #[test]
    fn parse_cli_args_rejects_missing_or_empty_profile_value() {
        assert!(parse_cli_args(&strings(&["--profile"])).is_err());
        assert!(parse_cli_args(&strings(&["--profile", ""])).is_err());
        assert!(parse_cli_args(&strings(&["--profile", "--", "--features", "x"])).is_err());
        assert!(parse_cli_args(&strings(&["--profile", "--e5-only"])).is_err());
        assert!(parse_cli_args(&strings(&["--profile="])).is_err());
        assert!(parse_cli_args(&strings(&["--profile=-bad"])).is_err());
    }

    #[test]
    fn parse_cli_args_stops_parsing_adapter_flags_after_double_dash() {
        let input = strings(&[
            "--e5-only",
            "--",
            "--workspace-build",
            "--profile",
            "ci",
            "--profile=other",
            "--features",
            "x",
        ]);
        let (options, cargo_args) = parse_cli_args(&input).unwrap();
        assert_eq!(
            options,
            ExecutionOptions {
                workspace_build: false,
                e5_only: true,
                nextest_profile: None,
            }
        );
        assert_eq!(
            cargo_args,
            strings(&[
                "--workspace-build",
                "--profile",
                "ci",
                "--profile=other",
                "--features",
                "x",
            ])
        );
    }

    #[test]
    fn build_args_default_uses_package_scope_for_list_and_run() {
        let inventory = m4_e5_test_inventory().unwrap();
        let cargo_args = strings(&["--features", "pqvcs-kernel/mldsa-context"]);
        let options = ExecutionOptions::default();

        assert_eq!(
            as_str_vec(&build_list_args(&options, &cargo_args)),
            strings(&[
                "nextest",
                "list",
                "--locked",
                "-p",
                "pqvcs-server-core",
                "-p",
                "pqvcs-server-qualification",
                "--ignore-default-filter",
                "--message-format",
                "json",
                "--features",
                "pqvcs-kernel/mldsa-context",
            ])
        );
        assert_eq!(
            as_str_vec(&build_run_args(&options, &inventory, &cargo_args)),
            strings(&[
                "nextest",
                "run",
                "--locked",
                "-p",
                "pqvcs-server-core",
                "-p",
                "pqvcs-server-qualification",
                "--ignore-default-filter",
                "-E",
                "package(pqvcs-server-core) | package(pqvcs-server-qualification)",
                "--retries",
                "0",
                "--no-fail-fast",
                "--message-format",
                "libtest-json-plus",
                "--message-format-version",
                "0.1",
                "--features",
                "pqvcs-kernel/mldsa-context",
            ])
        );
    }

    #[test]
    fn build_args_profile_is_emitted_only_for_run_and_keeps_explicit_retry_flags() {
        let inventory = m4_e5_test_inventory().unwrap();
        let options = ExecutionOptions {
            workspace_build: false,
            e5_only: false,
            nextest_profile: Some("ci".to_owned()),
        };

        let list_args = as_str_vec(&build_list_args(&options, &[]));
        assert!(!list_args.contains(&"--profile".to_owned()));
        assert!(!list_args.contains(&"ci".to_owned()));

        assert_eq!(
            as_str_vec(&build_run_args(&options, &inventory, &[])),
            strings(&[
                "nextest",
                "run",
                "--locked",
                "--profile",
                "ci",
                "-p",
                "pqvcs-server-core",
                "-p",
                "pqvcs-server-qualification",
                "--ignore-default-filter",
                "-E",
                "package(pqvcs-server-core) | package(pqvcs-server-qualification)",
                "--retries",
                "0",
                "--no-fail-fast",
                "--message-format",
                "libtest-json-plus",
                "--message-format-version",
                "0.1",
            ])
        );
    }

    #[test]
    fn resolve_nextest_profile_follows_explicit_then_nextest_profile_then_ci() {
        assert_eq!(
            resolve_nextest_profile(Some("custom"), Some("env-profile"), Some("true")),
            Some("custom".to_owned())
        );
        assert_eq!(
            resolve_nextest_profile(None, Some("env-profile"), Some("true")),
            Some("env-profile".to_owned())
        );
        assert_eq!(
            resolve_nextest_profile(Some(""), Some(""), Some("true")),
            Some("ci".to_owned())
        );
        assert_eq!(
            resolve_nextest_profile(None, None, Some("1")),
            Some("ci".to_owned())
        );
        assert_eq!(resolve_nextest_profile(None, None, Some("")), None);
        assert_eq!(resolve_nextest_profile(None, None, None), None);
    }

    #[test]
    fn build_args_workspace_build_uses_workspace_flag_for_list_and_run() {
        let inventory = m4_e5_test_inventory().unwrap();
        let options = ExecutionOptions {
            workspace_build: true,
            e5_only: false,
            nextest_profile: None,
        };

        let list_args = as_str_vec(&build_list_args(&options, &[]));
        assert!(list_args.contains(&"--workspace".to_owned()));
        assert!(!list_args.contains(&"-p".to_owned()));

        let run_args = as_str_vec(&build_run_args(&options, &inventory, &[]));
        assert!(run_args.contains(&"--workspace".to_owned()));
        assert!(!run_args.contains(&"-p".to_owned()));
        assert!(run_args.contains(
            &"package(pqvcs-server-core) | package(pqvcs-server-qualification)".to_owned()
        ));
    }

    #[test]
    fn build_run_filter_e5_only_unions_all_inventory_feature_modules_and_keeps_list_unfiltered() {
        let inventory = m4_e5_test_inventory().unwrap();
        let options = ExecutionOptions {
            workspace_build: true,
            e5_only: true,
            nextest_profile: None,
        };

        let list_args = as_str_vec(&build_list_args(&options, &[]));
        assert!(list_args.contains(&"--ignore-default-filter".to_owned()));
        assert!(!list_args.contains(&"-E".to_owned()));

        let filter = build_run_filter(&options, &inventory);
        let modules: Vec<&str> = inventory
            .features()
            .map(|(_, feature)| feature.module)
            .collect();
        assert_eq!(modules.len(), 7);
        let expected_clauses: Vec<String> = modules
            .iter()
            .map(|module| format!("test(/^{module}::/)"))
            .collect();
        assert_eq!(
            filter,
            format!(
                "(package(pqvcs-server-core) | package(pqvcs-server-qualification)) & ({})",
                expected_clauses.join(" | ")
            )
        );

        let run_args = as_str_vec(&build_run_args(&options, &inventory, &[]));
        let filter_index = run_args
            .iter()
            .position(|arg| arg == "-E")
            .expect("run args must include -E");
        assert_eq!(run_args[filter_index + 1], filter);
    }

    #[test]
    fn test_list_parser_extracts_exact_server_core_testcase_names() {
        let input = r#"{"test-count":3,"rust-suites":{"pqvcs-server-core":{"package-name":"pqvcs-server-core","testcases":{"agentrun::tests::kinds_roundtrip":{"ignored":false},"agentrun_boundary::tests::order_preimage_keeps_execution_order":{"ignored":false}}},"pqvcs-server-qualification":{"package-name":"pqvcs-server-qualification","testcases":{"decoder_corpus::tests::at13_inventory_compiles_every_m4_decoder_target":{"ignored":false}}}}}"#;
        assert_eq!(
            parse_test_list(input).unwrap(),
            vec![
                "agentrun::tests::kinds_roundtrip",
                "agentrun_boundary::tests::order_preimage_keeps_execution_order",
                "decoder_corpus::tests::at13_inventory_compiles_every_m4_decoder_target",
            ]
        );
    }

    #[test]
    fn test_list_parser_extracts_server_core_from_multi_package_workspace_listing() {
        let input = r#"{"test-count":5,"rust-suites":{"pqvcs-kernel":{"package-name":"pqvcs-kernel","testcases":{"kernel::tests::alpha":{"ignored":false},"kernel::tests::beta":{"ignored":false}}},"pqvcs-server-core":{"package-name":"pqvcs-server-core","testcases":{"agentrun::tests::kinds_roundtrip":{"ignored":false},"agentrun_boundary::tests::order_preimage_keeps_execution_order":{"ignored":false}}},"pqvcs-server-qualification":{"package-name":"pqvcs-server-qualification","testcases":{"decoder_corpus::tests::at13_inventory_compiles_every_m4_decoder_target":{"ignored":false}}}}}"#;
        assert_eq!(
            parse_test_list(input).unwrap(),
            vec![
                "agentrun::tests::kinds_roundtrip",
                "agentrun_boundary::tests::order_preimage_keeps_execution_order",
                "decoder_corpus::tests::at13_inventory_compiles_every_m4_decoder_target",
            ]
        );
    }

    #[test]
    fn test_list_parser_rejects_missing_server_core_suite_and_count_mismatch() {
        let missing_package = r#"{"test-count":1,"rust-suites":{"x":{"package-name":"other","testcases":{"x::tests::y":{}}}}}"#;
        assert!(parse_test_list(missing_package).is_err());
        let missing_qualification = r#"{"test-count":1,"rust-suites":{"x":{"package-name":"pqvcs-server-core","testcases":{"x::tests::y":{}}}}}"#;
        assert!(parse_test_list(missing_qualification).is_err());
        let missing_core = r#"{"test-count":1,"rust-suites":{"x":{"package-name":"pqvcs-server-qualification","testcases":{"x::tests::y":{}}}}}"#;
        assert!(parse_test_list(missing_core).is_err());
        let empty_suites = r#"{"test-count":0,"rust-suites":{}}"#;
        assert!(parse_test_list(empty_suites).is_err());
        let count_mismatch = r#"{"test-count":3,"rust-suites":{"x":{"package-name":"pqvcs-server-core","testcases":{"x::tests::y":{}}},"q":{"package-name":"pqvcs-server-qualification","testcases":{"q::tests::z":{}}}}}"#;
        assert!(parse_test_list(count_mismatch).is_err());
        let workspace_count_mismatch = r#"{"test-count":2,"rust-suites":{"other":{"package-name":"other","testcases":{"o::tests::a":{}}},"pqvcs-server-core":{"package-name":"pqvcs-server-core","testcases":{"x::tests::y":{}}},"pqvcs-server-qualification":{"package-name":"pqvcs-server-qualification","testcases":{"q::tests::z":{}}}}}"#;
        assert!(parse_test_list(workspace_count_mismatch).is_err());
    }

    #[test]
    fn execution_parser_maps_terminal_events_and_strips_binary_prefix() {
        let input = concat!(
            r#"{"type":"suite","event":"started","test_count":5}"#,
            "\n",
            r#"{"type":"test","event":"started","name":"pqvcs-server-core::pqvcs_server_core$agentrun::tests::a"}"#,
            "\n",
            r#"{"type":"test","event":"ok","name":"pqvcs-server-core::pqvcs_server_core$agentrun::tests::a"}"#,
            "\n",
            r#"{"type":"test","event":"failed","name":"pqvcs-server-core::pqvcs_server_core$agentrun::tests::b"}"#,
            "\n",
            r#"{"type":"test","event":"ignored","name":"pqvcs-server-core::pqvcs_server_core$agentrun::tests::c"}"#,
            "\n",
            r#"{"type":"test","event":"timeout","name":"pqvcs-server-core::pqvcs_server_core$agentrun::tests::d"}"#,
            "\n",
            r#"{"type":"test","event":"ok","name":"pqvcs-server-qualification::pqvcs_server_qualification$decoder_corpus::tests::e"}"#,
            "\n"
        );
        let parsed = parse_execution_results(input).unwrap();
        assert_eq!(
            parsed,
            vec![
                ParsedExecution {
                    selector: "agentrun::tests::a".to_owned(),
                    status: TestStatus::Passed
                },
                ParsedExecution {
                    selector: "agentrun::tests::b".to_owned(),
                    status: TestStatus::Failed
                },
                ParsedExecution {
                    selector: "agentrun::tests::c".to_owned(),
                    status: TestStatus::Skipped
                },
                ParsedExecution {
                    selector: "agentrun::tests::d".to_owned(),
                    status: TestStatus::Failed
                },
                ParsedExecution {
                    selector: "decoder_corpus::tests::e".to_owned(),
                    status: TestStatus::Passed
                },
            ]
        );
    }

    #[test]
    fn execution_parser_rejects_unknown_terminal_events_and_foreign_binaries() {
        let unknown = r#"{"type":"test","event":"mystery","name":"pqvcs-server-core::pqvcs_server_core$agentrun::tests::a"}"#;
        assert!(parse_execution_results(unknown).is_err());
        let foreign = r#"{"type":"test","event":"ok","name":"other::bin$agentrun::tests::a"}"#;
        assert!(parse_execution_results(foreign).is_err());
    }
}
