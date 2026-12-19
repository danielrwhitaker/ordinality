//! Runner-side feature-qualification evidence adapter (task 6.10).
//!
//! The adapter lists and runs the exact Cargo feature/package selections used
//! by the release check lanes directly on the workspace build, parses
//! nextest's machine-readable output, and submits canonical
//! `package::binary$test` IDs to the sans-I/O comparator in
//! `pqvcs-server-qualification`. It never treats a zero process status, a substring
//! selector, an ignored test, or E5 inventory evidence as a substitute for an
//! exact listed/outcome match.
//!
//! Compilation phases execute sequentially against Cargo's ambient target
//! directory so each feature selection finishes all `list` and `run` calls
//! before the next feature set compiles, keeping compile-time `CARGO_BIN_EXE`
//! paths stable until every test in that phase finishes.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_nextest_adapter_common::{
    decode_utf8, os_args, parse_test_events, parse_test_list as parse_nextest_list,
    run_cargo as run_cargo_process, TestEventKind,
};
use pqvcs_server_qualification::feature_qualification::{
    compile_qualification, feature_qualification_plan, m4_feature_qualification, FeatureSelection,
    ListedTest, OutcomeStatus, PackageScope, QualificationVerification, RunEvidence, RunKind,
    RunPlan, TestOutcome, QUALIFICATION_EXECUTION_SCHEMA_VERSION, QUALIFICATION_SCHEMA_VERSION,
};
use serde_json::{json, Value};

/// Schema/version identifier for serialized per-lane or per-shard evidence files.
pub const LANE_EVIDENCE_SCHEMA_VERSION: &str = "m4-feature-qualification-lane-evidence/v1";

/// Nextest count-based partition specification (`count:<index>/<total>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PartitionSpec {
    /// 1-based shard index.
    pub index: u32,
    /// Total number of shards.
    pub total: u32,
}

impl PartitionSpec {
    /// Parse a `count:<index>/<total>` partition specification.
    pub fn parse(raw: &str) -> Result<Self, AdapterError> {
        let Some(rest) = raw.strip_prefix("count:") else {
            return Err(AdapterError::InvalidArgs(format!(
                "invalid --partition value {raw:?}; expected count:<k>/<n>"
            )));
        };
        let Some((index_raw, total_raw)) = rest.split_once('/') else {
            return Err(AdapterError::InvalidArgs(format!(
                "invalid --partition value {raw:?}; expected count:<k>/<n>"
            )));
        };
        let index = index_raw.parse::<u32>().map_err(|_| {
            AdapterError::InvalidArgs(format!(
                "invalid --partition index in {raw:?}; expected positive integer"
            ))
        })?;
        let total = total_raw.parse::<u32>().map_err(|_| {
            AdapterError::InvalidArgs(format!(
                "invalid --partition total in {raw:?}; expected positive integer"
            ))
        })?;
        if total == 0 || index == 0 || index > total {
            return Err(AdapterError::InvalidArgs(format!(
                "invalid --partition range {raw:?}; expected 1 <= k <= n"
            )));
        }
        Ok(Self { index, total })
    }

    /// Render the nextest `--partition` argument value.
    pub fn as_arg(self) -> String {
        format!("count:{}/{}", self.index, self.total)
    }
}

/// Parsed CLI command for the feature-qualification adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Run all four canonical lanes sequentially and verify in-process.
    VerifyAll {
        /// Optional Cargo config override forwarded to nextest.
        cargo_args: Vec<String>,
    },
    /// Execute a single lane (optionally from an archive and/or partition) and
    /// write machine-readable evidence to `evidence_dir`.
    WriteLaneEvidence {
        /// Target canonical lane.
        lane: RunKind,
        /// Optional prebuilt nextest `.tar.zst` archive.
        archive_file: Option<PathBuf>,
        /// Optional destination directory for extracting `archive_file` so
        /// subsequent invocations can reuse it via `--extracted-archive-dir`.
        extract_to: Option<PathBuf>,
        /// Optional directory containing an already-extracted nextest archive.
        extracted_archive_dir: Option<PathBuf>,
        /// Optional count-based partition for `DefaultWorkspace`.
        partition: Option<PartitionSpec>,
        /// Destination directory for the serialized evidence JSON file.
        evidence_dir: PathBuf,
        /// Optional Cargo config override forwarded to nextest when not using an archive.
        cargo_args: Vec<String>,
    },
    /// Load and merge serialized lane/shard evidence files from `evidence_dir`
    /// and run the canonical `m4_feature_qualification().evaluate_execution` gate.
    VerifyEvidenceDir {
        /// Directory containing serialized lane/shard evidence JSON files.
        evidence_dir: PathBuf,
    },
}

/// Summary returned after writing a single lane or shard evidence file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneEvidenceSummary {
    /// Lane that was executed.
    pub lane: RunKind,
    /// Partition spec when executed as a shard.
    pub partition: Option<PartitionSpec>,
    /// Number of selected tests in the full lane listing.
    pub listed_tests: usize,
    /// Number of raw terminal test outcomes recorded by this invocation.
    pub outcomes: usize,
    /// Path of the written JSON evidence file.
    pub output_path: PathBuf,
}

/// Outcome of dispatching a parsed CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliOutcome {
    /// Full four-lane qualification succeeded.
    Verified(QualificationVerification),
    /// Single lane or shard evidence was recorded.
    LaneRecorded(LaneEvidenceSummary),
}

/// Adapter failure before or during promotion evaluation.
#[derive(Debug)]
pub enum AdapterError {
    /// Invalid adapter CLI flags or flag combinations.
    InvalidArgs(String),
    /// A filesystem operation failed.
    Io {
        /// Operation being performed.
        operation: &'static str,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// A Cargo/nextest subprocess could not be spawned.
    Spawn {
        /// Executable being spawned.
        program: &'static str,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// A Cargo/nextest subprocess exited unsuccessfully.
    CommandFailed {
        /// Qualification phase.
        phase: &'static str,
        /// Run selection and exact selector being executed.
        context: String,
        /// Process exit status.
        status: String,
        /// Captured subprocess diagnostic output.
        diagnostic: String,
    },
    /// Caller-supplied Cargo arguments are outside the supported override.
    UnsupportedCargoArgs,
    /// Machine-readable evidence was malformed.
    Evidence {
        /// Evidence stream being parsed.
        stream: &'static str,
        /// Parse or shape failure detail.
        detail: String,
    },
    /// The sans-I/O qualification comparator refused promotion.
    Qualification(String),
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgs(detail) => write!(f, "invalid arguments: {detail}"),
            Self::Io { operation, source } => write!(f, "{operation}: {source}"),
            Self::Spawn { program, source } => write!(f, "spawn {program}: {source}"),
            Self::CommandFailed {
                phase,
                context,
                status,
                diagnostic,
            } => {
                write!(
                    f,
                    "{phase} command failed for {context} with status {status}"
                )?;
                if diagnostic.is_empty() {
                    Ok(())
                } else {
                    write!(f, ": {diagnostic}")
                }
            }
            Self::UnsupportedCargoArgs => f.write_str(
                "unsupported cargo arguments; only `--config build.rustc-wrapper=''` is accepted",
            ),
            Self::Evidence { stream, detail } => write!(f, "invalid {stream} evidence: {detail}"),
            Self::Qualification(detail) => f.write_str(detail),
        }
    }
}

impl Error for AdapterError {}

fn io_error(operation: &'static str) -> impl FnOnce(io::Error) -> AdapterError {
    move |source| AdapterError::Io { operation, source }
}

fn evidence_error(stream: &'static str, detail: impl Into<String>) -> AdapterError {
    AdapterError::Evidence {
        stream,
        detail: detail.into(),
    }
}

fn ci_profile_enabled() -> bool {
    std::env::var_os("CI").is_some_and(|value| !value.is_empty())
}

fn run_cargo(args: Vec<OsString>, libtest_json: bool) -> Result<Output, AdapterError> {
    run_cargo_process(args, libtest_json).map_err(|source| AdapterError::Spawn {
        program: "cargo",
        source,
    })
}

type CargoRunner<'a> = dyn FnMut(Vec<OsString>, bool) -> Result<Output, AdapterError> + 'a;

const RUSTC_WRAPPER_OVERRIDE: &str = "build.rustc-wrapper=''";
const DIAGNOSTIC_STREAM_LIMIT: usize = 2_000;

fn validate_cargo_args(cargo_args: &[String]) -> Result<(), AdapterError> {
    if cargo_args.is_empty()
        || (cargo_args.len() == 2
            && cargo_args[0] == "--config"
            && cargo_args[1] == RUSTC_WRAPPER_OVERRIDE)
    {
        Ok(())
    } else {
        Err(AdapterError::UnsupportedCargoArgs)
    }
}

fn capped_lossy(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.len() <= DIAGNOSTIC_STREAM_LIMIT {
        return trimmed.to_owned();
    }
    let mut end = DIAGNOSTIC_STREAM_LIMIT;
    while !trimmed.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    format!("{}\n... truncated", &trimmed[..end])
}

fn output_diagnostic(output: &Output) -> String {
    let stderr = capped_lossy(&output.stderr);
    let stdout = capped_lossy(&output.stdout);
    match (stderr.is_empty(), stdout.is_empty()) {
        (false, false) => format!("stderr:\n{stderr}\nstdout:\n{stdout}"),
        (false, true) => format!("stderr:\n{stderr}"),
        (true, false) => format!("stdout:\n{stdout}"),
        (true, true) => String::new(),
    }
}

fn require_success(
    output: &Output,
    phase: &'static str,
    context: &str,
) -> Result<(), AdapterError> {
    if output.status.success() {
        Ok(())
    } else {
        Err(AdapterError::CommandFailed {
            phase,
            context: context.to_owned(),
            status: output.status.to_string(),
            diagnostic: output_diagnostic(output),
        })
    }
}

fn utf8(bytes: &[u8], stream: &'static str) -> Result<String, AdapterError> {
    decode_utf8(bytes).map_err(|detail| evidence_error(stream, detail))
}

/// Owned parsed selected-list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedListedTest {
    /// Canonical nextest execution ID.
    pub test_id: String,
    /// Whether the entry is compile-time ignored.
    pub ignored: bool,
}

/// Owned parsed final execution outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedOutcome {
    /// Canonical nextest execution ID.
    pub test_id: String,
    /// Final outcome state.
    pub status: OutcomeStatus,
}

/// Parse filtered `cargo nextest list --run-ignored all --message-format json`
/// output.
///
/// Entries whose `filter-match.status` is `matches` are selected. Running the
/// listing in all-ignore mode makes the status mean exact selector membership
/// for both ordinary and compile-time ignored tests; the `ignored` flag then
/// determines whether the match is executable evidence or skipped evidence.
pub fn parse_test_list(input: &str) -> Result<Vec<OwnedListedTest>, AdapterError> {
    let suites = parse_nextest_list(input).map_err(|detail| evidence_error("test-list", detail))?;

    let mut tests = Vec::new();
    for suite in suites {
        let binary = suite.binary_name.as_deref().ok_or_else(|| {
            evidence_error(
                "test-list",
                format!("suite {} lacks binary-name", suite.binary_id),
            )
        })?;
        for testcase in suite.testcases {
            let filter_status = testcase.filter_match_status.as_deref().ok_or_else(|| {
                evidence_error(
                    "test-list",
                    format!(
                        "{} test {} lacks filter-match.status",
                        suite.binary_id, testcase.selector
                    ),
                )
            })?;
            let ignored = testcase.ignored.ok_or_else(|| {
                evidence_error(
                    "test-list",
                    format!(
                        "{} test {} lacks boolean ignored",
                        suite.binary_id, testcase.selector
                    ),
                )
            })?;
            if filter_status != "matches" {
                continue;
            }
            tests.push(OwnedListedTest {
                test_id: format!("{}::{}${}", suite.package_name, binary, testcase.selector),
                ignored,
            });
        }
    }
    tests.sort_by(|left, right| left.test_id.cmp(&right.test_id));
    Ok(tests)
}

#[derive(Debug)]
struct ExecutionEvents {
    outcomes: Vec<OwnedOutcome>,
    started_test_ids: BTreeSet<String>,
}

fn parse_execution_events(input: &str) -> Result<ExecutionEvents, AdapterError> {
    let events = parse_test_events(input).map_err(|detail| evidence_error("execution", detail))?;
    let mut outcomes = Vec::new();
    let mut started_test_ids = BTreeSet::new();
    for event in events {
        let name = event.name.ok_or_else(|| {
            evidence_error(
                "execution",
                format!("line {}: missing name", event.line_number),
            )
        })?;
        let status = match event.kind {
            TestEventKind::Started => {
                started_test_ids.insert(name);
                continue;
            }
            TestEventKind::Ok => OutcomeStatus::Passed,
            TestEventKind::Failed | TestEventKind::Timeout => OutcomeStatus::Failed,
            TestEventKind::Ignored => OutcomeStatus::Skipped,
        };
        outcomes.push(OwnedOutcome {
            test_id: name,
            status,
        });
    }
    outcomes.sort_by(|left, right| left.test_id.cmp(&right.test_id));
    Ok(ExecutionEvents {
        outcomes,
        started_test_ids,
    })
}

fn complete_ignored_outcomes(
    listing: &[OwnedListedTest],
    events: ExecutionEvents,
) -> Vec<OwnedOutcome> {
    let listed_ids: BTreeSet<&str> = listing
        .iter()
        .map(|listed| listed.test_id.as_str())
        .collect();
    let mut outcomes = events.outcomes;
    outcomes.retain(|outcome| {
        outcome.status != OutcomeStatus::Skipped || listed_ids.contains(outcome.test_id.as_str())
    });
    let terminal_ids: BTreeSet<String> = outcomes
        .iter()
        .map(|outcome| outcome.test_id.clone())
        .collect();
    for listed in listing {
        if listed.ignored
            && events.started_test_ids.contains(&listed.test_id)
            && !terminal_ids.contains(listed.test_id.as_str())
        {
            outcomes.push(OwnedOutcome {
                test_id: listed.test_id.clone(),
                status: OutcomeStatus::Skipped,
            });
        }
    }
    outcomes.sort_by(|left, right| left.test_id.cmp(&right.test_id));
    outcomes
}

/// Parse final per-test events from nextest `libtest-json-plus` output.
///
/// Canonical IDs already include package, binary and selector. Unknown
/// terminal events are evidence corruption rather than successful outcomes.
pub fn parse_execution_results(input: &str) -> Result<Vec<OwnedOutcome>, AdapterError> {
    parse_execution_events(input).map(|events| events.outcomes)
}

fn package_args(scope: PackageScope) -> Vec<&'static str> {
    match scope {
        PackageScope::Workspace => vec!["--workspace"],
        PackageScope::Packages(packages) => packages
            .iter()
            .flat_map(|package| ["-p", *package])
            .collect(),
    }
}

fn feature_args(selection: FeatureSelection) -> Vec<String> {
    match selection {
        FeatureSelection::Default => Vec::new(),
        FeatureSelection::NoDefault => vec!["--no-default-features".to_owned()],
        FeatureSelection::Enabled(feature) => vec!["--features".to_owned(), feature.to_owned()],
    }
}

fn target_args(kind: RunKind) -> &'static [&'static str] {
    match kind {
        RunKind::NoDefaultBackend => &[
            "--lib",
            "--test",
            "integration",
            "--test",
            "backend_integration",
        ],
        RunKind::FaultInjection => &["--test", "fault_integration"],
        RunKind::DefaultWorkspace | RunKind::ProductionRefusals => &[],
    }
}

const PHASE_RUN_ORDER: &[RunKind] = &[
    RunKind::DefaultWorkspace,
    RunKind::ProductionRefusals,
    RunKind::NoDefaultBackend,
    RunKind::FaultInjection,
];

/// Parse a canonical lane identifier (either kebab-case `RunKind::id()` or
/// PascalCase `RunKind` variant name).
pub fn parse_lane_id(raw: &str) -> Result<RunKind, AdapterError> {
    match raw {
        "default-workspace" | "DefaultWorkspace" => Ok(RunKind::DefaultWorkspace),
        "no-default-backend" | "NoDefaultBackend" => Ok(RunKind::NoDefaultBackend),
        "fault-injection" | "FaultInjection" => Ok(RunKind::FaultInjection),
        "production-refusals" | "ProductionRefusals" => Ok(RunKind::ProductionRefusals),
        _ => Err(AdapterError::InvalidArgs(format!(
            "unknown --lane value {raw:?}; expected one of default-workspace, no-default-backend, fault-injection, production-refusals (or DefaultWorkspace, NoDefaultBackend, FaultInjection, ProductionRefusals)"
        ))),
    }
}

fn take_flag_value<'a>(
    flag: &str,
    iter: &mut std::slice::Iter<'a, String>,
) -> Result<&'a str, AdapterError> {
    let value = iter
        .next()
        .ok_or_else(|| AdapterError::InvalidArgs(format!("{flag} requires a value")))?;
    if value.is_empty() {
        return Err(AdapterError::InvalidArgs(format!(
            "{flag} requires a non-empty value"
        )));
    }
    Ok(value.as_str())
}

/// Parse adapter CLI arguments into a validated [`CliCommand`].
pub fn parse_cli_args(args: &[String]) -> Result<CliCommand, AdapterError> {
    let mut lane: Option<RunKind> = None;
    let mut archive_file: Option<PathBuf> = None;
    let mut extract_to: Option<PathBuf> = None;
    let mut extracted_archive_dir: Option<PathBuf> = None;
    let mut partition: Option<PartitionSpec> = None;
    let mut write_evidence: Option<PathBuf> = None;
    let mut verify_evidence: Option<PathBuf> = None;
    let mut cargo_args: Vec<String> = Vec::new();

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--lane" {
            let value = take_flag_value("--lane", &mut iter)?;
            if lane.replace(parse_lane_id(value)?).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--lane cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--lane=") {
            if lane.replace(parse_lane_id(value)?).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--lane cannot be specified more than once".to_owned(),
                ));
            }
        } else if arg == "--archive-file" {
            let value = take_flag_value("--archive-file", &mut iter)?;
            if archive_file.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--archive-file cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--archive-file=") {
            if value.is_empty() {
                return Err(AdapterError::InvalidArgs(
                    "--archive-file requires a non-empty path".to_owned(),
                ));
            }
            if archive_file.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--archive-file cannot be specified more than once".to_owned(),
                ));
            }
        } else if arg == "--extract-to" {
            let value = take_flag_value("--extract-to", &mut iter)?;
            if extract_to.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--extract-to cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--extract-to=") {
            if value.is_empty() {
                return Err(AdapterError::InvalidArgs(
                    "--extract-to requires a non-empty directory path".to_owned(),
                ));
            }
            if extract_to.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--extract-to cannot be specified more than once".to_owned(),
                ));
            }
        } else if arg == "--extracted-archive-dir" {
            let value = take_flag_value("--extracted-archive-dir", &mut iter)?;
            if extracted_archive_dir
                .replace(PathBuf::from(value))
                .is_some()
            {
                return Err(AdapterError::InvalidArgs(
                    "--extracted-archive-dir cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--extracted-archive-dir=") {
            if value.is_empty() {
                return Err(AdapterError::InvalidArgs(
                    "--extracted-archive-dir requires a non-empty directory path".to_owned(),
                ));
            }
            if extracted_archive_dir
                .replace(PathBuf::from(value))
                .is_some()
            {
                return Err(AdapterError::InvalidArgs(
                    "--extracted-archive-dir cannot be specified more than once".to_owned(),
                ));
            }
        } else if arg == "--partition" {
            let value = take_flag_value("--partition", &mut iter)?;
            if partition.replace(PartitionSpec::parse(value)?).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--partition cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--partition=") {
            if partition.replace(PartitionSpec::parse(value)?).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--partition cannot be specified more than once".to_owned(),
                ));
            }
        } else if arg == "--write-evidence" {
            let value = take_flag_value("--write-evidence", &mut iter)?;
            if write_evidence.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--write-evidence cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--write-evidence=") {
            if value.is_empty() {
                return Err(AdapterError::InvalidArgs(
                    "--write-evidence requires a non-empty directory path".to_owned(),
                ));
            }
            if write_evidence.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--write-evidence cannot be specified more than once".to_owned(),
                ));
            }
        } else if arg == "--verify-evidence" {
            let value = take_flag_value("--verify-evidence", &mut iter)?;
            if verify_evidence.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--verify-evidence cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--verify-evidence=") {
            if value.is_empty() {
                return Err(AdapterError::InvalidArgs(
                    "--verify-evidence requires a non-empty directory path".to_owned(),
                ));
            }
            if verify_evidence.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--verify-evidence cannot be specified more than once".to_owned(),
                ));
            }
        } else {
            cargo_args.push(arg.clone());
        }
    }

    if let Some(evidence_dir) = verify_evidence {
        if lane.is_some()
            || archive_file.is_some()
            || extract_to.is_some()
            || extracted_archive_dir.is_some()
            || partition.is_some()
            || write_evidence.is_some()
            || !cargo_args.is_empty()
        {
            return Err(AdapterError::InvalidArgs(
                "--verify-evidence cannot be combined with --lane, --archive-file, --extract-to, --extracted-archive-dir, --partition, --write-evidence, or Cargo overrides".to_owned(),
            ));
        }
        return Ok(CliCommand::VerifyEvidenceDir { evidence_dir });
    }

    validate_cargo_args(&cargo_args)?;

    if lane.is_some()
        || write_evidence.is_some()
        || archive_file.is_some()
        || extract_to.is_some()
        || extracted_archive_dir.is_some()
        || partition.is_some()
    {
        let lane = lane.ok_or_else(|| {
            AdapterError::InvalidArgs(
                "--write-evidence, --archive-file, --extract-to, --extracted-archive-dir, and --partition require --lane <id>".to_owned(),
            )
        })?;
        let evidence_dir = write_evidence.ok_or_else(|| {
            AdapterError::InvalidArgs("--lane requires --write-evidence <dir>".to_owned())
        })?;
        if archive_file.is_some() && extracted_archive_dir.is_some() {
            return Err(AdapterError::InvalidArgs(
                "--archive-file and --extracted-archive-dir are mutually exclusive".to_owned(),
            ));
        }
        if extract_to.is_some() && archive_file.is_none() {
            return Err(AdapterError::InvalidArgs(
                "--extract-to requires --archive-file <path>".to_owned(),
            ));
        }
        let uses_archive = archive_file.is_some() || extracted_archive_dir.is_some();
        if uses_archive
            && !matches!(
                lane,
                RunKind::DefaultWorkspace | RunKind::ProductionRefusals
            )
        {
            return Err(AdapterError::InvalidArgs(format!(
                "--archive-file and --extracted-archive-dir are only supported for default-workspace and production-refusals, not {}",
                lane.id()
            )));
        }
        if uses_archive && !cargo_args.is_empty() {
            return Err(AdapterError::InvalidArgs(
                "--archive-file and --extracted-archive-dir cannot be combined with Cargo --config overrides".to_owned(),
            ));
        }
        if partition.is_some() && lane != RunKind::DefaultWorkspace {
            return Err(AdapterError::InvalidArgs(format!(
                "--partition is only supported for default-workspace, not {}",
                lane.id()
            )));
        }
        return Ok(CliCommand::WriteLaneEvidence {
            lane,
            archive_file,
            extract_to,
            extracted_archive_dir,
            partition,
            evidence_dir,
            cargo_args,
        });
    }

    Ok(CliCommand::VerifyAll { cargo_args })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveSource<'a> {
    Extract {
        archive_file: &'a Path,
        extract_to: &'a Path,
        workspace_root: &'a Path,
    },
    Extracted {
        extracted_dir: &'a Path,
        workspace_root: &'a Path,
    },
}

impl<'a> ArchiveSource<'a> {
    fn into_reused(self) -> Self {
        match self {
            Self::Extract {
                extract_to,
                workspace_root,
                ..
            } => Self::Extracted {
                extracted_dir: extract_to,
                workspace_root,
            },
            Self::Extracted {
                extracted_dir,
                workspace_root,
            } => Self::Extracted {
                extracted_dir,
                workspace_root,
            },
        }
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, AdapterError> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("{prefix}-{pid}-{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self(candidate)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(AdapterError::Io {
                        operation: "create temporary archive extraction directory",
                        source: err,
                    });
                }
            }
        }
        Err(AdapterError::Io {
            operation: "create temporary archive extraction directory",
            source: io::Error::new(
                io::ErrorKind::AlreadyExists,
                "exhausted temporary directory candidates",
            ),
        })
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn push_archive_source_args(args: &mut Vec<OsString>, source: ArchiveSource<'_>) {
    match source {
        ArchiveSource::Extract {
            archive_file,
            extract_to,
            workspace_root,
        } => {
            args.push(OsString::from("--archive-file"));
            args.push(archive_file.as_os_str().to_os_string());
            args.push(OsString::from("--extract-to"));
            args.push(extract_to.as_os_str().to_os_string());
            args.push(OsString::from("--workspace-remap"));
            args.push(workspace_root.as_os_str().to_os_string());
        }
        ArchiveSource::Extracted {
            extracted_dir,
            workspace_root,
        } => {
            let target_dir = extracted_dir.join("target");
            let nextest_dir = target_dir.join("nextest");
            args.push(OsString::from("--cargo-metadata"));
            args.push(nextest_dir.join("cargo-metadata.json").into_os_string());
            args.push(OsString::from("--binaries-metadata"));
            args.push(nextest_dir.join("binaries-metadata.json").into_os_string());
            args.push(OsString::from("--target-dir-remap"));
            args.push(target_dir.into_os_string());
            args.push(OsString::from("--workspace-remap"));
            args.push(workspace_root.as_os_str().to_os_string());
        }
    }
}

#[cfg(test)]
fn list_command(
    kind: RunKind,
    scope: PackageScope,
    features: FeatureSelection,
    selector: &str,
    cargo_args: &[String],
) -> Vec<OsString> {
    list_command_with_archive(kind, scope, features, selector, cargo_args, None)
}

fn list_command_with_archive(
    kind: RunKind,
    scope: PackageScope,
    features: FeatureSelection,
    selector: &str,
    cargo_args: &[String],
    archive: Option<ArchiveSource<'_>>,
) -> Vec<OsString> {
    let mut args = os_args(&["nextest", "list"]);
    if let Some(source) = archive {
        push_archive_source_args(&mut args, source);
    } else {
        args.push(OsString::from("--locked"));
        args.extend(package_args(scope).into_iter().map(OsString::from));
        args.extend(feature_args(features).into_iter().map(OsString::from));
        args.extend(os_args(target_args(kind)));
        args.extend(cargo_args.iter().map(OsString::from));
    }
    args.extend(os_args(&[
        "--run-ignored",
        "all",
        "-E",
        selector,
        "--message-format",
        "json",
    ]));
    args
}

#[cfg(test)]
fn run_command(
    kind: RunKind,
    scope: PackageScope,
    features: FeatureSelection,
    selector: &str,
    cargo_args: &[String],
    ci_profile: bool,
) -> Vec<OsString> {
    run_command_with_options(
        kind, scope, features, selector, cargo_args, ci_profile, None, None,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_command_with_options(
    kind: RunKind,
    scope: PackageScope,
    features: FeatureSelection,
    selector: &str,
    cargo_args: &[String],
    ci_profile: bool,
    archive: Option<ArchiveSource<'_>>,
    partition: Option<PartitionSpec>,
) -> Vec<OsString> {
    let mut args = os_args(&["nextest", "run"]);
    if let Some(source) = archive {
        if ci_profile {
            args.extend(os_args(&["--profile", "ci"]));
        }
        push_archive_source_args(&mut args, source);
    } else {
        args.push(OsString::from("--locked"));
        if ci_profile {
            args.extend(os_args(&["--profile", "ci"]));
        }
        args.extend(package_args(scope).into_iter().map(OsString::from));
        args.extend(feature_args(features).into_iter().map(OsString::from));
        args.extend(os_args(target_args(kind)));
        args.extend(cargo_args.iter().map(OsString::from));
    }
    if let Some(spec) = partition {
        args.push(OsString::from("--partition"));
        args.push(OsString::from(spec.as_arg()));
    }
    args.extend(os_args(&[
        "--run-ignored",
        "default",
        "-E",
        selector,
        "--retries",
        "0",
        "--no-fail-fast",
        "--message-format",
        "libtest-json-plus",
        "--message-format-version",
        "0.1",
    ]));
    args
}

fn write_debug_evidence(
    directory: Option<&Path>,
    run: RunKind,
    stream: &str,
    bytes: &[u8],
) -> Result<(), AdapterError> {
    let Some(directory) = directory else {
        return Ok(());
    };
    fs::create_dir_all(directory)
        .map_err(io_error("create feature-qualification evidence directory"))?;
    fs::write(directory.join(format!("{}-{stream}", run.id())), bytes)
        .map_err(io_error("write feature-qualification evidence"))
}

#[derive(Debug)]
struct ExecutedRun {
    kind: RunKind,
    selector: String,
    listing: Vec<OwnedListedTest>,
    outcomes: Vec<OwnedOutcome>,
    exit_success: bool,
    exit_status: String,
    diagnostic: String,
}

#[derive(Debug)]
struct RecordedLaneEvidence {
    kind: RunKind,
    selector: String,
    partition: Option<PartitionSpec>,
    exit_success: bool,
    exit_status: String,
    diagnostic: String,
    listing: Vec<OwnedListedTest>,
    events: ExecutionEvents,
}

fn execute_lane_raw(
    plan: &RunPlan,
    cargo_args: &[String],
    ci_profile: bool,
    archive: Option<ArchiveSource<'_>>,
    partition: Option<PartitionSpec>,
    debug_evidence_dir: Option<&Path>,
    runner: &mut CargoRunner<'_>,
) -> Result<RecordedLaneEvidence, AdapterError> {
    let kind = plan.kind;
    let selector = plan.filter_expression();
    let context = match partition {
        Some(spec) => format!("{} ({}) selector {}", kind.id(), spec.as_arg(), selector),
        None => format!("{} selector {}", kind.id(), selector),
    };
    let list_output = runner(
        list_command_with_archive(
            kind,
            plan.package_scope,
            plan.feature_selection,
            &selector,
            cargo_args,
            archive,
        ),
        false,
    )?;
    require_success(&list_output, "test list", &context)?;
    write_debug_evidence(debug_evidence_dir, kind, "list.json", &list_output.stdout)?;
    let list_json = utf8(&list_output.stdout, "test-list")?;
    let listing = parse_test_list(&list_json)?;

    let run_archive = archive.map(ArchiveSource::into_reused);
    let run_output = runner(
        run_command_with_options(
            kind,
            plan.package_scope,
            plan.feature_selection,
            &selector,
            cargo_args,
            ci_profile,
            run_archive,
            partition,
        ),
        true,
    )?;
    let status: ExitStatus = run_output.status;
    let diagnostic = output_diagnostic(&run_output);
    write_debug_evidence(
        debug_evidence_dir,
        kind,
        "execution.jsonl",
        &run_output.stdout,
    )?;
    let run_json = utf8(&run_output.stdout, "execution")?;
    let events = parse_execution_events(&run_json)?;
    Ok(RecordedLaneEvidence {
        kind,
        selector,
        partition,
        exit_success: status.success(),
        exit_status: status.to_string(),
        diagnostic,
        listing,
        events,
    })
}

fn execute_run(
    plan: &RunPlan,
    cargo_args: &[String],
    ci_profile: bool,
    debug_evidence_dir: Option<&Path>,
    runner: &mut CargoRunner<'_>,
) -> Result<ExecutedRun, AdapterError> {
    let recorded = execute_lane_raw(
        plan,
        cargo_args,
        ci_profile,
        None,
        None,
        debug_evidence_dir,
        runner,
    )?;
    let outcomes = complete_ignored_outcomes(&recorded.listing, recorded.events);
    Ok(ExecutedRun {
        kind: recorded.kind,
        selector: recorded.selector,
        listing: recorded.listing,
        outcomes,
        exit_success: recorded.exit_success,
        exit_status: recorded.exit_status,
        diagnostic: recorded.diagnostic,
    })
}

fn lane_evidence_filename(lane: RunKind, partition: Option<PartitionSpec>) -> String {
    match partition {
        Some(spec) => format!("{}-shard-{}-of-{}.json", lane.id(), spec.index, spec.total),
        None => format!("{}.json", lane.id()),
    }
}

fn serialize_lane_evidence(recorded: &RecordedLaneEvidence) -> Result<Vec<u8>, AdapterError> {
    let partition_json = match recorded.partition {
        Some(spec) => json!({ "index": spec.index, "total": spec.total }),
        None => Value::Null,
    };
    let listed_tests: Vec<Value> = recorded
        .listing
        .iter()
        .map(|item| {
            json!({
                "test_id": item.test_id,
                "ignored": item.ignored,
            })
        })
        .collect();
    let outcomes: Vec<Value> = recorded
        .events
        .outcomes
        .iter()
        .map(|item| {
            json!({
                "test_id": item.test_id,
                "status": item.status.id(),
            })
        })
        .collect();
    let started_test_ids: Vec<&str> = recorded
        .events
        .started_test_ids
        .iter()
        .map(String::as_str)
        .collect();
    let payload = json!({
        "schema_version": LANE_EVIDENCE_SCHEMA_VERSION,
        "run": recorded.kind.id(),
        "selector": recorded.selector,
        "partition": partition_json,
        "exit_success": recorded.exit_success,
        "exit_status": recorded.exit_status,
        "diagnostic": recorded.diagnostic,
        "listed_tests": listed_tests,
        "outcomes": outcomes,
        "started_test_ids": started_test_ids,
    });
    serde_json::to_vec_pretty(&payload)
        .map_err(|error| evidence_error("lane-evidence", error.to_string()))
}

fn parse_outcome_status(raw: &str) -> Result<OutcomeStatus, AdapterError> {
    match raw {
        "passed" => Ok(OutcomeStatus::Passed),
        "failed" => Ok(OutcomeStatus::Failed),
        "skipped" => Ok(OutcomeStatus::Skipped),
        _ => Err(evidence_error(
            "lane-evidence",
            format!("unknown outcome status {raw:?}"),
        )),
    }
}

fn parse_lane_evidence(input: &str, path: &Path) -> Result<RecordedLaneEvidence, AdapterError> {
    let label = path.display();
    let value: Value = serde_json::from_str(input)
        .map_err(|error| evidence_error("lane-evidence", format!("{label}: {error}")))?;
    let schema = value
        .get("schema_version")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            evidence_error("lane-evidence", format!("{label}: missing schema_version"))
        })?;
    if schema != LANE_EVIDENCE_SCHEMA_VERSION {
        return Err(evidence_error(
            "lane-evidence",
            format!("{label}: unsupported schema_version {schema:?}"),
        ));
    }
    let run_id = value
        .get("run")
        .and_then(Value::as_str)
        .ok_or_else(|| evidence_error("lane-evidence", format!("{label}: missing run")))?;
    let kind = match run_id {
        "default-workspace" => RunKind::DefaultWorkspace,
        "no-default-backend" => RunKind::NoDefaultBackend,
        "fault-injection" => RunKind::FaultInjection,
        "production-refusals" => RunKind::ProductionRefusals,
        _ => {
            return Err(evidence_error(
                "lane-evidence",
                format!("{label}: unknown run {run_id:?}"),
            ));
        }
    };
    let selector = value
        .get("selector")
        .and_then(Value::as_str)
        .ok_or_else(|| evidence_error("lane-evidence", format!("{label}: missing selector")))?
        .to_owned();
    let partition = match value.get("partition") {
        None | Some(Value::Null) => None,
        Some(Value::Object(obj)) => {
            let index = obj
                .get("index")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| {
                    evidence_error("lane-evidence", format!("{label}: invalid partition.index"))
                })?;
            let total = obj
                .get("total")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| {
                    evidence_error("lane-evidence", format!("{label}: invalid partition.total"))
                })?;
            if total == 0 || index == 0 || index > total {
                return Err(evidence_error(
                    "lane-evidence",
                    format!("{label}: invalid partition range {index}/{total}"),
                ));
            }
            Some(PartitionSpec { index, total })
        }
        Some(_) => {
            return Err(evidence_error(
                "lane-evidence",
                format!("{label}: partition must be null or object"),
            ));
        }
    };
    let exit_success = value
        .get("exit_success")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            evidence_error(
                "lane-evidence",
                format!("{label}: missing boolean exit_success"),
            )
        })?;
    let exit_status = value
        .get("exit_status")
        .and_then(Value::as_str)
        .ok_or_else(|| evidence_error("lane-evidence", format!("{label}: missing exit_status")))?
        .to_owned();
    let diagnostic = value
        .get("diagnostic")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    let listed_array = value
        .get("listed_tests")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            evidence_error(
                "lane-evidence",
                format!("{label}: missing listed_tests array"),
            )
        })?;
    let mut listing = Vec::with_capacity(listed_array.len());
    for entry in listed_array {
        let test_id = entry
            .get("test_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                evidence_error(
                    "lane-evidence",
                    format!("{label}: listed_tests entry lacks test_id"),
                )
            })?
            .to_owned();
        let ignored = entry
            .get("ignored")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                evidence_error(
                    "lane-evidence",
                    format!("{label}: listed_tests entry lacks boolean ignored"),
                )
            })?;
        listing.push(OwnedListedTest { test_id, ignored });
    }

    let outcomes_array = value
        .get("outcomes")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            evidence_error("lane-evidence", format!("{label}: missing outcomes array"))
        })?;
    let mut outcomes = Vec::with_capacity(outcomes_array.len());
    for entry in outcomes_array {
        let test_id = entry
            .get("test_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                evidence_error(
                    "lane-evidence",
                    format!("{label}: outcomes entry lacks test_id"),
                )
            })?
            .to_owned();
        let status_raw = entry.get("status").and_then(Value::as_str).ok_or_else(|| {
            evidence_error(
                "lane-evidence",
                format!("{label}: outcomes entry lacks status"),
            )
        })?;
        outcomes.push(OwnedOutcome {
            test_id,
            status: parse_outcome_status(status_raw)?,
        });
    }

    let started_array = value
        .get("started_test_ids")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            evidence_error(
                "lane-evidence",
                format!("{label}: missing started_test_ids array"),
            )
        })?;
    let mut started_test_ids = BTreeSet::new();
    for entry in started_array {
        let test_id = entry.as_str().ok_or_else(|| {
            evidence_error(
                "lane-evidence",
                format!("{label}: started_test_ids entry must be string"),
            )
        })?;
        started_test_ids.insert(test_id.to_owned());
    }

    Ok(RecordedLaneEvidence {
        kind,
        selector,
        partition,
        exit_success,
        exit_status,
        diagnostic,
        listing,
        events: ExecutionEvents {
            outcomes,
            started_test_ids,
        },
    })
}

fn collect_evidence_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), AdapterError> {
    let entries = fs::read_dir(dir).map_err(io_error("read feature-qualification evidence dir"))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(io_error("read feature-qualification evidence entry"))?;
        paths.push(entry.path());
    }
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_evidence_files(&path, out)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
            out.push(path);
        }
    }
    Ok(())
}

fn evaluate_executed_runs(
    owned_evidence: &[ExecutedRun],
) -> Result<QualificationVerification, AdapterError> {
    let qualification = m4_feature_qualification()
        .map_err(|error| AdapterError::Qualification(error.to_string()))?;
    compile_qualification(QUALIFICATION_SCHEMA_VERSION, &feature_qualification_plan())
        .map_err(|error| AdapterError::Qualification(error.to_string()))?;

    let mut evidence = Vec::new();
    let mut listings = Vec::new();
    let mut outcomes = Vec::new();
    for run in owned_evidence {
        listings.push(
            run.listing
                .iter()
                .map(|test| ListedTest {
                    test_id: test.test_id.as_str(),
                    ignored: test.ignored,
                })
                .collect::<Vec<_>>(),
        );
        outcomes.push(
            run.outcomes
                .iter()
                .map(|test| TestOutcome {
                    test_id: test.test_id.as_str(),
                    status: test.status,
                })
                .collect::<Vec<_>>(),
        );
    }
    for ((run, listed), outcome) in owned_evidence
        .iter()
        .zip(listings.iter())
        .zip(outcomes.iter())
    {
        evidence.push(RunEvidence {
            run: run.kind,
            selector: run.selector.as_str(),
            listed_tests: listed,
            outcomes: outcome,
        });
    }

    let verification = qualification
        .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
        .map_err(|error| AdapterError::Qualification(error.to_string()))?;
    for run in owned_evidence {
        if !run.exit_success {
            return Err(AdapterError::CommandFailed {
                phase: "test run",
                context: format!("{} selector {}", run.kind.id(), run.selector),
                status: run.exit_status.clone(),
                diagnostic: run.diagnostic.clone(),
            });
        }
    }
    Ok(verification)
}

/// List, execute and compare the exact release feature-qualification matrix
/// directly on the workspace build.
///
/// `cargo_args` are forwarded to every `nextest list` and `nextest run`
/// invocation. They must be empty or exactly `--config build.rustc-wrapper=''`,
/// so callers cannot replace the adapter's planned package or feature
/// selection. A failing test is still parsed as outcome evidence first;
/// promotion is refused by the sans-I/O comparator before the nonzero runner
/// status is reported.
pub fn verify_execution(cargo_args: &[String]) -> Result<QualificationVerification, AdapterError> {
    verify_execution_with_runner(cargo_args, ci_profile_enabled(), &mut run_cargo)
}

/// Execute a single qualification lane (optionally from a prebuilt or
/// already-extracted nextest archive and/or count-based partition) and write
/// its machine-readable evidence JSON to `evidence_dir`.
pub fn write_lane_evidence(
    lane: RunKind,
    archive_file: Option<&Path>,
    extract_to: Option<&Path>,
    extracted_archive_dir: Option<&Path>,
    partition: Option<PartitionSpec>,
    evidence_dir: &Path,
    cargo_args: &[String],
) -> Result<LaneEvidenceSummary, AdapterError> {
    if archive_file.is_some() && extracted_archive_dir.is_some() {
        return Err(AdapterError::InvalidArgs(
            "--archive-file and --extracted-archive-dir are mutually exclusive".to_owned(),
        ));
    }
    if extract_to.is_some() && archive_file.is_none() {
        return Err(AdapterError::InvalidArgs(
            "--extract-to requires --archive-file <path>".to_owned(),
        ));
    }
    let workspace_root = std::env::current_dir().map_err(io_error("resolve workspace root"))?;
    let owned_extract_dir = match (archive_file, extract_to) {
        (Some(_), None) => Some(TempDirGuard::create("pqvcs-nextest-extract")?),
        _ => None,
    };
    let archive = match (archive_file, extract_to, extracted_archive_dir) {
        (Some(archive_file), Some(extract_to), None) => Some(ArchiveSource::Extract {
            archive_file,
            extract_to,
            workspace_root: workspace_root.as_path(),
        }),
        (Some(archive_file), None, None) => Some(ArchiveSource::Extract {
            archive_file,
            extract_to: owned_extract_dir
                .as_ref()
                .expect("temporary extraction directory created")
                .path(),
            workspace_root: workspace_root.as_path(),
        }),
        (None, None, Some(extracted_dir)) => Some(ArchiveSource::Extracted {
            extracted_dir,
            workspace_root: workspace_root.as_path(),
        }),
        (None, None, None) => None,
        _ => unreachable!("invalid archive flag combinations rejected above"),
    };
    write_lane_evidence_with_runner(
        lane,
        archive,
        partition,
        evidence_dir,
        cargo_args,
        ci_profile_enabled(),
        &mut run_cargo,
    )
}

fn write_lane_evidence_with_runner(
    lane: RunKind,
    archive: Option<ArchiveSource<'_>>,
    partition: Option<PartitionSpec>,
    evidence_dir: &Path,
    cargo_args: &[String],
    ci_profile: bool,
    runner: &mut CargoRunner<'_>,
) -> Result<LaneEvidenceSummary, AdapterError> {
    validate_cargo_args(cargo_args)?;
    if archive.is_some()
        && !matches!(
            lane,
            RunKind::DefaultWorkspace | RunKind::ProductionRefusals
        )
    {
        return Err(AdapterError::InvalidArgs(format!(
            "--archive-file and --extracted-archive-dir are only supported for default-workspace and production-refusals, not {}",
            lane.id()
        )));
    }
    if archive.is_some() && !cargo_args.is_empty() {
        return Err(AdapterError::InvalidArgs(
            "--archive-file and --extracted-archive-dir cannot be combined with Cargo --config overrides".to_owned(),
        ));
    }
    if partition.is_some() && lane != RunKind::DefaultWorkspace {
        return Err(AdapterError::InvalidArgs(format!(
            "--partition is only supported for default-workspace, not {}",
            lane.id()
        )));
    }

    let qualification = m4_feature_qualification()
        .map_err(|error| AdapterError::Qualification(error.to_string()))?;
    let plan = qualification.plan(lane).ok_or_else(|| {
        evidence_error(
            "qualification",
            format!("missing canonical plan {}", lane.id()),
        )
    })?;
    let debug_evidence_dir =
        std::env::var_os("PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR").map(PathBuf::from);
    let recorded = execute_lane_raw(
        plan,
        cargo_args,
        ci_profile,
        archive,
        partition,
        debug_evidence_dir.as_deref(),
        runner,
    )?;

    fs::create_dir_all(evidence_dir)
        .map_err(io_error("create feature-qualification evidence directory"))?;
    let output_path = evidence_dir.join(lane_evidence_filename(lane, partition));
    let bytes = serialize_lane_evidence(&recorded)?;
    fs::write(&output_path, bytes)
        .map_err(io_error("write feature-qualification lane evidence"))?;

    if !recorded.exit_success {
        let context = match partition {
            Some(spec) => format!(
                "{} ({}) selector {}",
                recorded.kind.id(),
                spec.as_arg(),
                recorded.selector
            ),
            None => format!("{} selector {}", recorded.kind.id(), recorded.selector),
        };
        return Err(AdapterError::CommandFailed {
            phase: "test run",
            context,
            status: recorded.exit_status,
            diagnostic: recorded.diagnostic,
        });
    }

    Ok(LaneEvidenceSummary {
        lane,
        partition,
        listed_tests: recorded.listing.len(),
        outcomes: recorded.events.outcomes.len(),
        output_path,
    })
}

/// Load and merge serialized lane/shard evidence files from `evidence_dir` and
/// evaluate the complete four-lane matrix via `m4_feature_qualification().evaluate_execution`.
pub fn verify_evidence_dir(evidence_dir: &Path) -> Result<QualificationVerification, AdapterError> {
    let mut files = Vec::new();
    collect_evidence_files(evidence_dir, &mut files)?;
    if files.is_empty() {
        return Err(evidence_error(
            "evidence-dir",
            format!("no JSON evidence files found in {}", evidence_dir.display()),
        ));
    }

    let mut grouped: BTreeMap<RunKind, Vec<RecordedLaneEvidence>> = BTreeMap::new();
    for path in files {
        let content =
            fs::read_to_string(&path).map_err(io_error("read feature-qualification evidence"))?;
        let record = parse_lane_evidence(&content, &path)?;
        grouped.entry(record.kind).or_default().push(record);
    }

    let mut merged_runs = Vec::new();
    for (kind, mut records) in grouped {
        let any_partitioned = records.iter().any(|record| record.partition.is_some());
        let all_partitioned = records.iter().all(|record| record.partition.is_some());
        if any_partitioned && !all_partitioned {
            return Err(evidence_error(
                "partition",
                format!("{} mixes sharded and unsharded evidence files", kind.id()),
            ));
        }

        if !any_partitioned {
            if records.len() > 1 {
                return Err(evidence_error(
                    "lane-evidence",
                    format!(
                        "{} has {} duplicate unsharded evidence files",
                        kind.id(),
                        records.len()
                    ),
                ));
            }
            let record = records.pop().expect("non-empty group");
            let outcomes = complete_ignored_outcomes(&record.listing, record.events);
            merged_runs.push(ExecutedRun {
                kind: record.kind,
                selector: record.selector,
                listing: record.listing,
                outcomes,
                exit_success: record.exit_success,
                exit_status: record.exit_status,
                diagnostic: record.diagnostic,
            });
            continue;
        }

        if kind != RunKind::DefaultWorkspace {
            return Err(evidence_error(
                "partition",
                format!(
                    "only default-workspace supports sharded evidence, got {}",
                    kind.id()
                ),
            ));
        }

        let expected_total = records[0].partition.expect("partitioned").total;
        let mut by_index: BTreeMap<u32, RecordedLaneEvidence> = BTreeMap::new();
        for record in records {
            let spec = record.partition.expect("partitioned");
            if spec.total != expected_total {
                return Err(evidence_error(
                    "partition",
                    format!(
                        "{} shard total mismatch: expected {}, got {}",
                        kind.id(),
                        expected_total,
                        spec.total
                    ),
                ));
            }
            if by_index.insert(spec.index, record).is_some() {
                return Err(evidence_error(
                    "partition",
                    format!(
                        "{} duplicate shard {} of {}",
                        kind.id(),
                        spec.index,
                        expected_total
                    ),
                ));
            }
        }
        for expected_index in 1..=expected_total {
            if !by_index.contains_key(&expected_index) {
                return Err(evidence_error(
                    "partition",
                    format!(
                        "{} missing shard {} of {}",
                        kind.id(),
                        expected_index,
                        expected_total
                    ),
                ));
            }
        }

        let mut ordered_shards = by_index.into_values();
        let first = ordered_shards.next().expect("at least one shard");
        let selector = first.selector;
        let listing = first.listing;
        let ignored_listed_ids: BTreeSet<&str> = listing
            .iter()
            .filter(|listed| listed.ignored)
            .map(|listed| listed.test_id.as_str())
            .collect();
        let mut merged_outcomes = Vec::new();
        let mut merged_started = BTreeSet::new();
        let mut seen_ignored_skips: BTreeSet<String> = BTreeSet::new();
        let mut first_failure: Option<(String, String)> = None;

        let mut ingest_shard = |shard_events: ExecutionEvents,
                                exit_success: bool,
                                exit_status: String,
                                diagnostic: String| {
            // Under `--partition count:<k>/<n> --run-ignored default`, nextest
            // emits `ignored` (Skipped) events for compile-time `#[ignore]`
            // tests on every shard rather than partitioning them. Collapse at
            // most one `Skipped` per shard for listed compile-time ignored
            // tests across shards, while never deduplicating executable
            // (`Passed`/`Failed`) outcomes, non-ignored `Skipped` outcomes, or
            // duplicate `Skipped` outcomes within the same shard.
            let mut shard_ignored_skips: BTreeSet<String> = BTreeSet::new();
            for outcome in shard_events.outcomes {
                if outcome.status == OutcomeStatus::Skipped
                    && ignored_listed_ids.contains(outcome.test_id.as_str())
                {
                    let first_in_shard = shard_ignored_skips.insert(outcome.test_id.clone());
                    if !first_in_shard || seen_ignored_skips.insert(outcome.test_id.clone()) {
                        merged_outcomes.push(outcome);
                    }
                } else {
                    merged_outcomes.push(outcome);
                }
            }
            merged_started.extend(shard_events.started_test_ids);
            if !exit_success && first_failure.is_none() {
                first_failure = Some((exit_status, diagnostic));
            }
        };

        ingest_shard(
            first.events,
            first.exit_success,
            first.exit_status,
            first.diagnostic,
        );

        for shard in ordered_shards {
            if shard.selector != selector {
                return Err(evidence_error(
                    "partition",
                    format!(
                        "{} selector mismatch across shards: {:?} vs {:?}",
                        kind.id(),
                        selector,
                        shard.selector
                    ),
                ));
            }
            if shard.listing != listing {
                return Err(evidence_error(
                    "partition",
                    format!("{} listed_tests mismatch across shards", kind.id()),
                ));
            }
            ingest_shard(
                shard.events,
                shard.exit_success,
                shard.exit_status,
                shard.diagnostic,
            );
        }

        let outcomes = complete_ignored_outcomes(
            &listing,
            ExecutionEvents {
                outcomes: merged_outcomes,
                started_test_ids: merged_started,
            },
        );
        let (exit_success, exit_status, diagnostic) = match first_failure {
            None => (true, "exit status: 0".to_owned(), String::new()),
            Some((status, diagnostic)) => (false, status, diagnostic),
        };
        merged_runs.push(ExecutedRun {
            kind,
            selector,
            listing,
            outcomes,
            exit_success,
            exit_status,
            diagnostic,
        });
    }

    evaluate_executed_runs(&merged_runs)
}

/// Parse CLI arguments and execute the requested adapter mode.
pub fn run_cli(args: &[String]) -> Result<CliOutcome, AdapterError> {
    match parse_cli_args(args)? {
        CliCommand::VerifyAll { cargo_args } => {
            verify_execution(&cargo_args).map(CliOutcome::Verified)
        }
        CliCommand::WriteLaneEvidence {
            lane,
            archive_file,
            extract_to,
            extracted_archive_dir,
            partition,
            evidence_dir,
            cargo_args,
        } => write_lane_evidence(
            lane,
            archive_file.as_deref(),
            extract_to.as_deref(),
            extracted_archive_dir.as_deref(),
            partition,
            &evidence_dir,
            &cargo_args,
        )
        .map(CliOutcome::LaneRecorded),
        CliCommand::VerifyEvidenceDir { evidence_dir } => {
            verify_evidence_dir(&evidence_dir).map(CliOutcome::Verified)
        }
    }
}

fn verify_execution_with_runner(
    cargo_args: &[String],
    ci_profile: bool,
    runner: &mut CargoRunner<'_>,
) -> Result<QualificationVerification, AdapterError> {
    validate_cargo_args(cargo_args)?;
    let qualification = m4_feature_qualification()
        .map_err(|error| AdapterError::Qualification(error.to_string()))?;
    compile_qualification(QUALIFICATION_SCHEMA_VERSION, &feature_qualification_plan())
        .map_err(|error| AdapterError::Qualification(error.to_string()))?;

    let debug_evidence_dir =
        std::env::var_os("PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR").map(PathBuf::from);
    let mut owned_evidence = Vec::new();
    for kind in PHASE_RUN_ORDER {
        let plan = qualification.plan(*kind).ok_or_else(|| {
            evidence_error(
                "qualification",
                format!("missing canonical plan {}", kind.id()),
            )
        })?;
        owned_evidence.push(execute_run(
            plan,
            cargo_args,
            ci_profile,
            debug_evidence_dir.as_deref(),
            runner,
        )?);
    }

    evaluate_executed_runs(&owned_evidence)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::process::Command;

    use super::*;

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
            validate_cargo_args(&["--config".to_owned(), RUSTC_WRAPPER_OVERRIDE.to_owned(),])
                .is_ok()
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
            vec!["pqvcs-cli::integration$prop_checkout_safety::selected"]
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

    fn run_mock_verification(
        cargo_args: &[String],
        ci_profile: bool,
    ) -> (QualificationVerification, Vec<Vec<String>>) {
        let status = Command::new("cargo")
            .arg("--version")
            .output()
            .unwrap()
            .status;
        let mut calls = Vec::new();
        let mut runner = |args: Vec<OsString>, libtest_json: bool| {
            let strings: Vec<String> = args
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            calls.push(strings.clone());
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

        let verification =
            verify_execution_with_runner(cargo_args, ci_profile, &mut runner).unwrap();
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

        let commands: Vec<&str> = calls.iter().map(|call| call[1].as_str()).collect();
        assert_eq!(
            commands,
            ["list", "run", "list", "run", "list", "run", "list", "run"]
        );

        for call in &calls {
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
            assert!(call.iter().any(|arg| arg == "--workspace"));
            assert!(!call.iter().any(|arg| arg == "--no-default-features"));
            assert!(!call.iter().any(|arg| arg == "--features"));
            assert!(!call.iter().any(|arg| arg == "--lib"));
            assert!(!call.iter().any(|arg| arg == "--test"));
        }
        // Phase 2: NoDefaultBackend.
        for call in &calls[4..6] {
            assert!(!call.iter().any(|arg| arg == "--workspace"));
            assert!(call.iter().any(|arg| arg == "--no-default-features"));
            assert!(call
                .windows(2)
                .any(|window| window[0] == "-p" && window[1] == "pqvcs-kernel"));
            assert!(call.iter().any(|arg| arg == "--lib"));
            assert!(call
                .windows(2)
                .any(|window| window[0] == "--test" && window[1] == "integration"));
            assert!(call
                .windows(2)
                .any(|window| window[0] == "--test" && window[1] == "backend_integration"));
        }
        // Phase 3: FaultInjection.
        for call in &calls[6..8] {
            assert!(!call.iter().any(|arg| arg == "--workspace"));
            assert!(call
                .windows(2)
                .any(|window| window[0] == "-p" && window[1] == "pqvcs-cli"));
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
        for call in &calls {
            let has_ci_profile = call
                .windows(2)
                .any(|window| window[0] == "--profile" && window[1] == "ci");
            if call[1] == "run" {
                assert!(has_ci_profile, "expected --profile ci in {call:?}");
            } else {
                assert!(!has_ci_profile, "unexpected --profile ci in {call:?}");
            }
        }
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
                partition: Some(PartitionSpec { index: 2, total: 4 }),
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
                partition: Some(PartitionSpec { index: 1, total: 4 }),
                evidence_dir: PathBuf::from("/tmp/evidence"),
                cargo_args: Vec::new(),
            }
        );
        assert_eq!(
            parse_cli_args(&strings(&[
                "--lane=ProductionRefusals",
                "--extracted-archive-dir=/tmp/extracted",
                "--write-evidence=/tmp/evidence",
            ]))
            .unwrap(),
            CliCommand::WriteLaneEvidence {
                lane: RunKind::ProductionRefusals,
                archive_file: None,
                extract_to: None,
                extracted_archive_dir: Some(PathBuf::from("/tmp/extracted")),
                partition: None,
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
                partition: None,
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
                "hash:1/4",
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
        let partition = PartitionSpec { index: 3, total: 4 };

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
        let status = Command::new("cargo")
            .arg("--version")
            .output()
            .unwrap()
            .status;
        let entries = [("pqvcs-server-core::pqvcs_server_core$sharded::t1", false)];
        let mut seen_cmds: Vec<Vec<String>> = Vec::new();
        let mut runner = |args: Vec<OsString>, libtest_json: bool| {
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
            Some(PartitionSpec { index: 1, total: 4 }),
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
        let status = Command::new("cargo")
            .arg("--version")
            .output()
            .unwrap()
            .status;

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
            let mut runner = |args: Vec<OsString>, libtest_json: bool| {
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
                Some(PartitionSpec {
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
            let mut runner = |args: Vec<OsString>, _libtest_json: bool| {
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
            let archive = if lane == RunKind::ProductionRefusals {
                Some(ArchiveSource::Extracted {
                    extracted_dir: Path::new("/tmp/extracted"),
                    workspace_root: Path::new("/workspace"),
                })
            } else {
                None
            };
            let summary =
                write_lane_evidence_with_runner(lane, archive, None, dir, &[], true, &mut runner)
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
}
