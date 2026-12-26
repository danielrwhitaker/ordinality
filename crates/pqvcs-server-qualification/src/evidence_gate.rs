//! Evidence-only release gate (task 8.1).
//!
//! The gate is evidence-only: a clean process exit, a branch name, or a later
//! rerun on a different tree is not promotion evidence. Host adapters must
//! submit immutable artifacts for the exact freeze tree. This sans-I/O module
//! validates closure of the Linux/Windows selector matrices, fault-feature
//! lint, decoder fuzz compile/smoke rows, production negative-capability
//! evidence, and the intended-mutant outcome archive.
//!
//! It performs no filesystem, network, process, or clock access and does not
//! trust artifact contents merely because they are present. Missing, empty,
//! duplicated, mismatched, undetected, or wrong-tree evidence is a refusal.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::LazyLock;

use crate::decoder_corpus::m4_decoder_corpus_ref;
use crate::e5_test_inventory::m4_e5_test_inventory_ref;
use crate::validation;

/// Schema/version identifier for this evidence-only gate.
pub const GATE_SCHEMA_VERSION: &str = "m4-evidence-gate/v1";
/// Schema/version identifier for one host's immutable evidence artifact.
pub const PLATFORM_SCHEMA_VERSION: &str = "m4-evidence-gate-platform/v1";
/// Schema/version identifier for the archived intended-mutant outcomes.
pub const MUTATION_ARCHIVE_SCHEMA_VERSION: &str = "m4-mutation-outcomes/v1";

/// Host platform for one independently produced evidence artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostPlatform {
    /// Linux host evidence.
    Linux,
    /// Windows host evidence.
    Windows,
}

impl HostPlatform {
    /// Stable machine-readable host identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }

    /// All required hosts in deterministic order.
    pub const fn all() -> [Self; 2] {
        [Self::Linux, Self::Windows]
    }
}

/// One exact nextest selector matrix lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SelectorLane {
    /// Complete nextest inventory/listing comparison.
    Inventory,
    /// Default-feature workspace selector.
    Default,
    /// No-default-features backend-sensitive selector.
    NoDefaultBackend,
    /// E5 qualified-test selector comparison.
    E5,
    /// Fault-injection selector.
    FaultInjection,
    /// Exact production feature/startup negative-capability selector.
    ProductionRefusals,
}

impl SelectorLane {
    /// Stable machine-readable lane identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Inventory => "inventory",
            Self::Default => "default",
            Self::NoDefaultBackend => "no-default-backend",
            Self::E5 => "e5",
            Self::FaultInjection => "fault-injection",
            Self::ProductionRefusals => "production-refusals",
        }
    }

    /// All required selector lanes in deterministic order.
    pub const fn all() -> [Self; 6] {
        [
            Self::Inventory,
            Self::Default,
            Self::NoDefaultBackend,
            Self::E5,
            Self::FaultInjection,
            Self::ProductionRefusals,
        ]
    }
}

/// Exact immutable source identity under evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreezeTree<'a> {
    /// Full lowercase hexadecimal Git commit object ID.
    pub commit: &'a str,
    /// Full lowercase hexadecimal Git tree object ID for that commit.
    pub tree: &'a str,
}

/// Summary fact for one selector lane after the runner-side listed/executed
/// comparison has already completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneFact<'a> {
    /// Canonical lane identity.
    pub lane: SelectorLane,
    /// Number of tests selected by the exact list operation.
    pub listed: usize,
    /// Number of final test outcomes selected by execution.
    pub executed: usize,
    /// Number of outcomes accepted as passing evidence by the lane comparator.
    pub passed: usize,
    /// Runner-side comparison state; must be exactly `exact-pass`.
    pub comparison: &'a str,
    /// SHA-256 hex digest of the immutable raw list/run transcript archive.
    pub artifact_sha256: &'a str,
}

/// Archived fault-feature lint outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LintFact<'a> {
    /// Exact command line archived by the host runner.
    pub command: &'a str,
    /// Process exit code; zero is required.
    pub exit_code: i32,
    /// SHA-256 hex digest of the immutable lint transcript.
    pub artifact_sha256: &'a str,
}

/// Archived production negative-capability counts from the exact refusal selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegativeCapabilityFact<'a> {
    /// Number of pinned feature/admission refusal tests accepted as passing.
    pub feature_refusals: usize,
    /// Number of pinned startup refusal tests accepted as passing.
    pub startup_refusals: usize,
    /// SHA-256 hex digest of the immutable refusal transcript.
    pub artifact_sha256: &'a str,
}

/// Compile/smoke evidence for one inventoried decoder fuzz target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuzzFact<'a> {
    /// Exact fuzz target name from the M4 decoder corpus inventory.
    pub fuzz_target: &'a str,
    /// Whether the target compiled.
    pub compiled: bool,
    /// Number of deterministic smoke cases executed; zero is not evidence.
    pub smoke_cases: usize,
    /// SHA-256 hex digest of the immutable compile/smoke transcript.
    pub artifact_sha256: &'a str,
}

/// Outcome for one intended-mutant case. The case ID is `feature/case` using
/// the stable identifiers in the E5 inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutationOutcome<'a> {
    /// Stable feature-scoped mutant case identifier.
    pub case_id: &'a str,
    /// Whether the mutant was detected with the expected refusal/failure.
    pub detected: bool,
    /// SHA-256 hex digest of the raw outcome row or transcript.
    pub artifact_sha256: &'a str,
}

/// Immutable archived mutation outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutationArchive<'a> {
    /// Archive schema version.
    pub schema_version: &'a str,
    /// SHA-256 hex digest of the canonical archive bytes.
    pub archive_sha256: &'a str,
    /// Exact outcome rows.
    pub outcomes: &'a [MutationOutcome<'a>],
}

/// One host's complete immutable evidence artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformEvidence<'a> {
    /// Artifact schema version.
    pub schema_version: &'a str,
    /// Host that produced the artifact.
    pub platform: HostPlatform,
    /// Exact freeze identity recorded by the producer.
    pub freeze: FreezeTree<'a>,
    /// Exact selector matrix facts.
    pub lanes: &'a [LaneFact<'a>],
    /// Fault-feature lint fact.
    pub fault_feature_lint: LintFact<'a>,
    /// Production negative-capability evidence fact.
    pub production_negative_capability: NegativeCapabilityFact<'a>,
    /// Decoder fuzz compile/smoke rows.
    pub fuzz_targets: &'a [FuzzFact<'a>],
    /// Archived intended-mutant outcomes.
    pub mutation_archive: MutationArchive<'a>,
}

/// Classified ways host or paired freeze evidence fails the gate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvidenceGateIncomplete {
    /// Unsupported gate or platform artifact schema.
    pub wrong_schema_version: bool,
    /// Malformed freeze object IDs.
    pub invalid_freeze_ids: Vec<String>,
    /// Host artifacts whose freeze differs from the exact freeze under evaluation.
    pub wrong_freeze_hosts: Vec<String>,
    /// Required host artifacts that are absent.
    pub missing_hosts: Vec<String>,
    /// Host artifacts supplied more than once.
    pub duplicate_hosts: Vec<String>,
    /// Required selector lanes absent on a host.
    pub missing_lanes: Vec<String>,
    /// Selector lanes duplicated on a host.
    pub duplicate_lanes: Vec<String>,
    /// Lanes whose listed/executed/passed sets are empty.
    pub empty_lane_sets: Vec<String>,
    /// Lanes whose listed, executed, and accepted counts differ.
    pub lane_count_mismatches: Vec<String>,
    /// Missing or malformed immutable artifact digests.
    pub invalid_artifact_digests: Vec<String>,
    /// Fault-feature lint commands with nonzero exit or wrong command identity.
    pub lint_failures: Vec<String>,
    /// Missing production feature/startup refusal evidence.
    pub negative_capability_failures: Vec<String>,
    /// Inventoried decoder fuzz targets with no compile/smoke row.
    pub missing_fuzz_targets: Vec<String>,
    /// Fuzz target rows not present in the canonical inventory or duplicated.
    pub invalid_fuzz_targets: Vec<String>,
    /// Fuzz targets that did not compile or had no smoke execution.
    pub fuzz_smoke_failures: Vec<String>,
    /// Mutation archive has the wrong schema, no rows, or a malformed archive digest.
    pub invalid_mutation_archive: Vec<String>,
    /// Required intended-mutant cases absent from the archive.
    pub missing_mutation_cases: Vec<String>,
    /// Mutation rows outside the canonical inventory or duplicated.
    pub invalid_mutation_cases: Vec<String>,
    /// Intended mutants not detected.
    pub undetected_mutations: Vec<String>,
}

/// Error returned when the evidence-only gate refuses promotion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceGateError {
    /// Evidence is incomplete, mutable, wrong-tree, hollow, or inconsistent.
    Incomplete(Box<EvidenceGateIncomplete>),
}

impl fmt::Display for EvidenceGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(r) => write!(
                f,
                "ERR_EVIDENCE_GATE_INCOMPLETE missing_hosts={} duplicate_hosts={} wrong_freeze_hosts={} missing_lanes={} empty_lane_sets={} lane_count_mismatches={} lint_failures={} missing_fuzz_targets={} fuzz_smoke_failures={} missing_mutation_cases={} undetected_mutations={} wrong_schema={}",
                r.missing_hosts.len(), r.duplicate_hosts.len(), r.wrong_freeze_hosts.len(),
                r.missing_lanes.len(), r.empty_lane_sets.len(), r.lane_count_mismatches.len(),
                r.lint_failures.len(), r.missing_fuzz_targets.len(), r.fuzz_smoke_failures.len(),
                r.missing_mutation_cases.len(), r.undetected_mutations.len(), r.wrong_schema_version
            ),
        }
    }
}
impl std::error::Error for EvidenceGateError {}

/// Counts for one accepted host artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformVerification {
    /// Host platform.
    pub platform: HostPlatform,
    /// Number of exact selector lanes.
    pub lanes: usize,
    /// Number of accepted test outcomes across the lanes.
    pub tests: usize,
    /// Number of compile/smoke decoder fuzz targets.
    pub fuzz_targets: usize,
    /// Number of detected intended mutants.
    pub mutations: usize,
}

/// Counts for the paired Linux/Windows evidence-only gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateVerification {
    /// Number of host artifacts accepted.
    pub hosts: usize,
    /// Total exact selector lanes accepted.
    pub lanes: usize,
    /// Total accepted test outcomes.
    pub tests: usize,
    /// Total compile/smoke decoder fuzz targets.
    pub fuzz_targets: usize,
    /// Total detected intended mutants.
    pub mutations: usize,
}

fn prefixed(host: HostPlatform, kind: &str, id: &str) -> String {
    format!("{}:{kind}:{id}", host.id())
}
static CANONICAL_MUTATION_CASES: LazyLock<BTreeSet<String>> = LazyLock::new(|| {
    let mut out = BTreeSet::new();
    if let Ok(inventory) = m4_e5_test_inventory_ref() {
        for (_, feature) in inventory.features() {
            for case in &feature.cases {
                if case.polarity.counts_mutant() {
                    out.insert(format!("{}/{}", feature.feature, case.case));
                }
            }
        }
    }
    out
});

static CANONICAL_FUZZ_TARGETS: LazyLock<Option<BTreeSet<&'static str>>> = LazyLock::new(|| {
    m4_decoder_corpus_ref().ok().map(|corpus| {
        corpus
            .targets()
            .map(|(_, target)| target.fuzz_target)
            .collect()
    })
});

fn canonical_mutation_cases() -> &'static BTreeSet<String> {
    &CANONICAL_MUTATION_CASES
}
fn validate_freeze(
    report: &mut EvidenceGateIncomplete,
    host: HostPlatform,
    expected: FreezeTree<'_>,
    actual: FreezeTree<'_>,
) {
    for (label, value) in [("commit", actual.commit), ("tree", actual.tree)] {
        if !validation::valid_object_id(value) {
            report.invalid_freeze_ids.push(prefixed(host, label, value));
        }
    }
    if actual != expected {
        report.wrong_freeze_hosts.push(host.id().to_owned());
    }
}
fn validate_lanes(report: &mut EvidenceGateIncomplete, evidence: &PlatformEvidence<'_>) -> usize {
    let mut seen = BTreeSet::new();
    let mut total = 0usize;
    for fact in evidence.lanes {
        if !seen.insert(fact.lane) {
            report
                .duplicate_lanes
                .push(prefixed(evidence.platform, "lane", fact.lane.id()));
        }
        if !validation::valid_sha256(fact.artifact_sha256) {
            report.invalid_artifact_digests.push(prefixed(
                evidence.platform,
                "lane-archive",
                fact.lane.id(),
            ));
        }
        if fact.comparison != "exact-pass" {
            report.lane_count_mismatches.push(prefixed(
                evidence.platform,
                "lane-comparison",
                fact.lane.id(),
            ));
        }
        if fact.listed == 0 || fact.executed == 0 || fact.passed == 0 {
            report
                .empty_lane_sets
                .push(prefixed(evidence.platform, "lane", fact.lane.id()));
        }
        if fact.listed != fact.executed || fact.executed != fact.passed {
            report
                .lane_count_mismatches
                .push(prefixed(evidence.platform, "lane", fact.lane.id()));
        }
        total = total.saturating_add(fact.passed);
    }
    for lane in SelectorLane::all() {
        if !seen.contains(&lane) {
            report
                .missing_lanes
                .push(prefixed(evidence.platform, "lane", lane.id()));
        }
    }
    total
}
fn supported_fault_lint_command(command: &str) -> bool {
    const CANONICAL: &[&str] = &[
        "cargo",
        "clippy",
        "--locked",
        "-p",
        "pqvcs-cli-wc",
        "-p",
        "pqvcs-cli-git",
        "-p",
        "pqvcs-cli-fault-tests",
        "--lib",
        "--test",
        "fault_integration",
        "--features",
        "fault-injection",
        "--",
        "-D",
        "warnings",
    ];
    const WINDOWS_WRAPPER_OVERRIDE: &[&str] = &[
        "cargo",
        "clippy",
        "--config",
        "build.rustc-wrapper=''",
        "--locked",
        "-p",
        "pqvcs-cli-wc",
        "-p",
        "pqvcs-cli-git",
        "-p",
        "pqvcs-cli-fault-tests",
        "--lib",
        "--test",
        "fault_integration",
        "--features",
        "fault-injection",
        "--",
        "-D",
        "warnings",
    ];
    const LEGACY_CANONICAL: &[&str] = &[
        "cargo",
        "clippy",
        "--locked",
        "-p",
        "pqvcs-cli",
        "--all-targets",
        "--features",
        "fault-injection",
        "--",
        "-D",
        "warnings",
    ];
    const LEGACY_WINDOWS_WRAPPER_OVERRIDE: &[&str] = &[
        "cargo",
        "clippy",
        "--config",
        "build.rustc-wrapper=''",
        "--locked",
        "-p",
        "pqvcs-cli",
        "--all-targets",
        "--features",
        "fault-injection",
        "--",
        "-D",
        "warnings",
    ];
    let tokens = command.split_whitespace().collect::<Vec<_>>();
    matches!(
        tokens.as_slice(),
        CANONICAL | WINDOWS_WRAPPER_OVERRIDE | LEGACY_CANONICAL | LEGACY_WINDOWS_WRAPPER_OVERRIDE
    )
}

fn validate_lint(report: &mut EvidenceGateIncomplete, evidence: &PlatformEvidence<'_>) {
    let fact = evidence.fault_feature_lint;
    if fact.exit_code != 0 || !supported_fault_lint_command(fact.command) {
        report.lint_failures.push(prefixed(
            evidence.platform,
            "fault-feature-lint",
            fact.command,
        ));
    }
    if !validation::valid_sha256(fact.artifact_sha256) {
        report.invalid_artifact_digests.push(prefixed(
            evidence.platform,
            "lint-archive",
            "fault-injection",
        ));
    }
}
fn validate_negative_capability(
    report: &mut EvidenceGateIncomplete,
    evidence: &PlatformEvidence<'_>,
) {
    let fact = evidence.production_negative_capability;
    if fact.feature_refusals == 0 || fact.startup_refusals == 0 {
        report.negative_capability_failures.push(prefixed(
            evidence.platform,
            "production-negative-capability",
            "missing-feature-or-startup-refusal",
        ));
    }
    if !validation::valid_sha256(fact.artifact_sha256) {
        report.invalid_artifact_digests.push(prefixed(
            evidence.platform,
            "negative-capability-archive",
            "production-refusals",
        ));
    }
}

fn validate_fuzz(report: &mut EvidenceGateIncomplete, evidence: &PlatformEvidence<'_>) -> usize {
    let Some(canonical) = CANONICAL_FUZZ_TARGETS.as_ref() else {
        report.wrong_schema_version = true;
        return 0;
    };
    let mut seen = BTreeSet::new();
    for fact in evidence.fuzz_targets {
        if !canonical.contains(fact.fuzz_target) || !seen.insert(fact.fuzz_target) {
            report.invalid_fuzz_targets.push(prefixed(
                evidence.platform,
                "fuzz-target",
                fact.fuzz_target,
            ));
        }
        if !fact.compiled || fact.smoke_cases == 0 {
            report.fuzz_smoke_failures.push(prefixed(
                evidence.platform,
                "fuzz-target",
                fact.fuzz_target,
            ));
        }
        if !validation::valid_sha256(fact.artifact_sha256) {
            report.invalid_artifact_digests.push(prefixed(
                evidence.platform,
                "fuzz-archive",
                fact.fuzz_target,
            ));
        }
    }
    for &target in canonical {
        if !seen.contains(target) {
            report
                .missing_fuzz_targets
                .push(prefixed(evidence.platform, "fuzz-target", target));
        }
    }
    seen.len()
}
fn validate_mutations(
    report: &mut EvidenceGateIncomplete,
    evidence: &PlatformEvidence<'_>,
) -> usize {
    let host = evidence.platform;
    let archive = evidence.mutation_archive;
    if archive.schema_version != MUTATION_ARCHIVE_SCHEMA_VERSION
        || archive.outcomes.is_empty()
        || !validation::valid_sha256(archive.archive_sha256)
    {
        report.invalid_mutation_archive.push(prefixed(
            host,
            "mutation-archive",
            archive.schema_version,
        ));
    }
    let canonical = canonical_mutation_cases();
    let mut seen = BTreeSet::new();
    for outcome in archive.outcomes {
        if !canonical.contains(outcome.case_id) || !seen.insert(outcome.case_id) {
            report
                .invalid_mutation_cases
                .push(prefixed(host, "mutation-case", outcome.case_id));
        }
        if !outcome.detected {
            report
                .undetected_mutations
                .push(prefixed(host, "mutation-case", outcome.case_id));
        }
        if !validation::valid_sha256(outcome.artifact_sha256) {
            report.invalid_artifact_digests.push(prefixed(
                host,
                "mutation-archive-row",
                outcome.case_id,
            ));
        }
    }
    for case in canonical {
        if !seen.contains(case.as_str()) {
            report
                .missing_mutation_cases
                .push(prefixed(host, "mutation-case", case));
        }
    }
    seen.len()
}

/// Evaluate one host artifact against the exact freeze identity.
pub fn evaluate_platform(
    freeze: FreezeTree<'_>,
    evidence: &PlatformEvidence<'_>,
) -> Result<PlatformVerification, EvidenceGateError> {
    let mut report = EvidenceGateIncomplete::default();
    if evidence.schema_version != PLATFORM_SCHEMA_VERSION {
        report.wrong_schema_version = true;
    }
    validate_freeze(&mut report, evidence.platform, freeze, evidence.freeze);
    let tests = validate_lanes(&mut report, evidence);
    validate_lint(&mut report, evidence);
    validate_negative_capability(&mut report, evidence);
    let fuzz_targets = validate_fuzz(&mut report, evidence);
    let mutations = validate_mutations(&mut report, evidence);
    if report != EvidenceGateIncomplete::default() {
        return Err(EvidenceGateError::Incomplete(Box::new(report)));
    }
    Ok(PlatformVerification {
        platform: evidence.platform,
        lanes: evidence.lanes.len(),
        tests,
        fuzz_targets,
        mutations,
    })
}

/// Evaluate the required Linux and Windows host artifacts against one exact
/// freeze tree. The pair is closed: no host may substitute for the other.
pub fn evaluate_gate(
    schema_version: &str,
    freeze: FreezeTree<'_>,
    artifacts: &[PlatformEvidence<'_>],
) -> Result<GateVerification, EvidenceGateError> {
    let mut report = EvidenceGateIncomplete::default();
    if schema_version != GATE_SCHEMA_VERSION {
        report.wrong_schema_version = true;
    }
    if artifacts.is_empty() {
        report
            .missing_hosts
            .extend(HostPlatform::all().map(|host| host.id().to_owned()));
    }
    let mut seen = BTreeSet::new();
    for artifact in artifacts {
        if !seen.insert(artifact.platform) {
            report
                .duplicate_hosts
                .push(artifact.platform.id().to_owned());
        }
    }
    for host in HostPlatform::all() {
        if !seen.contains(&host) && !artifacts.is_empty() {
            report.missing_hosts.push(host.id().to_owned());
        }
    }
    if report != EvidenceGateIncomplete::default() {
        return Err(EvidenceGateError::Incomplete(Box::new(report)));
    }
    let mut out = GateVerification {
        hosts: 0,
        lanes: 0,
        tests: 0,
        fuzz_targets: 0,
        mutations: 0,
    };
    let mut first_error = None;
    for artifact in artifacts {
        match evaluate_platform(freeze, artifact) {
            Ok(v) => {
                out.hosts = out.hosts.saturating_add(1);
                out.lanes = out.lanes.saturating_add(v.lanes);
                out.tests = out.tests.saturating_add(v.tests);
                out.fuzz_targets = out.fuzz_targets.saturating_add(v.fuzz_targets);
                out.mutations = out.mutations.saturating_add(v.mutations);
            }
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{freeze, COMMIT};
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
            "cargo clippy --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli-fault-tests --lib --test fault_integration --features fault-injection -- -D warnings",
            "cargo clippy --config build.rustc-wrapper='' --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli-fault-tests --lib --test fault_integration --features fault-injection -- -D warnings",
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
}
