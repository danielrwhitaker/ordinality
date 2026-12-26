//! Release feature qualification (task 6.10).
//!
//! Task 6.9 inventories the E5 feature tests. This module is deliberately independent of that
//! inventory: it qualifies the release selector matrix by matching runner-supplied test IDs to
//! final outcomes for the exact default, no-default/backend, fault-injection, and production
//! negative-capability selectors. Passing inventory evidence cannot substitute for a missing or
//! mismatched release run, and a release test passing under the default run cannot substitute for
//! the same pinned test missing from the production refusal run.
//!
//! The module is sans-I/O. It does not invoke Cargo, infer success from a process exit status, or
//! treat a skipped/ignored test as passing evidence. Compile-time ignored entries are accounted
//! for as non-executable listings: they must have exactly one final skipped/ignored outcome rather
//! than being silently dropped or treated as passing. Every other listed test must have exactly
//! one passing outcome. Empty executable sets, duplicate listings or outcomes, unlisted outcomes,
//! missing outcomes, wrong selector expressions, missing pinned refusal tests, and unexpected
//! tests in the exact production refusal run all refuse promotion.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::validation;

/// Schema/version identifier for the canonical release qualification plan.
pub const QUALIFICATION_SCHEMA_VERSION: &str = "m4-feature-qualification/v1";
/// Schema/version identifier for runner-supplied release execution evidence.
pub const QUALIFICATION_EXECUTION_SCHEMA_VERSION: &str = "m4-feature-qualification-execution/v1";

/// Exact filter expression for the default workspace selector.
pub const DEFAULT_SELECTOR: &str = "default()";
/// Exact filter expression for the interim no-default backend selector.
pub const NO_DEFAULT_BACKEND_SELECTOR: &str = "test(backend_)";
/// Exact filter expression for the fault-injection selector.
pub const FAULT_INJECTION_SELECTOR: &str =
    "test(prop_checkout_safety) | test(backend_prop_git_crash) | test(export_fault_env)";

const INTERIM_PACKAGES: &[&str] = &[
    "pqvcs-kernel",
    "pqvcs-sign",
    "pqvcs-cli-core",
    "pqvcs-cli-wc",
    "pqvcs-cli-git",
    "pqvcs-cli",
    "pqvcs-keystore",
];
const FAULT_TESTS_PACKAGE: &[&str] = &["pqvcs-cli-fault-tests"];

/// One release selector run whose evidence is independently required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RunKind {
    /// Default-feature workspace tests selected by `default()`.
    DefaultWorkspace,
    /// Backend-sensitive tests in the interim `--no-default-features` build.
    NoDefaultBackend,
    /// Checkout, bridge, export and process fault-injection tests.
    FaultInjection,
    /// Exact production feature/startup refusal tests.
    ProductionRefusals,
}

impl RunKind {
    /// Stable machine-readable run identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::DefaultWorkspace => "default-workspace",
            Self::NoDefaultBackend => "no-default-backend",
            Self::FaultInjection => "fault-injection",
            Self::ProductionRefusals => "production-refusals",
        }
    }

    /// All canonical runs in deterministic order.
    pub const fn all() -> [Self; 4] {
        [
            Self::DefaultWorkspace,
            Self::NoDefaultBackend,
            Self::FaultInjection,
            Self::ProductionRefusals,
        ]
    }
}

/// Package scope of one selector run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageScope {
    /// The complete workspace.
    Workspace,
    /// An exact closed package set.
    Packages(&'static [&'static str]),
}

/// Cargo feature selection of one selector run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureSelection {
    /// Default package features.
    Default,
    /// `--no-default-features`.
    NoDefault,
    /// Exactly one additional package feature.
    Enabled(&'static str),
}

/// Exact selector expression identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectorKind {
    /// Nextest's default set for the default-feature workspace archive.
    DefaultWorkspace,
    /// The backend-sensitive no-default selector used by the check script.
    NoDefaultBackend,
    /// The fault-injection selector used by the check script.
    FaultInjection,
    /// The closed union of exact pinned production-refusal test IDs.
    ExactProductionRefusals,
}

impl SelectorKind {
    /// Render the exact nextest filter expression.
    pub fn expression(self) -> String {
        match self {
            Self::DefaultWorkspace => DEFAULT_SELECTOR.to_owned(),
            Self::NoDefaultBackend => NO_DEFAULT_BACKEND_SELECTOR.to_owned(),
            Self::FaultInjection => FAULT_INJECTION_SELECTOR.to_owned(),
            Self::ExactProductionRefusals => production_refusal_selector(),
        }
    }
}

/// The negative-capability behavior carried by a pinned test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RefusalEvidenceKind {
    /// A production feature or test-double admission/activation refusal.
    Feature,
    /// A startup refusal before use of a forbidden test double.
    Startup,
}

impl RefusalEvidenceKind {
    /// Stable machine-readable class identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Feature => "feature-refusal",
            Self::Startup => "startup-refusal",
        }
    }
}

/// One exact production feature/startup refusal test.
///
/// The ID is the canonical nextest execution ID
/// `package::binary-name$module-qualified-test-selector`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PinnedRefusalTest {
    /// Canonical nextest execution ID.
    pub test_id: &'static str,
    /// Negative-capability behavior evidenced by the test.
    pub kind: RefusalEvidenceKind,
}

/// Exact production refusal tests. These are probes for the release profile's
/// negative-capability boundary, not a claim that the broader E5 inventory is
/// unnecessary. Each test must pass in the dedicated exact production run.
pub const PRODUCTION_REFUSAL_TESTS: &[PinnedRefusalTest] = &[
    PinnedRefusalTest {
        test_id: "pqvcs-kernel::integration$unit::root_backend_tests::production_flag_is_refused",
        kind: RefusalEvidenceKind::Feature,
    },
    PinnedRefusalTest {
        test_id: "pqvcs-build-firewall::pqvcs_build_firewall$capability::tests::at_c20_unbuilt_feature_refusal_precedes_every_effect",
        kind: RefusalEvidenceKind::Feature,
    },
    PinnedRefusalTest {
        test_id: "pqvcs-build-firewall::pqvcs_build_firewall$firewall::tests::at_c20_missing_compile_time_release_refusal_is_typed",
        kind: RefusalEvidenceKind::Feature,
    },
    PinnedRefusalTest {
        test_id: "pqvcs-build-firewall::pqvcs_build_firewall$firewall::tests::at_c20_mutant_server_sim_release_path_is_typed_but_dev_edges_are_allowed",
        kind: RefusalEvidenceKind::Feature,
    },
    PinnedRefusalTest {
        test_id: "pqvcs-build-firewall::pqvcs_build_firewall$firewall::tests::at_c20_mutant_test_signer_release_activation_is_typed",
        kind: RefusalEvidenceKind::Feature,
    },
    PinnedRefusalTest {
        test_id: "pqvcs-server-governance::unit$differential_harness::part_1::production_compile_refuses_simulation_case_provenance",
        kind: RefusalEvidenceKind::Feature,
    },
    PinnedRefusalTest {
        test_id: "pqvcs-server-governance::unit$differential_harness::part_1::production_profile_refuses_simulation_comparator_before_scan",
        kind: RefusalEvidenceKind::Feature,
    },
    PinnedRefusalTest {
        test_id: "pqvcs-server-governance::unit$differential_harness::part_1::production_profile_refuses_simulation_selected_provider_before_scan",
        kind: RefusalEvidenceKind::Feature,
    },
    PinnedRefusalTest {
        test_id: "pqvcs-server-sim::sim_atc$at19_determinism_seams::at19_positive_production_profile_refuses_every_simulation_adapter_before_use",
        kind: RefusalEvidenceKind::Feature,
    },
    PinnedRefusalTest {
        test_id: "pqvcs-build-firewall::pqvcs_build_firewall$capability::tests::at_c20_release_test_doubles_are_refused_at_startup",
        kind: RefusalEvidenceKind::Startup,
    },
    PinnedRefusalTest {
        test_id: "pqvcs-server-sim::sim_atc$atc21_atc11_profile_promotion::atc21_wrong_profile_predecessor_refuses_before_startup_and_never_enables_production",
        kind: RefusalEvidenceKind::Startup,
    },
];

fn parse_test_id(test_id: &str) -> Option<(&str, &str, &str)> {
    let (binary_part, selector) = test_id.split_once('$')?;
    let (package, binary) = binary_part.split_once("::")?;
    if valid_package_or_binary(package)
        && valid_package_or_binary(binary)
        && valid_test_selector(selector)
    {
        Some((package, binary, selector))
    } else {
        None
    }
}

fn valid_package_or_binary(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_test_selector(selector: &str) -> bool {
    !selector.is_empty() && selector.split("::").all(validation::valid_ident_segment)
}

fn production_clause(test: &PinnedRefusalTest) -> Option<String> {
    let (package, binary, selector) = parse_test_id(test.test_id)?;
    Some(format!(
        "(package(={package}) & binary(={binary}) & test(={selector}))"
    ))
}

/// Render the exact union selector for every pinned production-refusal test.
///
/// The clauses are sorted by canonical test ID, so the expression is stable
/// byte-for-byte. Exact equality matchers prevent similarly-prefixed tests
/// from silently widening the production refusal run.
pub fn production_refusal_selector() -> String {
    let mut clauses = BTreeMap::new();
    for test in PRODUCTION_REFUSAL_TESTS {
        if let Some(clause) = production_clause(test) {
            clauses.insert(test.test_id, clause);
        }
    }
    clauses.into_values().collect::<Vec<_>>().join(" | ")
}

/// One selector-run plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunPlan {
    /// Run identity.
    pub kind: RunKind,
    /// Closed package scope.
    pub package_scope: PackageScope,
    /// Cargo feature selection.
    pub feature_selection: FeatureSelection,
    /// Exact selector identity.
    pub selector: SelectorKind,
    /// Pinned exact refusal tests. Nonempty only for production refusals.
    pub pinned_tests: &'static [PinnedRefusalTest],
}

impl RunPlan {
    /// Render the exact nextest filter expression for this run.
    pub fn filter_expression(&self) -> String {
        self.selector.expression()
    }
}

/// Canonical release selector plan.
pub fn feature_qualification_plan() -> Vec<RunPlan> {
    vec![
        RunPlan {
            kind: RunKind::DefaultWorkspace,
            package_scope: PackageScope::Workspace,
            feature_selection: FeatureSelection::Default,
            selector: SelectorKind::DefaultWorkspace,
            pinned_tests: &[],
        },
        RunPlan {
            kind: RunKind::NoDefaultBackend,
            package_scope: PackageScope::Packages(INTERIM_PACKAGES),
            feature_selection: FeatureSelection::NoDefault,
            selector: SelectorKind::NoDefaultBackend,
            pinned_tests: &[],
        },
        RunPlan {
            kind: RunKind::FaultInjection,
            package_scope: PackageScope::Packages(FAULT_TESTS_PACKAGE),
            feature_selection: FeatureSelection::Enabled("fault-injection"),
            selector: SelectorKind::FaultInjection,
            pinned_tests: &[],
        },
        RunPlan {
            kind: RunKind::ProductionRefusals,
            package_scope: PackageScope::Workspace,
            feature_selection: FeatureSelection::Default,
            selector: SelectorKind::ExactProductionRefusals,
            pinned_tests: PRODUCTION_REFUSAL_TESTS,
        },
    ]
}

/// Classified ways a supplied qualification plan can be incomplete or wrong.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanIncomplete {
    /// Supplied plan schema is not supported.
    pub wrong_schema_version: bool,
    /// No run plans were supplied.
    pub empty_plan: bool,
    /// Canonical runs absent from the plan.
    pub missing_runs: Vec<&'static str>,
    /// Run kinds appearing more than once.
    pub duplicate_runs: Vec<&'static str>,
    /// Runs whose package/feature/selector configuration is not canonical.
    pub wrong_run_configurations: Vec<&'static str>,
    /// Non-production runs carrying pinned production tests.
    pub pinned_tests_outside_production_run: Vec<&'static str>,
    /// The production run has no pinned exact tests.
    pub empty_production_refusal_set: bool,
    /// Malformed pinned test IDs, rendered as the malformed ID.
    pub invalid_pinned_tests: Vec<String>,
    /// Duplicate pinned test IDs.
    pub duplicate_pinned_tests: Vec<String>,
    /// Refusal evidence classes absent from the production run.
    pub missing_refusal_classes: Vec<&'static str>,
}

impl PlanIncomplete {
    fn any(&self) -> bool {
        self.wrong_schema_version
            || self.empty_plan
            || !self.missing_runs.is_empty()
            || !self.duplicate_runs.is_empty()
            || !self.wrong_run_configurations.is_empty()
            || !self.pinned_tests_outside_production_run.is_empty()
            || self.empty_production_refusal_set
            || !self.invalid_pinned_tests.is_empty()
            || !self.duplicate_pinned_tests.is_empty()
            || !self.missing_refusal_classes.is_empty()
    }
}

/// Feature-qualification plan construction failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// The selector plan is not the closed canonical release matrix.
    QualificationPlanIncomplete(Box<PlanIncomplete>),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QualificationPlanIncomplete(report) => write!(
                f,
                "ERR_FEATURE_QUALIFICATION_PLAN_INCOMPLETE missing_runs={} duplicate_runs={} wrong_configurations={} outside_pinned={} invalid_pinned={} duplicate_pinned={} missing_classes={} empty_plan={} empty_production={} wrong_schema={}",
                report.missing_runs.len(),
                report.duplicate_runs.len(),
                report.wrong_run_configurations.len(),
                report.pinned_tests_outside_production_run.len(),
                report.invalid_pinned_tests.len(),
                report.duplicate_pinned_tests.len(),
                report.missing_refusal_classes.len(),
                report.empty_plan,
                report.empty_production_refusal_set,
                report.wrong_schema_version
            ),
        }
    }
}

impl std::error::Error for PlanError {}

fn sort_plan_report(report: &mut PlanIncomplete) {
    report.missing_runs.sort_unstable();
    report.missing_runs.dedup();
    report.duplicate_runs.sort_unstable();
    report.duplicate_runs.dedup();
    report.wrong_run_configurations.sort_unstable();
    report.wrong_run_configurations.dedup();
    report.pinned_tests_outside_production_run.sort_unstable();
    report.pinned_tests_outside_production_run.dedup();
    report.invalid_pinned_tests.sort();
    report.invalid_pinned_tests.dedup();
    report.duplicate_pinned_tests.sort();
    report.duplicate_pinned_tests.dedup();
    report.missing_refusal_classes.sort_unstable();
    report.missing_refusal_classes.dedup();
}

/// A compiled closed release qualification plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureQualification {
    plans: BTreeMap<RunKind, RunPlan>,
}

impl FeatureQualification {
    /// Number of independent selector runs required for promotion.
    pub fn run_count(&self) -> usize {
        self.plans.len()
    }

    /// Exact plan lookup.
    pub fn plan(&self, kind: RunKind) -> Option<&RunPlan> {
        self.plans.get(&kind)
    }

    /// Iterate plans in deterministic run-kind order.
    pub fn plans(&self) -> impl Iterator<Item = (RunKind, &RunPlan)> + '_ {
        self.plans.iter().map(|(kind, plan)| (*kind, plan))
    }

    /// Number of pinned production feature/startup refusal tests.
    pub fn pinned_refusal_count(&self) -> usize {
        self.plans
            .get(&RunKind::ProductionRefusals)
            .map_or(0, |plan| plan.pinned_tests.len())
    }

    /// Compare runner-supplied list/outcome evidence with the exact release matrix.
    ///
    /// Every canonical run must appear exactly once. For each run, the list is
    /// the set selected by the exact filter expression. Compile-time ignored
    /// entries are accounted for but are not executable evidence; each requires
    /// exactly one `Skipped` outcome and does not count as a pass. Every other
    /// listed ID must have exactly one `Passed` outcome, and every outcome must
    /// name a listed ID.
    pub fn evaluate_execution(
        &self,
        schema_version: &str,
        evidence: &[RunEvidence<'_>],
    ) -> Result<QualificationVerification, ExecutionError> {
        let mut report = ExecutionIncomplete {
            wrong_schema_version: schema_version != QUALIFICATION_EXECUTION_SCHEMA_VERSION,
            empty_evidence: evidence.is_empty(),
            ..ExecutionIncomplete::default()
        };

        let mut supplied = BTreeMap::<RunKind, usize>::new();
        for run in evidence {
            supplied
                .entry(run.run)
                .and_modify(|count| *count = (*count).saturating_add(1))
                .or_insert(1);
        }
        for kind in RunKind::all() {
            if !supplied.contains_key(&kind) {
                report.missing_runs.push(kind.id().to_owned());
            }
        }
        for (kind, count) in &supplied {
            if *count > 1 {
                report.duplicate_runs.push(kind.id().to_owned());
            }
        }

        let mut selectors = 0usize;
        let mut executable_tests = 0usize;
        let mut ignored_tests = 0usize;
        let mut feature_refusals = 0usize;
        let mut startup_refusals = 0usize;

        for run in evidence {
            let run_id = run.run.id();
            let Some(plan) = self.plans.get(&run.run) else {
                continue;
            };
            if run.selector != plan.filter_expression() {
                report.wrong_selectors.push(run_id.to_owned());
            }
            if run.outcomes.is_empty() {
                report.empty_outcomes.push(run_id.to_owned());
            }

            let mut listings = BTreeMap::<&str, bool>::new();
            let mut duplicates = BTreeSet::new();
            for listed in run.listed_tests {
                if parse_test_id(listed.test_id).is_none() {
                    report
                        .invalid_listings
                        .push(prefixed(run_id, listed.test_id));
                }
                if listings.insert(listed.test_id, listed.ignored).is_some() {
                    duplicates.insert(listed.test_id);
                }
            }
            for test_id in duplicates {
                report.duplicate_listings.push(prefixed(run_id, test_id));
            }
            if !run.listed_tests.iter().any(|listed| !listed.ignored) {
                report.empty_listings.push(run_id.to_owned());
            }

            let mut outcomes = BTreeMap::<&str, OutcomeStatus>::new();
            let mut duplicate_outcomes = BTreeSet::new();
            for outcome in run.outcomes {
                if parse_test_id(outcome.test_id).is_none() {
                    report
                        .invalid_outcomes
                        .push(prefixed(run_id, outcome.test_id));
                }
                if outcomes.insert(outcome.test_id, outcome.status).is_some() {
                    duplicate_outcomes.insert(outcome.test_id);
                }
            }
            for test_id in duplicate_outcomes {
                report.duplicate_outcomes.push(prefixed(run_id, test_id));
            }

            for (test_id, ignored) in &listings {
                selectors = selectors.saturating_add(1);
                let expected = if *ignored {
                    ignored_tests = ignored_tests.saturating_add(1);
                    OutcomeStatus::Skipped
                } else {
                    executable_tests = executable_tests.saturating_add(1);
                    OutcomeStatus::Passed
                };
                match outcomes.get(test_id) {
                    None => report.missing_outcomes.push(prefixed(run_id, test_id)),
                    Some(status) if *status != expected => {
                        report.outcome_mismatches.push(OutcomeMismatch {
                            run: run_id.to_owned(),
                            test_id: (*test_id).to_owned(),
                            expected,
                            actual: *status,
                        });
                    }
                    Some(_) => {}
                }
            }
            for test_id in outcomes.keys() {
                if !listings.contains_key(test_id) {
                    report.unlisted_outcomes.push(prefixed(run_id, test_id));
                }
            }

            if run.run == RunKind::ProductionRefusals {
                let pinned: BTreeSet<&str> =
                    plan.pinned_tests.iter().map(|test| test.test_id).collect();
                for test in plan.pinned_tests {
                    if listings.get(test.test_id) != Some(&false) {
                        report
                            .missing_pinned_refusal_tests
                            .push(prefixed(run_id, test.test_id));
                    }
                    match test.kind {
                        RefusalEvidenceKind::Feature => {
                            feature_refusals = feature_refusals.saturating_add(1)
                        }
                        RefusalEvidenceKind::Startup => {
                            startup_refusals = startup_refusals.saturating_add(1)
                        }
                    }
                }
                for test_id in listings.keys() {
                    if !pinned.contains(test_id) {
                        report
                            .unexpected_production_tests
                            .push(prefixed(run_id, test_id));
                    }
                }
            }
        }

        sort_execution_report(&mut report);
        if report.any() {
            return Err(ExecutionError::PromotionRefused(Box::new(report)));
        }
        Ok(QualificationVerification {
            runs: self.plans.len(),
            selectors,
            executable_tests,
            ignored_tests,
            feature_refusals,
            startup_refusals,
        })
    }
}

fn prefixed(run: &str, test_id: &str) -> String {
    format!("{run}:{test_id}")
}

/// Compile a closed release qualification plan.
///
/// Compilation is closed-world: all four canonical runs must appear exactly
/// once with their exact package, feature and selector configurations. Pinned
/// production tests are valid canonical IDs, unique, confined to the
/// production run, and cover both feature and startup refusal classes.
pub fn compile_qualification(
    schema_version: &str,
    plans: &[RunPlan],
) -> Result<FeatureQualification, PlanError> {
    let canonical = feature_qualification_plan();
    let mut report = PlanIncomplete {
        wrong_schema_version: schema_version != QUALIFICATION_SCHEMA_VERSION,
        empty_plan: plans.is_empty(),
        ..PlanIncomplete::default()
    };

    let mut by_kind = BTreeMap::new();
    for plan in plans {
        if by_kind.insert(plan.kind, plan.clone()).is_some() {
            report.duplicate_runs.push(plan.kind.id());
        }
    }
    for kind in RunKind::all() {
        if !by_kind.contains_key(&kind) {
            report.missing_runs.push(kind.id());
        }
    }

    for expected in &canonical {
        if let Some(actual) = by_kind.get(&expected.kind)
            && actual != expected
        {
            report.wrong_run_configurations.push(expected.kind.id());
        }
    }

    let mut pinned_ids = BTreeSet::new();
    let mut classes = BTreeSet::new();
    for plan in plans {
        if plan.kind != RunKind::ProductionRefusals && !plan.pinned_tests.is_empty() {
            report
                .pinned_tests_outside_production_run
                .push(plan.kind.id());
        }
        if plan.kind == RunKind::ProductionRefusals && plan.pinned_tests.is_empty() {
            report.empty_production_refusal_set = true;
        }
        for test in plan.pinned_tests {
            if parse_test_id(test.test_id).is_none() {
                report.invalid_pinned_tests.push(test.test_id.to_owned());
            }
            if !pinned_ids.insert(test.test_id) {
                report.duplicate_pinned_tests.push(test.test_id.to_owned());
            }
            if plan.kind == RunKind::ProductionRefusals {
                classes.insert(test.kind);
            }
        }
    }
    for class in [RefusalEvidenceKind::Feature, RefusalEvidenceKind::Startup] {
        if !classes.contains(&class) {
            report.missing_refusal_classes.push(class.id());
        }
    }

    sort_plan_report(&mut report);
    if report.any() {
        Err(PlanError::QualificationPlanIncomplete(Box::new(report)))
    } else {
        Ok(FeatureQualification { plans: by_kind })
    }
}

/// Compile the canonical release feature-qualification matrix.
pub fn m4_feature_qualification() -> Result<FeatureQualification, PlanError> {
    compile_qualification(QUALIFICATION_SCHEMA_VERSION, &feature_qualification_plan())
}

/// Final execution state of one exact test ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OutcomeStatus {
    /// The test passed.
    Passed,
    /// The test failed or timed out.
    Failed,
    /// The test was skipped or ignored after being selected for execution.
    Skipped,
}

impl OutcomeStatus {
    /// Stable machine-readable outcome identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }
}

/// One listed test selected by a run's exact selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedTest<'a> {
    /// Canonical nextest execution ID.
    pub test_id: &'a str,
    /// Whether the entry is compile-time ignored and therefore non-executable.
    pub ignored: bool,
}

/// One runner-supplied final execution outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestOutcome<'a> {
    /// Canonical nextest execution ID.
    pub test_id: &'a str,
    /// Final outcome state.
    pub status: OutcomeStatus,
}

/// Runner-supplied evidence for one release selector run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunEvidence<'a> {
    /// Canonical run identity.
    pub run: RunKind,
    /// Exact nextest filter expression used for list and run.
    pub selector: &'a str,
    /// Tests selected by that filter, including compile-time ignored entries.
    pub listed_tests: &'a [ListedTest<'a>],
    /// Final execution outcomes emitted by the runner.
    pub outcomes: &'a [TestOutcome<'a>],
}

/// A final outcome that does not match the required outcome for its test ID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OutcomeMismatch {
    /// Run identifier.
    pub run: String,
    /// Canonical test ID.
    pub test_id: String,
    /// Required outcome.
    pub expected: OutcomeStatus,
    /// Observed final outcome.
    pub actual: OutcomeStatus,
}

/// Classified ways release execution evidence fails to qualify promotion.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecutionIncomplete {
    /// Supplied execution schema is not supported.
    pub wrong_schema_version: bool,
    /// No run evidence was supplied.
    pub empty_evidence: bool,
    /// Canonical runs with no evidence.
    pub missing_runs: Vec<String>,
    /// Canonical runs supplied more than once.
    pub duplicate_runs: Vec<String>,
    /// Runs whose filter expression is not exact.
    pub wrong_selectors: Vec<String>,
    /// Runs with no non-ignored selected listings.
    pub empty_listings: Vec<String>,
    /// Runs with no execution outcomes at all.
    pub empty_outcomes: Vec<String>,
    /// Malformed listed test IDs, prefixed by run.
    pub invalid_listings: Vec<String>,
    /// Duplicate listed test IDs, prefixed by run.
    pub duplicate_listings: Vec<String>,
    /// Malformed outcome test IDs, prefixed by run.
    pub invalid_outcomes: Vec<String>,
    /// Duplicate outcome test IDs, prefixed by run.
    pub duplicate_outcomes: Vec<String>,
    /// Executable listed tests with no final outcome, prefixed by run.
    pub missing_outcomes: Vec<String>,
    /// Outcomes absent from the selected list, prefixed by run.
    pub unlisted_outcomes: Vec<String>,
    /// Final outcomes other than the required pass.
    pub outcome_mismatches: Vec<OutcomeMismatch>,
    /// Pinned production-refusal tests absent from the exact production run.
    pub missing_pinned_refusal_tests: Vec<String>,
    /// Non-pinned tests selected by the exact production run.
    pub unexpected_production_tests: Vec<String>,
}

impl ExecutionIncomplete {
    fn any(&self) -> bool {
        self.wrong_schema_version
            || self.empty_evidence
            || !self.missing_runs.is_empty()
            || !self.duplicate_runs.is_empty()
            || !self.wrong_selectors.is_empty()
            || !self.empty_listings.is_empty()
            || !self.empty_outcomes.is_empty()
            || !self.invalid_listings.is_empty()
            || !self.duplicate_listings.is_empty()
            || !self.invalid_outcomes.is_empty()
            || !self.duplicate_outcomes.is_empty()
            || !self.missing_outcomes.is_empty()
            || !self.unlisted_outcomes.is_empty()
            || !self.outcome_mismatches.is_empty()
            || !self.missing_pinned_refusal_tests.is_empty()
            || !self.unexpected_production_tests.is_empty()
    }
}

fn sort_execution_report(report: &mut ExecutionIncomplete) {
    report.missing_runs.sort();
    report.missing_runs.dedup();
    report.duplicate_runs.sort();
    report.duplicate_runs.dedup();
    report.wrong_selectors.sort();
    report.wrong_selectors.dedup();
    report.empty_listings.sort();
    report.empty_listings.dedup();
    report.empty_outcomes.sort();
    report.empty_outcomes.dedup();
    report.invalid_listings.sort();
    report.invalid_listings.dedup();
    report.duplicate_listings.sort();
    report.duplicate_listings.dedup();
    report.invalid_outcomes.sort();
    report.invalid_outcomes.dedup();
    report.duplicate_outcomes.sort();
    report.duplicate_outcomes.dedup();
    report.missing_outcomes.sort();
    report.missing_outcomes.dedup();
    report.unlisted_outcomes.sort();
    report.unlisted_outcomes.dedup();
    report.outcome_mismatches.sort();
    report.outcome_mismatches.dedup();
    report.missing_pinned_refusal_tests.sort();
    report.missing_pinned_refusal_tests.dedup();
    report.unexpected_production_tests.sort();
    report.unexpected_production_tests.dedup();
}

/// Release feature-promotion refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionError {
    /// Test IDs and outcomes do not exactly qualify the release matrix.
    PromotionRefused(Box<ExecutionIncomplete>),
}

const EXECUTION_DETAIL_LIMIT: usize = 20;

fn write_execution_details(
    f: &mut fmt::Formatter<'_>,
    label: &str,
    values: &[String],
) -> fmt::Result {
    for value in values.iter().take(EXECUTION_DETAIL_LIMIT) {
        write!(f, "\n  {label}: {value}")?;
    }
    if values.len() > EXECUTION_DETAIL_LIMIT {
        write!(
            f,
            "\n  {label}: ... {} more",
            values.len().saturating_sub(EXECUTION_DETAIL_LIMIT)
        )?;
    }
    Ok(())
}

fn write_outcome_mismatch_details(
    f: &mut fmt::Formatter<'_>,
    values: &[OutcomeMismatch],
) -> fmt::Result {
    for value in values.iter().take(EXECUTION_DETAIL_LIMIT) {
        write!(
            f,
            "\n  outcome_mismatch: {}:{} expected={} actual={}",
            value.run,
            value.test_id,
            value.expected.id(),
            value.actual.id()
        )?;
    }
    if values.len() > EXECUTION_DETAIL_LIMIT {
        write!(
            f,
            "\n  outcome_mismatch: ... {} more",
            values.len().saturating_sub(EXECUTION_DETAIL_LIMIT)
        )?;
    }
    Ok(())
}

impl fmt::Display for ExecutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PromotionRefused(report) => {
                write!(
                    f,
                    "ERR_FEATURE_QUALIFICATION_PROMOTION_REFUSED missing_runs={} duplicate_runs={} wrong_selectors={} empty_listings={} empty_outcomes={} invalid_listings={} duplicate_listings={} invalid_outcomes={} duplicate_outcomes={} missing_outcomes={} unlisted_outcomes={} outcome_mismatches={} missing_pinned={} unexpected_production={} empty_evidence={} wrong_schema={}",
                    report.missing_runs.len(),
                    report.duplicate_runs.len(),
                    report.wrong_selectors.len(),
                    report.empty_listings.len(),
                    report.empty_outcomes.len(),
                    report.invalid_listings.len(),
                    report.duplicate_listings.len(),
                    report.invalid_outcomes.len(),
                    report.duplicate_outcomes.len(),
                    report.missing_outcomes.len(),
                    report.unlisted_outcomes.len(),
                    report.outcome_mismatches.len(),
                    report.missing_pinned_refusal_tests.len(),
                    report.unexpected_production_tests.len(),
                    report.empty_evidence,
                    report.wrong_schema_version
                )?;
                write_execution_details(f, "missing_run", &report.missing_runs)?;
                write_execution_details(f, "duplicate_run", &report.duplicate_runs)?;
                write_execution_details(f, "wrong_selector", &report.wrong_selectors)?;
                write_execution_details(f, "empty_listing", &report.empty_listings)?;
                write_execution_details(f, "empty_outcome", &report.empty_outcomes)?;
                write_execution_details(f, "invalid_listing", &report.invalid_listings)?;
                write_execution_details(f, "duplicate_listing", &report.duplicate_listings)?;
                write_execution_details(f, "invalid_outcome", &report.invalid_outcomes)?;
                write_execution_details(f, "duplicate_outcome", &report.duplicate_outcomes)?;
                write_execution_details(f, "missing_outcome", &report.missing_outcomes)?;
                write_execution_details(f, "unlisted_outcome", &report.unlisted_outcomes)?;
                write_outcome_mismatch_details(f, &report.outcome_mismatches)?;
                write_execution_details(
                    f,
                    "missing_pinned_refusal",
                    &report.missing_pinned_refusal_tests,
                )?;
                write_execution_details(
                    f,
                    "unexpected_production_test",
                    &report.unexpected_production_tests,
                )
            }
        }
    }
}

impl std::error::Error for ExecutionError {}

/// Counts proven by successful release feature qualification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QualificationVerification {
    /// Number of independent selector runs.
    pub runs: usize,
    /// Number of selected test listings, including compile-time ignored entries.
    pub selectors: usize,
    /// Number of non-ignored tests required to pass.
    pub executable_tests: usize,
    /// Number of compile-time ignored listings required to end skipped/ignored.
    pub ignored_tests: usize,
    /// Number of pinned production feature-refusal tests.
    pub feature_refusals: usize,
    /// Number of pinned startup-refusal tests.
    pub startup_refusals: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    // Feature: m4-server-core, Property AT-C19/AT-C20: release feature qualification exact selector and outcome closure
    const DEFAULT_TEST: &str =
        "pqvcs-server-core::pqvcs_server_core$feature_qualification::tests::dummy_default";
    const BACKEND_TEST: &str =
        "pqvcs-kernel::integration$unit::root_backend_tests::production_flag_is_refused";
    const FAULT_TEST: &str =
        "pqvcs-cli-fault-tests::fault_integration$prop_checkout_safety::prop_checkout_safety";
    const EXTRA_TEST: &str =
        "pqvcs-server-core::pqvcs_server_core$feature_qualification::tests::extra";
    const IGNORED_TEST: &str =
        "pqvcs-cli::pqvcs_cli$wc::checkout::tests::drop_record_scaling_measurement";

    fn qualification() -> FeatureQualification {
        m4_feature_qualification().unwrap()
    }

    fn outcome(test_id: &str) -> TestOutcome<'_> {
        TestOutcome {
            test_id,
            status: OutcomeStatus::Passed,
        }
    }

    fn run_evidence<'a>(
        run: RunKind,
        selector: &'a str,
        listed: &'a [ListedTest<'a>],
        outcomes: &'a [TestOutcome<'a>],
    ) -> RunEvidence<'a> {
        RunEvidence {
            run,
            selector,
            listed_tests: listed,
            outcomes,
        }
    }

    type EvidenceParts = (
        Vec<ListedTest<'static>>,
        Vec<ListedTest<'static>>,
        Vec<ListedTest<'static>>,
        Vec<ListedTest<'static>>,
        Vec<TestOutcome<'static>>,
        Vec<TestOutcome<'static>>,
        Vec<TestOutcome<'static>>,
        Vec<TestOutcome<'static>>,
    );

    fn valid_evidence() -> EvidenceParts {
        let default_listing = vec![
            ListedTest {
                test_id: DEFAULT_TEST,
                ignored: false,
            },
            ListedTest {
                test_id: IGNORED_TEST,
                ignored: true,
            },
        ];
        let backend_listing = vec![ListedTest {
            test_id: BACKEND_TEST,
            ignored: false,
        }];
        let fault_listing = vec![ListedTest {
            test_id: FAULT_TEST,
            ignored: false,
        }];
        let production_listing: Vec<_> = PRODUCTION_REFUSAL_TESTS
            .iter()
            .map(|test| ListedTest {
                test_id: test.test_id,
                ignored: false,
            })
            .collect();
        let default_outcomes = vec![
            outcome(DEFAULT_TEST),
            TestOutcome {
                test_id: IGNORED_TEST,
                status: OutcomeStatus::Skipped,
            },
        ];
        let backend_outcomes = vec![outcome(BACKEND_TEST)];
        let fault_outcomes = vec![outcome(FAULT_TEST)];
        let production_outcomes: Vec<_> = PRODUCTION_REFUSAL_TESTS
            .iter()
            .map(|test| outcome(test.test_id))
            .collect();
        (
            default_listing,
            backend_listing,
            fault_listing,
            production_listing,
            default_outcomes,
            backend_outcomes,
            fault_outcomes,
            production_outcomes,
        )
    }

    fn evidence_vec<'a>(parts: &'a EvidenceParts) -> Vec<RunEvidence<'a>> {
        vec![
            run_evidence(
                RunKind::DefaultWorkspace,
                DEFAULT_SELECTOR,
                &parts.0,
                &parts.4,
            ),
            run_evidence(
                RunKind::NoDefaultBackend,
                NO_DEFAULT_BACKEND_SELECTOR,
                &parts.1,
                &parts.5,
            ),
            run_evidence(
                RunKind::FaultInjection,
                FAULT_INJECTION_SELECTOR,
                &parts.2,
                &parts.6,
            ),
            run_evidence(
                RunKind::ProductionRefusals,
                Box::leak(production_refusal_selector().into_boxed_str()),
                &parts.3,
                &parts.7,
            ),
        ]
    }

    fn execution_report(error: ExecutionError) -> ExecutionIncomplete {
        match error {
            ExecutionError::PromotionRefused(report) => *report,
        }
    }

    fn plan_report(error: PlanError) -> PlanIncomplete {
        match error {
            PlanError::QualificationPlanIncomplete(report) => *report,
        }
    }

    #[test]
    fn canonical_plan_compiles_exact_selector_matrix() {
        let qualification = qualification();
        assert_eq!(qualification.run_count(), 4);
        assert_eq!(qualification.pinned_refusal_count(), 11);
        for kind in RunKind::all() {
            assert!(qualification.plan(kind).is_some(), "{}", kind.id());
        }
        assert_eq!(
            qualification
                .plan(RunKind::DefaultWorkspace)
                .unwrap()
                .filter_expression(),
            DEFAULT_SELECTOR
        );
        assert_eq!(
            qualification
                .plan(RunKind::NoDefaultBackend)
                .unwrap()
                .filter_expression(),
            NO_DEFAULT_BACKEND_SELECTOR
        );
        assert_eq!(
            qualification
                .plan(RunKind::FaultInjection)
                .unwrap()
                .filter_expression(),
            FAULT_INJECTION_SELECTOR
        );
        let production = qualification.plan(RunKind::ProductionRefusals).unwrap();
        assert_eq!(
            production.filter_expression(),
            production_refusal_selector()
        );
        assert!(production.filter_expression().contains(
            "test(=capability::tests::at_c20_release_test_doubles_are_refused_at_startup)"
        ));
        assert!(production
            .pinned_tests
            .iter()
            .any(|test| test.kind == RefusalEvidenceKind::Feature));
        assert!(production
            .pinned_tests
            .iter()
            .any(|test| test.kind == RefusalEvidenceKind::Startup));
    }

    #[test]
    fn exact_production_selector_uses_equality_and_never_substring_matching() {
        let selector = production_refusal_selector();
        assert_eq!(
            selector.matches(" | ").count().saturating_add(1),
            PRODUCTION_REFUSAL_TESTS.len()
        );
        for test in PRODUCTION_REFUSAL_TESTS {
            let (_, _, test_name) = parse_test_id(test.test_id).unwrap();
            assert!(
                selector.contains(&format!("test(={test_name})")),
                "{test_name}"
            );
        }
        assert!(!selector.contains("test(backend_)"));
        assert!(!selector.contains("test(prop_checkout_safety)"));
    }

    #[test]
    fn at_c19_exact_listing_and_outcome_matching_are_accepted() {
        let qualification = qualification();
        let parts = valid_evidence();
        let evidence = evidence_vec(&parts);
        let verified = qualification
            .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
            .unwrap();
        assert_eq!(verified.runs, 4);
        assert_eq!(verified.selectors, 15);
        assert_eq!(verified.executable_tests, 14);
        assert_eq!(verified.ignored_tests, 1);
        assert_eq!(verified.feature_refusals, 9);
        assert_eq!(verified.startup_refusals, 2);
    }

    #[test]
    fn missing_or_duplicate_runs_refuse_promotion() {
        let qualification = qualification();
        let parts = valid_evidence();
        let evidence: Vec<_> = evidence_vec(&parts)
            .into_iter()
            .filter(|run| run.run != RunKind::NoDefaultBackend)
            .collect();
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                .unwrap_err(),
        );
        assert_eq!(report.missing_runs, vec!["no-default-backend"]);

        let parts = valid_evidence();
        let mut evidence = evidence_vec(&parts);
        evidence.push(evidence[0]);
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                .unwrap_err(),
        );
        assert_eq!(report.duplicate_runs, vec!["default-workspace"]);
    }

    #[test]
    fn wrong_selector_expressions_refuse_promotion() {
        let qualification = qualification();
        let parts = valid_evidence();
        let mut evidence = evidence_vec(&parts);
        evidence[1].selector = "test(backend)";
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                .unwrap_err(),
        );
        assert_eq!(report.wrong_selectors, vec!["no-default-backend"]);
    }

    #[test]
    fn missing_or_unlisted_outcomes_refuse_promotion() {
        let qualification = qualification();
        let mut parts = valid_evidence();
        parts.4.clear();
        let evidence = evidence_vec(&parts);
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                .unwrap_err(),
        );
        assert_eq!(report.empty_outcomes, vec!["default-workspace"]);
        assert_eq!(
            report.missing_outcomes,
            vec![
                format!("default-workspace:{IGNORED_TEST}"),
                format!("default-workspace:{DEFAULT_TEST}")
            ]
        );

        let parts = valid_evidence();
        let mut evidence = evidence_vec(&parts);
        let extra_outcome = outcome(EXTRA_TEST);
        let mut outcomes: Vec<_> = evidence[0].outcomes.to_vec();
        outcomes.push(extra_outcome);
        evidence[0].outcomes = Box::leak(outcomes.into_boxed_slice());
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                .unwrap_err(),
        );
        assert_eq!(
            report.unlisted_outcomes,
            vec![format!("default-workspace:{EXTRA_TEST}")]
        );
    }

    #[test]
    fn failed_or_skipped_executable_tests_refuse_promotion() {
        for status in [OutcomeStatus::Failed, OutcomeStatus::Skipped] {
            let qualification = qualification();
            let mut parts = valid_evidence();
            parts.5[0].status = status;
            let evidence = evidence_vec(&parts);
            let report = execution_report(
                qualification
                    .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                    .unwrap_err(),
            );
            assert_eq!(report.outcome_mismatches.len(), 1);
            assert_eq!(report.outcome_mismatches[0].test_id, BACKEND_TEST);
            assert_eq!(report.outcome_mismatches[0].actual, status);
        }
    }

    #[test]
    fn ignored_listings_require_exact_skipped_outcomes() {
        let qualification = qualification();
        let mut parts = valid_evidence();
        parts.4.retain(|test| test.test_id != IGNORED_TEST);
        let evidence = evidence_vec(&parts);
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                .unwrap_err(),
        );
        assert_eq!(
            report.missing_outcomes,
            vec![format!("default-workspace:{IGNORED_TEST}")]
        );

        let mut parts = valid_evidence();
        if let Some(test) = parts.4.iter_mut().find(|test| test.test_id == IGNORED_TEST) {
            test.status = OutcomeStatus::Passed;
        }
        let evidence = evidence_vec(&parts);
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                .unwrap_err(),
        );
        assert_eq!(report.outcome_mismatches.len(), 1);
        assert_eq!(report.outcome_mismatches[0].test_id, IGNORED_TEST);
        assert_eq!(
            report.outcome_mismatches[0].expected,
            OutcomeStatus::Skipped
        );
        assert_eq!(report.outcome_mismatches[0].actual, OutcomeStatus::Passed);
    }

    #[test]
    fn run_with_only_ignored_listings_refuses_promotion() {
        let qualification = qualification();
        let mut parts = valid_evidence();
        parts.1 = vec![ListedTest {
            test_id: EXTRA_TEST,
            ignored: true,
        }];
        parts.5 = vec![TestOutcome {
            test_id: EXTRA_TEST,
            status: OutcomeStatus::Skipped,
        }];
        let evidence = evidence_vec(&parts);
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                .unwrap_err(),
        );
        assert_eq!(report.empty_listings, vec!["no-default-backend"]);
    }

    #[test]
    fn ignored_production_pin_listing_does_not_qualify_as_a_passing_probe() {
        let qualification = qualification();
        let target = PRODUCTION_REFUSAL_TESTS
            .iter()
            .find(|test| test.kind == RefusalEvidenceKind::Startup)
            .unwrap()
            .test_id;
        let mut parts = valid_evidence();
        for listed in &mut parts.3 {
            if listed.test_id == target {
                listed.ignored = true;
            }
        }
        for outcome in &mut parts.7 {
            if outcome.test_id == target {
                outcome.status = OutcomeStatus::Skipped;
            }
        }
        let evidence = evidence_vec(&parts);
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                .unwrap_err(),
        );
        assert_eq!(
            report.missing_pinned_refusal_tests,
            vec![format!("production-refusals:{target}")]
        );
    }

    #[test]
    fn executable_production_pin_must_pass_not_merely_be_present() {
        let qualification = qualification();
        let target = PRODUCTION_REFUSAL_TESTS
            .iter()
            .find(|test| test.kind == RefusalEvidenceKind::Startup)
            .unwrap()
            .test_id;
        let mut parts = valid_evidence();
        for outcome in &mut parts.7 {
            if outcome.test_id == target {
                outcome.status = OutcomeStatus::Skipped;
            }
        }
        let evidence = evidence_vec(&parts);
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                .unwrap_err(),
        );
        assert!(report.missing_pinned_refusal_tests.is_empty());
        assert_eq!(report.outcome_mismatches.len(), 1);
        assert_eq!(report.outcome_mismatches[0].test_id, target);
        assert_eq!(report.outcome_mismatches[0].expected, OutcomeStatus::Passed);
        assert_eq!(report.outcome_mismatches[0].actual, OutcomeStatus::Skipped);
    }

    #[test]
    fn promotion_refusal_display_includes_run_and_test_ids() {
        let qualification = qualification();
        let mut parts = valid_evidence();
        parts.4.retain(|test| test.test_id != DEFAULT_TEST);
        let evidence = evidence_vec(&parts);
        let rendered = qualification
            .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
            .unwrap_err()
            .to_string();
        assert!(rendered.contains(&format!(
            "missing_outcome: default-workspace:{DEFAULT_TEST}"
        )));
    }

    #[test]
    fn duplicate_or_malformed_test_ids_refuse_promotion() {
        let qualification = qualification();
        let mut parts = valid_evidence();
        parts.0.push(ListedTest {
            test_id: DEFAULT_TEST,
            ignored: false,
        });
        let evidence = evidence_vec(&parts);
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                .unwrap_err(),
        );
        assert_eq!(
            report.duplicate_listings,
            vec![format!("default-workspace:{DEFAULT_TEST}")]
        );

        let mut parts = valid_evidence();
        parts.0[0].test_id = "bad-selector";
        parts.4[0].test_id = "bad-selector";
        let evidence = evidence_vec(&parts);
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                .unwrap_err(),
        );
        assert!(report
            .invalid_listings
            .contains(&"default-workspace:bad-selector".to_owned()));
        assert!(report
            .invalid_outcomes
            .contains(&"default-workspace:bad-selector".to_owned()));
    }

    #[test]
    fn at_c20_missing_pinned_production_test_cannot_be_substituted_by_default_run() {
        let qualification = qualification();
        let mut parts = valid_evidence();
        let target = PRODUCTION_REFUSAL_TESTS[0].test_id;
        parts.0.push(ListedTest {
            test_id: target,
            ignored: false,
        });
        parts.4.push(outcome(target));
        parts.3.retain(|listed| listed.test_id != target);
        parts.7.retain(|test| test.test_id != target);
        let evidence = evidence_vec(&parts);
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                .unwrap_err(),
        );
        assert_eq!(
            report.missing_pinned_refusal_tests,
            vec![format!("production-refusals:{target}")]
        );
    }

    #[test]
    fn unexpected_tests_in_exact_production_run_refuse_promotion() {
        let qualification = qualification();
        let mut parts = valid_evidence();
        parts.3.push(ListedTest {
            test_id: EXTRA_TEST,
            ignored: false,
        });
        parts.7.push(outcome(EXTRA_TEST));
        let evidence = evidence_vec(&parts);
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
                .unwrap_err(),
        );
        assert_eq!(
            report.unexpected_production_tests,
            vec![format!("production-refusals:{EXTRA_TEST}")]
        );
    }

    #[test]
    fn empty_evidence_and_wrong_schemas_are_refused() {
        let qualification = qualification();
        let report = execution_report(
            qualification
                .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &[])
                .unwrap_err(),
        );
        assert!(report.empty_evidence);
        assert_eq!(report.missing_runs.len(), 4);

        let parts = valid_evidence();
        let evidence = evidence_vec(&parts);
        let report = execution_report(
            qualification
                .evaluate_execution("m4-feature-qualification-execution/v0", &evidence)
                .unwrap_err(),
        );
        assert!(report.wrong_schema_version);
        assert!(ExecutionError::PromotionRefused(Box::new(report))
            .to_string()
            .starts_with("ERR_FEATURE_QUALIFICATION_PROMOTION_REFUSED"));

        let report = plan_report(
            compile_qualification("m4-feature-qualification/v0", &feature_qualification_plan())
                .unwrap_err(),
        );
        assert!(report.wrong_schema_version);
    }

    #[test]
    fn at_c20_plan_mutants_are_refused_without_widening_promotion() {
        let missing = &feature_qualification_plan()[..3];
        let report =
            plan_report(compile_qualification(QUALIFICATION_SCHEMA_VERSION, missing).unwrap_err());
        assert_eq!(report.missing_runs, vec!["production-refusals"]);

        let mut plans = feature_qualification_plan();
        plans[3].pinned_tests = &[];
        let report =
            plan_report(compile_qualification(QUALIFICATION_SCHEMA_VERSION, &plans).unwrap_err());
        assert!(report.empty_production_refusal_set);
        assert_eq!(report.wrong_run_configurations, vec!["production-refusals"]);
        assert_eq!(
            report.missing_refusal_classes,
            vec!["feature-refusal", "startup-refusal"]
        );

        let mut plans = feature_qualification_plan();
        plans[0].pinned_tests = PRODUCTION_REFUSAL_TESTS;
        let report =
            plan_report(compile_qualification(QUALIFICATION_SCHEMA_VERSION, &plans).unwrap_err());
        assert_eq!(
            report.pinned_tests_outside_production_run,
            vec!["default-workspace"]
        );

        let mut plans = feature_qualification_plan();
        let duplicate = plans[3].pinned_tests[0];
        let mut pinned = plans[3].pinned_tests.to_vec();
        pinned.push(duplicate);
        let leaked: &'static [PinnedRefusalTest] = Box::leak(pinned.into_boxed_slice());
        plans[3].pinned_tests = leaked;
        let report =
            plan_report(compile_qualification(QUALIFICATION_SCHEMA_VERSION, &plans).unwrap_err());
        assert_eq!(report.duplicate_pinned_tests, vec![duplicate.test_id]);
    }
}
