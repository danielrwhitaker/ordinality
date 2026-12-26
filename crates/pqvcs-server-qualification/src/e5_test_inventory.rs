//! E5 qualified-test inventory (task 6.9).
//!
//! Task 1.49 inventories the bounded decoder targets. This module is the
//! complementary dual graph for the E5 evidence chain: a feature graph names
//! the required modules and their dependency edges, and a test graph generates
//! the exact qualified Rust test names required for every feature case. The
//! generated names are module-qualified selectors such as
//! `e5_attachment::tests::dropped_tail_and_swap_fail_even_with_matching_final_view`;
//! they are never regular expressions, prefixes chosen at runtime, or optional
//! filters.
//!
//! The module is sans-I/O. It does not invoke Cargo, parse nextest output, or
//! infer success from a process exit status. A test runner or release adapter
//! supplies the actual test list and one final execution result per test. The
//! comparator requires every generated selector to be listed exactly once and
//! to have exactly one passing result that is also present in the list. A test
//! in an inventoried module but absent from this inventory makes the inventory
//! stale rather than silently widening coverage. Empty actual lists, empty
//! execution sets, missing results, duplicate results, non-passing results and
//! unlisted results are all classified errors, so an empty selector can never
//! produce vacuous success.
//!
//! Several semantic cases may intentionally share one test selector (for
//! example a test that checks a positive control and then its mutants). The
//! inventory therefore keys execution by qualified test name while retaining
//! the distinct case identifiers underneath it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::LazyLock;

use crate::decoder_corpus::m4_decoder_corpus_ref;
use crate::validation;

/// Schema/version identifier for the feature/test inventory.
pub const INVENTORY_SCHEMA_VERSION: &str = "m4-e5-test-inventory/v1";
/// Schema/version identifier for runner-supplied execution evidence.
pub const EXECUTION_SCHEMA_VERSION: &str = "m4-e5-test-execution/v1";

/// Evidence identifier used by the M4 requirement crosswalk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceId {
    /// AT-13 wire/codec evidence.
    At13,
    /// AT-16 delegation and admission evidence.
    At16,
    /// AT-17 observed-run and boundary evidence.
    At17,
    /// AT-20 actual-result and budget evidence.
    At20,
    /// AT-C11 codec closure evidence.
    AtC11,
    /// AT-C19 ordered-run evidence.
    AtC19,
}

impl EvidenceId {
    /// Stable crosswalk identifier.
    pub const fn code(self) -> &'static str {
        match self {
            Self::At13 => "AT-13",
            Self::At16 => "AT-16",
            Self::At17 => "AT-17",
            Self::At20 => "AT-20",
            Self::AtC11 => "AT-C11",
            Self::AtC19 => "AT-C19",
        }
    }
}

/// Whether a selector primarily carries positive evidence, intended-mutant
/// evidence, or a composite test with both a positive control and mutants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CasePolarity {
    /// Positive acceptance, roundtrip or exact-state evidence.
    Positive,
    /// Intended-predicate/input mutant evidence that must refuse exactly.
    IntendedMutant,
    /// One test deliberately contains both positive and mutant checks.
    Composite,
}

impl CasePolarity {
    /// Whether the case can satisfy positive-case coverage.
    pub const fn counts_positive(self) -> bool {
        matches!(self, Self::Positive | Self::Composite)
    }

    /// Whether the case can satisfy intended-mutant coverage.
    pub const fn counts_mutant(self) -> bool {
        matches!(self, Self::IntendedMutant | Self::Composite)
    }
}

/// One required feature case and the Rust test function that currently carries it.
///
/// `case` is scoped to its feature. For this selector-addressed inventory the
/// canonical rows use the stable test function leaf as the case identifier;
/// separate rows may nevertheless share `test_name` when one test carries
/// several semantic cases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredTestCase {
    /// Feature-scoped stable case identifier.
    pub case: &'static str,
    /// Unqualified Rust test function name inside the feature module's `tests` module.
    pub test_name: &'static str,
    /// Positive, intended-mutant or composite evidence polarity.
    pub polarity: CasePolarity,
    /// Evidence identifiers this case is allowed to count toward.
    pub evidence: &'static [EvidenceId],
}

impl RequiredTestCase {
    /// Generate the exact module-qualified Rust test selector for this case.
    pub fn qualified_selector(&self, module: &str) -> String {
        format!("{}::tests::{}", module, self.test_name)
    }
}

/// One node in the E5 feature graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureNode {
    /// Stable feature identifier using lowercase ASCII words separated by hyphens.
    pub feature: &'static str,
    /// Owning M4 task identifier.
    pub task: &'static str,
    /// Rust module path, relative to `pqvcs-server-core`, containing the tests.
    pub module: &'static str,
    /// Requirement identifiers owned or supported by this node.
    pub requirements: &'static [&'static str],
    /// Evidence identifiers this feature is allowed to claim.
    pub evidence: &'static [EvidenceId],
    /// Feature identifiers that must be qualified before this feature.
    pub dependencies: &'static [&'static str],
    /// Required positive and intended-mutant cases.
    pub cases: Vec<RequiredTestCase>,
}

/// One exact qualified test selector and every inventory case carried by it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualifiedTest {
    /// Feature identifier.
    pub feature: &'static str,
    /// Rust module path.
    pub module: &'static str,
    /// Unqualified Rust test function name.
    pub test_name: &'static str,
    /// Exact module-qualified Rust test selector.
    pub selector: String,
    /// Feature-scoped cases carried by this selector.
    pub cases: Vec<RequiredTestCase>,
}

impl QualifiedTest {
    /// Whether any carried case names `evidence`.
    pub fn has_evidence(&self, evidence: EvidenceId) -> bool {
        self.cases
            .iter()
            .any(|case| case.evidence.contains(&evidence))
    }
}

/// Classified ways the feature graph or generated test inventory can be incomplete.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InventoryIncomplete {
    /// Supplied inventory schema is not supported.
    pub wrong_schema_version: bool,
    /// No feature nodes were supplied.
    pub empty_graph: bool,
    /// Duplicate feature identifiers.
    pub duplicate_features: Vec<&'static str>,
    /// Duplicate Rust module paths.
    pub duplicate_modules: Vec<&'static str>,
    /// Duplicate feature-scoped case identifiers, rendered as `feature::case`.
    pub duplicate_cases: Vec<String>,
    /// Feature nodes with no cases and therefore no generated selectors.
    pub empty_selector_sets: Vec<&'static str>,
    /// Malformed feature identifiers or feature metadata.
    pub invalid_features: Vec<&'static str>,
    /// Malformed Rust module paths.
    pub invalid_modules: Vec<&'static str>,
    /// Malformed case identifiers, test names or case evidence, rendered as `feature::case`.
    pub invalid_cases: Vec<String>,
    /// Empty or malformed requirement identifiers on a feature.
    pub invalid_requirements: Vec<&'static str>,
    /// Malformed, duplicate or self dependencies, rendered as `feature->dependency`.
    pub invalid_dependencies: Vec<String>,
    /// Dependencies naming no feature in the graph, rendered as `feature->dependency`.
    pub missing_dependencies: Vec<String>,
    /// Features participating in a dependency cycle.
    pub dependency_cycles: Vec<&'static str>,
    /// Features with no positive-counting case.
    pub missing_positive_cases: Vec<&'static str>,
    /// Features with no intended-mutant-counting case.
    pub missing_mutant_cases: Vec<&'static str>,
    /// Feature-level evidence identifiers with no case, rendered as `feature:AT-*`.
    pub missing_evidence_cases: Vec<String>,
    /// Case evidence outside the owning feature boundary, rendered as `feature::case:AT-*`.
    pub case_evidence_outside_feature: Vec<String>,
    /// Selectors required by the task 1.49 E5 decoder rows but absent here.
    pub missing_decoder_corpus_selectors: Vec<String>,
    /// The task 1.49 decoder corpus itself did not compile or lacked a required target.
    pub decoder_corpus_unavailable: bool,
}

impl InventoryIncomplete {
    fn any(&self) -> bool {
        self.wrong_schema_version
            || self.empty_graph
            || !self.duplicate_features.is_empty()
            || !self.duplicate_modules.is_empty()
            || !self.duplicate_cases.is_empty()
            || !self.empty_selector_sets.is_empty()
            || !self.invalid_features.is_empty()
            || !self.invalid_modules.is_empty()
            || !self.invalid_cases.is_empty()
            || !self.invalid_requirements.is_empty()
            || !self.invalid_dependencies.is_empty()
            || !self.missing_dependencies.is_empty()
            || !self.dependency_cycles.is_empty()
            || !self.missing_positive_cases.is_empty()
            || !self.missing_mutant_cases.is_empty()
            || !self.missing_evidence_cases.is_empty()
            || !self.case_evidence_outside_feature.is_empty()
            || !self.missing_decoder_corpus_selectors.is_empty()
            || self.decoder_corpus_unavailable
    }
}

/// Feature/test inventory construction failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InventoryError {
    /// The graph is not closed, acyclic and fully evidenced.
    FeatureGraphIncomplete(Box<InventoryIncomplete>),
}

impl fmt::Display for InventoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FeatureGraphIncomplete(report) => write!(
                f,
                "ERR_E5_TEST_INVENTORY_INCOMPLETE duplicate_features={} duplicate_modules={} duplicate_cases={} empty_selector_sets={} invalid_features={} invalid_modules={} invalid_cases={} invalid_requirements={} invalid_dependencies={} missing_dependencies={} dependency_cycles={} missing_positive={} missing_mutants={} missing_evidence={} outside_evidence={} missing_decoder_selectors={} empty_graph={} decoder_unavailable={} wrong_schema={}",
                report.duplicate_features.len(),
                report.duplicate_modules.len(),
                report.duplicate_cases.len(),
                report.empty_selector_sets.len(),
                report.invalid_features.len(),
                report.invalid_modules.len(),
                report.invalid_cases.len(),
                report.invalid_requirements.len(),
                report.invalid_dependencies.len(),
                report.missing_dependencies.len(),
                report.dependency_cycles.len(),
                report.missing_positive_cases.len(),
                report.missing_mutant_cases.len(),
                report.missing_evidence_cases.len(),
                report.case_evidence_outside_feature.len(),
                report.missing_decoder_corpus_selectors.len(),
                report.empty_graph,
                report.decoder_corpus_unavailable,
                report.wrong_schema_version
            ),
        }
    }
}

impl std::error::Error for InventoryError {}

/// A compiled deterministic feature/test inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureInventory {
    features: BTreeMap<&'static str, FeatureNode>,
    modules: BTreeMap<&'static str, &'static str>,
    topology: Vec<&'static str>,
    tests: BTreeMap<String, QualifiedTest>,
}

impl FeatureInventory {
    /// Number of exact qualified selectors in the inventory.
    pub fn len(&self) -> usize {
        self.tests.len()
    }

    /// Whether there are no selectors. A valid canonical inventory never is empty.
    pub fn is_empty(&self) -> bool {
        self.tests.is_empty()
    }

    /// Number of feature-scoped cases. This can exceed [`Self::len`] when cases share a selector.
    pub fn case_count(&self) -> usize {
        self.tests
            .values()
            .map(|test| test.cases.len())
            .fold(0usize, |total, len| total.saturating_add(len))
    }

    /// Number of feature nodes.
    pub fn feature_count(&self) -> usize {
        self.features.len()
    }

    /// Exact feature lookup.
    pub fn feature(&self, feature: &str) -> Option<&FeatureNode> {
        self.features.get(feature)
    }

    /// Feature identifiers in dependency-before-dependent topological order.
    pub fn topological_order(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.topology.iter().copied()
    }

    /// Iterate feature nodes in topological order.
    pub fn features(&self) -> impl Iterator<Item = (&'static str, &FeatureNode)> + '_ {
        self.topology
            .iter()
            .filter_map(|feature| self.features.get(feature).map(|node| (*feature, node)))
    }

    /// Exact selector lookup.
    pub fn get(&self, selector: &str) -> Option<&QualifiedTest> {
        self.tests.get(selector)
    }

    /// Iterate qualified tests in deterministic selector order.
    pub fn tests(&self) -> impl Iterator<Item = (&str, &QualifiedTest)> + '_ {
        self.tests
            .iter()
            .map(|(selector, test)| (selector.as_str(), test))
    }

    /// Iterate exact qualified test names in deterministic selector order.
    pub fn qualified_test_names(&self) -> impl Iterator<Item = &str> + '_ {
        self.tests.keys().map(String::as_str)
    }

    /// Number of selectors carrying AT-C19 evidence.
    pub fn at_c19_selector_count(&self) -> usize {
        self.tests
            .values()
            .filter(|test| test.has_evidence(EvidenceId::AtC19))
            .count()
    }

    fn module_contains(&self, selector: &str) -> bool {
        self.modules.keys().any(|module| {
            selector
                .strip_prefix(module)
                .is_some_and(|rest| rest.starts_with("::"))
        })
    }

    /// Compare the generated inventory with runner-supplied actual test list and results.
    ///
    /// `listed_tests` is the test harness's actual list (for example the names
    /// printed by `cargo nextest list`). `execution_results` must be final
    /// one-shot results, not attempts: a retried or duplicated selector is
    /// ambiguous evidence and is refused. Results outside the required feature
    /// modules are ignored only when they are also present in the actual list;
    /// every inventoried selector must be listed and passed exactly once.
    pub fn compare_execution(
        &self,
        schema_version: &str,
        listed_tests: &[&str],
        execution_results: &[TestExecution<'_>],
    ) -> Result<ExecutionVerification, ExecutionError> {
        let mut report = ExecutionIncomplete {
            wrong_schema_version: schema_version != EXECUTION_SCHEMA_VERSION,
            empty_actual_list: listed_tests.is_empty(),
            empty_execution_results: execution_results.is_empty(),
            ..ExecutionIncomplete::default()
        };

        let mut listings = BTreeMap::<&str, usize>::new();
        for listed in listed_tests {
            if !valid_test_selector(listed) {
                report.invalid_listings.push((*listed).to_owned());
            }
            listings
                .entry(*listed)
                .and_modify(|count| *count = (*count).saturating_add(1))
                .or_insert(1);
            if self.module_contains(listed) && !self.tests.contains_key(*listed) {
                report.uninventoried_module_tests.push((*listed).to_owned());
            }
        }
        for (listed, count) in &listings {
            if *count > 1 {
                report.duplicate_listings.push((*listed).to_owned());
            }
        }

        let mut executions = BTreeMap::<&str, usize>::new();
        for execution in execution_results {
            let selector = execution.selector;
            if !valid_test_selector(selector) {
                report.invalid_executions.push(selector.to_owned());
            }
            executions
                .entry(selector)
                .and_modify(|count| *count = (*count).saturating_add(1))
                .or_insert(1);
            if execution.status != TestStatus::Passed && self.tests.contains_key(selector) {
                report.non_passing_executions.push(selector.to_owned());
            }
            if !listings.contains_key(selector) {
                report.unlisted_executions.push(selector.to_owned());
            }
            if self.module_contains(selector) && !self.tests.contains_key(selector) {
                report.uninventoried_executions.push(selector.to_owned());
            }
        }
        for (selector, count) in &executions {
            if *count > 1 {
                report.duplicate_executions.push((*selector).to_owned());
            }
        }

        for selector in self.tests.keys() {
            if !listings.contains_key(selector.as_str()) {
                report.missing_listings.push(selector.clone());
            }
            if !executions.contains_key(selector.as_str()) {
                report.missing_executions.push(selector.clone());
            }
        }

        sort_execution_report(&mut report);
        if report.any() {
            return Err(ExecutionError::TestExecutionIncomplete(Box::new(report)));
        }

        let mut positive_cases = 0usize;
        let mut intended_mutant_cases = 0usize;
        let mut at_c19_cases = 0usize;
        let mut case_count = 0usize;
        for test in self.tests.values() {
            for case in &test.cases {
                case_count = case_count.saturating_add(1);
                if case.polarity.counts_positive() {
                    positive_cases = positive_cases.saturating_add(1);
                }
                if case.polarity.counts_mutant() {
                    intended_mutant_cases = intended_mutant_cases.saturating_add(1);
                }
                if case.evidence.contains(&EvidenceId::AtC19) {
                    at_c19_cases = at_c19_cases.saturating_add(1);
                }
            }
        }
        Ok(ExecutionVerification {
            modules: self.features.len(),
            selectors: self.tests.len(),
            cases: case_count,
            positive_cases,
            intended_mutant_cases,
            at_c19_cases,
        })
    }
}

/// Final execution state of one exact qualified test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TestStatus {
    /// The test passed.
    Passed,
    /// The test failed or errored.
    Failed,
    /// The test was skipped, ignored or otherwise did not execute to completion.
    Skipped,
}

/// One runner-supplied final execution result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestExecution<'a> {
    /// Exact module-qualified Rust test selector.
    pub selector: &'a str,
    /// Final execution state.
    pub status: TestStatus,
}

/// Classified ways actual list/execution evidence can fail to prove the inventory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecutionIncomplete {
    /// Supplied execution schema is not supported.
    pub wrong_schema_version: bool,
    /// The runner supplied no actual list at all.
    pub empty_actual_list: bool,
    /// The runner supplied no execution results at all.
    pub empty_execution_results: bool,
    /// Required selectors absent from the actual test list.
    pub missing_listings: Vec<String>,
    /// Names appearing more than once in the actual test list.
    pub duplicate_listings: Vec<String>,
    /// Malformed names in the actual test list.
    pub invalid_listings: Vec<String>,
    /// Required selectors with no final execution result.
    pub missing_executions: Vec<String>,
    /// Selectors with more than one execution result or retry.
    pub duplicate_executions: Vec<String>,
    /// Malformed selector names in execution results.
    pub invalid_executions: Vec<String>,
    /// Results that were not passing.
    pub non_passing_executions: Vec<String>,
    /// Execution results absent from the actual test list.
    pub unlisted_executions: Vec<String>,
    /// Actual tests in inventoried modules that the inventory does not classify.
    pub uninventoried_module_tests: Vec<String>,
    /// Executed tests in inventoried modules that the inventory does not classify.
    pub uninventoried_executions: Vec<String>,
}

impl ExecutionIncomplete {
    fn any(&self) -> bool {
        self.wrong_schema_version
            || self.empty_actual_list
            || self.empty_execution_results
            || !self.missing_listings.is_empty()
            || !self.duplicate_listings.is_empty()
            || !self.invalid_listings.is_empty()
            || !self.missing_executions.is_empty()
            || !self.duplicate_executions.is_empty()
            || !self.invalid_executions.is_empty()
            || !self.non_passing_executions.is_empty()
            || !self.unlisted_executions.is_empty()
            || !self.uninventoried_module_tests.is_empty()
            || !self.uninventoried_executions.is_empty()
    }
}

/// Actual execution comparison failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionError {
    /// Actual list/results do not exactly prove the generated inventory.
    TestExecutionIncomplete(Box<ExecutionIncomplete>),
}

impl fmt::Display for ExecutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TestExecutionIncomplete(report) => write!(
                f,
                "ERR_E5_TEST_EXECUTION_INCOMPLETE missing_listings={} duplicate_listings={} invalid_listings={} missing_executions={} duplicate_executions={} invalid_executions={} non_passing={} unlisted={} uninventoried_listings={} uninventoried_executions={} empty_list={} empty_results={} wrong_schema={}",
                report.missing_listings.len(),
                report.duplicate_listings.len(),
                report.invalid_listings.len(),
                report.missing_executions.len(),
                report.duplicate_executions.len(),
                report.invalid_executions.len(),
                report.non_passing_executions.len(),
                report.unlisted_executions.len(),
                report.uninventoried_module_tests.len(),
                report.uninventoried_executions.len(),
                report.empty_actual_list,
                report.empty_execution_results,
                report.wrong_schema_version
            ),
        }
    }
}

impl std::error::Error for ExecutionError {}

/// Counts proven by a successful actual-list/execution comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionVerification {
    /// Number of required feature modules.
    pub modules: usize,
    /// Number of exact qualified selectors proven listed and passed.
    pub selectors: usize,
    /// Number of feature-scoped cases represented by those selectors.
    pub cases: usize,
    /// Number of positive-counting cases.
    pub positive_cases: usize,
    /// Number of intended-mutant-counting cases.
    pub intended_mutant_cases: usize,
    /// Number of AT-C19 cases.
    pub at_c19_cases: usize,
}

fn valid_module_path(module: &str) -> bool {
    module.split("::").all(validation::valid_ident_segment)
}

fn valid_test_name(name: &str) -> bool {
    validation::valid_ident_segment(name)
}

#[doc(hidden)]
pub fn valid_test_selector(selector: &str) -> bool {
    selector.split("::").count() >= 2 && selector.split("::").all(validation::valid_ident_segment)
}

fn valid_feature_id(feature: &str) -> bool {
    let mut bytes = feature.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_case_id(case: &str) -> bool {
    let mut bytes = case.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first == b'_')
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn valid_label(text: &str) -> bool {
    validation::ascii_text(text) && !text.bytes().any(|b| b.is_ascii_whitespace())
}

fn unique_evidence(evidence: &[EvidenceId]) -> bool {
    let mut seen = BTreeSet::new();
    evidence.iter().all(|tag| seen.insert(*tag))
}

fn feature_in_cycle(features: &BTreeMap<&'static str, FeatureNode>, feature: &'static str) -> bool {
    fn reaches(
        features: &BTreeMap<&'static str, FeatureNode>,
        start: &'static str,
        target: &'static str,
    ) -> bool {
        let mut seen = BTreeSet::new();
        let mut stack = vec![start];
        while let Some(current) = stack.pop() {
            if current == target {
                return true;
            }
            if !seen.insert(current) {
                continue;
            }
            if let Some(node) = features.get(current) {
                stack.extend(
                    node.dependencies
                        .iter()
                        .copied()
                        .filter(|dependency| features.contains_key(dependency)),
                );
            }
        }
        false
    }

    features.get(feature).is_some_and(|node| {
        node.dependencies.iter().any(|dependency| {
            features.contains_key(dependency) && reaches(features, dependency, feature)
        })
    })
}

fn sort_report(report: &mut InventoryIncomplete) {
    report.duplicate_features.sort_unstable();
    report.duplicate_features.dedup();
    report.duplicate_modules.sort_unstable();
    report.duplicate_modules.dedup();
    report.duplicate_cases.sort();
    report.duplicate_cases.dedup();
    report.empty_selector_sets.sort_unstable();
    report.empty_selector_sets.dedup();
    report.invalid_features.sort_unstable();
    report.invalid_features.dedup();
    report.invalid_modules.sort_unstable();
    report.invalid_modules.dedup();
    report.invalid_cases.sort();
    report.invalid_cases.dedup();
    report.invalid_requirements.sort_unstable();
    report.invalid_requirements.dedup();
    report.invalid_dependencies.sort();
    report.invalid_dependencies.dedup();
    report.missing_dependencies.sort();
    report.missing_dependencies.dedup();
    report.dependency_cycles.sort_unstable();
    report.dependency_cycles.dedup();
    report.missing_positive_cases.sort_unstable();
    report.missing_positive_cases.dedup();
    report.missing_mutant_cases.sort_unstable();
    report.missing_mutant_cases.dedup();
    report.missing_evidence_cases.sort();
    report.missing_evidence_cases.dedup();
    report.case_evidence_outside_feature.sort();
    report.case_evidence_outside_feature.dedup();
    report.missing_decoder_corpus_selectors.sort();
    report.missing_decoder_corpus_selectors.dedup();
}

fn sort_execution_report(report: &mut ExecutionIncomplete) {
    report.missing_listings.sort();
    report.missing_listings.dedup();
    report.duplicate_listings.sort();
    report.duplicate_listings.dedup();
    report.invalid_listings.sort();
    report.invalid_listings.dedup();
    report.missing_executions.sort();
    report.missing_executions.dedup();
    report.duplicate_executions.sort();
    report.duplicate_executions.dedup();
    report.invalid_executions.sort();
    report.invalid_executions.dedup();
    report.non_passing_executions.sort();
    report.non_passing_executions.dedup();
    report.unlisted_executions.sort();
    report.unlisted_executions.dedup();
    report.uninventoried_module_tests.sort();
    report.uninventoried_module_tests.dedup();
    report.uninventoried_executions.sort();
    report.uninventoried_executions.dedup();
}

fn topology_for(
    features: &BTreeMap<&'static str, FeatureNode>,
) -> (Vec<&'static str>, Vec<&'static str>) {
    let mut emitted = BTreeSet::new();
    let mut order = Vec::new();
    while order.len() < features.len() {
        let mut progressed = false;
        for (feature, node) in features {
            if emitted.contains(feature) {
                continue;
            }
            let ready = node
                .dependencies
                .iter()
                .filter(|dependency| features.contains_key(*dependency))
                .all(|dependency| emitted.contains(*dependency));
            if ready {
                emitted.insert(*feature);
                order.push(*feature);
                progressed = true;
            }
        }
        if !progressed {
            let cyclic = features
                .keys()
                .filter(|feature| !emitted.contains(*feature))
                .copied()
                .filter(|feature| feature_in_cycle(features, feature))
                .collect();
            return (order, cyclic);
        }
    }
    (order, Vec::new())
}

/// Compile a closed feature graph and generate its exact qualified test-name set.
///
/// Compilation is deliberately closed-world: dependency edges must name nodes
/// in the same graph and be acyclic; every feature must have positive and
/// intended-mutant coverage; every feature-level evidence identifier must have
/// at least one case; and case evidence may not escape the feature boundary.
pub fn compile_inventory(
    schema_version: &str,
    nodes: &[FeatureNode],
) -> Result<FeatureInventory, InventoryError> {
    let mut report = InventoryIncomplete {
        wrong_schema_version: schema_version != INVENTORY_SCHEMA_VERSION,
        empty_graph: nodes.is_empty(),
        ..InventoryIncomplete::default()
    };

    let mut features = BTreeMap::new();
    let mut modules = BTreeMap::new();
    for node in nodes {
        if features.insert(node.feature, node.clone()).is_some() {
            report.duplicate_features.push(node.feature);
        }
        if modules.insert(node.module, node.feature).is_some() {
            report.duplicate_modules.push(node.module);
        }
    }

    for node in nodes {
        if !valid_feature_id(node.feature)
            || !valid_label(node.task)
            || node.requirements.is_empty()
            || node.evidence.is_empty()
            || !unique_evidence(node.evidence)
        {
            report.invalid_features.push(node.feature);
        }
        if !valid_module_path(node.module) {
            report.invalid_modules.push(node.module);
        }
        if node
            .requirements
            .iter()
            .any(|requirement| !valid_label(requirement))
        {
            report.invalid_requirements.push(node.feature);
        }
        if node.cases.is_empty() {
            report.empty_selector_sets.push(node.feature);
        }

        let mut dependencies = BTreeSet::new();
        for dependency in node.dependencies {
            let edge = format!("{}->{}", node.feature, dependency);
            if !valid_feature_id(dependency) || *dependency == node.feature {
                report.invalid_dependencies.push(edge.clone());
            }
            if !dependencies.insert(*dependency) {
                report.invalid_dependencies.push(edge.clone());
            }
            if !features.contains_key(dependency) {
                report.missing_dependencies.push(edge);
            }
        }

        if !node
            .cases
            .iter()
            .any(|case| case.polarity.counts_positive())
        {
            report.missing_positive_cases.push(node.feature);
        }
        if !node.cases.iter().any(|case| case.polarity.counts_mutant()) {
            report.missing_mutant_cases.push(node.feature);
        }
        for evidence in node.evidence {
            if !node
                .cases
                .iter()
                .any(|case| case.evidence.contains(evidence))
            {
                report
                    .missing_evidence_cases
                    .push(format!("{}:{}", node.feature, evidence.code()));
            }
        }

        let mut case_ids = BTreeSet::new();
        for case in &node.cases {
            let case_key = format!("{}::{}", node.feature, case.case);
            if !case_ids.insert(case.case) {
                report.duplicate_cases.push(case_key.clone());
            }
            if !valid_case_id(case.case)
                || !valid_test_name(case.test_name)
                || case.evidence.is_empty()
                || !unique_evidence(case.evidence)
            {
                report.invalid_cases.push(case_key.clone());
            }
            for evidence in case.evidence {
                if !node.evidence.contains(evidence) {
                    report.case_evidence_outside_feature.push(format!(
                        "{}:{}",
                        case_key,
                        evidence.code()
                    ));
                }
            }
        }
    }

    let (topology, cyclic) = topology_for(&features);
    report.dependency_cycles.extend(cyclic);

    let mut tests = BTreeMap::new();
    for (feature, node) in &features {
        for case in &node.cases {
            let selector = case.qualified_selector(node.module);
            if !valid_test_selector(&selector) {
                report
                    .invalid_cases
                    .push(format!("{}::{}", feature, case.case));
            }
            if let Some(existing) = tests.get_mut(&selector) {
                let existing: &mut QualifiedTest = existing;
                existing.cases.push(case.clone());
            } else {
                tests.insert(
                    selector.clone(),
                    QualifiedTest {
                        feature,
                        module: node.module,
                        test_name: case.test_name,
                        selector,
                        cases: vec![case.clone()],
                    },
                );
            }
        }
    }

    sort_report(&mut report);
    if report.any() {
        Err(InventoryError::FeatureGraphIncomplete(Box::new(report)))
    } else {
        Ok(FeatureInventory {
            features,
            modules,
            topology,
            tests,
        })
    }
}

/// Validate that the E5-related decoder-corpus rows from task 1.49 are bound
/// to selectors generated by this inventory.
///
/// This is the cross-graph edge between the two inventories: the decoder
/// corpus owns *which byte decoders and canonical codec cases* exist, while
/// this graph owns *which feature tests executed*. A decoder-corpus selector
/// missing here is not treated as incidental codec coverage outside the E5
/// evidence boundary.
pub fn validate_decoder_corpus_binding(inventory: &FeatureInventory) -> Result<(), InventoryError> {
    let mut report = InventoryIncomplete::default();
    let mut required = BTreeSet::new();
    match m4_decoder_corpus_ref() {
        Ok(corpus) => {
            if let Some(agentrun) = corpus.get("agentrun/v1") {
                for case in &agentrun.cases {
                    required.insert(case.test_selector);
                }
            } else {
                report.decoder_corpus_unavailable = true;
            }
            if let Some(e5) = corpus.supporting_target("e5-summary/blob") {
                for case in &e5.cases {
                    required.insert(case.test_selector);
                }
            } else {
                report.decoder_corpus_unavailable = true;
            }
        }
        Err(_) => {
            report.decoder_corpus_unavailable = true;
        }
    }
    for selector in required {
        if inventory.get(selector).is_none() {
            report
                .missing_decoder_corpus_selectors
                .push(selector.to_owned());
        }
    }
    sort_report(&mut report);
    if report.any() {
        Err(InventoryError::FeatureGraphIncomplete(Box::new(report)))
    } else {
        Ok(())
    }
}

const REQ_CODEC: &[&str] = &["11.2", "11.3"];
const REQ_DECODER: &[&str] = &["1.4", "2.2"];
const REQ_E5: &[&str] = &["11.3", "11.6"];
const REQ_BOUNDARY: &[&str] = &["11.2", "11.3"];
const REQ_GUARD: &[&str] = &["11.1", "11.2", "11.3"];
const REQ_RECORDER: &[&str] = &["11.2", "11.6"];
const REQ_ADMISSION: &[&str] = &["11.1", "11.2", "11.3", "11.4", "11.5", "11.6"];

const AT13: &[EvidenceId] = &[EvidenceId::At13];
const AT13_C11: &[EvidenceId] = &[EvidenceId::At13, EvidenceId::AtC11];
const AT13_C19: &[EvidenceId] = &[EvidenceId::At13, EvidenceId::AtC19];
const AT_C19: &[EvidenceId] = &[EvidenceId::AtC19];
const AT17_C19: &[EvidenceId] = &[EvidenceId::At17, EvidenceId::AtC19];
#[doc(hidden)]
pub const AT16: &[EvidenceId] = &[EvidenceId::At16];
#[doc(hidden)]
pub const AT17: &[EvidenceId] = &[EvidenceId::At17];
const AT20: &[EvidenceId] = &[EvidenceId::At20];
#[doc(hidden)]
pub const AT16_17_C19: &[EvidenceId] = &[EvidenceId::At16, EvidenceId::At17, EvidenceId::AtC19];
const AT16_17_20_C19: &[EvidenceId] = &[
    EvidenceId::At16,
    EvidenceId::At17,
    EvidenceId::At20,
    EvidenceId::AtC19,
];

fn case(
    test_name: &'static str,
    polarity: CasePolarity,
    evidence: &'static [EvidenceId],
) -> RequiredTestCase {
    RequiredTestCase {
        case: test_name,
        test_name,
        polarity,
        evidence,
    }
}

fn node(
    feature: &'static str,
    task: &'static str,
    module: &'static str,
    requirements: &'static [&'static str],
    evidence: &'static [EvidenceId],
    dependencies: &'static [&'static str],
    cases: Vec<RequiredTestCase>,
) -> FeatureNode {
    FeatureNode {
        feature,
        task,
        module,
        requirements,
        evidence,
        dependencies,
        cases,
    }
}

#[doc(hidden)]
pub const P: CasePolarity = CasePolarity::Positive;
#[doc(hidden)]
pub const M: CasePolarity = CasePolarity::IntendedMutant;
#[doc(hidden)]
pub const C: CasePolarity = CasePolarity::Composite;

fn rows(entries: &[(&'static str, CasePolarity, &'static [EvidenceId])]) -> Vec<RequiredTestCase> {
    entries
        .iter()
        .map(|(test_name, polarity, evidence)| case(test_name, *polarity, evidence))
        .collect()
}

/// Canonical E5 feature graph for the modules implemented through task 4.28.
///
/// The graph intentionally includes the `agentrun` wire codec module even
/// though its primary annotation is AT-13/AT-C11: task 1.49 pins that codec as
/// a required supporting target for the kind-3 E5 boundary. AT-C19 execution
/// evidence is therefore not claimed from codec rows merely by association;
/// each row keeps its own exact evidence labels.
pub fn e5_feature_graph() -> Vec<FeatureNode> {
    vec![
        node(
            "agentrun-wire-codec",
            "1.66",
            "agentrun",
            REQ_CODEC,
            AT13_C11,
            &[],
            rows(&[
                ("positive_cases_roundtrip_byte_for_byte", P, AT13_C11),
                ("single_field_negatives_assert_the_exact_error_and_offset", M, AT13_C11),
                ("terminal_close_reason_is_not_a_terminal_outcome", M, AT13_C11),
                ("length_prefixes_are_checked_before_allocating", M, AT13_C11),
                ("every_truncation_is_refused_at_or_before_the_cut", M, AT13_C11),
                ("an_oversized_record_is_malformed_at_zero", M, AT13_C11),
                ("admission_refuses_inactive_profiles_and_never_promotes_them", C, AT13_C11),
                ("encoder_refuses_noncanonical_public_fields", M, AT13_C11),
                ("consumption_key_binds_the_exact_domain_repo_run_grant_and_terminal", C, AT13_C11),
            ]),
        ),
        node(
            "e5-ordered-attachment",
            "1.56",
            "e5_attachment",
            REQ_E5,
            AT_C19,
            &[],
            rows(&[
                ("kinds_roundtrip", P, AT_C19),
                ("decode_negatives_have_exact_positions", M, AT_C19),
                ("positive_ordered_match_and_repeats_are_kept", P, AT_C19),
                ("dropped_tail_and_swap_fail_even_with_matching_final_view", M, AT_C19),
                ("run_grant_delegator_and_view_are_each_checked", M, AT_C19),
                ("reduced_proves_only_the_final_view", P, AT_C19),
                ("full_human_checks_order_and_head", C, AT_C19),
                ("land_has_exactly_two_inputs_in_order", C, AT_C19),
            ]),
        ),
        node(
            "decoder-corpus-inventory",
            "1.49",
            "decoder_corpus",
            REQ_DECODER,
            AT13_C19,
            &["agentrun-wire-codec", "e5-ordered-attachment"],
            rows(&[
                ("at13_inventory_compiles_every_m4_decoder_target", P, AT13),
                ("at13_allocation_bound_is_exactly_eight_times_input_len", C, AT13),
                ("at13_missing_codec_is_refused_as_missingcodec", M, AT13),
                ("at13_orphan_and_forbidden_targets_are_refused", M, AT13),
                ("at13_duplicate_targets_and_duplicate_fuzz_names_are_refused", M, AT13),
                ("at13_caseless_and_wrong_bounded_targets_are_refused", M, AT13),
                ("at13_deleted_variant_case_is_registry_incomplete", M, AT13),
                ("at13_historical_rows_need_explicit_kernel_ownership_not_a_server_codec", M, AT13),
                ("at13_wrong_schema_version_is_refused", M, AT13),
                ("atc19_agentrun_and_e5_targets_are_bounded_without_dual_graph_inventory", P, AT13_C19),
                ("atc19_supporting_codecs_are_closed_and_e5_is_required", M, AT13_C19),
                ("at13_external_coverage_rejects_non_historical_rows", M, AT13),
                ("at13_conflicting_base_registry_rows_are_order_independent_errors", M, AT13),
                ("at13_test_selectors_require_nonempty_rust_identifier_segments", M, AT13),
                ("at13_companion_refusal_must_cover_the_base_variant", M, AT13),
            ]),
        ),
        node(
            "e5-device-boundary",
            "1.66",
            "agentrun_boundary",
            REQ_BOUNDARY,
            AT17_C19,
            &["agentrun-wire-codec", "e5-ordered-attachment"],
            rows(&[
                ("positive_roundtrips_and_matches", P, AT17_C19),
                ("decode_negatives_have_exact_positions", M, AT17_C19),
                ("device_signed_wrong_run_order_or_terminal_is_rejected", M, AT17_C19),
                ("summary_must_name_this_boundary_payload", M, AT17_C19),
                ("order_preimage_keeps_execution_order", P, AT17_C19),
            ]),
        ),
        node(
            "observed-run-recorder",
            "4.27",
            "observed_run_recorder",
            REQ_RECORDER,
            AT17_C19,
            &["e5-device-boundary", "run-delegation-guard"],
            rows(&[
                ("at17_normal_run_end_produces_independent_expected_order_count_and_view", P, AT17),
                ("at17_killed_run_closed_is_distinct_from_normal_run_end", P, AT17),
                ("at17_interrupted_observation_is_reported_without_a_boundary", M, AT17),
                ("atc19_broken_agent_chain_marks_observation_interrupted_without_padding", M, AT_C19),
                ("atc19_retrospective_reconstruction_is_refused_and_does_not_extend_state", M, AT_C19),
                ("atc19_post_terminal_append_is_refused_without_mutating_the_frozen_close", M, AT_C19),
                ("atc19_order_digest_is_execution_order_not_a_sorted_set", P, AT_C19),
                ("first_live_operation_must_be_run_start_or_the_prefix_is_indeterminate", M, AT17_C19),
                ("invalid_first_offers_leave_recorder_ready_for_genuine_start", M, AT17_C19),
                ("operation_from_another_repository_is_refused_without_state_change", M, AT17_C19),
                ("final_operation_slot_is_reserved_for_terminal", C, AT17_C19),
                ("failed_middle_receipt_is_excluded_from_intact_prefix", M, AT17_C19),
                ("failed_terminal_receipt_is_not_reported_as_a_durable_close", M, AT17_C19),
                ("torn_durable_suffix_is_discarded_and_prefix_cannot_exceed_sequence", M, AT17_C19),
                ("terminal_signer_roles_and_scope_are_enforced_before_append", M, AT17_C19),
                ("invalid_operation_type_and_view_link_mutants_are_refused_at_exact_position", M, AT17_C19),
                ("closed_but_torn_recorder_state_is_interrupted_before_sealing", M, AT17_C19),
                ("open_observation_cannot_be_finalized_as_closed_evidence", M, AT17_C19),
                ("malformed_widths_and_hash_width_are_refused", M, AT17_C19),
            ]),
        ),
        node(
            "run-delegation-guard",
            "2.13",
            "run_delegation_guard",
            REQ_GUARD,
            AT16_17_20_C19,
            &["e5-device-boundary", "e5-ordered-attachment"],
            rows(&[
                ("positive_full_closed_run_land", P, AT16_17_C19),
                ("positive_reduced_level_does_not_claim_order_count", P, AT16_17_C19),
                ("mutant_human_summary_cannot_attest_agent_run", M, AT16_17_C19),
                ("mutant_revoked_grant_fails", M, AT16_17_C19),
                ("unrelated_or_wrong_context_revocation_does_not_revoke", M, AT16_17_C19),
                ("mutant_late_grant_order_fails", M, AT16_17_C19),
                ("mutant_outside_window_fails", M, AT16_17_C19),
                ("mutant_decision_verb_fails_at_exact_position", M, AT16_17_C19),
                ("mutant_wrong_run_fails_scope", M, AT16_17_C19),
                ("mutant_wrong_workload_fails_scope", M, AT16_17_C19),
                ("mutant_out_of_scope_actual_delta_path_fails", M, AT16_17_C19),
                ("mutant_undeclared_out_of_scope_actual_delta_path_fails", M, AT16_17_C19),
                ("mutant_declared_action_path_outside_delegation_fails", M, AT16_17_C19),
                ("actual_delta_controls_even_when_declared_paths_are_narrower", P, AT16_17_C19),
                ("mutant_policy_hard_denies_rename_source", M, AT16_17_C19),
                ("mutant_whole_repo_grant_requires_explicit_policy_grant", M, AT16_17_C19),
                ("positive_explicit_whole_repo_policy_grant", P, AT16_17_C19),
                ("mutant_non_delegator_submission_device_fails", M, AT16_17_C19),
                ("mutant_action_carrying_agent_grant_run_is_not_device_submission", M, AT16_17_C19),
                ("mutant_observer_not_prior_enrolled_fails", M, AT16_17_C19),
                ("mutant_expired_device_key_fails", M, AT16_17_C19),
                ("mutant_post_terminal_agent_write_fails", M, AT16_17_C19),
                ("mutant_device_signed_run_end_fails", M, AT16_17_C19),
                ("mutant_missing_terminal_fails", M, AT16_17_C19),
                ("mutant_wrong_order_digest_fails_boundary", M, AT16_17_C19),
                ("mutant_wrong_e5_order_fails_exact_position", M, AT16_17_C19),
                ("mutant_wrong_input_slot_fails_exact_position", M, AT16_17_C19),
                ("mutant_extra_input_fails", M, AT16_17_C19),
                ("mutant_unknown_required_policy_evidence_blocks_land", M, AT16_17_C19),
                ("mutant_full_summary_at_reduced_policy_fails", M, AT16_17_C19),
                ("mutant_reduced_boundary_terminal_mismatch_fails", M, AT16_17_C19),
                ("reduced_level_does_not_verify_order_or_count", P, AT16_17_C19),
                ("positive_device_run_closed_terminal", P, AT16_17_C19),
                ("positive_distinct_authorized_observer", P, AT16_17_C19),
                ("mutant_unauthorized_alternate_observer_fails", M, AT16_17_C19),
                ("mutant_submission_device_not_prior_enrolled_fails", M, AT16_17_C19),
                ("mutant_boundary_observer_header_fails", M, AT16_17_C19),
                ("mutant_agent_operation_signer_fails_exact_position", M, AT16_17_C19),
                ("mutant_missing_run_start_fails", M, AT16_17_C19),
                ("mutant_terminal_then_agent_write_fails_exact_position", M, AT16_17_C19),
                ("mutant_dropped_presented_tail_fails_count_or_order", M, AT16_17_C19),
                ("mutant_boundary_payload_id_fails_exact_field", M, AT16_17_C19),
                ("mutant_final_view_output_fails", M, AT16_17_C19),
                ("mutant_malformed_deny_pattern_fails_before_agent_writes", M, AT16_17_C19),
                ("at16_positive_budgeted_grant_at_exact_limits_passes", P, AT16),
                ("at16_mutant_file_budget_fails_at_first_excess_actual_entry", M, AT16),
                ("at16_mutant_delete_budget_fails_at_first_excess_actual_entry", M, AT16),
                ("at16_mutant_byte_budget_fails_at_first_excess_actual_entry", M, AT16),
                ("at16_mutant_operation_budget_fails_on_actual_count", M, AT16),
                ("at16_mutant_deny_pattern_matches_actual_result_path", M, AT16),
                ("at16_mutant_deny_pattern_matches_actual_rename_source", M, AT16),
                ("at16_mutant_decision_verb_still_fails_with_budgeted_grant", M, AT16),
                ("at17_post_terminal_write_still_fails_with_budgeted_grant", M, AT17),
                ("at20_budget_uses_actual_result_not_declared_action_paths", M, AT20),
                ("at20_byte_accounting_overflow_is_malformed_actual_result", M, AT20),
                ("mutant_policy_default_denies_wrong_account", M, AT16_17_C19),
                ("mutant_wrong_repository_fails_scope", M, AT16_17_C19),
                ("mutant_non_land_action_fails_device_submission_shape", M, AT16_17_C19),
                ("mutant_wrong_native_width_fails", M, AT16_17_C19),
                ("positive_full_content_policy_level", P, AT16_17_C19),
                ("mutant_unverified_required_policy_evidence_blocks_land", M, AT16_17_C19),
                ("mutant_malformed_actual_delta_shape_fails_exact_position", M, AT16_17_C19),
                ("later_revocation_does_not_retroactively_change_prestate", P, AT16_17_C19),
                ("mutant_invalid_intermediate_operation_type_fails_exact_position", M, AT16_17_C19),
                ("mutant_duplicate_run_start_inside_run_fails", M, AT16_17_C19),
                ("mutant_full_content_level_without_evaluated_evidence_fails_unknown", M, AT16_17_C19),
                ("mutant_boundary_context_epoch_fails_scope", M, AT16_17_C19),
                ("mutant_case_colliding_delta_paths_fail", M, AT16_17_C19),
                ("mutant_post_terminal_agent_signed_land_fails", M, AT16_17_C19),
                ("mutant_noncanonical_reduced_summary_list_fails", M, AT16_17_C19),
                ("path_pattern_reference_cases", C, AT16),
            ]),
        ),
        node(
            "closed-run-admission",
            "4.28",
            "closed_run_admission",
            REQ_ADMISSION,
            AT16_17_C19,
            &["observed-run-recorder", "run-delegation-guard"],
            rows(&[
                ("at16_at17_atc19_positive_device_land_consumes_once_and_exact_retry_replays", P, AT16_17_C19),
                ("at17_atc19_device_closed_terminal_positive_consumes", P, AT17_C19),
                ("atc19_released_hold_then_land_consumes_once", C, AT_C19),
                ("atc19_two_action_ids_at_same_terminal_return_distinct_run_already_consumed_conflict", M, AT_C19),
                ("atc19_conflicting_terminal_same_run_grant_is_exclusive_and_does_not_consume", M, AT_C19),
                ("at16_held_prepared_vetoed_timed_out_and_pre_hwm_abort_do_not_consume", M, AT16),
                ("mutant_agent_signed_or_delegation_scoped_land_is_not_device_submission", M, AT16_17_C19),
                ("mutant_wrong_delegator_device_is_refused_without_consumption", M, AT16_17_C19),
                ("mutant_inactive_agent_or_device_key_is_refused_at_current_scope", M, AT16_17_C19),
                ("mutant_revoked_or_outside_window_delegation_does_not_consume", M, AT16_17_C19),
                ("at17_post_terminal_agent_operation_is_refused_and_leaves_usage_unchanged", M, AT17),
                ("mutant_terminal_signed_by_wrong_party_is_refused", M, AT16_17_C19),
                ("atc19_exact_retry_returns_original_after_expiry_or_revocation", P, AT_C19),
                ("atc19_reduced_order_evidence_verdict_still_consumes_exact_terminal_once", P, AT_C19),
                ("mutant_guard_preimage_mismatch_is_refused_before_consumption", M, AT16_17_C19),
                ("guard_verdict_cannot_be_reused_for_substituted_action_or_boundary", M, AT16_17_C19),
                ("consumed_key_conflict_precedes_expiry_or_revocation_checks", M, AT16_17_C19),
                ("mutant_scope_drift_between_delegation_boundary_and_action_is_refused", M, AT16_17_C19),
                ("restart_rebuild_preserves_original_consumption_and_reject_duplicate_replay", C, AT16_17_C19),
                ("apply_conflict_cannot_overwrite_winning_action", M, AT16_17_C19),
            ]),
        ),
    ]
}

static M4_E5_TEST_INVENTORY: LazyLock<Result<FeatureInventory, InventoryError>> =
    LazyLock::new(|| {
        let inventory = compile_inventory(INVENTORY_SCHEMA_VERSION, &e5_feature_graph())?;
        validate_decoder_corpus_binding(&inventory)?;
        Ok(inventory)
    });

/// Borrow the canonical E5 inventory from the process-wide cache without
/// cloning its internal tables.
pub fn m4_e5_test_inventory_ref() -> Result<&'static FeatureInventory, &'static InventoryError> {
    M4_E5_TEST_INVENTORY.as_ref()
}

/// Compile the canonical E5 inventory and validate its task 1.49 cross-graph edges.
pub fn m4_e5_test_inventory() -> Result<FeatureInventory, InventoryError> {
    M4_E5_TEST_INVENTORY.clone()
}
