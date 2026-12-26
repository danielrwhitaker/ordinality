use pqvcs_server_qualification::feature_qualification::parse_test_id;
use pqvcs_server_qualification::feature_qualification::{
    compile_qualification, feature_qualification_plan, m4_feature_qualification,
    production_refusal_selector, ExecutionError, ExecutionIncomplete, FeatureQualification,
    ListedTest, OutcomeStatus, PinnedRefusalTest, PlanError, PlanIncomplete, RefusalEvidenceKind,
    RunEvidence, RunKind, TestOutcome, DEFAULT_SELECTOR, FAULT_INJECTION_SELECTOR,
    NO_DEFAULT_BACKEND_SELECTOR, PRODUCTION_REFUSAL_TESTS, QUALIFICATION_EXECUTION_SCHEMA_VERSION,
    QUALIFICATION_SCHEMA_VERSION,
};

// Feature: m4-server-core, Property AT-C19/AT-C20: release feature qualification exact selector and outcome closure

const DEFAULT_TEST: &str =
    "pqvcs-server-core::pqvcs_server_core$feature_qualification::tests::dummy_default";
const BACKEND_TEST: &str =
    "pqvcs-kernel::integration$unit::root_backend_tests::production_flag_is_refused";
const FAULT_TEST: &str = "pqvcs-cli::integration$prop_checkout_safety::prop_checkout_safety";
const EXTRA_TEST: &str = "pqvcs-server-core::pqvcs_server_core$feature_qualification::tests::extra";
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
    assert!(production
        .filter_expression()
        .contains("test(=capability::tests::at_c20_release_test_doubles_are_refused_at_startup)"));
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
