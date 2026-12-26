use pqvcs_server_qualification::e5_test_inventory::{
    compile_inventory, e5_feature_graph, m4_e5_test_inventory, m4_e5_test_inventory_ref,
    valid_test_selector, validate_decoder_corpus_binding, CasePolarity, EvidenceId, ExecutionError,
    ExecutionIncomplete, FeatureInventory, InventoryError, InventoryIncomplete, RequiredTestCase,
    TestExecution, TestStatus, EXECUTION_SCHEMA_VERSION, INVENTORY_SCHEMA_VERSION,
};

const AT16: &[EvidenceId] = &[EvidenceId::At16];
const AT17: &[EvidenceId] = &[EvidenceId::At17];
const AT16_17_C19: &[EvidenceId] = &[EvidenceId::At16, EvidenceId::At17, EvidenceId::AtC19];
const P: CasePolarity = CasePolarity::Positive;
const M: CasePolarity = CasePolarity::IntendedMutant;
const C: CasePolarity = CasePolarity::Composite;

// Feature: m4-server-core, Property AT-17/AT-C19: E5 qualified-test inventory and execution comparison

fn inventory() -> FeatureInventory {
    m4_e5_test_inventory().unwrap()
}

fn owned_listing() -> Vec<String> {
    inventory()
        .qualified_test_names()
        .map(str::to_owned)
        .collect()
}

fn passing<'a>(listing: &[&'a str]) -> Vec<TestExecution<'a>> {
    listing
        .iter()
        .map(|selector| TestExecution {
            selector,
            status: TestStatus::Passed,
        })
        .collect()
}

fn execution_report(error: ExecutionError) -> ExecutionIncomplete {
    match error {
        ExecutionError::TestExecutionIncomplete(report) => *report,
    }
}

fn inventory_report(error: InventoryError) -> InventoryIncomplete {
    match error {
        InventoryError::FeatureGraphIncomplete(report) => *report,
    }
}

fn sole_case<'a>(inventory: &'a FeatureInventory, selector: &str) -> &'a RequiredTestCase {
    let test = inventory.get(selector).unwrap();
    assert_eq!(test.cases.len(), 1, "{selector}");
    &test.cases[0]
}

#[test]
fn polarity_and_evidence_labels_match_the_audited_test_bodies() {
    let inventory = inventory();
    for (selector, polarity) in [
        (
            "agentrun::tests::single_field_negatives_assert_the_exact_error_and_offset",
            M,
        ),
        (
            "agentrun::tests::admission_refuses_inactive_profiles_and_never_promotes_them",
            C,
        ),
        ("e5_attachment::tests::kinds_roundtrip", P),
        (
            "e5_attachment::tests::run_grant_delegator_and_view_are_each_checked",
            M,
        ),
        (
            "e5_attachment::tests::reduced_proves_only_the_final_view",
            P,
        ),
        (
            "decoder_corpus::tests::at13_inventory_compiles_every_m4_decoder_target",
            P,
        ),
        (
            "agentrun_boundary::tests::summary_must_name_this_boundary_payload",
            M,
        ),
        (
            "observed_run_recorder::tests::at17_normal_run_end_produces_independent_expected_order_count_and_view",
            P,
        ),
        (
            "run_delegation_guard::tests::at20_budget_uses_actual_result_not_declared_action_paths",
            M,
        ),
        (
            "closed_run_admission::tests::guard_verdict_cannot_be_reused_for_substituted_action_or_boundary",
            M,
        ),
    ] {
        assert_eq!(sole_case(&inventory, selector).polarity, polarity, "{selector}");
    }
    assert_eq!(
        sole_case(
            &inventory,
            "run_delegation_guard::tests::path_pattern_reference_cases"
        )
        .evidence,
        AT16
    );
}

#[test]
fn atc19_canonical_inventory_compiles_and_generates_exact_qualified_names() {
    let inventory = inventory();
    assert_eq!(inventory.feature_count(), 7);
    assert_eq!(inventory.len(), 147);
    assert_eq!(inventory.case_count(), 147);
    assert!(!inventory.is_empty());
    assert!(inventory.at_c19_selector_count() > 0);
    for selector in inventory.qualified_test_names() {
        assert!(valid_test_selector(selector));
        assert!(selector.contains("::tests::"));
        assert_eq!(inventory.get(selector).unwrap().selector, selector);
    }
    for expected in [
        "agentrun::tests::positive_cases_roundtrip_byte_for_byte",
        "e5_attachment::tests::dropped_tail_and_swap_fail_even_with_matching_final_view",
        "agentrun_boundary::tests::device_signed_wrong_run_order_or_terminal_is_rejected",
        "run_delegation_guard::tests::mutant_wrong_e5_order_fails_exact_position",
        "observed_run_recorder::tests::atc19_order_digest_is_execution_order_not_a_sorted_set",
        "closed_run_admission::tests::atc19_two_action_ids_at_same_terminal_return_distinct_run_already_consumed_conflict",
        "decoder_corpus::tests::atc19_agentrun_and_e5_targets_are_bounded_without_dual_graph_inventory",
    ] {
        assert!(inventory.get(expected).is_some(), "{expected}");
    }
}

#[test]
fn feature_graph_is_acyclic_and_topological() {
    let inventory = inventory();
    let order: Vec<_> = inventory.topological_order().collect();
    assert_eq!(order.len(), inventory.feature_count());
    let position = |feature| {
        order
            .iter()
            .position(|candidate| candidate == &feature)
            .unwrap()
    };
    assert!(position("agentrun-wire-codec") < position("e5-device-boundary"));
    assert!(position("e5-ordered-attachment") < position("e5-device-boundary"));
    assert!(position("e5-device-boundary") < position("observed-run-recorder"));
    assert!(position("e5-device-boundary") < position("run-delegation-guard"));
    assert!(position("run-delegation-guard") < position("observed-run-recorder"));
    assert!(position("observed-run-recorder") < position("closed-run-admission"));
    assert!(position("run-delegation-guard") < position("closed-run-admission"));
}

#[test]
fn decoder_corpus_e5_selectors_are_cross_bound() {
    let inventory = inventory();
    validate_decoder_corpus_binding(&inventory).unwrap();
    assert!(inventory
        .get("agentrun::tests::single_field_negatives_assert_the_exact_error_and_offset")
        .is_some());
    assert!(inventory
        .get("e5_attachment::tests::kinds_roundtrip")
        .is_some());
}

#[test]
fn atc19_exact_listing_and_all_passing_results_are_accepted() {
    let inventory = inventory();
    let _owned = owned_listing();
    let listing: Vec<&str> = _owned.iter().map(String::as_str).collect();
    let executions = passing(&listing);
    let verified = inventory
        .compare_execution(EXECUTION_SCHEMA_VERSION, &listing, &executions)
        .unwrap();
    assert_eq!(verified.modules, inventory.feature_count());
    assert_eq!(verified.selectors, inventory.len());
    assert_eq!(verified.cases, inventory.case_count());
    assert!(verified.positive_cases > 0);
    assert!(verified.intended_mutant_cases > 0);
    assert!(verified.at_c19_cases > 0);
}

#[test]
fn tests_outside_required_modules_do_not_widen_or_invalidate_scope() {
    let inventory = inventory();
    let _owned = owned_listing();
    let mut listing: Vec<&str> = _owned.iter().map(String::as_str).collect();
    listing.push("other_module::tests::unrelated_passing_test");
    let mut executions = passing(&listing);
    executions.push(TestExecution {
        selector: "another_module::tests::listed_elsewhere",
        status: TestStatus::Passed,
    });
    let mut listed = listing.clone();
    listed.push("another_module::tests::listed_elsewhere");
    assert!(inventory
        .compare_execution(EXECUTION_SCHEMA_VERSION, &listed, &executions)
        .is_ok());
}

#[test]
fn listed_unrelated_failed_or_skipped_results_do_not_invalidate_scope() {
    let inventory = inventory();
    let _owned = owned_listing();
    let mut listing: Vec<&str> = _owned.iter().map(String::as_str).collect();
    listing.push("other_module::tests::unrelated_failed_test");
    listing.push("another_module::tests::unrelated_skipped_test");
    let mut executions = passing(&listing);
    for execution in &mut executions {
        execution.status = match execution.selector {
            "other_module::tests::unrelated_failed_test" => TestStatus::Failed,
            "another_module::tests::unrelated_skipped_test" => TestStatus::Skipped,
            _ => TestStatus::Passed,
        };
    }
    assert!(inventory
        .compare_execution(EXECUTION_SCHEMA_VERSION, &listing, &executions)
        .is_ok());
}

#[test]
fn nested_and_direct_module_tests_are_scoped_but_similar_module_names_are_not() {
    let inventory = inventory();
    let _owned = owned_listing();
    let mut listing: Vec<&str> = _owned.iter().map(String::as_str).collect();
    let nested = "run_delegation_guard::tests::nested::tests::new_unclassified_test";
    let direct = "run_delegation_guard::direct_test";
    let similar = "run_delegation_guardian::tests::new_unclassified_test";
    listing.extend([nested, direct, similar]);
    let executions = passing(&listing);
    let report = execution_report(
        inventory
            .compare_execution(EXECUTION_SCHEMA_VERSION, &listing, &executions)
            .unwrap_err(),
    );
    assert_eq!(
        report.uninventoried_module_tests,
        vec![direct.to_owned(), nested.to_owned()]
    );
    assert_eq!(
        report.uninventoried_executions,
        vec![direct.to_owned(), nested.to_owned()]
    );
}

#[test]
fn atc19_missing_actual_listing_is_refused() {
    let inventory = inventory();
    let _owned = owned_listing();
    let listing: Vec<&str> = _owned.iter().map(String::as_str).collect();
    let target = "e5_attachment::tests::kinds_roundtrip";
    let executions: Vec<_> = passing(&listing)
        .into_iter()
        .filter(|execution| execution.selector != target)
        .collect();
    let partial: Vec<_> = listing
        .iter()
        .copied()
        .filter(|selector| *selector != target)
        .collect();
    let report = execution_report(
        inventory
            .compare_execution(EXECUTION_SCHEMA_VERSION, &partial, &executions)
            .unwrap_err(),
    );
    assert_eq!(report.missing_listings, vec![target]);
}

#[test]
fn atc19_missing_execution_result_is_refused() {
    let inventory = inventory();
    let _owned = owned_listing();
    let listing: Vec<&str> = _owned.iter().map(String::as_str).collect();
    let target = "closed_run_admission::tests::atc19_exact_retry_returns_original_after_expiry_or_revocation";
    let executions: Vec<_> = passing(&listing)
        .into_iter()
        .filter(|execution| execution.selector != target)
        .collect();
    let report = execution_report(
        inventory
            .compare_execution(EXECUTION_SCHEMA_VERSION, &listing, &executions)
            .unwrap_err(),
    );
    assert_eq!(report.missing_executions, vec![target]);
}

#[test]
fn atc19_failed_or_skipped_results_are_not_execution_evidence() {
    for status in [TestStatus::Failed, TestStatus::Skipped] {
        let inventory = inventory();
        let _owned = owned_listing();
        let listing: Vec<&str> = _owned.iter().map(String::as_str).collect();
        let target = "observed_run_recorder::tests::atc19_retrospective_reconstruction_is_refused_and_does_not_extend_state";
        let mut executions = passing(&listing);
        for execution in &mut executions {
            if execution.selector == target {
                execution.status = status;
            }
        }
        let report = execution_report(
            inventory
                .compare_execution(EXECUTION_SCHEMA_VERSION, &listing, &executions)
                .unwrap_err(),
        );
        assert_eq!(report.non_passing_executions, vec![target]);
    }
}

#[test]
fn duplicate_listings_and_duplicate_execution_results_are_refused() {
    let inventory = inventory();
    let _owned = owned_listing();
    let mut listing: Vec<&str> = _owned.iter().map(String::as_str).collect();
    let target = "agentrun_boundary::tests::positive_roundtrips_and_matches";
    let executions = passing(&listing);
    listing.push(target);
    let report = execution_report(
        inventory
            .compare_execution(EXECUTION_SCHEMA_VERSION, &listing, &executions)
            .unwrap_err(),
    );
    assert_eq!(report.duplicate_listings, vec![target]);

    let inventory_again = self::inventory();
    let _owned = owned_listing();
    let listing: Vec<&str> = _owned.iter().map(String::as_str).collect();
    let mut executions = passing(&listing);
    executions.push(TestExecution {
        selector: target,
        status: TestStatus::Passed,
    });
    let report = execution_report(
        inventory_again
            .compare_execution(EXECUTION_SCHEMA_VERSION, &listing, &executions)
            .unwrap_err(),
    );
    assert_eq!(report.duplicate_executions, vec![target]);
}

#[test]
fn atc19_unlisted_execution_cannot_substitute_for_actual_listing() {
    let inventory = inventory();
    let _owned = owned_listing();
    let listing: Vec<&str> = _owned.iter().map(String::as_str).collect();
    let mut executions = passing(&listing);
    executions.push(TestExecution {
        selector: "other_module::tests::fabricated_pass",
        status: TestStatus::Passed,
    });
    let report = execution_report(
        inventory
            .compare_execution(EXECUTION_SCHEMA_VERSION, &listing, &executions)
            .unwrap_err(),
    );
    assert_eq!(
        report.unlisted_executions,
        vec!["other_module::tests::fabricated_pass"]
    );
}

#[test]
fn atc19_uninventoried_module_tests_make_the_inventory_stale() {
    let inventory = inventory();
    let _owned = owned_listing();
    let mut listing: Vec<&str> = _owned.iter().map(String::as_str).collect();
    let extra = "run_delegation_guard::tests::new_unclassified_test";
    listing.push(extra);
    let executions = passing(&listing);
    let report = execution_report(
        inventory
            .compare_execution(EXECUTION_SCHEMA_VERSION, &listing, &executions)
            .unwrap_err(),
    );
    assert_eq!(report.uninventoried_module_tests, vec![extra]);
    assert_eq!(report.uninventoried_executions, vec![extra]);
}

#[test]
fn atc19_empty_actual_lists_and_results_never_pass_silently() {
    let inventory = inventory();
    let report = execution_report(
        inventory
            .compare_execution(EXECUTION_SCHEMA_VERSION, &[], &[])
            .unwrap_err(),
    );
    assert!(report.empty_actual_list);
    assert!(report.empty_execution_results);
    assert_eq!(report.missing_listings.len(), inventory.len());
    assert_eq!(report.missing_executions.len(), inventory.len());
    assert!(ExecutionError::TestExecutionIncomplete(Box::new(report))
        .to_string()
        .starts_with("ERR_E5_TEST_EXECUTION_INCOMPLETE"));
}

#[test]
fn malformed_or_invalid_actual_names_are_refused() {
    let inventory = inventory();
    let _owned = owned_listing();
    let mut listing: Vec<&str> = _owned.iter().map(String::as_str).collect();
    listing.push("bad-selector");
    let executions = passing(&listing);
    let report = execution_report(
        inventory
            .compare_execution(EXECUTION_SCHEMA_VERSION, &listing, &executions)
            .unwrap_err(),
    );
    assert_eq!(report.invalid_listings, vec!["bad-selector"]);
    assert_eq!(report.invalid_executions, vec!["bad-selector"]);
}

#[test]
fn wrong_inventory_and_execution_schema_versions_are_refused() {
    let report = inventory_report(
        compile_inventory("m4-e5-test-inventory/v0", &e5_feature_graph()).unwrap_err(),
    );
    assert!(report.wrong_schema_version);

    let inventory = inventory();
    let _owned = owned_listing();
    let listing: Vec<&str> = _owned.iter().map(String::as_str).collect();
    let executions = passing(&listing);
    let report = execution_report(
        inventory
            .compare_execution("m4-e5-test-execution/v0", &listing, &executions)
            .unwrap_err(),
    );
    assert!(report.wrong_schema_version);
}

#[test]
fn missing_dependencies_and_dependency_cycles_are_refused() {
    let mut nodes = e5_feature_graph();
    let boundary = nodes
        .iter_mut()
        .find(|node| node.feature == "e5-device-boundary")
        .unwrap();
    boundary.dependencies = &["not-a-feature"];
    let report = inventory_report(compile_inventory(INVENTORY_SCHEMA_VERSION, &nodes).unwrap_err());
    assert_eq!(
        report.missing_dependencies,
        vec!["e5-device-boundary->not-a-feature"]
    );

    let mut nodes = e5_feature_graph();
    nodes
        .iter_mut()
        .find(|node| node.feature == "e5-device-boundary")
        .unwrap()
        .dependencies = &["closed-run-admission"];
    let report = inventory_report(compile_inventory(INVENTORY_SCHEMA_VERSION, &nodes).unwrap_err());
    assert!(!report.dependency_cycles.is_empty());
}

#[test]
fn dependency_cycle_report_excludes_features_blocked_downstream_of_the_loop() {
    let mut nodes = e5_feature_graph();
    nodes
        .iter_mut()
        .find(|node| node.feature == "e5-device-boundary")
        .unwrap()
        .dependencies = &["run-delegation-guard"];
    let report = inventory_report(compile_inventory(INVENTORY_SCHEMA_VERSION, &nodes).unwrap_err());
    assert!(report.dependency_cycles.contains(&"e5-device-boundary"));
    assert!(report.dependency_cycles.contains(&"run-delegation-guard"));
    assert!(!report.dependency_cycles.contains(&"observed-run-recorder"));
    assert!(!report.dependency_cycles.contains(&"closed-run-admission"));
}

#[test]
fn empty_case_sets_and_invalid_test_names_are_not_empty_valid_selectors() {
    let mut nodes = e5_feature_graph();
    nodes
        .iter_mut()
        .find(|node| node.feature == "e5-ordered-attachment")
        .unwrap()
        .cases
        .clear();
    let report = inventory_report(compile_inventory(INVENTORY_SCHEMA_VERSION, &nodes).unwrap_err());
    assert_eq!(report.empty_selector_sets, vec!["e5-ordered-attachment"]);
    assert!(report
        .missing_positive_cases
        .contains(&"e5-ordered-attachment"));
    assert!(report
        .missing_mutant_cases
        .contains(&"e5-ordered-attachment"));

    let mut nodes = e5_feature_graph();
    let node = nodes
        .iter_mut()
        .find(|node| node.feature == "e5-ordered-attachment")
        .unwrap();
    node.cases[0].test_name = "bad-name";
    let report = inventory_report(compile_inventory(INVENTORY_SCHEMA_VERSION, &nodes).unwrap_err());
    assert!(report
        .invalid_cases
        .contains(&"e5-ordered-attachment::kinds_roundtrip".to_owned()));
}

#[test]
fn case_evidence_cannot_escape_the_feature_boundary() {
    let mut nodes = e5_feature_graph();
    let node = nodes
        .iter_mut()
        .find(|node| node.feature == "e5-ordered-attachment")
        .unwrap();
    node.cases[0].evidence = AT16_17_C19;
    let report = inventory_report(compile_inventory(INVENTORY_SCHEMA_VERSION, &nodes).unwrap_err());
    assert_eq!(
        report.case_evidence_outside_feature,
        vec![
            "e5-ordered-attachment::kinds_roundtrip:AT-16".to_owned(),
            "e5-ordered-attachment::kinds_roundtrip:AT-17".to_owned(),
        ]
    );
}

#[test]
fn duplicate_cases_are_refused_but_distinct_cases_may_share_a_selector() {
    let mut nodes = e5_feature_graph();
    let node = nodes
        .iter_mut()
        .find(|node| node.feature == "e5-ordered-attachment")
        .unwrap();
    let duplicate = node.cases[0].clone();
    node.cases.push(duplicate);
    let report = inventory_report(compile_inventory(INVENTORY_SCHEMA_VERSION, &nodes).unwrap_err());
    assert!(report
        .duplicate_cases
        .contains(&"e5-ordered-attachment::kinds_roundtrip".to_owned()));

    let mut nodes = e5_feature_graph();
    let node = nodes
        .iter_mut()
        .find(|node| node.feature == "e5-ordered-attachment")
        .unwrap();
    let mut shared = node.cases[0].clone();
    shared.case = "shared-positive-control";
    node.cases.push(shared);
    let inventory = compile_inventory(INVENTORY_SCHEMA_VERSION, &nodes).unwrap();
    let test = inventory
        .get("e5_attachment::tests::kinds_roundtrip")
        .unwrap();
    assert_eq!(test.cases.len(), 2);
    assert!(test
        .cases
        .iter()
        .any(|case| case.case == "shared-positive-control"));
    assert_eq!(inventory.len(), 147);
    assert_eq!(inventory.case_count(), 148);
}

#[test]
fn duplicate_features_modules_and_missing_evidence_are_refused() {
    let mut nodes = e5_feature_graph();
    let duplicate = nodes[0].clone();
    nodes.push(duplicate);
    let report = inventory_report(compile_inventory(INVENTORY_SCHEMA_VERSION, &nodes).unwrap_err());
    assert!(report.duplicate_features.contains(&"agentrun-wire-codec"));
    assert!(report.duplicate_modules.contains(&"agentrun"));

    let mut nodes = e5_feature_graph();
    let node = nodes
        .iter_mut()
        .find(|node| node.feature == "observed-run-recorder")
        .unwrap();
    for case in &mut node.cases {
        case.evidence = AT17;
    }
    let report = inventory_report(compile_inventory(INVENTORY_SCHEMA_VERSION, &nodes).unwrap_err());
    assert!(report
        .missing_evidence_cases
        .contains(&"observed-run-recorder:AT-C19".to_owned()));
}

#[test]
fn cached_e5_test_inventory_matches_uncached_compilation() {
    let uncached = compile_inventory(INVENTORY_SCHEMA_VERSION, &e5_feature_graph()).unwrap();
    validate_decoder_corpus_binding(&uncached).unwrap();
    let first = m4_e5_test_inventory_ref().unwrap();
    let second = m4_e5_test_inventory_ref().unwrap();
    assert!(std::ptr::eq(first, second));
    assert_eq!(first, &uncached);
    assert_eq!(m4_e5_test_inventory().unwrap(), *first);
}
