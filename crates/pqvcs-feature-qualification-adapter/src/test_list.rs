use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::Path;

use pqvcs_nextest_adapter_common::{os_args, parse_test_list as parse_nextest_list};
use pqvcs_server_qualification::feature_qualification::{
    FeatureSelection, OutcomeStatus, PackageScope, RunKind, RunPlan,
};
use serde_json::Value;

use crate::{
    evidence_error, feature_args, package_args, push_archive_source_args, target_args, utf8,
    AdapterError, ArchiveSource, ExecutionEvents, OwnedListedTest,
};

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

#[cfg(test)]
pub(crate) fn list_command(
    kind: RunKind,
    scope: PackageScope,
    features: FeatureSelection,
    selector: &str,
    cargo_args: &[String],
) -> Vec<OsString> {
    list_command_with_archive(kind, scope, features, selector, cargo_args, None)
}

pub(crate) fn list_command_with_archive(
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

#[derive(Debug)]
pub(crate) struct PrecomputedSuiteMeta {
    pub(crate) binary_name: String,
    pub(crate) package_id: Option<String>,
}

#[derive(Debug)]
pub(crate) struct PrecomputedTestList {
    pub(crate) raw_bytes: Vec<u8>,
    pub(crate) listing: Vec<OwnedListedTest>,
    pub(crate) suites: BTreeMap<String, PrecomputedSuiteMeta>,
}

fn split_canonical_test_id(test_id: &str) -> Option<(&str, &str, &str)> {
    let (binary_part, selector) = test_id.split_once('$')?;
    let (package, binary) = binary_part.split_once("::")?;
    Some((package, binary, selector))
}

pub(crate) fn load_precomputed_test_list(
    path: &Path,
    plan: &RunPlan,
) -> Result<PrecomputedTestList, AdapterError> {
    let raw_bytes = fs::read(path).map_err(|error| {
        evidence_error(
            "test-list",
            format!("read precomputed test list {}: {error}", path.display()),
        )
    })?;
    let list_json = utf8(&raw_bytes, "test-list")?;
    let raw_value: Value = serde_json::from_str(&list_json).map_err(|error| {
        evidence_error(
            "test-list",
            format!("parse precomputed test list {}: {error}", path.display()),
        )
    })?;

    if let Some(selector_val) = raw_value.get("selector") {
        let Some(recorded_selector) = selector_val.as_str() else {
            return Err(evidence_error(
                "test-list",
                format!("{}: selector metadata must be a string", path.display()),
            ));
        };
        let expected_selector = plan.filter_expression();
        let allowed_default_for_refusals = plan.kind == RunKind::ProductionRefusals
            && recorded_selector
                == pqvcs_server_qualification::feature_qualification::DEFAULT_SELECTOR;
        if recorded_selector != expected_selector && !allowed_default_for_refusals {
            return Err(evidence_error(
                "test-list",
                format!(
                    "{}: precomputed selector {:?} does not match lane {} selector {:?}",
                    path.display(),
                    recorded_selector,
                    plan.kind.id(),
                    expected_selector
                ),
            ));
        }
    }

    let raw_suites = raw_value
        .get("rust-suites")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            evidence_error(
                "test-list",
                format!("{}: missing rust-suites object", path.display()),
            )
        })?;
    let parsed_suites = parse_nextest_list(&list_json)
        .map_err(|detail| evidence_error("test-list", format!("{}: {detail}", path.display())))?;

    let mut suites_meta = BTreeMap::new();
    let mut matched = Vec::new();
    let mut has_non_matching = false;

    for suite in parsed_suites {
        let binary = suite.binary_name.as_deref().ok_or_else(|| {
            evidence_error(
                "test-list",
                format!("suite {} lacks binary-name", suite.binary_id),
            )
        })?;
        let package_id = raw_suites
            .get(&suite.binary_id)
            .and_then(|entry| entry.get("package-id"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        suites_meta.insert(
            suite.binary_id.clone(),
            PrecomputedSuiteMeta {
                binary_name: binary.to_owned(),
                package_id,
            },
        );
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
            if filter_status == "matches" {
                matched.push(OwnedListedTest {
                    test_id: format!("{}::{}${}", suite.package_name, binary, testcase.selector),
                    ignored,
                });
            } else {
                has_non_matching = true;
            }
        }
    }

    matched.sort_by(|left, right| left.test_id.cmp(&right.test_id));

    let listing = match plan.kind {
        RunKind::DefaultWorkspace => {
            if has_non_matching {
                return Err(evidence_error(
                    "test-list",
                    format!(
                        "{}: precomputed test list contains non-matching entries and does not cover {}",
                        path.display(),
                        plan.filter_expression()
                    ),
                ));
            }
            if matched.is_empty() {
                return Err(evidence_error(
                    "test-list",
                    format!(
                        "{}: precomputed test list has no matching tests for {}",
                        path.display(),
                        plan.kind.id()
                    ),
                ));
            }
            matched
        }
        RunKind::ProductionRefusals => {
            let matched_by_id: BTreeMap<&str, bool> = matched
                .iter()
                .map(|item| (item.test_id.as_str(), item.ignored))
                .collect();
            let mut projected = Vec::with_capacity(plan.pinned_tests.len());
            for pinned in plan.pinned_tests {
                let Some(&ignored) = matched_by_id.get(pinned.test_id) else {
                    return Err(evidence_error(
                        "test-list",
                        format!(
                            "{}: precomputed test list does not cover pinned production-refusal test {}",
                            path.display(),
                            pinned.test_id
                        ),
                    ));
                };
                projected.push(OwnedListedTest {
                    test_id: pinned.test_id.to_owned(),
                    ignored,
                });
            }
            if matched.len() != plan.pinned_tests.len() && has_non_matching {
                return Err(evidence_error(
                    "test-list",
                    format!(
                        "{}: precomputed test list does not match exact production-refusals selector",
                        path.display()
                    ),
                ));
            }
            projected.sort_by(|left, right| left.test_id.cmp(&right.test_id));
            projected
        }
        RunKind::NoDefaultBackend => {
            if matched.is_empty() {
                return Err(evidence_error(
                    "test-list",
                    format!(
                        "{}: precomputed test list has no matching tests for {}",
                        path.display(),
                        plan.kind.id()
                    ),
                ));
            }
            let allowed_packages = match plan.package_scope {
                PackageScope::Packages(packages) => packages,
                PackageScope::Workspace => &[],
            };
            for item in &matched {
                let Some((package, binary, selector)) = split_canonical_test_id(&item.test_id)
                else {
                    return Err(evidence_error(
                        "test-list",
                        format!("malformed test id {}", item.test_id),
                    ));
                };
                let lib_binary = package.replace('-', "_");
                let target_ok = binary == lib_binary
                    || binary == "integration"
                    || binary == "unit_backend"
                    || binary == "backend_integration";
                if !allowed_packages.contains(&package)
                    || !target_ok
                    || !selector.contains("backend_")
                {
                    return Err(evidence_error(
                        "test-list",
                        format!(
                            "{}: precomputed test {} is outside {} selector",
                            path.display(),
                            item.test_id,
                            plan.kind.id()
                        ),
                    ));
                }
            }
            matched
        }
        RunKind::FaultInjection => {
            if matched.is_empty() {
                return Err(evidence_error(
                    "test-list",
                    format!(
                        "{}: precomputed test list has no matching tests for {}",
                        path.display(),
                        plan.kind.id()
                    ),
                ));
            }
            for item in &matched {
                let Some((package, binary, selector)) = split_canonical_test_id(&item.test_id)
                else {
                    return Err(evidence_error(
                        "test-list",
                        format!("malformed test id {}", item.test_id),
                    ));
                };
                let selector_ok = selector.contains("prop_checkout_safety")
                    || selector.contains("backend_prop_git_crash")
                    || selector.contains("export_fault_env");
                if package != "pqvcs-cli-fault-tests"
                    || binary != "fault_integration"
                    || !selector_ok
                {
                    return Err(evidence_error(
                        "test-list",
                        format!(
                            "{}: precomputed test {} is outside {} selector",
                            path.display(),
                            item.test_id,
                            plan.kind.id()
                        ),
                    ));
                }
            }
            matched
        }
    };

    Ok(PrecomputedTestList {
        raw_bytes,
        listing,
        suites: suites_meta,
    })
}

pub(crate) fn validate_precomputed_list_against_archive(
    precomputed: &PrecomputedTestList,
    extracted_dir: &Path,
) -> Result<(), AdapterError> {
    let metadata_path = extracted_dir
        .join("target")
        .join("nextest")
        .join("binaries-metadata.json");
    let raw = fs::read_to_string(&metadata_path).map_err(|error| {
        evidence_error(
            "test-list",
            format!(
                "read archive binaries metadata {}: {error}",
                metadata_path.display()
            ),
        )
    })?;
    let value: Value = serde_json::from_str(&raw).map_err(|error| {
        evidence_error(
            "test-list",
            format!(
                "parse archive binaries metadata {}: {error}",
                metadata_path.display()
            ),
        )
    })?;
    let rust_binaries = value
        .get("rust-binaries")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            evidence_error(
                "test-list",
                format!("{}: missing rust-binaries object", metadata_path.display()),
            )
        })?;
    for (binary_id, suite_meta) in &precomputed.suites {
        let Some(archive_bin) = rust_binaries.get(binary_id) else {
            return Err(evidence_error(
                "test-list",
                format!(
                    "precomputed suite {binary_id} is absent from archive metadata {}",
                    metadata_path.display()
                ),
            ));
        };
        let archive_binary_name = archive_bin
            .get("binary-name")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                evidence_error(
                    "test-list",
                    format!(
                        "{}: rust-binaries.{binary_id} lacks binary-name",
                        metadata_path.display()
                    ),
                )
            })?;
        if archive_binary_name != suite_meta.binary_name {
            return Err(evidence_error(
                "test-list",
                format!(
                    "precomputed suite {binary_id} binary-name {:?} differs from archive binary-name {:?}",
                    suite_meta.binary_name, archive_binary_name
                ),
            ));
        }
        if let (Some(expected_pkg_id), Some(archive_pkg_id)) = (
            suite_meta.package_id.as_deref(),
            archive_bin.get("package-id").and_then(Value::as_str),
        ) && expected_pkg_id != archive_pkg_id
        {
            return Err(evidence_error(
                    "test-list",
                    format!(
                        "precomputed suite {binary_id} package-id {expected_pkg_id:?} differs from archive package-id {archive_pkg_id:?}"
                    ),
                ));
        }
    }
    Ok(())
}

pub(crate) fn verify_outcomes_in_precomputed_listing(
    kind: RunKind,
    listing: &[OwnedListedTest],
    events: &ExecutionEvents,
) -> Result<(), AdapterError> {
    let listed_ids: BTreeSet<&str> = listing.iter().map(|entry| entry.test_id.as_str()).collect();
    for outcome in &events.outcomes {
        if outcome.status != OutcomeStatus::Skipped
            && !listed_ids.contains(outcome.test_id.as_str())
        {
            return Err(evidence_error(
                "test-list",
                format!(
                    "executed test {} is missing from precomputed test list for {}",
                    outcome.test_id,
                    kind.id()
                ),
            ));
        }
    }
    Ok(())
}
