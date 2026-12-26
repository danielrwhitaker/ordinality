//! Boundary checks for `pqvcs-server-sim` and dev-only support crates.

use std::collections::{BTreeMap, BTreeSet};

use crate::metadata::Metadata;

use super::{crate_source_files, workspace_package, workspace_packages, SourceLookup, Violation};

pub(super) const DEV_ONLY_SUPPORT_CRATES: [&str; 5] = [
    "pqvcs-kernel-test-support",
    "pqvcs-wire-test-support",
    "pqvcs-cli-test-support",
    "pqvcs-sign-test-support",
    "pqvcs-server-sim-test-support",
];

pub(super) fn check_server_sim(
    metadata: &Metadata,
    reachability: &BTreeMap<&str, BTreeSet<&str>>,
    sources: SourceLookup<'_>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    let Some(sim) = workspace_package(metadata, "pqvcs-server-sim") else {
        return out;
    };
    for package in workspace_packages(metadata) {
        if package.name == "pqvcs-server-sim"
            || DEV_ONLY_SUPPORT_CRATES.contains(&package.name.as_str())
        {
            continue;
        }
        if reachability
            .get(package.id.as_str())
            .is_some_and(|set| set.contains(sim.id.as_str()))
        {
            out.push(Violation::ServerSimInProduction {
                dependent: package.name.clone(),
            });
        }
    }
    let has_release_refusal = crate_source_files(sim, sources).iter().any(|source| {
        source.text.contains("not(debug_assertions)") && source.text.contains("compile_error!")
    });
    if !has_release_refusal {
        out.push(Violation::MissingReleaseRefusal {
            package: sim.name.clone(),
            double: "pqvcs-server-sim".to_owned(),
        });
    }
    out
}

pub(super) fn check_dev_only_support_crates(
    metadata: &Metadata,
    reachability: &BTreeMap<&str, BTreeSet<&str>>,
    sources: SourceLookup<'_>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    for dev_crate_name in DEV_ONLY_SUPPORT_CRATES {
        let Some(dev_crate) = workspace_package(metadata, dev_crate_name) else {
            continue;
        };
        for package in workspace_packages(metadata) {
            if package.name == dev_crate_name {
                continue;
            }
            if reachability
                .get(package.id.as_str())
                .is_some_and(|set| set.contains(dev_crate.id.as_str()))
            {
                out.push(Violation::DevOnlyCrateInProduction {
                    dependent: package.name.clone(),
                    dependency: dev_crate_name.to_owned(),
                });
            }
        }
        let has_release_refusal = crate_source_files(dev_crate, sources).iter().any(|source| {
            source.text.contains("not(debug_assertions)") && source.text.contains("compile_error!")
        });
        if !has_release_refusal {
            out.push(Violation::MissingReleaseRefusal {
                package: dev_crate.name.clone(),
                double: dev_crate_name.to_owned(),
            });
        }
    }
    out
}
