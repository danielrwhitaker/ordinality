use std::ffi::{OsStr, OsString};
use std::path::Path;

use pqvcs_nextest_adapter_common::os_args;
use pqvcs_server_qualification::feature_qualification::{FeatureSelection, PackageScope, RunKind};

use crate::{ArchiveSource, PartitionSpec};

pub(crate) fn package_args(scope: PackageScope) -> Vec<&'static str> {
    match scope {
        PackageScope::Workspace => vec!["--workspace"],
        PackageScope::Packages(packages) => packages
            .iter()
            .flat_map(|package| ["-p", *package])
            .collect(),
    }
}

pub(crate) fn feature_args(selection: FeatureSelection) -> Vec<String> {
    match selection {
        FeatureSelection::Default => Vec::new(),
        FeatureSelection::NoDefault => vec!["--no-default-features".to_owned()],
        FeatureSelection::Enabled(feature) => vec!["--features".to_owned(), feature.to_owned()],
    }
}

pub(crate) fn target_args(kind: RunKind) -> &'static [&'static str] {
    match kind {
        RunKind::NoDefaultBackend => &[
            "--lib",
            "--test",
            "integration",
            "--test",
            "integration_prop",
            "--test",
            "integration_unit_backend",
            "--test",
            "backend_integration",
        ],
        RunKind::FaultInjection => &["--test", "fault_integration"],
        RunKind::DefaultWorkspace | RunKind::ProductionRefusals => &[],
    }
}

pub(crate) fn push_archive_source_args(args: &mut Vec<OsString>, source: ArchiveSource<'_>) {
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
pub(crate) fn run_command(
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

fn nextest_ci_profile(kind: RunKind) -> &'static str {
    match kind {
        RunKind::FaultInjection => "ci-fault",
        _ => "ci",
    }
}

const FAULT_LANE_DEFAULT_WORKERS: &str = "2";

fn has_positive_worker_override(raw: Option<&OsStr>) -> bool {
    raw.and_then(|value| value.to_str())
        .and_then(|text| text.trim().parse::<usize>().ok())
        .is_some_and(|count| count > 0)
}

pub(crate) fn lane_run_env_with_override(
    kind: RunKind,
    ci_profile: bool,
    caller_override: Option<&OsStr>,
) -> &'static [(&'static str, &'static str)] {
    if ci_profile
        && kind == RunKind::FaultInjection
        && !has_positive_worker_override(caller_override)
    {
        &[("ORD_TEST_WORKERS", FAULT_LANE_DEFAULT_WORKERS)]
    } else {
        &[]
    }
}

pub(crate) fn lane_run_env(
    kind: RunKind,
    ci_profile: bool,
) -> &'static [(&'static str, &'static str)] {
    lane_run_env_with_override(
        kind,
        ci_profile,
        std::env::var_os("ORD_TEST_WORKERS").as_deref(),
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_command_with_options(
    kind: RunKind,
    scope: PackageScope,
    features: FeatureSelection,
    selector: &str,
    cargo_args: &[String],
    ci_profile: bool,
    archive: Option<ArchiveSource<'_>>,
    partition: Option<PartitionSpec>,
) -> Vec<OsString> {
    run_command_with_config_override(
        kind, scope, features, selector, cargo_args, ci_profile, archive, partition, None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_command_with_config_override(
    kind: RunKind,
    scope: PackageScope,
    features: FeatureSelection,
    selector: &str,
    cargo_args: &[String],
    ci_profile: bool,
    archive: Option<ArchiveSource<'_>>,
    partition: Option<PartitionSpec>,
    config_override: Option<(&Path, &str)>,
) -> Vec<OsString> {
    let mut args = os_args(&["nextest", "run"]);
    if let Some(source) = archive {
        if let Some((config_path, profile_name)) = config_override {
            args.push(OsString::from("--config-file"));
            args.push(config_path.as_os_str().to_os_string());
            args.extend(os_args(&["--profile", profile_name]));
        } else if ci_profile {
            args.extend(os_args(&["--profile", nextest_ci_profile(kind)]));
        }
        push_archive_source_args(&mut args, source);
    } else {
        args.push(OsString::from("--locked"));
        if let Some((config_path, profile_name)) = config_override {
            args.push(OsString::from("--config-file"));
            args.push(config_path.as_os_str().to_os_string());
            args.extend(os_args(&["--profile", profile_name]));
        } else if ci_profile {
            args.extend(os_args(&["--profile", nextest_ci_profile(kind)]));
        }
        args.extend(package_args(scope).into_iter().map(OsString::from));
        args.extend(feature_args(features).into_iter().map(OsString::from));
        args.extend(os_args(target_args(kind)));
        args.extend(cargo_args.iter().map(OsString::from));
    }
    if config_override.is_none()
        && let Some(spec) = partition
    {
        args.push(OsString::from("--partition"));
        args.push(OsString::from(spec.as_arg()));
    }
    args.extend(os_args(&["--run-ignored", "default"]));
    if config_override.is_none() {
        args.extend(os_args(&["-E", selector]));
    }
    args.extend(os_args(&[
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
