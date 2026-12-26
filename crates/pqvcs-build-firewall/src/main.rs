//! Executable workspace build firewall.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[cfg(feature = "provenance")]
use pqvcs_build_firewall::attest_locked_graph;
use pqvcs_build_firewall::{
    check_workspace, check_workspace_with_metadata_path, compare_builds, regular_file, BuildRecord,
    Violation,
};

fn print_usage(program: &str) {
    eprintln!("usage: {program} [--sources <dir>] [--metadata-path <file>] [workspace-root]");
}

fn compare_builds_command(args: &[String]) -> ExitCode {
    let mut checksums_out: Option<PathBuf> = None;
    let mut paths: Vec<&String> = Vec::new();
    let mut index = 0_usize;
    while let Some(arg) = args.get(index) {
        match arg.as_str() {
            "--checksums-out" => {
                index = index.saturating_add(1);
                let Some(path) = args.get(index) else {
                    eprintln!("error: --checksums-out requires a file path");
                    return ExitCode::from(2);
                };
                if checksums_out.is_some() {
                    eprintln!("error: --checksums-out may be given at most once");
                    return ExitCode::from(2);
                }
                checksums_out = Some(PathBuf::from(path));
            }
            _ if arg.starts_with('-') => {
                eprintln!("error: unknown option {arg}");
                return ExitCode::from(2);
            }
            _ => paths.push(arg),
        }
        index = index.saturating_add(1);
    }
    let [left, right] = paths.as_slice() else {
        eprintln!(
            "usage: pqvcs-build-firewall compare-builds [--checksums-out <path>] <record-a> <record-b>"
        );
        return ExitCode::from(2);
    };
    let load = |path: &String| {
        regular_file::read_to_string_bounded(Path::new(path), regular_file::MAX_BUILD_RECORD_BYTES)
            .map_err(|error| format!("{path}: {error}"))
            .and_then(|text| BuildRecord::parse(&text).map_err(|error| format!("{path}: {error}")))
    };
    let (left, right) = match (load(left), load(right)) {
        (Ok(left), Ok(right)) => (left, right),
        (Err(error), _) | (_, Err(error)) => {
            eprintln!("reproducibility: REFUSED ({error})");
            return ExitCode::FAILURE;
        }
    };
    match compare_builds(&left, &right) {
        Ok(release) => {
            if let Some(path) = checksums_out {
                if let Some(parent) = path
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    && let Err(error) = fs::create_dir_all(parent)
                {
                    eprintln!(
                        "reproducibility: ERROR (failed to create directory {}: {error})",
                        parent.display()
                    );
                    return ExitCode::FAILURE;
                }
                if let Err(error) = fs::write(&path, release.to_sha256sums()) {
                    eprintln!(
                        "reproducibility: ERROR (failed to write checksums to {}: {error})",
                        path.display()
                    );
                    return ExitCode::FAILURE;
                }
            }
            println!(
                "reproducibility: PASS ({} artifacts identical)",
                release.artifacts.len()
            );
            ExitCode::SUCCESS
        }
        Err(refusal) => {
            eprintln!("reproducibility: REFUSED ({}: {refusal})", refusal.code());
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let all: Vec<String> = env::args().skip(1).collect();
    if all.first().map(String::as_str) == Some("compare-builds") {
        return compare_builds_command(all.get(1..).unwrap_or(&[]));
    }
    let mut workspace_root = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut workspace_root_given = false;
    let mut sources = None;
    let mut metadata_path: Option<PathBuf> = None;
    let args: Vec<String> = env::args().skip(1).collect();
    let mut index = 0_usize;
    while let Some(arg) = args.get(index) {
        match arg.as_str() {
            "--help" | "-h" => {
                let program = env::args()
                    .next()
                    .unwrap_or_else(|| "pqvcs-build-firewall".to_owned());
                print_usage(&program);
                return ExitCode::SUCCESS;
            }
            "--sources" => {
                index = index.saturating_add(1);
                let Some(path) = args.get(index) else {
                    eprintln!("error: --sources requires a directory");
                    return ExitCode::from(2);
                };
                if sources.is_some() {
                    eprintln!("error: --sources may be given at most once");
                    return ExitCode::from(2);
                }
                sources = Some(PathBuf::from(path));
            }
            "--metadata-path" => {
                index = index.saturating_add(1);
                let Some(path) = args.get(index) else {
                    eprintln!("error: --metadata-path requires a file path");
                    return ExitCode::from(2);
                };
                if metadata_path.is_some() {
                    eprintln!("error: --metadata-path may be given at most once");
                    return ExitCode::from(2);
                }
                metadata_path = Some(PathBuf::from(path));
            }
            _ if arg.starts_with('-') => {
                eprintln!("error: unknown option {arg}");
                return ExitCode::from(2);
            }
            _ if workspace_root_given => {
                eprintln!("error: expected at most one workspace root");
                return ExitCode::from(2);
            }
            _ => {
                workspace_root = PathBuf::from(arg);
                workspace_root_given = true;
            }
        }
        index = index.saturating_add(1);
    }

    #[cfg(not(feature = "provenance"))]
    if sources.is_some() {
        eprintln!(
            "error: --sources requires the `provenance` feature; rebuild pqvcs-build-firewall with `--features provenance`"
        );
        return ExitCode::FAILURE;
    }

    let check_result = match metadata_path.as_deref() {
        Some(path) => check_workspace_with_metadata_path(&workspace_root, path),
        None => check_workspace(&workspace_root),
    };
    match check_result {
        Ok(report) if report.violations.is_empty() => {
            let qualification = report.qualification.as_ref();
            println!(
                "build firewall: PASS ({} workspace crates, {} resolved packages; locked graph: {} registry + {} workspace packages, reproducibility {})",
                report.workspace_crates,
                report.resolved_packages,
                qualification.map_or(0, |report| report.registry_packages),
                qualification.map_or(0, |report| report.workspace_packages),
                qualification.map_or_else(
                    || "unknown".to_owned(),
                    |report| report.reproducibility.to_string(),
                ),
            );
            #[cfg(feature = "provenance")]
            if let Some(sources) = sources {
                let Some(qualification) = qualification else {
                    eprintln!("provenance: FAIL (locked-graph qualification evidence is absent)");
                    return ExitCode::FAILURE;
                };
                match attest_locked_graph(&workspace_root, &sources, &qualification.permit()) {
                    Ok(attestation) => println!(
                        "provenance: PASS ({} packages, closure {})",
                        attestation.packages().len(),
                        attestation.closure_digest_hex()
                    ),
                    Err(refusal) => {
                        eprintln!("provenance: FAIL ({}: {refusal})", refusal.code());
                        return ExitCode::FAILURE;
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Ok(report) => {
            eprintln!(
                "build firewall: FAIL ({} violation{} across {} workspace crates)",
                report.violations.len(),
                if report.violations.len() == 1 {
                    ""
                } else {
                    "s"
                },
                report.workspace_crates
            );
            for violation in report.violations {
                let code = violation.code();
                eprintln!("{code}: {violation}");
                if matches!(violation, Violation::MissingBoundaryCrate { .. }) {
                    eprintln!("hint: required trust-boundary crates must remain workspace members");
                }
            }
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("build firewall: ERROR: {error}");
            ExitCode::FAILURE
        }
    }
}
