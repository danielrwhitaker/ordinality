//! AT-C20 positive proof against the checked-in workspace.

use std::path::{Path, PathBuf};

use pqvcs_build_firewall::{
    check_workspace_offline, check_workspace_with_precomputed_graph, PrecomputedGraph,
    ReproducibilityStatus, PRECOMPUTED_GRAPH_ENV,
};

fn workspace_root() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .ancestors()
        .nth(2)
        .unwrap_or_else(|| panic!("{} has no workspace ancestor", manifest.display()))
        .to_owned()
}

#[test]
fn at_c20_real_workspace_passes_every_firewall_rule_offline() {
    let root = workspace_root();
    let before = std::fs::read_to_string(root.join("Cargo.lock"))
        .unwrap_or_else(|e| panic!("read Cargo.lock before: {e}"));
    let report =
        check_workspace_offline(&root).unwrap_or_else(|e| panic!("firewall input error: {e}"));
    assert!(
        report.violations.is_empty(),
        "workspace firewall violations: {:#?}",
        report.violations
    );
    assert!(report.workspace_crates >= 5);
    assert!(report.resolved_packages >= report.workspace_crates);
    let qualification = report
        .qualification
        .as_ref()
        .unwrap_or_else(|| panic!("workspace check did not record qualification"));
    assert_eq!(
        qualification.reproducibility,
        ReproducibilityStatus::NotClaimed
    );
    assert!(qualification.registry_packages > 0);
    assert_eq!(qualification.workspace_packages, report.workspace_crates);
    assert_eq!(
        qualification.locked_packages,
        qualification.resolved_packages
    );
    assert_eq!(
        qualification.registry_packages + qualification.workspace_packages,
        qualification.resolved_packages
    );
    assert!(qualification.qualified_feature_activations > 0);
    let permit = qualification.run_with_permit(|permit| permit);
    assert_eq!(permit, qualification.permit());
    let after = std::fs::read_to_string(root.join("Cargo.lock"))
        .unwrap_or_else(|e| panic!("read Cargo.lock after: {e}"));
    assert_eq!(before, after, "firewall must not modify Cargo.lock");
}

fn resolved_features(
    root: &Path,
    precomputed: Option<&PrecomputedGraph>,
    scope_name: &str,
    scope_args: &[&str],
    package: &str,
) -> Vec<String> {
    if let Some(bundle) = precomputed {
        return bundle
            .tree_features(scope_name, package)
            .unwrap_or_else(|e| panic!("precomputed tree features error for {package}: {e}"));
    }
    let output = std::process::Command::new("cargo")
        .arg("tree")
        .arg("--locked")
        .arg("--offline")
        .args(scope_args)
        .args(["-i", package, "-e", "features", "--depth", "0", "-f", "{f}"])
        .current_dir(root)
        .output()
        .unwrap_or_else(|e| panic!("failed to run cargo tree for {package}: {e}"));
    assert!(
        output.status.success(),
        "cargo tree failed for {package} ({scope_args:?}): {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout)
        .unwrap_or_else(|e| panic!("cargo tree stdout not UTF-8 for {package}: {e}"));
    let mut lines: Vec<String> = stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    lines.sort();
    lines.dedup();
    lines
}

#[test]
fn workspace_and_interim_subset_resolve_identical_features_for_syn_rand_and_wire() {
    let root = workspace_root();
    let precomputed = std::env::var_os(PRECOMPUTED_GRAPH_ENV).map(|path| {
        PrecomputedGraph::load_for_workspace(Path::new(&path), &root)
            .unwrap_or_else(|e| panic!("precomputed graph verification failed: {e}"))
    });
    let workspace_args = ["--workspace"];
    let interim_args = [
        "-p",
        "pqvcs-kernel-primitives",
        "-p",
        "pqvcs-kernel",
        "-p",
        "pqvcs-sign",
        "-p",
        "pqvcs-cli-core",
        "-p",
        "pqvcs-cli-runtime",
        "-p",
        "pqvcs-cli-hosted",
        "-p",
        "pqvcs-cli-wc",
        "-p",
        "pqvcs-cli-git",
        "-p",
        "pqvcs-cli-engine",
        "-p",
        "pqvcs-cli-proof",
        "-p",
        "pqvcs-cli-rehearse",
        "-p",
        "pqvcs-cli-agent",
        "-p",
        "pqvcs-cli-inspect",
        "-p",
        "pqvcs-cli-mutate",
        "-p",
        "pqvcs-cli",
        "-p",
        "pqvcs-keystore",
        "--no-default-features",
    ];

    for package in [
        "syn@3.0.10",
        "rand@0.10.4",
        "pqvcs-wire",
        "pqvcs-wire-proofs",
        "rustix@1.1.6",
    ] {
        let workspace_features = resolved_features(
            &root,
            precomputed.as_ref(),
            "workspace",
            &workspace_args,
            package,
        );
        let interim_features = resolved_features(
            &root,
            precomputed.as_ref(),
            "interim",
            &interim_args,
            package,
        );
        assert_eq!(
            workspace_features, interim_features,
            "feature drift detected for {package}: workspace={workspace_features:?}, interim={interim_features:?}"
        );
    }

    let workspace_syn = resolved_features(
        &root,
        precomputed.as_ref(),
        "workspace",
        &workspace_args,
        "syn@3.0.10",
    );
    assert_eq!(
        workspace_syn,
        vec!["clone-impls,default,derive,full,parsing,printing,proc-macro,visit-mut"],
        "unexpected workspace syn@3.0.10 feature set: {workspace_syn:?}"
    );
    for (scope_name, scope_args) in [
        ("pqvcs-kernel", &["-p", "pqvcs-kernel"][..]),
        ("pqvcs-cli", &["-p", "pqvcs-cli"][..]),
        ("pqvcs-cli-no-dev", &["-p", "pqvcs-cli", "-e", "no-dev"][..]),
    ] {
        let scope_syn = resolved_features(
            &root,
            precomputed.as_ref(),
            scope_name,
            scope_args,
            "syn@3.0.10",
        );
        assert_eq!(
            workspace_syn, scope_syn,
            "syn@3.0.10 feature drift in {scope_name}: workspace={workspace_syn:?}, {scope_name}={scope_syn:?}"
        );
    }

    let workspace_rustix = resolved_features(
        &root,
        precomputed.as_ref(),
        "workspace",
        &workspace_args,
        "rustix@1.1.6",
    );
    #[cfg(unix)]
    assert_eq!(
        workspace_rustix,
        vec!["alloc,fs,process,std"],
        "unexpected workspace rustix@1.1.6 feature set on Unix: {workspace_rustix:?}"
    );
    for (scope_name, scope_args) in [
        ("pqvcs-kernel", &["-p", "pqvcs-kernel"][..]),
        ("pqvcs-hosted-service", &["-p", "pqvcs-hosted-service"][..]),
        ("pqvcs-cli", &["-p", "pqvcs-cli"][..]),
        ("pqvcs-cli-no-dev", &["-p", "pqvcs-cli", "-e", "no-dev"][..]),
    ] {
        let scope_rustix = resolved_features(
            &root,
            precomputed.as_ref(),
            scope_name,
            scope_args,
            "rustix@1.1.6",
        );
        assert_eq!(
            workspace_rustix, scope_rustix,
            "rustix@1.1.6 feature drift in {scope_name}: workspace={workspace_rustix:?}, {scope_name}={scope_rustix:?}"
        );
    }

    let workspace_libc = resolved_features(
        &root,
        precomputed.as_ref(),
        "workspace-no-build",
        &["--workspace", "-e", "no-build"],
        "libc@0.2.191",
    );
    #[cfg(unix)]
    assert_eq!(
        workspace_libc,
        vec!["default,std"],
        "unexpected workspace target libc@0.2.191 feature set on Unix: {workspace_libc:?}"
    );
    let interim_clippy_args = [
        "-p",
        "pqvcs-kernel",
        "-p",
        "pqvcs-sign",
        "-p",
        "pqvcs-keystore",
        "--no-default-features",
        "-e",
        "no-build",
    ];
    let interim_clippy_libc = resolved_features(
        &root,
        precomputed.as_ref(),
        "interim-clippy",
        &interim_clippy_args,
        "libc@0.2.191",
    );
    assert_eq!(
        workspace_libc, interim_clippy_libc,
        "target libc@0.2.191 feature drift in interim-clippy: workspace={workspace_libc:?}, interim-clippy={interim_clippy_libc:?}"
    );

    for wire_crate in ["pqvcs-wire", "pqvcs-wire-proofs"] {
        assert!(
            resolved_features(
                &root,
                precomputed.as_ref(),
                "workspace",
                &workspace_args,
                wire_crate
            )
            .is_empty(),
            "{wire_crate} must resolve with empty features in --workspace builds"
        );
        assert!(
            resolved_features(
                &root,
                precomputed.as_ref(),
                "interim",
                &interim_args,
                wire_crate
            )
            .is_empty(),
            "{wire_crate} must resolve with empty features in interim --no-default-features builds"
        );
    }
}

#[test]
fn precomputed_graph_fails_closed_on_mismatched_cargo_lock_digest() {
    let root = workspace_root();
    let unique = format!(
        "ord-firewall-bad-graph-{}-{:?}.json",
        std::process::id(),
        std::thread::current().id()
    )
    .replace(
        |c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '.',
        "_",
    );
    let bad_path = std::env::temp_dir().join(unique);
    let wrong_digest = "0".repeat(64);
    let payload = format!(
        r#"{{
  "schema_version": "1",
  "cargo_lock_sha256": "{wrong_digest}",
  "workspace_root": "/tmp/fake",
  "metadata_json": "{{}}",
  "tree_features": {{
    "workspace": {{"syn@3.0.10": [], "rand@0.10.4": [], "pqvcs-wire": []}},
    "interim": {{"syn@3.0.10": [], "rand@0.10.4": [], "pqvcs-wire": []}}
  }}
}}"#
    );
    std::fs::write(&bad_path, payload).unwrap_or_else(|e| panic!("write temp graph: {e}"));

    let load_err = PrecomputedGraph::load_for_workspace(&bad_path, &root).expect_err(
        "PrecomputedGraph::load_for_workspace must reject mismatched Cargo.lock digest",
    );
    assert!(
        load_err.to_string().contains("Cargo.lock SHA-256 mismatch"),
        "unexpected error: {load_err}"
    );

    let check_err = check_workspace_with_precomputed_graph(&root, &bad_path).expect_err(
        "check_workspace_with_precomputed_graph must reject mismatched Cargo.lock digest",
    );
    assert!(
        check_err
            .to_string()
            .contains("Cargo.lock SHA-256 mismatch"),
        "unexpected error: {check_err}"
    );

    let _ = std::fs::remove_file(&bad_path);

    let missing_err = check_workspace_with_precomputed_graph(&root, &bad_path)
        .expect_err("missing precomputed graph must fail closed");
    assert!(
        missing_err.to_string().contains("failed to read bundle"),
        "unexpected error: {missing_err}"
    );
}
