//! AT-C20 public-input proofs for the task 1.1 release dependency boundary.
//!
//! These tests build cargo-metadata-shaped input independently of the
//! firewall's unit-test fixtures, including one positive trusted graph and
//! intended mutants with exact typed violations.

use pqvcs_build_firewall::{analyze_workspace_inputs, BoundaryRule, Violation};

const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";

#[derive(Clone, Copy)]
enum EdgeKind {
    Normal,
    Build,
    Dev,
}

impl EdgeKind {
    fn json(self) -> &'static str {
        match self {
            Self::Normal => "null",
            Self::Build => "\"build\"",
            Self::Dev => "\"dev\"",
        }
    }
}

#[derive(Clone)]
struct ManifestDep {
    package: &'static str,
    rename: Option<&'static str>,
    features: Vec<&'static str>,
    optional: bool,
    uses_default_features: bool,
    registry: bool,
}

impl ManifestDep {
    fn workspace(package: &'static str) -> Self {
        Self {
            package,
            rename: None,
            features: Vec::new(),
            optional: false,
            uses_default_features: true,
            registry: false,
        }
    }
}

#[derive(Clone)]
struct NodeDep {
    package: &'static str,
    target_workspace: bool,
    kind: EdgeKind,
    edge_name: Option<&'static str>,
}

#[derive(Clone)]
struct PackageSpec {
    name: &'static str,
    version: &'static str,
    workspace: bool,
    features: Vec<(&'static str, Vec<&'static str>)>,
    manifest_deps: Vec<ManifestDep>,
    node_deps: Vec<NodeDep>,
}

impl PackageSpec {
    fn workspace(name: &'static str) -> Self {
        Self {
            name,
            version: "0.1.0",
            workspace: true,
            features: Vec::new(),
            manifest_deps: Vec::new(),
            node_deps: Vec::new(),
        }
    }

    fn registry(name: &'static str, version: &'static str) -> Self {
        Self {
            name,
            version,
            workspace: false,
            features: Vec::new(),
            manifest_deps: Vec::new(),
            node_deps: Vec::new(),
        }
    }
}

fn package_id(package: &PackageSpec) -> String {
    if package.workspace {
        format!(
            "path+file:///workspace/crates/{}#{}",
            package.name, package.version
        )
    } else {
        format!("{REGISTRY}#{}@{}", package.name, package.version)
    }
}

fn string_array(values: &[&str]) -> String {
    let inner = values
        .iter()
        .map(|value| format!("\"{value}\""))
        .collect::<Vec<_>>()
        .join(",");
    format!("[{inner}]")
}

fn feature_map(features: &[(&str, Vec<&str>)]) -> String {
    let inner = features
        .iter()
        .map(|(feature, enables)| format!("\"{feature}\":{}", string_array(enables)))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{{inner}}}")
}

fn manifest_dep_json(dep: &ManifestDep) -> String {
    let rename = dep
        .rename
        .map(|rename| format!("\"{rename}\""))
        .unwrap_or_else(|| "null".to_owned());
    let source = if dep.registry {
        format!("\"{REGISTRY}\"")
    } else {
        "null".to_owned()
    };
    let req = if dep.registry { "=1.0.0" } else { "*" };
    format!(
        "{{\"name\":\"{}\",\"source\":{},\"req\":\"{}\",\"kind\":null,\"rename\":{},\"optional\":{},\"uses_default_features\":{},\"features\":{}}}",
        dep.package,
        source,
        req,
        rename,
        dep.optional,
        dep.uses_default_features,
        string_array(&dep.features),
    )
}

fn package_json(package: &PackageSpec) -> String {
    let source = if package.workspace {
        "null".to_owned()
    } else {
        format!("\"{REGISTRY}\"")
    };
    let dependencies = package
        .manifest_deps
        .iter()
        .map(manifest_dep_json)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"name\":\"{}\",\"version\":\"{}\",\"id\":\"{}\",\"license\":\"Apache-2.0\",\"source\":{},\"dependencies\":[{}],\"features\":{},\"manifest_path\":\"/workspace/crates/{}/Cargo.toml\"}}",
        package.name,
        package.version,
        package_id(package),
        source,
        dependencies,
        feature_map(&package.features),
        package.name,
    )
}

fn target_index(packages: &[PackageSpec], name: &str, workspace: bool) -> usize {
    packages
        .iter()
        .position(|package| package.name == name && package.workspace == workspace)
        .unwrap_or_else(|| panic!("missing test package {name} workspace={workspace}"))
}

fn node_json(package: &PackageSpec, packages: &[PackageSpec]) -> String {
    let deps = package
        .node_deps
        .iter()
        .map(|dep| {
            let target = &packages[target_index(packages, dep.package, dep.target_workspace)];
            let edge_name = dep
                .edge_name
                .map(str::to_owned)
                .unwrap_or_else(|| target.name.replace('-', "_"));
            format!(
                "{{\"name\":\"{}\",\"pkg\":\"{}\",\"dep_kinds\":[{{\"kind\":{}}}]}}",
                edge_name,
                package_id(target),
                dep.kind.json(),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"id\":\"{}\",\"deps\":[{}],\"features\":[]}}",
        package_id(package),
        deps,
    )
}

fn metadata_json(packages: &[PackageSpec]) -> String {
    let package_json = packages
        .iter()
        .map(package_json)
        .collect::<Vec<_>>()
        .join(",");
    let workspace_members = packages
        .iter()
        .filter(|package| package.workspace)
        .map(|package| format!("\"{}\"", package_id(package)))
        .collect::<Vec<_>>()
        .join(",");
    let nodes = packages
        .iter()
        .map(|package| node_json(package, packages))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"packages\":[{package_json}],\"workspace_members\":[{workspace_members}],\"resolve\":{{\"nodes\":[{nodes}]}}}}"
    )
}

fn base_packages() -> Vec<PackageSpec> {
    vec![
        PackageSpec::workspace("pqvcs-kernel-primitives"),
        PackageSpec::workspace("pqvcs-kernel"),
        PackageSpec::workspace("pqvcs-keystore"),
        PackageSpec::workspace("pqvcs-sign"),
        PackageSpec::registry("aws-lc-rs", "1.19.0"),
        PackageSpec::registry("aws-lc-sys", "0.47.0"),
    ]
}

fn unique_target_workspace(packages: &[PackageSpec], name: &str) -> bool {
    let mut matches = packages
        .iter()
        .filter(|package| package.name == name)
        .map(|package| package.workspace);
    let Some(workspace) = matches.next() else {
        panic!("missing test package {name}");
    };
    if matches.next().is_some() {
        panic!("ambiguous test package {name}");
    }
    workspace
}

fn add_edge_target_as(
    packages: &mut [PackageSpec],
    from: &str,
    to: &'static str,
    target_workspace: bool,
    kind: EdgeKind,
    edge_name: Option<&'static str>,
) {
    let from = packages
        .iter_mut()
        .find(|package| package.name == from)
        .unwrap_or_else(|| panic!("missing test package {from}"));
    from.node_deps.push(NodeDep {
        package: to,
        target_workspace,
        kind,
        edge_name,
    });
}

fn add_edge_target(
    packages: &mut [PackageSpec],
    from: &str,
    to: &'static str,
    target_workspace: bool,
    kind: EdgeKind,
) {
    add_edge_target_as(packages, from, to, target_workspace, kind, None);
}

fn add_edge(packages: &mut [PackageSpec], from: &str, to: &'static str, kind: EdgeKind) {
    let target_workspace = unique_target_workspace(packages, to);
    add_edge_target(packages, from, to, target_workspace, kind);
}

fn analyze(packages: &[PackageSpec]) -> Vec<Violation> {
    let metadata = metadata_json(packages);
    analyze_workspace_inputs("[workspace]\n", &metadata, &[])
        .unwrap_or_else(|error| panic!("metadata input rejected: {error}"))
        .violations
}

fn forbidden_layering(dependent: &str, dependency: &str) -> Violation {
    Violation::ForbiddenDependency {
        rule: BoundaryRule::TrustCrate,
        dependent: dependent.to_owned(),
        dependency: dependency.to_owned(),
        category: "workspace layering",
    }
}

#[test]
fn at_c20_public_input_accepts_exact_kernel_keystore_onramp_layering() {
    let mut packages = base_packages();
    add_edge(
        &mut packages,
        "pqvcs-sign",
        "pqvcs-keystore",
        EdgeKind::Normal,
    );
    add_edge(
        &mut packages,
        "pqvcs-keystore",
        "pqvcs-kernel-primitives",
        EdgeKind::Normal,
    );
    add_edge(
        &mut packages,
        "pqvcs-kernel",
        "pqvcs-kernel-primitives",
        EdgeKind::Normal,
    );
    assert_eq!(analyze(&packages), Vec::new());
}

#[test]
fn at_c20_public_input_reversed_layering_mutant_has_exact_type() {
    let mut packages = base_packages();
    add_edge(
        &mut packages,
        "pqvcs-kernel",
        "pqvcs-sign",
        EdgeKind::Normal,
    );
    assert_eq!(
        analyze(&packages),
        vec![forbidden_layering("pqvcs-kernel", "pqvcs-sign")]
    );
}

#[test]
fn at_c20_public_input_same_named_registry_cannot_hide_workspace_layering() {
    let mut packages = base_packages();
    packages.push(PackageSpec::workspace("pqvcs-helper"));
    packages.push(PackageSpec::registry("pqvcs-helper", "1.0.0"));
    add_edge_target(
        &mut packages,
        "pqvcs-kernel",
        "pqvcs-helper",
        true,
        EdgeKind::Normal,
    );
    add_edge_target(
        &mut packages,
        "pqvcs-kernel",
        "pqvcs-helper",
        false,
        EdgeKind::Normal,
    );
    assert_eq!(
        analyze(&packages),
        vec![forbidden_layering("pqvcs-kernel", "pqvcs-helper")]
    );
}

#[test]
fn at_c20_public_input_dev_edge_is_not_release_layering_evidence() {
    let mut packages = base_packages();
    add_edge(&mut packages, "pqvcs-kernel", "pqvcs-sign", EdgeKind::Dev);
    assert_eq!(analyze(&packages), Vec::new());
}

#[test]
fn at_c20_public_input_build_edge_is_release_layering_evidence() {
    let mut packages = base_packages();
    add_edge(&mut packages, "pqvcs-kernel", "pqvcs-sign", EdgeKind::Build);
    assert_eq!(
        analyze(&packages),
        vec![forbidden_layering("pqvcs-kernel", "pqvcs-sign")]
    );
}

#[test]
fn at_c20_public_input_secondary_crypto_mutant_has_exact_type() {
    let mut packages = base_packages();
    packages.push(PackageSpec::registry("aes", "0.8.0"));
    add_edge(&mut packages, "pqvcs-kernel", "aes", EdgeKind::Normal);
    assert_eq!(
        analyze(&packages),
        vec![Violation::SecondaryCrypto {
            dependent: "pqvcs-kernel".to_owned(),
            dependency: "aes".to_owned(),
        }]
    );
}

#[test]
fn at_c20_public_input_indirect_secondary_crypto_mutant_has_exact_type() {
    let mut packages = base_packages();
    packages.push(PackageSpec::registry("encoding-helper", "1.0.0"));
    packages.push(PackageSpec::registry("aes", "0.8.0"));
    add_edge(
        &mut packages,
        "pqvcs-kernel",
        "encoding-helper",
        EdgeKind::Normal,
    );
    add_edge(&mut packages, "encoding-helper", "aes", EdgeKind::Normal);
    assert_eq!(
        analyze(&packages),
        vec![Violation::SecondaryCrypto {
            dependent: "pqvcs-kernel".to_owned(),
            dependency: "aes".to_owned(),
        }]
    );
}

fn enable_kernel_test_signer(packages: &mut [PackageSpec]) {
    let kernel = packages
        .iter_mut()
        .find(|package| package.name == "pqvcs-kernel-primitives")
        .unwrap_or_else(|| panic!("missing kernel primitives"));
    kernel.features = vec![("interop", vec!["test-utils"]), ("test-utils", Vec::new())];
}

#[test]
fn at_c20_public_input_transitive_test_signer_feature_is_refused() {
    let mut packages = base_packages();
    enable_kernel_test_signer(&mut packages);
    let sign = packages
        .iter_mut()
        .find(|package| package.name == "pqvcs-sign")
        .unwrap_or_else(|| panic!("missing sign"));
    let mut dependency = ManifestDep::workspace("pqvcs-kernel-primitives");
    dependency.features = vec!["interop"];
    dependency.uses_default_features = false;
    sign.manifest_deps.push(dependency);
    add_edge(
        &mut packages,
        "pqvcs-sign",
        "pqvcs-kernel-primitives",
        EdgeKind::Normal,
    );
    assert_eq!(
        analyze(&packages),
        vec![Violation::TestDoubleFeatureInRelease {
            package: "pqvcs-sign".to_owned(),
            feature: "test-utils".to_owned(),
            evidence: "normal/build dependency pqvcs-kernel-primitives".to_owned(),
        }]
    );
}

fn renamed_optional_kernel_with_features(
    packages: &mut [PackageSpec],
    default: Vec<&'static str>,
    dependency_features: Vec<&'static str>,
) {
    enable_kernel_test_signer(packages);
    let sign = packages
        .iter_mut()
        .find(|package| package.name == "pqvcs-sign")
        .unwrap_or_else(|| panic!("missing sign"));
    let mut dependency = ManifestDep::workspace("pqvcs-kernel-primitives");
    dependency.rename = Some("kernel-alias");
    dependency.optional = true;
    dependency.uses_default_features = false;
    dependency.features = dependency_features;
    sign.manifest_deps.push(dependency);
    let needs_implicit_feature = default.iter().all(|item| *item != "dep:kernel-alias");
    sign.features = vec![("default", default)];
    if needs_implicit_feature {
        sign.features
            .push(("kernel-alias", vec!["dep:kernel-alias"]));
    }
    add_edge_target_as(
        packages,
        "pqvcs-sign",
        "pqvcs-kernel-primitives",
        true,
        EdgeKind::Normal,
        Some("kernel_alias"),
    );
}

fn renamed_optional_kernel(packages: &mut [PackageSpec], default: Vec<&'static str>) {
    renamed_optional_kernel_with_features(packages, default, Vec::new());
}

#[test]
fn at_c20_public_input_inactive_optional_weak_feature_is_not_release_evidence() {
    let mut packages = base_packages();
    renamed_optional_kernel(&mut packages, vec!["kernel-alias?/interop"]);
    assert_eq!(analyze(&packages), Vec::new());
}

#[test]
fn at_c20_public_input_inactive_optional_manifest_feature_is_not_release_evidence() {
    let mut packages = base_packages();
    renamed_optional_kernel_with_features(&mut packages, Vec::new(), vec!["interop"]);
    assert_eq!(analyze(&packages), Vec::new());
}

#[test]
fn at_c20_public_input_strong_feature_activates_optional_test_signer_path() {
    let mut packages = base_packages();
    renamed_optional_kernel(&mut packages, vec!["kernel-alias/interop"]);
    assert_eq!(
        analyze(&packages),
        vec![Violation::TestDoubleFeatureInRelease {
            package: "pqvcs-sign".to_owned(),
            feature: "test-utils".to_owned(),
            evidence: "default feature closure".to_owned(),
        }]
    );
}

#[test]
fn at_c20_public_input_enabled_optional_weak_test_signer_feature_is_refused() {
    let mut packages = base_packages();
    renamed_optional_kernel(
        &mut packages,
        vec!["dep:kernel-alias", "kernel-alias?/interop"],
    );
    assert_eq!(
        analyze(&packages),
        vec![Violation::TestDoubleFeatureInRelease {
            package: "pqvcs-sign".to_owned(),
            feature: "test-utils".to_owned(),
            evidence: "default feature closure".to_owned(),
        }]
    );
}

#[test]
fn at_c20_public_input_active_dependency_default_closure_is_refused() {
    let mut packages = base_packages();
    packages.push(PackageSpec::workspace("pqvcs-cli"));
    packages.push(PackageSpec::workspace("pqvcs-helper"));
    let helper_index = target_index(&packages, "pqvcs-helper", true);
    packages[helper_index].features = vec![
        ("default", vec!["interop"]),
        ("interop", vec!["test-utils"]),
        ("test-utils", Vec::new()),
    ];
    let cli_index = target_index(&packages, "pqvcs-cli", true);
    let mut dependency = ManifestDep::workspace("pqvcs-helper");
    dependency.optional = true;
    packages[cli_index].manifest_deps.push(dependency);
    packages[cli_index].features = vec![("default", vec!["dep:pqvcs-helper"])];
    add_edge_target(
        &mut packages,
        "pqvcs-cli",
        "pqvcs-helper",
        true,
        EdgeKind::Normal,
    );
    assert_eq!(
        analyze(&packages),
        vec![Violation::TestDoubleFeatureInRelease {
            package: "pqvcs-cli".to_owned(),
            feature: "test-utils".to_owned(),
            evidence: "default feature closure".to_owned(),
        }]
    );
}

#[test]
fn at_c20_public_input_disabled_dependency_defaults_do_not_release_test_signer() {
    let mut packages = base_packages();
    packages.push(PackageSpec::workspace("pqvcs-cli"));
    packages.push(PackageSpec::workspace("pqvcs-helper"));
    let helper_index = target_index(&packages, "pqvcs-helper", true);
    packages[helper_index].features = vec![
        ("default", vec!["interop"]),
        ("interop", vec!["test-utils"]),
        ("test-utils", Vec::new()),
    ];
    let cli_index = target_index(&packages, "pqvcs-cli", true);
    let mut dependency = ManifestDep::workspace("pqvcs-helper");
    dependency.optional = true;
    dependency.uses_default_features = false;
    packages[cli_index].manifest_deps.push(dependency);
    packages[cli_index].features = vec![("default", vec!["dep:pqvcs-helper"])];
    add_edge_target(
        &mut packages,
        "pqvcs-cli",
        "pqvcs-helper",
        true,
        EdgeKind::Normal,
    );
    assert_eq!(analyze(&packages), Vec::new());
}

#[test]
fn at_c20_public_input_same_named_registry_features_do_not_follow_workspace_member() {
    let mut packages = base_packages();
    packages.push(PackageSpec::workspace("pqvcs-cli"));
    packages.push(PackageSpec::workspace("shared-helper"));
    packages.push(PackageSpec::registry("shared-helper", "1.0.0"));
    let workspace_index = target_index(&packages, "shared-helper", true);
    packages[workspace_index].features =
        vec![("interop", vec!["test-utils"]), ("test-utils", Vec::new())];
    let registry_index = target_index(&packages, "shared-helper", false);
    packages[registry_index].features = vec![("interop", Vec::new())];
    let cli_index = target_index(&packages, "pqvcs-cli", true);
    let mut dependency = ManifestDep::workspace("shared-helper");
    dependency.registry = true;
    dependency.features = vec!["interop"];
    dependency.uses_default_features = false;
    packages[cli_index].manifest_deps.push(dependency);
    add_edge_target(
        &mut packages,
        "pqvcs-cli",
        "shared-helper",
        false,
        EdgeKind::Normal,
    );
    assert_eq!(analyze(&packages), Vec::new());
}

#[test]
fn at_c20_public_input_collects_every_test_feature_in_one_default_closure() {
    let mut packages = base_packages();
    let kernel_index = target_index(&packages, "pqvcs-kernel", true);
    packages[kernel_index].features = vec![
        ("default", vec!["interop", "simulation"]),
        ("interop", vec!["test-utils"]),
        ("simulation", vec!["test-signer"]),
        ("test-signer", Vec::new()),
        ("test-utils", Vec::new()),
    ];
    assert_eq!(
        analyze(&packages),
        vec![
            Violation::TestDoubleFeatureInRelease {
                package: "pqvcs-kernel".to_owned(),
                feature: "test-signer".to_owned(),
                evidence: "default feature closure".to_owned(),
            },
            Violation::TestDoubleFeatureInRelease {
                package: "pqvcs-kernel".to_owned(),
                feature: "test-utils".to_owned(),
                evidence: "default feature closure".to_owned(),
            },
        ]
    );
}

#[test]
fn at_c20_public_input_registry_feature_walker_uses_resolved_package_identity() {
    let mut packages = base_packages();
    packages.push(PackageSpec::workspace("pqvcs-cli"));
    packages.push(PackageSpec::workspace("shared-helper"));
    packages.push(PackageSpec::registry("shared-helper", "1.0.0"));
    let workspace_index = target_index(&packages, "shared-helper", true);
    packages[workspace_index].features = vec![("interop", Vec::new())];
    let registry_index = target_index(&packages, "shared-helper", false);
    packages[registry_index].features =
        vec![("interop", vec!["test-utils"]), ("test-utils", Vec::new())];
    let cli_index = target_index(&packages, "pqvcs-cli", true);
    let mut dependency = ManifestDep::workspace("shared-helper");
    dependency.registry = true;
    dependency.features = vec!["interop"];
    dependency.uses_default_features = false;
    packages[cli_index].manifest_deps.push(dependency);
    add_edge_target(
        &mut packages,
        "pqvcs-cli",
        "shared-helper",
        false,
        EdgeKind::Normal,
    );
    let violations = analyze(&packages);
    assert!(
        violations.iter().any(|violation| matches!(
            violation,
            Violation::TestDoubleFeatureInRelease {
                package,
                feature,
                ..
            } if package == "pqvcs-cli" && feature == "test-utils"
        )),
        "resolved registry feature was not followed: {violations:?}"
    );
}
