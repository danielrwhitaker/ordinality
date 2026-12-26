mod feature_graph;

use pqvcs_build_firewall::firewall::{
    analyze_metadata, canonical_or_original, dependency_key, is_test_double_feature, load_sources,
    release_dependency, resolved_dependency_package, workspace_packages, BoundaryRule,
    FeatureGraph, SourceFile, Violation, DEV_ONLY_SUPPORT_CRATES, TRUST_CRATES,
};
use pqvcs_build_firewall::metadata::{
    Metadata, NodeDep, Package, PackageDep, KIND_BUILD, KIND_NORMAL,
};
use pqvcs_build_firewall::metadata::{Node, KIND_DEV};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

fn package(id: String, name: &str, version: &str) -> Package {
    let registry = id.starts_with("registry+");
    Package {
        id,
        name: name.to_owned(),
        version: version.to_owned(),
        manifest_path: format!("/workspace/crates/{name}/Cargo.toml"),
        source: registry
            .then(|| "registry+https://github.com/rust-lang/crates.io-index".to_owned()),
        license: Some("Apache-2.0".to_owned()),
        dependencies: Vec::new(),
        features: BTreeMap::new(),
    }
}

fn workspace_package(name: &str) -> Package {
    package(
        format!("path+file:///workspace/crates/{name}#0.1.0"),
        name,
        "0.1.0",
    )
}

fn registry_package(name: &str, version: &str) -> Package {
    package(
        format!("registry+https://github.com/rust-lang/crates.io-index#{name}@{version}"),
        name,
        version,
    )
}

fn add_workspace(metadata: &mut Metadata, name: &str) -> String {
    let package = workspace_package(name);
    let id = package.id.clone();
    metadata.workspace_members.insert(id.clone());
    metadata.nodes.insert(
        id.clone(),
        Node {
            deps: Vec::new(),
            features: Vec::new(),
        },
    );
    metadata.packages.insert(id.clone(), package);
    id
}

fn add_registry(metadata: &mut Metadata, name: &str, version: &str) -> String {
    let package = registry_package(name, version);
    let id = package.id.clone();
    metadata.nodes.insert(
        id.clone(),
        Node {
            deps: Vec::new(),
            features: Vec::new(),
        },
    );
    metadata.packages.insert(id.clone(), package);
    id
}

fn fixture() -> Metadata {
    let mut metadata = Metadata {
        packages: BTreeMap::new(),
        workspace_members: BTreeSet::new(),
        nodes: BTreeMap::new(),
    };
    for name in TRUST_CRATES {
        add_workspace(&mut metadata, name);
    }
    for (name, version) in [("aws-lc-rs", "1.19.0"), ("aws-lc-sys", "0.47.0")] {
        add_registry(&mut metadata, name, version);
    }
    metadata
}

fn add_edge_named(metadata: &mut Metadata, from: &str, to: &str, kinds: u8, edge_name: &str) {
    let from_id = format!("path+file:///workspace/crates/{from}#0.1.0");
    if let Some(node) = metadata.nodes.get_mut(&from_id) {
        node.deps.push(NodeDep {
            name: edge_name.to_owned(),
            pkg: to.to_owned(),
            kinds,
        });
    }
}

fn add_edge(metadata: &mut Metadata, from: &str, to: &str, kinds: u8) {
    let edge_name = metadata
        .packages
        .get(to)
        .map(|package| package.name.replace('-', "_"))
        .unwrap_or_else(|| to.to_owned());
    add_edge_named(metadata, from, to, kinds, &edge_name);
}

fn workspace_dep(package: &str, features: &[&str]) -> PackageDep {
    PackageDep {
        package: package.to_owned(),
        rename: None,
        req: "*".to_owned(),
        source: None,
        kind: KIND_NORMAL,
        optional: false,
        uses_default_features: false,
        features: features
            .iter()
            .map(|feature| (*feature).to_owned())
            .collect(),
    }
}

fn workspace_id(name: &str) -> String {
    format!("path+file:///workspace/crates/{name}#0.1.0")
}

fn analyze(metadata: &Metadata, sources: &[SourceFile]) -> Vec<Violation> {
    analyze_metadata(
        "[workspace]\n[workspace.dependencies]\npqvcs-kernel = { path = \"crates/pqvcs-kernel\" }\n",
        metadata,
        sources,
    )
    .violations
}

fn forbidden(
    rule: BoundaryRule,
    dependent: &str,
    dependency: &str,
    category: &'static str,
) -> Violation {
    Violation::ForbiddenDependency {
        rule,
        dependent: dependent.to_owned(),
        dependency: dependency.to_owned(),
        category,
    }
}

fn assert_has(violations: &[Violation], expected: Violation) {
    assert!(
        violations.contains(&expected),
        "{expected:?} not in {violations:?}"
    );
}

fn core_source(text: &str) -> SourceFile {
    SourceFile {
        path: PathBuf::from("/workspace/crates/pqvcs-server-foundation/src/lib.rs"),
        text: text.to_owned(),
    }
}

#[test]
fn at_c20_mutant_forbidden_dependency_in_every_trust_crate_is_typed() {
    for (dependency, category) in [
        ("tokio", "networking/async runtime"),
        ("serde", "general serialization"),
        ("rusqlite", "database"),
    ] {
        for trust in TRUST_CRATES {
            let mut metadata = fixture();
            let id = add_registry(&mut metadata, dependency, "1.0.0");
            add_edge(&mut metadata, trust, &id, KIND_NORMAL);
            assert_has(
                &analyze(&metadata, &[]),
                forbidden(BoundaryRule::TrustCrate, trust, dependency, category),
            );
        }
    }
}

#[test]
fn at_c20_positive_trust_workspace_layering_is_exact() {
    let mut metadata = fixture();
    let kernel = workspace_id("pqvcs-kernel");
    let keystore = workspace_id("pqvcs-keystore");
    add_edge(&mut metadata, "pqvcs-sign", &keystore, KIND_NORMAL);
    add_edge(&mut metadata, "pqvcs-keystore", &kernel, KIND_NORMAL);
    let violations = analyze(&metadata, &[]);
    assert!(
        !violations.iter().any(|violation| matches!(
            violation,
            Violation::ForbiddenDependency {
                rule: BoundaryRule::TrustCrate,
                category: "workspace layering",
                ..
            }
        )),
        "allowed on-ramp -> keystore -> kernel layering was refused: {violations:?}"
    );
}

#[test]
fn at_c20_mutant_reversed_trust_workspace_layering_is_typed() {
    for (trust, dependency) in [
        ("pqvcs-kernel", "pqvcs-keystore"),
        ("pqvcs-kernel", "pqvcs-sign"),
        ("pqvcs-keystore", "pqvcs-sign"),
    ] {
        let mut metadata = fixture();
        let dependency_id = workspace_id(dependency);
        add_edge(&mut metadata, trust, &dependency_id, KIND_NORMAL);
        assert_has(
            &analyze(&metadata, &[]),
            forbidden(
                BoundaryRule::TrustCrate,
                trust,
                dependency,
                "workspace layering",
            ),
        );
    }
}

#[test]
fn at_c20_mutant_transitive_workspace_layering_is_typed() {
    let mut metadata = fixture();
    let helper = add_workspace(&mut metadata, "pqvcs-helper");
    let sign = workspace_id("pqvcs-sign");
    add_edge(&mut metadata, "pqvcs-kernel", &helper, KIND_NORMAL);
    add_edge(&mut metadata, "pqvcs-helper", &sign, KIND_NORMAL);
    let violations = analyze(&metadata, &[]);
    for dependency in ["pqvcs-helper", "pqvcs-sign"] {
        assert_has(
            &violations,
            forbidden(
                BoundaryRule::TrustCrate,
                "pqvcs-kernel",
                dependency,
                "workspace layering",
            ),
        );
    }
}

#[test]
fn at_c20_dev_only_workspace_layering_edge_is_not_release_evidence() {
    let mut metadata = fixture();
    let sign = workspace_id("pqvcs-sign");
    add_edge(&mut metadata, "pqvcs-kernel", &sign, KIND_DEV);
    let violations = analyze(&metadata, &[]);
    assert!(
        !violations.iter().any(|violation| matches!(
            violation,
            Violation::ForbiddenDependency {
                rule: BoundaryRule::TrustCrate,
                category: "workspace layering",
                ..
            }
        )),
        "dev-only edge must not count as release evidence: {violations:?}"
    );
}

#[test]
fn at_c20_mutant_secondary_crypto_is_typed() {
    for dependency in [
        "sha2",
        "pqcrypto-dilithium",
        "libcrux-ml-dsa",
        "aes",
        "sha1",
        "oqs",
        "hmac",
    ] {
        let mut metadata = fixture();
        let id = add_registry(&mut metadata, dependency, "1.0.0");
        add_edge(&mut metadata, "pqvcs-kernel", &id, KIND_NORMAL);
        assert_has(
            &analyze(&metadata, &[]),
            Violation::SecondaryCrypto {
                dependent: "pqvcs-kernel".to_owned(),
                dependency: dependency.to_owned(),
            },
        );
    }
}

#[test]
fn at_c20_chacha20_is_rejected_for_workspace_crates() {
    for root in ["pqvcs-kernel", "pqvcs-bench"] {
        let mut metadata = fixture();
        if root == "pqvcs-bench" {
            add_workspace(&mut metadata, root);
        }
        let id = add_registry(&mut metadata, "chacha20", "0.10.2");
        add_edge(&mut metadata, root, &id, KIND_NORMAL);
        let violations = analyze(&metadata, &[]);
        assert!(violations.iter().any(|violation| matches!(
            violation,
            Violation::SecondaryCrypto { dependent, dependency }
                if dependent == root && dependency == "chacha20"
        )));
    }
}

#[test]
fn at_c20_mutant_nonexact_pins_have_exact_type_and_position() {
    let metadata = fixture();
    let violations = analyze_metadata(
        "[workspace]\n[workspace.dependencies]\nhex = \"0.4.3\"\n",
        &metadata,
        &[],
    )
    .violations;
    assert_eq!(
        violations,
        vec![Violation::NonExactWorkspacePin {
            dependency: "hex".to_owned(),
            requirement: "0.4.3".to_owned(),
            line: 3,
        }]
    );

    let mut metadata = fixture();
    let kernel_id = "path+file:///workspace/crates/pqvcs-kernel#0.1.0";
    if let Some(kernel) = metadata.packages.get_mut(kernel_id) {
        kernel.dependencies.push(PackageDep {
            package: "hex".to_owned(),
            rename: None,
            req: "^0.4.3".to_owned(),
            source: Some("registry+https://github.com/rust-lang/crates.io-index".to_owned()),
            kind: KIND_NORMAL,
            optional: false,
            uses_default_features: true,
            features: Vec::new(),
        });
    }
    assert_has(
        &analyze(&metadata, &[]),
        Violation::NonExactDependencyPin {
            package: "pqvcs-kernel".to_owned(),
            dependency: "hex".to_owned(),
            requirement: "^0.4.3".to_owned(),
        },
    );
}

#[test]
fn at_c20_mutant_aws_lc_mismatch_or_duplicate_is_typed() {
    for (package, expected) in [("aws-lc-rs", "1.19.0"), ("aws-lc-sys", "0.47.0")] {
        let mut metadata = fixture();
        for resolved in metadata.packages.values_mut() {
            if resolved.name == package {
                resolved.version = "0.0.0".to_owned();
            }
        }
        assert_has(
            &analyze(&metadata, &[]),
            Violation::CryptoProviderVersion {
                package,
                expected,
                actual: "0.0.0".to_owned(),
            },
        );
    }

    let mut metadata = fixture();
    add_registry(&mut metadata, "aws-lc-rs", "1.18.0");
    assert_has(
        &analyze(&metadata, &[]),
        Violation::DuplicateCryptoProvider {
            package: "aws-lc-rs",
            versions: vec!["1.18.0".to_owned(), "1.19.0".to_owned()],
        },
    );
}

#[test]
fn at_c20_mutant_test_signer_release_activation_is_typed() {
    let mut metadata = fixture();
    let kernel_id = "path+file:///workspace/crates/pqvcs-kernel#0.1.0";
    if let Some(kernel) = metadata.packages.get_mut(kernel_id) {
        kernel.features.insert(
            "default".to_owned(),
            vec!["mldsa-context".to_owned(), "test-utils".to_owned()],
        );
        kernel.features.insert("test-utils".to_owned(), Vec::new());
    }
    assert_has(
        &analyze(&metadata, &[]),
        Violation::TestDoubleFeatureInRelease {
            package: "pqvcs-kernel".to_owned(),
            feature: "test-utils".to_owned(),
            evidence: "default feature closure".to_owned(),
        },
    );
}

#[test]
fn at_c20_mutant_transitive_dependency_feature_reaches_test_signer() {
    let mut metadata = fixture();
    let kernel_id = workspace_id("pqvcs-kernel");
    if let Some(kernel) = metadata.packages.get_mut(&kernel_id) {
        kernel
            .features
            .insert("interop".to_owned(), vec!["test-utils".to_owned()]);
        kernel.features.insert("test-utils".to_owned(), Vec::new());
    }
    let sign_id = workspace_id("pqvcs-sign");
    if let Some(sign) = metadata.packages.get_mut(&sign_id) {
        sign.dependencies
            .push(workspace_dep("pqvcs-kernel", &["interop"]));
    }
    add_edge(&mut metadata, "pqvcs-sign", &kernel_id, KIND_NORMAL);
    assert_has(
        &analyze(&metadata, &[]),
        Violation::TestDoubleFeatureInRelease {
            package: "pqvcs-sign".to_owned(),
            feature: "test-utils".to_owned(),
            evidence: "normal/build dependency pqvcs-kernel".to_owned(),
        },
    );
}

#[test]
fn at_c20_mutant_renamed_weak_feature_path_reaches_test_signer() {
    let mut metadata = fixture();
    let kernel_id = workspace_id("pqvcs-kernel");
    if let Some(kernel) = metadata.packages.get_mut(&kernel_id) {
        kernel
            .features
            .insert("interop".to_owned(), vec!["test-utils".to_owned()]);
        kernel.features.insert("test-utils".to_owned(), Vec::new());
    }
    let sign_id = workspace_id("pqvcs-sign");
    if let Some(sign) = metadata.packages.get_mut(&sign_id) {
        let mut dependency = workspace_dep("pqvcs-kernel", &[]);
        dependency.rename = Some("kernel-alias".to_owned());
        sign.dependencies.push(dependency);
        sign.features.insert(
            "default".to_owned(),
            vec!["kernel-alias?/interop".to_owned()],
        );
    }
    add_edge_named(
        &mut metadata,
        "pqvcs-sign",
        &kernel_id,
        KIND_NORMAL,
        "kernel_alias",
    );
    assert_has(
        &analyze(&metadata, &[]),
        Violation::TestDoubleFeatureInRelease {
            package: "pqvcs-sign".to_owned(),
            feature: "test-utils".to_owned(),
            evidence: "default feature closure".to_owned(),
        },
    );
}

#[test]
fn at_c20_mutant_test_signer_source_is_typed_and_inputs_are_unchanged() {
    let metadata = fixture();
    let source = SourceFile {
        path: PathBuf::from("/workspace/crates/pqvcs-kernel/src/root.rs"),
        text: "pub struct TestRootSigner;\n".to_owned(),
    };
    assert_has(
        &analyze(&metadata, std::slice::from_ref(&source)),
        Violation::UngatedTestDouble {
            package: "pqvcs-kernel".to_owned(),
            double: "TestRootSigner",
            path: source.path.clone(),
            line: 1,
        },
    );
    assert_eq!(source.text, "pub struct TestRootSigner;\n");
}

#[test]
fn at_c20_missing_compile_time_release_refusal_is_typed() {
    let mut metadata = fixture();
    let kernel_id = "path+file:///workspace/crates/pqvcs-kernel#0.1.0";
    if let Some(kernel) = metadata.packages.get_mut(kernel_id) {
        kernel.features.insert("test-utils".to_owned(), Vec::new());
    }
    let source = SourceFile {
        path: PathBuf::from("/workspace/crates/pqvcs-kernel/src/root.rs"),
        text: "#[cfg(all(debug_assertions, any(test, feature = \"test-utils\")))]\npub struct TestRootSigner;\n".to_owned(),
    };
    assert_has(
        &analyze(&metadata, std::slice::from_ref(&source)),
        Violation::MissingReleaseRefusal {
            package: "pqvcs-kernel".to_owned(),
            double: "TestRootSigner".to_owned(),
        },
    );
}

#[test]
fn at_c20_mutant_server_sim_release_path_is_typed_but_dev_edges_are_allowed() {
    for (kind, expect_violation) in [(KIND_NORMAL, true), (KIND_DEV, false)] {
        let mut metadata = fixture();
        let sim_id = add_workspace(&mut metadata, "pqvcs-server-sim");
        add_edge(&mut metadata, "pqvcs-sign", &sim_id, kind);
        let violations = analyze(&metadata, &[]);
        assert_eq!(
            violations
                .iter()
                .any(|v| matches!(v, Violation::ServerSimInProduction { .. })),
            expect_violation
        );
        if expect_violation {
            assert_has(
                &violations,
                Violation::ServerSimInProduction {
                    dependent: "pqvcs-sign".to_owned(),
                },
            );
            assert_has(
                &violations,
                Violation::MissingReleaseRefusal {
                    package: "pqvcs-server-sim".to_owned(),
                    double: "pqvcs-server-sim".to_owned(),
                },
            );
        }
    }
}

#[test]
fn at_c20_dev_only_support_crates_refuse_normal_build_edges_and_allow_dev_edges() {
    for crate_name in DEV_ONLY_SUPPORT_CRATES {
        for (kind, expect_violation) in [(KIND_NORMAL, true), (KIND_BUILD, true), (KIND_DEV, false)]
        {
            let mut metadata = fixture();
            let support_id = add_workspace(&mut metadata, crate_name);
            add_edge(&mut metadata, "pqvcs-sign", &support_id, kind);
            let guard_source = SourceFile {
                path: PathBuf::from(format!("/workspace/crates/{crate_name}/src/lib.rs")),
                text: "#[cfg(not(debug_assertions))]\ncompile_error!(\"dev-only\");\n".to_owned(),
            };
            let violations = analyze(&metadata, std::slice::from_ref(&guard_source));
            assert_eq!(
                violations
                    .iter()
                    .any(|v| matches!(v, Violation::DevOnlyCrateInProduction { .. })),
                expect_violation
            );
            if expect_violation {
                assert_has(
                    &violations,
                    Violation::DevOnlyCrateInProduction {
                        dependent: "pqvcs-sign".to_owned(),
                        dependency: crate_name.to_owned(),
                    },
                );
            } else {
                assert!(
                    violations.is_empty(),
                    "unexpected violations for dev edge to {crate_name}: {violations:?}"
                );
            }
            let missing_guard_violations = analyze(&metadata, &[]);
            assert_has(
                &missing_guard_violations,
                Violation::MissingReleaseRefusal {
                    package: crate_name.to_owned(),
                    double: crate_name.to_owned(),
                },
            );
        }
    }
}

#[test]
fn at_c20_forward_server_core_boundary_mutants_are_typed() {
    let safe = core_source("#![forbid(unsafe_code)]\n");
    for (dependency, expected) in [
        (
            "tokio",
            forbidden(
                BoundaryRule::ServerCore,
                "pqvcs-server-foundation",
                "tokio",
                "Tokio/async runtime",
            ),
        ),
        (
            "rusqlite",
            forbidden(
                BoundaryRule::AuthoritativePath,
                "pqvcs-server-foundation",
                "rusqlite",
                "database/HTTP3/gRPC",
            ),
        ),
    ] {
        let mut metadata = fixture();
        add_workspace(&mut metadata, "pqvcs-server-foundation");
        let id = add_registry(&mut metadata, dependency, "1.0.0");
        add_edge(&mut metadata, "pqvcs-server-foundation", &id, KIND_NORMAL);
        assert_has(&analyze(&metadata, std::slice::from_ref(&safe)), expected);
    }

    let mut metadata = fixture();
    add_workspace(&mut metadata, "pqvcs-server-foundation");
    let unsafe_root = core_source("pub fn core() {}\n");
    assert_has(
        &analyze(&metadata, std::slice::from_ref(&unsafe_root)),
        Violation::ServerCoreUnsafe {
            path: unsafe_root.path.clone(),
        },
    );

    for crate_name in [
        "pqvcs-path-guard",
        "pqvcs-server-error",
        "pqvcs-server-qualification",
        "pqvcs-wire",
        "pqvcs-wire-proofs",
    ] {
        let safe_root = SourceFile {
            path: PathBuf::from(format!("/workspace/crates/{crate_name}/src/lib.rs")),
            text: "#![forbid(unsafe_code)]\n".to_owned(),
        };
        let mut metadata = fixture();
        add_workspace(&mut metadata, crate_name);
        let tokio_id = add_registry(&mut metadata, "tokio", "1.0.0");
        add_edge(&mut metadata, crate_name, &tokio_id, KIND_NORMAL);
        assert_has(
            &analyze(&metadata, std::slice::from_ref(&safe_root)),
            forbidden(
                BoundaryRule::ServerCore,
                crate_name,
                "tokio",
                "Tokio/async runtime",
            ),
        );

        let mut metadata = fixture();
        add_workspace(&mut metadata, crate_name);
        let unsafe_root = SourceFile {
            path: PathBuf::from(format!("/workspace/crates/{crate_name}/src/lib.rs")),
            text: "pub fn helper() {}\n".to_owned(),
        };
        assert_has(
            &analyze(&metadata, std::slice::from_ref(&unsafe_root)),
            Violation::ServerCoreUnsafe {
                path: unsafe_root.path.clone(),
            },
        );
    }
}

#[test]
fn test_double_scan_ignores_comments_and_cfg_test_blocks() {
    let mut metadata = fixture();
    let kernel_id = workspace_id("pqvcs-kernel");
    if let Some(kernel) = metadata.packages.get_mut(&kernel_id) {
        kernel.features.insert("test-utils".to_owned(), Vec::new());
    }
    let source = SourceFile {
        path: PathBuf::from("/workspace/crates/pqvcs-kernel/src/root.rs"),
        text: concat!(
            "// TestRootSigner and SimFs are only mentioned in comments.\n",
            "pub fn production_fn() {}\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    struct TestRootSigner;\n",
            "    struct SimSigner;\n",
            "}\n",
        )
        .to_owned(),
    };
    let violations = analyze(&metadata, std::slice::from_ref(&source));
    assert!(
        violations.is_empty(),
        "comments and #[cfg(test)] references must not trigger test-double violations: {violations:?}"
    );
}

#[test]
fn test_double_scan_reports_multiple_doubles_in_single_file_deterministically() {
    let mut metadata = fixture();
    let kernel_id = workspace_id("pqvcs-kernel");
    if let Some(kernel) = metadata.packages.get_mut(&kernel_id) {
        kernel.features.insert("test-utils".to_owned(), Vec::new());
    }
    let source = SourceFile {
        path: PathBuf::from("/workspace/crates/pqvcs-kernel/src/multi.rs"),
        text: concat!(
            "pub struct SimSigner;\n",
            "pub fn spacer_one() {}\n",
            "pub fn spacer_two() {}\n",
            "pub fn spacer_three() {}\n",
            "pub fn spacer_four() {}\n",
            "pub fn spacer_five() {}\n",
            "#[cfg(all(debug_assertions, any(test, feature = \"test-utils\")))]\n",
            "pub struct TestRootSigner;\n",
            "pub fn spacer_six() {}\n",
            "pub fn spacer_seven() {}\n",
            "pub fn spacer_eight() {}\n",
            "pub fn spacer_nine() {}\n",
            "pub fn spacer_ten() {}\n",
            "pub struct SimFs;\n",
        )
        .to_owned(),
    };
    let violations = analyze(&metadata, std::slice::from_ref(&source));
    assert_eq!(
        violations,
        vec![
            Violation::MissingReleaseRefusal {
                package: "pqvcs-kernel".to_owned(),
                double: "TestRootSigner".to_owned(),
            },
            Violation::UngatedTestDouble {
                package: "pqvcs-kernel".to_owned(),
                double: "SimFs",
                path: source.path.clone(),
                line: 14,
            },
            Violation::MissingReleaseRefusal {
                package: "pqvcs-kernel".to_owned(),
                double: "SimFs".to_owned(),
            },
            Violation::UngatedTestDouble {
                package: "pqvcs-kernel".to_owned(),
                double: "SimSigner",
                path: source.path.clone(),
                line: 1,
            },
            Violation::MissingReleaseRefusal {
                package: "pqvcs-kernel".to_owned(),
                double: "SimSigner".to_owned(),
            },
        ]
    );
}

#[test]
fn scoped_load_sources_reads_only_target_src_dirs_and_handles_missing_src() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let temp_root = std::env::temp_dir().join(format!(
        "pqvcs-build-firewall-scoped-sources-{}-{nonce}",
        std::process::id()
    ));
    let kernel_dir = temp_root.join("crates/pqvcs-kernel");
    let sim_dir = temp_root.join("crates/pqvcs-server-sim");
    let core_dir = temp_root.join("crates/pqvcs-server-foundation");
    let bench_dir = temp_root.join("crates/pqvcs-bench");

    fs::create_dir_all(kernel_dir.join("src")).unwrap();
    fs::create_dir_all(kernel_dir.join("tests")).unwrap();
    fs::create_dir_all(sim_dir.join("src")).unwrap();
    fs::create_dir_all(&core_dir).unwrap();
    fs::create_dir_all(bench_dir.join("src")).unwrap();

    fs::write(kernel_dir.join("src/lib.rs"), "pub fn k() {}\n").unwrap();
    fs::write(
        kernel_dir.join("tests/it.rs"),
        "pub struct TestRootSigner;\n",
    )
    .unwrap();
    fs::write(
        sim_dir.join("src/lib.rs"),
        "#[cfg(not(debug_assertions))] compile_error!(\"sim\");\n",
    )
    .unwrap();
    fs::write(bench_dir.join("src/lib.rs"), "pub struct SimFs;\n").unwrap();

    let mut metadata = fixture();
    add_workspace(&mut metadata, "pqvcs-server-sim");
    add_workspace(&mut metadata, "pqvcs-server-foundation");
    add_workspace(&mut metadata, "pqvcs-bench");

    for (name, dir) in [
        ("pqvcs-kernel", &kernel_dir),
        ("pqvcs-server-sim", &sim_dir),
        ("pqvcs-server-foundation", &core_dir),
        ("pqvcs-bench", &bench_dir),
    ] {
        let id = workspace_id(name);
        if let Some(pkg) = metadata.packages.get_mut(&id) {
            pkg.manifest_path = dir.join("Cargo.toml").display().to_string();
        }
    }

    let loaded = load_sources(&metadata).unwrap();
    let expected_kernel = canonical_or_original(&kernel_dir).join("src/lib.rs");
    let expected_sim = canonical_or_original(&sim_dir).join("src/lib.rs");
    let loaded_paths: Vec<PathBuf> = loaded.iter().map(|s| s.path.clone()).collect();
    assert_eq!(loaded_paths, vec![expected_kernel, expected_sim]);

    let violations = analyze(&metadata, &loaded);
    assert_has(
        &violations,
        Violation::ServerCoreUnsafe {
            path: canonical_or_original(&core_dir).join("src/lib.rs"),
        },
    );

    let _ = fs::remove_dir_all(&temp_root);
}

#[derive(Default)]
struct RefFeatureActivation {
    packages: BTreeMap<String, BTreeSet<String>>,
    dependencies: BTreeMap<(String, String), BTreeSet<String>>,
    features: BTreeMap<(String, String), BTreeSet<String>>,
}
