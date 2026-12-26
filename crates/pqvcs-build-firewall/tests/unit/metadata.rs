use pqvcs_build_firewall::json::{self, JsonValue};
use pqvcs_build_firewall::metadata::shape;
use pqvcs_build_firewall::metadata::{
    parse_metadata, Metadata, Node, NodeDep, Package, PackageDep, KIND_BUILD, KIND_DEV, KIND_NORMAL,
};
use pqvcs_build_firewall::FirewallError;
use std::collections::{BTreeMap, BTreeSet};

fn dom_field<'a>(
    value: &'a JsonValue,
    key: &str,
    path: &str,
) -> Result<&'a JsonValue, FirewallError> {
    value
        .get(key)
        .ok_or_else(|| shape(path.to_owned(), "present"))
}

fn dom_string(value: &JsonValue, path: &str) -> Result<String, FirewallError> {
    value
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| shape(path.to_owned(), "a string"))
}

fn dom_bool(value: &JsonValue, path: &str) -> Result<bool, FirewallError> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(shape(path.to_owned(), "a boolean")),
    }
}

fn dom_nullable_string(value: &JsonValue, path: &str) -> Result<Option<String>, FirewallError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::String(s) => Ok(Some(s.clone())),
        _ => Err(shape(path.to_owned(), "null or a string")),
    }
}

fn dom_dep_kind(value: &JsonValue, path: &str) -> Result<u8, FirewallError> {
    match value {
        JsonValue::Null => Ok(KIND_NORMAL),
        JsonValue::String(s) if s == "build" => Ok(KIND_BUILD),
        JsonValue::String(s) if s == "dev" => Ok(KIND_DEV),
        _ => Err(shape(path.to_owned(), "null, build or dev")),
    }
}

fn dom_string_array(value: &JsonValue, path: &str) -> Result<Vec<String>, FirewallError> {
    let items = value
        .as_array()
        .ok_or_else(|| shape(path.to_owned(), "an array"))?;
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        out.push(dom_string(item, &format!("{path}[{index}]"))?);
    }
    Ok(out)
}

fn parse_metadata_dom(input: &str) -> Result<Metadata, FirewallError> {
    let root = json::parse(input)?;
    let raw_packages = dom_field(&root, "packages", "packages")?
        .as_array()
        .ok_or_else(|| shape("packages".to_owned(), "an array"))?;
    let mut packages = BTreeMap::new();
    for (index, pkg) in raw_packages.iter().enumerate() {
        let mut dependencies = Vec::new();
        let raw_deps = dom_field(
            pkg,
            "dependencies",
            &format!("packages[{index}].dependencies"),
        )?
        .as_array()
        .ok_or_else(|| shape(format!("packages[{index}].dependencies"), "an array"))?;
        for (dep_index, dep) in raw_deps.iter().enumerate() {
            let name = dom_string(
                dom_field(
                    dep,
                    "name",
                    &format!("package.dependencies[{dep_index}].name"),
                )?,
                &format!("package.dependencies[{dep_index}].name"),
            )?;
            let package = dep
                .get("package")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or(name);
            let source = dep
                .get("source")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned);
            let rename = match dep.get("rename") {
                Some(v) => {
                    dom_nullable_string(v, &format!("package.dependencies[{dep_index}].rename"))?
                }
                None => None,
            };
            let kind = dom_dep_kind(
                dom_field(
                    dep,
                    "kind",
                    &format!("package.dependencies[{dep_index}].kind"),
                )?,
                &format!("package.dependencies[{dep_index}].kind"),
            )?;
            let features = match dep.get("features") {
                Some(v) => {
                    dom_string_array(v, &format!("package.dependencies[{dep_index}].features"))?
                }
                None => Vec::new(),
            };
            let req = dom_string(
                dom_field(
                    dep,
                    "req",
                    &format!("package.dependencies[{dep_index}].req"),
                )?,
                &format!("package.dependencies[{dep_index}].req"),
            )?;
            let optional = dom_bool(
                dom_field(
                    dep,
                    "optional",
                    &format!("package.dependencies[{dep_index}].optional"),
                )?,
                &format!("package.dependencies[{dep_index}].optional"),
            )?;
            let uses_default_features = dom_bool(
                dom_field(
                    dep,
                    "uses_default_features",
                    &format!("package.dependencies[{dep_index}].uses_default_features"),
                )?,
                &format!("package.dependencies[{dep_index}].uses_default_features"),
            )?;
            dependencies.push(PackageDep {
                package,
                rename,
                req,
                source,
                kind,
                optional,
                uses_default_features,
                features,
            });
        }

        let raw_features = dom_field(pkg, "features", &format!("packages[{index}].features"))?
            .as_object()
            .ok_or_else(|| shape(format!("packages[{index}].features"), "an object"))?;
        let mut features = BTreeMap::new();
        for (feature, enables) in raw_features {
            features.insert(
                feature.clone(),
                dom_string_array(enables, &format!("packages[{index}].features.{feature}"))?,
            );
        }

        let parsed = Package {
            id: dom_string(
                dom_field(pkg, "id", &format!("packages[{index}].id"))?,
                &format!("packages[{index}].id"),
            )?,
            name: dom_string(
                dom_field(pkg, "name", &format!("packages[{index}].name"))?,
                &format!("packages[{index}].name"),
            )?,
            version: dom_string(
                dom_field(pkg, "version", &format!("packages[{index}].version"))?,
                &format!("packages[{index}].version"),
            )?,
            manifest_path: dom_string(
                dom_field(
                    pkg,
                    "manifest_path",
                    &format!("packages[{index}].manifest_path"),
                )?,
                &format!("packages[{index}].manifest_path"),
            )?,
            source: dom_nullable_string(
                dom_field(pkg, "source", &format!("packages[{index}].source"))?,
                &format!("packages[{index}].source"),
            )?,
            license: dom_nullable_string(
                dom_field(pkg, "license", &format!("packages[{index}].license"))?,
                &format!("packages[{index}].license"),
            )?,
            dependencies,
            features,
        };
        packages.insert(parsed.id.clone(), parsed);
    }

    let raw_members = dom_field(&root, "workspace_members", "workspace_members")?
        .as_array()
        .ok_or_else(|| shape("workspace_members".to_owned(), "an array"))?;
    let mut workspace_members = BTreeSet::new();
    for (index, item) in raw_members.iter().enumerate() {
        workspace_members.insert(dom_string(item, &format!("workspace_members[{index}]"))?);
    }

    let resolve = dom_field(&root, "resolve", "resolve")?;
    let raw_nodes = dom_field(resolve, "nodes", "resolve.nodes")?
        .as_array()
        .ok_or_else(|| shape("resolve.nodes".to_owned(), "an array"))?;
    let mut nodes = BTreeMap::new();
    for (index, node) in raw_nodes.iter().enumerate() {
        let id = dom_string(
            dom_field(node, "id", &format!("resolve.nodes[{index}].id"))?,
            &format!("resolve.nodes[{index}].id"),
        )?;
        let raw_deps = dom_field(node, "deps", &format!("resolve.nodes[{index}].deps"))?
            .as_array()
            .ok_or_else(|| shape(format!("resolve.nodes[{index}].deps"), "an array"))?;
        let mut deps = Vec::with_capacity(raw_deps.len());
        for (dep_index, dep) in raw_deps.iter().enumerate() {
            let raw_kinds = dom_field(
                dep,
                "dep_kinds",
                &format!("resolve.nodes[{index}].deps[{dep_index}].dep_kinds"),
            )?
            .as_array()
            .ok_or_else(|| {
                shape(
                    format!("resolve.nodes[{index}].deps[{dep_index}].dep_kinds"),
                    "an array",
                )
            })?;
            let mut kinds = 0_u8;
            for (kind_index, entry) in raw_kinds.iter().enumerate() {
                let path = format!(
                    "resolve.nodes[{index}].deps[{dep_index}].dep_kinds[{kind_index}].kind"
                );
                kinds |= dom_dep_kind(dom_field(entry, "kind", &path)?, &path)?;
            }
            deps.push(NodeDep {
                name: dom_string(
                    dom_field(
                        dep,
                        "name",
                        &format!("resolve.nodes[{index}].deps[{dep_index}].name"),
                    )?,
                    &format!("resolve.nodes[{index}].deps[{dep_index}].name"),
                )?,
                pkg: dom_string(
                    dom_field(
                        dep,
                        "pkg",
                        &format!("resolve.nodes[{index}].deps[{dep_index}].pkg"),
                    )?,
                    &format!("resolve.nodes[{index}].deps[{dep_index}].pkg"),
                )?,
                kinds,
            });
        }
        let features = dom_string_array(
            dom_field(
                node,
                "features",
                &format!("resolve.nodes[{index}].features"),
            )?,
            &format!("resolve.nodes[{index}].features"),
        )?;
        nodes.insert(id, Node { deps, features });
    }

    Ok(Metadata {
        packages,
        workspace_members,
        nodes,
    })
}

fn err_variant(err: &FirewallError) -> &'static str {
    match err {
        FirewallError::Json { .. } => "MetadataJson",
        FirewallError::MetadataShape { .. } => "MetadataShape",
        _ => "Other",
    }
}

#[test]
fn streaming_parse_metadata_matches_dom_on_rich_valid_inputs() {
    let rich = r#"{
        "version": 1,
        "target_directory": "/tmp/target",
        "workspace_root": "/repo",
        "metadata": {"nested": [1, -2.5e+3, true, false, null, "escaped\n\t\"\\\/\u0041\uD83D\uDE00"]},
        "packages": [
            {
                "id": "path+file:///repo/crates/a#0.1.0",
                "name": "a",
                "name": "ignored-duplicate-name",
                "version": "0.1.0",
                "manifest_path": "/repo/crates/a/Cargo.toml",
                "source": null,
                "license": "Apache-2.0 OR MIT",
                "targets": [{"kind": ["lib"], "crate_types": ["lib"], "name": "a", "src_path": "/repo/crates/a/src/lib.rs"}],
                "authors": ["Alice <alice@example.com>"],
                "description": "escaped \"quote\" and unicode \u00e9",
                "dependencies": [
                    {
                        "name": "b_alias",
                        "package": "b",
                        "rename": "b_alias",
                        "req": "=1.2.3",
                        "source": "registry+https://github.com/rust-lang/crates.io-index",
                        "kind": null,
                        "optional": true,
                        "uses_default_features": false,
                        "features": ["f1", "f2"],
                        "target": "cfg(unix)"
                    },
                    {
                        "name": "c",
                        "req": "=0.2.0",
                        "kind": "build",
                        "optional": false,
                        "uses_default_features": true
                    },
                    {
                        "name": "d",
                        "package": null,
                        "source": null,
                        "rename": null,
                        "req": "=0.3.0",
                        "kind": "dev",
                        "optional": false,
                        "uses_default_features": true,
                        "features": []
                    }
                ],
                "features": {
                    "default": ["old"],
                    "default": ["dep:b_alias", "b_alias?/f1"],
                    "extra": ["a\nb"]
                }
            },
            {
                "id": "registry+https://github.com/rust-lang/crates.io-index#b@1.2.3",
                "name": "b",
                "version": "1.2.3",
                "manifest_path": "/cargo/b/Cargo.toml",
                "source": "registry+https://github.com/rust-lang/crates.io-index",
                "license": null,
                "dependencies": [],
                "features": {"f1": [], "f2": []}
            }
        ],
        "workspace_members": ["path+file:///repo/crates/a#0.1.0"],
        "resolve": {
            "root": null,
            "nodes": [
                {
                    "id": "path+file:///repo/crates/a#0.1.0",
                    "dependencies": ["registry+https://github.com/rust-lang/crates.io-index#b@1.2.3"],
                    "deps": [
                        {
                            "name": "b_alias",
                            "pkg": "registry+https://github.com/rust-lang/crates.io-index#b@1.2.3",
                            "dep_kinds": [
                                {"kind": null, "target": null},
                                {"kind": "build", "target": "cfg(unix)"}
                            ]
                        }
                    ],
                    "features": ["default"]
                }
            ]
        }
    }"#;

    let streamed = parse_metadata(rich).expect("streamed parse must succeed");
    let dom = parse_metadata_dom(rich).expect("dom parse must succeed");
    assert_eq!(streamed, dom);
}

#[test]
fn streaming_parse_metadata_matches_dom_error_variants_on_malformed_and_invalid_shapes() {
    let too_deep = format!("{}{}", "[".repeat(65), "]".repeat(65));
    let deep_ignored = format!(
        r#"{{"ignored": {too_deep}, "packages": [], "workspace_members": [], "resolve": {{"nodes": []}}}}"#
    );

    let malformed_cases: Vec<&str> = vec![
        "",
        "{",
        r#"{"packages": [], "workspace_members": [], "resolve": {"nodes": []}} trailing"#,
        r#"{"packages": ["\uZZZZ"], "workspace_members": [], "resolve": {"nodes": []}}"#,
        r#"{"ignored": "\uD800", "packages": [], "workspace_members": [], "resolve": {"nodes": []}}"#,
        "{\"ignored\": \"bad\x01ctrl\", \"packages\": [], \"workspace_members\": [], \"resolve\": {\"nodes\": []}}",
        r#"{"ignored": [1, 2,], "packages": [], "workspace_members": [], "resolve": {"nodes": []}}"#,
        &too_deep,
        &deep_ignored,
    ];

    for case in malformed_cases {
        let streamed = parse_metadata(case);
        let dom = parse_metadata_dom(case);
        assert!(
            streamed.is_err(),
            "expected error for malformed case: {case}"
        );
        assert!(
            dom.is_err(),
            "expected dom error for malformed case: {case}"
        );
        assert_eq!(
            err_variant(streamed.as_ref().unwrap_err()),
            err_variant(dom.as_ref().unwrap_err()),
            "error variant mismatch on malformed case: {case}"
        );
        assert_eq!(err_variant(streamed.as_ref().unwrap_err()), "MetadataJson");
    }

    let shape_cases = [
        "[]",
        "123",
        "null",
        "{}",
        r#"{"packages": {}, "workspace_members": [], "resolve": {"nodes": []}}"#,
        r#"{"packages": [], "workspace_members": [1], "resolve": {"nodes": []}}"#,
        r#"{"packages": [], "workspace_members": [], "resolve": []}"#,
        r#"{"packages": [], "workspace_members": [], "resolve": {"nodes": {}}}"#,
        r#"{"packages": [1], "workspace_members": [], "resolve": {"nodes": []}}"#,
        r#"{"packages": [{"id": "a", "name": "a", "version": "0.1.0", "manifest_path": "/a", "source": null, "license": null, "dependencies": {}, "features": {}}], "workspace_members": [], "resolve": {"nodes": []}}"#,
        r#"{"packages": [{"id": "a", "name": "a", "version": "0.1.0", "manifest_path": "/a", "source": null, "license": null, "dependencies": [], "features": []}], "workspace_members": [], "resolve": {"nodes": []}}"#,
        r#"{"packages": [{"id": "a", "name": "a", "version": "0.1.0", "manifest_path": "/a", "source": 42, "license": null, "dependencies": [], "features": {}}], "workspace_members": [], "resolve": {"nodes": []}}"#,
        r#"{"packages": [{"id": "a", "name": "a", "version": "0.1.0", "manifest_path": "/a", "source": null, "license": false, "dependencies": [], "features": {}}], "workspace_members": [], "resolve": {"nodes": []}}"#,
        r#"{"packages": [{"id": "a", "name": "a", "version": "0.1.0", "manifest_path": "/a", "source": null, "license": null, "dependencies": [{"name": "b", "req": "=1.0.0", "kind": "unknown", "optional": false, "uses_default_features": true}], "features": {}}], "workspace_members": [], "resolve": {"nodes": []}}"#,
        r#"{"packages": [{"id": "a", "name": "a", "version": "0.1.0", "manifest_path": "/a", "source": null, "license": null, "dependencies": [{"name": "b", "req": "=1.0.0", "kind": null, "optional": "yes", "uses_default_features": true}], "features": {}}], "workspace_members": [], "resolve": {"nodes": []}}"#,
        r#"{"packages": [], "workspace_members": [], "resolve": {"nodes": [{"id": "a", "deps": [{"name": "b", "pkg": "b", "dep_kinds": [{"kind": "other"}]}], "features": []}]}}"#,
    ];

    for case in shape_cases {
        let streamed = parse_metadata(case);
        let dom = parse_metadata_dom(case);
        assert!(streamed.is_err(), "expected error for shape case: {case}");
        assert!(dom.is_err(), "expected dom error for shape case: {case}");
        assert_eq!(
            err_variant(streamed.as_ref().unwrap_err()),
            err_variant(dom.as_ref().unwrap_err()),
            "error variant mismatch on shape case: {case}"
        );
        assert_eq!(err_variant(streamed.as_ref().unwrap_err()), "MetadataShape");
    }
}
