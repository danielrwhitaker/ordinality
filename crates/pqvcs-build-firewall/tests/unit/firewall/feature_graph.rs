use super::*;

fn ref_insert_activation<K: Ord>(
    map: &mut BTreeMap<K, BTreeSet<String>>,
    key: K,
    evidence: &BTreeSet<String>,
) -> bool {
    let entry = map.entry(key);
    match entry {
        std::collections::btree_map::Entry::Vacant(slot) => {
            slot.insert(evidence.clone());
            true
        }
        std::collections::btree_map::Entry::Occupied(mut slot) => {
            let before = slot.get().len();
            slot.get_mut().extend(evidence.iter().cloned());
            slot.get().len() != before
        }
    }
}

fn ref_feature_test_double_hits(metadata: &Metadata, root: &Package) -> BTreeMap<String, String> {
    let mut activation = RefFeatureActivation::default();
    ref_insert_activation(&mut activation.packages, root.id.clone(), &BTreeSet::new());
    if root.features.contains_key("default") {
        ref_insert_activation(
            &mut activation.features,
            (root.id.clone(), "default".to_owned()),
            &BTreeSet::from(["default feature closure".to_owned()]),
        );
    }
    loop {
        let mut changed = false;

        let active_packages = activation.packages.keys().cloned().collect::<Vec<_>>();
        for package_id in active_packages {
            let Some(package) = metadata.packages.get(&package_id) else {
                continue;
            };
            for dep in package
                .dependencies
                .iter()
                .filter(|dep| dep.kind & (KIND_NORMAL | KIND_BUILD) != 0 && !dep.optional)
            {
                let evidence = if package.id == root.id {
                    BTreeSet::from([format!("normal/build dependency {}", dep.package)])
                } else {
                    activation
                        .packages
                        .get(&package.id)
                        .cloned()
                        .unwrap_or_default()
                };
                let key = dependency_key(dep);
                if release_dependency(package, key)
                    .and_then(|d| resolved_dependency_package(metadata, package, d))
                    .is_some()
                {
                    changed |= ref_insert_activation(
                        &mut activation.dependencies,
                        (package.id.clone(), key.to_owned()),
                        &evidence,
                    );
                }
            }
        }

        let active_features = activation
            .features
            .iter()
            .map(|(key, evidence)| (key.clone(), evidence.clone()))
            .collect::<Vec<_>>();
        for ((package_id, feature), evidence) in active_features {
            let Some(package) = metadata.packages.get(&package_id) else {
                continue;
            };
            let Some(items) = package.features.get(&feature) else {
                continue;
            };
            for item in items {
                if let Some((dependency, dep_feature)) = item.split_once('/') {
                    let (key, weak) = dependency
                        .strip_suffix('?')
                        .map_or((dependency, false), |key| (key, true));
                    if !weak
                        && release_dependency(package, key)
                            .and_then(|d| resolved_dependency_package(metadata, package, d))
                            .is_some()
                    {
                        changed |= ref_insert_activation(
                            &mut activation.dependencies,
                            (package.id.clone(), key.to_owned()),
                            &evidence,
                        );
                    }
                    let active = activation
                        .dependencies
                        .contains_key(&(package.id.clone(), key.to_owned()));
                    let target = if !weak || active {
                        release_dependency(package, key)
                            .and_then(|dep| resolved_dependency_package(metadata, package, dep))
                    } else {
                        None
                    };
                    if let Some(target) = target {
                        changed |= ref_insert_activation(
                            &mut activation.features,
                            (target.id.clone(), dep_feature.to_owned()),
                            &evidence,
                        );
                    }
                } else if let Some(key) = item.strip_prefix("dep:") {
                    if release_dependency(package, key)
                        .and_then(|d| resolved_dependency_package(metadata, package, d))
                        .is_some()
                    {
                        changed |= ref_insert_activation(
                            &mut activation.dependencies,
                            (package.id.clone(), key.to_owned()),
                            &evidence,
                        );
                    }
                } else {
                    changed |= ref_insert_activation(
                        &mut activation.features,
                        (package.id.clone(), item.clone()),
                        &evidence,
                    );
                }
            }
        }

        let active_dependencies = activation
            .dependencies
            .iter()
            .map(|(key, evidence)| (key.clone(), evidence.clone()))
            .collect::<Vec<_>>();
        for ((package_id, key), evidence) in active_dependencies {
            let Some(package) = metadata.packages.get(&package_id) else {
                continue;
            };
            let Some(dep) = release_dependency(package, &key) else {
                continue;
            };
            let Some(target) = resolved_dependency_package(metadata, package, dep) else {
                continue;
            };
            changed |=
                ref_insert_activation(&mut activation.packages, target.id.clone(), &evidence);
            for feature in &dep.features {
                changed |= ref_insert_activation(
                    &mut activation.features,
                    (target.id.clone(), feature.clone()),
                    &evidence,
                );
            }
            if dep.uses_default_features && target.features.contains_key("default") {
                changed |= ref_insert_activation(
                    &mut activation.features,
                    (target.id.clone(), "default".to_owned()),
                    &evidence,
                );
            }
        }

        if !changed {
            break;
        }
    }

    let mut hits = BTreeMap::new();
    for ((_, feature), evidence) in activation.features {
        if is_test_double_feature(&feature)
            && let Some(evidence) = evidence.iter().next()
        {
            hits.entry(feature).or_insert_with(|| evidence.clone());
        }
    }
    hits
}

#[allow(clippy::too_many_arguments)]
fn add_dep_full(
    metadata: &mut Metadata,
    from: &str,
    to: &str,
    rename: Option<&str>,
    kind: u8,
    optional: bool,
    uses_default_features: bool,
    features: &[&str],
) {
    let from_id = workspace_id(from);
    let to_id = workspace_id(to);
    let dep_name = rename.unwrap_or(to).replace('-', "_");
    if let Some(pkg) = metadata.packages.get_mut(&from_id) {
        pkg.dependencies.push(PackageDep {
            package: to.to_owned(),
            rename: rename.map(ToOwned::to_owned),
            req: "=0.1.0".to_owned(),
            source: None,
            kind,
            optional,
            uses_default_features,
            features: features.iter().map(|s| (*s).to_owned()).collect(),
        });
    }
    if let Some(node) = metadata.nodes.get_mut(&from_id) {
        if let Some(existing) = node
            .deps
            .iter_mut()
            .find(|d| d.pkg == to_id && d.name == dep_name)
        {
            existing.kinds |= kind;
        } else {
            node.deps.push(NodeDep {
                name: dep_name,
                pkg: to_id,
                kinds: kind,
            });
        }
    }
}

#[test]
fn feature_graph_worklist_matches_reference_fixed_point_solver() {
    let mut metadata = fixture();
    add_workspace(&mut metadata, "pqvcs-app-a");
    add_workspace(&mut metadata, "pqvcs-app-b");
    add_workspace(&mut metadata, "pqvcs-mid-a");
    add_workspace(&mut metadata, "pqvcs-mid-z");
    add_workspace(&mut metadata, "pqvcs-leaf-weak");
    add_workspace(&mut metadata, "pqvcs-leaf-unused");
    add_workspace(&mut metadata, "pqvcs-leaf-renamed");

    // pqvcs-leaf-weak exposes test-doubles and a feature cycle.
    let leaf_weak_id = workspace_id("pqvcs-leaf-weak");
    metadata
        .packages
        .get_mut(&leaf_weak_id)
        .unwrap()
        .features
        .extend([
            ("cycle-a".to_owned(), vec!["cycle-b".to_owned()]),
            (
                "cycle-b".to_owned(),
                vec!["cycle-a".to_owned(), "test-signer".to_owned()],
            ),
            ("test-signer".to_owned(), vec![]),
            ("simfs".to_owned(), vec![]),
        ]);

    // pqvcs-leaf-unused is referenced only weakly and never activated.
    let leaf_unused_id = workspace_id("pqvcs-leaf-unused");
    metadata
        .packages
        .get_mut(&leaf_unused_id)
        .unwrap()
        .features
        .insert("test-hooks".to_owned(), vec![]);

    // pqvcs-leaf-renamed exposes default -> sim-signer.
    let leaf_renamed_id = workspace_id("pqvcs-leaf-renamed");
    metadata
        .packages
        .get_mut(&leaf_renamed_id)
        .unwrap()
        .features
        .extend([
            ("default".to_owned(), vec!["sim-signer".to_owned()]),
            ("sim-signer".to_owned(), vec![]),
        ]);

    // pqvcs-mid-a activates leaf_weak via weak dep triggered later by dep:pqvcs-leaf-weak,
    // and also has a dev-only dep that must be ignored.
    add_dep_full(
        &mut metadata,
        "pqvcs-mid-a",
        "pqvcs-leaf-weak",
        None,
        KIND_NORMAL,
        true,
        false,
        &[],
    );
    add_dep_full(
        &mut metadata,
        "pqvcs-mid-a",
        "pqvcs-leaf-unused",
        None,
        KIND_NORMAL,
        true,
        false,
        &[],
    );
    add_dep_full(
        &mut metadata,
        "pqvcs-mid-a",
        "pqvcs-leaf-renamed",
        Some("renamed_alias"),
        KIND_BUILD,
        true,
        true,
        &[],
    );
    add_dep_full(
        &mut metadata,
        "pqvcs-mid-a",
        "pqvcs-leaf-unused",
        None,
        KIND_DEV,
        false,
        true,
        &["test-hooks"],
    );
    let mid_a_id = workspace_id("pqvcs-mid-a");
    metadata
        .packages
        .get_mut(&mid_a_id)
        .unwrap()
        .features
        .extend([
            (
                "default".to_owned(),
                vec![
                    "pqvcs-leaf-weak?/cycle-a".to_owned(),
                    "pqvcs-leaf-unused?/test-hooks".to_owned(),
                    "step2".to_owned(),
                ],
            ),
            (
                "step2".to_owned(),
                vec![
                    "dep:pqvcs-leaf-weak".to_owned(),
                    "dep:renamed_alias".to_owned(),
                ],
            ),
            ("simfs".to_owned(), vec![]),
        ]);

    // pqvcs-mid-z also exposes simfs and pulls leaf_weak via strong dep feature.
    add_dep_full(
        &mut metadata,
        "pqvcs-mid-z",
        "pqvcs-leaf-weak",
        None,
        KIND_NORMAL,
        true,
        false,
        &[],
    );
    let mid_z_id = workspace_id("pqvcs-mid-z");
    metadata
        .packages
        .get_mut(&mid_z_id)
        .unwrap()
        .features
        .extend([
            (
                "default".to_owned(),
                vec!["pqvcs-leaf-weak/simfs".to_owned(), "simfs".to_owned()],
            ),
            ("simfs".to_owned(), vec![]),
        ]);

    // pqvcs-app-a pulls both mid-z (lexicographically larger) and mid-a (smaller)
    // plus default feature closure competing with normal/build dependency evidence.
    add_dep_full(
        &mut metadata,
        "pqvcs-app-a",
        "pqvcs-mid-z",
        None,
        KIND_NORMAL,
        false,
        true,
        &[],
    );
    add_dep_full(
        &mut metadata,
        "pqvcs-app-a",
        "pqvcs-mid-a",
        None,
        KIND_NORMAL,
        false,
        true,
        &[],
    );
    let app_a_id = workspace_id("pqvcs-app-a");
    metadata
        .packages
        .get_mut(&app_a_id)
        .unwrap()
        .features
        .insert("default".to_owned(), vec!["pqvcs-mid-a/simfs".to_owned()]);

    // pqvcs-app-b only has an optional weak reference that never activates.
    add_dep_full(
        &mut metadata,
        "pqvcs-app-b",
        "pqvcs-leaf-unused",
        None,
        KIND_NORMAL,
        true,
        false,
        &[],
    );
    let app_b_id = workspace_id("pqvcs-app-b");
    metadata
        .packages
        .get_mut(&app_b_id)
        .unwrap()
        .features
        .insert(
            "default".to_owned(),
            vec!["pqvcs-leaf-unused?/test-hooks".to_owned()],
        );

    let graph = FeatureGraph::build(&metadata);
    for pkg in workspace_packages(&metadata) {
        let expected = ref_feature_test_double_hits(&metadata, pkg);
        let actual = graph.feature_test_double_hits(pkg);
        assert_eq!(
            actual, expected,
            "feature_test_double_hits mismatch for root package {}",
            pkg.name
        );
    }

    // Sanity check that app-a actually detected the expected hits and app-b detected none.
    // Note: `pqvcs-leaf-weak` sorts before `pqvcs-mid-a` by package ID, so `simfs` takes
    // the evidence from `pqvcs-leaf-weak` ("normal/build dependency pqvcs-mid-z"), matching
    // the reference solver's BTreeMap<(pkg_id, feature), _> iteration order.
    let app_a_hits = graph.feature_test_double_hits(metadata.packages.get(&app_a_id).unwrap());
    assert!(app_a_hits.contains_key("test-signer"));
    assert!(app_a_hits.contains_key("sim-signer"));
    assert!(app_a_hits.contains_key("simfs"));
    assert!(!app_a_hits.contains_key("test-hooks"));
    assert_eq!(
        app_a_hits.get("simfs").map(String::as_str),
        Some("normal/build dependency pqvcs-mid-z")
    );
    assert_eq!(
        app_a_hits.get("sim-signer").map(String::as_str),
        Some("default feature closure")
    );

    let app_b_hits = graph.feature_test_double_hits(metadata.packages.get(&app_b_id).unwrap());
    assert!(app_b_hits.is_empty());
}
