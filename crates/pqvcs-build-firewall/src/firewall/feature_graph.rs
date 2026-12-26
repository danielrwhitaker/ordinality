//! Integer-indexed feature-activation worklist for build-firewall checks.

use std::collections::{BTreeMap, HashMap};

use crate::metadata::{Metadata, Package, PackageDep, KIND_BUILD, KIND_NORMAL};

use super::{dependency_key, is_test_double_feature};

#[derive(Debug, Clone, Copy)]
enum FeatureAction {
    ActivateDep(usize),
    ActivateFeature(usize),
    StrongDepFeature { dep_idx: usize, target_feat: usize },
    WeakDepFeature { dep_idx: usize, target_feat: usize },
}

#[derive(Debug)]
struct IndexedDep {
    target_pkg: usize,
    features: Vec<usize>,
    weak_waiters: Vec<(usize, usize)>,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct FeatureGraph<'a> {
    pkg_id_to_idx: HashMap<&'a str, usize>,
    pkg_default_feat: Vec<Option<usize>>,
    pkg_non_optional_deps: Vec<Vec<(usize, &'a str)>>,
    deps: Vec<IndexedDep>,
    feat_actions: Vec<Vec<FeatureAction>>,
    test_double_features: Vec<(usize, &'a str)>,
}

impl<'a> FeatureGraph<'a> {
    #[doc(hidden)]
    pub fn build(metadata: &'a Metadata) -> Self {
        let packages: Vec<&'a Package> = metadata.packages.values().collect();
        let num_pkgs = packages.len();
        let mut pkg_id_to_idx: HashMap<&'a str, usize> = HashMap::with_capacity(num_pkgs);
        for (idx, package) in packages.iter().enumerate() {
            pkg_id_to_idx.insert(package.id.as_str(), idx);
        }

        // Pre-index resolved normal/build dependencies per package (first matching key wins,
        // matching `release_dependency`).
        let mut dep_key_to_idx: Vec<HashMap<&'a str, usize>> =
            (0..num_pkgs).map(|_| HashMap::new()).collect();
        let mut dep_records: Vec<(&'a PackageDep, usize)> = Vec::new();
        let mut pkg_non_optional_deps: Vec<Vec<(usize, &'a str)>> = vec![Vec::new(); num_pkgs];

        for (pkg_idx, package) in packages.iter().enumerate() {
            let mut edge_by_name: HashMap<&'a str, &'a str> = HashMap::new();
            if let Some(node) = metadata.nodes.get(&package.id) {
                edge_by_name.reserve(node.deps.len());
                for edge in &node.deps {
                    if edge.kinds & (KIND_NORMAL | KIND_BUILD) != 0 {
                        edge_by_name
                            .entry(edge.name.as_str())
                            .or_insert(edge.pkg.as_str());
                    }
                }
            }

            for dep in package
                .dependencies
                .iter()
                .filter(|dep| dep.kind & (KIND_NORMAL | KIND_BUILD) != 0)
            {
                let key = dependency_key(dep);
                let existing = dep_key_to_idx
                    .get(pkg_idx)
                    .and_then(|map| map.get(key))
                    .copied();
                let resolved_dep_idx = if let Some(idx) = existing {
                    Some(idx)
                } else {
                    let target_pkg = if key.contains('-') {
                        let edge_name = key.replace('-', "_");
                        edge_by_name.get(edge_name.as_str()).copied()
                    } else {
                        edge_by_name.get(key).copied()
                    }
                    .and_then(|target_id| pkg_id_to_idx.get(target_id))
                    .copied();
                    if let Some(target_pkg) = target_pkg {
                        let dep_idx = dep_records.len();
                        dep_records.push((dep, target_pkg));
                        if let Some(map) = dep_key_to_idx.get_mut(pkg_idx) {
                            map.insert(key, dep_idx);
                        }
                        Some(dep_idx)
                    } else {
                        None
                    }
                };

                if !dep.optional
                    && let Some(dep_idx) = resolved_dep_idx
                    && let Some(list) = pkg_non_optional_deps.get_mut(pkg_idx)
                {
                    list.push((dep_idx, dep.package.as_str()));
                }
            }
        }

        // Intern all feature names per package into dense global feature indices.
        let mut feat_lookup: Vec<HashMap<&'a str, usize>> =
            (0..num_pkgs).map(|_| HashMap::new()).collect();
        let mut feat_actions: Vec<Vec<FeatureAction>> = Vec::new();
        let mut pkg_default_feat: Vec<Option<usize>> = vec![None; num_pkgs];

        let intern_feature = |feat_lookup: &mut [HashMap<&'a str, usize>],
                              feat_actions: &mut Vec<Vec<FeatureAction>>,
                              pkg_idx: usize,
                              name: &'a str|
         -> usize {
            if let Some(map) = feat_lookup.get_mut(pkg_idx) {
                if let Some(&existing) = map.get(name) {
                    return existing;
                }
                let id = feat_actions.len();
                feat_actions.push(Vec::new());
                map.insert(name, id);
                id
            } else {
                0
            }
        };

        for (pkg_idx, package) in packages.iter().enumerate() {
            for feature in package.features.keys() {
                let id = intern_feature(&mut feat_lookup, &mut feat_actions, pkg_idx, feature);
                if feature == "default"
                    && let Some(slot) = pkg_default_feat.get_mut(pkg_idx)
                {
                    *slot = Some(id);
                }
            }
        }

        let mut deps: Vec<IndexedDep> = Vec::with_capacity(dep_records.len());
        for (dep, target_pkg) in dep_records {
            let mut dep_features = Vec::with_capacity(dep.features.len().saturating_add(1));
            for feature in &dep.features {
                let id = intern_feature(&mut feat_lookup, &mut feat_actions, target_pkg, feature);
                dep_features.push(id);
            }
            if dep.uses_default_features
                && let Some(default_id) = pkg_default_feat.get(target_pkg).copied().flatten()
            {
                dep_features.push(default_id);
            }
            deps.push(IndexedDep {
                target_pkg,
                features: dep_features,
                weak_waiters: Vec::new(),
            });
        }

        for (pkg_idx, package) in packages.iter().enumerate() {
            for (feature, items) in &package.features {
                let Some(feat_idx) = feat_lookup
                    .get(pkg_idx)
                    .and_then(|map| map.get(feature.as_str()))
                    .copied()
                else {
                    continue;
                };
                let mut actions = Vec::with_capacity(items.len());
                for item in items {
                    if let Some((dependency, dep_feature)) = item.split_once('/') {
                        let (key, weak) = dependency
                            .strip_suffix('?')
                            .map_or((dependency, false), |key| (key, true));
                        if let Some(dep_idx) = dep_key_to_idx
                            .get(pkg_idx)
                            .and_then(|map| map.get(key))
                            .copied()
                            && let Some(target_pkg) = deps.get(dep_idx).map(|d| d.target_pkg)
                        {
                            let target_feat = intern_feature(
                                &mut feat_lookup,
                                &mut feat_actions,
                                target_pkg,
                                dep_feature,
                            );
                            if weak {
                                if let Some(dep) = deps.get_mut(dep_idx) {
                                    dep.weak_waiters.push((feat_idx, target_feat));
                                }
                                actions.push(FeatureAction::WeakDepFeature {
                                    dep_idx,
                                    target_feat,
                                });
                            } else {
                                actions.push(FeatureAction::StrongDepFeature {
                                    dep_idx,
                                    target_feat,
                                });
                            }
                        }
                    } else if let Some(key) = item.strip_prefix("dep:") {
                        if let Some(dep_idx) = dep_key_to_idx
                            .get(pkg_idx)
                            .and_then(|map| map.get(key))
                            .copied()
                        {
                            actions.push(FeatureAction::ActivateDep(dep_idx));
                        }
                    } else {
                        let target_feat =
                            intern_feature(&mut feat_lookup, &mut feat_actions, pkg_idx, item);
                        actions.push(FeatureAction::ActivateFeature(target_feat));
                    }
                }
                if let Some(slot) = feat_actions.get_mut(feat_idx) {
                    *slot = actions;
                }
            }
        }

        // Collect all interned test-double features in exact `(package_id, feature)` order.
        let mut test_double_entries: Vec<(usize, &'a str, usize)> = Vec::new();
        for (pkg_idx, map) in feat_lookup.iter().enumerate() {
            for (&feat_name, &feat_idx) in map {
                if is_test_double_feature(feat_name) {
                    test_double_entries.push((pkg_idx, feat_name, feat_idx));
                }
            }
        }
        test_double_entries.sort_unstable_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        let test_double_features = test_double_entries
            .into_iter()
            .map(|(_, feat_name, feat_idx)| (feat_idx, feat_name))
            .collect();

        Self {
            pkg_id_to_idx,
            pkg_default_feat,
            pkg_non_optional_deps,
            deps,
            feat_actions,
            test_double_features,
        }
    }

    #[doc(hidden)]
    pub fn feature_test_double_hits(&self, root: &Package) -> BTreeMap<String, String> {
        const INACTIVE: u32 = u32::MAX;
        const ACTIVE_NO_EVIDENCE: u32 = u32::MAX - 1;

        let Some(&root_pkg_idx) = self.pkg_id_to_idx.get(root.id.as_str()) else {
            return BTreeMap::new();
        };

        let mut evidence_strings = Vec::new();
        let root_default = self.pkg_default_feat.get(root_pkg_idx).copied().flatten();
        if root_default.is_some() {
            evidence_strings.push("default feature closure".to_owned());
        }
        if let Some(non_opt) = self.pkg_non_optional_deps.get(root_pkg_idx) {
            for &(_, dep_pkg_name) in non_opt {
                evidence_strings.push(format!("normal/build dependency {dep_pkg_name}"));
            }
        }
        evidence_strings.sort();
        evidence_strings.dedup();

        let evidence_id = |label: &str| -> u32 {
            evidence_strings
                .binary_search_by(|item| item.as_str().cmp(label))
                .ok()
                .and_then(|idx| u32::try_from(idx).ok())
                .unwrap_or(ACTIVE_NO_EVIDENCE)
        };

        let root_non_opt_evidence: Vec<(usize, u32)> = self
            .pkg_non_optional_deps
            .get(root_pkg_idx)
            .map(|non_opt| {
                non_opt
                    .iter()
                    .map(|&(dep_idx, dep_pkg_name)| {
                        let label = format!("normal/build dependency {dep_pkg_name}");
                        (dep_idx, evidence_id(&label))
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut pkg_state = vec![INACTIVE; self.pkg_default_feat.len()];
        let mut dep_state = vec![INACTIVE; self.deps.len()];
        let mut feat_state = vec![INACTIVE; self.feat_actions.len()];

        let mut pkg_queue = Vec::new();
        let mut dep_queue = Vec::new();
        let mut feat_queue = Vec::new();

        let update = |states: &mut [u32], queue: &mut Vec<usize>, idx: usize, new_state: u32| {
            if let Some(slot) = states.get_mut(idx)
                && new_state < *slot
            {
                *slot = new_state;
                queue.push(idx);
            }
        };

        update(
            &mut pkg_state,
            &mut pkg_queue,
            root_pkg_idx,
            ACTIVE_NO_EVIDENCE,
        );
        if let Some(default_feat) = root_default {
            update(
                &mut feat_state,
                &mut feat_queue,
                default_feat,
                evidence_id("default feature closure"),
            );
        }

        while !pkg_queue.is_empty() || !dep_queue.is_empty() || !feat_queue.is_empty() {
            while let Some(pkg_idx) = pkg_queue.pop() {
                let state = pkg_state.get(pkg_idx).copied().unwrap_or(INACTIVE);
                if state == INACTIVE {
                    continue;
                }
                if pkg_idx == root_pkg_idx {
                    for &(dep_idx, ev) in &root_non_opt_evidence {
                        update(&mut dep_state, &mut dep_queue, dep_idx, ev);
                    }
                } else if let Some(non_opt) = self.pkg_non_optional_deps.get(pkg_idx) {
                    for &(dep_idx, _) in non_opt {
                        update(&mut dep_state, &mut dep_queue, dep_idx, state);
                    }
                }
            }

            while let Some(dep_idx) = dep_queue.pop() {
                let state = dep_state.get(dep_idx).copied().unwrap_or(INACTIVE);
                if state == INACTIVE {
                    continue;
                }
                if let Some(dep) = self.deps.get(dep_idx) {
                    update(&mut pkg_state, &mut pkg_queue, dep.target_pkg, state);
                    for &target_feat in &dep.features {
                        update(&mut feat_state, &mut feat_queue, target_feat, state);
                    }
                    for &(waiter_feat, target_feat) in &dep.weak_waiters {
                        let waiter_state = feat_state.get(waiter_feat).copied().unwrap_or(INACTIVE);
                        if waiter_state != INACTIVE {
                            update(&mut feat_state, &mut feat_queue, target_feat, waiter_state);
                        }
                    }
                }
            }

            while let Some(feat_idx) = feat_queue.pop() {
                let state = feat_state.get(feat_idx).copied().unwrap_or(INACTIVE);
                if state == INACTIVE {
                    continue;
                }
                if let Some(actions) = self.feat_actions.get(feat_idx) {
                    for action in actions {
                        match *action {
                            FeatureAction::ActivateDep(dep_idx) => {
                                update(&mut dep_state, &mut dep_queue, dep_idx, state);
                            }
                            FeatureAction::ActivateFeature(target_feat) => {
                                update(&mut feat_state, &mut feat_queue, target_feat, state);
                            }
                            FeatureAction::StrongDepFeature {
                                dep_idx,
                                target_feat,
                            } => {
                                update(&mut dep_state, &mut dep_queue, dep_idx, state);
                                update(&mut feat_state, &mut feat_queue, target_feat, state);
                            }
                            FeatureAction::WeakDepFeature {
                                dep_idx,
                                target_feat,
                            } => {
                                if dep_state.get(dep_idx).copied().unwrap_or(INACTIVE) != INACTIVE {
                                    update(&mut feat_state, &mut feat_queue, target_feat, state);
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut hits = BTreeMap::new();
        for &(feat_idx, feat_name) in &self.test_double_features {
            let state = feat_state.get(feat_idx).copied().unwrap_or(INACTIVE);
            if state < ACTIVE_NO_EVIDENCE
                && let Some(ev) = usize::try_from(state)
                    .ok()
                    .and_then(|idx| evidence_strings.get(idx))
            {
                hits.entry(feat_name.to_owned())
                    .or_insert_with(|| ev.clone());
            }
        }
        hits
    }
}
