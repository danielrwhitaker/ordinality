//! Shared DAG, LCA, and revision-integration helpers for `ord rebase`,
//! `ord merge`, and `ord duplicate`.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ConflictOrigin, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::commands::log_helpers::{device_key, RepoRevsetContext};
use crate::commands::save_helpers::id_prefix;
use crate::display::escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::revset;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge::{self, TreeMergeResult};

/// Maximum recursion depth for virtual merge-base construction during
/// criss-cross merges before falling back to deterministic LCA selection.
const MAX_VIRTUAL_BASE_DEPTH: usize = 8;

/// Wrapper ordering [`ObjectId`] values deterministically by digest bytes.
#[derive(Clone, PartialEq, Eq)]
struct DigestOrder(ObjectId);

impl Ord for DigestOrder {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .digest()
            .cmp(other.0.digest())
            .then_with(|| self.0.alg().name().cmp(other.0.alg().name()))
    }
}

impl PartialOrd for DigestOrder {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Loads the current [`View`] from the object store.
pub fn load_current_view(store: &dyn ObjectStore, idx: &OpIndex) -> Result<View, CliError> {
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "command needs the init operation first",
        ))?;
    Ok(View::decode(&store.get(&view_id)?).map_err(KernelError::from)?)
}

/// Loads one [`Change`] object from `store`.
pub fn load_change(store: &dyn ObjectStore, id: &ObjectId) -> Result<Change, CliError> {
    crate::helpers::load_change_from_store(store, id)
}

/// Returns the canonical empty [`Tree`] ID, storing it in `store` if needed.
pub fn empty_tree_id(store: &dyn ObjectStore) -> Result<ObjectId, CliError> {
    let encoded = Tree::empty().encode()?;
    Ok(store.put(&encoded)?)
}

/// Wraps a failure after an automatic snapshot so the user knows the snapshot
/// Op_ID (Requirement 18.4).
pub fn after_snapshot(snapshot_op: Option<&ObjectId>, err: CliError) -> CliError {
    match snapshot_op {
        Some(op) => CliError::RecordedThenFailed {
            op: id_prefix(op),
            source: Box::new(err),
        },
        None => err,
    }
}

/// Short revision display prefix (12 hex digits).
pub fn rev_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    hex.chars().take(12).collect()
}

/// Resolves a revset expression to one or more revisions in deterministic
/// topological order (parents before children).
pub fn resolve_revisions(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    exprs: &[String],
) -> Result<Vec<ObjectId>, CliError> {
    let mut resolver = revset::RevsetResolver::with_view(repo, store, idx, Some(view));
    let mut ordered = Vec::new();
    let mut seen = HashSet::new();
    let mut ctx: Option<RepoRevsetContext<'_>> = None;
    for expr in exprs {
        // Prefer direct single-revision resolution first when the expression
        // resolves to one revision, preserving the user's argument order.
        if let Ok(single) = resolver.resolve(expr) {
            if seen.insert(single.clone()) {
                ordered.push(single);
            }
            continue;
        }
        let listing = match &mut ctx {
            Some(listing) => listing,
            None => ctx.insert(RepoRevsetContext::open(repo, idx, |r| {
                crate::keys::device_key_store()
                    .and_then(|store| device_key(r, &store))
                    .ok()
                    .flatten()
                    .map(|(id, _)| id)
            })?),
        };
        let set = resolver.resolve_set(expr, listing)?;
        if set.is_empty() {
            return Err(CliError::UnknownRevision(expr.clone()));
        }
        let sorted = topo_sort(store, &set)?;
        for rev in sorted {
            if seen.insert(rev.clone()) {
                ordered.push(rev);
            }
        }
    }
    Ok(ordered)
}

/// Resolves a single revision expression, failing if it matches zero or
/// multiple revisions.
pub fn resolve_single(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    expr: &str,
) -> Result<ObjectId, CliError> {
    let mut resolver = revset::RevsetResolver::with_view(repo, store, idx, Some(view));
    if let Ok(single) = resolver.resolve(expr) {
        return Ok(single);
    }
    let mut ctx = RepoRevsetContext::open(repo, idx, |r| {
        crate::keys::device_key_store()
            .and_then(|store| device_key(r, &store))
            .ok()
            .flatten()
            .map(|(id, _)| id)
    })?;
    let set = resolver.resolve_set(expr, &mut ctx)?;
    let mut iter = set.into_iter();
    match (iter.next(), iter.next()) {
        (Some(only), None) => Ok(only),
        (None, _) => Err(CliError::UnknownRevision(expr.to_owned())),
        (Some(_), Some(_)) => Err(CliError::Integrate(format!(
            "revset '{}' matched multiple revisions; specify a single revision",
            escape(expr.as_bytes())
        ))),
    }
}

/// Refuses to integrate a revision whose tree already contains an unresolved
/// [`EntryKind::Conflict`](pqvcs_kernel::history::EntryKind::Conflict).
pub fn ensure_no_existing_conflicts(
    cache: &mut TreeCache<'_>,
    clean_trees: &mut HashSet<ObjectId>,
    rev_id: &ObjectId,
    change: &Change,
    working_copy: &ObjectId,
    verb: &str,
) -> Result<(), CliError> {
    if let Some(path) =
        tree_merge::first_conflict_path_with_cache(cache, clean_trees, &change.tree)?
    {
        let prefix = rev_prefix(rev_id);
        let hint_cmd = if rev_id == working_copy {
            "ord resolve --list".to_owned()
        } else {
            format!("ord resolve -r {prefix} --list")
        };
        return Err(CliError::Integrate(format!(
            "cannot {verb} revision {prefix} because it contains an unresolved conflict at {}; run '{hint_cmd}' first",
            escape(&path)
        )));
    }
    Ok(())
}

/// Formats the conflict list and revision-targeted `ord resolve` hint for
/// `ord rebase`, `ord merge`, and `ord duplicate`.
pub fn format_conflict_summary(
    conflicted_revs: &[(ObjectId, Vec<Vec<u8>>)],
    working_copy: &ObjectId,
) -> String {
    if conflicted_revs.is_empty() {
        return String::new();
    }
    let first_non_wc = conflicted_revs
        .iter()
        .find(|(rev, _)| rev != working_copy)
        .map(|(rev, _)| rev);

    let mut out = String::from("conflicts:\n");
    if first_non_wc.is_some() {
        for (rev, paths) in conflicted_revs {
            let prefix = rev_prefix(rev);
            for path in paths {
                out.push_str(&format!("  {} (in {prefix})\n", escape(path)));
            }
        }
    } else {
        for (_, paths) in conflicted_revs {
            for path in paths {
                out.push_str(&format!("  {}\n", escape(path)));
            }
        }
    }

    if let Some(rev) = first_non_wc {
        let prefix = rev_prefix(rev);
        out.push_str(&format!(
            "hint: run 'ord resolve -r {prefix} --list' to inspect or 'ord resolve -r {prefix} --take <side> <path>' to resolve\n"
        ));
    } else {
        out.push_str(
            "hint: run 'ord resolve --list' to inspect or 'ord resolve --take <side> <path>' to resolve\n",
        );
    }
    out
}

/// Formats deduplicated conflicted paths for `--dry-run` previews without
/// referencing simulated revision IDs that were never persisted.
pub fn format_dry_run_conflicts(conflicted_revs: &[(ObjectId, Vec<Vec<u8>>)]) -> String {
    let mut paths: Vec<&[u8]> = conflicted_revs
        .iter()
        .flat_map(|(_, rev_paths)| rev_paths.iter().map(Vec::as_slice))
        .collect();
    paths.sort();
    paths.dedup();
    if paths.is_empty() {
        return String::new();
    }
    let mut out = String::from("conflicts:\n");
    for path in paths {
        out.push_str(&format!("  {}\n", escape(path)));
    }
    out
}

/// Builds a deterministic parent -> sorted-children map for all revisions
/// reachable from `view`.
pub fn reachable_children(
    store: &dyn ObjectStore,
    view: &View,
) -> Result<HashMap<ObjectId, Vec<ObjectId>>, CliError> {
    let reachable = revset::all_reachable_with(store, Some(view))?;
    let mut children: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for rev in &reachable {
        let change = load_change(store, rev)?;
        for parent in change.parents {
            children.entry(parent).or_default().push(rev.clone());
        }
    }
    for list in children.values_mut() {
        list.sort_by(|a, b| a.digest().cmp(b.digest()));
        list.dedup();
    }
    Ok(children)
}

/// Returns all strict descendants of `seeds` within `children`.
pub fn descendants_of(
    seeds: impl IntoIterator<Item = ObjectId>,
    children: &HashMap<ObjectId, Vec<ObjectId>>,
) -> HashSet<ObjectId> {
    let mut out = HashSet::new();
    let mut queue: VecDeque<ObjectId> = seeds.into_iter().collect();
    while let Some(cur) = queue.pop_front() {
        if let Some(kids) = children.get(&cur) {
            for kid in kids {
                if out.insert(kid.clone()) {
                    queue.push_back(kid.clone());
                }
            }
        }
    }
    out
}

/// Topologically sorts `revs` (parents before children) with deterministic
/// tie-breaking by revision digest in O(V log V + E) time.
pub fn topo_sort(
    store: &dyn ObjectStore,
    revs: &HashSet<ObjectId>,
) -> Result<Vec<ObjectId>, CliError> {
    topo_sort_with(revs, |rev| Ok(load_change(store, rev)?.parents))
}

fn topo_sort_with<F>(revs: &HashSet<ObjectId>, mut parents_of: F) -> Result<Vec<ObjectId>, CliError>
where
    F: FnMut(&ObjectId) -> Result<Vec<ObjectId>, CliError>,
{
    let mut indegree: HashMap<ObjectId, usize> = HashMap::with_capacity(revs.len());
    let mut forward: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for rev in revs {
        indegree.entry(rev.clone()).or_insert(0);
        for parent in parents_of(rev)? {
            if revs.contains(&parent) {
                forward.entry(parent).or_default().push(rev.clone());
                if let Some(deg) = indegree.get_mut(rev) {
                    *deg = deg.saturating_add(1);
                }
            }
        }
    }

    let mut ready: BinaryHeap<Reverse<DigestOrder>> = indegree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(id, _)| Reverse(DigestOrder(id.clone())))
        .collect();

    let mut ordered = Vec::with_capacity(revs.len());
    while let Some(Reverse(DigestOrder(next))) = ready.pop() {
        ordered.push(next.clone());
        if let Some(kids) = forward.get(&next) {
            for kid in kids {
                if let Some(deg) = indegree.get_mut(kid) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.push(Reverse(DigestOrder(kid.clone())));
                    }
                }
            }
        }
    }

    if ordered.len() != revs.len() {
        return Err(CliError::Integrate(
            "revision graph contains a cycle".to_owned(),
        ));
    }
    Ok(ordered)
}

/// Deduplicates `ids` while preserving their first-seen order.
pub fn dedup_preserving_order(ids: Vec<ObjectId>) -> Vec<ObjectId> {
    let mut seen = HashSet::with_capacity(ids.len());
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if seen.insert(id.clone()) {
            out.push(id);
        }
    }
    out
}

/// Computes the lowest common ancestors (maximal common ancestors) of `a` and
/// `b`, sorted deterministically.
pub fn find_lcas(
    store: &dyn ObjectStore,
    a: &ObjectId,
    b: &ObjectId,
) -> Result<Vec<ObjectId>, CliError> {
    let anc_a = revset::ancestors_of_with(store, [a.clone()])?;
    let anc_b = revset::ancestors_of_with(store, [b.clone()])?;
    let common: HashSet<ObjectId> = anc_a.intersection(&anc_b).cloned().collect();
    if common.is_empty() {
        return Ok(Vec::new());
    }

    // Any node in `common` that is a parent of another node in `common` is a
    // strict ancestor of another common ancestor, so it is not minimal/lowest.
    let mut non_lca = HashSet::new();
    for rev in &common {
        let change = load_change(store, rev)?;
        for parent in change.parents {
            if common.contains(&parent) {
                non_lca.insert(parent);
            }
        }
    }

    let mut lcas: Vec<ObjectId> = common.difference(&non_lca).cloned().collect();
    lcas.sort_by(|x, y| x.digest().cmp(y.digest()));
    Ok(lcas)
}

/// Computes the merge-base [`Tree`] for two revisions `a` and `b`.
///
/// - 0 LCAs (disjoint histories): returns the empty tree.
/// - 1 LCA: returns that LCA's tree.
/// - Multiple LCAs (criss-cross merge): constructs a bounded recursive virtual
///   merge base across the LCAs so edits are never silently dropped; falls back
///   to deterministic selection if recursion exceeds `MAX_VIRTUAL_BASE_DEPTH`.
pub fn merge_base_tree(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    a: &ObjectId,
    b: &ObjectId,
) -> Result<ObjectId, CliError> {
    merge_base_tree_depth(cache, hash_alg, a, b, 0)
}

fn merge_base_tree_depth(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    a: &ObjectId,
    b: &ObjectId,
    depth: usize,
) -> Result<ObjectId, CliError> {
    let store = cache.store();
    let lcas = find_lcas(store, a, b)?;
    let Some(first) = lcas.first() else {
        return empty_tree_id(store);
    };
    if lcas.len() == 1 || depth >= MAX_VIRTUAL_BASE_DEPTH {
        return Ok(load_change(store, first)?.tree);
    }

    let mut acc_tree = load_change(store, first)?.tree;
    let mut acc_rev = first.clone();
    for next_lca in lcas.iter().skip(1) {
        let sub_base =
            merge_base_tree_depth(cache, hash_alg, &acc_rev, next_lca, depth.saturating_add(1))?;
        let next_tree = load_change(cache.store(), next_lca)?.tree;
        let merged = tree_merge::merge_trees_with_cache(
            cache,
            hash_alg,
            &sub_base,
            &acc_tree,
            &next_tree,
            ConflictOrigin::Merge,
        )?;
        acc_tree = merged.tree;
        acc_rev = next_lca.clone();
    }
    Ok(acc_tree)
}

/// Computes the effective combined [`Tree`] of a parent list `parents`:
/// - 0 parents: empty tree
/// - 1 parent: that parent's tree
/// - 2+ parents: sequentially merges parent trees using their merge bases
pub fn parents_tree(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    parents: &[ObjectId],
    origin: ConflictOrigin,
) -> Result<TreeMergeResult, CliError> {
    let store = cache.store();
    match parents {
        [] => Ok(TreeMergeResult {
            tree: empty_tree_id(store)?,
            conflicts: Vec::new(),
        }),
        [only] => Ok(TreeMergeResult {
            tree: load_change(store, only)?.tree,
            conflicts: Vec::new(),
        }),
        [first, rest @ ..] => {
            let mut acc_tree = load_change(store, first)?.tree;
            let mut acc_conflicts = Vec::new();
            let mut prev_rev = first.clone();
            for next in rest {
                let base = merge_base_tree(cache, hash_alg, &prev_rev, next)?;
                let next_tree = load_change(cache.store(), next)?.tree;
                let merged = tree_merge::merge_trees_with_cache(
                    cache, hash_alg, &base, &acc_tree, &next_tree, origin,
                )?;
                acc_tree = merged.tree;
                acc_conflicts.extend(merged.conflicts);
                prev_rev = next.clone();
            }
            acc_conflicts.sort();
            acc_conflicts.dedup();
            Ok(TreeMergeResult {
                tree: acc_tree,
                conflicts: acc_conflicts,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oid(n: u32) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, &n.to_le_bytes())
    }

    #[test]
    fn topo_sort_matches_deterministic_digest_order_on_large_dag() {
        // Build a 1,200-node layered DAG with fan-out and diamond merges.
        let layers = 40u32;
        let width = 30u32;
        let mut parents: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
        let mut ids: Vec<Vec<ObjectId>> = Vec::new();

        for layer in 0..layers {
            let mut row = Vec::new();
            for col in 0..width {
                let id = oid(layer * width + col);
                let mut p = Vec::new();
                if layer > 0 {
                    let prev = &ids[(layer - 1) as usize];
                    p.push(prev[col as usize].clone());
                    p.push(prev[((col + 1) % width) as usize].clone());
                }
                parents.insert(id.clone(), p);
                row.push(id);
            }
            ids.push(row);
        }

        let revs: HashSet<ObjectId> = parents.keys().cloned().collect();
        let actual = topo_sort_with(&revs, |id| Ok(parents[id].clone())).unwrap();
        assert_eq!(actual.len(), revs.len());

        // Verify every parent precedes its children and tie-breaking picks the
        // smallest available digest at every step.
        let pos: HashMap<&ObjectId, usize> =
            actual.iter().enumerate().map(|(i, id)| (id, i)).collect();
        for (node, ps) in &parents {
            for p in ps {
                assert!(
                    pos[p] < pos[node],
                    "parent must appear before child in topo_sort"
                );
            }
        }

        // Compare against reference Vec-sorted Kahn's algorithm.
        let mut indeg: HashMap<ObjectId, usize> = revs.iter().map(|id| (id.clone(), 0)).collect();
        let mut fwd: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
        for (node, ps) in &parents {
            for p in ps {
                fwd.entry(p.clone()).or_default().push(node.clone());
                *indeg.get_mut(node).unwrap() += 1;
            }
        }
        let mut ready: Vec<ObjectId> = indeg
            .iter()
            .filter(|&(_, &d)| d == 0)
            .map(|(id, _)| id.clone())
            .collect();
        ready.sort_by(|a, b| a.digest().cmp(b.digest()));
        let mut expected = Vec::with_capacity(revs.len());
        while !ready.is_empty() {
            let next = ready.remove(0);
            expected.push(next.clone());
            if let Some(kids) = fwd.get(&next) {
                for kid in kids {
                    let d = indeg.get_mut(kid).unwrap();
                    *d -= 1;
                    if *d == 0 {
                        ready.push(kid.clone());
                    }
                }
                ready.sort_by(|a, b| a.digest().cmp(b.digest()));
            }
        }
        assert_eq!(actual, expected);
    }

    #[test]
    fn topo_sort_detects_cycles() {
        let a = oid(1);
        let b = oid(2);
        let c = oid(3);
        let mut parents = HashMap::new();
        parents.insert(a.clone(), vec![c.clone()]);
        parents.insert(b.clone(), vec![a.clone()]);
        parents.insert(c.clone(), vec![b.clone()]);
        let revs: HashSet<ObjectId> = [a, b, c].into_iter().collect();

        let err = topo_sort_with(&revs, |id| Ok(parents[id].clone())).unwrap_err();
        assert!(err.to_string().contains("cycle"));
    }
}
