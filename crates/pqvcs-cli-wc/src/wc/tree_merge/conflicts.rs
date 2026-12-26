//! Conflict-path discovery helpers for [`crate::wc::tree_merge`].

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

use crate::wc::tree::{join, TreeBudget, TreeCache, TreeStats};
use pqvcs_cli_core::error::CliError;

/// Returns the first conflicted path found in `tree_id` in byte-lexicographical
/// order, or `None` if clean.
pub fn first_conflict_path(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<Option<Vec<u8>>, CliError> {
    let mut cache = TreeCache::new(store);
    let mut clean_trees = HashSet::new();
    first_conflict_path_with_cache(&mut cache, &mut clean_trees, tree_id)
}

/// Depth-first pre-order tree walk that stops at the first [`EntryKind::Conflict`]
/// in byte-lexicographical path order and memoizes conflict-free directory
/// [`ObjectId`] values in `clean_trees`.
pub fn first_conflict_path_with_cache(
    cache: &mut TreeCache<'_>,
    clean_trees: &mut HashSet<ObjectId>,
    tree_id: &ObjectId,
) -> Result<Option<Vec<u8>>, CliError> {
    if clean_trees.contains(tree_id) {
        return Ok(None);
    }
    let tree = cache.load(tree_id)?;
    let mut budget = TreeBudget::default();
    let found = first_conflict_in_tree(cache, clean_trees, tree_id, &tree, b"", &mut budget)?;
    Ok(found)
}

fn first_conflict_in_tree(
    cache: &mut TreeCache<'_>,
    clean_trees: &mut HashSet<ObjectId>,
    tree_id: &ObjectId,
    tree: &Tree,
    prefix: &[u8],
    budget: &mut TreeBudget,
) -> Result<Option<Vec<u8>>, CliError> {
    budget.enter(tree, prefix)?;
    let entries = tree.entries();
    let is_sorted = entries.windows(2).all(|w| match (w.first(), w.get(1)) {
        (Some(a), Some(b)) => cmp_entry_path_order(a, b) != Ordering::Greater,
        _ => true,
    });

    if is_sorted {
        for entry in entries {
            if let Some(found) = visit_conflict_entry(cache, clean_trees, entry, prefix, budget)? {
                return Ok(Some(found));
            }
        }
    } else {
        let mut ordered: Vec<&TreeEntry> = entries.iter().collect();
        ordered.sort_by(|a, b| cmp_entry_path_order(a, b));
        for entry in ordered {
            if let Some(found) = visit_conflict_entry(cache, clean_trees, entry, prefix, budget)? {
                return Ok(Some(found));
            }
        }
    }

    clean_trees.insert(tree_id.clone());
    Ok(None)
}

fn visit_conflict_entry(
    cache: &mut TreeCache<'_>,
    clean_trees: &mut HashSet<ObjectId>,
    entry: &TreeEntry,
    prefix: &[u8],
    budget: &mut TreeBudget,
) -> Result<Option<Vec<u8>>, CliError> {
    if entry.kind == EntryKind::Conflict {
        return Ok(Some(join(prefix, &entry.name)));
    }
    if entry.kind == EntryKind::Directory {
        if clean_trees.contains(&entry.target) {
            return Ok(None);
        }
        if let Some(sub) = cache.try_load(&entry.target)? {
            if sub.entries().is_empty() {
                clean_trees.insert(entry.target.clone());
                return Ok(None);
            }
            let path = join(prefix, &entry.name);
            return first_conflict_in_tree(cache, clean_trees, &entry.target, &sub, &path, budget);
        }
        clean_trees.insert(entry.target.clone());
    }
    Ok(None)
}

/// Orders sibling [`TreeEntry`] values in the same byte-lexicographical order as
/// their expanded full paths (treating directory entries as having a virtual
/// trailing `'/'` so e.g. `foo-bar` precedes `foo/z`).
fn cmp_entry_path_order(a: &TreeEntry, b: &TreeEntry) -> Ordering {
    let a_is_dir = a.kind == EntryKind::Directory;
    let b_is_dir = b.kind == EntryKind::Directory;
    let common = a.name.len().min(b.name.len());
    let a_prefix = a.name.get(..common).unwrap_or_default();
    let b_prefix = b.name.get(..common).unwrap_or_default();
    match a_prefix.cmp(b_prefix) {
        Ordering::Equal => {
            let a_next = a
                .name
                .get(common)
                .copied()
                .or_else(|| a_is_dir.then_some(b'/'));
            let b_next = b
                .name
                .get(common)
                .copied()
                .or_else(|| b_is_dir.then_some(b'/'));
            a_next.cmp(&b_next)
        }
        ord => ord,
    }
}

/// Returns all conflicted paths found in `tree_id`, sorted.
pub fn conflict_paths(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<Vec<Vec<u8>>, CliError> {
    let mut cache = TreeCache::new(store);
    let mut budget = TreeBudget::default();
    let mut clean_trees = HashMap::new();
    let mut out = Vec::new();
    let tree = cache.load(tree_id)?;
    collect_conflict_paths_in_tree(
        &mut cache,
        tree_id,
        &tree,
        b"",
        0,
        &mut budget,
        &mut clean_trees,
        &mut out,
    )?;
    out.sort();
    out.dedup();
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn collect_conflict_paths_in_tree(
    cache: &mut TreeCache<'_>,
    tree_id: &ObjectId,
    tree: &Tree,
    prefix: &[u8],
    depth: usize,
    budget: &mut TreeBudget,
    clean_trees: &mut HashMap<ObjectId, TreeStats>,
    out: &mut Vec<Vec<u8>>,
) -> Result<Option<TreeStats>, CliError> {
    if let Some(&stats) = clean_trees.get(tree_id) {
        budget.charge_stats(stats, depth, prefix.len())?;
        return Ok(Some(stats));
    }
    budget.enter_raw(
        depth,
        prefix.len(),
        tree.entries().iter().map(|entry| entry.name.len()),
    )?;
    let mut stats = Some(TreeStats::default());
    let child_depth = depth.saturating_add(1);
    let sep_prefix_len = prefix.len().saturating_add(usize::from(!prefix.is_empty()));
    for entry in tree.entries() {
        if entry.kind == EntryKind::Conflict {
            out.push(join(prefix, &entry.name));
            stats = None;
        } else if entry.kind == EntryKind::Directory {
            if let Some(&child_stats) = clean_trees.get(&entry.target) {
                let child_prefix_len = sep_prefix_len.saturating_add(entry.name.len());
                budget.charge_stats(child_stats, child_depth, child_prefix_len)?;
                if let Some(ref mut current_stats) = stats {
                    current_stats.add_entry(entry.name.len(), Some(child_stats))?;
                }
            } else if let Some(sub) = cache.try_load(&entry.target)? {
                if !sub.entries().is_empty() {
                    let path = join(prefix, &entry.name);
                    match collect_conflict_paths_in_tree(
                        cache,
                        &entry.target,
                        &sub,
                        &path,
                        child_depth,
                        budget,
                        clean_trees,
                        out,
                    )? {
                        Some(child_stats) => {
                            if let Some(ref mut current_stats) = stats {
                                current_stats.add_entry(entry.name.len(), Some(child_stats))?;
                            }
                        }
                        None => {
                            stats = None;
                        }
                    }
                } else if let Some(ref mut current_stats) = stats {
                    current_stats.add_entry(entry.name.len(), None)?;
                }
            } else if let Some(ref mut current_stats) = stats {
                current_stats.add_entry(entry.name.len(), None)?;
            }
        } else if let Some(ref mut current_stats) = stats {
            current_stats.add_entry(entry.name.len(), None)?;
        }
    }
    if let Some(clean_stats) = stats {
        clean_trees.insert(tree_id.clone(), clean_stats);
    }
    Ok(stats)
}
