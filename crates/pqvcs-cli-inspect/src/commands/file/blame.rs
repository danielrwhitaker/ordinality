//! Lazy revision-DAG traversal for `ord blame` / `ord file annotate`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::rc::Rc;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind};
use pqvcs_kernel::store::ObjectStore;

use super::blob_cache::BlobCache;
use super::split_lines;
use crate::commands::file_diff::match_lines;
use crate::commands::file_search::is_binary_content;
use crate::commands::integrate::load_change;
use crate::commands::tree_path::{self, TreeEntry};
use crate::error::CliError;
use crate::wc::tree::TreeCache;

struct BlameNode {
    parents: Vec<ObjectId>,
    blob_id: ObjectId,
}

#[derive(Eq, PartialEq)]
struct QueueItem {
    time: u64,
    rev_id: ObjectId,
}

impl Ord for QueueItem {
    fn cmp(&self, other: &Self) -> Ordering {
        self.time
            .cmp(&other.time)
            .then_with(|| self.rev_id.digest().cmp(other.rev_id.digest()))
            .then_with(|| self.rev_id.alg().name().cmp(other.rev_id.alg().name()))
    }
}

impl PartialOrd for QueueItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Path lookup parameters threaded through the blame DAG walk.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct BlamePath<'a> {
    pub names: &'a [Vec<u8>],
    pub case_insensitive: bool,
}

/// Walks the revision DAG lazily in descending `(change.time, rev_id)` order
/// to attribute every line in `target_range` of `path` at `target_rev` to the
/// revision that introduced it, memoizing `Change`, `Tree`, and `BlameNode`
/// lookups across the invocation.
#[doc(hidden)]
pub fn blame_dag(
    store: &dyn ObjectStore,
    change_cache: &mut HashMap<ObjectId, Rc<Change>>,
    tree_cache: &mut TreeCache<'_>,
    blob_cache: &mut BlobCache,
    target_rev: &ObjectId,
    path: BlamePath<'_>,
    target_range: Range<usize>,
) -> Result<Vec<Option<ObjectId>>, CliError> {
    let blame_len = target_range.end.saturating_sub(target_range.start);
    if blame_len == 0 {
        return Ok(Vec::new());
    }

    let target_change = get_or_load_change(store, change_cache, target_rev)?;

    let mut entry_cache: HashMap<ObjectId, TreeEntry> = HashMap::new();
    let mut nodes: HashMap<ObjectId, BlameNode> = HashMap::new();
    let mut popped: HashSet<ObjectId> = HashSet::new();

    let mut active: HashMap<ObjectId, BTreeMap<usize, Vec<usize>>> = HashMap::new();
    let mut initial_lines: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for line_idx in target_range.clone() {
        initial_lines.insert(line_idx, vec![line_idx.saturating_sub(target_range.start)]);
    }
    active.insert(target_rev.clone(), initial_lines);

    let mut blame: Vec<Option<ObjectId>> = vec![None; blame_len];

    let mut heap: BinaryHeap<QueueItem> = BinaryHeap::new();
    let mut in_heap: HashSet<ObjectId> = HashSet::new();
    in_heap.insert(target_rev.clone());
    heap.push(QueueItem {
        time: target_change.time,
        rev_id: target_rev.clone(),
    });

    while let Some(item) = heap.pop() {
        let rev_id = item.rev_id;
        in_heap.remove(&rev_id);
        if active.is_empty() {
            break;
        }

        let Some(mut pending) = active.remove(&rev_id) else {
            continue;
        };
        if pending.is_empty() {
            continue;
        }

        if !nodes.contains_key(&rev_id) {
            let change = get_or_load_change(store, change_cache, &rev_id)?;
            let Some((kind, blob_id)) =
                get_or_lookup_entry(tree_cache, &mut entry_cache, &rev_id, &change.tree, path)?
            else {
                continue;
            };
            if !matches!(kind, EntryKind::File | EntryKind::Executable) {
                continue;
            }
            let valid_parents = resolve_file_parents(
                store,
                change_cache,
                tree_cache,
                &mut entry_cache,
                &rev_id,
                &change.parents,
                path,
            )?;
            nodes.insert(
                rev_id.clone(),
                BlameNode {
                    parents: valid_parents,
                    blob_id,
                },
            );
        }
        popped.insert(rev_id.clone());

        let Some(node) = nodes.get(&rev_id) else {
            continue;
        };

        // Fast path: if any parent has the exact same blob ObjectId, this revision
        // did not touch the file relative to that parent; forward all lines directly.
        if let Some(same_parent) = node.parents.iter().find(|parent_id| {
            entry_cache
                .get(*parent_id)
                .and_then(|entry| entry.as_ref())
                .is_some_and(|(_, p_blob_id)| *p_blob_id == node.blob_id)
        }) {
            if !is_cycle_edge(&nodes, &popped, &rev_id, same_parent) {
                let entry = active.entry(same_parent.clone()).or_default();
                for (line_idx, targets) in pending {
                    entry.entry(line_idx).or_default().extend(targets);
                }
                enqueue_if_needed(&mut heap, &mut in_heap, change_cache, same_parent);
            }
            continue;
        }

        // Diff against each parent in order; lines matching a parent pass to it.
        if !node.parents.is_empty() {
            let child_bytes = blob_cache.get_or_load(store, &node.blob_id)?;
            if !is_binary_content(&child_bytes) {
                let child_lines = split_lines(&child_bytes);
                for parent_id in &node.parents {
                    if pending.is_empty() {
                        break;
                    }
                    let Some(Some((_, p_blob_id))) = entry_cache.get(parent_id) else {
                        continue;
                    };
                    let parent_bytes = blob_cache.get_or_load(store, p_blob_id)?;
                    if is_binary_content(&parent_bytes) {
                        continue;
                    }
                    let parent_lines = split_lines(&parent_bytes);
                    let matched = match_lines(&parent_lines, &child_lines);
                    let parent_is_cycle = is_cycle_edge(&nodes, &popped, &rev_id, parent_id);
                    let mut forwarded = false;

                    for (parent_line_idx, child_line_idx) in matched {
                        if let Some(targets) = pending.remove(&child_line_idx)
                            && !parent_is_cycle
                        {
                            active
                                .entry(parent_id.clone())
                                .or_default()
                                .entry(parent_line_idx)
                                .or_default()
                                .extend(targets);
                            forwarded = true;
                        }
                    }

                    if forwarded {
                        enqueue_if_needed(&mut heap, &mut in_heap, change_cache, parent_id);
                    }
                }
            }
        }

        // Any lines still pending after checking all parents were introduced by `rev_id`.
        for targets in pending.into_values() {
            for target_idx in targets {
                if let Some(slot) = blame.get_mut(target_idx) {
                    *slot = Some(rev_id.clone());
                }
            }
        }
    }

    // Defensive fallback for damaged repositories with cycles: attribute any
    // remaining unblamed line to `target_rev`.
    for slot in &mut blame {
        if slot.is_none() {
            *slot = Some(target_rev.clone());
        }
    }

    Ok(blame)
}

fn get_or_load_change(
    store: &dyn ObjectStore,
    change_cache: &mut HashMap<ObjectId, Rc<Change>>,
    rev_id: &ObjectId,
) -> Result<Rc<Change>, CliError> {
    if let Some(cached) = change_cache.get(rev_id) {
        return Ok(Rc::clone(cached));
    }
    let loaded = Rc::new(load_change(store, rev_id)?);
    change_cache.insert(rev_id.clone(), Rc::clone(&loaded));
    Ok(loaded)
}

fn get_or_lookup_entry(
    tree_cache: &mut TreeCache<'_>,
    entry_cache: &mut HashMap<ObjectId, TreeEntry>,
    rev_id: &ObjectId,
    tree_id: &ObjectId,
    path: BlamePath<'_>,
) -> Result<TreeEntry, CliError> {
    if let Some(cached) = entry_cache.get(rev_id) {
        return Ok(cached.clone());
    }
    let entry = tree_path::lookup_cached(tree_cache, tree_id, path.names, path.case_insensitive)?;
    entry_cache.insert(rev_id.clone(), entry.clone());
    Ok(entry)
}

fn enqueue_if_needed(
    heap: &mut BinaryHeap<QueueItem>,
    in_heap: &mut HashSet<ObjectId>,
    change_cache: &HashMap<ObjectId, Rc<Change>>,
    rev_id: &ObjectId,
) {
    if in_heap.insert(rev_id.clone()) {
        let time = change_cache.get(rev_id).map_or(0, |c| c.time);
        heap.push(QueueItem {
            time,
            rev_id: rev_id.clone(),
        });
    }
}

/// Returns `true` when forwarding from `child_rev` to `parent_rev` would close
/// a revision cycle in the already-expanded subgraph. Legitimate diamond merges
/// with skewed commit timestamps return `false` because `child_rev` is never
/// reachable from `parent_rev` in an acyclic DAG.
fn is_cycle_edge(
    nodes: &HashMap<ObjectId, BlameNode>,
    popped: &HashSet<ObjectId>,
    child_rev: &ObjectId,
    parent_rev: &ObjectId,
) -> bool {
    if !popped.contains(parent_rev) {
        return false;
    }
    let mut visited: HashSet<&ObjectId> = HashSet::new();
    let mut stack: Vec<&ObjectId> = vec![parent_rev];
    while let Some(curr) = stack.pop() {
        if curr == child_rev {
            return true;
        }
        if !visited.insert(curr) {
            continue;
        }
        if let Some(node) = nodes.get(curr) {
            for next in &node.parents {
                stack.push(next);
            }
        }
    }
    false
}

/// Resolves the nearest ancestor revisions where `names` is a regular or
/// executable file, bridging transparently through `EntryKind::Conflict`
/// ancestors while deduplicating parent edges.
fn resolve_file_parents(
    store: &dyn ObjectStore,
    change_cache: &mut HashMap<ObjectId, Rc<Change>>,
    tree_cache: &mut TreeCache<'_>,
    entry_cache: &mut HashMap<ObjectId, TreeEntry>,
    child_rev: &ObjectId,
    direct_parents: &[ObjectId],
    path: BlamePath<'_>,
) -> Result<Vec<ObjectId>, CliError> {
    let mut valid_parents = Vec::new();
    let mut added_parents: HashSet<ObjectId> = HashSet::new();
    let mut visited_conflicts: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = direct_parents.iter().cloned().collect();

    while let Some(cand_id) = queue.pop_front() {
        if &cand_id == child_rev {
            continue;
        }
        let cand_change = get_or_load_change(store, change_cache, &cand_id)?;
        let Some((p_kind, _)) =
            get_or_lookup_entry(tree_cache, entry_cache, &cand_id, &cand_change.tree, path)?
        else {
            continue;
        };
        match p_kind {
            EntryKind::File | EntryKind::Executable => {
                if added_parents.insert(cand_id.clone()) {
                    valid_parents.push(cand_id);
                }
            }
            EntryKind::Conflict => {
                if visited_conflicts.insert(cand_id) {
                    for gp in &cand_change.parents {
                        queue.push_back(gp.clone());
                    }
                }
            }
            EntryKind::Directory | EntryKind::Symlink | EntryKind::Submodule => {}
        }
    }

    Ok(valid_parents)
}
