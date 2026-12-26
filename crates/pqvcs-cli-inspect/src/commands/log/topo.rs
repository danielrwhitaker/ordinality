use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::ops::OpIndex;

use super::ensure_change_cached;

/// Finds nearest ancestors of `id` that belong to `selected` strictly within
/// already-explored nodes (`expanded`), never reading additional `Change`
/// objects from disk.
pub(super) fn find_effective_parents_within_explored(
    id: &ObjectId,
    selected: &HashSet<ObjectId>,
    expanded: &HashSet<ObjectId>,
    changes: &HashMap<ObjectId, Change>,
) -> Vec<ObjectId> {
    let direct_parents = changes.get(id).map_or_else(Vec::new, |c| c.parents.clone());
    let mut visited: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = direct_parents.into_iter().collect();
    let mut result: Vec<ObjectId> = Vec::new();
    while let Some(cand) = queue.pop_front() {
        if !visited.insert(cand.clone()) {
            continue;
        }
        if selected.contains(&cand) {
            result.push(cand);
            continue;
        }
        if !expanded.contains(&cand) {
            continue;
        }
        if let Some(change) = changes.get(&cand) {
            for p in &change.parents {
                if !visited.contains(p) {
                    queue.push_back(p.clone());
                }
            }
        }
    }
    result
}

/// Finds nearest ancestors of `id` that belong to `selected`, preserving
/// `Change.parents` order and avoiding transitive walk past selected nodes.
pub(super) fn find_effective_parents(
    store: &impl ObjectStore,
    id: &ObjectId,
    selected: &HashSet<ObjectId>,
    changes: &mut HashMap<ObjectId, Change>,
) -> Result<Vec<ObjectId>, CliError> {
    let direct_parents = changes.get(id).map_or_else(Vec::new, |c| c.parents.clone());
    let mut visited: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = direct_parents.into_iter().collect();
    let mut result: Vec<ObjectId> = Vec::new();
    while let Some(cand) = queue.pop_front() {
        if !visited.insert(cand.clone()) {
            continue;
        }
        if selected.contains(&cand) {
            result.push(cand);
            continue;
        }
        ensure_change_cached(store, &cand, changes)?;
        if let Some(change) = changes.get(&cand) {
            for p in change.parents.clone() {
                if !visited.contains(&p) {
                    queue.push_back(p);
                }
            }
        }
    }
    Ok(result)
}

pub(super) fn make_topo_key(
    id: &ObjectId,
    changes: &HashMap<ObjectId, Change>,
    idx: &OpIndex,
    working_copy: Option<&ObjectId>,
) -> Result<TopoKey, CliError> {
    Ok(TopoKey {
        time: changes.get(id).map_or(0, |c| c.time),
        is_working_copy: working_copy == Some(id),
        op_position: idx.creator(id)?.map(|op| op.position),
        id: id.clone(),
    })
}

#[derive(Clone, Eq, PartialEq)]
pub(super) struct TopoKey {
    pub(super) time: u64,
    pub(super) is_working_copy: bool,
    pub(super) op_position: Option<usize>,
    pub(super) id: ObjectId,
}

impl Ord for TopoKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.time
            .cmp(&other.time)
            .then_with(|| self.is_working_copy.cmp(&other.is_working_copy))
            .then_with(|| self.op_position.cmp(&other.op_position))
            .then_with(|| self.id.digest().cmp(other.id.digest()))
    }
}

impl PartialOrd for TopoKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Deterministic topological sort (children before parents) using Kahn's
/// algorithm with a max-heap keyed by timestamp, working-copy status,
/// operation-log position, and Object_ID digest.
pub(super) fn topo_sort_revisions(
    selected: &HashSet<ObjectId>,
    effective_parents: &HashMap<ObjectId, Vec<ObjectId>>,
    changes: &HashMap<ObjectId, Change>,
    idx: &OpIndex,
    working_copy: Option<&ObjectId>,
) -> Result<Vec<ObjectId>, CliError> {
    let mut in_degree: HashMap<ObjectId, usize> = HashMap::with_capacity(selected.len());
    for id in selected {
        in_degree.insert(id.clone(), 0);
    }
    for parents in effective_parents.values() {
        for parent in parents {
            if let Some(deg) = in_degree.get_mut(parent) {
                *deg = deg.saturating_add(1);
            }
        }
    }

    let make_key = |id: &ObjectId| make_topo_key(id, changes, idx, working_copy);

    let mut heap: BinaryHeap<TopoKey> = BinaryHeap::new();
    for (id, &deg) in &in_degree {
        if deg == 0 {
            heap.push(make_key(id)?);
        }
    }

    let mut ordered = Vec::with_capacity(selected.len());
    while let Some(key) = heap.pop() {
        let id = key.id;
        ordered.push(id.clone());
        if let Some(parents) = effective_parents.get(&id) {
            for parent in parents {
                if let Some(deg) = in_degree.get_mut(parent) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        heap.push(make_key(parent)?);
                    }
                }
            }
        }
    }

    // Defensive fallback if a damaged repository contains a parent cycle:
    // emit remaining nodes deterministically without looping.
    if ordered.len() < selected.len() {
        let emitted: HashSet<&ObjectId> = ordered.iter().collect();
        let mut remaining: Vec<TopoKey> = selected
            .iter()
            .filter(|id| !emitted.contains(id))
            .map(make_key)
            .collect::<Result<Vec<_>, _>>()?;
        remaining.sort_by(|a, b| b.cmp(a));
        ordered.extend(remaining.into_iter().map(|k| k.id));
    }

    Ok(ordered)
}
