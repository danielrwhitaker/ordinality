//! DAG candidate subgraph extraction and balanced-ancestor midpoint selection
//! for `ord bisect`.
//!
//! Works over both linear histories and arbitrary merge DAGs:
//! 1. Computes `good_ancestors`: all revisions reachable from any `good` bound.
//! 2. Verifies `bad` is not in `good_ancestors`.
//! 3. Computes the candidate subgraph: all ancestors of `bad` excluding
//!    `good_ancestors`.
//! 4. For each candidate `v`, computes `anc_count(v)` (the number of subgraph
//!    revisions reachable from `v`, including `v`).
//! 5. Chooses the next testable candidate (`v != bad` and `v` not in `skipped`)
//!    maximizing `min(anc_count(v), N - anc_count(v))`, breaking ties by
//!    `ObjectId` digest bytes ascending for full determinism.

use std::collections::{HashMap, HashSet, VecDeque};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use crate::commands::integrate::load_change;
use crate::error::CliError;

/// Computed bisection state over the revision DAG.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct BisectPlan {
    /// Total number of revisions in the candidate subgraph (including `bad`).
    pub(crate) total_candidates: usize,
    /// Number of testable revisions (`subgraph \ ({bad} U skipped)`).
    pub(crate) testable_candidates: usize,
    /// Estimated remaining steps (`ceil(log2(testable + 1))` when testable > 0).
    pub(crate) estimated_steps: u64,
    /// Resulting decision for the current bisection bounds.
    #[doc(hidden)]
    pub outcome: PlanOutcome,
}

/// Next action derived from the candidate DAG.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum PlanOutcome {
    /// Test this midpoint candidate next.
    NextCandidate(ObjectId),
    /// Only `bad` remains in the candidate subgraph: it is the first bad revision.
    Culprit(ObjectId),
    /// Multiple candidates remain, but all non-`bad` candidates are skipped.
    Ambiguous(Vec<ObjectId>),
}

/// Computes the candidate DAG and selects the next deterministic midpoint.
#[doc(hidden)]
pub fn compute_plan(
    store: &dyn ObjectStore,
    bad: &ObjectId,
    good: &HashSet<ObjectId>,
    skipped: &HashSet<ObjectId>,
) -> Result<BisectPlan, CliError> {
    let mut change_cache: HashMap<ObjectId, Change> = HashMap::new();
    let good_ancestors = collect_ancestors(store, good.iter(), &mut change_cache)?;

    if good_ancestors.contains(bad) {
        return Err(CliError::Bisect(
            "bad revision is equal to or an ancestor of a good revision; no bad revisions exist in this range; choose a newer --bad revision or an older --good revision".to_owned(),
        ));
    }

    // Build candidate subgraph: ancestors of `bad` excluding `good_ancestors`.
    let mut subgraph_parents: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    let mut queue = VecDeque::new();
    queue.push_back(bad.clone());
    subgraph_parents.insert(bad.clone(), Vec::new());

    while let Some(rev) = queue.pop_front() {
        let change = load_change_cached(store, &rev, &mut change_cache)?;
        let mut kept_parents = Vec::new();
        for parent in &change.parents {
            if good_ancestors.contains(parent) {
                continue;
            }
            kept_parents.push(parent.clone());
            if !subgraph_parents.contains_key(parent) {
                subgraph_parents.insert(parent.clone(), Vec::new());
                queue.push_back(parent.clone());
            }
        }
        if let Some(slot) = subgraph_parents.get_mut(&rev) {
            *slot = kept_parents;
        }
    }

    let total = subgraph_parents.len();
    if total <= 1 {
        return Ok(BisectPlan {
            total_candidates: total,
            testable_candidates: 0,
            estimated_steps: 0,
            outcome: PlanOutcome::Culprit(bad.clone()),
        });
    }

    let mut testable: Vec<ObjectId> = subgraph_parents
        .keys()
        .filter(|rev| *rev != bad && !skipped.contains(*rev))
        .cloned()
        .collect();
    testable.sort_by(|a, b| a.digest().cmp(b.digest()));

    if testable.is_empty() {
        let mut remaining: Vec<ObjectId> = subgraph_parents.keys().cloned().collect();
        remaining.sort_by(|a, b| a.digest().cmp(b.digest()));
        return Ok(BisectPlan {
            total_candidates: total,
            testable_candidates: 0,
            estimated_steps: 0,
            outcome: PlanOutcome::Ambiguous(remaining),
        });
    }

    let mut best: Option<(usize, &ObjectId)> = None;
    for candidate in &testable {
        let anc = count_subgraph_ancestors(candidate, &subgraph_parents);
        let complement = total.saturating_sub(anc);
        let weight = anc.min(complement);
        let replace = match best {
            None => true,
            Some((best_weight, best_id)) => {
                weight > best_weight
                    || (weight == best_weight && candidate.digest() < best_id.digest())
            }
        };
        if replace {
            best = Some((weight, candidate));
        }
    }

    let chosen = best
        .map(|(_, id)| id.clone())
        .ok_or_else(|| CliError::Bisect("failed to select a bisect candidate".to_owned()))?;
    let testable_count = testable.len();
    let estimated_steps = estimate_steps(testable_count);

    Ok(BisectPlan {
        total_candidates: total,
        testable_candidates: testable_count,
        estimated_steps,
        outcome: PlanOutcome::NextCandidate(chosen),
    })
}

/// Checks whether `ancestor` is reachable from `descendant` (inclusive).
pub(crate) fn is_ancestor(
    store: &dyn ObjectStore,
    ancestor: &ObjectId,
    descendant: &ObjectId,
) -> Result<bool, CliError> {
    let mut cache = HashMap::new();
    let ancestors = collect_ancestors(store, std::iter::once(descendant), &mut cache)?;
    Ok(ancestors.contains(ancestor))
}

/// Estimated remaining binary-search steps for `testable` candidates.
fn estimate_steps(testable: usize) -> u64 {
    if testable == 0 {
        return 0;
    }
    let n = u64::try_from(testable).unwrap_or(u64::MAX);
    // For testable = 1 -> 1 step, 2..=3 -> 2 steps, 4..=7 -> 3 steps, etc.
    u64::from(n.ilog2()).saturating_add(1)
}

fn collect_ancestors<'a>(
    store: &dyn ObjectStore,
    seeds: impl Iterator<Item = &'a ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    for seed in seeds {
        if visited.insert(seed.clone()) {
            queue.push_back(seed.clone());
        }
    }
    while let Some(rev) = queue.pop_front() {
        let change = load_change_cached(store, &rev, cache)?;
        for parent in &change.parents {
            if visited.insert(parent.clone()) {
                queue.push_back(parent.clone());
            }
        }
    }
    Ok(visited)
}

fn count_subgraph_ancestors(
    start: &ObjectId,
    subgraph_parents: &HashMap<ObjectId, Vec<ObjectId>>,
) -> usize {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(start);
    queue.push_back(start);
    while let Some(node) = queue.pop_front() {
        if let Some(parents) = subgraph_parents.get(node) {
            for parent in parents {
                if visited.insert(parent) {
                    queue.push_back(parent);
                }
            }
        }
    }
    visited.len()
}

fn load_change_cached(
    store: &dyn ObjectStore,
    id: &ObjectId,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<Change, CliError> {
    if let Some(existing) = cache.get(id) {
        return Ok(existing.clone());
    }
    let change = load_change(store, id)?;
    cache.insert(id.clone(), change.clone());
    Ok(change)
}
