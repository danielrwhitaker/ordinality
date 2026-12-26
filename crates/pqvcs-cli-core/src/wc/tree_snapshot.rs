//! Owned snapshot tree-state handoff types shared between working-copy scan
//! and downstream command phases (such as `ord status`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::rc::Rc;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::store::ObjectStore;

use crate::wc::state::Entry;
use crate::wc::tree::TreeCache;

/// Pure-Rust, zero-panic amortized-O(1) entry-capped LRU map.
#[derive(Clone)]
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct BoundedLruMap<V> {
    pub(super) max_entries: usize,
    tick: u64,
    pub(super) entries: HashMap<ObjectId, (V, u64)>,
    order: VecDeque<(ObjectId, u64)>,
}

impl<V> BoundedLruMap<V> {
    #[doc(hidden)]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            tick: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    #[doc(hidden)]
    pub fn get(&mut self, id: &ObjectId) -> Option<&V> {
        let tick = self.next_tick();
        if let Some((_, last_used)) = self.entries.get_mut(id) {
            *last_used = tick;
            self.order.push_back((id.clone(), tick));
            self.compact_order_if_needed();
        }
        self.entries.get(id).map(|(value, _)| value)
    }

    pub(super) fn insert(&mut self, id: ObjectId, value: V) {
        if self.max_entries == 0 {
            return;
        }
        let tick = self.next_tick();
        if let Some((slot, last_used)) = self.entries.get_mut(&id) {
            *slot = value;
            *last_used = tick;
            self.order.push_back((id, tick));
            self.compact_order_if_needed();
            return;
        }
        while self.entries.len() >= self.max_entries {
            if !self.evict_one() {
                break;
            }
        }
        self.order.push_back((id.clone(), tick));
        self.entries.insert(id, (value, tick));
        self.compact_order_if_needed();
    }

    fn evict_one(&mut self) -> bool {
        while let Some((cand_id, cand_tick)) = self.order.pop_front() {
            if self
                .entries
                .get(&cand_id)
                .is_some_and(|(_, last_used)| *last_used == cand_tick)
            {
                self.entries.remove(&cand_id);
                return true;
            }
        }
        if let Some(oldest_id) = self
            .entries
            .iter()
            .min_by_key(|(_, (_, last_used))| *last_used)
            .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_id);
            return true;
        }
        false
    }

    fn compact_order_if_needed(&mut self) {
        let threshold = self.entries.len().saturating_mul(4).max(64);
        if self.order.len() <= threshold {
            return;
        }
        let mut live: Vec<(u64, ObjectId)> = self
            .entries
            .iter()
            .map(|(id, (_, last_used))| (*last_used, id.clone()))
            .collect();
        live.sort_unstable_by_key(|(last_used, _)| *last_used);
        self.order.clear();
        for (last_used, id) in live {
            self.order.push_back((id, last_used));
        }
    }

    #[doc(hidden)]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Owned, LRU-bounded decoded [`Tree`] cache exported from [`super::tree::TreeCache`]
/// for reuse across phases of a single command invocation.
#[derive(Clone)]
pub struct CachedTrees {
    pub(super) trees: BoundedLruMap<Option<Rc<Tree>>>,
}

impl CachedTrees {
    /// Number of cached [`Tree`] entries currently retained.
    pub fn len(&self) -> usize {
        self.trees.len()
    }

    /// Whether no decoded [`Tree`] entries are currently retained.
    pub fn is_empty(&self) -> bool {
        self.trees.len() == 0
    }

    /// Maximum entry capacity enforced by the underlying LRU map.
    pub fn max_entries(&self) -> usize {
        self.trees.max_entries
    }
}

impl std::fmt::Debug for CachedTrees {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedTrees")
            .field("len", &self.trees.len())
            .field("max_entries", &self.trees.max_entries)
            .finish()
    }
}

impl PartialEq for CachedTrees {
    fn eq(&self, other: &Self) -> bool {
        self.trees.max_entries == other.trees.max_entries
            && self.trees.entries.len() == other.trees.entries.len()
            && self.trees.entries.iter().all(|(id, (value, _))| {
                other
                    .trees
                    .entries
                    .get(id)
                    .is_some_and(|(other_value, _)| value == other_value)
            })
    }
}

impl Eq for CachedTrees {}

/// Working-copy tree state retained from a snapshot scan for downstream reuse
/// within the same command invocation (for example, `prepare` -> `status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotTreeState {
    /// Object ID of [`Self::view`] (must match `idx.current_view()` to reuse).
    pub view_id: ObjectId,
    /// Decoded current [`View`].
    pub view: View,
    /// Decoded working-copy [`Change`] (`view.working_copy`).
    pub working_copy: Change,
    /// Flattened working-copy entries under [`super::tree::EmptyDirs::Keep`].
    pub entries: BTreeMap<Vec<u8>, Entry>,
    /// Bounded decoded [`Tree`] cache populated during the snapshot scan.
    pub cached_trees: CachedTrees,
}

impl<'a> TreeCache<'a> {
    /// Creates a [`TreeCache`] backed by `store`, seeded with decoded trees
    /// previously exported via [`Self::into_cached_trees`] while preserving
    /// their `DEFAULT_TREE_CACHE_CAPACITY` LRU bound.
    pub fn with_cached_trees(store: &'a dyn ObjectStore, cached: CachedTrees) -> Self {
        Self::from_cached_trees(store, cached.trees)
    }

    /// Exports the bounded decoded [`Tree`] cache for reuse in a later phase
    /// of the same command invocation.
    pub fn into_cached_trees(self) -> CachedTrees {
        CachedTrees {
            trees: self.into_trees_map(),
        }
    }
}
