//! Pure-Rust, zero-panic byte-budgeted LRU blob cache for `ord file annotate`.

use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;

/// Default byte budget for cached historical blobs during `blame_dag`.
#[doc(hidden)]
pub const BLAME_BLOB_CACHE_BUDGET_BYTES: usize = 16 * 1024 * 1024;

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct CachedBlob {
    bytes: Rc<Vec<u8>>,
    last_used: u64,
}

/// Pure-Rust, zero-panic byte-budgeted LRU blob cache for `blame_dag`.
///
/// Returns `Rc<Vec<u8>>` handles so a caller can hold both a child blob and a
/// parent blob simultaneously during a diff even if their combined size
/// exceeds `budget_bytes`.
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct BlobCache {
    budget_bytes: usize,
    #[doc(hidden)]
    pub total_bytes: usize,
    tick: u64,
    #[doc(hidden)]
    pub entries: HashMap<ObjectId, CachedBlob>,
    order: VecDeque<(ObjectId, u64)>,
}

impl BlobCache {
    #[doc(hidden)]
    pub fn new(budget_bytes: usize) -> Self {
        Self {
            budget_bytes,
            total_bytes: 0,
            tick: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    pub(super) fn insert(&mut self, id: ObjectId, bytes: Rc<Vec<u8>>) {
        if let Some(entry) = self.entries.get_mut(&id) {
            let tick = self.tick.wrapping_add(1);
            self.tick = tick;
            entry.last_used = tick;
            self.order.push_back((id, tick));
            self.compact_order_if_needed();
            return;
        }
        let len = bytes.len();
        self.evict_for(len);
        let tick = self.next_tick();
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.order.push_back((id.clone(), tick));
        self.entries.insert(
            id,
            CachedBlob {
                bytes,
                last_used: tick,
            },
        );
        self.compact_order_if_needed();
    }

    #[doc(hidden)]
    pub fn get_or_load(
        &mut self,
        store: &dyn ObjectStore,
        id: &ObjectId,
    ) -> Result<Rc<Vec<u8>>, CliError> {
        if let Some(entry) = self.entries.get_mut(id) {
            let bytes = Rc::clone(&entry.bytes);
            let tick = self.tick.wrapping_add(1);
            self.tick = tick;
            entry.last_used = tick;
            self.order.push_back((id.clone(), tick));
            self.compact_order_if_needed();
            return Ok(bytes);
        }

        let bytes = Rc::new(read_file(store, id)?);
        let len = bytes.len();
        self.evict_for(len);
        let tick = self.next_tick();
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.order.push_back((id.clone(), tick));
        self.entries.insert(
            id.clone(),
            CachedBlob {
                bytes: Rc::clone(&bytes),
                last_used: tick,
            },
        );
        self.compact_order_if_needed();
        Ok(bytes)
    }

    fn evict_for(&mut self, incoming_len: usize) {
        while !self.entries.is_empty()
            && self.total_bytes.saturating_add(incoming_len) > self.budget_bytes
        {
            if !self.evict_one() {
                break;
            }
        }
    }

    fn evict_one(&mut self) -> bool {
        while let Some((cand_id, cand_tick)) = self.order.pop_front() {
            if self
                .entries
                .get(&cand_id)
                .is_some_and(|entry| entry.last_used == cand_tick)
                && let Some(removed) = self.entries.remove(&cand_id)
            {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
                return true;
            }
        }
        if let Some(oldest_id) = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(k, _)| k.clone())
            && let Some(removed) = self.entries.remove(&oldest_id)
        {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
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
            .map(|(id, entry)| (entry.last_used, id.clone()))
            .collect();
        live.sort_unstable_by_key(|(last_used, _)| *last_used);
        self.order.clear();
        for (last_used, id) in live {
            self.order.push_back((id, last_used));
        }
    }
}
