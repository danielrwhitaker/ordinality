//! Bounded LRU cache of recently reconstructed delta base payloads, keyed by
//! `(pack_id, offset)`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// Default total memory cap for cached reconstructed delta bases (16 MiB).
pub(crate) const DEFAULT_DELTA_CACHE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum size of a single cached base payload (4 MiB).
const MAX_CACHED_BASE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
struct CachedBaseEntry {
    bytes: Arc<Vec<u8>>,
    last_used: u64,
}

#[derive(Debug)]
struct DeltaBaseCacheInner {
    entries: HashMap<(u64, u64), CachedBaseEntry>,
    total_bytes: usize,
    clock: u64,
}

/// Thread-safe bounded LRU cache of reconstructed delta base payloads.
#[derive(Debug)]
pub(crate) struct DeltaBaseCache {
    max_bytes: usize,
    inner: Mutex<DeltaBaseCacheInner>,
}

impl DeltaBaseCache {
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            inner: Mutex::new(DeltaBaseCacheInner {
                entries: HashMap::new(),
                total_bytes: 0,
                clock: 0,
            }),
        }
    }

    pub(crate) fn get(&self, pack_id: u64, offset: u64) -> Option<Arc<Vec<u8>>> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.clock = inner.clock.saturating_add(1);
        let tick = inner.clock;
        if let Some(entry) = inner.entries.get_mut(&(pack_id, offset)) {
            entry.last_used = tick;
            return Some(Arc::clone(&entry.bytes));
        }
        None
    }

    pub(crate) fn insert(&self, pack_id: u64, offset: u64, bytes: Arc<Vec<u8>>) {
        let len = bytes.len();
        if self.max_bytes == 0 || len > self.max_bytes || len > MAX_CACHED_BASE_BYTES {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.entries.contains_key(&(pack_id, offset)) {
            return;
        }
        while inner.total_bytes.saturating_add(len) > self.max_bytes {
            let evict_key = inner
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| *k);
            match evict_key {
                Some(k) => {
                    if let Some(removed) = inner.entries.remove(&k) {
                        inner.total_bytes = inner.total_bytes.saturating_sub(removed.bytes.len());
                    }
                }
                None => break,
            }
        }
        inner.clock = inner.clock.saturating_add(1);
        let tick = inner.clock;
        inner.total_bytes = inner.total_bytes.saturating_add(len);
        inner.entries.insert(
            (pack_id, offset),
            CachedBaseEntry {
                bytes,
                last_used: tick,
            },
        );
    }

    pub(crate) fn evict_pack(&self, pack_id: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut removed_bytes: usize = 0;
        inner.entries.retain(|(pid, _), entry| {
            if *pid == pack_id {
                removed_bytes = removed_bytes.saturating_add(entry.bytes.len());
                false
            } else {
                true
            }
        });
        inner.total_bytes = inner.total_bytes.saturating_sub(removed_bytes);
    }

    pub(crate) fn clear(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.entries.clear();
        inner.total_bytes = 0;
    }

    #[cfg(debug_assertions)]
    pub(crate) fn total_bytes(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total_bytes
    }

    #[cfg(debug_assertions)]
    pub(crate) fn entry_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }
}
