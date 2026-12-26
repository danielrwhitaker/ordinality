//! Checkout test-probe counters and instrumentation helpers.

#[cfg(debug_assertions)]
#[inline]
#[doc(hidden)]
pub(crate) fn note_ancestor_lookup() {
    checkout_probe::note_ancestor_lookup();
}

#[cfg(not(debug_assertions))]
#[inline]
#[doc(hidden)]
pub(crate) fn note_ancestor_lookup() {}

#[cfg(debug_assertions)]
#[inline]
#[doc(hidden)]
pub(crate) fn note_file_read() {
    checkout_probe::note_file_read();
}

#[cfg(not(debug_assertions))]
#[inline]
#[doc(hidden)]
pub(crate) fn note_file_read() {}

#[cfg(all(debug_assertions, any(unix, windows)))]
#[inline]
#[doc(hidden)]
pub(crate) fn note_recheck_hit() {
    checkout_probe::note_recheck_hit();
}

#[cfg(all(not(debug_assertions), any(unix, windows)))]
#[inline]
#[doc(hidden)]
pub(crate) fn note_recheck_hit() {}

#[cfg(all(debug_assertions, unix))]
#[inline]
#[doc(hidden)]
pub(crate) fn note_dir_fd_eviction() {
    checkout_probe::note_dir_fd_eviction();
}

#[cfg(all(not(debug_assertions), unix))]
#[inline]
#[doc(hidden)]
pub(crate) fn note_dir_fd_eviction() {}

#[cfg(all(debug_assertions, any(unix, windows)))]
#[inline]
#[doc(hidden)]
pub(crate) fn note_settled_prepass_hit() {
    checkout_probe::note_settled_prepass_hit();
}

#[cfg(all(not(debug_assertions), any(unix, windows)))]
#[inline]
#[doc(hidden)]
pub(crate) fn note_settled_prepass_hit() {}

#[cfg(debug_assertions)]
#[inline]
#[doc(hidden)]
pub(crate) fn note_dir_cache_invalidation() {
    checkout_probe::note_dir_cache_invalidation();
}

#[cfg(not(debug_assertions))]
#[inline]
#[doc(hidden)]
pub(crate) fn note_dir_cache_invalidation() {}

#[cfg(debug_assertions)]
#[inline]
#[doc(hidden)]
pub(crate) fn note_blob_handoff_hit() {
    checkout_probe::note_blob_handoff_hit();
}

#[cfg(not(debug_assertions))]
#[inline]
#[doc(hidden)]
pub(crate) fn note_blob_handoff_hit() {}

#[cfg(debug_assertions)]
#[inline]
#[doc(hidden)]
pub(crate) fn note_blob_handoff_miss() {
    checkout_probe::note_blob_handoff_miss();
}

#[cfg(not(debug_assertions))]
#[inline]
#[doc(hidden)]
pub(crate) fn note_blob_handoff_miss() {}

#[cfg(debug_assertions)]
#[inline]
#[doc(hidden)]
pub(crate) fn note_blob_cache_peak(bytes: usize) {
    checkout_probe::note_blob_cache_peak(bytes);
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[inline]
#[doc(hidden)]
pub(crate) fn note_staged_file_fstat() {
    checkout_probe::note_staged_file_fstat();
}

#[cfg(all(not(debug_assertions), target_os = "linux"))]
#[inline]
#[doc(hidden)]
pub(crate) fn note_staged_file_fstat() {}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub(crate) fn configured_blob_cache_budget() -> (usize, usize) {
    checkout_probe::blob_cache_budget().unwrap_or((
        crate::wc::tree::DEFAULT_BLOB_CACHE_BUDGET,
        crate::wc::tree::DEFAULT_MAX_CACHED_BLOB_BYTES,
    ))
}

#[cfg(not(debug_assertions))]
#[doc(hidden)]
pub(crate) fn configured_blob_cache_budget() -> (usize, usize) {
    (
        crate::wc::tree::DEFAULT_BLOB_CACHE_BUDGET,
        crate::wc::tree::DEFAULT_MAX_CACHED_BLOB_BYTES,
    )
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod checkout_probe {
    use std::cell::Cell;

    #[cfg(unix)]
    use rustix::io::Errno;

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    #[doc(hidden)]
    pub struct Counts {
        #[doc(hidden)]
        pub ancestor_lookups: u64,
        #[doc(hidden)]
        pub file_reads: u64,
        #[doc(hidden)]
        pub recheck_hits: u64,
        #[doc(hidden)]
        pub dir_fd_evictions: u64,
        #[doc(hidden)]
        pub settled_prepass_hits: u64,
        #[doc(hidden)]
        pub dir_cache_invalidations: u64,
        #[doc(hidden)]
        pub blob_handoff_hits: u64,
        #[doc(hidden)]
        pub blob_handoff_misses: u64,
        #[doc(hidden)]
        pub blob_cache_peak_bytes: usize,
        #[doc(hidden)]
        pub staged_file_fstats: u64,
    }

    thread_local! {
        static ANCESTOR_LOOKUPS: Cell<u64> = const { Cell::new(0) };
        static FILE_READS: Cell<u64> = const { Cell::new(0) };
        static RECHECK_HITS: Cell<u64> = const { Cell::new(0) };
        static DIR_FD_EVICTIONS: Cell<u64> = const { Cell::new(0) };
        static SETTLED_PREPASS_HITS: Cell<u64> = const { Cell::new(0) };
        static DIR_CACHE_INVALIDATIONS: Cell<u64> = const { Cell::new(0) };
        static BLOB_HANDOFF_HITS: Cell<u64> = const { Cell::new(0) };
        static BLOB_HANDOFF_MISSES: Cell<u64> = const { Cell::new(0) };
        static BLOB_CACHE_PEAK_BYTES: Cell<usize> = const { Cell::new(0) };
        static STAGED_FILE_FSTATS: Cell<u64> = const { Cell::new(0) };
        static BLOB_BUDGET_OVERRIDE: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
        #[cfg(unix)]
        static DIR_FD_CAP_OVERRIDE: Cell<Option<usize>> = const { Cell::new(None) };
        #[cfg(unix)]
        static NEXT_DIR_OPEN_ERRNO: Cell<Option<Errno>> = const { Cell::new(None) };
        #[cfg(any(unix, windows))]
        static NOW_NS_OFFSET: Cell<u64> = const { Cell::new(0) };
    }

    #[cfg(any(unix, windows))]
    #[doc(hidden)]
    #[derive(Debug)]
    pub struct NowNsOffsetGuard(u64);

    #[cfg(any(unix, windows))]
    impl Drop for NowNsOffsetGuard {
        fn drop(&mut self) {
            NOW_NS_OFFSET.with(|c| c.set(self.0));
        }
    }

    #[doc(hidden)]
    pub fn reset() {
        ANCESTOR_LOOKUPS.with(|c| c.set(0));
        FILE_READS.with(|c| c.set(0));
        RECHECK_HITS.with(|c| c.set(0));
        DIR_FD_EVICTIONS.with(|c| c.set(0));
        SETTLED_PREPASS_HITS.with(|c| c.set(0));
        DIR_CACHE_INVALIDATIONS.with(|c| c.set(0));
        BLOB_HANDOFF_HITS.with(|c| c.set(0));
        BLOB_HANDOFF_MISSES.with(|c| c.set(0));
        BLOB_CACHE_PEAK_BYTES.with(|c| c.set(0));
        #[cfg(unix)]
        NEXT_DIR_OPEN_ERRNO.with(|c| c.set(None));
        STAGED_FILE_FSTATS.with(|c| c.set(0));
    }

    #[doc(hidden)]
    pub(crate) fn note_ancestor_lookup() {
        ANCESTOR_LOOKUPS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[doc(hidden)]
    pub(crate) fn note_file_read() {
        FILE_READS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[cfg(any(unix, windows))]
    #[doc(hidden)]
    pub(crate) fn note_recheck_hit() {
        RECHECK_HITS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[cfg(unix)]
    #[doc(hidden)]
    pub(crate) fn note_dir_fd_eviction() {
        DIR_FD_EVICTIONS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[cfg(any(unix, windows))]
    #[doc(hidden)]
    pub(crate) fn note_settled_prepass_hit() {
        SETTLED_PREPASS_HITS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[doc(hidden)]
    pub(crate) fn note_dir_cache_invalidation() {
        DIR_CACHE_INVALIDATIONS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[doc(hidden)]
    pub(crate) fn note_blob_handoff_hit() {
        BLOB_HANDOFF_HITS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[doc(hidden)]
    pub(crate) fn note_blob_handoff_miss() {
        BLOB_HANDOFF_MISSES.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[doc(hidden)]
    pub(crate) fn note_blob_cache_peak(bytes: usize) {
        BLOB_CACHE_PEAK_BYTES.with(|c| c.set(c.get().max(bytes)));
    }

    #[cfg(target_os = "linux")]
    #[doc(hidden)]
    pub(crate) fn note_staged_file_fstat() {
        STAGED_FILE_FSTATS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[doc(hidden)]
    pub fn set_blob_cache_budget(budget: Option<(usize, usize)>) {
        BLOB_BUDGET_OVERRIDE.with(|c| c.set(budget));
    }

    #[doc(hidden)]
    pub(crate) fn blob_cache_budget() -> Option<(usize, usize)> {
        BLOB_BUDGET_OVERRIDE.with(Cell::get)
    }

    #[cfg(unix)]
    #[doc(hidden)]
    pub fn set_dir_fd_cache_cap(cap: Option<usize>) {
        DIR_FD_CAP_OVERRIDE.with(|c| c.set(cap));
    }

    #[cfg(unix)]
    #[doc(hidden)]
    pub(crate) fn dir_fd_cache_cap() -> Option<usize> {
        DIR_FD_CAP_OVERRIDE.with(Cell::get)
    }

    #[cfg(unix)]
    #[doc(hidden)]
    pub fn set_next_dir_open_errno(err: Option<Errno>) {
        NEXT_DIR_OPEN_ERRNO.with(|c| c.set(err));
    }

    #[cfg(unix)]
    pub(in crate::wc::checkout::dir_cache) fn take_next_dir_open_errno() -> Option<Errno> {
        NEXT_DIR_OPEN_ERRNO.with(|c| c.replace(None))
    }

    #[cfg(any(unix, windows))]
    #[doc(hidden)]
    pub fn set_now_ns_offset(offset_ns: u64) -> NowNsOffsetGuard {
        let prev = NOW_NS_OFFSET.with(|c| {
            let old = c.get();
            c.set(offset_ns);
            old
        });
        NowNsOffsetGuard(prev)
    }

    #[cfg(any(unix, windows))]
    pub(in crate::wc::checkout::dir_cache) fn now_ns_offset() -> u64 {
        NOW_NS_OFFSET.with(Cell::get)
    }

    #[doc(hidden)]
    pub fn counts() -> Counts {
        Counts {
            ancestor_lookups: ANCESTOR_LOOKUPS.with(Cell::get),
            file_reads: FILE_READS.with(Cell::get),
            recheck_hits: RECHECK_HITS.with(Cell::get),
            dir_fd_evictions: DIR_FD_EVICTIONS.with(Cell::get),
            settled_prepass_hits: SETTLED_PREPASS_HITS.with(Cell::get),
            dir_cache_invalidations: DIR_CACHE_INVALIDATIONS.with(Cell::get),
            blob_handoff_hits: BLOB_HANDOFF_HITS.with(Cell::get),
            blob_handoff_misses: BLOB_HANDOFF_MISSES.with(Cell::get),
            blob_cache_peak_bytes: BLOB_CACHE_PEAK_BYTES.with(Cell::get),
            staged_file_fstats: STAGED_FILE_FSTATS.with(Cell::get),
        }
    }
}
