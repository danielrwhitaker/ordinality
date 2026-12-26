//! Directory-FD cache (Unix), ancestor verification cache (non-Unix),
//! `fstat` fingerprints, and checkout test-probe counters.

#[cfg(unix)]
use std::collections::HashMap;
#[cfg(any(not(unix), debug_assertions))]
use std::collections::{BTreeMap, HashSet};
#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(any(unix, windows))]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(target_os = "linux")]
use rustix::fs::fstat;
#[cfg(unix)]
use rustix::fs::{open, openat, FileType, Mode as FsMode, OFlags, Stat as UnixStat};
#[cfg(all(unix, not(target_os = "linux")))]
use rustix::fs::{statat, AtFlags};
#[cfg(unix)]
use rustix::io::Errno;
#[cfg(unix)]
use rustix::process::{getrlimit, Resource};

#[cfg(any(not(unix), debug_assertions))]
use super::descendant_bounds;
#[cfg(unix)]
use super::is_below;
#[cfg(any(unix, windows))]
use super::Disk;
use super::NameFolding;
#[cfg(unix)]
use super::{abs_path, ancestors, os_name, split_last, Stat};
#[cfg(unix)]
use pqvcs_cli_core::error::CliError;

/// Fallback maximum number of verified subdirectory FDs kept open in
/// [`DirFdCache`] per checkout when `RLIMIT_NOFILE` is unavailable.
#[cfg(unix)]
#[doc(hidden)]
pub const DEFAULT_DIR_FD_CACHE_CAP: usize = 128;

/// Lower floor for dynamically sized [`DirFdCache`] capacity.
#[cfg(unix)]
#[doc(hidden)]
pub const MIN_DIR_FD_CACHE_CAP: usize = 64;

/// Upper ceiling for dynamically sized [`DirFdCache`] capacity.
#[cfg(unix)]
#[doc(hidden)]
pub const MAX_DIR_FD_CACHE_CAP: usize = 4096;

/// Descriptor headroom reserved for `WRITE_BATCH_SIZE` staged files,
/// `SYNC_WORKERS` sync threads, repository FDs, and standard streams.
#[cfg(unix)]
pub(super) const DIR_FD_HEADROOM: u64 = 256;

#[doc(hidden)]
pub mod probe;

#[cfg(unix)]
pub(in crate::wc::checkout) use self::probe::note_dir_fd_eviction;
#[cfg(target_os = "linux")]
pub(in crate::wc::checkout) use self::probe::note_staged_file_fstat;
#[cfg(debug_assertions)]
pub(in crate::wc::checkout) use self::probe::{checkout_probe, note_blob_cache_peak};
pub(in crate::wc::checkout) use self::probe::{
    configured_blob_cache_budget, note_ancestor_lookup, note_blob_handoff_hit,
    note_blob_handoff_miss, note_dir_cache_invalidation, note_file_read,
};
#[cfg(any(unix, windows))]
pub(in crate::wc::checkout) use self::probe::{note_recheck_hit, note_settled_prepass_hit};

#[cfg(unix)]
#[doc(hidden)]
pub fn dir_fd_cache_cap_for_nofile(soft_limit: Option<u64>) -> usize {
    let Some(limit) = soft_limit else {
        return DEFAULT_DIR_FD_CACHE_CAP;
    };
    let available = if limit < DIR_FD_HEADROOM.saturating_mul(2) {
        limit / 2
    } else {
        limit.saturating_sub(DIR_FD_HEADROOM)
    };
    usize::try_from(available)
        .unwrap_or(MAX_DIR_FD_CACHE_CAP)
        .clamp(MIN_DIR_FD_CACHE_CAP, MAX_DIR_FD_CACHE_CAP)
}

#[cfg(unix)]
fn default_dir_fd_cache_cap() -> usize {
    dir_fd_cache_cap_for_nofile(getrlimit(Resource::Nofile).current)
}

#[cfg(all(debug_assertions, unix))]
#[doc(hidden)]
pub fn configured_dir_fd_cache_cap() -> usize {
    checkout_probe::dir_fd_cache_cap().unwrap_or_else(default_dir_fd_cache_cap)
}

#[cfg(all(not(debug_assertions), unix))]
pub(super) fn configured_dir_fd_cache_cap() -> usize {
    default_dir_fd_cache_cap()
}

#[cfg(any(unix, windows))]
pub(super) fn now_ns() -> u64 {
    let base = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0);
    #[cfg(debug_assertions)]
    let base = base.saturating_add(checkout_probe::now_ns_offset());
    base
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub(super) fn unix_time_ns(sec: i64, nsec: i64) -> u64 {
    if sec < 0 || nsec < 0 {
        return 0;
    }
    (sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(nsec as u64))
        .unwrap_or(0)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub(super) fn stat_mtime_ns(st: &UnixStat) -> u64 {
    unix_time_ns(st.st_mtime as i64, st.st_mtime_nsec as i64)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub(super) fn stat_ctime_ns(st: &UnixStat) -> u64 {
    unix_time_ns(st.st_ctime as i64, st.st_ctime_nsec as i64)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub(super) fn stat_of_unix(st: &UnixStat) -> Stat {
    let ft = FileType::from_raw_mode(st.st_mode as _);
    let kind = match ft {
        FileType::Symlink => 2,
        FileType::Directory => 3,
        FileType::RegularFile => 1,
        _ => 4,
    };
    let mode = st.st_mode as u32;
    Stat {
        kind,
        len: u64::try_from(st.st_size).unwrap_or(0),
        mtime: stat_mtime_ns(st),
        readonly: (mode & 0o222) == 0,
    }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub(super) fn stat_exec_bit(st: &UnixStat) -> bool {
    (st.st_mode as u32) & 0o100 != 0
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileFingerprint {
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) size: u64,
    pub(super) mtime_ns: u64,
    pub(super) ctime_ns: u64,
    pub(super) mode: u32,
}

#[cfg(unix)]
impl FileFingerprint {
    #[allow(clippy::unnecessary_cast)]
    pub(super) fn from_stat(st: &UnixStat) -> Self {
        Self {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            size: u64::try_from(st.st_size).unwrap_or(0),
            mtime_ns: stat_mtime_ns(st),
            ctime_ns: stat_ctime_ns(st),
            mode: st.st_mode as u32,
        }
    }
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileFingerprint {
    pub(super) volume_serial: u32,
    pub(super) file_index: u64,
    pub(super) size: u64,
    pub(super) mtime_ns: u64,
    pub(super) creation_time_ns: u64,
    pub(super) file_attributes: u32,
}

#[cfg(windows)]
impl FileFingerprint {
    pub(super) fn from_windows_info(
        info: &pqvcs_cli_core::windows_file_info::WindowsFileInfo,
    ) -> Self {
        Self {
            volume_serial: info.volume_serial,
            file_index: info.file_index,
            size: info.size,
            mtime_ns: info.mtime_ns,
            creation_time_ns: info.creation_time_ns,
            file_attributes: info.file_attributes,
        }
    }
}

#[cfg(any(unix, windows))]
#[derive(Debug, Clone)]
pub(super) struct PrepassFile {
    pub(super) fingerprint: FileFingerprint,
    pub(super) observed_ns: u64,
    pub(super) disk: Disk,
}

#[cfg(unix)]
pub(super) fn is_non_dir_errno(e: Errno) -> bool {
    #[cfg(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    if e == Errno::MLINK {
        return true;
    }
    matches!(e, Errno::NOTDIR | Errno::LOOP)
}

#[cfg(unix)]
pub(super) fn abs_path_or_root(root: &Path, rel: &[u8]) -> PathBuf {
    if rel.is_empty() {
        root.to_path_buf()
    } else {
        abs_path(root, rel).unwrap_or_else(|| root.to_path_buf())
    }
}

#[cfg(unix)]
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum DirLookup<'a> {
    /// Verified real directory FD (the pinned root FD or a cached entry).
    Dir(BorrowedFd<'a>),
    /// A component cannot be named on this platform.
    Unnameable,
    /// The directory or one of its ancestors does not exist.
    Absent,
    /// An ancestor or the directory itself is not a real directory.
    Blocked(Vec<u8>),
    /// A real directory that is search-only (execute without read) on a Unix
    /// platform without `O_PATH`; caller falls back to verified path lookup.
    #[cfg(not(target_os = "linux"))]
    SearchOnly,
}

#[cfg(unix)]
struct CachedDirFd {
    key: Vec<u8>,
    fd: OwnedFd,
    #[cfg(target_os = "linux")]
    dev: Option<u64>,
    exact_spelling_verified: bool,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Bounded O(1) LRU cache of verified real-directory file descriptors anchored
/// at the working-copy root FD (Requirements 9.3). Every cached entry was opened
/// component-by-component with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
#[cfg(unix)]
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct DirFdCache {
    root_fd: OwnedFd,
    #[cfg(target_os = "linux")]
    root_dev: Option<u64>,
    index: HashMap<Vec<u8>, usize>,
    slots: Vec<Option<CachedDirFd>>,
    free_slots: Vec<usize>,
    /// Most-recently-used slot.
    head: Option<usize>,
    /// Least-recently-used slot.
    tail: Option<usize>,
    cap: usize,
}

#[cfg(unix)]
impl DirFdCache {
    #[doc(hidden)]
    pub fn new(root: &Path, cap: usize) -> Result<Self, CliError> {
        let root_fd = open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            FsMode::empty(),
        )
        .map_err(|e| CliError::io(root, io::Error::from(e)))?;
        Ok(Self {
            root_fd,
            #[cfg(target_os = "linux")]
            root_dev: None,
            index: HashMap::new(),
            slots: Vec::new(),
            free_slots: Vec::new(),
            head: None,
            tail: None,
            cap: cap.max(1),
        })
    }

    /// Returns the cached `st_dev` for verified directory `dir` (`b""` for the
    /// working-copy root), populating it via a single `fstat` on the cached
    /// directory FD on first use. Returns `Ok(None)` if `dir` is not cached.
    #[cfg(target_os = "linux")]
    #[doc(hidden)]
    pub fn cached_dev(&mut self, dir: &[u8]) -> io::Result<Option<u64>> {
        if dir.is_empty() {
            if let Some(dev) = self.root_dev {
                return Ok(Some(dev));
            }
            let st = fstat(&self.root_fd).map_err(io::Error::from)?;
            #[allow(clippy::unnecessary_cast)]
            let dev = st.st_dev as u64;
            self.root_dev = Some(dev);
            return Ok(Some(dev));
        }
        let Some(&idx) = self.index.get(dir) else {
            return Ok(None);
        };
        let Some(entry) = self.slots.get_mut(idx).and_then(Option::as_mut) else {
            return Ok(None);
        };
        if let Some(dev) = entry.dev {
            return Ok(Some(dev));
        }
        let st = fstat(&entry.fd).map_err(io::Error::from)?;
        #[allow(clippy::unnecessary_cast)]
        let dev = st.st_dev as u64;
        entry.dev = Some(dev);
        Ok(Some(dev))
    }

    /// Test-only helper to override the cached `st_dev` of an already-cached
    /// directory so multi-mount `syncfs` barriers can be tested without root
    /// privileges.
    #[cfg(all(debug_assertions, target_os = "linux"))]
    #[doc(hidden)]
    pub fn set_cached_dev_for_test(&mut self, dir: &[u8], dev: u64) -> bool {
        if dir.is_empty() {
            self.root_dev = Some(dev);
            return true;
        }
        if let Some(&idx) = self.index.get(dir)
            && let Some(entry) = self.slots.get_mut(idx).and_then(Option::as_mut)
        {
            entry.dev = Some(dev);
            return true;
        }
        false
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn cap(&self) -> usize {
        self.cap
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn contains(&self, rel: &[u8]) -> bool {
        self.index.contains_key(rel)
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let Some(node) = self.slots.get_mut(idx).and_then(Option::as_mut) else {
                return;
            };
            let links = (node.prev, node.next);
            node.prev = None;
            node.next = None;
            links
        };
        if let Some(p) = prev {
            if let Some(prev_node) = self.slots.get_mut(p).and_then(Option::as_mut) {
                prev_node.next = next;
            }
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            if let Some(next_node) = self.slots.get_mut(n).and_then(Option::as_mut) {
                next_node.prev = prev;
            }
        } else {
            self.tail = prev;
        }
    }

    fn attach_head(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(node) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            node.prev = None;
            node.next = old_head;
        }
        if let Some(h) = old_head {
            if let Some(head_node) = self.slots.get_mut(h).and_then(Option::as_mut) {
                head_node.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn promote(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.detach(idx);
        self.attach_head(idx);
    }

    fn remove_slot(&mut self, idx: usize) -> Option<CachedDirFd> {
        self.detach(idx);
        let node = self.slots.get_mut(idx).and_then(Option::take);
        if let Some(ref entry) = node {
            self.index.remove(&entry.key);
            self.free_slots.push(idx);
        }
        node
    }

    fn evict_lru(&mut self) -> bool {
        let Some(tail_idx) = self.tail else {
            return false;
        };
        self.remove_slot(tail_idx);
        note_dir_fd_eviction();
        true
    }

    fn clear(&mut self) {
        self.index.clear();
        self.slots.clear();
        self.free_slots.clear();
        self.head = None;
        self.tail = None;
    }

    fn insert(&mut self, rel: Vec<u8>, fd: OwnedFd) {
        if let Some(&idx) = self.index.get(&rel) {
            if let Some(entry) = self.slots.get_mut(idx).and_then(Option::as_mut) {
                entry.fd = fd;
                #[cfg(target_os = "linux")]
                {
                    entry.dev = None;
                }
                entry.exact_spelling_verified = false;
            }
            self.promote(idx);
            return;
        }
        while self.index.len() >= self.cap {
            if !self.evict_lru() {
                break;
            }
        }
        let node = CachedDirFd {
            key: rel.clone(),
            fd,
            #[cfg(target_os = "linux")]
            dev: None,
            exact_spelling_verified: false,
            prev: None,
            next: None,
        };
        let idx = if let Some(free) = self.free_slots.pop() {
            if let Some(slot) = self.slots.get_mut(free) {
                *slot = Some(node);
                free
            } else {
                let idx = self.slots.len();
                self.slots.push(Some(node));
                idx
            }
        } else {
            let idx = self.slots.len();
            self.slots.push(Some(node));
            idx
        };
        self.index.insert(rel, idx);
        self.attach_head(idx);
    }

    /// Returns whether `dir` is currently cached with exact on-disk spelling
    /// verified, promoting the entry to MRU on hit.
    #[doc(hidden)]
    pub fn is_exact_verified(&mut self, dir: &[u8]) -> bool {
        if dir.is_empty() {
            return true;
        }
        let Some(&idx) = self.index.get(dir) else {
            return false;
        };
        if self
            .slots
            .get(idx)
            .and_then(Option::as_ref)
            .is_some_and(|e| e.exact_spelling_verified)
        {
            self.promote(idx);
            return true;
        }
        false
    }

    /// Marks an already-cached directory entry as having verified exact
    /// on-disk spelling. No-op if `dir` is empty or not cached (for example,
    /// non-Linux `DirLookup::SearchOnly` directories that hold no cached FD).
    #[doc(hidden)]
    pub fn mark_exact_verified(&mut self, dir: &[u8]) {
        if dir.is_empty() {
            return;
        }
        let Some(&idx) = self.index.get(dir) else {
            return;
        };
        if let Some(entry) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            entry.exact_spelling_verified = true;
        }
        self.promote(idx);
    }

    /// Invalidates `rel` and every cached descendant directory below it,
    /// evicting folded aliases and descendants when `folding.any()` is true.
    #[doc(hidden)]
    pub fn invalidate(&mut self, rel: &[u8], folding: NameFolding) {
        if rel.is_empty() {
            self.clear();
            return;
        }
        let to_remove: Vec<usize> = if !folding.any() {
            self.index
                .iter()
                .filter(|(k, _)| k.as_slice() == rel || is_below(k, rel))
                .map(|(_, &idx)| idx)
                .collect()
        } else {
            let rel_key = folding.key(rel);
            self.index
                .iter()
                .filter(|(k, _)| {
                    let key = folding.key(k);
                    key == rel_key || is_below(&key, &rel_key)
                })
                .map(|(_, &idx)| idx)
                .collect()
        };
        for idx in to_remove {
            self.remove_slot(idx);
        }
    }

    fn shrink_for_fd_pressure(&mut self, protect_rel: &[u8]) -> bool {
        let len = self.index.len();
        if len == 0 {
            return false;
        }
        // If the only cached entry is the parent FD we need for the retry,
        // evicting it would prevent retrying `openat` against that parent.
        if len == 1 && !protect_rel.is_empty() && self.index.contains_key(protect_rel) {
            return false;
        }
        let to_evict = (len / 2).max(1);
        let mut evicted = 0usize;
        for _ in 0..to_evict {
            if !self.evict_lru() {
                break;
            }
            evicted = evicted.saturating_add(1);
        }
        if evicted == 0 {
            return false;
        }
        self.cap = self.index.len().max(1);
        true
    }

    fn open_component_once(
        &self,
        parent_rel: &[u8],
        comp_os: &OsStr,
        flags: OFlags,
    ) -> Option<Result<OwnedFd, Errno>> {
        let parent_fd = if parent_rel.is_empty() {
            self.root_fd.as_fd()
        } else {
            let &idx = self.index.get(parent_rel)?;
            self.slots.get(idx).and_then(Option::as_ref)?.fd.as_fd()
        };
        #[cfg(debug_assertions)]
        if let Some(err) = checkout_probe::take_next_dir_open_errno() {
            return Some(Err(err));
        }
        Some(openat(parent_fd, comp_os, flags, FsMode::empty()))
    }

    fn open_component_with_retry(
        &mut self,
        parent_rel: &[u8],
        comp_os: &OsStr,
        flags: OFlags,
    ) -> Option<Result<OwnedFd, Errno>> {
        match self.open_component_once(parent_rel, comp_os, flags)? {
            Err(e @ (Errno::MFILE | Errno::NFILE)) => {
                if !self.shrink_for_fd_pressure(parent_rel) {
                    return Some(Err(e));
                }
                self.open_component_once(parent_rel, comp_os, flags)
            }
            res => Some(res),
        }
    }

    /// Resolves `dir` (`b""` for the working-copy root) to a verified real
    /// directory FD, opening only components not already cached.
    #[doc(hidden)]
    pub fn resolve(&mut self, root: &Path, dir: &[u8]) -> Result<DirLookup<'_>, CliError> {
        if dir.is_empty() {
            return Ok(DirLookup::Dir(self.root_fd.as_fd()));
        }
        if let Some(&idx) = self.index.get(dir) {
            self.promote(idx);
        } else {
            // Collect all prefixes of `dir` (shallowest to deepest) and find
            // the deepest one already present in the cache.
            let mut prefixes: Vec<&[u8]> = Vec::new();
            for anc in ancestors(dir) {
                prefixes.push(anc);
            }
            prefixes.push(dir);

            let mut start_idx = 0usize;
            for (idx, pref) in prefixes.iter().enumerate().rev() {
                if let Some(&slot_idx) = self.index.get(*pref) {
                    self.promote(slot_idx);
                    start_idx = idx.saturating_add(1);
                    break;
                }
            }

            for (pref_idx, cur_rel) in prefixes.iter().enumerate().skip(start_idx) {
                #[cfg(target_os = "linux")]
                let _ = pref_idx;
                let (parent_rel, comp) = split_last(cur_rel);
                let Some(comp_os) = os_name(comp) else {
                    return Ok(DirLookup::Unnameable);
                };
                note_ancestor_lookup();
                let Some(opened) = self.open_component_with_retry(
                    parent_rel,
                    comp_os,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                ) else {
                    return Ok(DirLookup::Absent);
                };
                match opened {
                    Ok(fd) => {
                        self.insert(cur_rel.to_vec(), fd);
                    }
                    Err(Errno::NOENT) => return Ok(DirLookup::Absent),
                    Err(e) if is_non_dir_errno(e) => {
                        return Ok(DirLookup::Blocked(cur_rel.to_vec()));
                    }
                    Err(Errno::ACCESS) => {
                        #[cfg(target_os = "linux")]
                        {
                            let Some(path_opened) = self.open_component_with_retry(
                                parent_rel,
                                comp_os,
                                OFlags::PATH
                                    | OFlags::DIRECTORY
                                    | OFlags::NOFOLLOW
                                    | OFlags::CLOEXEC,
                            ) else {
                                return Ok(DirLookup::Absent);
                            };
                            match path_opened {
                                Ok(fd) => {
                                    self.insert(cur_rel.to_vec(), fd);
                                }
                                Err(Errno::NOENT) => return Ok(DirLookup::Absent),
                                Err(e) if is_non_dir_errno(e) => {
                                    return Ok(DirLookup::Blocked(cur_rel.to_vec()));
                                }
                                Err(e) => {
                                    return Err(CliError::io(
                                        abs_path_or_root(root, cur_rel),
                                        io::Error::from(e),
                                    ));
                                }
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            let st = {
                                let parent_fd = if parent_rel.is_empty() {
                                    self.root_fd.as_fd()
                                } else {
                                    let Some(&idx) = self.index.get(parent_rel) else {
                                        return Ok(DirLookup::Absent);
                                    };
                                    let Some(entry) = self.slots.get(idx).and_then(Option::as_ref)
                                    else {
                                        return Ok(DirLookup::Absent);
                                    };
                                    entry.fd.as_fd()
                                };
                                statat(parent_fd, comp_os, AtFlags::SYMLINK_NOFOLLOW)
                            };
                            match st {
                                Ok(st)
                                    if FileType::from_raw_mode(st.st_mode as _)
                                        == FileType::Directory =>
                                {
                                    // Without O_PATH we cannot open `cur_rel` to step
                                    // into deeper components with openat, so verify every
                                    // remaining prefix via symlink_metadata before
                                    // reporting the requested directory as SearchOnly.
                                    for tail_rel in prefixes.iter().skip(pref_idx.saturating_add(1))
                                    {
                                        let Some(tail_abs) = abs_path(root, tail_rel) else {
                                            return Ok(DirLookup::Unnameable);
                                        };
                                        note_ancestor_lookup();
                                        match std::fs::symlink_metadata(&tail_abs) {
                                            Ok(m) if m.file_type().is_dir() => {}
                                            Ok(_) => {
                                                return Ok(DirLookup::Blocked(tail_rel.to_vec()));
                                            }
                                            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                                                return Ok(DirLookup::Absent);
                                            }
                                            Err(e) => {
                                                return Err(CliError::io(tail_abs.as_path(), e));
                                            }
                                        }
                                    }
                                    return Ok(DirLookup::SearchOnly);
                                }
                                Ok(_) => return Ok(DirLookup::Blocked(cur_rel.to_vec())),
                                Err(Errno::NOENT) => return Ok(DirLookup::Absent),
                                Err(e) => {
                                    return Err(CliError::io(
                                        abs_path_or_root(root, cur_rel),
                                        io::Error::from(e),
                                    ));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        return Err(CliError::io(
                            abs_path_or_root(root, cur_rel),
                            io::Error::from(e),
                        ));
                    }
                }
            }
        }

        match self
            .index
            .get(dir)
            .and_then(|&idx| self.slots.get(idx).and_then(Option::as_ref))
        {
            Some(entry) => Ok(DirLookup::Dir(entry.fd.as_fd())),
            None => Ok(DirLookup::Absent),
        }
    }
}

/// Portable per-checkout ancestor verification cache for non-Unix targets,
/// indexed by folded key in a [`BTreeMap`] so directory invalidation runs in
/// `O(log D + K)` without re-folding cached entries.
#[cfg(any(not(unix), debug_assertions))]
#[derive(Default)]
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct DirCache {
    verified: HashSet<Vec<u8>>,
    by_folded: BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    folding: NameFolding,
    #[cfg(debug_assertions)]
    fold_key_calls: usize,
}

#[cfg(any(not(unix), debug_assertions))]
impl DirCache {
    #[doc(hidden)]
    pub fn new(folding: NameFolding) -> Self {
        Self {
            verified: HashSet::new(),
            by_folded: BTreeMap::new(),
            folding,
            #[cfg(debug_assertions)]
            fold_key_calls: 0,
        }
    }

    fn fold_key(&mut self, rel: &[u8]) -> Vec<u8> {
        #[cfg(debug_assertions)]
        {
            self.fold_key_calls = self.fold_key_calls.saturating_add(1);
        }
        self.folding.key(rel)
    }

    fn rebuild_index(&mut self, folding: NameFolding) {
        self.folding = folding;
        self.by_folded.clear();
        for dir in &self.verified {
            #[cfg(debug_assertions)]
            {
                self.fold_key_calls = self.fold_key_calls.saturating_add(1);
            }
            let key = self.folding.key(dir);
            self.by_folded.entry(key).or_default().push(dir.clone());
        }
    }

    #[doc(hidden)]
    pub fn is_verified(&self, dir: &[u8]) -> bool {
        dir.is_empty() || self.verified.contains(dir)
    }

    #[doc(hidden)]
    pub fn mark_verified(&mut self, dir: &[u8]) {
        if !dir.is_empty() && self.verified.insert(dir.to_vec()) {
            let key = self.fold_key(dir);
            self.by_folded.entry(key).or_default().push(dir.to_vec());
        }
    }

    #[doc(hidden)]
    pub fn invalidate(&mut self, rel: &[u8], folding: NameFolding) {
        if rel.is_empty() {
            self.verified.clear();
            self.by_folded.clear();
            return;
        }
        if self.folding != folding {
            self.rebuild_index(folding);
        }
        let rel_key = self.fold_key(rel);
        if let Some(exact) = self.by_folded.remove(&rel_key) {
            for dir in exact {
                self.verified.remove(&dir);
            }
        }
        let (start, end) = descendant_bounds(&rel_key);
        let to_remove: Vec<Vec<u8>> = self
            .by_folded
            .range(start..end)
            .map(|(k, _)| k.clone())
            .collect();
        for key in to_remove {
            if let Some(dirs) = self.by_folded.remove(&key) {
                for dir in dirs {
                    self.verified.remove(&dir);
                }
            }
        }
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn fold_key_calls(&self) -> usize {
        self.fold_key_calls
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn reset_fold_key_calls(&mut self) {
        self.fold_key_calls = 0;
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.verified.len()
    }
}
