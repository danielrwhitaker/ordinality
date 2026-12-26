//! Durability barriers and reusable fallback sync worker pool for working-copy
//! checkout.
//!
//! On Linux, checkout batches shallowest-first writes across directory depths
//! into waves bounded by [`SYNCFS_WAVE_MAX_BYTES`] and
//! [`SYNCFS_WAVE_MAX_FILES`] (flushing early before any path whose ancestor is
//! already in the current wave), issuing one `syncfs(2)` barrier per unique
//! filesystem device (`st_dev`) before renaming and one per unique surviving
//! dirty directory device at the end of Step 4. If `syncfs(2)` returns
//! `ENOSYS` or `EPERM`, checkout builds fallback temp paths lazily from the
//! staged wave and falls back cleanly to per-file `File::sync_all()` and
//! per-directory `flush_dir_raw()` via [`SyncPool`].

#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::collections::{HashMap, VecDeque};
#[cfg(any(unix, debug_assertions))]
use std::fs;
use std::fs::File;
#[cfg(any(unix, debug_assertions))]
use std::io;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use crate::wc::state::Entry;
#[cfg(target_os = "linux")]
use crate::wc::state::PathState;
use pqvcs_cli_core::error::CliError;
#[cfg(target_os = "linux")]
use pqvcs_kernel::history::EntryKind;

#[cfg(any(unix, debug_assertions))]
use super::is_real_dir;
#[cfg(target_os = "linux")]
use super::{ancestors, NameFolding, Staged};
use super::{depth, Action, BatchGuard, Ctx, PreparedWrite};

/// Maximum number of same-depth write entries staged before running parallel
/// `File::sync_all()` calls on the fallback / non-Linux path, capping open file
/// descriptors and temporary files.
pub(super) const WRITE_BATCH_SIZE: usize = 64;

/// Maximum number of reusable worker threads used to overlap `sync_all()` and
/// `flush_dir_raw()` calls on non-Linux platforms and the Linux fallback path.
#[doc(hidden)]
pub const SYNC_WORKERS: usize = 16;

/// Maximum number of sync tasks executed inline on the calling thread before
/// dispatching to the shared worker pool. Keeps tiny checkouts free of worker
/// wakeups, queue contention, and lazy thread creation.
#[doc(hidden)]
pub const SYNC_INLINE_THRESHOLD: usize = 4;

/// Maximum total staged bytes per Linux `syncfs` wave before issuing pre-rename
/// `syncfs` barriers and committing renames, keeping temporary disk usage
/// bounded during large checkouts.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub const SYNCFS_WAVE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of staged temporary files per Linux `syncfs` wave before
/// issuing pre-rename `syncfs` barriers and committing renames, limiting
/// temporary file fanout during large checkouts.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub const SYNCFS_WAVE_MAX_FILES: usize = 1_024;

/// Minimum number of pending file writes on Linux before `write_entries`
/// switches from [`SyncPool`] per-file `File::sync_all()` to whole-filesystem
/// `syncfs(2)` barriers.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub const LINUX_SYNCFS_WRITE_THRESHOLD: usize = 32;

/// Minimum number of surviving dirty directories on Linux before
/// `flush_dirty_dirs` switches from `flush_dir_raw()` / [`SyncPool::flush_dirs`]
/// to whole-filesystem `syncfs(2)` barriers.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub const LINUX_SYNCFS_DIR_THRESHOLD: usize = 16;

#[cfg(all(debug_assertions, target_os = "linux"))]
fn configured_syncfs_wave_limits() -> (usize, usize) {
    syncfs_hook::wave_limits().unwrap_or((SYNCFS_WAVE_MAX_BYTES, SYNCFS_WAVE_MAX_FILES))
}

#[cfg(all(not(debug_assertions), target_os = "linux"))]
fn configured_syncfs_wave_limits() -> (usize, usize) {
    (SYNCFS_WAVE_MAX_BYTES, SYNCFS_WAVE_MAX_FILES)
}

/// Flushes the filesystem containing an already-open directory handle via
/// `syncfs(2)` on Linux.
#[cfg(target_os = "linux")]
pub(super) fn syncfs_dir(dir: &File) -> io::Result<()> {
    #[cfg(debug_assertions)]
    syncfs_hook::before_call()?;
    rustix::fs::syncfs(dir).map_err(io::Error::from)
}

/// Test-only hook for counting and injecting failures into [`syncfs_dir`],
/// thread-local so unit tests can run in parallel.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[doc(hidden)]
pub mod syncfs_hook {
    use std::cell::RefCell;
    use std::io;

    #[derive(Default)]
    struct State {
        calls: usize,
        fail_on_call: Option<(usize, Option<i32>)>,
        wave_limits: Option<(usize, usize)>,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    #[doc(hidden)]
    pub fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    #[doc(hidden)]
    pub fn set_wave_limits(limits: Option<(usize, usize)>) {
        STATE.with(|s| {
            s.borrow_mut().wave_limits = limits;
        });
    }

    #[doc(hidden)]
    pub fn wave_limits() -> Option<(usize, usize)> {
        STATE.with(|s| s.borrow().wave_limits)
    }

    #[doc(hidden)]
    pub fn fail_on_call(call_index: usize) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = Some((call_index, None));
        });
    }

    #[doc(hidden)]
    pub fn fail_on_call_errno(call_index: usize, errno: i32) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = Some((call_index, Some(errno)));
        });
    }

    #[doc(hidden)]
    pub fn take_count() -> usize {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            let calls = state.calls;
            state.calls = 0;
            state.fail_on_call = None;
            calls
        })
    }

    #[doc(hidden)]
    pub fn before_call() -> io::Result<()> {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            let current = state.calls;
            state.calls = state.calls.saturating_add(1);
            if let Some((target, errno)) = state.fail_on_call
                && target == current
            {
                state.fail_on_call = None;
                return match errno {
                    Some(code) => Err(io::Error::from_raw_os_error(code)),
                    None => Err(io::Error::other("injected syncfs failure")),
                };
            }
            Ok(())
        })
    }
}

#[cfg(target_os = "linux")]
pub(super) enum SyncFsOutcome {
    Synced,
    Unsupported,
}

#[cfg(target_os = "linux")]
fn is_syncfs_unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(code)
            if code == rustix::io::Errno::NOSYS.raw_os_error()
                || code == rustix::io::Errno::PERM.raw_os_error()
    )
}

#[derive(Default)]
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum PendingSync {
    #[default]
    None,
    File(File),
    #[cfg(target_os = "linux")]
    SyncFs {
        dev: u64,
        bytes: usize,
    },
}

enum SyncTask {
    File {
        idx: usize,
        abs: PathBuf,
        file: File,
    },
    #[cfg(target_os = "linux")]
    TempPath {
        idx: usize,
        abs: PathBuf,
        temp: PathBuf,
    },
    #[cfg(unix)]
    Dir { idx: usize, dir: PathBuf },
}

impl SyncTask {
    fn idx(&self) -> usize {
        match self {
            Self::File { idx, .. } => *idx,
            #[cfg(target_os = "linux")]
            Self::TempPath { idx, .. } => *idx,
            #[cfg(unix)]
            Self::Dir { idx, .. } => *idx,
        }
    }
}

fn run_sync_task(task: SyncTask) -> Result<(), (usize, CliError)> {
    match task {
        SyncTask::File { idx, abs, file } => {
            let res = file.sync_all();
            drop(file);
            res.map_err(|err| (idx, CliError::io(abs, err)))
        }
        #[cfg(target_os = "linux")]
        SyncTask::TempPath { idx, abs, temp } => File::open(&temp)
            .and_then(|file| {
                let res = file.sync_all();
                drop(file);
                res
            })
            .map_err(|err| (idx, CliError::io(abs, err))),
        #[cfg(unix)]
        SyncTask::Dir { idx, dir } => {
            pqvcs_cli_core::repo::flush_dir_raw(&dir).map_err(|err| (idx, err))
        }
    }
}

struct BatchState {
    remaining: usize,
    first_err: Option<(usize, CliError)>,
}

struct SyncBatch {
    aborted: AtomicBool,
    state: Mutex<BatchState>,
    done_cv: Condvar,
}

impl SyncBatch {
    fn new(total: usize) -> Self {
        Self {
            aborted: AtomicBool::new(false),
            state: Mutex::new(BatchState {
                remaining: total,
                first_err: None,
            }),
            done_cv: Condvar::new(),
        }
    }

    fn finish_one(&self, result: Result<(), (usize, CliError)>) {
        if result.is_err() {
            self.aborted.store(true, Ordering::Release);
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err((idx, err)) = result
            && state.first_err.as_ref().is_none_or(|(prev, _)| idx < *prev)
        {
            state.first_err = Some((idx, err));
        }
        state.remaining = state.remaining.saturating_sub(1);
        if state.remaining == 0 {
            self.done_cv.notify_one();
        }
    }

    fn wait(&self) -> Result<(), CliError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while state.remaining > 0 {
            state = self.done_cv.wait(state).unwrap_or_else(|e| e.into_inner());
        }
        match state.first_err.take() {
            Some((_, err)) => Err(err),
            None => Ok(()),
        }
    }
}

struct QueuedTask {
    batch: Arc<SyncBatch>,
    task: SyncTask,
}

struct QueueState {
    queue: VecDeque<QueuedTask>,
    shutdown: bool,
}

struct PoolCore {
    queue_lock: Mutex<QueueState>,
    work_cv: Condvar,
}

impl PoolCore {
    fn worker_loop(self: Arc<Self>) {
        loop {
            let queued = {
                let mut state = self.queue_lock.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if state.shutdown {
                        return;
                    }
                    if let Some(queued) = state.queue.pop_front() {
                        break queued;
                    }
                    state = self.work_cv.wait(state).unwrap_or_else(|e| e.into_inner());
                }
            };

            if queued.batch.aborted.load(Ordering::Acquire) {
                drop(queued.task);
                queued.batch.finish_one(Ok(()));
                continue;
            }

            let res = run_sync_task(queued.task);
            queued.batch.finish_one(res);
        }
    }
}

struct SharedSyncPool {
    core: Arc<PoolCore>,
    worker_count: AtomicUsize,
    workers: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl SharedSyncPool {
    fn new() -> Self {
        Self {
            core: Arc::new(PoolCore {
                queue_lock: Mutex::new(QueueState {
                    queue: VecDeque::new(),
                    shutdown: false,
                }),
                work_cv: Condvar::new(),
            }),
            worker_count: AtomicUsize::new(0),
            workers: Mutex::new(Vec::new()),
        }
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn worker_count(&self) -> usize {
        self.worker_count.load(Ordering::Acquire)
    }

    fn ensure_workers(&self, needed: usize) -> usize {
        let target = needed.min(SYNC_WORKERS);
        let current = self.worker_count.load(Ordering::Acquire);
        if current >= target {
            return current;
        }
        let mut workers = self.workers.lock().unwrap_or_else(|e| e.into_inner());
        while workers.len() < target {
            let core = Arc::clone(&self.core);
            match std::thread::Builder::new()
                .name(format!("ord-sync-{}", workers.len()))
                .spawn(move || core.worker_loop())
            {
                Ok(handle) => {
                    workers.push(handle);
                    self.worker_count.store(workers.len(), Ordering::Release);
                }
                Err(_) => break,
            }
        }
        workers.len()
    }
}

impl Drop for SharedSyncPool {
    fn drop(&mut self) {
        let handles: Vec<_> = {
            let mut workers = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            workers.drain(..).collect()
        };
        if handles.is_empty() {
            return;
        }
        {
            let mut state = self
                .core
                .queue_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            state.shutdown = true;
            state.queue.clear();
        }
        self.core.work_cv.notify_all();
        for handle in handles {
            let _ = handle.join();
        }
    }
}

static SHARED_SYNC_POOL: OnceLock<Arc<SharedSyncPool>> = OnceLock::new();

fn global_sync_pool() -> Arc<SharedSyncPool> {
    Arc::clone(SHARED_SYNC_POOL.get_or_init(|| Arc::new(SharedSyncPool::new())))
}

/// Handle to a bounded worker pool (up to [`SYNC_WORKERS`] threads) for
/// fallback/non-Linux file and directory syncs.
///
/// Production checkouts share one lazily initialized process-wide pool via
/// [`SyncPool::shared`]. Very small batches (`<=` [`SYNC_INLINE_THRESHOLD`])
/// execute inline on the calling thread without touching the shared queue or
/// spawning background workers. Larger batches spawn workers lazily up to
/// [`SYNC_WORKERS`] and isolate per-batch completion and lowest-index error
/// reporting across concurrent callers.
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct SyncPool {
    inner: Arc<SharedSyncPool>,
    #[cfg(debug_assertions)]
    dispatched_batches: AtomicUsize,
}

impl SyncPool {
    #[doc(hidden)]
    pub fn shared() -> Self {
        Self {
            inner: global_sync_pool(),
            #[cfg(debug_assertions)]
            dispatched_batches: AtomicUsize::new(0),
        }
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn new_isolated() -> Self {
        Self {
            inner: Arc::new(SharedSyncPool::new()),
            dispatched_batches: AtomicUsize::new(0),
        }
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn share_handle(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            dispatched_batches: AtomicUsize::new(0),
        }
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn shares_pool_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn worker_count(&self) -> usize {
        self.inner.worker_count()
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn dispatched_batches(&self) -> usize {
        self.dispatched_batches.load(Ordering::Acquire)
    }

    fn run_inline(mut tasks: Vec<SyncTask>) -> Result<(), CliError> {
        if tasks.len() > 1 {
            tasks.sort_by_key(SyncTask::idx);
        }
        for task in tasks {
            run_sync_task(task).map_err(|(_, err)| err)?;
        }
        Ok(())
    }

    fn run_tasks(&self, tasks: Vec<SyncTask>) -> Result<(), CliError> {
        if tasks.is_empty() {
            return Ok(());
        }
        if tasks.len() <= SYNC_INLINE_THRESHOLD {
            return Self::run_inline(tasks);
        }
        if self.inner.ensure_workers(tasks.len()) == 0 {
            return Self::run_inline(tasks);
        }

        #[cfg(debug_assertions)]
        self.dispatched_batches.fetch_add(1, Ordering::AcqRel);

        let batch = Arc::new(SyncBatch::new(tasks.len()));
        {
            let mut state = self
                .inner
                .core
                .queue_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for task in tasks {
                state.queue.push_back(QueuedTask {
                    batch: Arc::clone(&batch),
                    task,
                });
            }
        }
        self.inner.core.work_cv.notify_all();
        batch.wait()
    }

    #[doc(hidden)]
    pub fn sync_files(&self, pending: Vec<(usize, PathBuf, File)>) -> Result<(), CliError> {
        let tasks = pending
            .into_iter()
            .map(|(idx, abs, file)| SyncTask::File { idx, abs, file })
            .collect();
        self.run_tasks(tasks)
    }

    #[cfg(target_os = "linux")]
    #[doc(hidden)]
    pub fn sync_temp_paths(&self, pending: Vec<(usize, PathBuf, PathBuf)>) -> Result<(), CliError> {
        let tasks = pending
            .into_iter()
            .map(|(idx, abs, temp)| SyncTask::TempPath { idx, abs, temp })
            .collect();
        self.run_tasks(tasks)
    }

    #[cfg(unix)]
    #[doc(hidden)]
    pub fn flush_dirs(&self, dirs: Vec<PathBuf>) -> Result<(), CliError> {
        let tasks = dirs
            .into_iter()
            .enumerate()
            .map(|(idx, dir)| SyncTask::Dir { idx, dir })
            .collect();
        self.run_tasks(tasks)
    }
}

/// Tracks paths already included in the active Linux `syncfs` wave so any
/// descendant (or name-folding alias) flushes the wave before staging.
#[cfg(target_os = "linux")]
enum WavePaths<'w> {
    Exact(HashSet<&'w [u8]>),
    Folded(HashSet<Vec<u8>>),
}

#[cfg(target_os = "linux")]
impl<'w> WavePaths<'w> {
    fn new(folding: NameFolding) -> Self {
        if folding.any() {
            Self::Folded(HashSet::new())
        } else {
            Self::Exact(HashSet::new())
        }
    }

    fn conflicts_with(&self, path: &[u8], folding: NameFolding) -> bool {
        match self {
            Self::Exact(set) => ancestors(path).any(|anc| set.contains(anc)),
            Self::Folded(set) => {
                ancestors(path).any(|anc| set.contains(&folding.key(anc)))
                    || set.contains(&folding.key(path))
            }
        }
    }

    fn insert(&mut self, path: &'w [u8], folding: NameFolding) {
        match self {
            Self::Exact(set) => {
                set.insert(path);
            }
            Self::Folded(set) => {
                set.insert(folding.key(path));
            }
        }
    }
}

impl<'a> Ctx<'a> {
    /// Flushes every working-copy directory whose entries changed. Until this
    /// barrier and the WC_State write both succeed, the checkout marker stays
    /// in place and recovery remains responsible for the materialization.
    #[doc(hidden)]
    pub fn flush_dirty_dirs(&mut self) -> Result<(), CliError> {
        #[cfg(all(not(unix), not(debug_assertions)))]
        {
            Ok(())
        }
        #[cfg(any(unix, debug_assertions))]
        {
            #[cfg(target_os = "linux")]
            use std::os::unix::fs::MetadataExt;

            let mut surviving: Vec<PathBuf> = Vec::with_capacity(self.dirty_dirs.len());
            #[cfg(target_os = "linux")]
            let mut unique_devs: HashSet<u64> = HashSet::new();
            #[cfg(target_os = "linux")]
            let mut syncfs_dirs: Vec<PathBuf> = Vec::new();

            for dir in &self.dirty_dirs {
                match fs::symlink_metadata(dir) {
                    Ok(metadata) if is_real_dir(&metadata) => {
                        #[cfg(target_os = "linux")]
                        if unique_devs.insert(metadata.dev()) {
                            syncfs_dirs.push(dir.clone());
                        }
                        surviving.push(dir.clone());
                    }
                    // A later checkout step can replace or remove a directory
                    // whose entries changed earlier. Its own parent is recorded
                    // for that later mutation, so only still-existing directories
                    // need a barrier here.
                    Ok(_) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) => {}
                    Err(e) => return Err(CliError::io(dir, e)),
                }
            }
            if surviving.is_empty() {
                return Ok(());
            }
            #[cfg(debug_assertions)]
            for dir in &surviving {
                pqvcs_cli_core::repo::dir_flush_log::record(dir);
            }
            #[cfg(not(unix))]
            {
                Ok(())
            }
            #[cfg(unix)]
            {
                #[cfg(target_os = "linux")]
                if self.syncfs_enabled && surviving.len() >= LINUX_SYNCFS_DIR_THRESHOLD {
                    match self.syncfs_barrier(&syncfs_dirs)? {
                        SyncFsOutcome::Synced => return Ok(()),
                        SyncFsOutcome::Unsupported => {}
                    }
                }
                if let [only] = surviving.as_slice() {
                    return pqvcs_cli_core::repo::flush_dir_raw(only);
                }
                self.sync_pool.flush_dirs(surviving)
            }
        }
    }

    /// Runs one `syncfs(2)` barrier per unique target filesystem directory on
    /// Linux. If `syncfs` returns `ENOSYS` or `EPERM`, disables `syncfs` for
    /// the remainder of this checkout and returns [`SyncFsOutcome::Unsupported`]
    /// so the caller can fall back cleanly to `sync_all()` / `flush_dir_raw()`.
    #[cfg(target_os = "linux")]
    pub(super) fn syncfs_barrier(&mut self, dirs: &[PathBuf]) -> Result<SyncFsOutcome, CliError> {
        for dir in dirs {
            let handle = File::open(dir).map_err(|e| CliError::io(dir, e))?;
            if let Err(err) = syncfs_dir(&handle) {
                if is_syncfs_unsupported(&err) {
                    self.syncfs_enabled = false;
                    return Ok(SyncFsOutcome::Unsupported);
                }
                return Err(CliError::io(dir, err));
            }
        }
        Ok(SyncFsOutcome::Synced)
    }

    /// Writes shallowest-first target entries.
    ///
    /// On Linux (while `syncfs` is enabled), batches writes across directory
    /// depths into waves bounded by [`SYNCFS_WAVE_MAX_BYTES`] and
    /// [`SYNCFS_WAVE_MAX_FILES`], flushing early before any path whose ancestor
    /// (or folded alias) is already in the current wave. Issues one pre-rename
    /// `syncfs` barrier per unique filesystem `st_dev` and commits renames in
    /// shallowest-first order. On `ENOSYS` or `EPERM`, builds fallback temp
    /// paths lazily from the staged wave, syncs them via [`SyncPool`], and
    /// switches remaining writes to per-depth [`WRITE_BATCH_SIZE`] fallback
    /// batches.
    ///
    /// On non-Linux platforms (and the Linux fallback path), partitions writes
    /// by depth, chunks each depth slice by [`WRITE_BATCH_SIZE`], and flushes
    /// staged `File` handles concurrently via the reusable [`SyncPool`].
    #[doc(hidden)]
    pub fn write_entries(
        &mut self,
        writes: &[(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> Result<(), CliError> {
        #[cfg(target_os = "linux")]
        if self.syncfs_enabled
            && pending_file_writes(writes, actions) >= LINUX_SYNCFS_WRITE_THRESHOLD
        {
            return self.write_entries_syncfs(writes, actions);
        }
        self.write_entries_fallback(writes, actions)
    }

    /// Writes a slice of same-depth entries (used by unit tests and callers
    /// that already hold a single-depth slice).
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn write_same_depth(
        &mut self,
        same_depth: &[(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> Result<(), CliError> {
        self.write_entries(same_depth, actions)
    }

    fn write_entries_fallback(
        &mut self,
        writes: &[(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> Result<(), CliError> {
        for same_depth in writes.chunk_by(|a, b| depth(&a.0) == depth(&b.0)) {
            for batch in same_depth.chunks(WRITE_BATCH_SIZE) {
                self.write_batch_fallback(batch, actions)?;
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn write_entries_syncfs(
        &mut self,
        writes: &[(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> Result<(), CliError> {
        let (max_bytes, max_files) = configured_syncfs_wave_limits();
        let mut remaining = writes;
        while !remaining.is_empty() {
            if !self.syncfs_enabled {
                return self.write_entries_fallback(remaining, actions);
            }

            let mut guard = BatchGuard(VecDeque::new());
            let mut wave_items: Vec<&(Vec<u8>, Entry)> = Vec::new();
            let mut wave_paths = WavePaths::new(self.folding);
            let mut wave_bytes: usize = 0;
            let mut wave_files: usize = 0;
            let mut syncfs_devs: HashSet<u64> = HashSet::new();
            let mut syncfs_dirs: Vec<PathBuf> = Vec::new();

            while let Some((item, rest)) = remaining.split_first() {
                let (path, e) = item;
                if !wave_items.is_empty() && wave_paths.conflicts_with(path, self.folding) {
                    break;
                }
                remaining = rest;
                let mut prepared = match actions.get(path) {
                    Some(Action::Proceed) => self.stage_write_with_mode(path, e, true)?,
                    Some(Action::Left) => PreparedWrite::Leave,
                    _ => PreparedWrite::Skip,
                };
                if let PreparedWrite::Staged {
                    abs,
                    staged,
                    pending_sync,
                } = &mut prepared
                {
                    if matches!(staged, Staged::Temp { .. }) {
                        wave_files = wave_files.saturating_add(1);
                    }
                    if let PendingSync::SyncFs { dev, bytes } = std::mem::take(pending_sync) {
                        wave_bytes = wave_bytes.saturating_add(bytes);
                        if syncfs_devs.insert(dev) {
                            let dir = abs
                                .parent()
                                .map(Path::to_path_buf)
                                .unwrap_or_else(|| self.root().to_path_buf());
                            syncfs_dirs.push(dir);
                        }
                    }
                }
                wave_paths.insert(path, self.folding);
                guard.0.push_back(prepared);
                wave_items.push(item);
                if wave_bytes >= max_bytes || wave_files >= max_files {
                    break;
                }
            }

            if !syncfs_dirs.is_empty() {
                match self.syncfs_barrier(&syncfs_dirs)? {
                    SyncFsOutcome::Synced => {}
                    SyncFsOutcome::Unsupported => {
                        let fallback_temps = guard
                            .0
                            .iter()
                            .enumerate()
                            .filter_map(|(wave_idx, prepared)| match prepared {
                                PreparedWrite::Staged {
                                    abs,
                                    staged: Staged::Temp { temp, state, .. },
                                    ..
                                } if !matches!(
                                    state,
                                    PathState::Normal(Entry {
                                        kind: EntryKind::Symlink,
                                        ..
                                    })
                                ) =>
                                {
                                    Some((wave_idx, abs.clone(), temp.clone()))
                                }
                                _ => None,
                            })
                            .collect();
                        self.sync_pool.sync_temp_paths(fallback_temps)?;
                    }
                }
            }

            for (path, e) in wave_items {
                if let Some(prepared) = guard.0.pop_front() {
                    self.commit_prepared_write(path, e, prepared)?;
                }
                self.path_done()?;
            }
        }
        Ok(())
    }

    /// Stages a bounded batch of same-depth writes on the main thread, runs
    /// `File::sync_all()` concurrently across the batch via the reusable
    /// [`SyncPool`], and commits each item in deterministic order on the main
    /// thread. Any early error cleans up all remaining staged temporary files
    /// in the batch.
    fn write_batch_fallback(
        &mut self,
        batch: &[(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> Result<(), CliError> {
        let mut guard = BatchGuard(VecDeque::with_capacity(batch.len()));
        let mut pending_syncs: Vec<(usize, PathBuf, File)> = Vec::new();

        for (idx, (path, e)) in batch.iter().enumerate() {
            let mut prepared = match actions.get(path) {
                Some(Action::Proceed) => self.stage_write(path, e)?,
                Some(Action::Left) => PreparedWrite::Leave,
                _ => PreparedWrite::Skip,
            };
            if let PreparedWrite::Staged {
                abs, pending_sync, ..
            } = &mut prepared
                && let PendingSync::File(file) = std::mem::take(pending_sync)
            {
                pending_syncs.push((idx, abs.clone(), file));
            }
            guard.0.push_back(prepared);
        }

        self.sync_pool.sync_files(pending_syncs)?;

        for (path, e) in batch {
            if let Some(prepared) = guard.0.pop_front() {
                self.commit_prepared_write(path, e, prepared)?;
            }
            self.path_done()?;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn pending_file_writes(writes: &[(Vec<u8>, Entry)], actions: &HashMap<Vec<u8>, Action>) -> usize {
    writes
        .iter()
        .filter(|(path, entry)| {
            matches!(actions.get(path), Some(Action::Proceed))
                && matches!(
                    entry.kind,
                    EntryKind::File | EntryKind::Executable | EntryKind::Conflict
                )
        })
        .count()
}
