//! Safe, bounded, lazily initialized, operation-scoped worker pool.
//!
//! Each [`BatchWorkerPool`] is owned by a single operation (such as an
//! [`FsStoreBatch`](super::FsStoreBatch) or a verification/GC walk) and spawns
//! at most `available_parallelism().min(max_workers).saturating_sub(1)`
//! background OS threads on first parallel dispatch, with the calling thread
//! participating as an additional worker. All background threads are shut down
//! and joined cleanly when [`BatchWorkerPool::shutdown`] is called or when the
//! pool is dropped.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;

use crate::error::KernelError;

type Job = Box<dyn FnOnce() + Send + 'static>;

struct QueueState {
    queue: VecDeque<Job>,
    shutdown: bool,
}

struct PoolCore {
    queue_lock: Mutex<QueueState>,
    work_cv: Condvar,
}

impl PoolCore {
    fn worker_loop(self: Arc<Self>) {
        loop {
            let job = {
                let mut state = self
                    .queue_lock
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                loop {
                    if let Some(job) = state.queue.pop_front() {
                        break job;
                    }
                    if state.shutdown {
                        return;
                    }
                    state = self
                        .work_cv
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            };
            // Each job already catches unwinds around user closures, but guard
            // the outer call too so a worker thread never dies silently.
            let _ = catch_unwind(AssertUnwindSafe(job));
        }
    }
}

struct BatchSync {
    remaining: Mutex<usize>,
    done_cv: Condvar,
}

impl BatchSync {
    fn new(participants: usize) -> Self {
        Self {
            remaining: Mutex::new(participants),
            done_cv: Condvar::new(),
        }
    }

    fn finish_participant(&self) {
        let mut remaining = self
            .remaining
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *remaining = remaining.saturating_sub(1);
        if *remaining == 0 {
            self.done_cv.notify_all();
        }
    }

    fn wait(&self) {
        let mut remaining = self
            .remaining
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while *remaining > 0 {
            remaining = self
                .done_cv
                .wait(remaining)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

type TryWorkerBatch<U> = Vec<(usize, Result<U, KernelError>)>;
type MapWorkerBatch<U> = Vec<(usize, U)>;

struct TryMapRun<T, U, F> {
    items: Vec<T>,
    f: F,
    next: AtomicUsize,
    first_err_idx: AtomicUsize,
    panicked: AtomicBool,
    results: Mutex<Vec<TryWorkerBatch<U>>>,
    sync: BatchSync,
}

impl<T, U, F> TryMapRun<T, U, F>
where
    T: Send + Sync,
    U: Send,
    F: Fn(&T) -> Result<U, KernelError> + Send + Sync,
{
    fn run_participant(&self) {
        let mut local = Vec::new();
        let outcome = catch_unwind(AssertUnwindSafe(|| loop {
            if self.panicked.load(Ordering::Acquire) {
                break;
            }
            let limit = self.first_err_idx.load(Ordering::Relaxed);
            let idx = self.next.fetch_add(1, Ordering::Relaxed);
            if idx >= limit {
                break;
            }
            let Some(item) = self.items.get(idx) else {
                break;
            };
            match (self.f)(item) {
                Ok(val) => local.push((idx, Ok(val))),
                Err(err) => {
                    self.first_err_idx.fetch_min(idx, Ordering::Relaxed);
                    local.push((idx, Err(err)));
                    break;
                }
            }
        }));
        if outcome.is_err() {
            self.panicked.store(true, Ordering::Release);
            self.first_err_idx.store(0, Ordering::Release);
        } else if !local.is_empty() {
            let mut results = self.results.lock().unwrap_or_else(PoisonError::into_inner);
            results.push(local);
        }
        self.sync.finish_participant();
    }
}

struct MapRun<T, U, F> {
    items: Vec<T>,
    f: F,
    next: AtomicUsize,
    panicked: AtomicBool,
    results: Mutex<Vec<MapWorkerBatch<U>>>,
    sync: BatchSync,
}

impl<T, U, F> MapRun<T, U, F>
where
    T: Send + Sync,
    U: Send,
    F: Fn(&T) -> U + Send + Sync,
{
    fn run_participant(&self) {
        let mut local = Vec::new();
        let outcome = catch_unwind(AssertUnwindSafe(|| loop {
            if self.panicked.load(Ordering::Acquire) {
                break;
            }
            let idx = self.next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = self.items.get(idx) else {
                break;
            };
            local.push((idx, (self.f)(item)));
        }));
        if outcome.is_err() {
            self.panicked.store(true, Ordering::Release);
        } else if !local.is_empty() {
            let mut results = self.results.lock().unwrap_or_else(PoisonError::into_inner);
            results.push(local);
        }
        self.sync.finish_participant();
    }
}

/// A safe, bounded, lazily initialized worker pool scoped to an operation.
pub struct BatchWorkerPool {
    core: Arc<PoolCore>,
    max_workers: usize,
    spawned_count: AtomicUsize,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl fmt::Debug for BatchWorkerPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchWorkerPool")
            .field("max_workers", &self.max_workers)
            .field("active_workers", &self.active_workers())
            .finish()
    }
}

impl BatchWorkerPool {
    /// Creates a new lazily initialized pool capped at
    /// `available_parallelism().min(max_workers).max(1)` total concurrent
    /// workers (including the calling thread).
    ///
    /// No OS threads are spawned until a parallel batch is dispatched.
    pub fn new(max_workers: usize) -> Self {
        let host = std::thread::available_parallelism()
            .map(NonZeroUsize::get)
            .unwrap_or(1);
        let bounded = host.min(max_workers).max(1);
        Self {
            core: Arc::new(PoolCore {
                queue_lock: Mutex::new(QueueState {
                    queue: VecDeque::new(),
                    shutdown: false,
                }),
                work_cv: Condvar::new(),
            }),
            max_workers: bounded,
            spawned_count: AtomicUsize::new(0),
            workers: Mutex::new(Vec::new()),
        }
    }

    /// Returns the bounded maximum total concurrency (including the calling
    /// thread) for this pool.
    pub fn max_workers(&self) -> usize {
        self.max_workers
    }

    /// Returns the number of background worker threads currently spawned by
    /// this pool.
    pub fn active_workers(&self) -> usize {
        self.spawned_count.load(Ordering::Acquire)
    }

    /// Lazily ensures up to `needed` background worker threads are running,
    /// returning the number of background threads available (capped at
    /// `max_workers - 1`).
    fn ensure_workers(&self, needed: usize) -> usize {
        let max_bg = self.max_workers.saturating_sub(1);
        let target = needed.min(max_bg);
        if target == 0 {
            return 0;
        }
        let current = self.spawned_count.load(Ordering::Acquire);
        if current >= target {
            return target;
        }
        let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
        let is_shutdown = self
            .core
            .queue_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .shutdown;
        if is_shutdown {
            return 0;
        }
        while workers.len() < target {
            let core = Arc::clone(&self.core);
            let worker_idx = workers.len();
            match std::thread::Builder::new()
                .name(format!("ord-batch-worker-{worker_idx}"))
                .spawn(move || core.worker_loop())
            {
                Ok(handle) => {
                    workers.push(handle);
                    self.spawned_count.store(workers.len(), Ordering::Release);
                }
                Err(_) => break,
            }
        }
        workers.len().min(target)
    }

    /// Applies `f` to every item in `items` across the pool, preserving exact
    /// input order and deterministic lowest-index error reporting.
    ///
    /// If any worker panics, stops remaining work without hanging and returns
    /// [`KernelError::Io`].
    pub fn try_map_owned<T, U, F>(&self, items: Vec<T>, f: F) -> Result<Vec<U>, KernelError>
    where
        T: Send + Sync + 'static,
        U: Send + 'static,
        F: Fn(&T) -> Result<U, KernelError> + Send + Sync + 'static,
    {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let participants = items.len().min(self.max_workers);
        let bg_workers = if participants > 1 {
            self.ensure_workers(participants.saturating_sub(1))
        } else {
            0
        };
        if bg_workers == 0 {
            let inline = catch_unwind(AssertUnwindSafe(|| {
                let mut out = Vec::with_capacity(items.len());
                for item in &items {
                    out.push(f(item)?);
                }
                Ok(out)
            }));
            return match inline {
                Ok(res) => res,
                Err(_) => Err(worker_panicked_error()),
            };
        }

        let item_count = items.len();
        let total_participants = bg_workers.saturating_add(1);
        let run = Arc::new(TryMapRun {
            items,
            f,
            next: AtomicUsize::new(0),
            first_err_idx: AtomicUsize::new(usize::MAX),
            panicked: AtomicBool::new(false),
            results: Mutex::new(Vec::with_capacity(total_participants)),
            sync: BatchSync::new(total_participants),
        });

        {
            let mut state = self
                .core
                .queue_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.shutdown {
                drop(state);
                let mut remaining = run
                    .sync
                    .remaining
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                *remaining = 1;
            } else {
                for _ in 0..bg_workers {
                    let run_clone = Arc::clone(&run);
                    state
                        .queue
                        .push_back(Box::new(move || run_clone.run_participant()));
                }
                drop(state);
                self.core.work_cv.notify_all();
            }
        }

        run.run_participant();
        run.sync.wait();

        if run.panicked.load(Ordering::Acquire) {
            return Err(worker_panicked_error());
        }

        let all = std::mem::take(&mut *run.results.lock().unwrap_or_else(PoisonError::into_inner));
        let mut slots: Vec<Option<U>> = (0..item_count).map(|_| None).collect();
        let mut first_err: Option<(usize, KernelError)> = None;
        for local in all {
            for (idx, res) in local {
                match res {
                    Ok(val) => {
                        if let Some(slot) = slots.get_mut(idx) {
                            *slot = Some(val);
                        }
                    }
                    Err(err) => {
                        if first_err.as_ref().is_none_or(|(best, _)| idx < *best) {
                            first_err = Some((idx, err));
                        }
                    }
                }
            }
        }
        if let Some((_, err)) = first_err {
            return Err(err);
        }
        slots
            .into_iter()
            .map(|opt| {
                opt.ok_or_else(|| {
                    KernelError::Io(io::Error::other("missing parallel worker output"))
                })
            })
            .collect()
    }

    /// Applies `f` to every item in `items` across the pool without
    /// short-circuiting, returning outputs in exact input order.
    ///
    /// If any worker panics, stops remaining work without hanging and returns
    /// [`KernelError::Io`].
    pub fn map_owned<T, U, F>(&self, items: Vec<T>, f: F) -> Result<Vec<U>, KernelError>
    where
        T: Send + Sync + 'static,
        U: Send + 'static,
        F: Fn(&T) -> U + Send + Sync + 'static,
    {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let participants = items.len().min(self.max_workers);
        let bg_workers = if participants > 1 {
            self.ensure_workers(participants.saturating_sub(1))
        } else {
            0
        };
        if bg_workers == 0 {
            let inline = catch_unwind(AssertUnwindSafe(|| {
                let mut out = Vec::with_capacity(items.len());
                for item in &items {
                    out.push(f(item));
                }
                out
            }));
            return inline.map_err(|_| worker_panicked_error());
        }

        let item_count = items.len();
        let total_participants = bg_workers.saturating_add(1);
        let run = Arc::new(MapRun {
            items,
            f,
            next: AtomicUsize::new(0),
            panicked: AtomicBool::new(false),
            results: Mutex::new(Vec::with_capacity(total_participants)),
            sync: BatchSync::new(total_participants),
        });

        {
            let mut state = self
                .core
                .queue_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.shutdown {
                drop(state);
                let mut remaining = run
                    .sync
                    .remaining
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                *remaining = 1;
            } else {
                for _ in 0..bg_workers {
                    let run_clone = Arc::clone(&run);
                    state
                        .queue
                        .push_back(Box::new(move || run_clone.run_participant()));
                }
                drop(state);
                self.core.work_cv.notify_all();
            }
        }

        run.run_participant();
        run.sync.wait();

        if run.panicked.load(Ordering::Acquire) {
            return Err(worker_panicked_error());
        }

        let all = std::mem::take(&mut *run.results.lock().unwrap_or_else(PoisonError::into_inner));
        let mut slots: Vec<Option<U>> = (0..item_count).map(|_| None).collect();
        for local in all {
            for (idx, val) in local {
                if let Some(slot) = slots.get_mut(idx) {
                    *slot = Some(val);
                }
            }
        }
        slots
            .into_iter()
            .map(|opt| {
                opt.ok_or_else(|| {
                    KernelError::Io(io::Error::other("missing parallel worker output"))
                })
            })
            .collect()
    }

    /// Signals all background worker threads to exit and joins them cleanly.
    ///
    /// Safe to call multiple times; subsequent calls are no-ops.
    pub fn shutdown(&self) {
        {
            let mut state = self
                .core
                .queue_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.shutdown = true;
        }
        self.core.work_cv.notify_all();
        let handles: Vec<JoinHandle<()>> = {
            let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
            self.spawned_count.store(0, Ordering::Release);
            std::mem::take(&mut *workers)
        };
        for handle in handles {
            let _ = handle.join();
        }
    }
}

impl Drop for BatchWorkerPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn worker_panicked_error() -> KernelError {
    KernelError::Io(io::Error::other("parallel worker thread panicked"))
}
