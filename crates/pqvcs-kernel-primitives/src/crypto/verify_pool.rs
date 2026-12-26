//! Bounded persistent verification worker pool with per-worker [`VerifyScratch`].
//!
//! Each background worker thread owns one reusable [`VerifyScratch`] (which
//! retains an `EVP_MD_CTX` under `mldsa-context`), and the calling thread
//! participates in draining its own batch via a thread-local [`VerifyScratch`].
//! Batches of zero or one signature, or pools with one worker, execute inline
//! with zero mutex or condvar overhead.
//!
//! # Safety
//!
//! This module uses a small, isolated `unsafe` block to erase the caller's
//! borrow lifetime while tasks are dispatched to persistent worker threads.
//! Soundness is enforced by [`BatchGuard`]: `verify_batch_into` cannot return
//! (even if unwinding) until every task in the batch has completed and no
//! worker holds a pointer into the caller's task or result slices. Each task
//! index is claimed at most once via an atomic counter, so workers write only
//! to disjoint result slots.

#![allow(unsafe_code)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt;
use std::marker::PhantomData;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};

use super::keys::SigAlgorithm;
use super::sign::{ParsedVerifyKey, VerifyScratch};
use crate::error::SigError;

thread_local! {
    static LOCAL_SCRATCH: RefCell<Option<VerifyScratch>> = const { RefCell::new(None) };
}

fn with_local_scratch<R>(f: impl FnOnce(Result<&mut VerifyScratch, SigError>) -> R) -> R {
    LOCAL_SCRATCH.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            match VerifyScratch::new() {
                Ok(scratch) => *slot = Some(scratch),
                Err(err) => return f(Err(err)),
            }
        }
        match slot.as_mut() {
            Some(scratch) => f(Ok(scratch)),
            None => f(Err(SigError::Malformed)),
        }
    })
}

/// One borrowed signature verification task for batch execution.
#[derive(Clone, Copy)]
pub struct VerifyTask<'a> {
    /// Pre-parsed public key handle.
    pub key: &'a ParsedVerifyKey,
    /// Exact signed payload bytes.
    pub payload: &'a [u8],
    /// Signature algorithm claimed by the signature.
    pub alg: SigAlgorithm,
    /// Borrowed signature bytes.
    pub signature: &'a [u8],
}

impl fmt::Debug for VerifyTask<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyTask")
            .field("key", &self.key)
            .field("payload_len", &self.payload.len())
            .field("alg", &self.alg)
            .field("signature_len", &self.signature.len())
            .finish()
    }
}

impl<'a> VerifyTask<'a> {
    /// Creates a borrowed verification task.
    pub const fn new(
        key: &'a ParsedVerifyKey,
        payload: &'a [u8],
        alg: SigAlgorithm,
        signature: &'a [u8],
    ) -> Self {
        Self {
            key,
            payload,
            alg,
            signature,
        }
    }
}

/// Lifetime-erased batch descriptor shared between the caller and workers.
///
/// `tasks_ptr` and `results_ptr` remain valid until `remaining` reaches 0,
/// because [`BatchGuard::drop`] blocks the caller thread until `done` is true.
struct RawBatch {
    tasks_ptr: *const VerifyTask<'static>,
    results_ptr: *mut Result<(), SigError>,
    len: usize,
    next_idx: AtomicUsize,
    remaining: AtomicUsize,
    done_lock: Mutex<bool>,
    done_cv: Condvar,
}

// SAFETY: `RawBatch` points to `&[VerifyTask]` (all fields are `Sync`:
// `&ParsedVerifyKey` and `&[u8]`) and `&mut [Result<(), SigError>]` where each
// index `0..len` is claimed at most once via `next_idx.fetch_add(1, Relaxed)`,
// guaranteeing exclusive write access per slot. Lifetime validity is enforced
// by `BatchGuard::drop` waiting for `remaining == 0`.
unsafe impl Send for RawBatch {}
// SAFETY: Same invariants as `Send` above.
unsafe impl Sync for RawBatch {}

impl RawBatch {
    fn claim(&self) -> Option<usize> {
        let idx = self.next_idx.fetch_add(1, Ordering::Relaxed);
        if idx < self.len {
            Some(idx)
        } else {
            None
        }
    }

    fn execute_index(&self, idx: usize, scratch: &mut Result<VerifyScratch, SigError>) {
        // SAFETY: `idx < self.len` was uniquely claimed via `claim()`, and
        // `BatchGuard` keeps the caller's slices alive until `remaining == 0`.
        let result = match scratch {
            Ok(s) => {
                let task = unsafe { *self.tasks_ptr.add(idx) };
                match panic::catch_unwind(AssertUnwindSafe(|| {
                    task.key
                        .verify_signature_bytes(s, task.payload, task.alg, task.signature)
                })) {
                    Ok(res) => res,
                    Err(_) => Err(SigError::Malformed),
                }
            }
            Err(err) => Err(err.clone()),
        };

        // SAFETY: `idx < self.len` is exclusively owned by this thread, and
        // `BatchGuard` keeps `results_ptr` alive until `remaining == 0`.
        unsafe {
            *self.results_ptr.add(idx) = result;
        }

        if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
            let mut done = match self.done_lock.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            *done = true;
            self.done_cv.notify_one();
        }
    }

    fn execute_index_with_local_scratch(&self, idx: usize) {
        let result = with_local_scratch(|scratch| match scratch {
            Ok(s) => {
                // SAFETY: `idx < self.len` was uniquely claimed via `claim()`,
                // and `BatchGuard` keeps the caller's slices alive until
                // `remaining == 0`.
                let task = unsafe { *self.tasks_ptr.add(idx) };
                match panic::catch_unwind(AssertUnwindSafe(|| {
                    task.key
                        .verify_signature_bytes(s, task.payload, task.alg, task.signature)
                })) {
                    Ok(res) => res,
                    Err(_) => Err(SigError::Malformed),
                }
            }
            Err(err) => Err(err),
        });

        // SAFETY: `idx < self.len` is exclusively owned by this thread, and
        // `BatchGuard` keeps `results_ptr` alive until `remaining == 0`.
        unsafe {
            *self.results_ptr.add(idx) = result;
        }

        if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
            let mut done = match self.done_lock.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            *done = true;
            self.done_cv.notify_one();
        }
    }

    fn wait_done(&self) {
        if self.remaining.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut done = match self.done_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        while !*done {
            done = match self.done_cv.wait(done) {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
    }
}

struct BatchGuard<'a> {
    batch: Arc<RawBatch>,
    _lifetime: PhantomData<&'a ()>,
}

impl Drop for BatchGuard<'_> {
    fn drop(&mut self) {
        self.batch.wait_done();
    }
}

struct PoolQueue {
    batches: VecDeque<Arc<RawBatch>>,
    shutdown: bool,
}

struct PoolShared {
    queue: Mutex<PoolQueue>,
    cv: Condvar,
}

fn worker_loop(shared: Arc<PoolShared>) {
    let mut scratch = VerifyScratch::new();
    loop {
        let work = {
            let mut state = match shared.queue.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            loop {
                if let Some(batch) = state.batches.front().cloned() {
                    if let Some(idx) = batch.claim() {
                        if idx.saturating_add(1) >= batch.len {
                            let _ = state.batches.pop_front();
                        }
                        break Some((batch, idx));
                    }
                    let _ = state.batches.pop_front();
                    continue;
                }
                if state.shutdown {
                    break None;
                }
                state = match shared.cv.wait(state) {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
            }
        };

        let Some((batch, mut idx)) = work else {
            return;
        };

        loop {
            batch.execute_index(idx, &mut scratch);
            match batch.claim() {
                Some(next) => idx = next,
                None => break,
            }
        }
    }
}

/// Bounded persistent worker pool for parallel signature verification.
///
/// Spawns up to `available_parallelism() - 1` background worker threads (0 on
/// single-core hosts), each owning a reusable [`VerifyScratch`]. The calling
/// thread also participates in batch execution using a thread-local
/// [`VerifyScratch`], avoiding oversubscription and preventing deadlock when
/// multiple caller threads submit batches concurrently.
pub struct VerifyWorkerPool {
    total_workers: usize,
    shared: Arc<PoolShared>,
    handles: Mutex<Vec<JoinHandle<()>>>,
}

impl fmt::Debug for VerifyWorkerPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyWorkerPool")
            .field("total_workers", &self.total_workers)
            .finish_non_exhaustive()
    }
}

impl VerifyWorkerPool {
    /// Returns the process-global bounded persistent verification worker pool,
    /// sized to the host's available CPU parallelism.
    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<VerifyWorkerPool> = OnceLock::new();
        GLOBAL.get_or_init(|| {
            let cpus = thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(1);
            Self::new(cpus)
        })
    }

    /// Creates a bounded persistent worker pool with up to `max_workers`
    /// concurrent executors (clamped to `1..=available_parallelism()`).
    pub fn new(max_workers: usize) -> Self {
        let host_cpus = thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        let total_workers = max_workers.clamp(1, host_cpus);
        let bg_workers = total_workers.saturating_sub(1);
        let shared = Arc::new(PoolShared {
            queue: Mutex::new(PoolQueue {
                batches: VecDeque::new(),
                shutdown: false,
            }),
            cv: Condvar::new(),
        });

        let mut handles = Vec::with_capacity(bg_workers);
        for index in 0..bg_workers {
            let shared_clone = Arc::clone(&shared);
            let builder = thread::Builder::new().name(format!("pqvcs-verify-{index}"));
            match builder.spawn(move || worker_loop(shared_clone)) {
                Ok(handle) => handles.push(handle),
                Err(_) => break,
            }
        }
        let actual_total = handles.len().saturating_add(1);
        Self {
            total_workers: actual_total,
            shared,
            handles: Mutex::new(handles),
        }
    }

    /// Total concurrent verification capacity (background workers plus caller).
    pub const fn worker_count(&self) -> usize {
        self.total_workers
    }

    /// Verifies a single borrowed signature inline using a thread-local
    /// [`VerifyScratch`] with zero pool synchronization overhead.
    pub fn verify_one(
        key: &ParsedVerifyKey,
        payload: &[u8],
        alg: SigAlgorithm,
        signature: &[u8],
    ) -> Result<(), SigError> {
        with_local_scratch(|scratch| match scratch {
            Ok(s) => key.verify_signature_bytes(s, payload, alg, signature),
            Err(err) => Err(err),
        })
    }

    /// Verifies `tasks` and writes each outcome into the corresponding index
    /// of `results` (for `0..tasks.len().min(results.len())`).
    ///
    /// Executes inline with zero synchronization overhead when the batch has
    /// at most one task or the pool has only one worker.
    pub fn verify_batch_into(
        &self,
        tasks: &[VerifyTask<'_>],
        results: &mut [Result<(), SigError>],
    ) {
        let len = tasks.len().min(results.len());
        if len == 0 {
            return;
        }
        let Some(task_slice) = tasks.get(..len) else {
            return;
        };
        let Some(result_slice) = results.get_mut(..len) else {
            return;
        };

        if len == 1 || self.total_workers <= 1 {
            with_local_scratch(|scratch| match scratch {
                Ok(s) => {
                    for (task, slot) in task_slice.iter().zip(result_slice.iter_mut()) {
                        *slot = task.key.verify_signature_bytes(
                            s,
                            task.payload,
                            task.alg,
                            task.signature,
                        );
                    }
                }
                Err(err) => {
                    for slot in result_slice.iter_mut() {
                        *slot = Err(err.clone());
                    }
                }
            });
            return;
        }

        let batch = Arc::new(RawBatch {
            // SAFETY: Lifetime erasure is sound because `BatchGuard` blocks
            // until `remaining == 0` before `verify_batch_into` can return.
            tasks_ptr: task_slice.as_ptr().cast::<VerifyTask<'static>>(),
            results_ptr: result_slice.as_mut_ptr(),
            len,
            next_idx: AtomicUsize::new(0),
            remaining: AtomicUsize::new(len),
            done_lock: Mutex::new(false),
            done_cv: Condvar::new(),
        });

        let guard = BatchGuard {
            batch: Arc::clone(&batch),
            _lifetime: PhantomData,
        };

        {
            let mut state = match self.shared.queue.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            state.batches.push_back(Arc::clone(&batch));
        }
        if len == 2 {
            self.shared.cv.notify_one();
        } else {
            self.shared.cv.notify_all();
        }

        // Calling thread participates in executing its own batch so there is
        // zero wakeup latency for the first task and deadlock is impossible.
        while let Some(idx) = batch.claim() {
            batch.execute_index_with_local_scratch(idx);
        }

        drop(guard);
    }

    /// Verifies `tasks` in parallel using this persistent worker pool and
    /// returns one `Result<(), SigError>` per task in identical index order.
    pub fn verify_batch(&self, tasks: &[VerifyTask<'_>]) -> Vec<Result<(), SigError>> {
        if tasks.is_empty() {
            return Vec::new();
        }
        let mut results = vec![Err(SigError::Malformed); tasks.len()];
        self.verify_batch_into(tasks, &mut results);
        results
    }
}

impl Drop for VerifyWorkerPool {
    fn drop(&mut self) {
        {
            let mut state = match self.shared.queue.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            state.shutdown = true;
        }
        self.shared.cv.notify_all();
        let mut handles = match self.handles.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        for handle in handles.drain(..) {
            let _ = handle.join();
        }
    }
}

/// Verifies `tasks` using the process-global bounded persistent worker pool.
pub fn verify_batch(tasks: &[VerifyTask<'_>]) -> Vec<Result<(), SigError>> {
    VerifyWorkerPool::global().verify_batch(tasks)
}
