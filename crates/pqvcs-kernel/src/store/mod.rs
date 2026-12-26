//! Immutable, content-addressed object storage (Requirement 3).
//!
//! One interface, [`ObjectStore`], with an in-memory and a filesystem
//! implementation (Requirement 3.7). Neither has a delete, update or overwrite
//! operation (Requirement 3.6).

#[doc(hidden)]
pub mod fs;
#[doc(hidden)]
pub mod memory;
#[doc(hidden)]
pub mod pack;
#[doc(hidden)]
pub mod pack_cache;
mod pool;

pub use fs::{CleanupStats, FsStore, FsStoreBatch, PackConsolidationSummary};
pub use memory::MemoryStore;
pub use pack::{PackFileInfo, PackSummary};
pub use pack_cache::PackIndexSnapshot;
#[doc(hidden)]
pub use pool::BatchWorkerPool;

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::check_object;

/// Upper bound on worker threads used by parallel batch operations.
pub(crate) const MAX_PARALLEL_WORKERS: usize = 16;

/// A validated, canonically encoded object paired with its precomputed [`ObjectId`].
///
/// Constructed only through validating constructors within `pqvcs-kernel` so
/// external callers cannot forge unvalidated bytes or mismatched digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedObject {
    id: ObjectId,
    bytes: Vec<u8>,
}

impl PreparedObject {
    /// Validates canonical object bytes (length bound and framing) and computes
    /// their [`ObjectId`] under `alg`.
    pub fn prepare(alg: HashAlgorithm, bytes: Vec<u8>) -> Result<Self, KernelError> {
        let len = u64::try_from(bytes.len()).map_err(|_| fs::object_too_large())?;
        fs::check_object_len(len)?;
        check_object(&bytes)?;
        let id = ObjectId::of_encoded(alg, &bytes);
        Ok(Self { id, bytes })
    }

    /// Wraps already-validated canonical object bytes and their matching Object_ID.
    #[doc(hidden)]
    pub fn new_validated(id: ObjectId, bytes: Vec<u8>) -> Self {
        Self { id, bytes }
    }

    /// Returns the precomputed Object_ID for this object.
    pub fn id(&self) -> &ObjectId {
        &self.id
    }

    /// Returns the canonical encoded bytes for this object.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Unwraps the precomputed Object_ID and owned encoded bytes without copying.
    pub(crate) fn into_parts(self) -> (ObjectId, Vec<u8>) {
        (self.id, self.bytes)
    }
}

/// An immutable object store.
pub trait ObjectStore {
    /// Stores canonical object bytes and returns their Object_ID (Requirement 3.1).
    ///
    /// The bytes must decode as a known object kind (blob, chunk or file
    /// manifest). Storing an object that is already present returns the same
    /// Object_ID and leaves the stored bytes unchanged (Requirement 3.3).
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError>;

    /// Returns the stored bytes for `id` after checking they hash to `id`.
    ///
    /// [`KernelError::Integrity`] if they don't (Requirement 3.4), and
    /// [`KernelError::NotFound`] if `id` is not stored (Requirement 3.5).
    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError>;

    /// Whether an object with this Object_ID is stored. Does not verify it.
    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError>;

    /// Stores a slice of encoded objects and returns their Object_IDs in input order.
    ///
    /// The default implementation calls [`Self::put`] sequentially so `!Sync`
    /// wrappers continue working unchanged. Concurrent backends override this
    /// to validate and hash objects across bounded worker threads.
    fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        let mut ids = Vec::with_capacity(encoded.len());
        for bytes in encoded {
            ids.push(self.put(bytes)?);
        }
        Ok(ids)
    }

    /// Stores a batch of pre-validated, pre-hashed objects and returns their
    /// Object_IDs in input order.
    ///
    /// The default implementation calls [`Self::put`] sequentially so `!Sync`
    /// wrappers continue working unchanged. Backends that own their storage
    /// override this to validate only the hash algorithm (and size limits) and
    /// move or stage owned payloads directly without re-decoding, re-hashing,
    /// or spawning another worker scope.
    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        let mut ids = Vec::with_capacity(objects.len());
        for obj in objects {
            ids.push(self.put(obj.as_bytes())?);
        }
        Ok(ids)
    }

    /// Fetches and verifies a slice of objects, returning their bytes in input order.
    ///
    /// The default implementation calls [`Self::get`] sequentially so `!Sync`
    /// wrappers continue working unchanged. Concurrent backends override this
    /// to read and verify objects across bounded worker threads.
    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.get(id)?);
        }
        Ok(out)
    }
}

/// Checks that `bytes` hash to `id`, returning [`KernelError::Integrity`] on mismatch.
fn verify_bytes(id: &ObjectId, bytes: &[u8]) -> Result<(), KernelError> {
    if id.alg().digest(bytes) == id.digest() {
        Ok(())
    } else {
        Err(KernelError::Integrity(id.clone()))
    }
}

/// Returns `bytes` if they hash to `id`, otherwise [`KernelError::Integrity`].
#[doc(hidden)]
pub fn verified(id: &ObjectId, bytes: Vec<u8>) -> Result<Vec<u8>, KernelError> {
    verify_bytes(id, &bytes)?;
    Ok(bytes)
}

/// Returns the bounded parallel worker count for this host.
#[doc(hidden)]
pub fn available_parallel_workers() -> usize {
    std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1)
        .min(MAX_PARALLEL_WORKERS)
}

/// Returns the bounded worker count for a batch of `item_count` items.
fn parallel_workers(item_count: usize) -> usize {
    item_count.min(available_parallel_workers())
}

/// Minimum number of items before `try_map_parallel` spawns scoped worker
/// threads instead of running inline on the calling thread.
pub(crate) const PARALLEL_INLINE_THRESHOLD: usize = 8;

/// Applies `f` to every item in `items` across bounded scoped worker threads.
///
/// Preserves exact input order in the returned vector. If one or more items
/// fail, returns the error for the lowest-indexed failing item deterministically.
#[doc(hidden)]
pub fn try_map_parallel<T, U>(
    items: &[T],
    f: impl Fn(&T) -> Result<U, KernelError> + Sync,
) -> Result<Vec<U>, KernelError>
where
    T: Sync,
    U: Send,
{
    let worker_count = parallel_workers(items.len());
    if items.len() <= PARALLEL_INLINE_THRESHOLD || worker_count <= 1 {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(f(item)?);
        }
        return Ok(out);
    }

    type WorkerBatch<U> = Vec<(usize, Result<U, KernelError>)>;

    let next = AtomicUsize::new(0);
    let first_err_idx = AtomicUsize::new(usize::MAX);
    let worker_results: Result<Vec<WorkerBatch<U>>, KernelError> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            handles.push(scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let limit = first_err_idx.load(Ordering::Relaxed);
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    if idx >= limit {
                        break;
                    }
                    let Some(item) = items.get(idx) else {
                        break;
                    };
                    match f(item) {
                        Ok(val) => local.push((idx, Ok(val))),
                        Err(err) => {
                            first_err_idx.fetch_min(idx, Ordering::Relaxed);
                            local.push((idx, Err(err)));
                            break;
                        }
                    }
                }
                local
            }));
        }

        let mut all = Vec::with_capacity(worker_count);
        let mut panicked = false;
        for handle in handles {
            match handle.join() {
                Ok(local) => all.push(local),
                Err(_) => panicked = true,
            }
        }
        if panicked {
            return Err(KernelError::Io(std::io::Error::other(
                "parallel worker thread panicked",
            )));
        }
        Ok(all)
    });

    let all = worker_results?;
    let mut slots: Vec<Option<U>> = (0..items.len()).map(|_| None).collect();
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
                KernelError::Io(std::io::Error::other("missing parallel worker output"))
            })
        })
        .collect()
}
