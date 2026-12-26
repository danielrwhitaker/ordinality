//! Lazy `GIT_IMPORT` sync-record decoding and validation for [`OpIndex`].

use std::collections::{HashMap, HashSet};
#[cfg(any(test, debug_assertions))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::store::{FsStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::{IndexData, IndexedOp, OpIndex};
use crate::repo::Repo;

/// How a Git sync operation's `GitSyncRecord` is applied to [`IndexData`].
pub(crate) enum GitSyncApply {
    /// Not a Git sync operation.
    None,
    /// A `GIT_EXPORT` operation (creates zero revisions).
    Export(ObjectId),
    /// A `GIT_IMPORT` operation whose `GitSyncRecord` was already decoded on the write path.
    DecodedImport(ObjectId, Vec<ObjectId>),
    /// A `GIT_IMPORT` operation replayed without reading its `GitSyncRecord` yet.
    DeferredImport(ObjectId),
}

/// One replayed `GIT_IMPORT` operation whose `GitSyncRecord::revisions` are
/// decoded and cached on demand.
#[derive(Debug)]
pub(crate) struct LazyGitImport {
    position: usize,
    sync_id: ObjectId,
    revisions: OnceLock<Vec<ObjectId>>,
}

/// Cached creator map for lazily decoded `GIT_IMPORT` operations.
#[derive(Debug, Default)]
pub(crate) struct LazyCreatorCache {
    creators: HashMap<ObjectId, usize>,
    all_loaded: bool,
}

impl OpIndex {
    /// Builds lazy `GIT_IMPORT` tracking tables from replayed `IndexData`.
    pub(crate) fn build_lazy_imports(
        index: &IndexData,
    ) -> (Vec<LazyGitImport>, HashMap<usize, usize>) {
        let pending = &index.pending_git_imports;
        let mut lazy_imports = Vec::with_capacity(pending.len());
        let mut positions = HashMap::with_capacity(pending.len());
        for (slot, (position, sync_id)) in pending.iter().enumerate() {
            positions.insert(*position, slot);
            lazy_imports.push(LazyGitImport {
                position: *position,
                sync_id: sync_id.clone(),
                revisions: OnceLock::new(),
            });
        }
        (lazy_imports, positions)
    }

    /// Builds an `OpIndex` from replayed `IndexData` and an open `OpLogFile`.
    pub(crate) fn from_replayed(
        log: OpLogFile,
        index: IndexData,
        store: FsStore,
        log_file_len: u64,
    ) -> Self {
        let (lazy_git_imports, lazy_git_import_positions) = Self::build_lazy_imports(&index);
        Self {
            log,
            index,
            store,
            lazy_git_imports,
            lazy_git_import_positions,
            lazy_revision_creator: Mutex::new(LazyCreatorCache::default()),
            all_revisions: OnceLock::new(),
            log_file_len,
            git_recovery_interference: false,
            #[cfg(any(test, debug_assertions))]
            lazy_git_sync_reads: AtomicUsize::new(0),
        }
    }

    /// Rebuilds and resets all lazy `GIT_IMPORT` caches after `self.index` is refreshed.
    pub(crate) fn reset_lazy_git_imports(&mut self, store: FsStore) {
        let (lazy_git_imports, lazy_git_import_positions) = Self::build_lazy_imports(&self.index);
        self.store = store;
        self.lazy_git_imports = lazy_git_imports;
        self.lazy_git_import_positions = lazy_git_import_positions;
        self.lazy_revision_creator = Mutex::new(LazyCreatorCache::default());
        self.all_revisions = OnceLock::new();
        #[cfg(any(test, debug_assertions))]
        self.lazy_git_sync_reads.store(0, Ordering::Relaxed);
    }

    /// Number of lazy `GitSyncRecord` object-store reads performed by this `OpIndex`
    /// since it was opened (or last refreshed).
    #[cfg(any(test, debug_assertions))]
    pub fn lazy_git_sync_reads(&self) -> usize {
        self.lazy_git_sync_reads.load(Ordering::Relaxed)
    }

    /// Loads a single deferred `GIT_IMPORT` sync record under the lazy-creator
    /// lock, caches its revisions in `entry.revisions`, and indexes them in `cache`.
    fn load_lazy_import_locked<'a>(
        &self,
        entry: &'a LazyGitImport,
        cache: &mut LazyCreatorCache,
    ) -> Result<&'a [ObjectId], KernelError> {
        if let Some(revs) = entry.revisions.get() {
            return Ok(revs.as_slice());
        }
        #[cfg(any(test, debug_assertions))]
        self.lazy_git_sync_reads.fetch_add(1, Ordering::Relaxed);
        let corrupt = || KernelError::Corrupt {
            index: u64::try_from(entry.position).unwrap_or(u64::MAX),
        };
        let bytes = self.store.get(&entry.sync_id).map_err(|e| match e {
            KernelError::NotFound(_) | KernelError::Integrity(_) | KernelError::Decode(_) => {
                corrupt()
            }
            other => other,
        })?;
        let sync = GitSyncRecord::decode(&bytes).map_err(|_| corrupt())?;
        let revs = entry.revisions.get_or_init(|| sync.revisions);
        for rev in revs {
            if !self.index.revision_creator.contains_key(rev) {
                cache
                    .creators
                    .entry(rev.clone())
                    .and_modify(|existing| {
                        if entry.position < *existing {
                            *existing = entry.position;
                        }
                    })
                    .or_insert(entry.position);
            }
        }
        Ok(revs.as_slice())
    }

    /// The Revisions created by the Operation at `position`.
    ///
    /// For replayed `GIT_IMPORT` operations, this lazily reads, verifies, and
    /// caches that operation's `GitSyncRecord` on first access.
    pub fn created_revisions(&self, position: usize) -> Result<&[ObjectId], KernelError> {
        if let Some(&slot) = self.lazy_git_import_positions.get(&position) {
            let entry = self
                .lazy_git_imports
                .get(slot)
                .ok_or(KernelError::InvalidParams(
                    "operation position out of range",
                ))?;
            if let Some(revs) = entry.revisions.get() {
                return Ok(revs.as_slice());
            }
            let mut cache = self
                .lazy_revision_creator
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            return self.load_lazy_import_locked(entry, &mut cache);
        }
        self.index
            .ops
            .get(position)
            .map(|op| op.created.as_slice())
            .ok_or(KernelError::InvalidParams(
                "operation position out of range",
            ))
    }

    /// The Operation that created `revision`.
    ///
    /// Locally created revisions are satisfied directly from the in-memory
    /// index without reading any `GIT_IMPORT` objects. Imported revisions
    /// lazily decode and cache `GIT_IMPORT` sync records on demand.
    pub fn creator(&self, revision: &ObjectId) -> Result<Option<&IndexedOp>, KernelError> {
        if let Some(&p) = self.index.revision_creator.get(revision) {
            return Ok(self.index.ops.get(p));
        }
        if self.lazy_git_imports.is_empty() {
            return Ok(None);
        }
        let mut cache = self
            .lazy_revision_creator
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(&p) = cache.creators.get(revision) {
            return Ok(self.index.ops.get(p));
        }
        if cache.all_loaded {
            return Ok(None);
        }
        for entry in self.lazy_git_imports.iter().rev() {
            if entry.revisions.get().is_some() {
                continue;
            }
            self.load_lazy_import_locked(entry, &mut cache)?;
            if let Some(&p) = cache.creators.get(revision) {
                return Ok(self.index.ops.get(p));
            }
        }
        cache.all_loaded = true;
        Ok(None)
    }

    /// Every Revision the Operation_Log names as created, Rescue_Revisions
    /// included, in the order created.
    ///
    /// When the log contains replayed `GIT_IMPORT` operations, this lazily
    /// decodes and caches their `GitSyncRecord` revision lists on first call.
    pub fn revisions(&self) -> Result<&[ObjectId], KernelError> {
        if self.lazy_git_imports.is_empty() {
            return Ok(self.index.revisions.as_slice());
        }
        if let Some(all) = self.all_revisions.get() {
            return Ok(all.as_slice());
        }
        {
            let mut cache = self
                .lazy_revision_creator
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !cache.all_loaded {
                for entry in &self.lazy_git_imports {
                    if entry.revisions.get().is_none() {
                        self.load_lazy_import_locked(entry, &mut cache)?;
                    }
                }
                cache.all_loaded = true;
            }
        }
        let all = self.all_revisions.get_or_init(|| {
            let mut ordered = Vec::with_capacity(self.index.revisions.len());
            let mut seen: HashSet<&ObjectId> = HashSet::with_capacity(self.index.revisions.len());
            for op in &self.index.ops {
                let slice: &[ObjectId] =
                    if let Some(&slot) = self.lazy_git_import_positions.get(&op.position) {
                        self.lazy_git_imports
                            .get(slot)
                            .and_then(|entry| entry.revisions.get())
                            .map_or(&[], Vec::as_slice)
                    } else {
                        op.created.as_slice()
                    };
                for rev in slice {
                    if seen.insert(rev) {
                        ordered.push(rev.clone());
                    }
                }
            }
            ordered
        });
        Ok(all.as_slice())
    }
}

/// Validates the input/output shape of a `GIT_IMPORT` or `GIT_EXPORT`
/// operation without reading any objects from the store. Returns
/// `Ok(Some(sync_id))` for Git sync operations and `Ok(None)` for all others.
pub(crate) fn validate_git_sync_shape(
    op: &LocalOperationRecord,
) -> Result<Option<&ObjectId>, KernelError> {
    if !matches!(op.operation_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
        return Ok(None);
    }
    let inputs_and_outputs = (op.inputs.as_slice(), op.outputs.as_slice());
    let ([input_view], [output_view, sync_id]) = inputs_and_outputs else {
        return Err(KernelError::InvalidParams(
            "Git sync operations require one input and two outputs",
        ));
    };
    if op.operation_type == op_type::GIT_EXPORT && input_view != output_view {
        return Err(KernelError::InvalidParams(
            "this operation type keeps the view unchanged",
        ));
    }
    Ok(Some(sync_id))
}

/// Reads and validates a Git sync output eagerly on the write path before
/// appending an Operation to `.ord/oplog`.
pub(crate) fn read_git_sync(
    repo: &Repo,
    op: &LocalOperationRecord,
) -> Result<Option<(ObjectId, GitSyncRecord)>, KernelError> {
    let Some(sync_id) = validate_git_sync_shape(op)? else {
        return Ok(None);
    };
    let sync = GitSyncRecord::decode(&repo.store().get(sync_id)?)?;
    Ok(Some((sync_id.clone(), sync)))
}
