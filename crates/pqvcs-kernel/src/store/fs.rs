//! Filesystem object store.
//!
//! Layout: `<root>/objects/<alg>/<first two hex chars>/<remaining hex>`.
//! A new object is written to a temporary file in its target directory,
//! fsynced, then renamed into place. If the target already exists, nothing is
//! written (Requirement 3.3).
//!
//! Durability: on Unix each directory `put` creates (`<alg>/`, the shard) is
//! made durable by syncing its parent, and the shard is synced after the
//! rename, so an object is on stable storage when `put` returns. M2's
//! Operation_Log relies on that: objects first, then the Operation (M2
//! Requirement 5.8). Windows has no portable directory fsync, so there these
//! syncs do nothing (the M1 gap the M2 design names).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(debug_assertions)]
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

mod batch;
#[cfg(debug_assertions)]
mod batch_hooks;
mod sync_pool;

pub use batch::FsStoreBatch;
#[cfg(any(debug_assertions, not(target_os = "linux")))]
#[doc(hidden)]
pub use batch::BATCH_CHUNK_SIZE;
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub use batch::LINUX_SYNCFS_THRESHOLD;
#[cfg(debug_assertions)]
#[doc(hidden)]
pub use batch_hooks::{batch_get_hook, stage_write_hook};
#[cfg(all(debug_assertions, target_os = "linux"))]
#[doc(hidden)]
pub use batch_hooks::{sync_data_hook, syncfs_hook};
use sync_pool::{run_fs_sync_tasks, FsSyncTask};
#[cfg(debug_assertions)]
use sync_pool::{MAX_SYNC_WORKERS, SYNC_INLINE_THRESHOLD};

use super::pack::{self, PackFileInfo, PackSummary};
use super::pack_cache::{PackCache, PackIndexSnapshot, PackReadSnapshot};
use super::{try_map_parallel, verified, ObjectStore, PreparedObject};
use crate::atomic_rename;
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::check_object;
use crate::regular_file;

// Store chunks are at most 16 MiB; metadata can describe much larger trees.
#[doc(hidden)]
pub const MAX_OBJECT_LEN: u64 = 256 << 20;

pub(super) fn object_too_large() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "object exceeds 256 MiB")
}

pub(super) fn check_object_len(len: u64) -> io::Result<()> {
    if len > MAX_OBJECT_LEN {
        return Err(object_too_large());
    }
    Ok(())
}

fn read_object(path: &Path) -> io::Result<Vec<u8>> {
    let (file, metadata) = regular_file::open_with_metadata(path, false)?;
    read_object_from(file, metadata.len())
}

#[doc(hidden)]
pub fn read_object_from(mut reader: impl Read, hinted_len: u64) -> io::Result<Vec<u8>> {
    check_object_len(hinted_len)?;
    let hinted_usize = usize::try_from(hinted_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "object length exceeds addressable memory",
        )
    })?;
    let buf_len = hinted_usize.checked_add(1).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "object length exceeds addressable memory",
        )
    })?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(buf_len)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    bytes.resize(buf_len, 0);

    let mut filled: usize = 0;
    let mut saw_read = false;
    while !saw_read || filled < hinted_usize {
        let Some(dst) = bytes.get_mut(filled..) else {
            break;
        };
        match reader.read(dst) {
            Ok(0) => break,
            Ok(n) => {
                saw_read = true;
                filled = filled.saturating_add(n);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    bytes.truncate(filled);

    if filled > hinted_usize {
        let filled_u64 = u64::try_from(filled).map_err(|_| object_too_large())?;
        let remaining = MAX_OBJECT_LEN.saturating_add(1).saturating_sub(filled_u64);
        reader.take(remaining).read_to_end(&mut bytes)?;
        if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_OBJECT_LEN) {
            return Err(object_too_large());
        }
    }
    Ok(bytes)
}

/// Temporary file names start with this; object file names are pure hex, so they never collide.
#[doc(hidden)]
pub const TEMP_PREFIX: &str = ".tmp-";

/// Distinguishes temporary files made by one process.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Counts of files and bytes removed by a filesystem maintenance operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CleanupStats {
    /// Number of files removed.
    pub files_removed: u64,
    /// Total bytes of the removed files.
    pub bytes_removed: u64,
}

/// Summary returned after consolidating reachable objects into a single v2
/// packfile and deleting superseded `.pack` and `.idx` pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackConsolidationSummary {
    /// Summary of the newly published consolidated v2 packfile.
    pub pack: PackSummary,
    /// Number of superseded `.pack` / `.idx` pairs removed.
    pub packs_removed: u64,
    /// Total bytes of superseded `.pack` and `.idx` files removed.
    pub pack_bytes_removed: u64,
}

/// An object store in a directory tree. IDs are computed with the store's hash algorithm.
#[derive(Debug, Clone)]
pub struct FsStore {
    root: PathBuf,
    alg: HashAlgorithm,
    pack_cache: Arc<PackCache>,
}

impl FsStore {
    /// A store rooted at `root`, naming new objects with `alg`.
    ///
    /// Directories are created as objects are written.
    pub fn new(root: impl Into<PathBuf>, alg: HashAlgorithm) -> Self {
        let root = root.into();
        let packs_dir = root.join("objects").join("packs");
        Self {
            root,
            alg,
            pack_cache: Arc::new(PackCache::new(packs_dir)),
        }
    }

    /// The hash algorithm used for new Object_IDs.
    pub fn alg(&self) -> HashAlgorithm {
        self.alg
    }

    /// The directory that holds draft packfiles and their sorted indexes.
    pub fn packs_dir(&self) -> PathBuf {
        self.root.join("objects").join("packs")
    }

    /// The file that holds loose object `id`.
    pub fn object_path(&self, id: &ObjectId) -> PathBuf {
        let hex = hex::encode(id.digest());
        // Digests are at least 48 bytes, so the split always succeeds.
        let (dir, file) = hex.split_at_checked(2).unwrap_or(("", &hex));
        self.root
            .join("objects")
            .join(id.alg().name())
            .join(dir)
            .join(file)
    }

    /// Returns whether `id` is stored in any published packfile.
    pub fn pack_contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.pack_cache.contains(id)
    }

    /// Returns a validated in-memory snapshot of all published pack indexes
    /// for repeated membership checks without per-object filesystem metadata calls.
    pub fn pack_index_snapshot(&self) -> Result<PackIndexSnapshot, KernelError> {
        self.pack_cache.snapshot()
    }

    /// Re-stats all cached `.idx` files in `packs_dir` and reloads any that changed on disk.
    ///
    /// Steady-state lookups trust immutable, content-addressed `.idx` files until
    /// `packs_dir` metadata or pack publication generation changes; integrity
    /// tooling can call this helper to explicitly verify on-disk `.idx` metadata.
    pub fn revalidate_pack_cache(&self) -> Result<(), KernelError> {
        self.pack_cache.revalidate()
    }

    #[doc(hidden)]
    pub fn get_with_snapshot(
        &self,
        id: &ObjectId,
        snapshot: &PackReadSnapshot<'_>,
    ) -> Result<Vec<u8>, KernelError> {
        match read_object(&self.object_path(id)) {
            Ok(bytes) => verified(id, bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => match snapshot.get(id)? {
                Some(bytes) => Ok(bytes),
                None => self.get(id),
            },
            Err(e) => Err(e.into()),
        }
    }

    pub(super) fn get_with_index_snapshot(
        &self,
        id: &ObjectId,
        snapshot: &PackIndexSnapshot,
    ) -> Result<Vec<u8>, KernelError> {
        match read_object(&self.object_path(id)) {
            Ok(bytes) => verified(id, bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match self.pack_cache.get_with_index_snapshot(id, snapshot)? {
                    Some(bytes) => Ok(bytes),
                    None => self.get(id),
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn pack_cache(&self) -> &PackCache {
        &self.pack_cache
    }

    /// Lists all loose objects currently stored under `<root>/objects/<alg>/`,
    /// returning each `(ObjectId, file_size_bytes)` in deterministic order.
    pub fn list_loose_objects(&self) -> Result<Vec<(ObjectId, u64)>, KernelError> {
        let mut out = Vec::new();
        for alg in HashAlgorithm::ALL {
            let alg_dir = self.root.join("objects").join(alg.name());
            let shards = match fs::read_dir(&alg_dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            for shard in shards {
                let shard = shard?;
                let shard_name = shard.file_name();
                let Some(prefix) = shard_name.to_str() else {
                    continue;
                };
                if prefix.len() != 2
                    || !prefix
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    || !shard.file_type()?.is_dir()
                {
                    continue;
                }
                for entry in fs::read_dir(shard.path())? {
                    let entry = entry?;
                    let name = entry.file_name();
                    let Some(rest) = name.to_str() else {
                        continue;
                    };
                    if rest.starts_with(TEMP_PREFIX) || !entry.file_type()?.is_file() {
                        continue;
                    }
                    let full_hex = format!("{prefix}{rest}");
                    if full_hex.len() != alg.len().saturating_mul(2)
                        || !full_hex
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    {
                        continue;
                    }
                    let Ok(digest) = hex::decode(&full_hex) else {
                        continue;
                    };
                    if let Ok(id) = ObjectId::from_digest(alg, &digest) {
                        let len = entry.metadata()?.len();
                        out.push((id, len));
                    }
                }
            }
        }
        out.sort_by(|a, b| a.0.digest().cmp(b.0.digest()));
        Ok(out)
    }

    /// Lists orphaned `.tmp-*` staging files under `<root>/objects/` and
    /// unpublished `.pack` files lacking a sibling `.idx` under `objects/packs/`.
    pub fn list_temp_files(&self) -> Result<Vec<(PathBuf, u64)>, KernelError> {
        let mut out = Vec::new();
        for alg in HashAlgorithm::ALL {
            let alg_dir = self.root.join("objects").join(alg.name());
            let shards = match fs::read_dir(&alg_dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            for shard in shards {
                let shard = shard?;
                if !shard.file_type()?.is_dir() {
                    continue;
                }
                for entry in fs::read_dir(shard.path())? {
                    let entry = entry?;
                    if entry
                        .file_name()
                        .to_str()
                        .is_some_and(|n| n.starts_with(TEMP_PREFIX))
                        && entry.file_type()?.is_file()
                    {
                        out.push((entry.path(), entry.metadata()?.len()));
                    }
                }
            }
        }

        let packs_dir = self.packs_dir();
        if let Ok(entries) = fs::read_dir(&packs_dir) {
            for entry in entries {
                let entry = entry?;
                if entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(TEMP_PREFIX))
                    && entry.file_type()?.is_file()
                {
                    out.push((entry.path(), entry.metadata()?.len()));
                }
            }
        }
        out.extend(pack::list_orphaned_packs(&packs_dir)?);
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// Fetches and hash-verifies `id`, returning a [`PreparedObject`] whose
    /// payload can be reused without re-reading or re-hashing from storage.
    pub fn get_prepared(&self, id: &ObjectId) -> Result<PreparedObject, KernelError> {
        let bytes = self.get(id)?;
        Ok(PreparedObject::new_validated(id.clone(), bytes))
    }

    /// Packs pre-verified [`PreparedObject`] payloads together with any
    /// remaining uncached object IDs into a new compressed packfile and sorted
    /// index under `objects/packs/`, publishing both atomically with fsync.
    ///
    /// Objects already supplied in `prepared` are streamed directly without
    /// re-reading or re-hashing them from disk and freed as they are written.
    /// Any IDs in `remaining_ids` not covered by `prepared` are streamed,
    /// verified, compressed, and written incrementally one object at a time.
    /// Loose files are NOT deleted by this method; callers may unlink
    /// superseded loose copies via
    /// [`remove_loose_objects`](Self::remove_loose_objects) only after this
    /// method returns `Ok`.
    pub fn pack_prepared_objects(
        &self,
        prepared: Vec<PreparedObject>,
        remaining_ids: &[ObjectId],
    ) -> Result<PackSummary, KernelError> {
        let mut target_ids: Vec<ObjectId> =
            Vec::with_capacity(prepared.len().saturating_add(remaining_ids.len()));
        let mut prepared_map: HashMap<ObjectId, Vec<u8>> = HashMap::with_capacity(prepared.len());
        for obj in prepared {
            if obj.id().alg() != self.alg {
                return Err(KernelError::InvalidParams(
                    "packfile objects must share one hash algorithm",
                ));
            }
            let (id, bytes) = obj.into_parts();
            target_ids.push(id.clone());
            prepared_map.entry(id).or_insert(bytes);
        }
        target_ids.extend(remaining_ids.iter().cloned());

        let pack_snapshot = self.pack_cache.read_snapshot()?;
        let summary = pack::write_pack_stream(&self.packs_dir(), self.alg, target_ids, |id| {
            if let Some(bytes) = prepared_map.remove(id) {
                return Ok(bytes);
            }
            match read_object(&self.object_path(id)) {
                Ok(bytes) => verified(id, bytes),
                Err(e) if e.kind() == io::ErrorKind::NotFound => match pack_snapshot.get(id)? {
                    Some(bytes) => Ok(bytes),
                    None => self.get(id),
                },
                Err(e) => Err(e.into()),
            }
        })?;
        self.pack_cache.notify_pack_published();
        Ok(summary)
    }

    /// Lists metadata for all published `.pack` / `.idx` pairs under `objects/packs/`.
    pub fn list_packs(&self) -> Result<Vec<PackFileInfo>, KernelError> {
        Ok(pack::list_pack_infos(&self.packs_dir())?)
    }

    /// Streams all reachable loose and packed objects into a new v2 delta
    /// packfile, publishes `.pack` and `.idx` atomically, updates `PackCache`,
    /// and then deletes superseded `.pack` / `.idx` pairs matching `self.alg`.
    ///
    /// A crash before the new `.idx` is published leaves all previous `.pack`
    /// and `.idx` pairs intact and readable.
    pub fn consolidate_packs(
        &self,
        prepared: Vec<PreparedObject>,
        reachable_ids: &[ObjectId],
    ) -> Result<PackConsolidationSummary, KernelError> {
        let old_packs: Vec<PackFileInfo> = self
            .list_packs()?
            .into_iter()
            .filter(|info| info.alg == self.alg)
            .collect();

        // Publish the new consolidated v2 `.pack` and `.idx` durably before
        // unlinking any superseded packfile.
        let pack = self.pack_prepared_objects(prepared, reachable_ids)?;

        let mut superseded_idxs: Vec<PathBuf> = Vec::new();
        let mut superseded_packs: Vec<PathBuf> = Vec::new();
        let mut packs_removed: u64 = 0;

        for old in old_packs {
            if old.pack_path == pack.pack_path || old.idx_path == pack.idx_path {
                continue;
            }
            superseded_idxs.push(old.idx_path);
            superseded_packs.push(old.pack_path);
            packs_removed = packs_removed.saturating_add(1);
        }

        let mut pack_bytes_removed: u64 = 0;
        if !superseded_idxs.is_empty() {
            // Unlink `.idx` files first so readers stop discovering old packs.
            let idx_stats = self.remove_files(&superseded_idxs)?;
            pack_bytes_removed = pack_bytes_removed.saturating_add(idx_stats.bytes_removed);

            // Drop cached handles to superseded `.pack` files and refresh
            // `PackCache` to the new `.idx` before unlinking `.pack` files
            // (required on Windows where open handles block deletion).
            self.pack_cache.evict_pack_handles(&superseded_packs);
            let _ = self.pack_cache.snapshot()?;

            let pack_stats = self.remove_files(&superseded_packs)?;
            pack_bytes_removed = pack_bytes_removed.saturating_add(pack_stats.bytes_removed);

            sync_dir(&self.packs_dir())?;
            self.pack_cache.notify_pack_published();
            let _ = self.pack_cache.snapshot()?;
        }

        Ok(PackConsolidationSummary {
            pack,
            packs_removed,
            pack_bytes_removed,
        })
    }

    /// Packs the specified objects into a new compressed packfile and sorted
    /// index under `objects/packs/`, publishing both atomically with fsync.
    ///
    /// Each object is read and verified against its [`ObjectId`] before being
    /// written to the packfile. Loose files are NOT deleted by this method;
    /// callers may unlink superseded loose copies via [`remove_loose_objects`](Self::remove_loose_objects)
    /// only after this method returns `Ok`.
    pub fn pack_objects(&self, ids: &[ObjectId]) -> Result<PackSummary, KernelError> {
        self.pack_prepared_objects(Vec::new(), ids)
    }

    /// Removes the loose object files for `ids` and prunes any shard
    /// directories that become empty.
    ///
    /// Callers must ensure that every reachable object in `ids` has already
    /// been durably published in a packfile before calling this method.
    pub fn remove_loose_objects(&self, ids: &[ObjectId]) -> Result<CleanupStats, KernelError> {
        let mut stats = CleanupStats::default();
        let mut touched_dirs = HashSet::new();
        for id in ids {
            let path = self.object_path(id);
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if !meta.is_file() {
                continue;
            }
            let len = meta.len();
            fs::remove_file(&path)?;
            stats.files_removed = stats.files_removed.saturating_add(1);
            stats.bytes_removed = stats.bytes_removed.saturating_add(len);
            if let Some(parent) = path.parent() {
                touched_dirs.insert(parent.to_path_buf());
            }
        }
        for dir in touched_dirs {
            let _ = fs::remove_dir(&dir);
        }
        Ok(stats)
    }

    /// Removes the given regular files (such as stale `.tmp-*` staging files or
    /// orphaned `.pack` files), returning counts of removed files and bytes.
    pub fn remove_files(&self, paths: &[PathBuf]) -> Result<CleanupStats, KernelError> {
        let mut stats = CleanupStats::default();
        let packs_dir = self.packs_dir();
        let mut touched_packs = false;
        for path in paths {
            let meta = match fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if !meta.is_file() {
                continue;
            }
            let len = meta.len();
            fs::remove_file(path)?;
            if path.starts_with(&packs_dir) {
                touched_packs = true;
            }
            stats.files_removed = stats.files_removed.saturating_add(1);
            stats.bytes_removed = stats.bytes_removed.saturating_add(len);
        }
        if touched_packs {
            self.pack_cache.notify_pack_published();
        }
        Ok(stats)
    }

    /// Starts a write batch that defers directory flushes until
    /// [`FsStoreBatch::finish`].
    ///
    /// [`FsStoreBatch`] implements [`ObjectStore`], so callers can pass it to
    /// [`crate::chunk::store_file`] or call [`ObjectStore::put`] for many
    /// objects and then call [`FsStoreBatch::finish`] once before the commit
    /// point (for example `OpLogFile::append`).
    pub fn batch(&self) -> FsStoreBatch<'_> {
        FsStoreBatch::new(self)
    }
}

/// Records every parent directory that will receive a new subdirectory entry
/// when `dir` is created via [`fs::create_dir_all`], walking up to the first
/// already-existing ancestor.
#[doc(hidden)]
pub fn record_missing_parents(dir: &Path, parents: &mut HashSet<PathBuf>) -> io::Result<()> {
    let mut cur = dir;
    while let Some(parent) = cur.parent() {
        if parent.as_os_str().is_empty() {
            break;
        }
        parents.insert(parent.to_path_buf());
        if parent.try_exists()? {
            break;
        }
        cur = parent;
    }
    Ok(())
}

/// Runs `f` across `items` using bounded worker threads.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn run_bounded_parallel<T: Sync>(
    items: &[T],
    f: impl Fn(&T) -> io::Result<()> + Sync,
) -> io::Result<()> {
    if items.len() <= SYNC_INLINE_THRESHOLD {
        for item in items {
            f(item)?;
        }
        return Ok(());
    }
    let worker_count = items.len().min(MAX_SYNC_WORKERS);
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let synced_ctx = synced::current();
    #[cfg(target_os = "linux")]
    let sync_data_ctx = sync_data_hook::current();
    let (next, failed, f) = (&next, &failed, &f);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let synced_ctx = Arc::clone(&synced_ctx);
            #[cfg(target_os = "linux")]
            let sync_data_ctx = sync_data_ctx.clone();
            handles.push(scope.spawn(move || -> io::Result<()> {
                synced::set_current(synced_ctx);
                #[cfg(target_os = "linux")]
                sync_data_hook::set_current(sync_data_ctx);
                while !failed.load(Ordering::Relaxed) {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(idx) else {
                        break;
                    };
                    if let Err(e) = f(item) {
                        failed.store(true, Ordering::Relaxed);
                        return Err(e);
                    }
                }
                Ok(())
            }));
        }
        let mut first_err: Option<io::Error> = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(io::Error::other("sync worker panicked"));
                    }
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    })
}

#[cfg(unix)]
fn sync_dirs(dirs: Vec<PathBuf>) -> io::Result<()> {
    let tasks = dirs.into_iter().map(FsSyncTask::Dir).collect();
    run_fs_sync_tasks(tasks)
}

#[cfg(not(unix))]
fn sync_dirs(_dirs: Vec<PathBuf>) -> io::Result<()> {
    Ok(())
}

/// Creates a new, uniquely named temporary file in `dir`.
#[doc(hidden)]
pub fn create_temp(dir: &Path) -> io::Result<(PathBuf, File)> {
    create_temp_with(dir, |path| {
        OpenOptions::new().write(true).create_new(true).open(path)
    })
}

#[doc(hidden)]
pub fn create_temp_with(
    dir: &Path,
    open: impl Fn(&Path) -> io::Result<File>,
) -> io::Result<(PathBuf, File)> {
    let pid = std::process::id();
    let mut attempts: u32 = 0;
    loop {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("{TEMP_PREFIX}{pid}-{n}"));
        attempts = attempts.saturating_add(1);
        match open(&path) {
            // Left over from an earlier process with the same pid: try the next name.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < MAX_TEMP_ATTEMPTS => {}
            Ok(f) => return Ok((path, f)),
            Err(e) => return Err(e),
        }
    }
}

const MAX_TEMP_ATTEMPTS: u32 = 1_000;

/// Publishes a staged temporary file `temp` to its immutable content-addressed
/// `target`, retrying transient busy errors. If publication still fails but
/// `target` already exists as a regular file (published concurrently by another
/// writer), removes `temp` and succeeds. On any other failure, removes `temp`
/// before returning the error.
fn publish_immutable_object(temp: &Path, target: &Path) -> io::Result<()> {
    publish_immutable_object_with(
        temp,
        target,
        atomic_rename::rename_with_retry,
        is_existing_regular_file,
    )
}

#[doc(hidden)]
pub fn is_existing_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
}

#[doc(hidden)]
pub fn publish_immutable_object_with(
    temp: &Path,
    target: &Path,
    rename_op: impl FnOnce(&Path, &Path) -> io::Result<()>,
    target_is_regular_file: impl FnOnce(&Path) -> bool,
) -> io::Result<()> {
    match rename_op(temp, target) {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = fs::remove_file(temp);
            if target_is_regular_file(target) {
                Ok(())
            } else {
                Err(err)
            }
        }
    }
}

/// Writes `bytes` to `target` through a fsynced temporary file and a rename.
#[doc(hidden)]
pub fn write_atomically(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = target
        .parent()
        .ok_or_else(|| io::Error::other("object path has no parent directory"))?;
    create_dirs_durably(dir)?;
    let (temp, mut file) = create_temp(dir)?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    drop(file);
    publish_immutable_object(&temp, target)?;
    sync_dir(dir)
}

/// Creates `dir` and any missing parents, top down, syncing the parent of
/// each directory it creates so the new entry survives a power cut. A
/// directory another process created first is synced the same way, since its
/// entry may not be durable yet.
#[doc(hidden)]
pub fn create_dirs_durably(dir: &Path) -> io::Result<()> {
    let missing: Vec<&Path> = dir
        .ancestors()
        .take_while(|d| !d.as_os_str().is_empty() && !d.is_dir())
        .collect();
    for d in missing.into_iter().rev() {
        match fs::create_dir(d) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && d.is_dir() => {}
            Err(e) => return Err(e),
        }
        if let Some(parent) = d.parent() {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            sync_dir(parent)?;
        }
    }
    Ok(())
}

/// Makes a new directory entry durable. Windows offers no portable way to
/// fsync a directory, so there it does nothing.
#[doc(hidden)]
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(debug_assertions)]
    synced::record(dir);
    #[cfg(unix)]
    return File::open(dir)?.sync_all();
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Test hook: the directories this thread (and any scoped sync workers it
/// spawns) passed to [`sync_dir`].
#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod synced {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, PoisonError};

    thread_local! {
        static SYNCED: RefCell<Arc<Mutex<Vec<PathBuf>>>> =
            RefCell::new(Arc::new(Mutex::new(Vec::new())));
    }

    pub(super) fn current() -> Arc<Mutex<Vec<PathBuf>>> {
        SYNCED.with(|s| Arc::clone(&s.borrow()))
    }

    pub(super) fn set_current(ctx: Arc<Mutex<Vec<PathBuf>>>) {
        SYNCED.with(|s| *s.borrow_mut() = ctx);
    }

    pub(super) fn record(dir: &Path) {
        SYNCED.with(|s| {
            s.borrow()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(dir.to_path_buf());
        });
    }

    /// Returns and clears the list.
    #[doc(hidden)]
    pub fn take() -> Vec<PathBuf> {
        SYNCED.with(|s| {
            let ctx = s.borrow();
            let mut guard = ctx.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *guard)
        })
    }
}

impl ObjectStore for FsStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        check_object_len(u64::try_from(encoded.len()).map_err(|_| object_too_large())?)?;
        check_object(encoded)?;
        let id = ObjectId::of_encoded(self.alg, encoded);
        let path = self.object_path(&id);
        if !path.try_exists()? && !self.pack_contains(&id)? {
            // Two writers racing on the same new object both rename identical
            // bytes into place, so the result is the same either way.
            write_atomically(&path, encoded)?;
        }
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        match read_object(&self.object_path(id)) {
            Ok(bytes) => verified(id, bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => match self.pack_cache.get(id)? {
                Some(bytes) => Ok(bytes),
                None => Err(KernelError::NotFound(id.clone())),
            },
            Err(e) => Err(e.into()),
        }
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        if self.object_path(id).try_exists()? {
            return Ok(true);
        }
        self.pack_contains(id)
    }

    fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        match encoded {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.put(single)?]),
            _ => {}
        }
        let batch = self.batch();
        let ids = batch.put_batch(encoded)?;
        batch.finish()?;
        Ok(ids)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        if objects.is_empty() {
            return Ok(Vec::new());
        }
        let batch = self.batch();
        let ids = batch.put_prepared_batch(objects)?;
        batch.finish()?;
        Ok(ids)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        match ids {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.get(single)?]),
            _ => {}
        }
        let pack_snapshot = self.pack_cache.read_snapshot()?;
        try_map_parallel(ids, |id| self.get_with_snapshot(id, &pack_snapshot))
    }
}
