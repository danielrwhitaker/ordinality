//! `ord gc`: pack reachable loose objects into compressed packfiles and clean
//! up unreachable objects and crash artifacts.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use clap::Args;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::object::{inspect_object, ChildExpect, ChildRef};
use pqvcs_kernel::record::LocalOperationRecord;
use pqvcs_kernel::store::{FsStore, PackIndexSnapshot, PreparedObject};
use pqvcs_kernel::{DecodeError, KernelError};

mod compact;
mod guard;
pub use compact::{archive_filename, DEFAULT_KEEP_OPS, OPLOG_ARCHIVE_DIR};

use super::orphan::OrphanItem;
use super::RunContext;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};
use crate::wc::state::WcState;

mod temp_cleanup;
use temp_cleanup::{
    list_abandoned_init_dirs, list_registered_repo_temp_files, remove_abandoned_init_dirs,
};

/// Default retention window (in days) for `<log>.discarded-<unix-ms>-<offset>` sidecars.
pub const DEFAULT_KEEP_DISCARDED_DAYS: u64 = 7;

const MS_PER_DAY: u64 = 86_400_000;

/// Minimum number of unseen objects in a frontier batch before spawning
/// scoped worker threads.
const PARALLEL_OBJECT_THRESHOLD: usize = 4;
/// Upper bound on concurrent object-inspection workers so simultaneous
/// in-flight reads of large objects stay within predictable memory limits.
const MAX_OBJECT_WALK_WORKERS: usize = 8;
/// Maximum number of distinct unseen objects inspected in one frontier batch.
const OBJECT_WALK_BATCH_SIZE: usize = 64;
/// Maximum total bytes of verified loose object payloads retained in memory
/// from the reachability walk for reuse during packing (8 MiB).
const MAX_RETAINED_LOOSE_BYTES: usize = 8 * 1024 * 1024;

/// Arguments of `ord gc`.
#[derive(Debug, Args)]
pub struct GcArgs {
    /// Scan reachability and crash artifacts under a read lock without modifying storage.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Verify every reachable leaf chunk payload (hash and canonical framing) instead of
    /// checking pack index and loose object existence.
    #[arg(long)]
    pub verify: bool,
    /// Retain `.discarded-<unix-ms>-<offset>` log recovery sidecars newer than this many days
    /// (pass `0` to remove all discarded sidecars).
    #[arg(
        long = "keep-discarded-days",
        value_name = "DAYS",
        default_value_t = DEFAULT_KEEP_DISCARDED_DAYS
    )]
    pub keep_discarded_days: u64,
    /// Proceed even when local orphans or recovery markers exist (human-only;
    /// refused inside `ord agent` runs; writes a `RESCUE` (9) operation for
    /// unsaved working-copy files before pruning).
    #[arg(long)]
    pub force: bool,
    /// Number of recent operations to keep in `.ord/oplog` after checkpoint compaction.
    #[arg(
        long = "keep-ops",
        value_name = "N",
        default_value_t = DEFAULT_KEEP_OPS
    )]
    pub keep_ops: usize,
    /// Remove archived oplog prefix files under `.ord/oplog-archive/`.
    #[arg(long = "prune-archive")]
    pub prune_archive: bool,
}

/// Summary of what `ord gc` did (or would do under `--dry-run`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcSummary {
    /// Whether this was a read-only `--dry-run`.
    pub dry_run: bool,
    /// Total distinct reachable objects verified during the oplog walk.
    pub reachable_objects: u64,
    /// Reachable loose objects packed (or to be packed).
    pub packed_objects: u64,
    /// Uncompressed bytes of objects packed (or to be packed).
    pub packed_uncompressed_bytes: u64,
    /// Compressed `.pack` + `.idx` bytes written (0 on `--dry-run` or when nothing was packed).
    pub pack_bytes_written: u64,
    /// Redundant loose copies removed (or to be removed) after packing.
    pub loose_removed: u64,
    /// Bytes of redundant loose copies removed (or to be removed).
    pub loose_bytes_removed: u64,
    /// Unreachable loose objects pruned (or to be pruned).
    pub unreachable_removed: u64,
    /// Bytes of unreachable loose objects pruned (or to be pruned).
    pub unreachable_bytes_removed: u64,
    /// Orphaned `.tmp-*` / unpublished `.pack` files removed (or to be removed).
    pub temp_files_removed: u64,
    /// Abandoned `<root>/.ord-init-*` staging directories removed (or to be removed).
    pub temp_dirs_removed: u64,
    /// Bytes of temp files and abandoned staging directories removed (or to be removed).
    pub temp_bytes_removed: u64,
    /// Aged `.discarded-*` sidecar files removed (or to be removed).
    pub discarded_sidecars_removed: u64,
    /// Bytes of discarded sidecar files removed (or to be removed).
    pub discarded_sidecar_bytes_removed: u64,
    /// Total metadata bytes in `.ord` before GC.
    pub metadata_bytes_before: u64,
    /// Total metadata bytes in `.ord` after GC (same as before on `--dry-run`).
    pub metadata_bytes_after: u64,
    /// Total metadata file count in `.ord` before GC.
    pub metadata_files_before: u64,
    /// Total metadata file count in `.ord` after GC (same as before on `--dry-run`).
    pub metadata_files_after: u64,
    /// Whether the pre-prune orphan safety guard would block (or blocked) a non-`--force` run.
    pub guard_blocked: bool,
    /// Blocking orphan items reported by the shared read-only orphan scanner.
    pub(crate) blocking_orphans: Vec<OrphanItem>,
    /// Revision ID prefix of the `RESCUE` (9) operation recorded under `--force`, if any.
    pub rescued_revision: Option<String>,
    /// Number of operations compacted into a `CHECKPOINT` (or that would be compacted on `--dry-run`).
    pub oplog_ops_compacted: u64,
    /// Size of `.ord/oplog` in bytes before compaction.
    pub oplog_bytes_before: u64,
    /// Size of `.ord/oplog` in bytes after compaction (same as before on `--dry-run`).
    pub oplog_bytes_after: u64,
    /// Bytes reclaimed from `.ord/oplog` by compaction (0 on `--dry-run`).
    pub oplog_bytes_reclaimed: u64,
    /// Number of archived oplog prefix files removed (or to be removed) by `--prune-archive`.
    pub archives_pruned: u64,
    /// Bytes of archived oplog prefix files removed (or to be removed) by `--prune-archive`.
    pub archive_bytes_pruned: u64,
}

/// Runs `ord gc` on the repository around `ctx.repo_dir()`.
pub fn gc(args: &GcArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.force && guard::in_agent_env() {
        return Err(CliError::AgentGcForce);
    }
    let lock_mode = if args.dry_run {
        LockMode::Read
    } else {
        LockMode::Write
    };
    let repo = ctx.open_repo(lock_mode)?;
    let summary = gc_repo_with_key_store(&repo, args, SystemClock.now(), ctx.key_store_dir())?;
    if ctx.is_json() {
        json::print_success_stream(ctx, "gc", |w| write_summary_json(w, &summary))?;
    } else {
        ctx.print_human(&render(&summary))?;
    }
    Ok(())
}

/// Runs garbage collection and packfile compaction on an already-opened `repo`.
pub fn gc_repo(repo: &Repo, args: &GcArgs, now_ms: u64) -> Result<GcSummary, CliError> {
    gc_repo_with_key_store(repo, args, now_ms, None)
}

fn gc_repo_with_key_store(
    repo: &Repo,
    args: &GcArgs,
    now_ms: u64,
    key_store_dir: Option<&Path>,
) -> Result<GcSummary, CliError> {
    let guard::GuardOutcome {
        guard_blocked,
        blocking_orphans,
        rescued_revision,
    } = guard::evaluate_guard(repo, args, now_ms, key_store_dir)?;

    let (metadata_bytes_before, metadata_files_before) = dir_usage(repo.dir())?;
    let compaction =
        compact::compact_oplog(repo, args.keep_ops, args.dry_run, now_ms, key_store_dir)?;

    let oplog_path = repo.dir().join("oplog");
    let ops: Vec<LocalOperationRecord> = if args.dry_run {
        let (_log, _report, operations) = OpLogFile::open_read_only_with_operations(&oplog_path)
            .map_err(|e| match e {
                KernelError::Io(source) => CliError::Io {
                    path: oplog_path.clone(),
                    source,
                },
                other => other.into(),
            })?;
        operations
    } else {
        let (_log, _report, operations) = OpLogFile::open_with_operations(&oplog_path)?;
        operations
    };

    let store = repo.store();
    let loose = store.list_loose_objects()?;
    let pack_snapshot = store.pack_index_snapshot()?;
    let loose_ids: HashSet<ObjectId> = loose.iter().map(|(id, _)| id.clone()).collect();

    let (reachable, retained_loose) = collect_reachable(
        repo,
        &ops,
        &loose_ids,
        &pack_snapshot,
        args.verify,
        !args.dry_run,
    )?;

    let mut to_pack: Vec<ObjectId> = Vec::new();
    let mut to_pack_bytes: u64 = 0;
    let mut redundant_loose: Vec<ObjectId> = Vec::new();
    let mut redundant_loose_bytes: u64 = 0;
    let mut unreachable_loose: Vec<ObjectId> = Vec::new();
    let mut unreachable_loose_bytes: u64 = 0;

    for (id, len) in loose {
        if reachable.contains(&id) {
            if pack_snapshot.contains(&id)? {
                redundant_loose.push(id);
                redundant_loose_bytes = redundant_loose_bytes.saturating_add(len);
            } else {
                to_pack.push(id);
                to_pack_bytes = to_pack_bytes.saturating_add(len);
            }
        } else {
            unreachable_loose.push(id);
            unreachable_loose_bytes = unreachable_loose_bytes.saturating_add(len);
        }
    }

    let mut temp_files = store.list_temp_files()?;
    temp_files.extend(list_registered_repo_temp_files(repo.dir())?);
    let temp_file_bytes_planned: u64 = temp_files
        .iter()
        .fold(0u64, |acc, (_, len)| acc.saturating_add(*len));

    let abandoned_init_dirs = list_abandoned_init_dirs(repo.root())?;
    let temp_dir_bytes_planned: u64 = abandoned_init_dirs
        .iter()
        .fold(0u64, |acc, (_, len)| acc.saturating_add(*len));
    let temp_bytes_planned = temp_file_bytes_planned.saturating_add(temp_dir_bytes_planned);

    let discarded_sidecars =
        list_aged_discarded_sidecars(repo.dir(), now_ms, args.keep_discarded_days)?;
    let discarded_bytes_planned: u64 = discarded_sidecars
        .iter()
        .fold(0u64, |acc, (_, len)| acc.saturating_add(*len));

    let archives_to_prune = if args.prune_archive {
        compact::list_oplog_archives(repo.dir())?
    } else {
        Vec::new()
    };
    let archive_bytes_planned: u64 = archives_to_prune
        .iter()
        .fold(0u64, |acc, (_, len)| acc.saturating_add(*len));

    if args.dry_run {
        return Ok(GcSummary {
            dry_run: true,
            reachable_objects: to_u64(reachable.len()),
            packed_objects: to_u64(to_pack.len()),
            packed_uncompressed_bytes: to_pack_bytes,
            pack_bytes_written: 0,
            loose_removed: to_u64(to_pack.len().saturating_add(redundant_loose.len())),
            loose_bytes_removed: to_pack_bytes.saturating_add(redundant_loose_bytes),
            unreachable_removed: to_u64(unreachable_loose.len()),
            unreachable_bytes_removed: unreachable_loose_bytes,
            temp_files_removed: to_u64(temp_files.len()),
            temp_dirs_removed: to_u64(abandoned_init_dirs.len()),
            temp_bytes_removed: temp_bytes_planned,
            discarded_sidecars_removed: to_u64(discarded_sidecars.len()),
            discarded_sidecar_bytes_removed: discarded_bytes_planned,
            metadata_bytes_before,
            metadata_bytes_after: metadata_bytes_before,
            metadata_files_before,
            metadata_files_after: metadata_files_before,
            guard_blocked,
            blocking_orphans,
            rescued_revision: None,
            oplog_ops_compacted: compaction.ops_compacted,
            oplog_bytes_before: compaction.bytes_before,
            oplog_bytes_after: compaction.bytes_after,
            oplog_bytes_reclaimed: compaction.bytes_reclaimed,
            archives_pruned: to_u64(archives_to_prune.len()),
            archive_bytes_pruned: archive_bytes_planned,
        });
    }

    // Phase 1: Pack all reachable unpacked loose objects atomically (fsynced .pack + .idx)
    // BEFORE removing any superseded loose object file.
    let mut packed_objects: u64 = 0;
    let mut packed_uncompressed_bytes: u64 = 0;
    let mut pack_bytes_written: u64 = 0;
    let mut loose_removed: u64 = 0;
    let mut loose_bytes_removed: u64 = 0;

    if !to_pack.is_empty() {
        let pack_summary = store.pack_prepared_objects(retained_loose, &to_pack)?;
        packed_objects = pack_summary.object_count;
        packed_uncompressed_bytes = pack_summary.uncompressed_bytes;
        pack_bytes_written = pack_summary
            .pack_bytes
            .saturating_add(pack_summary.idx_bytes);

        let stats = store.remove_loose_objects(&to_pack)?;
        loose_removed = loose_removed.saturating_add(stats.files_removed);
        loose_bytes_removed = loose_bytes_removed.saturating_add(stats.bytes_removed);
    }

    if !redundant_loose.is_empty() {
        let stats = store.remove_loose_objects(&redundant_loose)?;
        loose_removed = loose_removed.saturating_add(stats.files_removed);
        loose_bytes_removed = loose_bytes_removed.saturating_add(stats.bytes_removed);
    }

    let unreachable_stats = if unreachable_loose.is_empty() {
        Default::default()
    } else {
        store.remove_loose_objects(&unreachable_loose)?
    };

    let temp_paths: Vec<PathBuf> = temp_files.into_iter().map(|(p, _)| p).collect();
    let temp_stats = if temp_paths.is_empty() {
        Default::default()
    } else {
        store.remove_files(&temp_paths)?
    };

    // Only reached when `!args.dry_run` (holding `LockMode::Write` on an
    // already-initialized `.ord` repository).
    let (temp_dirs_removed, temp_dir_bytes_removed) =
        remove_abandoned_init_dirs(&abandoned_init_dirs)?;

    let discarded_paths: Vec<PathBuf> = discarded_sidecars.into_iter().map(|(p, _)| p).collect();
    let discarded_stats = if discarded_paths.is_empty() {
        Default::default()
    } else {
        store.remove_files(&discarded_paths)?
    };

    let archive_paths: Vec<PathBuf> = archives_to_prune.into_iter().map(|(p, _)| p).collect();
    let archive_stats = if archive_paths.is_empty() {
        Default::default()
    } else {
        store.remove_files(&archive_paths)?
    };

    let (metadata_bytes_after, metadata_files_after) = dir_usage(repo.dir())?;

    Ok(GcSummary {
        dry_run: false,
        reachable_objects: to_u64(reachable.len()),
        packed_objects,
        packed_uncompressed_bytes,
        pack_bytes_written,
        loose_removed,
        loose_bytes_removed,
        unreachable_removed: unreachable_stats.files_removed,
        unreachable_bytes_removed: unreachable_stats.bytes_removed,
        temp_files_removed: temp_stats.files_removed,
        temp_dirs_removed,
        temp_bytes_removed: temp_stats
            .bytes_removed
            .saturating_add(temp_dir_bytes_removed),
        discarded_sidecars_removed: discarded_stats.files_removed,
        discarded_sidecar_bytes_removed: discarded_stats.bytes_removed,
        metadata_bytes_before,
        metadata_bytes_after,
        metadata_files_before,
        metadata_files_after,
        guard_blocked,
        blocking_orphans,
        rescued_revision,
        oplog_ops_compacted: compaction.ops_compacted,
        oplog_bytes_before: compaction.bytes_before,
        oplog_bytes_after: compaction.bytes_after,
        oplog_bytes_reclaimed: compaction.bytes_reclaimed,
        archives_pruned: archive_stats.files_removed,
        archive_bytes_pruned: archive_stats.bytes_removed,
    })
}

struct WalkEntry {
    children: Vec<ObjectId>,
    chunks: Vec<ObjectId>,
    retained: Option<PreparedObject>,
}

/// Walks the full `oplog` reachability graph (matching `ord verify`) plus any
/// objects referenced by `.ord/wc-state`.
///
/// Inspects unseen objects in bounded parallel batches using single-pass
/// [`inspect_object`]. When `verify` is `false`, `FileManifest` chunk IDs are
/// checked for presence in `pack_snapshot` or `loose_ids` without reading or
/// decompressing chunk payloads. Verified unpacked loose payloads are retained
/// up to [`MAX_RETAINED_LOOSE_BYTES`] when `retain_loose` is `true`.
fn collect_reachable(
    repo: &Repo,
    ops: &[LocalOperationRecord],
    loose_ids: &HashSet<ObjectId>,
    pack_snapshot: &PackIndexSnapshot,
    verify: bool,
    retain_loose: bool,
) -> Result<(HashSet<ObjectId>, Vec<PreparedObject>), CliError> {
    let store = repo.store();
    let mut seen: HashSet<ObjectId> = HashSet::new();
    let mut stack: Vec<ObjectId> = Vec::new();
    let mut retained_loose: Vec<PreparedObject> = Vec::new();
    let mut retained_bytes: usize = 0;

    for op in ops {
        for output in &op.outputs {
            stack.push(output.clone());
        }
    }

    let wc_state = WcState::load(repo)?;
    for rec in wc_state.records.values() {
        if let Some(entry) = rec.state.entry() {
            stack.push(entry.target);
        }
        if let Some(disk) = rec.state.disk_content() {
            stack.push(disk.clone());
        }
    }

    for root in super::shelve_store::collect_gc_roots(repo)? {
        stack.push(root);
    }

    let mut batch: Vec<ObjectId> = Vec::with_capacity(OBJECT_WALK_BATCH_SIZE);
    while !stack.is_empty() {
        batch.clear();
        while batch.len() < OBJECT_WALK_BATCH_SIZE {
            let Some(id) = stack.pop() else {
                break;
            };
            if seen.insert(id.clone()) {
                batch.push(id);
            }
        }
        if batch.is_empty() {
            continue;
        }

        let retain_this_batch = retain_loose && retained_bytes < MAX_RETAINED_LOOSE_BYTES;
        let fetched =
            fetch_and_inspect_batch(store, &batch, loose_ids, pack_snapshot, retain_this_batch);

        for outcome in fetched {
            let entry = match outcome {
                Some(res) => res?,
                None => {
                    return Err(KernelError::Io(io::Error::other(
                        "missing parallel gc worker output",
                    ))
                    .into());
                }
            };
            if let Some(prepared) = entry.retained {
                let len = prepared.as_bytes().len();
                if let Some(next_total) = retained_bytes.checked_add(len)
                    && next_total <= MAX_RETAINED_LOOSE_BYTES
                {
                    retained_bytes = next_total;
                    retained_loose.push(prepared);
                }
            }
            stack.extend(entry.children);
            if verify {
                stack.extend(entry.chunks);
            } else {
                for chunk_id in entry.chunks {
                    if seen.insert(chunk_id.clone())
                        && !pack_snapshot.contains(&chunk_id)?
                        && !loose_ids.contains(&chunk_id)
                    {
                        return Err(KernelError::NotFound(chunk_id).into());
                    }
                }
            }
        }
    }

    Ok((seen, retained_loose))
}

fn inspect_gc_object(
    store: &FsStore,
    id: &ObjectId,
    loose_ids: &HashSet<ObjectId>,
    pack_snapshot: &PackIndexSnapshot,
    retain_loose: bool,
) -> Result<WalkEntry, CliError> {
    let prepared = store.get_prepared(id)?;
    let inspected = match inspect_object(prepared.as_bytes()) {
        Ok(obj) => Some(obj),
        Err(DecodeError::UnknownRecord { .. }) => None,
        Err(e) => return Err(KernelError::from(e).into()),
    };
    let (children, chunks) = match inspected {
        Some(obj) => split_child_refs(obj.child_refs()),
        None => (Vec::new(), Vec::new()),
    };
    let retained = if retain_loose
        && prepared.as_bytes().len() <= MAX_RETAINED_LOOSE_BYTES
        && loose_ids.contains(id)
        && !pack_snapshot.contains(id)?
    {
        Some(prepared)
    } else {
        None
    };
    Ok(WalkEntry {
        children,
        chunks,
        retained,
    })
}

fn inspect_slice(
    store: &FsStore,
    ids: &[ObjectId],
    loose_ids: &HashSet<ObjectId>,
    pack_snapshot: &PackIndexSnapshot,
    retain_loose: bool,
    out: &mut [Option<Result<WalkEntry, CliError>>],
) {
    for (id, slot) in ids.iter().zip(out.iter_mut()) {
        *slot = Some(inspect_gc_object(
            store,
            id,
            loose_ids,
            pack_snapshot,
            retain_loose,
        ));
    }
}

fn fetch_and_inspect_batch(
    store: &FsStore,
    ids: &[ObjectId],
    loose_ids: &HashSet<ObjectId>,
    pack_snapshot: &PackIndexSnapshot,
    retain_loose: bool,
) -> Vec<Option<Result<WalkEntry, CliError>>> {
    if ids.is_empty() {
        return Vec::new();
    }
    let mut results: Vec<Option<Result<WalkEntry, CliError>>> =
        (0..ids.len()).map(|_| None).collect();
    let workers = if ids.len() < PARALLEL_OBJECT_THRESHOLD {
        1
    } else {
        std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
            .min(MAX_OBJECT_WALK_WORKERS)
            .min(ids.len())
    };
    if workers <= 1 {
        inspect_slice(
            store,
            ids,
            loose_ids,
            pack_snapshot,
            retain_loose,
            &mut results,
        );
        return results;
    }
    let chunk_size = ids.len().div_ceil(workers);
    std::thread::scope(|scope| {
        let mut in_chunks = ids.chunks(chunk_size);
        let mut out_chunks = results.chunks_mut(chunk_size);
        let last_in = in_chunks.next_back();
        let last_out = out_chunks.next_back();
        for (in_chunk, out_chunk) in in_chunks.zip(out_chunks) {
            scope.spawn(move || {
                inspect_slice(
                    store,
                    in_chunk,
                    loose_ids,
                    pack_snapshot,
                    retain_loose,
                    out_chunk,
                );
            });
        }
        if let (Some(in_chunk), Some(out_chunk)) = (last_in, last_out) {
            inspect_slice(
                store,
                in_chunk,
                loose_ids,
                pack_snapshot,
                retain_loose,
                out_chunk,
            );
        }
    });
    results
}

fn split_child_refs(refs: Vec<ChildRef>) -> (Vec<ObjectId>, Vec<ObjectId>) {
    let mut children = Vec::new();
    let mut chunks = Vec::new();
    for child in refs {
        if matches!(child.expect, ChildExpect::Chunk { .. }) {
            chunks.push(child.id);
        } else {
            children.push(child.id);
        }
    }
    (children, chunks)
}

/// Parses the `<unix-ms>` timestamp from `<log>.discarded-<unix-ms>-<offset>`.
fn parse_discarded_sidecar_ms(file_name: &str) -> Option<u64> {
    let (_, rest) = file_name.split_once(".discarded-")?;
    let (ms_str, offset_str) = rest.split_once('-')?;
    if ms_str.is_empty() || offset_str.is_empty() {
        return None;
    }
    let ms: u64 = ms_str.parse().ok()?;
    let _offset: u64 = offset_str.parse().ok()?;
    Some(ms)
}

/// Lists `<log>.discarded-<unix-ms>-<offset>` sidecars in `repo_dir` eligible
/// for deletion given `now_ms` and `keep_discarded_days`.
fn list_aged_discarded_sidecars(
    repo_dir: &Path,
    now_ms: u64,
    keep_discarded_days: u64,
) -> Result<Vec<(PathBuf, u64)>, CliError> {
    let retention_ms = keep_discarded_days.saturating_mul(MS_PER_DAY);
    let mut out = Vec::new();
    let entries = fs::read_dir(repo_dir).map_err(|source| CliError::Io {
        path: repo_dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: repo_dir.to_path_buf(),
            source,
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(sidecar_ms) = parse_discarded_sidecar_ms(name_str) else {
            continue;
        };
        let eligible =
            keep_discarded_days == 0 || now_ms.saturating_sub(sidecar_ms) >= retention_ms;
        if eligible
            && entry
                .file_type()
                .map_err(|source| CliError::Io {
                    path: entry.path(),
                    source,
                })?
                .is_file()
        {
            let len = entry
                .metadata()
                .map_err(|source| CliError::Io {
                    path: entry.path(),
                    source,
                })?
                .len();
            out.push((entry.path(), len));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Recursively counts regular files and total bytes under `root`.
fn dir_usage(root: &Path) -> Result<(u64, u64), CliError> {
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => return Err(CliError::Io { path: dir, source }),
        };
        for entry in entries {
            let entry = entry.map_err(|source| CliError::Io {
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            let ft = entry.file_type().map_err(|source| CliError::Io {
                path: path.clone(),
                source,
            })?;
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let len = entry
                    .metadata()
                    .map_err(|source| CliError::Io {
                        path: path.clone(),
                        source,
                    })?
                    .len();
                total_bytes = total_bytes.saturating_add(len);
                total_files = total_files.saturating_add(1);
            }
        }
    }
    Ok((total_bytes, total_files))
}

/// Human-readable output for `ord gc`.
pub fn render(summary: &GcSummary) -> String {
    if summary.dry_run {
        let total_removable_files = summary
            .loose_removed
            .saturating_add(summary.unreachable_removed)
            .saturating_add(summary.temp_files_removed)
            .saturating_add(summary.discarded_sidecars_removed);
        let total_removable_bytes = summary
            .loose_bytes_removed
            .saturating_add(summary.unreachable_bytes_removed)
            .saturating_add(summary.temp_bytes_removed)
            .saturating_add(summary.discarded_sidecar_bytes_removed);
        let mut out = format!(
            "dry-run: {} reachable objects; would pack {} loose objects ({} bytes), remove {} unreachable loose objects, {} temp files, {} temp dirs, and {} discarded sidecars ({} files / {} bytes before compression)\n",
            summary.reachable_objects,
            summary.packed_objects,
            summary.packed_uncompressed_bytes,
            summary.unreachable_removed,
            summary.temp_files_removed,
            summary.temp_dirs_removed,
            summary.discarded_sidecars_removed,
            total_removable_files,
            total_removable_bytes,
        );
        if summary.oplog_ops_compacted > 0 {
            let _ = writeln!(
                out,
                "oplog: would compact {} operations into a checkpoint ({} bytes currently)",
                summary.oplog_ops_compacted, summary.oplog_bytes_before,
            );
        }
        if summary.archives_pruned > 0 {
            let _ = writeln!(
                out,
                "oplog-archive: would prune {} archived prefix(es) ({} bytes)",
                summary.archives_pruned, summary.archive_bytes_pruned,
            );
        }
        if summary.guard_blocked {
            let _ = writeln!(
                out,
                "safety guard: would block a real 'ord gc' ({} blocking orphan item(s)); run 'ord doctor' to inspect recovery commands",
                summary.blocking_orphans.len(),
            );
        }
        out
    } else {
        let bytes_reclaimed = summary
            .metadata_bytes_before
            .saturating_sub(summary.metadata_bytes_after);
        let files_reclaimed = summary
            .metadata_files_before
            .saturating_sub(summary.metadata_files_after);
        let mut out = format!(
            "gc: packed {} objects ({} bytes -> {} bytes), removed {} loose, {} unreachable, {} temp, {} temp dirs, {} discarded sidecars; reclaimed {} bytes and {} files ({} -> {} bytes, {} -> {} files)\n",
            summary.packed_objects,
            summary.packed_uncompressed_bytes,
            summary.pack_bytes_written,
            summary.loose_removed,
            summary.unreachable_removed,
            summary.temp_files_removed,
            summary.temp_dirs_removed,
            summary.discarded_sidecars_removed,
            bytes_reclaimed,
            files_reclaimed,
            summary.metadata_bytes_before,
            summary.metadata_bytes_after,
            summary.metadata_files_before,
            summary.metadata_files_after,
        );
        if summary.oplog_ops_compacted > 0 {
            let _ = writeln!(
                out,
                "oplog: compacted {} operations ({} -> {} bytes, reclaimed {} bytes)",
                summary.oplog_ops_compacted,
                summary.oplog_bytes_before,
                summary.oplog_bytes_after,
                summary.oplog_bytes_reclaimed,
            );
        }
        if summary.archives_pruned > 0 {
            let _ = writeln!(
                out,
                "oplog-archive: pruned {} archived prefix(es) ({} bytes)",
                summary.archives_pruned, summary.archive_bytes_pruned,
            );
        }
        if let Some(rev) = &summary.rescued_revision {
            let _ = writeln!(
                out,
                "rescued unsaved working-copy files into revision {rev} (RESCUE)"
            );
        }
        out
    }
}

/// Streams the stable JSON representation of a `GcSummary`.
pub(crate) fn write_summary_json<S: json::JsonSink>(
    w: &mut json::JsonWriter<S>,
    summary: &GcSummary,
) {
    w.object(|obj| {
        obj.field_bool("dry_run", summary.dry_run);
        obj.field_u64("reachable_objects", summary.reachable_objects);
        obj.field_u64("packed_objects", summary.packed_objects);
        obj.field_u64(
            "packed_uncompressed_bytes",
            summary.packed_uncompressed_bytes,
        );
        obj.field_u64("pack_bytes_written", summary.pack_bytes_written);
        obj.field_u64("loose_removed", summary.loose_removed);
        obj.field_u64("loose_bytes_removed", summary.loose_bytes_removed);
        obj.field_u64("unreachable_removed", summary.unreachable_removed);
        obj.field_u64(
            "unreachable_bytes_removed",
            summary.unreachable_bytes_removed,
        );
        obj.field_u64("temp_files_removed", summary.temp_files_removed);
        obj.field_u64("temp_dirs_removed", summary.temp_dirs_removed);
        obj.field_u64("temp_bytes_removed", summary.temp_bytes_removed);
        obj.field_u64(
            "discarded_sidecars_removed",
            summary.discarded_sidecars_removed,
        );
        obj.field_u64(
            "discarded_sidecar_bytes_removed",
            summary.discarded_sidecar_bytes_removed,
        );
        obj.field_u64("metadata_bytes_before", summary.metadata_bytes_before);
        obj.field_u64("metadata_bytes_after", summary.metadata_bytes_after);
        obj.field_u64("metadata_files_before", summary.metadata_files_before);
        obj.field_u64("metadata_files_after", summary.metadata_files_after);
        obj.field_bool("guard_blocked", summary.guard_blocked);
        obj.field_array("blocking_orphans", |arr| {
            for item in &summary.blocking_orphans {
                arr.object(|o| {
                    o.field_str("class", item.class.as_str());
                    o.field_str("id", &item.id);
                    o.field_str("summary", &item.summary);
                    o.field_bool("reachable_elsewhere", item.reachable_elsewhere);
                    o.field_array("reachability_locations", |locs| {
                        for loc in &item.reachability_locations {
                            locs.str(loc);
                        }
                    });
                    o.field_str("recovery_command", &item.recovery_command);
                    o.field_bool("blocks_gc", item.blocks_gc);
                });
            }
        });
        obj.field_opt_str("rescued_revision", summary.rescued_revision.as_deref());
        obj.field_u64("oplog_ops_compacted", summary.oplog_ops_compacted);
        obj.field_u64("oplog_bytes_before", summary.oplog_bytes_before);
        obj.field_u64("oplog_bytes_after", summary.oplog_bytes_after);
        obj.field_u64("oplog_bytes_reclaimed", summary.oplog_bytes_reclaimed);
        obj.field_u64("archives_pruned", summary.archives_pruned);
        obj.field_u64("archive_bytes_pruned", summary.archive_bytes_pruned);
    });
}

/// Stable JSON representation of a `GcSummary`.
pub fn summary_json(summary: &GcSummary) -> Json {
    Json::Object(vec![
        ("dry_run", Json::Bool(summary.dry_run)),
        ("reachable_objects", Json::Number(summary.reachable_objects)),
        ("packed_objects", Json::Number(summary.packed_objects)),
        (
            "packed_uncompressed_bytes",
            Json::Number(summary.packed_uncompressed_bytes),
        ),
        (
            "pack_bytes_written",
            Json::Number(summary.pack_bytes_written),
        ),
        ("loose_removed", Json::Number(summary.loose_removed)),
        (
            "loose_bytes_removed",
            Json::Number(summary.loose_bytes_removed),
        ),
        (
            "unreachable_removed",
            Json::Number(summary.unreachable_removed),
        ),
        (
            "unreachable_bytes_removed",
            Json::Number(summary.unreachable_bytes_removed),
        ),
        (
            "temp_files_removed",
            Json::Number(summary.temp_files_removed),
        ),
        ("temp_dirs_removed", Json::Number(summary.temp_dirs_removed)),
        (
            "temp_bytes_removed",
            Json::Number(summary.temp_bytes_removed),
        ),
        (
            "discarded_sidecars_removed",
            Json::Number(summary.discarded_sidecars_removed),
        ),
        (
            "discarded_sidecar_bytes_removed",
            Json::Number(summary.discarded_sidecar_bytes_removed),
        ),
        (
            "metadata_bytes_before",
            Json::Number(summary.metadata_bytes_before),
        ),
        (
            "metadata_bytes_after",
            Json::Number(summary.metadata_bytes_after),
        ),
        (
            "metadata_files_before",
            Json::Number(summary.metadata_files_before),
        ),
        (
            "metadata_files_after",
            Json::Number(summary.metadata_files_after),
        ),
        ("guard_blocked", Json::Bool(summary.guard_blocked)),
        (
            "blocking_orphans",
            Json::Array(
                summary
                    .blocking_orphans
                    .iter()
                    .map(OrphanItem::to_json)
                    .collect(),
            ),
        ),
        (
            "rescued_revision",
            match &summary.rescued_revision {
                Some(rev) => Json::text(rev),
                None => Json::Null,
            },
        ),
        (
            "oplog_ops_compacted",
            Json::Number(summary.oplog_ops_compacted),
        ),
        (
            "oplog_bytes_before",
            Json::Number(summary.oplog_bytes_before),
        ),
        ("oplog_bytes_after", Json::Number(summary.oplog_bytes_after)),
        (
            "oplog_bytes_reclaimed",
            Json::Number(summary.oplog_bytes_reclaimed),
        ),
        ("archives_pruned", Json::Number(summary.archives_pruned)),
        (
            "archive_bytes_pruned",
            Json::Number(summary.archive_bytes_pruned),
        ),
    ])
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_discarded_sidecar_timestamps() {
        assert_eq!(
            parse_discarded_sidecar_ms("oplog.discarded-1700000000000-4096"),
            Some(1_700_000_000_000)
        );
        assert_eq!(parse_discarded_sidecar_ms("oplog"), None);
        assert_eq!(parse_discarded_sidecar_ms("oplog.discarded-abc-0"), None);
        assert_eq!(parse_discarded_sidecar_ms("oplog.discarded-123-"), None);
    }

    #[test]
    fn split_child_refs_separates_chunks_and_preserves_view_tags_and_multi_conflict() {
        use pqvcs_kernel::encoding::Canonical;
        use pqvcs_kernel::hash::HashAlgorithm;
        use pqvcs_kernel::history::{ConflictOrigin, ConflictSide, EntryKind, MultiConflict, View};
        use pqvcs_kernel::object::{Blob, FileManifest, InspectedObject};

        let id = |tag: &[u8]| {
            let bytes = Blob {
                content: tag.to_vec(),
            }
            .encode()
            .unwrap();
            ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes)
        };

        let wc = id(b"wc");
        let branch = id(b"branch");
        let tag = id(b"tag");
        let view = View::new_with_tags(
            wc.clone(),
            vec![(b"main".to_vec(), branch.clone())],
            vec![(b"v1.0".to_vec(), tag.clone())],
        )
        .unwrap();
        let (children, chunks) = split_child_refs(InspectedObject::View(view).child_refs());
        assert!(chunks.is_empty());
        assert!(children.contains(&wc));
        assert!(children.contains(&branch));
        assert!(children.contains(&tag));

        let base = id(b"base");
        let add1 = id(b"add1");
        let add2 = id(b"add2");
        let mc = MultiConflict {
            origin: ConflictOrigin::Merge,
            bases: vec![ConflictSide::entry(EntryKind::File, base.clone())],
            adds: vec![
                ConflictSide::entry(EntryKind::File, add1.clone()),
                ConflictSide::entry(EntryKind::File, add2.clone()),
            ],
        };
        let (children, chunks) = split_child_refs(InspectedObject::MultiConflict(mc).child_refs());
        assert!(chunks.is_empty());
        assert!(children.contains(&base));
        assert!(children.contains(&add1));
        assert!(children.contains(&add2));

        let chunk1 = id(b"chunk1");
        let chunk2 = id(b"chunk2");
        let manifest = FileManifest {
            chunker_id: "fastcdc-2020".to_owned(),
            params: pqvcs_kernel::chunk::ChunkerParams {
                min: 65_536,
                avg: 262_144,
                max: 1_048_576,
                normalization: 2,
            },
            total_length: 30,
            chunks: vec![(chunk1.clone(), 10), (chunk2.clone(), 20)],
        };
        let (children, chunks) =
            split_child_refs(InspectedObject::FileManifest(manifest).child_refs());
        assert!(children.is_empty());
        assert_eq!(chunks, vec![chunk1, chunk2]);
    }
}
