//! `ord gc`: pack reachable loose objects into compressed packfiles and clean
//! up unreachable objects and crash artifacts.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use clap::Args;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::object::{inspect_object, ChildExpect, ChildRef};
use pqvcs_kernel::record::LocalOperationRecord;
use pqvcs_kernel::store::{
    FsStore, PackConsolidationSummary, PackFileInfo, PackIndexSnapshot, PreparedObject,
};
use pqvcs_kernel::{DecodeError, KernelError};

mod guard;
mod render;

pub(crate) use render::write_summary_json;
pub use render::{render, summary_json};

use super::orphan::OrphanItem;
use super::RunContext;
use crate::error::CliError;
use crate::json;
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
    /// Number of existing `.pack` / `.idx` pairs consolidated (or to be consolidated under `--dry-run`).
    pub packs_consolidated: u64,
    /// Bytes of superseded `.pack` and `.idx` files removed (or to be replaced under `--dry-run`).
    pub pack_bytes_reclaimed: u64,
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

    let (metadata_bytes_before, metadata_files_before) = dir_usage(repo.dir())?;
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

    let existing_packs: Vec<PackFileInfo> = store
        .list_packs()?
        .into_iter()
        .filter(|info| info.alg == store.alg())
        .collect();
    let existing_pack_count = existing_packs.len();
    let existing_pack_bytes: u64 = existing_packs
        .iter()
        .fold(0u64, |acc, info| acc.saturating_add(info.total_bytes()));
    let has_v1_pack = existing_packs.iter().any(|info| info.format_version < 2);
    let unreachable_packed = pack_snapshot.count_unreachable(&reachable)?;
    let reachable_matching: Vec<ObjectId> = reachable
        .iter()
        .filter(|id| id.alg() == store.alg())
        .cloned()
        .collect();

    let should_consolidate = !reachable_matching.is_empty()
        && (existing_pack_count > 1
            || unreachable_packed > 0
            || has_v1_pack
            || (existing_pack_count == 1 && !to_pack.is_empty()));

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

    if args.dry_run {
        let (
            planned_packed_objects,
            planned_packed_uncompressed_bytes,
            planned_packs_consolidated,
            planned_pack_bytes_reclaimed,
        ) = if should_consolidate {
            let mut total_uncompressed = to_pack_bytes;
            let to_pack_set: HashSet<&ObjectId> = to_pack.iter().collect();
            for id in &reachable_matching {
                if !to_pack_set.contains(id)
                    && let Some(len) = pack_snapshot.lookup_uncompressed_len(id)?
                {
                    total_uncompressed = total_uncompressed.saturating_add(u64::from(len));
                }
            }
            (
                to_u64(reachable_matching.len()),
                total_uncompressed,
                to_u64(existing_pack_count),
                existing_pack_bytes,
            )
        } else {
            (to_u64(to_pack.len()), to_pack_bytes, 0, 0)
        };

        return Ok(GcSummary {
            dry_run: true,
            reachable_objects: to_u64(reachable.len()),
            packed_objects: planned_packed_objects,
            packed_uncompressed_bytes: planned_packed_uncompressed_bytes,
            pack_bytes_written: 0,
            packs_consolidated: planned_packs_consolidated,
            pack_bytes_reclaimed: planned_pack_bytes_reclaimed,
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
        });
    }

    // Phase 1: Pack all reachable objects atomically (fsynced v2 .pack + .idx)
    // BEFORE removing any superseded packfile or loose object file.
    let mut packed_objects: u64 = 0;
    let mut packed_uncompressed_bytes: u64 = 0;
    let mut pack_bytes_written: u64 = 0;
    let mut packs_consolidated: u64 = 0;
    let mut pack_bytes_reclaimed: u64 = 0;
    let mut loose_removed: u64 = 0;
    let mut loose_bytes_removed: u64 = 0;

    if should_consolidate {
        let consolidation: PackConsolidationSummary =
            store.consolidate_packs(retained_loose, &reachable_matching)?;
        packed_objects = consolidation.pack.object_count;
        packed_uncompressed_bytes = consolidation.pack.uncompressed_bytes;
        pack_bytes_written = consolidation
            .pack
            .pack_bytes
            .saturating_add(consolidation.pack.idx_bytes);
        packs_consolidated = consolidation.packs_removed;
        pack_bytes_reclaimed = consolidation.pack_bytes_removed;

        if !to_pack.is_empty() {
            let stats = store.remove_loose_objects(&to_pack)?;
            loose_removed = loose_removed.saturating_add(stats.files_removed);
            loose_bytes_removed = loose_bytes_removed.saturating_add(stats.bytes_removed);
        }
    } else if !to_pack.is_empty() {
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

    let (metadata_bytes_after, metadata_files_after) = dir_usage(repo.dir())?;

    Ok(GcSummary {
        dry_run: false,
        reachable_objects: to_u64(reachable.len()),
        packed_objects,
        packed_uncompressed_bytes,
        pack_bytes_written,
        packs_consolidated,
        pack_bytes_reclaimed,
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
