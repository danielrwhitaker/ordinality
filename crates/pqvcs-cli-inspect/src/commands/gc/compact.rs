//! Operation log checkpoint compaction and prefix archiving for `ord gc`.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::log::{decode_oplog_archive, encode_oplog_archive, OpLogFile};
use pqvcs_kernel::record::{
    op_type, LocalOperationRecord, OpLogCheckpoint, SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::error::CliError;
use crate::keys::{device_signer, ensure_signer_file};
use crate::ops::{IndexedOp, OpIndex};
use crate::repo::{LockMode, Repo};
use pqvcs_cli_core::temp_name::{
    create_prefixed_temp_file, OPLOG_ARCHIVE_TEMP_PREFIX, OPLOG_COMPACT_TEMP_PREFIX,
};

/// Default number of recent operations retained in `.ord/oplog` during `ord gc`.
pub(crate) const DEFAULT_KEEP_OPS: usize = 32;

/// Subdirectory under `.ord/` storing LZ4-compressed archived oplog prefixes.
pub(crate) const OPLOG_ARCHIVE_DIR: &str = "oplog-archive";

/// Outcome of oplog checkpoint compaction (or dry-run plan).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct CompactionOutcome {
    pub(super) ops_compacted: u64,
    pub(super) bytes_before: u64,
    pub(super) bytes_after: u64,
    pub(super) bytes_reclaimed: u64,
}

/// Computes the split index `split` such that `ops[..split]` can be safely
/// compacted into a `CHECKPOINT` and `ops[split..]` retained as the active tail.
///
/// Returns `0` when no compaction should occur.
pub(super) fn compute_compaction_split(idx: &OpIndex, keep_ops: usize) -> usize {
    let ops = idx.ops();
    let n = ops.len();
    if n <= keep_ops {
        return 0;
    }
    let mut split = n.saturating_sub(keep_ops);
    if split == 0 {
        return 0;
    }

    // Never compact any open agent run (start through current tip).
    for op in ops.iter().take(split) {
        if op.op_type == op_type::RUN_START && idx.run_is_open(&op.op_id) {
            split = split.min(op.position);
        }
    }

    if split == 0 {
        return 0;
    }

    // Build lookup maps so we can clamp `split` downward whenever any op in
    // `ops[split..]` references an earlier op in `ops[..split]` (via
    // `second_input` for undo/redo/stash/run_closed/op_restore, or via `run`
    // for `RUN_END`).
    let mut op_pos: HashMap<&ObjectId, usize> = HashMap::with_capacity(n);
    let mut run_start_pos: HashMap<&[u8], usize> = HashMap::new();
    for op in ops {
        op_pos.insert(&op.op_id, op.position);
        if op.op_type == op_type::RUN_START
            && let Some(run) = op.run.as_deref()
        {
            run_start_pos.entry(run).or_insert(op.position);
        }
    }

    loop {
        let prev_split = split;
        if let Some(tail) = ops.get(split..) {
            for op in tail {
                if let Some(second) = &op.second_input
                    && let Some(&target_pos) = op_pos.get(second)
                    && target_pos < split
                {
                    split = split.min(target_pos);
                }
                if op.op_type == op_type::RUN_END
                    && let Some(run) = op.run.as_deref()
                    && let Some(&start_pos) = run_start_pos.get(run)
                    && start_pos < split
                {
                    split = split.min(start_pos);
                }
            }
        }
        if split == prev_split || split == 0 {
            break;
        }
    }

    // Re-checkpointing an existing single CHECKPOINT with no additional ops is a no-op.
    if split == 1
        && ops
            .first()
            .is_some_and(|op| op.op_type == op_type::CHECKPOINT)
    {
        return 0;
    }
    split
}

/// Plans or executes oplog checkpoint compaction under the repository lock.
pub(super) fn compact_oplog(
    repo: &Repo,
    keep_ops: usize,
    dry_run: bool,
    now_ms: u64,
    key_store_dir: Option<&Path>,
) -> Result<CompactionOutcome, CliError> {
    let oplog_path = repo.dir().join("oplog");
    let bytes_before = fs::metadata(&oplog_path).map(|m| m.len()).unwrap_or(0);

    if dry_run {
        let idx = super::super::open_index_read_only(repo)?;
        let split = compute_compaction_split(&idx, keep_ops);
        let ops_compacted = newly_compacted_count(idx.ops(), split);
        return Ok(CompactionOutcome {
            ops_compacted,
            bytes_before,
            bytes_after: bytes_before,
            bytes_reclaimed: 0,
        });
    }

    let idx = super::super::open_index_write(repo)?;
    let split = compute_compaction_split(&idx, keep_ops);
    if split == 0 {
        return Ok(CompactionOutcome {
            ops_compacted: 0,
            bytes_before,
            bytes_after: bytes_before,
            bytes_reclaimed: 0,
        });
    }

    let _oplog_lock = repo.lock_oplog(LockMode::Write)?;

    // Re-open the oplog to get exact frame offsets and end offset.
    let (log, _report) = OpLogFile::open(&oplog_path)?;
    let frames = log.frames();
    let end_offset = log.end_offset();
    if frames.len() != idx.ops().len() {
        return Err(KernelError::InvalidParams(
            "operation log changed unexpectedly during compaction",
        )
        .into());
    }

    let split_byte_offset = if split == frames.len() {
        end_offset
    } else {
        frames
            .get(split)
            .ok_or(KernelError::InvalidParams(
                "compaction split index out of range",
            ))?
            .offset
    };

    let raw_bytes = read_prefix_and_tail(&oplog_path, end_offset)?;
    let split_usize = usize::try_from(split_byte_offset)
        .map_err(|_| KernelError::InvalidParams("oplog split offset exceeds addressable memory"))?;
    let (prefix_bytes, tail_bytes) =
        raw_bytes
            .split_at_checked(split_usize)
            .ok_or(KernelError::InvalidParams(
                "oplog split offset exceeds oplog length",
            ))?;

    let alg = repo.config().hash;
    let archived_prefix_hash = alg.digest(prefix_bytes);
    let archive_bytes = encode_oplog_archive(prefix_bytes)?;

    let (checkpoint, heads_map) =
        build_checkpoint(repo, &idx, split, archived_prefix_hash.clone())?;
    let view_id = checkpoint.view.clone();
    let encoded_cp = checkpoint.encode()?;
    let cp_id = repo.with_store_batch(|batch| batch.put(&encoded_cp).map_err(CliError::from))?;

    let key_store = match key_store_dir {
        Some(dir) => KeyStore::file(dir.to_path_buf()),
        None => crate::keys::device_key_store()?,
    };
    let mut notice = Vec::new();
    let device = device_signer(repo, &key_store, &mut notice)?;
    if !notice.is_empty() {
        for line in String::from_utf8_lossy(&notice).lines() {
            pqvcs_cli_core::stderr::write_line(line);
        }
    }
    ensure_signer_file(repo, device.key().public())?;

    let device_key_id = device.key().key_id();
    let previous = heads_map
        .get(&device_key_id)
        .cloned()
        .unwrap_or_else(|| alg.zero());
    let cp_record = LocalOperationRecord {
        operation_type: op_type::CHECKPOINT,
        repository: repo.config().repository.to_vec(),
        signer: device_key_id,
        delegation: None,
        agent_run: None,
        previous,
        inputs: Vec::new(),
        outputs: vec![view_id, cp_id],
        client_time: now_ms,
    };
    let signed = SignedRecord::sign(&cp_record, device.key(), repo.config().profile)?;
    let stored = StoredRecord::from_signed(&signed);
    let cp_frame = OpLogFile::encode_frame_record(&stored)?;

    let ops_compacted = newly_compacted_count(idx.ops(), split);

    // Drop the old read handle before replacing `.ord/oplog` (required on Windows).
    drop(log);
    drop(idx);

    // 1. Durably write the compressed prefix archive BEFORE replacing `.ord/oplog`.
    let archive_dir = repo.dir().join(OPLOG_ARCHIVE_DIR);
    fs::create_dir_all(&archive_dir).map_err(|source| CliError::Io {
        path: archive_dir.clone(),
        source,
    })?;
    let archive_name = archive_filename(&archived_prefix_hash);
    let archive_path = archive_dir.join(&archive_name);
    write_file_atomic_synced(
        &archive_dir,
        OPLOG_ARCHIVE_TEMP_PREFIX,
        &archive_path,
        &[&archive_bytes],
    )?;

    // 2. Durably write the compacted `.ord/oplog` (CHECKPOINT frame + raw tail frames).
    write_file_atomic_synced(
        repo.dir(),
        OPLOG_COMPACT_TEMP_PREFIX,
        &oplog_path,
        &[&cp_frame, tail_bytes],
    )?;

    // 3. Invalidate the derived oplog index cache so the next open rebuilds from the compacted log.
    OpIndex::invalidate_cache(repo);

    let bytes_after = fs::metadata(&oplog_path).map(|m| m.len()).unwrap_or(0);
    let bytes_reclaimed = bytes_before.saturating_sub(bytes_after);

    Ok(CompactionOutcome {
        ops_compacted,
        bytes_before,
        bytes_after,
        bytes_reclaimed,
    })
}

/// Lists all `*.oplog.lz4` files in `.ord/oplog-archive/`.
pub(super) fn list_oplog_archives(repo_dir: &Path) -> Result<Vec<(PathBuf, u64)>, CliError> {
    let archive_dir = repo_dir.join(OPLOG_ARCHIVE_DIR);
    let entries = match fs::read_dir(&archive_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(CliError::Io {
                path: archive_dir,
                source,
            });
        }
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: archive_dir.clone(),
            source,
        })?;
        let path = entry.path();
        let name = entry.file_name();
        let is_archive = name.to_str().is_some_and(|s| s.ends_with(".oplog.lz4"));
        if !is_archive {
            continue;
        }
        if entry
            .file_type()
            .map_err(|source| CliError::Io {
                path: path.clone(),
                source,
            })?
            .is_file()
        {
            let len = entry
                .metadata()
                .map_err(|source| CliError::Io {
                    path: path.clone(),
                    source,
                })?
                .len();
            out.push((path, len));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Canonical filename for an archived oplog prefix: `<hex16>.oplog.lz4`.
pub(crate) fn archive_filename(archived_prefix_hash: &[u8]) -> String {
    let full = hex::encode(archived_prefix_hash);
    let prefix = full.get(..16).unwrap_or(&full);
    format!("{prefix}.oplog.lz4")
}

fn newly_compacted_count(ops: &[IndexedOp], split: usize) -> u64 {
    if split == 0 {
        return 0;
    }
    let count = if ops
        .first()
        .is_some_and(|op| op.op_type == op_type::CHECKPOINT)
    {
        split.saturating_sub(1)
    } else {
        split
    };
    u64::try_from(count).unwrap_or(u64::MAX)
}

fn build_checkpoint(
    repo: &Repo,
    idx: &OpIndex,
    split: usize,
    archived_prefix_hash: Vec<u8>,
) -> Result<(OpLogCheckpoint, BTreeMap<KeyId, Vec<u8>>), CliError> {
    let ops = idx.ops();
    let boundary = ops
        .get(split.saturating_sub(1))
        .ok_or(KernelError::InvalidParams("empty compaction prefix"))?;
    let view = boundary.output_view.clone();

    let mut heads: BTreeMap<KeyId, Vec<u8>> = BTreeMap::new();
    let mut git_sync_entries: Vec<(u64, ObjectId)> = Vec::new();
    let mut compacted_ops: u64 = 0;
    let start_pos: usize;

    if let Some(first) = ops.first()
        && first.op_type == op_type::CHECKPOINT
    {
        let first_rec = idx.operation(0)?;
        let cp_id = first_rec.outputs.get(1).ok_or(KernelError::InvalidParams(
            "checkpoint missing object output",
        ))?;
        let old_cp =
            OpLogCheckpoint::decode(&repo.store().get(cp_id)?).map_err(KernelError::from)?;
        for (signer, head) in old_cp.signer_heads {
            heads.insert(signer, head);
        }
        git_sync_entries.extend(old_cp.git_sync_entries);
        compacted_ops = old_cp.compacted_ops;
        start_pos = 1;
    } else {
        start_pos = 0;
    }

    for pos in start_pos..split {
        let Some(op) = ops.get(pos) else {
            break;
        };
        heads.insert(op.signer, op.op_id.digest().to_vec());
        compacted_ops = compacted_ops.saturating_add(1);
        if matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
            let rec = idx.operation(pos)?;
            if let Some(sync_id) = rec.outputs.get(1) {
                git_sync_entries.push((op.op_type, sync_id.clone()));
            }
        }
    }

    let signer_heads: Vec<(KeyId, Vec<u8>)> = heads.iter().map(|(k, v)| (*k, v.clone())).collect();

    Ok((
        OpLogCheckpoint {
            view,
            signer_heads,
            git_sync_entries,
            archived_prefix_hash,
            compacted_ops,
        },
        heads,
    ))
}

fn read_prefix_and_tail(path: &Path, end_offset: u64) -> Result<Vec<u8>, CliError> {
    let len = usize::try_from(end_offset)
        .map_err(|_| KernelError::InvalidParams("oplog exceeds addressable memory"))?;
    let mut file = File::open(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(buf)
}

fn write_file_atomic_synced(
    dir: &Path,
    temp_prefix: &str,
    target: &Path,
    slices: &[&[u8]],
) -> Result<(), CliError> {
    let (tmp_path, mut tmp_file) = create_prefixed_temp_file(dir, temp_prefix)
        .map_err(|(path, source)| CliError::Io { path, source })?;
    let res = (|| -> io::Result<()> {
        for slice in slices {
            tmp_file.write_all(slice)?;
        }
        tmp_file.sync_all()?;
        drop(tmp_file);
        pqvcs_kernel::atomic_rename::rename_with_retry(&tmp_path, target)?;
        sync_dir(dir)?;
        Ok(())
    })();
    if let Err(source) = res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io {
            path: target.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Walks the chain of archived oplog prefixes referenced by the active
/// `CHECKPOINT` (if any) and returns the [`OpLogCheckpoint`] object IDs
/// referenced by nested archived checkpoints so pack consolidation retains them
/// for `ord verify --full`.
pub(super) fn collect_archived_checkpoint_objects(
    repo: &Repo,
    ops: &[LocalOperationRecord],
) -> Vec<ObjectId> {
    const MAX_ARCHIVE_DEPTH: usize = 1024;
    let Some(first) = ops.first() else {
        return Vec::new();
    };
    if first.operation_type != op_type::CHECKPOINT {
        return Vec::new();
    }
    let Some(active_cp_id) = first.outputs.get(1) else {
        return Vec::new();
    };
    let store = repo.store();
    let Ok(bytes) = store.get(active_cp_id) else {
        return Vec::new();
    };
    let Ok(mut current_cp) = OpLogCheckpoint::decode(&bytes) else {
        return Vec::new();
    };

    let archive_dir = repo.dir().join(OPLOG_ARCHIVE_DIR);
    let mut archived_cp_ids = Vec::new();

    for _ in 0..MAX_ARCHIVE_DEPTH {
        let archive_path = archive_dir.join(archive_filename(&current_cp.archived_prefix_hash));
        let Ok(compressed) = fs::read(&archive_path) else {
            break;
        };
        let Ok(raw_bytes) = decode_oplog_archive(&compressed) else {
            break;
        };
        let Ok(entries) = OpLogFile::scan_bytes_decoded(&raw_bytes) else {
            break;
        };
        let Some(first_archived) = entries.first() else {
            break;
        };
        if first_archived.payload.record.operation_type != op_type::CHECKPOINT {
            break;
        }
        let Some(nested_cp_id) = first_archived.payload.record.outputs.get(1) else {
            break;
        };
        archived_cp_ids.push(nested_cp_id.clone());
        let Ok(nested_bytes) = store.get(nested_cp_id) else {
            break;
        };
        let Ok(nested_cp) = OpLogCheckpoint::decode(&nested_bytes) else {
            break;
        };
        current_cp = nested_cp;
    }

    archived_cp_ids
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}
