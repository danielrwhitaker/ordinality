//! Full-history verification across archived oplog prefixes (`ord verify --full`).

use std::collections::BTreeMap;
use std::fs;
use std::io;

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::log::{decode_oplog_archive, OpLogFile};
use pqvcs_kernel::record::{op_id, op_type, OpLogCheckpoint};

use super::super::gc::{archive_filename, OPLOG_ARCHIVE_DIR};
use super::{Op, SignerKeys, Verify};
use crate::error::CliError;

/// Safety cap on chained archive hops to prevent pathological loops.
const MAX_ARCHIVE_DEPTH: usize = 1024;

/// Verifies archived oplog prefixes referenced by `checkpoint`, returning the
/// total number of archived non-checkpoint operations verified.
pub(super) fn verify_archived_prefixes(
    v: &mut Verify<'_>,
    checkpoint: &OpLogCheckpoint,
    keys: &SignerKeys,
) -> Result<u64, CliError> {
    let alg = v.repo.config().hash;
    let mut current_cp = checkpoint.clone();
    let mut total_archived_ops: u64 = 0;

    for depth in 0..MAX_ARCHIVE_DEPTH {
        let archive_name = archive_filename(&current_cp.archived_prefix_hash);
        let archive_path = v.repo.dir().join(OPLOG_ARCHIVE_DIR).join(&archive_name);
        let compressed = match fs::read(&archive_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                v.fail(
                    0,
                    format!("archived oplog prefix {archive_name} is missing (was it pruned?)"),
                );
                return Ok(total_archived_ops);
            }
            Err(e) => return Err(CliError::io(archive_path.as_path(), e)),
        };

        let raw_bytes = match decode_oplog_archive(&compressed) {
            Ok(bytes) => bytes,
            Err(e) => {
                v.fail(
                    0,
                    format!("archived oplog prefix {archive_name} failed integrity check: {e}"),
                );
                return Ok(total_archived_ops);
            }
        };

        let actual_hash = alg.digest(&raw_bytes);
        if actual_hash != current_cp.archived_prefix_hash {
            v.fail(
                0,
                format!("archived oplog prefix {archive_name} hash does not match checkpoint"),
            );
            return Ok(total_archived_ops);
        }

        let entries = match OpLogFile::scan_bytes_decoded(&raw_bytes) {
            Ok(entries) if !entries.is_empty() => entries,
            Ok(_) => {
                v.fail(0, format!("archived oplog prefix {archive_name} is empty"));
                return Ok(total_archived_ops);
            }
            Err(e) => {
                v.fail(
                    0,
                    format!("archived oplog prefix {archive_name} has invalid frames: {e}"),
                );
                return Ok(total_archived_ops);
            }
        };

        let archived_ops: Vec<Op> = entries
            .into_iter()
            .map(|entry| {
                let id = op_id(&entry.signed, alg);
                Op {
                    signed: entry.signed,
                    header: entry.payload.header,
                    rec: entry.payload.record,
                    id,
                }
            })
            .collect();

        let mut sub = Verify::new(v.repo);
        let (_signers, _delegations, nested_cp) = sub.check_signatures(&archived_ops, keys)?;
        sub.check_chain(&archived_ops);
        if let Some((pos, reason)) = sub.first {
            v.fail(
                0,
                format!("archived oplog prefix {archive_name} failed at operation {pos}: {reason}"),
            );
            return Ok(total_archived_ops);
        }

        // Verify boundary consistency between the archived prefix and `current_cp`.
        let last_view = archived_ops.last().and_then(|op| op.rec.outputs.first());
        if last_view != Some(&current_cp.view) {
            v.fail(
                0,
                format!(
                    "archived oplog prefix {archive_name} final view does not match checkpoint"
                ),
            );
            return Ok(total_archived_ops);
        }

        let mut heads: BTreeMap<KeyId, Vec<u8>> = BTreeMap::new();
        let mut git_sync_entries: Vec<(u64, ObjectId)> = Vec::new();
        let mut compacted_ops: u64 = 0;
        let start_idx: usize;

        if let Some(older_cp) = &nested_cp {
            for (signer, head) in &older_cp.signer_heads {
                heads.insert(*signer, head.clone());
            }
            git_sync_entries.extend(older_cp.git_sync_entries.iter().cloned());
            compacted_ops = older_cp.compacted_ops;
            start_idx = 1;
        } else {
            start_idx = 0;
        }

        for op in archived_ops.iter().skip(start_idx) {
            heads.insert(op.rec.signer, op.id.digest().to_vec());
            compacted_ops = compacted_ops.saturating_add(1);
            total_archived_ops = total_archived_ops.saturating_add(1);
            if matches!(
                op.rec.operation_type,
                op_type::GIT_IMPORT | op_type::GIT_EXPORT
            ) && let Some(sync_id) = op.rec.outputs.get(1)
            {
                git_sync_entries.push((op.rec.operation_type, sync_id.clone()));
            }
        }

        let expected_heads: Vec<(KeyId, Vec<u8>)> = heads.into_iter().collect();
        if expected_heads != current_cp.signer_heads {
            v.fail(
                0,
                format!(
                    "archived oplog prefix {archive_name} signer heads do not match checkpoint"
                ),
            );
            return Ok(total_archived_ops);
        }
        if git_sync_entries != current_cp.git_sync_entries {
            v.fail(
                0,
                format!(
                    "archived oplog prefix {archive_name} git sync history does not match checkpoint"
                ),
            );
            return Ok(total_archived_ops);
        }
        if compacted_ops != current_cp.compacted_ops {
            v.fail(
                0,
                format!(
                    "archived oplog prefix {archive_name} operation count does not match checkpoint"
                ),
            );
            return Ok(total_archived_ops);
        }

        match nested_cp {
            Some(older_cp) => {
                if depth.saturating_add(1) >= MAX_ARCHIVE_DEPTH {
                    v.fail(0, "archived oplog checkpoint chain exceeds maximum depth");
                    return Ok(total_archived_ops);
                }
                current_cp = older_cp;
            }
            None => break,
        }
    }

    Ok(total_archived_ops)
}
