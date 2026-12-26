//! View-delta rebasing for concurrent multi-workspace operation log appends.

use std::collections::BTreeMap;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::View;
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{op_type, LocalOperationRecord, OpLogCheckpoint};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::ops::{GitSyncApply, IndexData, IndexedOp, OpIndex, PendingOp};
use crate::repo::Repo;

pub(crate) fn apply_checkpoint_op(
    index: &mut IndexData,
    id: ObjectId,
    op: LocalOperationRecord,
    checkpoint: Option<OpLogCheckpoint>,
) {
    let Some(output_view) = op.outputs.into_iter().next() else {
        return;
    };
    let position = index.ops.len();
    if let Some(cp) = checkpoint {
        for (signer, head) in cp.signer_heads {
            index.heads.insert(signer, head);
        }
        for (sync_op_type, sync_id) in cp.git_sync_entries {
            index.git_syncs.push(sync_id.clone());
            index.git_sync_entries.push((sync_op_type, sync_id));
        }
    }
    index.positions.insert(id.clone(), position);
    index.marked_by.push(Vec::new());
    index.ops.push(IndexedOp {
        position,
        op_id: id,
        signer: op.signer,
        op_type: op.operation_type,
        run: op.agent_run,
        input_view: None,
        second_input: None,
        output_view,
        created: Vec::new(),
        client_time: op.client_time,
        undone: false,
    });
}

/// Validates the input/output shape and same-view invariant of a single
/// Git sync Operation without reading its `GitSyncRecord` from `.ord/objects`.
pub(crate) fn validate_git_sync_shape(
    op: &LocalOperationRecord,
) -> Result<Option<ObjectId>, KernelError> {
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
    Ok(Some(sync_id.clone()))
}

/// Reads a Git sync output before appending the Operation.
pub(crate) fn read_git_sync(
    repo: &Repo,
    op: &LocalOperationRecord,
) -> Result<Option<(ObjectId, GitSyncRecord)>, KernelError> {
    let Some(sync_id) = validate_git_sync_shape(op)? else {
        return Ok(None);
    };
    let sync = GitSyncRecord::decode(&repo.store().get(&sync_id)?)?;
    Ok(Some((sync_id, sync)))
}

/// Reads an [`OpLogCheckpoint`] output when replaying a `CHECKPOINT` operation.
pub(crate) fn read_checkpoint(
    repo: &Repo,
    op: &LocalOperationRecord,
) -> Result<Option<OpLogCheckpoint>, KernelError> {
    if op.operation_type != op_type::CHECKPOINT {
        return Ok(None);
    }
    let ([], [output_view, cp_id]) = (op.inputs.as_slice(), op.outputs.as_slice()) else {
        return Err(KernelError::InvalidParams(
            "checkpoint operations require zero inputs and two outputs",
        ));
    };
    let cp = OpLogCheckpoint::decode(&repo.store().get(cp_id)?)?;
    if &cp.view != output_view {
        return Err(KernelError::InvalidParams(
            "checkpoint view does not match operation output view",
        ));
    }
    Ok(Some(cp))
}

pub(crate) fn apply_streamed_op(
    repo: &Repo,
    alg: HashAlgorithm,
    index: &mut IndexData,
    position: usize,
    payload: &[u8],
    op: LocalOperationRecord,
) -> Result<(), CliError> {
    let corrupt = || KernelError::Corrupt {
        index: u64::try_from(position).unwrap_or(u64::MAX),
    };
    if op.outputs.is_empty() {
        return Err(corrupt().into());
    }
    if op.operation_type == op_type::CHECKPOINT && position != 0 {
        return Err(corrupt().into());
    }
    let id = ObjectId::of_encoded(alg, payload);
    let map_replay_err = |e: KernelError| match e {
        KernelError::Decode(_)
        | KernelError::NotFound(_)
        | KernelError::Integrity(_)
        | KernelError::InvalidParams(_) => corrupt(),
        other => other,
    };
    let git_sync = validate_git_sync_shape(&op).map_err(map_replay_err)?;
    let checkpoint = read_checkpoint(repo, &op).map_err(map_replay_err)?;
    let sync_apply = match git_sync {
        Some(sync_id) => GitSyncApply::Deferred(sync_id),
        None => GitSyncApply::None,
    };
    index.apply(id, op, sync_apply, checkpoint);
    Ok(())
}

pub(crate) fn sync_workspace_wc_rev<S: ObjectStore + ?Sized>(
    repo: &Repo,
    store: &S,
    current_view: Option<&ObjectId>,
) {
    if let Some(last_view_id) = current_view
        && let Ok(bytes) = store.get(last_view_id)
        && let Ok(view) = View::decode(&bytes)
        && let Ok(ws_rev) = repo.workspace_working_copy(&view)
    {
        let _ = repo.write_wc_rev(ws_rev);
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn sync_workspace_wc_rev_nosync<S: ObjectStore + ?Sized>(
    repo: &Repo,
    store: &S,
    current_view: Option<&ObjectId>,
) {
    if let Some(last_view_id) = current_view
        && let Ok(bytes) = store.get(last_view_id)
        && let Ok(view) = View::decode(&bytes)
        && let Ok(ws_rev) = repo.workspace_working_copy(&view)
    {
        let _ = repo.write_wc_rev_nosync(ws_rev);
    }
}

pub(crate) fn rebase_if_refreshed<S: ObjectStore + ?Sized>(
    refreshed: bool,
    store: &S,
    stale_base_view_id: Option<&ObjectId>,
    latest_view_id: Option<&ObjectId>,
    ops: &[PendingOp<'_>],
    is_same_view: impl Fn(u64) -> Result<bool, CliError>,
) -> Result<Option<Vec<View>>, CliError> {
    refreshed
        .then(|| rebase_pending_views(store, stale_base_view_id, latest_view_id, ops, is_same_view))
        .transpose()
        .map(Option::flatten)
}

impl OpIndex {
    /// Refreshes this index from `.ord/oplog` if another workspace appended
    /// operations since it was opened. Caller must hold `repo.lock_oplog(LockMode::Write)`.
    pub(crate) fn refresh_under_lock(&mut self, repo: &Repo) -> Result<bool, CliError> {
        let current_len = self.log.file_len()?;
        if current_len == self.log_file_len {
            return Ok(false);
        }
        let alg = repo.config().hash;
        let expected_last = self.index.ops.last().map(|op| op.op_id.clone());
        let mut staged: Vec<(ObjectId, LocalOperationRecord, GitSyncApply)> = Vec::new();
        if let Some((_report, replay_err)) = self.log.refresh_tail_and_stream(
            |payload| {
                expected_last
                    .as_ref()
                    .is_some_and(|expected| ObjectId::of_encoded(alg, payload) == *expected)
            },
            |position, payload, op| {
                let corrupt = || KernelError::Corrupt {
                    index: u64::try_from(position).unwrap_or(u64::MAX),
                };
                if op.outputs.is_empty() || op.operation_type == op_type::CHECKPOINT {
                    return Err(CliError::from(corrupt()));
                }
                let id = ObjectId::of_encoded(alg, payload);
                let sync_apply = match validate_git_sync_shape(&op).map_err(|e| match e {
                    KernelError::Decode(_)
                    | KernelError::NotFound(_)
                    | KernelError::Integrity(_)
                    | KernelError::InvalidParams(_) => corrupt(),
                    other => other,
                })? {
                    Some(sync_id) => GitSyncApply::Deferred(sync_id),
                    None => GitSyncApply::None,
                };
                staged.push((id, op, sync_apply));
                Ok(())
            },
        )? {
            if let Some(err) = replay_err {
                return Err(err);
            }
            for (id, op, sync_apply) in staged {
                self.index.apply(id, op, sync_apply, None);
            }
            self.hydrated.take();
            self.log_file_len = self.log.end_offset();
            crate::ops_checkpoint::write_checkpoint(repo, &self.log, &self.index);
            return Ok(true);
        }

        // File shrank or prefix boundary changed: fall back to full byte-0 replay.
        let path = repo.dir().join("oplog");
        let mut index = IndexData::default();
        let (log, _report, replay_err) =
            OpLogFile::open_and_stream(&path, |position, payload, op| {
                apply_streamed_op(repo, alg, &mut index, position, payload, op)
            })?;
        if let Some(err) = replay_err {
            return Err(err);
        }
        self.log = log;
        self.index = index;
        self.hydrated.take();
        self.log_file_len = self.log.end_offset();
        crate::ops_checkpoint::write_checkpoint(repo, &self.log, &self.index);
        Ok(true)
    }
}

/// Rebases each pending operation's `View` delta from `stale_base_view_id` onto
/// `latest_view_id` when another workspace appended to the shared oplog while
/// this workspace was scanning.
pub(crate) fn rebase_pending_views<S: ObjectStore + ?Sized>(
    store: &S,
    stale_base_view_id: Option<&ObjectId>,
    latest_view_id: Option<&ObjectId>,
    ops: &[PendingOp<'_>],
    is_same_view: impl Fn(u64) -> Result<bool, CliError>,
) -> Result<Option<Vec<View>>, CliError> {
    let old_base = stale_base_view_id
        .map(|id| View::decode(&store.get(id)?).map_err(KernelError::from))
        .transpose()?;
    let latest_base = latest_view_id
        .map(|id| View::decode(&store.get(id)?).map_err(KernelError::from))
        .transpose()?;
    let (Some(mut prev_old), Some(mut cur_latest)) = (old_base, latest_base) else {
        return Ok(None);
    };
    let mut merged = Vec::with_capacity(ops.len());
    for spec in ops {
        let next_latest = if is_same_view(spec.op_type)? {
            cur_latest.clone()
        } else {
            rebase_view_delta(&prev_old, spec.view, &cur_latest)?
        };
        prev_old = spec.view.clone();
        cur_latest = next_latest.clone();
        merged.push(next_latest);
    }
    Ok(Some(merged))
}

/// Applies the delta between `old_base` and `proposed` onto `latest` so
/// concurrent workspace operations compose without losing updates from other
/// workspaces.
pub(crate) fn rebase_view_delta(
    old_base: &View,
    proposed: &View,
    latest: &View,
) -> Result<View, CliError> {
    let working_copy = if proposed.working_copy != old_base.working_copy {
        proposed.working_copy.clone()
    } else {
        latest.working_copy.clone()
    };

    let branches = merge_named_entries(latest.branches(), old_base.branches(), proposed.branches());
    let tags = merge_named_entries(latest.tags(), old_base.tags(), proposed.tags());
    let workspaces = merge_named_entries(
        latest.workspaces(),
        old_base.workspaces(),
        proposed.workspaces(),
    );

    Ok(View::new_with_workspaces(
        working_copy,
        branches,
        tags,
        workspaces,
    )?)
}

fn merge_named_entries(
    latest: &[(Vec<u8>, ObjectId)],
    old_base: &[(Vec<u8>, ObjectId)],
    proposed: &[(Vec<u8>, ObjectId)],
) -> Vec<(Vec<u8>, ObjectId)> {
    let mut merged: BTreeMap<Vec<u8>, ObjectId> = latest.iter().cloned().collect();
    let old_map: BTreeMap<&[u8], &ObjectId> =
        old_base.iter().map(|(k, v)| (k.as_slice(), v)).collect();
    let prop_map: BTreeMap<&[u8], &ObjectId> =
        proposed.iter().map(|(k, v)| (k.as_slice(), v)).collect();
    for (k, v) in &prop_map {
        if old_map.get(k) != Some(v) {
            merged.insert((*k).to_vec(), (*v).clone());
        }
    }
    for k in old_map.keys() {
        if !prop_map.contains_key(k) {
            merged.remove(*k);
        }
    }
    merged.into_iter().collect()
}

/// Appends encoded operation records to `log`, optionally staging `.ord/wc-rev`
/// and a caller `pre_sync` hook before coalescing into one Linux `syncfs(2)`
/// durability barrier.
#[allow(clippy::too_many_arguments)]
pub(crate) fn append_and_sync_oplog_batch(
    repo: &Repo,
    log: &mut pqvcs_kernel::log::OpLogFile,
    store: &dyn ObjectStore,
    stored_records: &[pqvcs_kernel::record::StoredRecord],
    final_view_id: Option<&ObjectId>,
    any_view_change: bool,
    pre_sync: Option<&mut dyn FnMut() -> Result<(), CliError>>,
    force_syncfs: bool,
) -> Result<(), CliError> {
    #[cfg(target_os = "linux")]
    {
        let mut pre_sync = pre_sync;
        let use_coalesced_syncfs = any_view_change || pre_sync.is_some() || force_syncfs;
        if use_coalesced_syncfs {
            let mut pre_sync_err: Option<CliError> = None;
            let mut syncfs_unsupported = false;
            let append_res = log.append_batch_with_sync(stored_records, |file| {
                if any_view_change {
                    sync_workspace_wc_rev_nosync(repo, store, final_view_id);
                }
                if let Some(hook) = pre_sync.as_deref_mut()
                    && let Err(err) = hook()
                {
                    pre_sync_err = Some(err);
                    return Err(std::io::Error::other("pre-sync hook failed"));
                }
                match rustix::fs::syncfs(file) {
                    Ok(()) => Ok(()),
                    Err(errno)
                        if errno == rustix::io::Errno::NOSYS
                            || errno == rustix::io::Errno::PERM =>
                    {
                        syncfs_unsupported = true;
                        file.sync_data()
                    }
                    Err(errno) => Err(std::io::Error::from(errno)),
                }
            });
            if let Some(err) = pre_sync_err {
                return Err(err);
            }
            append_res?;
            if syncfs_unsupported && any_view_change {
                sync_workspace_wc_rev(repo, store, final_view_id);
            }
        } else {
            log.append_batch(stored_records)?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = force_syncfs;
        log.append_batch(stored_records)?;
        if any_view_change {
            sync_workspace_wc_rev(repo, store, final_view_id);
        }
        if let Some(hook) = pre_sync {
            hook()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod batch_tests {
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::ChangeId;
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_kernel::KernelError;

    use crate::ops::test_support::{fixture, init, revision, view};
    use crate::ops::{record_batch, PendingOp};
    use crate::CliError;

    #[test]
    fn record_batch_chains_snapshot_and_save_in_single_append() {
        let mut f = fixture();
        let init_rev = init(&mut f);
        let init_op_id = f.idx.ops()[0].op_id.clone();

        let snap_rev = revision(&f.repo, ChangeId::random().unwrap(), Some(&init_rev), b"");
        let snap_view = view(&snap_rev, None);
        let described_rev = revision(
            &f.repo,
            ChangeId::random().unwrap(),
            Some(&init_rev),
            b"saved msg",
        );
        let next_rev = revision(
            &f.repo,
            ChangeId::random().unwrap(),
            Some(&described_rev),
            b"",
        );
        let save_view = view(&next_rev, Some(&described_rev));

        let batch = f.repo.store().batch();
        let snap_view_id = batch.put(&snap_view.encode().unwrap()).unwrap();
        batch.put(&save_view.encode().unwrap()).unwrap();
        batch.finish().unwrap();

        let save_created = [described_rev, next_rev];
        let ids = record_batch(
            &f.repo,
            &mut f.idx,
            &f.device,
            &[
                PendingOp {
                    op_type: op_type::SNAPSHOT,
                    view: &snap_view,
                    created: std::slice::from_ref(&snap_rev),
                    second_input: None,
                },
                PendingOp {
                    op_type: op_type::SAVE,
                    view: &save_view,
                    created: &save_created,
                    second_input: None,
                },
            ],
        )
        .unwrap();
        assert_eq!(ids.len(), 2);
        assert_eq!(f.idx.ops().len(), 3);
        assert_eq!(f.idx.ops()[1].op_type, op_type::SNAPSHOT);
        assert_eq!(f.idx.ops()[2].op_type, op_type::SAVE);
        assert_eq!(f.idx.ops()[2].input_view.as_ref(), Some(&snap_view_id));

        let snap_record = f.idx.operation(1).unwrap();
        let save_record = f.idx.operation(2).unwrap();
        assert_eq!(snap_record.previous, init_op_id.digest());
        assert_eq!(save_record.previous, ids[0].digest());

        let before_len = f.idx.ops().len();
        let bad_rev = revision(&f.repo, ChangeId::random().unwrap(), None, b"");
        let bad_view = view(&bad_rev, None);
        let err = record_batch(
            &f.repo,
            &mut f.idx,
            &f.device,
            &[
                PendingOp {
                    op_type: op_type::SNAPSHOT,
                    view: &bad_view,
                    created: std::slice::from_ref(&bad_rev),
                    second_input: None,
                },
                PendingOp {
                    op_type: op_type::SAVE,
                    view: &bad_view,
                    created: &[],
                    second_input: None,
                },
            ],
        )
        .unwrap_err();
        assert!(matches!(
            err,
            CliError::Kernel(KernelError::InvalidParams(_))
        ));
        assert_eq!(f.idx.ops().len(), before_len);
    }
}
