//! Operations, the operation index and undo targets (Requirements 5, 12).
//!
//! - [`OpIndex`] opens `.ord/oplog` and replays it: every Operation's
//!   position, Op_ID, signer, type, Views, created Revisions and undone
//!   flag; each signer's Op_Log_Head_Hash; and which Operation created each
//!   Revision. Writers open it with [`OpIndex::open`] under the exclusive
//!   lock, which recovers a torn tail; readers under the shared lock use
//!   [`OpIndex::open_read_only`], which changes nothing.
//! - [`record`] appends one Operation in the design's three steps: the
//!   objects it references are stored first, then the signer file, then the
//!   signed Operation is appended durably (Requirements 5.1, 5.3 to 5.9).
//! - [`OpIndex::undo_target`] is the Operation a plain `ord undo` takes back
//!   (Requirement 12).
//!
//! Op_IDs and head hashes are hashes of signed payloads only, never of
//! signature bytes (Requirement 5.7; E1).

use std::collections::HashMap;
use std::sync::OnceLock;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::log::{OpLogFile, OpenReport, ReadReport};
use pqvcs_kernel::record::{op_id, op_type, LocalOperationRecord, SignedRecord, StoredRecord};
use pqvcs_kernel::store::{FsStore, ObjectStore};
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::keys::{ensure_signer_file, Signer};
use crate::repo::{LockMode, Repo};
use crate::wc::tree::TreeCache;

mod scope;
pub use scope::{
    collect_operation_changed_paths, delegation_scope_patterns, enforce_agent_scope,
    enforce_agent_scope_unrecorded, take_reported_scope_violation, uncovered_paths,
};

/// One Operation as the index keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedOp {
    /// Position in the Operation_Log, from 0.
    pub position: usize,
    /// The Op_ID.
    pub op_id: ObjectId,
    /// The signer's Key_ID.
    pub signer: KeyId,
    /// The Operation type (Requirement 5.2).
    pub op_type: u64,
    /// The agent run ID, for Agent_Key Operations.
    pub run: Option<Vec<u8>>,
    /// The View before, `None` for init.
    pub input_view: Option<ObjectId>,
    /// The second input: the undone Operation, or the run's start Operation.
    pub second_input: Option<ObjectId>,
    /// The View after.
    pub output_view: ObjectId,
    /// The Revisions it created.
    pub created: Vec<ObjectId>,
    /// The client timestamp (Unix ms) recorded on the operation.
    pub client_time: u64,
    /// Whether it is already undone (Requirement 12.4).
    pub undone: bool,
}

/// How a Git sync operation's `GitSyncRecord` is supplied to [`IndexData::apply`].
pub(crate) enum GitSyncApply {
    /// Not a `GIT_IMPORT` or `GIT_EXPORT` operation.
    None,
    /// Already decoded (e.g. validated by `record_batch` before append).
    Hydrated(ObjectId, GitSyncRecord),
    /// Deferred during oplog replay; hydrated on demand if revisions/creators are queried.
    Deferred(ObjectId),
}

/// The index built by replaying Operations, before the open log that owns
/// their stored bytes is attached.
#[derive(Debug, Default)]
pub(crate) struct IndexData {
    pub(crate) ops: Vec<IndexedOp>,
    /// Op_Log_Head_Hash per signer.
    heads: HashMap<KeyId, Vec<u8>>,
    /// Which Operation created each Revision.
    revision_creator: HashMap<ObjectId, usize>,
    /// Every created Revision, in the order created.
    revisions: Vec<ObjectId>,
    /// Git_Sync_Record outputs, in log order (including undone imports).
    git_syncs: Vec<ObjectId>,
    /// `(operation_type, Git_Sync_Record Object_ID)` pairs, in log order.
    pub(crate) git_sync_entries: Vec<(u64, ObjectId)>,
    /// `(position, Git_Sync_Record Object_ID)` pairs whose `GitSyncRecord`
    /// has not been decoded yet.
    pub(crate) unhydrated_git_syncs: Vec<(usize, ObjectId)>,
    /// Position of each Op_ID.
    positions: HashMap<ObjectId, usize>,
    /// For each Operation, the undo Operations whose marks make it undone.
    marked_by: Vec<Vec<usize>>,
    /// For each undo Operation position, the Operation positions it marked.
    pub(crate) marks_set_by: HashMap<usize, Vec<usize>>,
}

/// Lazily hydrated revision/creator tables built on demand when an [`OpIndex`]
/// contains deferred `GitSyncRecord` entries.
#[derive(Debug)]
pub(crate) struct HydratedGitSyncs {
    ops: Vec<IndexedOp>,
    revisions: Vec<ObjectId>,
    revision_creator: HashMap<ObjectId, usize>,
    error: Option<u64>,
}

/// The replayed Operation_Log, and the open log that [`record`] appends to.
#[derive(Debug)]
pub struct OpIndex {
    pub(crate) log: OpLogFile,
    pub(crate) index: IndexData,
    /// Object store handle used for on-demand `GitSyncRecord` hydration.
    store: FsStore,
    /// Cached hydrated view populated at most once when `index.unhydrated_git_syncs`
    /// is non-empty and a caller queries `revisions()`, `creator()`, or
    /// `created_revisions()` for a Git sync operation.
    pub(crate) hydrated: OnceLock<HydratedGitSyncs>,
    /// Byte length of `.ord/oplog` when this index was last synced.
    pub(crate) log_file_len: u64,
    /// Process-local notice that export recovery just preserved Git-side
    /// interference. Never persisted; a crash or a new command clears it.
    git_recovery_interference: bool,
}

impl IndexData {
    /// Reconstructs secondary lookup tables from verified checkpoint state.
    pub(crate) fn from_checkpoint(
        ops: Vec<IndexedOp>,
        git_sync_entries: Vec<(u64, ObjectId)>,
        unhydrated_git_syncs: Vec<(usize, ObjectId)>,
        marks_set_by: HashMap<usize, Vec<usize>>,
    ) -> Self {
        let mut heads = HashMap::new();
        let mut positions = HashMap::with_capacity(ops.len());
        let mut revision_creator = HashMap::new();
        let mut revisions = Vec::new();
        for op in &ops {
            heads.insert(op.signer, op.op_id.digest().to_vec());
            positions.insert(op.op_id.clone(), op.position);
            for rev in &op.created {
                if !revision_creator.contains_key(rev) {
                    revision_creator.insert(rev.clone(), op.position);
                    revisions.push(rev.clone());
                }
            }
        }
        let git_syncs = git_sync_entries
            .iter()
            .map(|(_, sync_id)| sync_id.clone())
            .collect();
        let mut marked_by = vec![Vec::new(); ops.len()];
        let mut sorted_marks: Vec<(usize, &Vec<usize>)> =
            marks_set_by.iter().map(|(&u, v)| (u, v)).collect();
        sorted_marks.sort_unstable_by_key(|(u, _)| *u);
        for (undo_pos, targets) in sorted_marks {
            for &target_pos in targets {
                if let Some(marks) = marked_by.get_mut(target_pos) {
                    marks.push(undo_pos);
                }
            }
        }
        Self {
            ops,
            heads,
            revision_creator,
            revisions,
            git_syncs,
            git_sync_entries,
            unhydrated_git_syncs,
            positions,
            marked_by,
            marks_set_by,
        }
    }

    /// Adds the next Operation to the index, either with an already-decoded
    /// `GitSyncRecord` or with a deferred `GitSyncRecord` ID to hydrate lazily.
    pub(crate) fn apply(&mut self, id: ObjectId, op: LocalOperationRecord, git_sync: GitSyncApply) {
        let position = self.ops.len();
        let mut outputs = op.outputs.into_iter();
        let Some(output_view) = outputs.next() else {
            return;
        };
        let created = match git_sync {
            GitSyncApply::Hydrated(sync_id, sync) => {
                self.git_sync_entries
                    .push((op.operation_type, sync_id.clone()));
                self.git_syncs.push(sync_id);
                sync.revisions
            }
            GitSyncApply::Deferred(sync_id) => {
                self.git_sync_entries
                    .push((op.operation_type, sync_id.clone()));
                self.git_syncs.push(sync_id.clone());
                self.unhydrated_git_syncs.push((position, sync_id));
                Vec::new()
            }
            GitSyncApply::None => outputs.collect(),
        };
        let mut inputs = op.inputs.into_iter();
        let (input_view, second_input) = if op.operation_type == op_type::INIT {
            (None, None)
        } else {
            (inputs.next(), inputs.next())
        };
        for rev in &created {
            if !self.revision_creator.contains_key(rev) {
                self.revision_creator.insert(rev.clone(), position);
                self.revisions.push(rev.clone());
            }
        }
        self.heads.insert(op.signer, id.digest().to_vec());
        self.positions.insert(id.clone(), position);
        self.marked_by.push(Vec::new());
        if op.operation_type == op_type::UNDO {
            self.mark(position, second_input.as_ref());
        }
        self.ops.push(IndexedOp {
            position,
            op_id: id,
            signer: op.signer,
            op_type: op.operation_type,
            run: op.agent_run,
            input_view,
            second_input,
            output_view,
            created,
            client_time: op.client_time,
            undone: false,
        });
    }

    /// The marks of the undo Operation at `u` naming `target` (design.md,
    /// "Undo targets"): naming a non-undo Operation at `x` marks every
    /// non-undo Operation at `x..u`; naming an earlier undo `v` (a redo)
    /// clears every mark `v` set. A name that matches no earlier Operation
    /// marks nothing; `ord verify` reports it.
    fn mark(&mut self, u: usize, target: Option<&ObjectId>) {
        let Some(&x) = target.and_then(|t| self.positions.get(t)) else {
            return;
        };
        if x >= u {
            return;
        }
        let names_undo = self
            .ops
            .get(x)
            .is_some_and(|op| op.op_type == op_type::UNDO);
        if names_undo {
            if let Some(marked) = self.marks_set_by.remove(&x) {
                for p in marked {
                    if let (Some(marks), Some(op)) =
                        (self.marked_by.get_mut(p), self.ops.get_mut(p))
                    {
                        marks.retain(|&by| by != x);
                        op.undone = !marks.is_empty();
                    }
                }
            }
            return;
        }
        let range = self.ops.get(x..u).unwrap_or_default();
        let marked: Vec<usize> = range
            .iter()
            .filter(|op| op.op_type != op_type::UNDO)
            .map(|op| op.position)
            .collect();
        for &p in &marked {
            if let (Some(marks), Some(op)) = (self.marked_by.get_mut(p), self.ops.get_mut(p)) {
                marks.push(u);
                op.undone = true;
            }
        }
        if !marked.is_empty() {
            self.marks_set_by.insert(u, marked);
        }
    }
}

impl OpIndex {
    /// Opens `.ord/oplog` (Requirement 4 recovery rules) and replays it in one streaming pass,
    /// resuming from `.ord/opindex.cache` when valid.
    /// Records with undecodable payloads or no output View fail with [`KernelError::Corrupt`].
    /// `GitSyncRecord` objects are hydrated lazily on demand.
    pub fn open(repo: &Repo) -> Result<(Self, OpenReport), CliError> {
        if repo.lock_mode() != LockMode::Write {
            return Err(KernelError::InvalidParams(
                "opening the operation log for writing requires LockMode::Write",
            )
            .into());
        }
        repo.verify_oplog_owner()?;
        let _oplog_lock = repo.lock_oplog(LockMode::Write)?;
        let path = repo.dir().join("oplog");
        let alg = repo.config().hash;

        if let Some(ckpt) = crate::ops_checkpoint::read_checkpoint(repo) {
            let mut index = ckpt.index;
            let expected_last = ckpt.last_op_id;
            let mut streamed_tail = false;
            if let Some((log, report, replay_err)) = OpLogFile::open_from_offset_and_stream(
                &path,
                ckpt.oplog_offset,
                ckpt.frames,
                |payload| {
                    expected_last
                        .as_ref()
                        .is_some_and(|expected| ObjectId::of_encoded(alg, payload) == *expected)
                },
                |position, payload, op| {
                    streamed_tail = true;
                    crate::ops_rebase::apply_streamed_op(alg, &mut index, position, payload, op)
                },
            )? {
                if let Some(err) = replay_err {
                    return Err(err);
                }
                let log_file_len = log.end_offset();
                if streamed_tail || report.discarded_tail_bytes > 0 {
                    crate::ops_checkpoint::write_checkpoint(repo, &log, &index);
                }
                return Ok((
                    Self {
                        log,
                        index,
                        store: repo.store().clone(),
                        hydrated: OnceLock::new(),
                        log_file_len,
                        git_recovery_interference: false,
                    },
                    report,
                ));
            }
        }

        let mut index = IndexData::default();
        let (log, report, replay_err) =
            OpLogFile::open_and_stream(&path, |position, payload, op| {
                crate::ops_rebase::apply_streamed_op(alg, &mut index, position, payload, op)
            })?;
        if let Some(err) = replay_err {
            return Err(err);
        }
        let log_file_len = log.end_offset();
        crate::ops_checkpoint::write_checkpoint(repo, &log, &index);
        Ok((
            Self {
                log,
                index,
                store: repo.store().clone(),
                hydrated: OnceLock::new(),
                log_file_len,
                git_recovery_interference: false,
            },
            report,
        ))
    }

    /// Replays `.ord/oplog` without changing it, for readers holding the shared lock: the same
    /// Operations [`open`](Self::open) would give, but a torn tail is left in place and reported,
    /// a missing log is [`CliError::Io`], and [`record`] on the result fails without writing.
    pub fn open_read_only(repo: &Repo) -> Result<(Self, ReadReport), CliError> {
        repo.verify_oplog_owner()?;
        let _oplog_lock = repo.lock_oplog(LockMode::Read)?;
        let path = repo.dir().join("oplog");
        let alg = repo.config().hash;
        let map_io = |e: KernelError| -> CliError {
            match e {
                KernelError::Io(source) => CliError::Io {
                    path: path.clone(),
                    source,
                },
                other => other.into(),
            }
        };

        if let Some(ckpt) = crate::ops_checkpoint::read_checkpoint(repo) {
            let mut index = ckpt.index;
            let expected_last = ckpt.last_op_id;
            if let Some((log, report, replay_err)) =
                OpLogFile::open_read_only_from_offset_and_stream(
                    &path,
                    ckpt.oplog_offset,
                    ckpt.frames,
                    |payload| {
                        expected_last
                            .as_ref()
                            .is_some_and(|expected| ObjectId::of_encoded(alg, payload) == *expected)
                    },
                    |position, payload, op| {
                        crate::ops_rebase::apply_streamed_op(alg, &mut index, position, payload, op)
                    },
                )
                .map_err(map_io)?
            {
                if let Some(err) = replay_err {
                    return Err(err);
                }
                let log_file_len = report
                    .unrecovered_tail_offset
                    .saturating_add(report.unrecovered_tail_bytes);
                return Ok((
                    Self {
                        log,
                        index,
                        store: repo.store().clone(),
                        hydrated: OnceLock::new(),
                        log_file_len,
                        git_recovery_interference: false,
                    },
                    report,
                ));
            }
        }

        let mut index = IndexData::default();
        let (log, report, replay_err) =
            OpLogFile::open_read_only_and_stream(&path, |position, payload, op| {
                crate::ops_rebase::apply_streamed_op(alg, &mut index, position, payload, op)
            })
            .map_err(map_io)?;
        if let Some(err) = replay_err {
            return Err(err);
        }
        let log_file_len = report
            .unrecovered_tail_offset
            .saturating_add(report.unrecovered_tail_bytes);
        Ok((
            Self {
                log,
                index,
                store: repo.store().clone(),
                hydrated: OnceLock::new(),
                log_file_len,
                git_recovery_interference: false,
            },
            report,
        ))
    }

    /// Notes that export recovery preserved Git-side interference in this
    /// process. The flag is transient command state, not log state.
    pub fn note_git_recovery_interference(&mut self) {
        self.git_recovery_interference = true;
    }

    /// Returns whether export recovery preserved Git-side interference in this
    /// process without clearing the notice.
    pub fn has_git_recovery_interference(&self) -> bool {
        self.git_recovery_interference
    }

    /// Takes the one-command recovery-interference notice.
    pub fn take_git_recovery_interference(&mut self) -> bool {
        std::mem::take(&mut self.git_recovery_interference)
    }

    /// Adds the next Operation to the index, using its decoded Git_Sync_Record
    /// for the created Revisions of a git import or git export.
    fn apply(
        &mut self,
        id: ObjectId,
        op: LocalOperationRecord,
        git_sync: Option<(ObjectId, GitSyncRecord)>,
    ) {
        self.hydrated.take();
        let sync_apply = match git_sync {
            Some((sync_id, sync)) => GitSyncApply::Hydrated(sync_id, sync),
            None => GitSyncApply::None,
        };
        self.index.apply(id, op, sync_apply);
    }

    fn get_or_hydrate(&self) -> &HydratedGitSyncs {
        self.hydrated.get_or_init(|| {
            let mut ops = self.index.ops.clone();
            let mut first_error: Option<u64> = None;
            for (pos, sync_id) in &self.index.unhydrated_git_syncs {
                let decoded = self
                    .store
                    .get(sync_id)
                    .and_then(|bytes| GitSyncRecord::decode(&bytes).map_err(KernelError::from));
                match decoded {
                    Ok(sync) => {
                        if let Some(op) = ops.get_mut(*pos) {
                            op.created = sync.revisions;
                        }
                    }
                    Err(_) => {
                        if first_error.is_none() {
                            first_error = Some(u64::try_from(*pos).unwrap_or(u64::MAX));
                        }
                    }
                }
            }
            let mut revisions = Vec::new();
            let mut revision_creator = HashMap::new();
            for op in &ops {
                for rev in &op.created {
                    if !revision_creator.contains_key(rev) {
                        revision_creator.insert(rev.clone(), op.position);
                        revisions.push(rev.clone());
                    }
                }
            }
            HydratedGitSyncs {
                ops,
                revisions,
                revision_creator,
                error: first_error,
            }
        })
    }

    /// Reads the single [`StoredRecord`] at `position` from `.ord/oplog` on demand.
    pub fn record(&self, position: usize) -> Result<StoredRecord, KernelError> {
        self.log.get(position)
    }

    /// Reads and decodes the single [`LocalOperationRecord`] at `position` from
    /// `.ord/oplog` on demand without allocating a buffer for its signature bytes.
    pub fn operation(&self, position: usize) -> Result<LocalOperationRecord, KernelError> {
        self.log.get_operation(position)
    }

    /// Reads every acknowledged [`StoredRecord`] sequentially from `.ord/oplog`
    /// in log order.
    pub fn read_all_records(&self) -> Result<Vec<StoredRecord>, KernelError> {
        self.log.read_all()
    }

    /// Every Operation, in log order.
    pub fn ops(&self) -> &[IndexedOp] {
        &self.index.ops
    }

    /// The Operation with this Op_ID.
    pub fn by_id(&self, id: &ObjectId) -> Option<&IndexedOp> {
        self.index
            .positions
            .get(id)
            .and_then(|&p| self.index.ops.get(p))
    }

    /// The signer's Op_Log_Head_Hash, or `None` before its first Operation.
    pub fn head(&self, signer: &KeyId) -> Option<&[u8]> {
        self.index.heads.get(signer).map(Vec::as_slice)
    }

    /// The Operation that created `revision`.
    pub fn creator(&self, revision: &ObjectId) -> Option<&IndexedOp> {
        if self.index.unhydrated_git_syncs.is_empty() {
            self.index
                .revision_creator
                .get(revision)
                .and_then(|&p| self.index.ops.get(p))
        } else {
            let hydrated = self.get_or_hydrate();
            hydrated
                .revision_creator
                .get(revision)
                .and_then(|&p| hydrated.ops.get(p))
        }
    }

    /// Every Revision the Operation_Log names as created, Rescue_Revisions
    /// included, in the order created.
    pub fn revisions(&self) -> &[ObjectId] {
        if self.index.unhydrated_git_syncs.is_empty() {
            &self.index.revisions
        } else {
            &self.get_or_hydrate().revisions
        }
    }

    /// Created Revisions for the Operation at `position`, hydrating uncached
    /// `GitSyncRecord` objects on demand only when `position` is a Git sync
    /// operation with deferred revisions.
    pub fn created_revisions(&self, position: usize) -> &[ObjectId] {
        let Some(op) = self.index.ops.get(position) else {
            return &[];
        };
        if self.index.unhydrated_git_syncs.is_empty()
            || !matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT)
        {
            return op.created.as_slice();
        }
        self.get_or_hydrate()
            .ops
            .get(position)
            .map_or(&[], |hydrated_op| hydrated_op.created.as_slice())
    }

    /// Hydrates any deferred `GitSyncRecord` objects and returns
    /// [`KernelError::Corrupt`] at the first operation position whose
    /// `GitSyncRecord` is missing, unreadable, hash-mismatched, or undecodable.
    pub fn ensure_git_syncs_hydrated(&self) -> Result<(), CliError> {
        if self.index.unhydrated_git_syncs.is_empty() {
            return Ok(());
        }
        if let Some(index) = self.get_or_hydrate().error {
            return Err(KernelError::Corrupt { index }.into());
        }
        Ok(())
    }

    /// Git_Sync_Record IDs named by git import and git export Operations.
    pub fn git_syncs(&self) -> &[ObjectId] {
        &self.index.git_syncs
    }

    /// `(operation_type, Git_Sync_Record ID)` pairs named by git import and
    /// git export Operations, in log order.
    pub fn git_sync_entries(&self) -> &[(u64, ObjectId)] {
        &self.index.git_sync_entries
    }

    /// Whether `start` is an agent run start Operation whose run has no end
    /// Operation and no run closed Operation yet.
    pub fn run_is_open(&self, start: &ObjectId) -> bool {
        let Some(start_op) = self.by_id(start) else {
            return false;
        };
        if start_op.op_type != op_type::RUN_START {
            return false;
        }
        !self.index.ops.iter().any(|op| {
            (op.op_type == op_type::RUN_END && op.run == start_op.run)
                || (op.op_type == op_type::RUN_CLOSED && op.second_input.as_ref() == Some(start))
        })
    }

    /// The current View: the last Operation's output View.
    pub fn current_view(&self) -> Option<&ObjectId> {
        self.index.ops.last().map(|op| &op.output_view)
    }

    /// The Operation a plain `ord undo` takes back: the latest snapshot,
    /// save, restore, undo-by-agent-run or View-changing git import Operation
    /// that isn't undone (Requirements 12.1, 12.2). Git export is never a target.
    pub fn undo_target(&self) -> Option<&IndexedOp> {
        self.index
            .ops
            .iter()
            .rev()
            .find(|op| !op.undone && is_undoable_op(op))
    }

    /// The active `op_type::UNDO` Operation that `ord redo` reverses: the
    /// latest `UNDO` that still has active marks in `IndexData` and has not
    /// been superseded by a newer view-changing non-undo Operation.
    pub fn redo_target(&self) -> Option<&IndexedOp> {
        for op in self.index.ops.iter().rev() {
            if op.op_type == op_type::UNDO {
                let has_active_marks = self.index.marks_set_by.contains_key(&op.position);
                if has_active_marks && op.input_view.is_some() {
                    return Some(op);
                }
                continue;
            }
            if is_undoable_op(op) {
                return None;
            }
        }
        None
    }
}

/// Whether `op` is a view-changing non-undo Operation that `ord undo` can
/// target and that supersedes earlier undos for `ord redo`.
fn is_undoable_op(op: &IndexedOp) -> bool {
    match op.op_type {
        op_type::SNAPSHOT
        | op_type::SAVE
        | op_type::RESTORE
        | op_type::UNDO_RUN
        | op_type::REBASE
        | op_type::MERGE
        | op_type::DUPLICATE
        | op_type::TAG
        | op_type::OP_RESTORE
        | op_type::UNDO_SELECTIVE
        | op_type::WORKSPACE
        | op_type::BRANCH
        | op_type::SWITCH
        | op_type::STASH_PUSH
        | op_type::STASH_POP
        | op_type::STASH_DROP => true,
        op_type::GIT_IMPORT => op.input_view.as_ref() != Some(&op.output_view),
        _ => false,
    }
}

/// Validates the input/output counts and `GIT_EXPORT` same-view rule for a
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

/// Allowed number of outputs after the View.
enum OutputCount {
    Exact(&'static [usize]),
    AtLeast(usize),
}

impl OutputCount {
    fn allows(&self, count: usize) -> bool {
        match self {
            Self::Exact(allowed) => allowed.contains(&count),
            Self::AtLeast(min) => count >= *min,
        }
    }
}

/// What an Operation type takes and gives (design.md, Data Models, "Operation").
struct Shape {
    /// Allowed numbers of outputs after the View.
    extra_outputs: OutputCount,
    /// Whether it has a second input.
    second: bool,
    /// Whether its View equals the current View.
    same_view: bool,
    /// Who may sign it: `Some(true)` only an Agent_Key, `Some(false)` only a Device_Key.
    agent: Option<bool>,
}

fn shape(t: u64) -> Option<Shape> {
    let s = |extra_outputs, second, same_view, agent| Shape {
        extra_outputs,
        second,
        same_view,
        agent,
    };
    Some(match t {
        op_type::INIT => s(OutputCount::Exact(&[1]), false, false, Some(false)),
        op_type::SNAPSHOT | op_type::RESTORE | op_type::GIT_IMPORT | op_type::SWITCH => {
            s(OutputCount::Exact(&[1]), false, false, None)
        }
        op_type::SAVE | op_type::STASH_PUSH => s(OutputCount::Exact(&[2]), false, false, None),
        op_type::UNDO | op_type::OP_RESTORE => s(OutputCount::Exact(&[0]), true, false, None),
        op_type::RUN_START | op_type::RUN_END => {
            s(OutputCount::Exact(&[0]), false, true, Some(true))
        }
        op_type::UNDO_RUN | op_type::UNDO_SELECTIVE | op_type::STASH_POP => {
            s(OutputCount::Exact(&[1]), true, false, None)
        }
        op_type::RESCUE | op_type::GIT_EXPORT => s(OutputCount::Exact(&[1]), false, true, None),
        op_type::RUN_CLOSED => s(OutputCount::Exact(&[0, 1]), true, false, Some(false)),
        op_type::REBASE | op_type::MERGE | op_type::DUPLICATE => {
            s(OutputCount::AtLeast(1), false, false, None)
        }
        op_type::TAG | op_type::BRANCH => s(OutputCount::Exact(&[0]), false, false, None),
        op_type::WORKSPACE => s(OutputCount::Exact(&[0, 1]), false, false, None),
        op_type::STASH_DROP => s(OutputCount::Exact(&[0]), true, true, None),
        _ => return None,
    })
}

/// One operation specification passed to [`record_batch`].
#[derive(Debug)]
pub struct PendingOp<'a> {
    /// Operation type (`op_type::*`).
    pub op_type: u64,
    /// Output [`View`] of the operation.
    pub view: &'a View,
    /// Additional outputs after the view (revisions or a `Git_Sync_Record`).
    pub created: &'a [ObjectId],
    /// Optional second input (for undo, undo-by-agent-run, or run closed).
    pub second_input: Option<&'a ObjectId>,
}

/// Records one Operation of type `t` whose View is `view`, with additional
/// outputs `created` (Revisions, or one Git_Sync_Record for git import/export).
/// For undo, undo-by-agent-run and run closed, also takes `second_input`
/// (Requirements 5.1, 5.3 to 5.9). Returns its Op_ID.
///
/// 1. Stores `view` and checks that the objects named by the View and the
///    additional outputs are already stored, including those the sync record
///    names (the caller stores these objects first, flushed).
/// 2. Builds the record: the config's repository ID, the signer's head hash,
///    `[previous View]` (none for init) plus `second_input`, and
///    `[view] + created`.
/// 3. Writes the signer file, signs, and appends durably.
///
/// [`KernelError::InvalidParams`] when the arguments don't fit the type's
/// row of the Data Models table, with nothing written. For an Agent signer,
/// [`CliError::AgentWindow`] when the exact `client_time` it would sign is
/// outside its Delegation's `not_before..expiry` (Property 16), with nothing
/// appended.
pub fn record(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    t: u64,
    view: &View,
    created: &[ObjectId],
    second_input: Option<&ObjectId>,
) -> Result<ObjectId, CliError> {
    let op = PendingOp {
        op_type: t,
        view,
        created,
        second_input,
    };
    let mut ids = record_batch(repo, idx, signer, std::slice::from_ref(&op))?;
    ids.pop()
        .ok_or_else(|| KernelError::InvalidParams("record_batch returned no op id").into())
}

/// Records one or more chained Operations in a single durable operation-log
/// append (`OpLogFile::append_batch`).
///
/// All operations in `ops` are validated before the signer file is written or
/// any frame is appended. Each operation's `inputs[0]` chains to the previous
/// operation's output `View` and its `previous` head hash chains to the
/// previous operation's `Op_ID` digest. For an Agent signer, delegation expiry
/// is verified against `SystemClock.now()` at signing time for every operation
/// in the batch.
/// Appends `ops` in a single atomic oplog batch.
pub fn record_batch(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    ops: &[PendingOp<'_>],
) -> Result<Vec<ObjectId>, CliError> {
    record_batch_coalesced(repo, idx, signer, ops, None, false)
}

/// Like [`record_batch`], optionally staging sibling metadata before a
/// coalesced Linux `syncfs(2)` barrier.
pub fn record_batch_coalesced(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    ops: &[PendingOp<'_>],
    pre_sync: Option<&mut dyn FnMut() -> Result<(), CliError>>,
    force_syncfs: bool,
) -> Result<Vec<ObjectId>, CliError> {
    if ops.is_empty() {
        return Ok(Vec::new());
    }
    let _oplog_lock = repo.lock_oplog(LockMode::Write)?;
    let stale_base_view_id = idx.current_view().cloned();
    let refreshed = idx.refresh_under_lock(repo)?;

    let bad = |m| CliError::Kernel(KernelError::InvalidParams(m));
    let config = repo.config();
    let store = repo.store();
    let is_agent = matches!(signer, Signer::Agent { .. });
    let key = signer.key();
    let (delegation_id, agent_run) = match signer {
        Signer::Device(_) => (None, None),
        Signer::Agent {
            delegation_id, run, ..
        } => (Some(delegation_id.clone()), Some(run.to_vec())),
    };
    let agent_window = match signer {
        Signer::Device(_) => None,
        Signer::Agent { delegation, .. } => {
            let window = delegation.decode_record().map_err(KernelError::from)?;
            Some((window.not_before, window.expiry))
        }
    };

    // Rebase each pending View delta onto the latest View if another workspace appended concurrently.
    let rebased_views = crate::ops_rebase::rebase_if_refreshed(
        refreshed,
        store,
        stale_base_view_id.as_ref(),
        idx.current_view(),
        ops,
        |t| {
            shape(t)
                .map(|s| s.same_view)
                .ok_or(bad("unknown operation type"))
        },
    )?;

    struct ValidatedOp {
        op_type: u64,
        inputs: Vec<ObjectId>,
        outputs: Vec<ObjectId>,
        git_sync: Option<(ObjectId, GitSyncRecord)>,
    }

    // Step 1: validate every operation and ensure all referenced objects exist.
    let mut previous_view = idx.current_view().cloned();
    let mut previous_view_obj = match (is_agent, previous_view.as_ref()) {
        (true, Some(id)) => Some(View::decode(&store.get(id)?).map_err(KernelError::from)?),
        _ => None,
    };
    let mut tree_cache = is_agent.then(|| TreeCache::new(store));
    let mut validated = Vec::with_capacity(ops.len());
    let mut unstored_views: Vec<Vec<u8>> = Vec::new();
    let mut any_view_change = false;
    for (i, spec) in ops.iter().enumerate() {
        let effective_view = rebased_views
            .as_ref()
            .and_then(|v| v.get(i))
            .unwrap_or(spec.view);
        let shape = shape(spec.op_type).ok_or(bad("unknown operation type"))?;
        if !shape.same_view {
            any_view_change = true;
        }
        if !shape.extra_outputs.allows(spec.created.len()) {
            return Err(bad("wrong number of outputs for the operation type"));
        }
        if shape.second != spec.second_input.is_some() {
            return Err(bad("second input doesn't fit the operation type"));
        }
        if shape.agent.is_some_and(|a| a != is_agent) {
            return Err(bad("this operation type can't be signed by this signer"));
        }
        if (spec.op_type == op_type::INIT) != previous_view.is_none() {
            return Err(bad("init must be the first operation, and only init"));
        }
        if let Some(second) = spec.second_input {
            if idx.by_id(second).is_none() {
                return Err(bad("second input names no earlier operation"));
            }
            // Only a run with no end and no closure can be closed (Requirement
            // 13.10; design.md, "verify" step 5).
            if spec.op_type == op_type::RUN_CLOSED && !idx.run_is_open(second) {
                return Err(bad(
                    "run closed must name the start of a run that is still open",
                ));
            }
        }

        let encoded_view = effective_view.encode()?;
        let view_id = ObjectId::of_encoded(config.hash, &encoded_view);
        if shape.same_view && previous_view.as_ref() != Some(&view_id) {
            return Err(bad("this operation type keeps the view unchanged"));
        }
        let named = std::iter::once(&effective_view.working_copy)
            .chain(effective_view.branches().iter().map(|(_, id)| id))
            .chain(effective_view.tags().iter().map(|(_, id)| id))
            .chain(effective_view.workspaces().iter().map(|(_, id)| id))
            .chain(spec.created);
        for id in named {
            if !store.contains(id)? {
                return Err(KernelError::NotFound(id.clone()).into());
            }
        }
        if !store.contains(&view_id)? {
            unstored_views.push(encoded_view);
        }

        let inputs: Vec<ObjectId> = previous_view
            .into_iter()
            .chain(spec.second_input.cloned())
            .collect();
        let outputs: Vec<ObjectId> = std::iter::once(view_id.clone())
            .chain(spec.created.iter().cloned())
            .collect();

        let probe_op = LocalOperationRecord {
            operation_type: spec.op_type,
            repository: config.repository.to_vec(),
            signer: key.key_id(),
            delegation: delegation_id.clone(),
            agent_run: agent_run.clone(),
            previous: Vec::new(),
            inputs: inputs.clone(),
            outputs: outputs.clone(),
            client_time: 0,
        };
        let git_sync = read_git_sync(repo, &probe_op)?;
        if let Some((_, sync)) = &git_sync {
            for id in sync.commits.iter().chain(&sync.revisions) {
                if !store.contains(id)? {
                    return Err(KernelError::NotFound(id.clone()).into());
                }
            }
        }

        if let (Some(window), Some(cache)) = (agent_window, tree_cache.as_mut()) {
            let created = git_sync
                .as_ref()
                .map_or(spec.created, |(_, s)| s.revisions.as_slice());
            scope::enforce_pending_op_scope(
                repo,
                signer,
                window,
                cache,
                previous_view_obj.as_ref(),
                effective_view,
                created,
            )?;
        }

        if is_agent {
            previous_view_obj = Some(effective_view.clone());
        }
        previous_view = Some(view_id);
        validated.push(ValidatedOp {
            op_type: spec.op_type,
            inputs,
            outputs,
            git_sync,
        });
    }

    // Check delegation window before persisting any view or signer file.
    if let Some((not_before, expiry)) = agent_window {
        let now = SystemClock.now();
        if now < not_before || now >= expiry {
            return Err(CliError::AgentWindow);
        }
    }

    // Store any views that were not already flushed by the caller's batch.
    if !unstored_views.is_empty() {
        repo.with_store_batch(|batch| {
            for encoded_view in &unstored_views {
                batch.put(encoded_view)?;
            }
            Ok::<_, CliError>(())
        })?;
    }

    // Step 2: signer file, sign chained records, and append durably in one batch.
    ensure_signer_file(repo, key.public())?;
    let mut previous_head = idx
        .head(&key.key_id())
        .map_or_else(|| config.hash.zero(), <[u8]>::to_vec);
    let mut prepared = Vec::with_capacity(validated.len());
    let mut stored_records = Vec::with_capacity(validated.len());
    for item in validated {
        let client_time = SystemClock.now();
        if let Some((not_before, expiry)) = agent_window
            && (client_time < not_before || client_time >= expiry)
        {
            return Err(CliError::AgentWindow);
        }
        let op = LocalOperationRecord {
            operation_type: item.op_type,
            repository: config.repository.to_vec(),
            signer: key.key_id(),
            delegation: delegation_id.clone(),
            agent_run: agent_run.clone(),
            previous: previous_head,
            inputs: item.inputs,
            outputs: item.outputs,
            client_time,
        };
        let signed = SignedRecord::sign(&op, key, config.profile)?;
        let id = op_id(&signed, config.hash);
        previous_head = id.digest().to_vec();
        stored_records.push(StoredRecord::from_signed(&signed));
        prepared.push((id, op, item.git_sync));
    }

    crate::ops_rebase::append_and_sync_oplog_batch(
        repo,
        &mut idx.log,
        store,
        &stored_records,
        previous_view.as_ref(),
        any_view_change,
        pre_sync,
        force_syncfs,
    )?;
    idx.log_file_len = idx.log.end_offset();
    let mut ids = Vec::with_capacity(prepared.len());
    for (id, op, git_sync) in prepared {
        idx.apply(id.clone(), op, git_sync);
        ids.push(id);
    }
    crate::ops_checkpoint::write_checkpoint(repo, &idx.log, &idx.index);
    Ok(ids)
}

/// Replays the operation log without modifying it, for commands holding
/// `LockMode::Read`. A missing or unreadable log is an error, and a torn tail
/// is left in place for the next writing command to recover, with a warning on
/// stderr.
pub fn open_index_read_only(repo: &Repo) -> Result<OpIndex, CliError> {
    let (idx, report) = OpIndex::open_read_only(repo)?;
    if report.unrecovered_tail_bytes > 0 {
        crate::helpers::write_warning(&format!(
            "the operation log ends in {} bytes of an unfinished operation, not shown; \
             the next command that writes moves them to a sidecar",
            report.unrecovered_tail_bytes
        ));
    }
    Ok(idx)
}

/// Opens the operation log under `LockMode::Write`, recovering any torn tail
/// into a sidecar file and printing a warning on stderr when recovery
/// occurred.
pub fn open_index_write(repo: &Repo) -> Result<OpIndex, CliError> {
    let (idx, report) = OpIndex::open(repo)?;
    if report.discarded_tail_bytes > 0 {
        crate::helpers::write_warning(&format!(
            "discarded {} bytes of an unacknowledged operation log tail into a sidecar file",
            report.discarded_tail_bytes
        ));
    }
    Ok(idx)
}

/// Finds the run start Operation whose 16-byte Run_ID matches a hex prefix.
/// Repeating a start for the same Run_ID is the malformed-log case, not an
/// ambiguity; different matching Run_IDs are.
pub fn resolve_run<'a>(idx: &'a OpIndex, prefix: &str) -> Result<&'a IndexedOp, CliError> {
    let valid =
        !prefix.is_empty() && prefix.len() <= 32 && prefix.bytes().all(|b| b.is_ascii_hexdigit());
    if !valid {
        return Err(CliError::UnknownRun(prefix.to_owned()));
    }
    let needle = prefix.to_ascii_lowercase();
    let mut first = None;
    let mut runs = std::collections::BTreeSet::new();
    for op in idx
        .ops()
        .iter()
        .filter(|op| op.op_type == pqvcs_kernel::record::op_type::RUN_START)
    {
        let Some(run) = op.run.as_deref() else {
            continue;
        };
        if !hex::encode(run).starts_with(&needle) {
            continue;
        }
        if first.is_none() {
            first = Some(op);
        }
        runs.insert(run.to_vec());
    }
    match runs.len() {
        0 => Err(CliError::UnknownRun(prefix.to_owned())),
        1 => first.ok_or_else(|| CliError::UnknownRun(prefix.to_owned())),
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            "ambiguous agent run prefix; use more Run_ID digits",
        ))),
    }
}

/// The Operation whose output View is the run's after-Tree: its end or run
/// closed Operation, or the run's last Operation when it has neither
/// (Requirement 14.3).
pub fn run_end<'a>(idx: &'a OpIndex, start: &'a IndexedOp) -> &'a IndexedOp {
    if let Some(end) = idx.ops().iter().find(|op| {
        op.position > start.position
            && ((op.op_type == pqvcs_kernel::record::op_type::RUN_END && op.run == start.run)
                || (op.op_type == pqvcs_kernel::record::op_type::RUN_CLOSED
                    && op.second_input.as_ref() == Some(&start.op_id)))
    }) {
        return end;
    }
    idx.ops()
        .iter()
        .rev()
        .find(|op| op.run == start.run)
        .unwrap_or(start)
}

#[cfg(any(test, debug_assertions))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    missing_docs,
    missing_debug_implementations
)]
pub mod test_support {
    //! A repository with stored Revisions, for unit tests across `pqvcs-cli*`.

    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::{Change, ChangeId, Tree};

    use super::*;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// A temporary directory, removed on drop (no `tempfile` crate is pinned).
    pub struct TestDir(pub PathBuf);

    impl TestDir {
        #[allow(clippy::new_without_default)]
        pub fn new() -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = crate::test_tmp::temp_root().join(format!(
                "ord-ops-test-{}-{n}-{}",
                std::process::id(),
                hex::encode(ChangeId::random().unwrap().0)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Default for TestDir {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub struct Fixture {
        pub _dir: TestDir,
        pub repo: Repo,
        pub idx: OpIndex,
        pub device: Signer,
    }

    pub fn fixture() -> Fixture {
        let dir = TestDir::new();
        let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        let device = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
        Fixture {
            _dir: dir,
            repo,
            idx,
            device,
        }
    }

    /// Stores a Revision of `id` with `parent` and an empty Tree.
    pub fn revision(
        repo: &Repo,
        id: ChangeId,
        parent: Option<&ObjectId>,
        description: &[u8],
    ) -> ObjectId {
        let store = repo.store();
        let tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
        let change = Change {
            id,
            parents: parent.into_iter().cloned().collect(),
            predecessors: vec![],
            tree,
            description: description.to_vec(),
            time: 0,
        };
        store.put(&change.encode().unwrap()).unwrap()
    }

    /// A View with the Working_Copy_Change at `wc` and `main` at `main`.
    pub fn view(wc: &ObjectId, main: Option<&ObjectId>) -> View {
        let branches = main.map(|m| (b"main".to_vec(), m.clone())).into_iter();
        View::new(wc.clone(), branches.collect()).unwrap()
    }

    /// Records init with one Revision, as `ord init` would. Returns it.
    pub fn init(f: &mut Fixture) -> ObjectId {
        let rev = revision(&f.repo, ChangeId::random().unwrap(), None, b"");
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::INIT,
            &view(&rev, None),
            std::slice::from_ref(&rev),
            None,
        )
        .unwrap();
        rev
    }

    /// Records a snapshot that gives a new Revision of `change`. Returns (Op_ID, Revision).
    pub fn snapshot(f: &mut Fixture, change: ChangeId, tag: &[u8]) -> (ObjectId, ObjectId) {
        let rev = revision(&f.repo, change, None, tag);
        let op = record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view(&rev, None),
            std::slice::from_ref(&rev),
            None,
        )
        .unwrap();
        (op, rev)
    }

    /// Records an undo naming `target`, with the View before `target`.
    pub fn undo(f: &mut Fixture, target: &ObjectId) -> ObjectId {
        let before = f.idx.by_id(target).unwrap().input_view.clone().unwrap();
        let bytes = f.repo.store().get(&before).unwrap();
        let v = View::decode(&bytes).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::UNDO,
            &v,
            &[],
            Some(target),
        )
        .unwrap()
    }
}
