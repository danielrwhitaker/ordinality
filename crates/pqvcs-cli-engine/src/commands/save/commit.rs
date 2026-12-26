//! Staging and recording helpers for `ord save` commits.

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::branch::{attached_sync_point_branch, branch_to_move, SyncPointBranch};
use crate::error::CliError;
use crate::ops::{record, OpIndex};
use crate::repo::Repo;

/// Result of recording a save commit shared by `ord save` and `ord proof create`.
#[derive(Debug)]
pub struct RecordedSave {
    /// The recorded `op_type::SAVE` operation ID.
    pub op: ObjectId,
    /// The logical timestamp used for the saved change.
    pub now: u64,
}

/// Stages the described save revision, next working-copy change, and updated
/// view inside a single object-store batch.
#[allow(clippy::too_many_arguments)]
pub fn stage_save_objects_in_batch(
    repo: &Repo,
    idx: &OpIndex,
    store: &dyn ObjectStore,
    view: &View,
    base_revision: &ObjectId,
    current: &Change,
    description: &[u8],
    now: u64,
) -> Result<(ObjectId, ObjectId, View), CliError> {
    stage_save_objects_with_trees_in_batch(
        repo,
        idx,
        store,
        view,
        base_revision,
        current,
        &current.tree,
        &current.tree,
        description,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn stage_save_objects_with_trees_in_batch(
    repo: &Repo,
    idx: &OpIndex,
    store: &dyn ObjectStore,
    view: &View,
    base_revision: &ObjectId,
    current: &Change,
    saved_tree: &ObjectId,
    next_tree: &ObjectId,
    description: &[u8],
    now: u64,
) -> Result<(ObjectId, ObjectId, View), CliError> {
    let attached = attached_sync_point_branch(repo, idx)?;
    let described_change = Change {
        id: current.id,
        parents: current.parents.clone(),
        predecessors: vec![base_revision.clone()],
        tree: saved_tree.clone(),
        description: description.to_vec(),
        time: now,
    };
    let described = store.put(&described_change.encode()?)?;
    let (next, next_view) = stage_saved_revision_with_next_tree(
        store,
        repo.workspace_name().as_bytes(),
        view,
        &described,
        described_change.parents.first(),
        next_tree,
        &attached,
        now,
    )?;
    Ok((described, next, next_view))
}

/// Records the described save change, advances the resolved attached branch
/// (or `main`), flushes staged objects in a single batch, and appends
/// `op_type::SAVE`.
pub fn record_save_commit(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &crate::keys::Signer,
    view: &View,
    base_revision: &ObjectId,
    current: &Change,
    description: &[u8],
) -> Result<RecordedSave, CliError> {
    let now = SystemClock.now();
    let (described, next, next_view) = repo.with_store_batch(|batch| {
        stage_save_objects_in_batch(
            repo,
            idx,
            batch,
            view,
            base_revision,
            current,
            description,
            now,
        )
    })?;
    let op = record(
        repo,
        idx,
        signer,
        op_type::SAVE,
        &next_view,
        &[described, next],
        None,
    )?;
    Ok(RecordedSave { op, now })
}

/// Advances the resolved attached branch (or `main`) to an already-persisted
/// revision, creates the next working-copy change, and appends `op_type::SAVE`.
pub fn record_saved_revision(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &crate::keys::Signer,
    view: &View,
    saved_revision: &ObjectId,
    saved_change: &Change,
    now: u64,
) -> Result<RecordedSave, CliError> {
    let attached = attached_sync_point_branch(repo, idx)?;
    let (next, next_view) = repo.with_store_batch(|batch| {
        stage_saved_revision(
            batch,
            repo.workspace_name().as_bytes(),
            view,
            saved_revision,
            saved_change,
            &attached,
            now,
        )
    })?;
    let op = record(
        repo,
        idx,
        signer,
        op_type::SAVE,
        &next_view,
        &[saved_revision.clone(), next],
        None,
    )?;
    Ok(RecordedSave { op, now })
}

fn stage_saved_revision(
    store: &dyn ObjectStore,
    workspace_name: &[u8],
    view: &View,
    saved_revision: &ObjectId,
    saved_change: &Change,
    attached: &SyncPointBranch,
    now: u64,
) -> Result<(ObjectId, View), CliError> {
    stage_saved_revision_with_next_tree(
        store,
        workspace_name,
        view,
        saved_revision,
        saved_change.parents.first(),
        &saved_change.tree,
        attached,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn stage_saved_revision_with_next_tree(
    store: &dyn ObjectStore,
    workspace_name: &[u8],
    view: &View,
    saved_revision: &ObjectId,
    branch_base: Option<&ObjectId>,
    next_tree: &ObjectId,
    attached: &SyncPointBranch,
    now: u64,
) -> Result<(ObjectId, View), CliError> {
    let next_change = Change {
        id: ChangeId::random()?,
        parents: vec![saved_revision.clone()],
        predecessors: Vec::new(),
        tree: next_tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let next = store.put(&next_change.encode()?)?;

    let branch = branch_to_move(view, branch_base, attached);
    let mut branches = view.branches().to_vec();
    if let Some(branch) = branch {
        branches.retain(|(name, _)| name.as_slice() != branch.as_slice());
        branches.push((branch, saved_revision.clone()));
    }
    let next_view = View::new_with_workspaces(
        view.working_copy.clone(),
        branches,
        view.tags().to_vec(),
        view.workspaces().to_vec(),
    )?
    .with_workspace_revision(workspace_name, next.clone())?;
    store.put(&next_view.encode()?)?;
    Ok((next, next_view))
}
