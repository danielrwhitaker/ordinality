//! Lean undo/preflight helpers shared across CLI command crates.

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::save_helpers::id_prefix;
use super::RunContext;
use crate::error::CliError;
use crate::ops::{IndexedOp, OpIndex};
use crate::repo::Repo;
use crate::wc::checkout;

/// Stable schema tag for `ord undo --json` payloads.
pub const UNDO_JSON_SCHEMA: &str = "pqvcs/undo/v1";
/// Stable schema tag for `ord redo --json` payloads.
pub const REDO_JSON_SCHEMA: &str = "pqvcs/redo/v1";

/// Resolves the `(op_id_prefix, op_type_name)` label for a redo target by
/// following `target.second_input` to the original undone operation when it
/// exists and is not itself an `op_type::UNDO`. Falls back to `target`
/// otherwise.
pub fn redo_target_label(idx: &OpIndex, target: &IndexedOp) -> (String, String) {
    redo_target_label_with(|id| idx.by_id(id), target)
}

fn redo_target_label_with<'a>(
    lookup: impl Fn(&ObjectId) -> Option<&'a IndexedOp>,
    target: &IndexedOp,
) -> (String, String) {
    if let Some(original) = target
        .second_input
        .as_ref()
        .and_then(lookup)
        .filter(|op| op.op_type != op_type::UNDO)
    {
        return (
            id_prefix(&original.op_id),
            super::log_helpers::type_name(original.op_type),
        );
    }
    (
        id_prefix(&target.op_id),
        super::log_helpers::type_name(target.op_type),
    )
}

/// Refuses to mutate a colocated repository while a Git operation is in
/// progress unless `force` is set.
pub fn refuse_git_in_progress(repo: &Repo, force: bool) -> Result<(), CliError> {
    pqvcs_cli_bridge_api::refuse_git_in_progress(repo, force)
}

/// Emits read-only warnings on stderr when real `commands::prepare` would
/// recover an interrupted checkout/export or import colocated Git ref drift
/// before snapshotting.
pub fn warn_dry_run_preflight(
    repo: &Repo,
    idx: &OpIndex,
    command: &str,
    ctx: &RunContext,
) -> Result<(), CliError> {
    if checkout::marker_path(repo).exists() {
        ctx.write_warning(&format!(
            "an interrupted checkout is pending; real '{command}' will recover it before snapshotting"
        ));
    }
    if pqvcs_cli_bridge_api::is_colocated(repo, None) {
        if pqvcs_cli_bridge_api::has_pending_export(repo) {
            ctx.write_warning(&format!(
                "an interrupted Git export is pending; real '{command}' will recover it before snapshotting"
            ));
        }
        if pqvcs_cli_bridge_api::has_pending_import(repo, idx)? {
            ctx.write_warning(&format!(
                "colocated Git refs have changed since the last sync; real '{command}' will import them before snapshotting"
            ));
        }
    }
    Ok(())
}

/// Returns the tree object ID of the active workspace's working-copy change
/// referenced by `view`.
pub fn working_copy_tree(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
) -> Result<ObjectId, CliError> {
    let wc = repo.workspace_working_copy(view)?;
    let bytes = store.get(wc)?;
    let change = Change::decode(&bytes).map_err(KernelError::from)?;
    Ok(change.tree)
}
