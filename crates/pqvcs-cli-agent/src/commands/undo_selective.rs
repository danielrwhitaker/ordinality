//! `ord undo --op <PREFIX> --selective [--dry-run] [--yes] [--force]`:
//! selectively reverts a single operation's tree delta via 3-way merge while
//! preserving newer operations and recording overlapping edits as conflicts.

use std::collections::BTreeSet;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::integrate::after_snapshot;
use super::save::{id_prefix, write_stdout};
use super::undo_engine::{
    build_target, confirm, plan_changed_paths, render_done_with_header, render_plan_json,
    render_preview, view_root_tree, Action, Plan, PlanDiffCache, PlanJson,
};
use crate::commands::dry_run::run_dry_run;
use crate::commands::save::print_snapshot_warnings;
use crate::commands::undo::UndoArgs;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::{load_change_from_store, load_view};
use crate::keys::LazySigner;
use crate::op_resolve::resolve_op;
use crate::ops::{record, IndexedOp, OpIndex};
use crate::repo::LockMode;
use crate::wc::checkout;
use crate::wc::tree::TreeCache;

struct PreparedSelective {
    target: IndexedOp,
    op_hex: String,
    plans: Vec<Plan>,
    current_view: View,
    current_change: Change,
}

/// Selectively reverts a single operation's file changes via 3-way merge,
/// preserving newer operations and recording overlapping edits as conflicts.
pub fn undo_selective(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return undo_selective_dry_run(args, ctx);
    }
    if ctx.is_json() && !args.yes {
        return Err(CliError::NeedsYes);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    super::bisect::refuse_bisect_in_progress(&repo)?;
    crate::commands::undo::refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, _) =
        crate::commands::prepare(&repo, &mut idx, &signer, signer.verified_key_store(), &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let prepared = prepare_selective(repo.store(), &idx, args, None)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    if prepared.plans.is_empty() {
        if ctx.is_json() {
            let out = render_plan_json(&PlanJson {
                mode: "selective",
                dry_run: false,
                op: None,
                run_id: None,
                target_op_id: Some(&prepared.target.op_id),
                target_revision_id: None,
                plans: &prepared.plans,
                target: None,
                checkout_report: None,
            });
            return write_stdout(ctx, &out).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
        }
        let text = format!("nothing to undo for operation {}\n", prepared.op_hex);
        return write_stdout(ctx, &text).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
    }
    let style = ctx.presentation().style();
    if !ctx.is_json() {
        let preview = render_preview(&prepared.plans, style);
        if let Err(e) = write_stdout(ctx, &preview) {
            return Err(after_snapshot(snapshot_op.as_ref(), e));
        }
    }
    if let Some(plan) = prepared
        .plans
        .iter()
        .find(|plan| plan.action == Action::Refuse)
    {
        return Err(after_snapshot(
            snapshot_op.as_ref(),
            CliError::UndoRunExistingConflict {
                path: escape(&plan.path),
            },
        ));
    }
    let mut diff_cache = PlanDiffCache::new(repo.store(), &prepared.plans);
    let confirmed = confirm(ctx, args.yes, &mut diff_cache, style)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    if !confirmed {
        return Ok(());
    }

    let target = build_target(
        &repo,
        &prepared.current_view,
        &prepared.current_change,
        &prepared.plans,
        |path| CliError::UndoRunExistingConflict { path },
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    checkout::begin(&repo, &prepared.current_change.tree, &target.tree)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::UNDO_SELECTIVE,
        &target.view,
        std::slice::from_ref(&target.revision),
        Some(&prepared.target.op_id),
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let checkout_report = checkout::checkout(
        &repo,
        &mut idx,
        &signer,
        &prepared.current_change.tree,
        &target.tree,
    )
    .map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })?;

    if ctx.is_json() {
        let out = render_plan_json(&PlanJson {
            mode: "selective",
            dry_run: false,
            op: Some(&op),
            run_id: None,
            target_op_id: Some(&prepared.target.op_id),
            target_revision_id: None,
            plans: &prepared.plans,
            target: Some(&target),
            checkout_report: Some(&checkout_report),
        });
        return super::finish(&repo, &mut idx, &signer)
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    let text = render_done_with_header(
        &format!("selectively undid operation {}\n", prepared.op_hex),
        &prepared.plans,
        &target,
        &checkout_report,
        style,
    );
    write_stdout(ctx, &text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord undo --op <prefix> --selective --dry-run`.
fn undo_selective_dry_run(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord undo", |state| {
        let prepared =
            prepare_selective(state.overlay, state.idx, args, state.simulated_view.clone())?;
        let style = ctx.presentation().style();
        if let Some(plan) = prepared
            .plans
            .iter()
            .find(|plan| plan.action == Action::Refuse)
        {
            if !ctx.is_json() {
                let preview = render_preview(&prepared.plans, style);
                write_stdout(ctx, &preview)?;
            }
            return Err(CliError::UndoRunExistingConflict {
                path: escape(&plan.path),
            });
        }
        if ctx.is_json() {
            let out = render_plan_json(&PlanJson {
                mode: "selective",
                dry_run: true,
                op: None,
                run_id: None,
                target_op_id: Some(&prepared.target.op_id),
                target_revision_id: None,
                plans: &prepared.plans,
                target: None,
                checkout_report: None,
            });
            return write_stdout(ctx, &out);
        }
        if prepared.plans.is_empty() {
            let text = format!("nothing to undo for operation {}\n", prepared.op_hex);
            return write_stdout(ctx, &text);
        }
        let preview = render_preview(&prepared.plans, style);
        write_stdout(ctx, &preview)?;
        Ok(())
    })
}

/// Resolves a single operation, computes its before and after Trees, and plans
/// every path change for selective single-operation undo. Read-only.
fn prepare_selective(
    store: &dyn ObjectStore,
    idx: &OpIndex,
    args: &UndoArgs,
    simulated_view: Option<View>,
) -> Result<PreparedSelective, CliError> {
    let prefix = args
        .op
        .as_deref()
        .ok_or(CliError::Kernel(KernelError::InvalidParams(
            "undo --selective needs an operation prefix",
        )))?;
    let target = resolve_op(idx, prefix)?;
    let (before_tree, after_tree) = if target.op_type == op_type::SAVE {
        let saved_id = target.created.first().ok_or(CliError::NothingToUndo)?;
        let saved = load_change_from_store(store, saved_id)?;
        let before = match saved.parents.first() {
            Some(parent_id) => load_change_from_store(store, parent_id)?.tree,
            None => ObjectId::of_encoded(saved_id.alg(), &Tree::empty().encode()?),
        };
        (before, saved.tree)
    } else {
        let before_view = target.input_view.as_ref().ok_or(CliError::NothingToUndo)?;
        (
            view_root_tree(store, before_view)?,
            view_root_tree(store, &target.output_view)?,
        )
    };
    let mut tree_cache = TreeCache::new(store);
    let mut changed_set = BTreeSet::new();
    tree_cache.diff_paths_into(&before_tree, &after_tree, &mut changed_set)?;
    let changed: Vec<Vec<u8>> = changed_set.into_iter().collect();

    let current_view = match simulated_view {
        Some(view) => view,
        None => {
            let current_view_id = idx.current_view().ok_or(CliError::NothingToUndo)?;
            load_view(store, current_view_id)?
        }
    };
    let current_change = load_change_from_store(store, &current_view.working_copy)?;
    let plans = plan_changed_paths(
        store,
        &mut tree_cache,
        &changed,
        &before_tree,
        &after_tree,
        &current_change.tree,
    )?;
    let op_hex = id_prefix(&target.op_id);
    Ok(PreparedSelective {
        target,
        op_hex,
        plans,
        current_view,
        current_change,
    })
}
