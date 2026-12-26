//! `ord undo --run PREFIX [--yes]` (Requirement 14).
//!
//! The command previews the file-level effect of reversing one Agent_Run,
//! applies it only after the required confirmation, and records it as a
//! forward undo-by-agent-run Operation. Device-signed Operations interleaved
//! in the run stay untouched, except the Device-signed run closed Operation,
//! which the requirement counts as part of the run.

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::diff::PatchRenderMode;
use super::integrate::after_snapshot;
use super::save::{id_prefix, write_stdout};
use super::undo_engine::{
    build_target, confirm, plan_changed_paths, render_done_with_header, render_plan_json,
    render_preview, render_preview_diffs, view_root_tree, Action, Plan, PlanDiffCache, PlanJson,
    Target,
};
use crate::commands::agent::{
    changed_by_run_with_cache, filter_changed_paths, resolve_run, run_end,
};
use crate::commands::dry_run::run_dry_run;
use crate::commands::save::{paths_for_repo, print_snapshot_warnings};
use crate::commands::undo::UndoArgs;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::{corrupt, load_change_from_store, load_view};
use crate::ops::{record, IndexedOp, OpIndex};
use crate::repo::LockMode;
use crate::term::Style;
use crate::wc::checkout;
use crate::wc::tree::TreeCache;

/// Everything computed before confirmation. Nothing in it owns a repository
/// lock or borrows the operation index.
#[derive(Debug)]
struct Prepared {
    start: IndexedOp,
    run_hex: String,
    plans: Vec<Plan>,
    current_view: View,
    current_change: Change,
}

/// Reverts one agent run's file changes, keeping later work.
pub fn undo_run(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    if args.dry_run {
        return undo_run_dry_run(args, ctx);
    }
    if ctx.is_json() && !args.yes {
        return Err(CliError::NeedsYes);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    super::bisect::refuse_bisect_in_progress(&repo)?;
    crate::commands::undo::refuse_git_in_progress(&repo, args.force)?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let exclude = paths_for_repo(&repo, ctx.work_dir(), &args.exclude)?;
    let case_insensitive = repo.config().case_insensitive;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;

    // Requirement 8.1 comes first even though the undo-by-run design lists
    // run lookup first: recovery, dead-run closure and the automatic Snapshot
    // are every writing command's first repository changes.
    let (report, mut bridge) =
        crate::commands::prepare(&repo, &mut idx, &signer, signer.verified_key_store(), &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let prepared = prepare(
        repo.store(),
        &idx,
        args,
        None,
        &include,
        &exclude,
        case_insensitive,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    if prepared.plans.is_empty() {
        if ctx.is_json() {
            let out = render_plan_json(&PlanJson {
                mode: "run",
                dry_run: false,
                op: None,
                run_id: Some(&prepared.run_hex),
                target_op_id: Some(&prepared.start.op_id),
                target_revision_id: None,
                plans: &prepared.plans,
                target: None,
                checkout_report: None,
            });
            return write_stdout(ctx, &out).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
        }
        let text = format!("nothing to undo for run {}\n", prepared.run_hex);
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
    if !ctx.is_json() && (args.stat || args.patch) {
        let extra = render_preview_diffs(
            &mut diff_cache,
            args.stat,
            args.patch,
            style,
            PatchRenderMode::from_context(ctx),
        )
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        if let Err(e) = write_stdout(ctx, &extra) {
            return Err(after_snapshot(snapshot_op.as_ref(), e));
        }
    }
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
        op_type::UNDO_RUN,
        &target.view,
        std::slice::from_ref(&target.revision),
        Some(&prepared.start.op_id),
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let (checkout_report, wc_state) = checkout::checkout_with_state(
        &repo,
        &mut idx,
        &signer,
        &prepared.current_change.tree,
        &target.tree,
        bridge.take_wc_state(),
    )
    .map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })?;
    bridge.set_wc_state(wc_state);

    if ctx.is_json() {
        let out = render_plan_json(&PlanJson {
            mode: "run",
            dry_run: false,
            op: Some(&op),
            run_id: Some(&prepared.run_hex),
            target_op_id: Some(&prepared.start.op_id),
            target_revision_id: None,
            plans: &prepared.plans,
            target: Some(&target),
            checkout_report: Some(&checkout_report),
        });
        return super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    let text = render_done(&prepared, &target, &checkout_report, style);
    write_stdout(ctx, &text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord undo --run <prefix> --dry-run`. Opens under the
/// shared lock and never calls `commands::prepare`, `confirm`, or mutates
/// `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the working copy.
fn undo_run_dry_run(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord undo", |state| {
        let include = paths_for_repo(state.repo, ctx.work_dir(), &args.paths)?;
        let exclude = paths_for_repo(state.repo, ctx.work_dir(), &args.exclude)?;
        let case_insensitive = state.repo.config().case_insensitive;
        let prepared = prepare(
            state.overlay,
            state.idx,
            args,
            state.simulated_view.clone(),
            &include,
            &exclude,
            case_insensitive,
        )?;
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
                mode: "run",
                dry_run: true,
                op: None,
                run_id: Some(&prepared.run_hex),
                target_op_id: Some(&prepared.start.op_id),
                target_revision_id: None,
                plans: &prepared.plans,
                target: None,
                checkout_report: None,
            });
            return write_stdout(ctx, &out);
        }
        if prepared.plans.is_empty() {
            let text = format!("nothing to undo for run {}\n", prepared.run_hex);
            return write_stdout(ctx, &text);
        }
        let preview = render_preview(&prepared.plans, style);
        write_stdout(ctx, &preview)?;
        if args.stat || args.patch {
            let mut diff_cache = PlanDiffCache::new(state.overlay, &prepared.plans);
            let extra = render_preview_diffs(
                &mut diff_cache,
                args.stat,
                args.patch,
                style,
                PatchRenderMode::from_context(ctx),
            )?;
            write_stdout(ctx, &extra)?;
        }
        Ok(())
    })
}

/// Resolves the run, computes its before and after Trees, and plans every
/// path change. This function reads objects only; nothing is written.
fn prepare(
    store: &dyn ObjectStore,
    idx: &OpIndex,
    args: &UndoArgs,
    simulated_view: Option<View>,
    include: &[Vec<u8>],
    exclude: &[Vec<u8>],
    case_insensitive: bool,
) -> Result<Prepared, CliError> {
    let prefix = args
        .run
        .as_deref()
        .ok_or(CliError::Kernel(KernelError::InvalidParams(
            "undo --run needs a run prefix",
        )))?;
    let start = resolve_run(idx, prefix)?.clone();
    let end = run_end(idx, &start).clone();
    let mut tree_cache = TreeCache::new(store);
    let changed = changed_by_run_with_cache(store, idx, &start, &end, &mut tree_cache)?;
    let changed = filter_changed_paths(&changed, include, exclude, case_insensitive, prefix)?;

    let before_view = start
        .input_view
        .as_ref()
        .ok_or_else(|| corrupt(start.position))?;
    let before_tree = view_root_tree(store, before_view)?;
    let after_tree = view_root_tree(store, &end.output_view)?;
    let current_view = match simulated_view {
        Some(view) => view,
        None => {
            let current_view_id =
                idx.current_view()
                    .ok_or(CliError::Kernel(KernelError::InvalidParams(
                        "undo --run needs the init operation first",
                    )))?;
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
    let run_hex = start
        .run
        .as_deref()
        .map(hex::encode)
        .unwrap_or_else(|| prefix.to_owned());
    Ok(Prepared {
        start,
        run_hex,
        plans,
        current_view,
        current_change,
    })
}

/// What happened, including Checkout's recovery and follow-up information.
fn render_done(
    prepared: &Prepared,
    target: &Target,
    report: &checkout::CheckoutReport,
    style: Style,
) -> String {
    render_done_with_header(
        &format!("undid agent run {}\n", prepared.run_hex),
        &prepared.plans,
        target,
        report,
        style,
    )
}

#[cfg(test)]
mod tests;
