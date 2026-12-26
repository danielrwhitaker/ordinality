//! `ord undo --revision <REV> [--parent N] [--yes] [--dry-run] [--force] [--exclude PATH]... [PATH]...`
//! (M9 Requirement R18 / SCRUM-352).
//!
//! Selectively reverses a single historical revision's file changes via 3-way
//! merge while preserving later independent edits and turning unresolvable
//! overlap into first-class `pqvcs/conflict/v1` objects. Records the applied
//! working-copy update as a forward signed operation using the existing frozen
//! `op_type::RESTORE` (code 5) op code.

use std::collections::BTreeSet;
use std::rc::Rc;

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
    build_target, confirm, filter_changed_paths_with, plan_changed_paths, render_done_with_header,
    render_plan_json, render_preview, Action, Plan, PlanDiffCache, PlanJson,
};
use crate::commands::dry_run::run_dry_run;
use crate::commands::save::{paths_for_repo, print_snapshot_warnings};
use crate::commands::undo::UndoArgs;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::{load_change_from_store, load_view};
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::wc::tree::TreeCache;

/// Everything computed before confirmation for `ord undo --revision`.
#[derive(Debug)]
struct PreparedRevision {
    target_rev_id: ObjectId,
    rev_hex: String,
    plans: Vec<Plan>,
    current_view: View,
    current_change: Change,
}

/// Reverts a single revision's file changes via 3-way merge, keeping later edits.
pub fn undo_revision(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return undo_revision_dry_run(args, ctx);
    }
    if ctx.is_json() && !args.yes {
        return Err(CliError::NeedsYes);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    crate::commands::undo::refuse_git_in_progress(&repo, args.force)?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let exclude = paths_for_repo(&repo, ctx.work_dir(), &args.exclude)?;
    let case_insensitive = repo.config().case_insensitive;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;

    let (report, mut bridge) =
        crate::commands::prepare(&repo, &mut idx, &signer, signer.verified_key_store(), &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let prepared = prepare_revision(
        &repo,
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
                mode: "revision",
                dry_run: false,
                op: None,
                run_id: None,
                target_op_id: None,
                target_revision_id: Some(&prepared.target_rev_id),
                plans: &prepared.plans,
                target: None,
                checkout_report: None,
            });
            return write_stdout(ctx, &out).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
        }
        let text = format!("nothing to undo for revision {}\n", prepared.rev_hex);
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
            CliError::UndoRevisionExistingConflict {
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
        |path| CliError::UndoRevisionExistingConflict { path },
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
        op_type::RESTORE,
        &target.view,
        std::slice::from_ref(&target.revision),
        None,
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
            mode: "revision",
            dry_run: false,
            op: Some(&op),
            run_id: None,
            target_op_id: None,
            target_revision_id: Some(&prepared.target_rev_id),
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

    let text = render_done_with_header(
        &format!("undid revision {}\n", prepared.rev_hex),
        &prepared.plans,
        &target,
        &checkout_report,
        style,
    );
    write_stdout(ctx, &text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord undo --revision <REV> --dry-run`. Opens under the
/// shared lock and never calls `commands::prepare`, `confirm`, or mutates
/// `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the working copy.
fn undo_revision_dry_run(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord undo", |state| {
        let include = paths_for_repo(state.repo, ctx.work_dir(), &args.paths)?;
        let exclude = paths_for_repo(state.repo, ctx.work_dir(), &args.exclude)?;
        let case_insensitive = state.repo.config().case_insensitive;
        let prepared = prepare_revision(
            state.repo,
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
            return Err(CliError::UndoRevisionExistingConflict {
                path: escape(&plan.path),
            });
        }
        if ctx.is_json() {
            let out = render_plan_json(&PlanJson {
                mode: "revision",
                dry_run: true,
                op: None,
                run_id: None,
                target_op_id: None,
                target_revision_id: Some(&prepared.target_rev_id),
                plans: &prepared.plans,
                target: None,
                checkout_report: None,
            });
            return write_stdout(ctx, &out);
        }
        if prepared.plans.is_empty() {
            let text = format!("nothing to undo for revision {}\n", prepared.rev_hex);
            return write_stdout(ctx, &text);
        }
        let preview = render_preview(&prepared.plans, style);
        write_stdout(ctx, &preview)?;
        Ok(())
    })
}

/// Resolves the target revision, selects its parent `before` tree, filters
/// changed paths, and plans every path change. Reads objects only; writes nothing.
#[allow(clippy::too_many_arguments)]
fn prepare_revision(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    args: &UndoArgs,
    simulated_view: Option<View>,
    include: &[Vec<u8>],
    exclude: &[Vec<u8>],
    case_insensitive: bool,
) -> Result<PreparedRevision, CliError> {
    let rev_expr = args
        .revision
        .as_deref()
        .ok_or(CliError::Kernel(KernelError::InvalidParams(
            "undo --revision needs a revision expression",
        )))?;
    let current_view = match simulated_view {
        Some(view) => view,
        None => {
            let current_view_id =
                idx.current_view()
                    .ok_or(CliError::Kernel(KernelError::InvalidParams(
                        "undo --revision needs the init operation first",
                    )))?;
            load_view(store, current_view_id)?
        }
    };
    let target_rev_id = revset::resolve_with(repo, store, idx, Some(&current_view), rev_expr)?;
    let rev_hex = id_prefix(&target_rev_id);
    let target_change = load_change_from_store(store, &target_rev_id)?;
    let after_tree = target_change.tree.clone();

    let mut tree_cache = TreeCache::new(store);
    let before_tree = select_before_tree(
        store,
        &mut tree_cache,
        &target_rev_id,
        &rev_hex,
        &target_change,
        args.parent,
    )?;

    let mut changed_set = BTreeSet::new();
    tree_cache.diff_paths_into(&before_tree, &after_tree, &mut changed_set)?;
    let changed =
        filter_changed_paths_with(&changed_set, include, exclude, case_insensitive, |path| {
            CliError::PathNotChangedByRevision {
                path,
                revision: rev_expr.to_owned(),
            }
        })?;

    let current_change =
        load_change_from_store(store, repo.workspace_working_copy(&current_view)?)?;
    let plans = plan_changed_paths(
        store,
        &mut tree_cache,
        &changed,
        &before_tree,
        &after_tree,
        &current_change.tree,
    )?;

    Ok(PreparedRevision {
        target_rev_id,
        rev_hex,
        plans,
        current_view,
        current_change,
    })
}

/// Computes the `before` tree for `target_change`, enforcing explicit
/// `--parent <N>` selection for multi-parent merge revisions and validating
/// parent bounds.
fn select_before_tree(
    store: &dyn ObjectStore,
    tree_cache: &mut TreeCache<'_>,
    target_rev_id: &ObjectId,
    rev_hex: &str,
    target_change: &Change,
    parent: Option<usize>,
) -> Result<ObjectId, CliError> {
    let parent_count = target_change.parents.len();
    match (parent_count, parent) {
        (0, None) => {
            let empty_id = ObjectId::of_encoded(target_rev_id.alg(), &Tree::empty().encode()?);
            tree_cache.insert(empty_id.clone(), Rc::new(Tree::empty()));
            Ok(empty_id)
        }
        (0, Some(n)) => Err(CliError::UndoRevision(format!(
            "revision {rev_hex} is a root revision with no parents; --parent {n} cannot be used"
        ))),
        (1, None) | (1, Some(1)) => {
            let parent_id = target_change.parents.first().ok_or_else(|| {
                CliError::UndoRevision(format!("revision {rev_hex} has no parent"))
            })?;
            Ok(load_change_from_store(store, parent_id)?.tree)
        }
        (1, Some(n)) => Err(CliError::UndoRevision(format!(
            "--parent {n} is out of range for revision {rev_hex} (it has 1 parent; valid range: 1..=1)"
        ))),
        (count, None) => Err(CliError::UndoRevision(format!(
            "revision {rev_hex} is a merge with {count} parents; pass --parent <1..={count}> to choose which parent to reverse against"
        ))),
        (count, Some(n)) => {
            let parent_id = n
                .checked_sub(1)
                .and_then(|idx| target_change.parents.get(idx))
                .ok_or_else(|| {
                    CliError::UndoRevision(format!(
                        "--parent {n} is out of range for revision {rev_hex} (it has {count} parents; valid range: 1..={count})"
                    ))
                })?;
            Ok(load_change_from_store(store, parent_id)?.tree)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::ChangeId;
    use pqvcs_kernel::store::MemoryStore;

    #[test]
    fn select_before_tree_handles_root_single_and_merge_parents() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let empty = store.put(&Tree::empty().encode().unwrap()).unwrap();
        let make_change = |parents: Vec<ObjectId>, tree: ObjectId| {
            let change = Change {
                id: ChangeId::random().unwrap(),
                parents,
                predecessors: Vec::new(),
                tree,
                description: Vec::new(),
                time: 0,
            };
            let id = store.put(&change.encode().unwrap()).unwrap();
            (id, change)
        };
        let (p1_id, _) = make_change(Vec::new(), empty.clone());
        let (p2_id, _) = make_change(Vec::new(), empty.clone());
        let (root_id, root_change) = make_change(Vec::new(), empty.clone());
        let (single_id, single_change) = make_change(vec![p1_id.clone()], empty.clone());
        let (merge_id, merge_change) = make_change(vec![p1_id, p2_id], empty.clone());

        let mut cache = TreeCache::new(&store);
        // Root without --parent succeeds and seeds empty tree.
        assert!(
            select_before_tree(&store, &mut cache, &root_id, "root", &root_change, None).is_ok()
        );
        // Root with --parent fails.
        assert!(
            select_before_tree(&store, &mut cache, &root_id, "root", &root_change, Some(1))
                .is_err()
        );

        // Single parent with None or Some(1) succeeds; Some(0) and Some(2) fail.
        assert!(
            select_before_tree(&store, &mut cache, &single_id, "s", &single_change, None).is_ok()
        );
        assert!(
            select_before_tree(&store, &mut cache, &single_id, "s", &single_change, Some(1))
                .is_ok()
        );
        assert!(
            select_before_tree(&store, &mut cache, &single_id, "s", &single_change, Some(0))
                .is_err()
        );
        assert!(
            select_before_tree(&store, &mut cache, &single_id, "s", &single_change, Some(2))
                .is_err()
        );

        // Merge without --parent fails with actionable message mentioning --parent.
        let err = select_before_tree(&store, &mut cache, &merge_id, "m", &merge_change, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--parent"), "{err}");
        // Merge with Some(1) and Some(2) succeeds; Some(0) and Some(3) fail.
        assert!(
            select_before_tree(&store, &mut cache, &merge_id, "m", &merge_change, Some(1)).is_ok()
        );
        assert!(
            select_before_tree(&store, &mut cache, &merge_id, "m", &merge_change, Some(2)).is_ok()
        );
        assert!(
            select_before_tree(&store, &mut cache, &merge_id, "m", &merge_change, Some(0)).is_err()
        );
        assert!(
            select_before_tree(&store, &mut cache, &merge_id, "m", &merge_change, Some(3)).is_err()
        );
    }
}
