//! `ord duplicate <REV>... [-d DEST...]` — replays selected revisions with
//! newly generated `ChangeId` values while leaving source revisions intact.

use std::collections::{HashMap, HashSet};

use clap::{ArgAction, Args};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::dry_run::{compute_wc_diff, render_wc_diff, run_dry_run, write_wc_diff_fields};
use super::integrate::{
    after_snapshot, dedup_preserving_order, ensure_no_existing_conflicts, format_conflict_summary,
    format_dry_run_conflicts, load_change, load_current_view, parents_tree, resolve_revisions,
    rev_prefix, topo_sort,
};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::error::CliError;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

/// Stable schema tag for `ord duplicate --json` payloads.
pub(crate) const DUPLICATE_JSON_SCHEMA: &str = "pqvcs/duplicate/v1";

/// Arguments of `ord duplicate`.
#[derive(Debug, Args)]
pub struct DuplicateArgs {
    /// Revision(s) to duplicate.
    #[arg(value_name = "REV", required = true, num_args = 1..)]
    pub revisions: Vec<String>,
    /// Optional destination revision(s) to replay the duplicated revisions onto.
    #[arg(
        short = 'd',
        long = "destination",
        value_name = "DEST",
        num_args = 1..,
        action = ArgAction::Append
    )]
    pub destination: Vec<String>,
    /// Allow duplicate during an active Git operation (overrides the Git-operation guard).
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Show what duplicate would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

struct DuplicatePlan {
    old_wc_tree: ObjectId,
    new_wc_tree: ObjectId,
    next_view: View,
    created: Vec<ObjectId>,
    summary_lines: Vec<String>,
    conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
}

/// Duplicates selected revisions with fresh `ChangeId` values, optionally
/// replaying them onto `-d <dest>`, while leaving source revisions untouched.
pub fn duplicate(args: &DuplicateArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return duplicate_dry_run(args, ctx);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let plan = (|| -> Result<DuplicatePlan, CliError> {
        let view = load_current_view(repo.store(), &idx)?;
        repo.with_store_batch(|batch| compute_duplicate(&repo, batch, &idx, &view, args, false))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let needs_checkout = plan.old_wc_tree != plan.new_wc_tree;
    if needs_checkout {
        checkout::begin(&repo, &plan.old_wc_tree, &plan.new_wc_tree)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    }

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::DUPLICATE,
        &plan.next_view,
        &plan.created,
        None,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    if needs_checkout {
        let (_, wc_state) = checkout::checkout_with_state(
            &repo,
            &mut idx,
            &signer,
            &plan.old_wc_tree,
            &plan.new_wc_tree,
            bridge.take_wc_state(),
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;
        bridge.set_wc_state(wc_state);
    }

    if ctx.is_json() {
        let out = json::success_stream("duplicate", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", DUPLICATE_JSON_SCHEMA);
                obj.field_bool("dry_run", false);
                obj.field_str("op_id", &op.render());
                obj.field_str("working_copy", &plan.next_view.working_copy.render());
                obj.field_array("created_revisions", |arr| {
                    for rev in &plan.created {
                        arr.str(&rev.render());
                    }
                });
                obj.field_array("summary", |arr| {
                    for line in &plan.summary_lines {
                        arr.str(line);
                    }
                });
                obj.field_array("conflicts", |arr| {
                    for (rev, paths) in &plan.conflicted_revs {
                        arr.object(|c| {
                            c.field_str("revision", &rev.render());
                            c.field_bool("is_working_copy", *rev == plan.next_view.working_copy);
                            c.field_array("paths", |p_arr| {
                                for p in paths {
                                    p_arr.str(&String::from_utf8_lossy(p));
                                }
                            });
                        });
                    }
                });
            });
        });
        return super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    let mut out = String::new();
    for line in &plan.summary_lines {
        out.push_str(line);
        out.push('\n');
    }
    if !plan.conflicted_revs.is_empty() {
        out.push_str(&format_conflict_summary(
            &plan.conflicted_revs,
            &plan.next_view.working_copy,
        ));
    }

    write_stdout(ctx, &out)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord duplicate --dry-run`. Opens under the shared lock
/// and never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the
/// working copy.
fn duplicate_dry_run(args: &DuplicateArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord duplicate", |state| {
        let view = state.effective_view()?;
        let plan = compute_duplicate(state.repo, state.overlay, state.idx, &view, args, true)?;

        if ctx.is_json() {
            let wc_diff = compute_wc_diff(state.overlay, &plan.old_wc_tree, &plan.new_wc_tree)?;
            let out = json::success_stream("duplicate", 384, |w| {
                w.object(|obj| {
                    obj.field_str("schema", DUPLICATE_JSON_SCHEMA);
                    obj.field_bool("dry_run", true);
                    obj.field_array("summary", |arr| {
                        for line in &plan.summary_lines {
                            arr.str(line);
                        }
                    });
                    obj.field_array("conflicts", |arr| {
                        for (rev, paths) in &plan.conflicted_revs {
                            arr.object(|c| {
                                c.field_str("revision", &rev.render());
                                c.field_array("paths", |p_arr| {
                                    for p in paths {
                                        p_arr.str(&String::from_utf8_lossy(p));
                                    }
                                });
                            });
                        }
                    });
                    write_wc_diff_fields(obj, &wc_diff);
                });
            });
            return write_stdout(ctx, &out);
        }

        let mut out = String::new();
        for line in &plan.summary_lines {
            out.push_str(line);
            out.push('\n');
        }
        out.push_str(&format_dry_run_conflicts(&plan.conflicted_revs));
        out.push_str(&render_wc_diff(
            state.overlay,
            &plan.old_wc_tree,
            &plan.new_wc_tree,
            ctx.presentation().style(),
        )?);
        write_stdout(ctx, &out)
    })
}

fn compute_duplicate(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &DuplicateArgs,
    dry_run: bool,
) -> Result<DuplicatePlan, CliError> {
    let hash_alg = repo.config().hash;
    let old_wc_change = load_change(store, &view.working_copy)?;
    let targets =
        dedup_preserving_order(resolve_revisions(repo, store, idx, view, &args.revisions)?);
    if targets.is_empty() {
        return Err(CliError::Integrate(
            "duplicate requires at least one revision".to_owned(),
        ));
    }

    let mut cache = TreeCache::new(store);
    let mut clean_trees: HashSet<ObjectId> = HashSet::new();

    let destinations = if args.destination.is_empty() {
        None
    } else {
        let dests = dedup_preserving_order(resolve_revisions(
            repo,
            store,
            idx,
            view,
            &args.destination,
        )?);
        if dests.is_empty() {
            return Err(CliError::Integrate(
                "destination matched no revisions".to_owned(),
            ));
        }
        for dest_id in &dests {
            let dest_change = load_change(store, dest_id)?;
            ensure_no_existing_conflicts(
                &mut cache,
                &mut clean_trees,
                dest_id,
                &dest_change,
                &view.working_copy,
                "duplicate onto",
            )?;
        }
        Some(dests)
    };

    let target_set: HashSet<ObjectId> = targets.iter().cloned().collect();
    let order = topo_sort(store, &target_set)?;

    for rev_id in &order {
        let change = load_change(store, rev_id)?;
        ensure_no_existing_conflicts(
            &mut cache,
            &mut clean_trees,
            rev_id,
            &change,
            &view.working_copy,
            "duplicate",
        )?;
    }

    let now = SystemClock.now();
    let mut duplicated: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut summary_lines: Vec<String> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();
    let mut last_tree = old_wc_change.tree.clone();
    let verb = if dry_run {
        "would duplicate"
    } else {
        "duplicated"
    };

    for rev_id in &order {
        let old_change = load_change(store, rev_id)?;
        let is_root = !old_change.parents.iter().any(|p| target_set.contains(p));
        let new_parents = if is_root {
            match &destinations {
                Some(dests) => dests.clone(),
                None => old_change.parents.clone(),
            }
        } else {
            dedup_preserving_order(
                old_change
                    .parents
                    .iter()
                    .map(|p| duplicated.get(p).cloned().unwrap_or_else(|| p.clone()))
                    .collect(),
            )
        };

        let old_parent_tree = parents_tree(
            &mut cache,
            hash_alg,
            &old_change.parents,
            ConflictOrigin::Rebase,
        )?
        .tree;
        let new_parent_res =
            parents_tree(&mut cache, hash_alg, &new_parents, ConflictOrigin::Rebase)?;
        let (new_tree, conflicts) = if old_parent_tree == new_parent_res.tree {
            (old_change.tree.clone(), new_parent_res.conflicts)
        } else {
            let merged = tree_merge::merge_trees_with_cache(
                &mut cache,
                hash_alg,
                &old_parent_tree,
                &new_parent_res.tree,
                &old_change.tree,
                ConflictOrigin::Rebase,
            )?;
            (merged.tree, merged.conflicts)
        };

        let new_change_id = ChangeId::random()?;
        let new_change = Change {
            id: new_change_id,
            parents: new_parents,
            predecessors: Vec::new(),
            tree: new_tree.clone(),
            description: old_change.description.clone(),
            time: now,
        };
        let new_id = store.put(&new_change.encode()?)?;
        summary_lines.push(format!(
            "{verb} {} as {} ({})",
            rev_prefix(rev_id),
            new_change_id.render(),
            rev_prefix(&new_id)
        ));
        duplicated.insert(rev_id.clone(), new_id.clone());
        created.push(new_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id, conflicts));
        }
        last_tree = new_tree;
    }

    let Some(last_created) = created.last().cloned() else {
        return Err(CliError::Integrate("nothing duplicated".to_owned()));
    };

    // Leave all existing branches untouched; point working_copy at the last
    // duplicated revision so conflicts appear in `ord resolve --list` and
    // `ord undo` restores the prior working copy and View in one step.
    let next_view = view.with_workspace_revision(repo.workspace_name().as_bytes(), last_created)?;

    Ok(DuplicatePlan {
        old_wc_tree: old_wc_change.tree,
        new_wc_tree: last_tree,
        next_view,
        created,
        summary_lines,
        conflicted_revs,
    })
}
