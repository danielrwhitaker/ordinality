//! `ord rebase [-r REV | -s REV | -b REV] -d DEST...` — conflict-preserving
//! revision rebasing with automatic descendant replay.

use std::collections::{HashMap, HashSet};

use clap::{ArgAction, ArgGroup, Args};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ConflictOrigin, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::dry_run::{compute_wc_diff, render_wc_diff, run_dry_run, write_wc_diff_fields};
use super::integrate::{
    after_snapshot, dedup_preserving_order, descendants_of, ensure_no_existing_conflicts,
    format_conflict_summary, format_dry_run_conflicts, load_change, load_current_view,
    parents_tree, reachable_children, resolve_revisions, resolve_single, rev_prefix, topo_sort,
};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::error::CliError;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

/// Stable schema tag for `ord rebase --json` payloads.
pub(crate) const REBASE_JSON_SCHEMA: &str = "pqvcs/rebase/v1";

/// Arguments of `ord rebase`.
#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("selection")
        .args(["revision", "source", "branch"])
))]
pub struct RebaseArgs {
    /// Rebase only this revision; its descendants are rebased onto its parents.
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Rebase this revision and all of its descendants.
    #[arg(short = 's', long = "source", value_name = "REV")]
    pub source: Option<String>,
    /// Rebase the whole branch containing this revision relative to the destination.
    #[arg(short = 'b', long = "branch", value_name = "REV")]
    pub branch: Option<String>,
    /// Destination revision(s) to rebase onto (may be repeated).
    #[arg(
        short = 'd',
        long = "destination",
        value_name = "DEST",
        required = true,
        num_args = 1..,
        action = ArgAction::Append
    )]
    pub destination: Vec<String>,
    /// Allow rebase during an active Git operation (overrides the Git-operation guard).
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Show what rebase would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

struct RebasePlan {
    old_wc_tree: ObjectId,
    new_wc_tree: ObjectId,
    next_view: View,
    created: Vec<ObjectId>,
    rebased_count: usize,
    conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
}

/// Rebases revisions onto one or more destination revisions, preserving any
/// conflicts as first-class tree entries.
pub fn rebase(args: &RebaseArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return rebase_dry_run(args, ctx);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    super::bisect::refuse_bisect_in_progress(&repo)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let Some(plan) = (|| -> Result<Option<RebasePlan>, CliError> {
        let view = load_current_view(repo.store(), &idx)?;
        repo.with_store_batch(|batch| compute_rebase(&repo, batch, &idx, &view, args))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?
    else {
        if ctx.is_json() {
            let out = json::success_stream("rebase", 192, |w| {
                w.object(|obj| {
                    obj.field_str("schema", REBASE_JSON_SCHEMA);
                    obj.field_bool("dry_run", false);
                    obj.field_bool("noop", true);
                    obj.field_null("op_id");
                    obj.field_u64("rebased_count", 0);
                    obj.field_array("created_revisions", |_| {});
                    obj.field_array("conflicts", |_| {});
                });
            });
            return write_stdout(ctx, &out).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
        }
        return write_stdout(ctx, "nothing to rebase\n")
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
    };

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
        op_type::REBASE,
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
        let out = json::success_stream("rebase", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", REBASE_JSON_SCHEMA);
                obj.field_bool("dry_run", false);
                obj.field_bool("noop", false);
                obj.field_str("op_id", &op.render());
                obj.field_u64("rebased_count", plan.rebased_count as u64);
                obj.field_str("working_copy", &plan.next_view.working_copy.render());
                obj.field_array("created_revisions", |arr| {
                    for rev in &plan.created {
                        arr.str(&rev.render());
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

    let mut out = format!(
        "rebased {} {}\n",
        plan.rebased_count,
        if plan.rebased_count == 1 {
            "revision"
        } else {
            "revisions"
        }
    );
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

/// Read-only preview of `ord rebase --dry-run`. Opens under the shared lock
/// and never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the
/// working copy.
fn rebase_dry_run(args: &RebaseArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord rebase", |state| {
        let view = state.effective_view()?;
        let Some(plan) = compute_rebase(state.repo, state.overlay, state.idx, &view, args)? else {
            if ctx.is_json() {
                let out = json::success_stream("rebase", 192, |w| {
                    w.object(|obj| {
                        obj.field_str("schema", REBASE_JSON_SCHEMA);
                        obj.field_bool("dry_run", true);
                        obj.field_bool("noop", true);
                        obj.field_u64("rebased_count", 0);
                        obj.field_array("conflicts", |_| {});
                    });
                });
                return write_stdout(ctx, &out);
            }
            return write_stdout(ctx, "nothing to rebase\n");
        };

        if ctx.is_json() {
            let wc_diff = compute_wc_diff(state.overlay, &plan.old_wc_tree, &plan.new_wc_tree)?;
            let out = json::success_stream("rebase", 384, |w| {
                w.object(|obj| {
                    obj.field_str("schema", REBASE_JSON_SCHEMA);
                    obj.field_bool("dry_run", true);
                    obj.field_bool("noop", false);
                    obj.field_u64("rebased_count", plan.rebased_count as u64);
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

        let mut out = format!(
            "would rebase {} {}\n",
            plan.rebased_count,
            if plan.rebased_count == 1 {
                "revision"
            } else {
                "revisions"
            }
        );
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

fn compute_rebase(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &RebaseArgs,
) -> Result<Option<RebasePlan>, CliError> {
    let hash_alg = repo.config().hash;
    let active_wc = repo.workspace_working_copy(view)?;
    let old_wc_change = load_change(store, active_wc)?;
    let destinations = dedup_preserving_order(resolve_revisions(
        repo,
        store,
        idx,
        view,
        &args.destination,
    )?);
    if destinations.is_empty() {
        return Err(CliError::Integrate(
            "rebase requires at least one destination revision".to_owned(),
        ));
    }
    let mut cache = TreeCache::new(store);
    let mut clean_trees: HashSet<ObjectId> = HashSet::new();

    for dest_id in &destinations {
        let dest_change = load_change(store, dest_id)?;
        ensure_no_existing_conflicts(
            &mut cache,
            &mut clean_trees,
            dest_id,
            &dest_change,
            &view.working_copy,
            "rebase onto",
        )?;
    }

    let children = reachable_children(store, view)?;
    let now = SystemClock.now();
    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();

    if let Some(rev_expr) = args.revision.as_deref() {
        let target = resolve_single(repo, store, idx, view, rev_expr)?;
        if destinations.contains(&target) {
            return Err(CliError::Integrate(format!(
                "cannot rebase revision {} onto itself",
                rev_prefix(&target)
            )));
        }
        let target_change = load_change(store, &target)?;
        ensure_no_existing_conflicts(
            &mut cache,
            &mut clean_trees,
            &target,
            &target_change,
            &view.working_copy,
            "rebase",
        )?;

        let descendants = descendants_of([target.clone()], &children);
        let desc_order = topo_sort(store, &descendants)?;
        for desc_id in &desc_order {
            let desc_change = load_change(store, desc_id)?;
            ensure_no_existing_conflicts(
                &mut cache,
                &mut clean_trees,
                desc_id,
                &desc_change,
                &view.working_copy,
                "rebase",
            )?;
        }

        // Phase 1: rebase descendants of `target` onto `target`'s original parents.
        for desc_id in desc_order {
            let desc_change = load_change(store, &desc_id)?;
            let mut new_parents = Vec::new();
            for p in &desc_change.parents {
                if *p == target {
                    new_parents.extend(target_change.parents.iter().cloned());
                } else {
                    new_parents.push(rewritten.get(p).cloned().unwrap_or_else(|| p.clone()));
                }
            }
            let new_parents = dedup_preserving_order(new_parents);
            let (new_id, conflicts) = replay_revision(
                &mut cache,
                hash_alg,
                &desc_id,
                &desc_change,
                new_parents,
                now,
            )?;
            rewritten.insert(desc_id, new_id.clone());
            created.push(new_id.clone());
            if !conflicts.is_empty() {
                conflicted_revs.push((new_id, conflicts));
            }
        }

        // Phase 2: rebase `target` itself onto the (possibly rewritten) destinations.
        let mapped_dests = dedup_preserving_order(
            destinations
                .iter()
                .map(|d| rewritten.get(d).cloned().unwrap_or_else(|| d.clone()))
                .collect(),
        );
        let (new_target_id, conflicts) = replay_revision(
            &mut cache,
            hash_alg,
            &target,
            &target_change,
            mapped_dests,
            now,
        )?;
        rewritten.insert(target, new_target_id.clone());
        created.push(new_target_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_target_id, conflicts));
        }
    } else if let Some(src_expr) = args.source.as_deref() {
        let source = resolve_single(repo, store, idx, view, src_expr)?;
        let mut to_rebase = descendants_of([source.clone()], &children);
        to_rebase.insert(source.clone());

        for d in &destinations {
            if to_rebase.contains(d) {
                return Err(CliError::Integrate(format!(
                    "cannot rebase revision {} onto its descendant {}",
                    rev_prefix(&source),
                    rev_prefix(d)
                )));
            }
        }

        let order = topo_sort(store, &to_rebase)?;
        for rev_id in &order {
            let change = load_change(store, rev_id)?;
            ensure_no_existing_conflicts(
                &mut cache,
                &mut clean_trees,
                rev_id,
                &change,
                &view.working_copy,
                "rebase",
            )?;
        }

        let mut roots = HashSet::new();
        roots.insert(source);
        replay_set(
            &mut cache,
            hash_alg,
            &order,
            &roots,
            &destinations,
            now,
            &mut rewritten,
            &mut created,
            &mut conflicted_revs,
        )?;
    } else {
        let branch_expr = args.branch.as_deref().unwrap_or("@");
        let branch_rev = resolve_single(repo, store, idx, view, branch_expr)?;
        let dest_ancestors = revset::ancestors_of_with(store, destinations.clone())?;
        let branch_ancestors = revset::ancestors_of_with(store, [branch_rev.clone()])?;
        let branch_only: HashSet<ObjectId> = branch_ancestors
            .difference(&dest_ancestors)
            .cloned()
            .collect();
        if branch_only.is_empty() {
            return Ok(None);
        }

        let mut roots = HashSet::new();
        for rev_id in &branch_only {
            let change = load_change(store, rev_id)?;
            if !change.parents.iter().any(|p| branch_only.contains(p)) {
                roots.insert(rev_id.clone());
            }
        }
        let mut to_rebase = descendants_of(roots.iter().cloned(), &children);
        to_rebase.extend(branch_only);

        for d in &destinations {
            if to_rebase.contains(d) {
                return Err(CliError::Integrate(format!(
                    "cannot rebase branch {} onto its descendant {}",
                    rev_prefix(&branch_rev),
                    rev_prefix(d)
                )));
            }
        }

        let order = topo_sort(store, &to_rebase)?;
        for rev_id in &order {
            let change = load_change(store, rev_id)?;
            ensure_no_existing_conflicts(
                &mut cache,
                &mut clean_trees,
                rev_id,
                &change,
                &view.working_copy,
                "rebase",
            )?;
        }

        replay_set(
            &mut cache,
            hash_alg,
            &order,
            &roots,
            &destinations,
            now,
            &mut rewritten,
            &mut created,
            &mut conflicted_revs,
        )?;
    }

    if created.is_empty() {
        return Ok(None);
    }

    let next_default_wc = rewritten
        .get(&view.working_copy)
        .cloned()
        .unwrap_or_else(|| view.working_copy.clone());
    let next_branches: Vec<(Vec<u8>, ObjectId)> = view
        .branches()
        .iter()
        .map(|(name, tip)| {
            let updated = rewritten.get(tip).cloned().unwrap_or_else(|| tip.clone());
            (name.clone(), updated)
        })
        .collect();
    let next_workspaces: Vec<(Vec<u8>, ObjectId)> = view
        .workspaces()
        .iter()
        .map(|(name, rev)| {
            let updated = rewritten.get(rev).cloned().unwrap_or_else(|| rev.clone());
            (name.clone(), updated)
        })
        .collect();
    let next_view = View::new_with_workspaces(
        next_default_wc,
        next_branches,
        view.tags().to_vec(),
        next_workspaces,
    )?;
    let new_wc_change = load_change(store, repo.workspace_working_copy(&next_view)?)?;

    let rebased_count = created.len();
    Ok(Some(RebasePlan {
        old_wc_tree: old_wc_change.tree,
        new_wc_tree: new_wc_change.tree,
        next_view,
        created,
        rebased_count,
        conflicted_revs,
    }))
}

#[allow(clippy::too_many_arguments)]
fn replay_set(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    order: &[ObjectId],
    roots: &HashSet<ObjectId>,
    destinations: &[ObjectId],
    now: u64,
    rewritten: &mut HashMap<ObjectId, ObjectId>,
    created: &mut Vec<ObjectId>,
    conflicted_revs: &mut Vec<(ObjectId, Vec<Vec<u8>>)>,
) -> Result<(), CliError> {
    for rev_id in order {
        let change = load_change(cache.store(), rev_id)?;
        let new_parents = if roots.contains(rev_id) {
            destinations.to_vec()
        } else {
            dedup_preserving_order(
                change
                    .parents
                    .iter()
                    .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                    .collect(),
            )
        };
        let (new_id, conflicts) =
            replay_revision(cache, hash_alg, rev_id, &change, new_parents, now)?;
        rewritten.insert(rev_id.clone(), new_id.clone());
        created.push(new_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id, conflicts));
        }
    }
    Ok(())
}

pub(crate) fn replay_revision(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    old_id: &ObjectId,
    old_change: &Change,
    new_parents: Vec<ObjectId>,
    now: u64,
) -> Result<(ObjectId, Vec<Vec<u8>>), CliError> {
    let old_parent_tree =
        parents_tree(cache, hash_alg, &old_change.parents, ConflictOrigin::Rebase)?.tree;
    let new_parent_res = parents_tree(cache, hash_alg, &new_parents, ConflictOrigin::Rebase)?;
    let (new_tree, conflicts) = if old_parent_tree == new_parent_res.tree {
        (old_change.tree.clone(), new_parent_res.conflicts)
    } else {
        let merged = tree_merge::merge_trees_with_cache(
            cache,
            hash_alg,
            &old_parent_tree,
            &new_parent_res.tree,
            &old_change.tree,
            ConflictOrigin::Rebase,
        )?;
        (merged.tree, merged.conflicts)
    };

    let new_change = Change {
        id: old_change.id,
        parents: new_parents,
        predecessors: vec![old_id.clone()],
        tree: new_tree,
        description: old_change.description.clone(),
        time: now,
    };
    let new_id = cache.store().put(&new_change.encode()?)?;
    Ok((new_id, conflicts))
}
