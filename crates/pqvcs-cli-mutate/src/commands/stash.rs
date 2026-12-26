//! `ord stash {push, pop, list, drop}`: store stashed working-copy trees as
//! signed `Change` objects tracked in the signed operation log so `ord undo`
//! and `ord verify` cover stashes.

use std::fmt::Write as _;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::dry_run::{render_dry_run_preview, run_dry_run};
use super::integrate::{after_snapshot, load_change};
use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json::{self, Json};
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

/// Top-level arguments of `ord stash`.
#[derive(Debug, Args)]
pub struct StashArgs {
    /// Stash subcommand (defaults to `list` when omitted).
    #[command(subcommand)]
    pub subcommand: Option<StashCommand>,
}

/// Subcommands of `ord stash`.
#[derive(Debug, Subcommand)]
pub enum StashCommand {
    /// Stash uncommitted working-copy edits and reset the working copy to `@-`.
    Push(StashPushArgs),
    /// Apply a stashed change onto the working copy and remove it from the stash stack.
    Pop(StashPopArgs),
    /// List active stashes, newest first.
    List(StashListArgs),
    /// Remove a stashed entry from the active stash stack without applying it.
    Drop(StashDropArgs),
}

/// Arguments of `ord stash push`.
#[derive(Debug, Args)]
pub struct StashPushArgs {
    /// Optional description for the stash entry.
    #[arg(short = 'm', long = "message")]
    pub message: Option<String>,
    /// Allow stash push during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
}

/// Arguments of `ord stash pop`.
#[derive(Debug, Args)]
pub struct StashPopArgs {
    /// Stash index (`0`, `stash@{0}`) or operation ID prefix (defaults to `0`, the latest stash).
    #[arg(value_name = "STASH")]
    pub stash: Option<String>,
    /// Allow stash pop during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Show what stash pop would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

/// Arguments of `ord stash list`.
#[derive(Debug, Args)]
pub struct StashListArgs {}

/// Arguments of `ord stash drop`.
#[derive(Debug, Args)]
pub struct StashDropArgs {
    /// Stash index (`0`, `stash@{0}`) or operation ID prefix (defaults to `0`, the latest stash).
    #[arg(value_name = "STASH")]
    pub stash: Option<String>,
}

/// One active stash entry reconstructed from the signed operation log.
#[derive(Debug, Clone)]
pub(crate) struct ActiveStash {
    /// The `op_type::STASH_PUSH` operation ID that created this stash.
    pub op_id: ObjectId,
    /// The stashed `Change` object ID (`outputs[1]` of the `STASH_PUSH` op).
    pub revision: ObjectId,
}

/// Dispatches an `ord stash` invocation.
pub fn stash(args: &StashArgs, ctx: &RunContext) -> Result<(), CliError> {
    match &args.subcommand {
        None => list(&StashListArgs {}, ctx),
        Some(StashCommand::Push(a)) => push(a, ctx),
        Some(StashCommand::Pop(a)) => pop(a, ctx),
        Some(StashCommand::List(a)) => list(a, ctx),
        Some(StashCommand::Drop(a)) => drop_stash(a, ctx),
    }
}

/// Replays active stashes from the signed operation log, returned newest-first
/// (index 0 = most recently pushed active stash).
pub(crate) fn active_stashes(idx: &OpIndex) -> Vec<ActiveStash> {
    let mut stack: Vec<ActiveStash> = Vec::new();
    for op in idx.ops() {
        if op.undone {
            continue;
        }
        match op.op_type {
            op_type::STASH_PUSH => {
                if let Some(stashed_rev) = op.created.first() {
                    stack.push(ActiveStash {
                        op_id: op.op_id.clone(),
                        revision: stashed_rev.clone(),
                    });
                }
            }
            op_type::STASH_POP | op_type::STASH_DROP => {
                if let Some(target_op) = &op.second_input {
                    stack.retain(|entry| &entry.op_id != target_op);
                }
            }
            _ => {}
        }
    }
    stack.reverse();
    stack
}

fn resolve_stash<'a>(
    stashes: &'a [ActiveStash],
    selector: Option<&str>,
) -> Result<(usize, &'a ActiveStash), CliError> {
    if stashes.is_empty() {
        return Err(CliError::Stash("no stash entries found".to_owned()));
    }
    let Some(raw) = selector else {
        let entry = stashes
            .first()
            .ok_or_else(|| CliError::Stash("no stash entries found".to_owned()))?;
        return Ok((0, entry));
    };
    let index_str = raw
        .strip_prefix("stash@{")
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(raw);
    if let Ok(index) = index_str.parse::<usize>() {
        let entry = stashes
            .get(index)
            .ok_or_else(|| CliError::Stash(format!("stash@{{{index}}} does not exist")))?;
        return Ok((index, entry));
    }
    // Fall back to Op_ID hex prefix match.
    let needle = raw.trim().to_ascii_lowercase();
    let matches: Vec<(usize, &ActiveStash)> = stashes
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            let full = entry.op_id.render();
            let digest = hex::encode(entry.op_id.digest());
            full.starts_with(&needle) || digest.starts_with(&needle)
        })
        .collect();
    match matches.as_slice() {
        [(idx, entry)] => Ok((*idx, *entry)),
        [] => Err(CliError::Stash(format!(
            "unknown stash '{}'",
            escape(raw.as_bytes())
        ))),
        _ => Err(CliError::Stash(format!(
            "ambiguous stash selector '{}'",
            escape(raw.as_bytes())
        ))),
    }
}

fn push(args: &StashPushArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let (view, current, parent_tree) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "stash requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let current = load_change(repo.store(), &view.working_copy)?;
        let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
        let parent_tree = match current.parents.first() {
            Some(parent) => load_change(repo.store(), parent)?.tree,
            None => empty_tree,
        };
        if current.tree == parent_tree {
            return Err(CliError::Stash("no local changes to stash".to_owned()));
        }
        Ok((view, current, parent_tree))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let now = SystemClock.now();
    let description = args.message.as_deref().unwrap_or("").as_bytes().to_vec();
    let stashed_change = Change {
        id: ChangeId::random()?,
        parents: current.parents.clone(),
        predecessors: Vec::new(),
        tree: current.tree.clone(),
        description: description.clone(),
        time: now,
    };
    let new_wc_change = Change {
        id: ChangeId::random()?,
        parents: current.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: parent_tree.clone(),
        description: Vec::new(),
        time: now,
    };

    let (stashed_rev, new_wc_rev, next_view) = repo
        .with_store_batch(|batch| {
            let stashed_rev = batch.put(&stashed_change.encode()?)?;
            let new_wc_rev = batch.put(&new_wc_change.encode()?)?;
            let next_view = View::new_with_workspaces(
                view.working_copy.clone(),
                view.branches().to_vec(),
                view.tags().to_vec(),
                view.workspaces().to_vec(),
            )?
            .with_workspace_revision(repo.workspace_name().as_bytes(), new_wc_rev.clone())?;
            Ok((stashed_rev, new_wc_rev, next_view))
        })
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    checkout::begin(&repo, &current.tree, &parent_tree)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::STASH_PUSH,
        &next_view,
        &[stashed_rev.clone(), new_wc_rev],
        None,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    checkout::checkout(&repo, &mut idx, &signer, &current.tree, &parent_tree).map_err(
        |source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        },
    )?;

    let mut out = format!(
        "stashed {} {}",
        prefix(&stashed_change.id.render(), CHANGE_PREFIX),
        hex_prefix(stashed_rev.digest(), HEX_PREFIX),
    );
    if !description.is_empty() {
        out.push_str(": ");
        out.push_str(&escape(&description));
    }
    out.push('\n');

    write_stdout(ctx, &out)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

struct PopPlan {
    index: usize,
    entry: ActiveStash,
    stashed_change: Change,
    current_wc: Change,
    merged_tree: ObjectId,
    conflicts: Vec<Vec<u8>>,
}

fn plan_pop(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    selector: Option<&str>,
) -> Result<PopPlan, CliError> {
    let stashes = active_stashes(idx);
    let (index, entry) = resolve_stash(&stashes, selector)?;
    let entry = entry.clone();
    let stashed_change = load_change(store, &entry.revision)?;
    let current_wc = load_change(store, &view.working_copy)?;
    let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
    let base_tree = match stashed_change.parents.first() {
        Some(parent) => load_change(store, parent)?.tree,
        None => empty_tree,
    };

    let (merged_tree, conflicts) = if current_wc.tree == base_tree {
        (stashed_change.tree.clone(), Vec::new())
    } else {
        let mut cache = TreeCache::new(store);
        let merged = tree_merge::merge_trees_with_cache(
            &mut cache,
            repo.config().hash,
            &base_tree,
            &current_wc.tree,
            &stashed_change.tree,
            ConflictOrigin::Rebase,
        )?;
        (merged.tree, merged.conflicts)
    };

    Ok(PopPlan {
        index,
        entry,
        stashed_change,
        current_wc,
        merged_tree,
        conflicts,
    })
}

fn pop(args: &StashPopArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return pop_dry_run(args, ctx);
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let (view, plan) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "stash requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let plan = repo
            .with_store_batch(|batch| plan_pop(&repo, batch, &idx, &view, args.stash.as_deref()))?;
        Ok((view, plan))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let new_wc_change = Change {
        id: plan.current_wc.id,
        parents: plan.current_wc.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: plan.merged_tree.clone(),
        description: plan.current_wc.description.clone(),
        time: SystemClock.now(),
    };
    let (new_wc_rev, next_view) = repo
        .with_store_batch(|batch| {
            let new_wc_rev = batch.put(&new_wc_change.encode()?)?;
            let next_view = View::new_with_workspaces(
                view.working_copy.clone(),
                view.branches().to_vec(),
                view.tags().to_vec(),
                view.workspaces().to_vec(),
            )?
            .with_workspace_revision(repo.workspace_name().as_bytes(), new_wc_rev.clone())?;
            Ok((new_wc_rev, next_view))
        })
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let needs_checkout = plan.current_wc.tree != plan.merged_tree;
    if needs_checkout {
        checkout::begin(&repo, &plan.current_wc.tree, &plan.merged_tree)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    }

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::STASH_POP,
        &next_view,
        std::slice::from_ref(&new_wc_rev),
        Some(&plan.entry.op_id),
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    if needs_checkout {
        checkout::checkout(
            &repo,
            &mut idx,
            &signer,
            &plan.current_wc.tree,
            &plan.merged_tree,
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;
    }

    let mut out = format!(
        "popped stash@{{{}}} ({} {})",
        plan.index,
        prefix(&plan.stashed_change.id.render(), CHANGE_PREFIX),
        hex_prefix(plan.entry.revision.digest(), HEX_PREFIX),
    );
    if !plan.stashed_change.description.is_empty() {
        out.push_str(": ");
        out.push_str(&escape(&plan.stashed_change.description));
    }
    out.push('\n');
    if !plan.conflicts.is_empty() {
        let _ = writeln!(
            out,
            "{} conflicted {}; run 'ord resolve --list' to inspect",
            plan.conflicts.len(),
            if plan.conflicts.len() == 1 {
                "path"
            } else {
                "paths"
            },
        );
    }

    write_stdout(ctx, &out)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn pop_dry_run(args: &StashPopArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord stash pop", |state| {
        let view = state.effective_view()?;
        let plan = plan_pop(
            state.repo,
            state.overlay,
            state.idx,
            &view,
            args.stash.as_deref(),
        )?;
        let mut header = format!(
            "would pop stash@{{{}}} ({} {})",
            plan.index,
            prefix(&plan.stashed_change.id.render(), CHANGE_PREFIX),
            hex_prefix(plan.entry.revision.digest(), HEX_PREFIX),
        );
        if !plan.stashed_change.description.is_empty() {
            header.push_str(": ");
            header.push_str(&escape(&plan.stashed_change.description));
        }
        let mut out = render_dry_run_preview(
            state.overlay,
            &header,
            &plan.current_wc.tree,
            &plan.merged_tree,
            ctx.presentation().style(),
        )?;
        if !plan.conflicts.is_empty() {
            let _ = writeln!(
                out,
                "would create {} {}",
                plan.conflicts.len(),
                if plan.conflicts.len() == 1 {
                    "conflict"
                } else {
                    "conflicts"
                },
            );
        }
        write_stdout(ctx, &out)
    })
}

fn list(_args: &StashListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let stashes = active_stashes(&idx);

    if ctx.is_json() {
        let mut items = Vec::with_capacity(stashes.len());
        for (i, entry) in stashes.iter().enumerate() {
            let change = load_change(repo.store(), &entry.revision)?;
            items.push(Json::Object(vec![
                ("index", Json::Number(i as u64)),
                ("name", Json::text(format!("stash@{{{i}}}"))),
                ("op_id", Json::text(entry.op_id.render())),
                ("revision", Json::text(entry.revision.render())),
                ("change_id", Json::text(change.id.render())),
                ("message", Json::text(escape(&change.description))),
                ("time", Json::Number(change.time)),
            ]));
        }
        let body = json::success(
            "stash list",
            Json::Object(vec![("stashes", Json::Array(items))]),
        );
        return write_stdout(ctx, &body);
    }

    let mut out = String::new();
    for (i, entry) in stashes.iter().enumerate() {
        let change = load_change(repo.store(), &entry.revision)?;
        let _ = write!(
            out,
            "stash@{{{i}}}  {} {}",
            prefix(&change.id.render(), CHANGE_PREFIX),
            hex_prefix(entry.revision.digest(), HEX_PREFIX),
        );
        if !change.description.is_empty() {
            out.push_str("  ");
            out.push_str(&escape(&change.description));
        }
        out.push('\n');
    }
    write_stdout(ctx, &out)
}

fn drop_stash(args: &StashDropArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let (view, index, entry) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "stash requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let stashes = active_stashes(&idx);
        let (index, entry) = resolve_stash(&stashes, args.stash.as_deref())?;
        Ok((view, index, entry.clone()))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::STASH_DROP,
        &view,
        &[],
        Some(&entry.op_id),
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let text = format!(
        "dropped stash@{{{index}}} ({})\n",
        hex_prefix(entry.revision.digest(), HEX_PREFIX),
    );
    write_stdout(ctx, &text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}
