//! `ord op {log, show, diff, restore}`: inspection and restoration of the Operation_Log.
//!
//! `log`, `show`, and `diff` open the repository with [`LockMode::Read`] and
//! [`OpIndex::open_read_only`], never taking a working-copy snapshot or
//! mutating `.ord/`. `restore` restores the output state of a past operation
//! by recording a new signed forward operation under [`LockMode::Write`].

use std::collections::BTreeMap;
use std::fmt::Write as _;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::diff::{
    diff_path_entries, render_patches_styled, render_stat_entries_styled,
    render_stat_summary_styled, FileDiff, PatchRenderMode,
};
use super::dry_run::{render_wc_diff, run_dry_run};
use super::file_diff::DEFAULT_CONTEXT_LINES;
use super::integrate::after_snapshot;
use super::log::{
    format_time, hex_prefix, prefix, print, print_paged, render_git_operation, type_name,
    warn_unreadable_key, Listing, OpsQuery, CHANGE_PREFIX, HEX_PREFIX,
};
use super::save::id_prefix;
use super::undo::{refuse_git_in_progress, working_copy_tree};
use super::{open_index_read_only, open_index_write, prepare_for_recovery, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::keys::LazySigner;
use crate::op_resolve::resolve_op_or_latest;
use crate::ops::{record, IndexedOp};
use crate::repo::LockMode;
use crate::term::{format_timestamp, Style};
use crate::wc::checkout;
use crate::wc::tree::TreeCache;

/// Subcommands of `ord op`.
#[derive(Debug, Subcommand)]
pub enum OpCommand {
    /// List operations newest first.
    Log(OpLogArgs),
    /// Show metadata, created revisions, working-copy change, and branch deltas for one operation.
    Show(OpShowArgs),
    /// Compare repository state between two operations.
    Diff(OpDiffArgs),
    /// Restore the repository and working copy to a past operation's output state.
    Restore(OpRestoreArgs),
}

/// Arguments of `ord op log`.
#[derive(Debug, Args)]
pub struct OpLogArgs {
    /// Show at most this many operations.
    #[arg(short = 'n', value_name = "COUNT")]
    pub count: Option<u64>,
}

/// Arguments of `ord op show`.
#[derive(Debug, Args)]
pub struct OpShowArgs {
    /// Operation to inspect (`Op_ID` hex prefix, optional `<alg>:` prefix, or `@` for latest).
    #[arg(value_name = "OP")]
    pub op: String,
    /// Show working-copy paths changed by this operation.
    #[arg(long)]
    pub stat: bool,
    /// Show unified diff patches for working-copy changes in this operation.
    #[arg(short = 'p', long = "patch")]
    pub patch: bool,
}

/// Arguments of `ord op diff`.
#[derive(Debug, Args)]
pub struct OpDiffArgs {
    /// Starting operation (`Op_ID` prefix or `@`).
    #[arg(long, value_name = "OP1")]
    pub from: String,
    /// Ending operation (`Op_ID` prefix or `@`; defaults to `@`).
    #[arg(long, value_name = "OP2")]
    pub to: Option<String>,
    /// Show working-copy paths changed between the two operations.
    #[arg(long)]
    pub stat: bool,
    /// Show unified diff patches for working-copy changes between the two operations.
    #[arg(short = 'p', long = "patch")]
    pub patch: bool,
}

/// Arguments of `ord op restore`.
#[derive(Debug, Args)]
pub struct OpRestoreArgs {
    /// Operation to restore (`Op_ID` hex prefix, optional `<alg>:` prefix, or `@` for latest).
    #[arg(value_name = "OP")]
    pub op: String,
    /// Show what restoring this operation would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Allow restore during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
}

/// Dispatches an `ord op` subcommand.
pub fn op(command: &OpCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        OpCommand::Log(args) => op_log(args, ctx),
        OpCommand::Show(args) => op_show(args, ctx),
        OpCommand::Diff(args) => op_diff(args, ctx),
        OpCommand::Restore(args) => op_restore(args, ctx),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BranchDeltaKind {
    Added,
    Moved,
    Deleted,
}

impl BranchDeltaKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Moved => "moved",
            Self::Deleted => "deleted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BranchDelta {
    name: Vec<u8>,
    kind: BranchDeltaKind,
    before: Option<ObjectId>,
    after: Option<ObjectId>,
}

fn op_log(args: &OpLogArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let mut listing = Listing::open_with_presentation(
        &repo,
        &idx,
        |r| warn_unreadable_key(r, ctx),
        ctx.presentation(),
    )?;
    let limit = args
        .count
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));

    if ctx.is_json() {
        let count = idx.ops().len().min(limit);
        let capacity = 128usize.saturating_add(count.saturating_mul(512));
        let body = json::try_success_stream("op log", capacity, |w| {
            w.object(|root| -> Result<(), CliError> {
                root.field_array("operations", |arr| -> Result<(), CliError> {
                    for op in idx.ops().iter().rev().take(limit) {
                        arr.object(|obj| write_op_metadata_fields(obj, &mut listing, op))?;
                    }
                    Ok(())
                })
            })
        })?;
        return print(&body, ctx);
    }

    let text = listing.operations(&OpsQuery {
        limit,
        op_type: None,
        author: None,
        since_ms: None,
        until_ms: None,
        reverse: false,
    })?;
    print_paged(&text, ctx)
}

fn op_show(args: &OpShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let mut listing = Listing::open_with_presentation(
        &repo,
        &idx,
        |r| warn_unreadable_key(r, ctx),
        ctx.presentation(),
    )?;

    let target = resolve_op_or_latest(&idx, &args.op)?;
    let before_view = match &target.input_view {
        Some(id) => Some(load_view(repo.store(), id)?),
        None => None,
    };
    let after_view = load_view(repo.store(), &target.output_view)?;

    let before_wc = before_view.as_ref().map(|v| v.working_copy.clone());
    let after_wc = after_view.working_copy.clone();
    let wc_changed = before_wc.as_ref() != Some(&after_wc);
    let branches = diff_branches(before_view.as_ref(), &after_view);
    let diffs = if args.stat || args.patch {
        Some(diff_working_copy_files(
            repo.store(),
            &listing,
            before_view.as_ref(),
            &after_view,
            args.patch,
        )?)
    } else {
        None
    };

    let target_created = listing.idx.created_revisions(target.position);
    if ctx.is_json() {
        let stat_bytes = diffs.as_ref().map_or(0, |files| {
            files.iter().fold(0usize, |acc, f| {
                acc.saturating_add(128)
                    .saturating_add(f.patch.as_ref().map_or(0, String::len))
            })
        });
        let capacity = 768usize
            .saturating_add(target_created.len().saturating_mul(224))
            .saturating_add(branches.len().saturating_mul(256))
            .saturating_add(stat_bytes);
        let before_str = before_wc.as_ref().map(ObjectId::render);
        let after_str = after_wc.render();
        let body = json::try_success_stream("op show", capacity, |w| {
            w.object(|obj| -> Result<(), CliError> {
                write_op_metadata_fields(obj, &mut listing, &target)?;
                obj.field_array("created_revisions", |arr| -> Result<(), CliError> {
                    for rev_id in listing.idx.created_revisions(target.position) {
                        let change = listing.change(rev_id)?;
                        let change_id = change.id.render();
                        let rev_str = rev_id.render();
                        let desc = crate::display::escape_cow(&change.description);
                        arr.object(|item| {
                            item.field_str("change_id", &change_id);
                            item.field_str("revision", &rev_str);
                            item.field_str("description", &desc);
                        });
                    }
                    Ok(())
                })?;
                obj.field_object("working_copy", |wc| {
                    wc.field_opt_str("before", before_str.as_deref());
                    wc.field_str("after", &after_str);
                    wc.field_bool("changed", wc_changed);
                });
                obj.field_array("branches", |arr| write_branch_deltas_json(arr, &branches));
                if let Some(files) = &diffs {
                    obj.field_array("stat", |arr| write_file_diffs_json(arr, files, args.patch));
                }
                Ok(())
            })
        })?;
        return print(&body, ctx);
    }

    let time = listing.time(&target);
    let signer = listing.signer(&target);
    let git_summary = listing
        .git_operation_info(&target)?
        .map(|info| render_git_operation(target.op_type, info));

    let style = listing.presentation().style();
    let time_mode = listing.presentation().time;
    let now_ms = listing.now_ms();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}           {}",
        style.header("op:"),
        style.revision_id_unique(&target.op_id.render()),
    );
    let _ = writeln!(
        out,
        "{}         {}",
        style.header("time:"),
        style.timestamp(&format_timestamp(time, time_mode, now_ms)),
    );
    let _ = writeln!(
        out,
        "{}         {}",
        style.header("type:"),
        style.header(&type_name(target.op_type)),
    );
    let _ = writeln!(
        out,
        "{}       {}",
        style.header("signer:"),
        style.signer(&signer),
    );
    let undone_value = if target.undone {
        style.warning("yes")
    } else {
        style.dim("no")
    };
    let _ = writeln!(out, "{}       {undone_value}", style.header("undone:"));
    if let Some(second) = &target.second_input {
        let (label, pad) = match target.op_type {
            op_type::UNDO | op_type::UNDO_SELECTIVE => ("undo target:", "  "),
            op_type::OP_RESTORE => ("restored op:", "  "),
            op_type::UNDO_RUN | op_type::RUN_CLOSED => ("run start:", "    "),
            _ => ("target:", "       "),
        };
        let _ = writeln!(
            out,
            "{}{pad}{}",
            style.header(label),
            style.revision_id_unique(&second.render()),
        );
    }
    if let Some(summary) = git_summary {
        let _ = writeln!(out, "{}     {summary}", style.header("git sync:"));
    }

    if target_created.is_empty() {
        let _ = writeln!(
            out,
            "{}      {}",
            style.header("created:"),
            style.dim("(none)"),
        );
    } else {
        let _ = writeln!(
            out,
            "{}",
            style.header(&format!("created ({}):", target_created.len())),
        );
        for rev_id in target_created {
            let change = listing.change(rev_id)?;
            let mut line = format!(
                "  {} {}",
                style.change_id_unique(prefix(&change.id.render(), CHANGE_PREFIX)),
                style.revision_id_unique(&hex_prefix(rev_id.digest(), HEX_PREFIX)),
            );
            if !change.description.is_empty() {
                line.push_str("  ");
                line.push_str(&escape(&change.description));
            }
            let _ = writeln!(out, "{line}");
        }
    }

    write_working_copy_delta(&mut out, &listing, before_wc.as_ref(), &after_wc, style)?;
    write_branch_deltas(&mut out, &branches, style);
    if let Some(files) = &diffs {
        if args.stat {
            write_stat_changes(&mut out, files, style);
        }
        if args.patch && !files.is_empty() {
            out.push('\n');
            render_patches_styled(&mut out, files, style, PatchRenderMode::from_context(ctx));
        }
    }

    print_paged(&out, ctx)
}

fn op_diff(args: &OpDiffArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let mut listing = Listing::open_with_presentation(
        &repo,
        &idx,
        |r| warn_unreadable_key(r, ctx),
        ctx.presentation(),
    )?;

    let from_op = resolve_op_or_latest(&idx, &args.from)?;
    let to_spec = args.to.as_deref().unwrap_or("@");
    let to_op = resolve_op_or_latest(&idx, to_spec)?;

    let from_view = load_view(repo.store(), &from_op.output_view)?;
    let to_view = load_view(repo.store(), &to_op.output_view)?;

    let wc_changed = from_view.working_copy != to_view.working_copy;
    let branches = diff_branches(Some(&from_view), &to_view);
    let diffs = if args.stat || args.patch {
        Some(diff_working_copy_files(
            repo.store(),
            &listing,
            Some(&from_view),
            &to_view,
            args.patch,
        )?)
    } else {
        None
    };

    if ctx.is_json() {
        let stat_bytes = diffs.as_ref().map_or(0, |files| {
            files.iter().fold(0usize, |acc, f| {
                acc.saturating_add(128)
                    .saturating_add(f.patch.as_ref().map_or(0, String::len))
            })
        });
        let capacity = 1024usize
            .saturating_add(branches.len().saturating_mul(256))
            .saturating_add(stat_bytes);
        let before_str = from_view.working_copy.render();
        let after_str = to_view.working_copy.render();
        let body = json::try_success_stream("op diff", capacity, |w| {
            w.object(|obj| -> Result<(), CliError> {
                obj.field_object("from", |from_obj| {
                    write_op_metadata_fields(from_obj, &mut listing, &from_op)
                })?;
                obj.field_object("to", |to_obj| {
                    write_op_metadata_fields(to_obj, &mut listing, &to_op)
                })?;
                obj.field_object("working_copy", |wc| {
                    wc.field_str("before", &before_str);
                    wc.field_str("after", &after_str);
                    wc.field_bool("changed", wc_changed);
                });
                obj.field_array("branches", |arr| write_branch_deltas_json(arr, &branches));
                if let Some(files) = &diffs {
                    obj.field_array("stat", |arr| write_file_diffs_json(arr, files, args.patch));
                }
                Ok(())
            })
        })?;
        return print(&body, ctx);
    }

    let from_time = listing.time(&from_op);
    let to_time = listing.time(&to_op);
    let style = listing.presentation().style();
    let time_mode = listing.presentation().time;
    let now_ms = listing.now_ms();

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}         {} ({}, {})",
        style.header("from:"),
        style.revision_id_unique(&from_op.op_id.render()),
        style.timestamp(&format_timestamp(from_time, time_mode, now_ms)),
        style.dim(&type_name(from_op.op_type)),
    );
    let _ = writeln!(
        out,
        "{}           {} ({}, {})",
        style.header("to:"),
        style.revision_id_unique(&to_op.op_id.render()),
        style.timestamp(&format_timestamp(to_time, time_mode, now_ms)),
        style.dim(&type_name(to_op.op_type)),
    );
    write_working_copy_delta(
        &mut out,
        &listing,
        Some(&from_view.working_copy),
        &to_view.working_copy,
        style,
    )?;
    write_branch_deltas(&mut out, &branches, style);
    if let Some(files) = &diffs {
        if args.stat {
            write_stat_changes(&mut out, files, style);
        }
        if args.patch && !files.is_empty() {
            out.push('\n');
            render_patches_styled(&mut out, files, style, PatchRenderMode::from_context(ctx));
        }
    }

    print_paged(&out, ctx)
}

fn op_restore(args: &OpRestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return op_restore_dry_run(args, ctx);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, _) =
        prepare_for_recovery(&repo, &mut idx, &signer, signer.verified_key_store(), &[])?;
    for warning in &report.warnings {
        ctx.write_warning(&warning.to_string());
    }

    let (target, view, from, to) = (|| -> Result<_, CliError> {
        let target = resolve_op_or_latest(&idx, &args.op)?;
        let view = load_view(repo.store(), &target.output_view)?;
        let current = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "op restore needs the init operation first",
            ))?;
        let current_view = load_view(repo.store(), &current)?;
        let from = working_copy_tree(&repo, repo.store(), &current_view)?;
        let to = working_copy_tree(&repo, repo.store(), &view)?;
        checkout::begin(&repo, &from, &to)?;
        Ok((target, view, from, to))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        signer
            .resolve()
            .map_err(|error| after_snapshot(report.op.as_ref(), error))?,
        op_type::OP_RESTORE,
        &view,
        &[],
        Some(&target.op_id),
    )
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    checkout::checkout(&repo, &mut idx, &signer, &from, &to)
        .and_then(|_| super::finish(&repo, &mut idx, &signer))
        .and_then(|()| {
            print(
                &format!(
                    "restored operation {} ({}) as {}\n",
                    id_prefix(&target.op_id),
                    type_name(target.op_type),
                    id_prefix(&op),
                ),
                ctx,
            )
        })
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn op_restore_dry_run(args: &OpRestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord op restore", |state| {
        let target = resolve_op_or_latest(state.idx, &args.op)?;
        let target_view = load_view(state.overlay, &target.output_view)?;
        let current_view = state.effective_view()?;
        let from = working_copy_tree(state.repo, state.overlay, &current_view)?;
        let to = working_copy_tree(state.repo, state.overlay, &target_view)?;
        let branches = diff_branches(Some(&current_view), &target_view);

        let mut out = String::new();
        let _ = writeln!(
            out,
            "would restore operation {} ({})",
            id_prefix(&target.op_id),
            type_name(target.op_type),
        );
        out.push_str(&render_wc_diff(
            state.overlay,
            &from,
            &to,
            ctx.presentation().style(),
        )?);
        write_branch_deltas(&mut out, &branches, Style::plain());
        print(&out, ctx)
    })
}

fn load_view(store: &dyn ObjectStore, id: &ObjectId) -> Result<View, CliError> {
    let bytes = store.get(id)?;
    View::decode(&bytes)
        .map_err(KernelError::from)
        .map_err(CliError::from)
}

fn diff_branches(before: Option<&View>, after: &View) -> Vec<BranchDelta> {
    let before_map: BTreeMap<&[u8], &ObjectId> = before.map_or_else(BTreeMap::new, |view| {
        view.branches()
            .iter()
            .map(|(name, id)| (name.as_slice(), id))
            .collect()
    });
    let after_map: BTreeMap<&[u8], &ObjectId> = after
        .branches()
        .iter()
        .map(|(name, id)| (name.as_slice(), id))
        .collect();

    let mut deltas = Vec::new();
    for (&name, &after_id) in &after_map {
        match before_map.get(name) {
            None => deltas.push(BranchDelta {
                name: name.to_vec(),
                kind: BranchDeltaKind::Added,
                before: None,
                after: Some(after_id.clone()),
            }),
            Some(&before_id) if before_id != after_id => deltas.push(BranchDelta {
                name: name.to_vec(),
                kind: BranchDeltaKind::Moved,
                before: Some(before_id.clone()),
                after: Some(after_id.clone()),
            }),
            Some(_) => {}
        }
    }
    for (&name, &before_id) in &before_map {
        if !after_map.contains_key(name) {
            deltas.push(BranchDelta {
                name: name.to_vec(),
                kind: BranchDeltaKind::Deleted,
                before: Some(before_id.clone()),
                after: None,
            });
        }
    }
    deltas.sort_by(|a, b| a.name.cmp(&b.name));
    deltas
}

fn diff_working_copy_files(
    store: &dyn ObjectStore,
    listing: &Listing<'_>,
    before_view: Option<&View>,
    after_view: &View,
    include_patch: bool,
) -> Result<Vec<FileDiff>, CliError> {
    let after_change = listing.change(&after_view.working_copy)?;
    let mut cache = TreeCache::new(store);
    let diff = match before_view {
        Some(before) => {
            let before_change = listing.change(&before.working_copy)?;
            if before_change.tree == after_change.tree {
                return Ok(Vec::new());
            }
            cache.diff_trees(&before_change.tree, &after_change.tree)?
        }
        None => cache.diff_from_empty(&after_change.tree)?,
    };
    let mut out = Vec::with_capacity(diff.len());
    for (path, entry) in diff {
        if entry.old == entry.new || (entry.old.is_none() && entry.new.is_none()) {
            continue;
        }
        out.push(diff_path_entries(
            store,
            &path,
            entry.old.as_ref(),
            entry.new.as_ref(),
            DEFAULT_CONTEXT_LINES,
            include_patch,
        )?);
    }
    Ok(out)
}

fn format_short_rev(
    listing: &Listing<'_>,
    id: &ObjectId,
    style: Style,
) -> Result<String, CliError> {
    let change = listing.change(id)?;
    Ok(format!(
        "{} {}",
        style.change_id_unique(prefix(&change.id.render(), CHANGE_PREFIX)),
        style.revision_id_unique(&hex_prefix(id.digest(), HEX_PREFIX)),
    ))
}

fn write_working_copy_delta(
    out: &mut String,
    listing: &Listing<'_>,
    before: Option<&ObjectId>,
    after: &ObjectId,
    style: Style,
) -> Result<(), CliError> {
    let after_label = format_short_rev(listing, after, style)?;
    let label = style.header("working copy:");
    match before {
        None => {
            let _ = writeln!(out, "{label} {} -> {after_label}", style.dim("(none)"));
        }
        Some(prev) if prev == after => {
            let _ = writeln!(out, "{label} {} ({after_label})", style.dim("unchanged"));
        }
        Some(prev) => {
            let before_label = format_short_rev(listing, prev, style)?;
            let _ = writeln!(out, "{label} {before_label} -> {after_label}");
        }
    }
    Ok(())
}

fn write_branch_deltas(out: &mut String, deltas: &[BranchDelta], style: Style) {
    if deltas.is_empty() {
        let _ = writeln!(
            out,
            "{}     {}",
            style.header("branches:"),
            style.dim("(no changes)"),
        );
        return;
    }
    let _ = writeln!(
        out,
        "{}",
        style.header(&format!("branches ({}):", deltas.len())),
    );
    for delta in deltas {
        let name = style.branch_badge(&escape(&delta.name));
        match delta.kind {
            BranchDeltaKind::Added => {
                if let Some(after) = &delta.after {
                    let _ = writeln!(
                        out,
                        "  {}   {name} -> {}",
                        style.added("added"),
                        style.revision_id_unique(&hex_prefix(after.digest(), HEX_PREFIX)),
                    );
                }
            }
            BranchDeltaKind::Moved => {
                if let (Some(before), Some(after)) = (&delta.before, &delta.after) {
                    let _ = writeln!(
                        out,
                        "  {}   {name}: {} -> {}",
                        style.modified("moved"),
                        style.revision_id_unique(&hex_prefix(before.digest(), HEX_PREFIX)),
                        style.revision_id_unique(&hex_prefix(after.digest(), HEX_PREFIX)),
                    );
                }
            }
            BranchDeltaKind::Deleted => {
                if let Some(before) = &delta.before {
                    let _ = writeln!(
                        out,
                        "  {} {name} (was {})",
                        style.deleted("deleted"),
                        style.revision_id_unique(&hex_prefix(before.digest(), HEX_PREFIX)),
                    );
                }
            }
        }
    }
}

fn write_stat_changes(out: &mut String, diffs: &[FileDiff], style: Style) {
    if diffs.is_empty() {
        let _ = writeln!(
            out,
            "{} {}",
            style.header("changed paths:"),
            style.dim("(none)"),
        );
        return;
    }
    let _ = writeln!(
        out,
        "{}",
        style.header(&format!("changed paths ({}):", diffs.len())),
    );
    render_stat_entries_styled(out, diffs, "  ", style);
    render_stat_summary_styled(out, diffs, style);
}

pub(super) fn write_op_metadata_fields<S: json::JsonSink>(
    obj: &mut json::JsonObject<'_, S>,
    listing: &mut Listing<'_>,
    op: &IndexedOp,
) -> Result<(), CliError> {
    let time = listing.time(op);
    let signer = listing.signer(op);
    let workload = op
        .run
        .as_deref()
        .and_then(|run| listing.workload(op, run))
        .map(|w| escape(&w));
    let created = listing.idx.created_revisions(op.position);
    let git_sync = listing.git_operation_info(op)?;

    let op_id = op.op_id.render();
    let timestamp = format_time(time);
    let signer_key_id = hex::encode(op.signer.as_bytes());
    let agent_run = op.run.as_deref().map(hex::encode);
    let input_view = op.input_view.as_ref().map(ObjectId::render);
    let output_view = op.output_view.render();
    let second_input = op.second_input.as_ref().map(ObjectId::render);

    obj.field_str("op_id", &op_id);
    obj.field_u64("position", u64::try_from(op.position).unwrap_or(u64::MAX));
    obj.field_u64("time", time);
    obj.field_str("timestamp", &timestamp);
    obj.field_str("op_type", &type_name(op.op_type));
    obj.field_str("signer", &signer);
    obj.field_str("signer_key_id", &signer_key_id);
    obj.field_opt_str("agent_run", agent_run.as_deref());
    obj.field_opt_str("workload", workload.as_deref());
    obj.field_opt_str("input_view", input_view.as_deref());
    obj.field_str("output_view", &output_view);
    obj.field_opt_str("second_input", second_input.as_deref());
    obj.field_array("created", |arr| {
        for id in created {
            let id_str = id.render();
            arr.str(&id_str);
        }
    });
    obj.field_bool("undone", op.undone);
    match git_sync {
        Some(info) => obj.field_object("git_sync", |gs| {
            gs.field_u64("commits", u64::try_from(info.commits).unwrap_or(u64::MAX));
            gs.field_array("refs_since_previous_sync", |arr| {
                for r in &info.refs_since_previous_sync {
                    let r_esc = crate::display::escape_cow(r);
                    arr.str(&r_esc);
                }
            });
        }),
        None => obj.field_null("git_sync"),
    }
    Ok(())
}

fn write_branch_deltas_json<S: json::JsonSink>(
    arr: &mut json::JsonArray<'_, S>,
    deltas: &[BranchDelta],
) {
    for d in deltas {
        let name = crate::display::escape_cow(&d.name);
        let before = d.before.as_ref().map(ObjectId::render);
        let after = d.after.as_ref().map(ObjectId::render);
        arr.object(|obj| {
            obj.field_str("name", &name);
            obj.field_str("status", d.kind.as_str());
            obj.field_opt_str("before", before.as_deref());
            obj.field_opt_str("after", after.as_deref());
        });
    }
}

fn write_file_diffs_json<S: json::JsonSink>(
    arr: &mut json::JsonArray<'_, S>,
    diffs: &[FileDiff],
    include_patch: bool,
) {
    for d in diffs {
        let path = crate::display::escape_cow(&d.path);
        arr.object(|item| {
            item.field_str("status", d.change.as_str());
            item.field_str("path", &path);
            item.field_opt_u64(
                "insertions",
                d.insertions.map(|n| u64::try_from(n).unwrap_or(u64::MAX)),
            );
            item.field_opt_u64(
                "deletions",
                d.deletions.map(|n| u64::try_from(n).unwrap_or(u64::MAX)),
            );
            item.field_bool("binary", d.binary);
            if include_patch {
                item.field_opt_str("patch", d.patch.as_deref());
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::hash::HashAlgorithm;

    use super::*;

    fn oid(label: &[u8]) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, label)
    }

    #[test]
    fn diff_branches_detects_added_moved_and_deleted() {
        let wc = oid(b"wc");
        let r1 = oid(b"r1");
        let r2 = oid(b"r2");
        let r3 = oid(b"r3");

        let before = View::new(
            wc.clone(),
            vec![
                (b"keep".to_vec(), r1.clone()),
                (b"move".to_vec(), r1.clone()),
                (b"drop".to_vec(), r2.clone()),
            ],
        )
        .unwrap();
        let after = View::new(
            wc,
            vec![
                (b"add".to_vec(), r3.clone()),
                (b"keep".to_vec(), r1.clone()),
                (b"move".to_vec(), r2.clone()),
            ],
        )
        .unwrap();

        let deltas = diff_branches(Some(&before), &after);
        assert_eq!(
            deltas,
            vec![
                BranchDelta {
                    name: b"add".to_vec(),
                    kind: BranchDeltaKind::Added,
                    before: None,
                    after: Some(r3),
                },
                BranchDelta {
                    name: b"drop".to_vec(),
                    kind: BranchDeltaKind::Deleted,
                    before: Some(r2.clone()),
                    after: None,
                },
                BranchDelta {
                    name: b"move".to_vec(),
                    kind: BranchDeltaKind::Moved,
                    before: Some(r1),
                    after: Some(r2),
                },
            ]
        );
    }

    #[test]
    fn diff_branches_from_empty_reports_all_as_added() {
        let wc = oid(b"wc");
        let r1 = oid(b"r1");
        let after = View::new(wc, vec![(b"main".to_vec(), r1.clone())]).unwrap();

        let deltas = diff_branches(None, &after);
        assert_eq!(
            deltas,
            vec![BranchDelta {
                name: b"main".to_vec(),
                kind: BranchDeltaKind::Added,
                before: None,
                after: Some(r1),
            }]
        );
    }
}
