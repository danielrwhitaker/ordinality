//! `ord diff`: read-only line-level diffs for the working copy or between
//! revisions.
//!
//! Opens the repository under [`LockMode::Read`], never takes a persisted
//! working-copy `Snapshot`, and never records an `Operation`. Whenever the
//! diff reads `@` or uses default arguments, unsaved working-copy edits are
//! scanned into an ephemeral [`ScanOverlayStore`] so pre-save review reflects
//! the live working tree without mutating `.ord/` or `.git/`.

use std::fmt::Write as _;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::difftool;
use super::file_diff::DEFAULT_CONTEXT_LINES;
use super::integrate::load_change;
use super::save::{paths_for_repo, print_snapshot_warnings};
use super::{open_index_read_only, RunContext};
use crate::error::CliError;
use crate::json;
use crate::repo::{LockMode, Repo};
use crate::revset::{self, ResolvedRevision};
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store_scoped;

/// Arguments of `ord diff`.
#[derive(Debug, Default, Args)]
pub struct DiffArgs {
    /// Show changes introduced by a single revision (compared against its first parent).
    #[arg(
        short = 'r',
        long = "revision",
        value_name = "REV",
        conflicts_with_all = ["from", "to"]
    )]
    pub revision: Option<String>,
    /// Starting revision for a comparison (defaults to `@-`, or empty tree if `@` has no parent).
    #[arg(long = "from", value_name = "REV")]
    pub from: Option<String>,
    /// Ending revision for a comparison (defaults to `@`).
    #[arg(long = "to", value_name = "REV")]
    pub to: Option<String>,
    /// Number of unchanged context lines around each unified diff hunk.
    #[arg(
        short = 'U',
        long = "context",
        value_name = "N",
        default_value_t = DEFAULT_CONTEXT_LINES
    )]
    pub context: usize,
    /// Show per-file change kinds and line counts instead of unified hunks.
    #[arg(long, conflicts_with_all = ["name_only", "name_status"])]
    pub stat: bool,
    /// Show only the paths of changed files instead of unified hunks.
    #[arg(long = "name-only", conflicts_with_all = ["stat", "name_status", "word_diff", "tool"])]
    pub name_only: bool,
    /// Show changed file paths with their status codes (A/M/D/R/C) instead of unified hunks.
    #[arg(long = "name-status", conflicts_with_all = ["stat", "name_only", "word_diff", "tool"])]
    pub name_status: bool,
    /// Show inline word-level diffs (`[-removed-]{+added+}`) instead of whole-line hunks.
    #[arg(long = "word-diff", conflicts_with_all = ["stat", "name_only", "name_status"])]
    pub word_diff: bool,
    /// Detect renamed files (optional similarity percentage 0..=100, default 50).
    #[arg(
        short = 'M',
        long = "find-renames",
        value_name = "PERCENT",
        num_args = 0..=1,
        default_missing_value = "50",
        value_parser = clap::value_parser!(u8).range(0..=100)
    )]
    pub find_renames: Option<u8>,
    /// Detect copied files as well as renames (optional similarity percentage 0..=100, default 50).
    #[arg(
        short = 'c',
        long = "find-copies",
        value_name = "PERCENT",
        num_args = 0..=1,
        default_missing_value = "50",
        value_parser = clap::value_parser!(u8).range(0..=100)
    )]
    pub find_copies: Option<u8>,
    /// Launch an external 2-way diff tool (`vimdiff`, `meld`, `kdiff3`, `code`, `smerge`, `opendiff`, `custom`, or `env`).
    #[arg(
        long = "tool",
        value_name = "TOOL",
        conflicts_with_all = ["stat", "name_only", "name_status", "json", "word_diff"]
    )]
    pub tool: Option<String>,
    /// Limit diff output to these file or directory paths.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

#[cfg(test)]
pub(crate) use pqvcs_cli_engine::commands::diff_core::DiffChangeKind;
pub(crate) use pqvcs_cli_engine::commands::diff_core::{
    compute_tree_diffs, diff_path_entries, is_regular_file, plan_tree_diffs, render_name_only,
    render_name_status_styled, render_patches_styled, render_patches_styled_with_options,
    render_stat_entries_styled, render_stat_summary_styled, write_diff_files, write_diff_summary,
    DiffDetail, DiffOptions, FileDiff, PatchRenderMode,
};

/// Shows unified diffs or file stats for the working copy or between revisions
/// under a shared read lock.
pub fn diff(args: &DiffArgs, ctx: &RunContext) -> Result<(), CliError> {
    let effective_tool =
        if ctx.is_json() || args.stat || args.name_only || args.name_status || args.word_diff {
            None
        } else {
            difftool::resolve_effective_tool(args.tool.as_deref())
        };
    if let Some((ref tool, ref env_tmpl)) = effective_tool {
        difftool::validate_tool(tool, env_tmpl.as_deref())?;
    }

    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;

    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "diff needs the init operation first",
    ))?;
    let persisted_view = View::decode(&overlay.get(view_id)?).map_err(KernelError::from)?;

    let mut endpoints = resolve_endpoints(&repo, &overlay, &idx, &persisted_view, args)?;
    if endpoints.from_is_wc || endpoints.to_is_wc {
        let path_scope: &[Vec<u8>] = if args.find_renames.is_none() && args.find_copies.is_none() {
            &include
        } else {
            &[]
        };
        let scan = scan_revision_with_store_scoped(&repo, &idx, &[], path_scope, &overlay)?;
        if !ctx.is_json() {
            print_snapshot_warnings(ctx, &scan.report);
        }
        if let Some((_, new_wc_id)) = scan.changed {
            if endpoints.from_is_wc {
                endpoints.from_id = Some(new_wc_id.clone());
            }
            if endpoints.to_is_wc {
                endpoints.to_id = new_wc_id;
            }
        }
    }

    let (from_id, to_id) = (endpoints.from_id, endpoints.to_id);
    let to_change = load_change(&overlay, &to_id)?;
    let from_tree = match &from_id {
        Some(id) => Some(load_change(&overlay, id)?.tree),
        None => None,
    };

    if let Some((ref tool, ref env_tmpl)) = effective_tool {
        return launch_external_difftool(
            &overlay,
            from_tree.as_ref(),
            &to_change.tree,
            &include,
            repo.config().case_insensitive,
            args.find_renames,
            args.find_copies,
            tool,
            env_tmpl.as_deref(),
        );
    }

    let detail = if !ctx.is_json() && (args.name_only || args.name_status) {
        DiffDetail::MetadataOnly
    } else if args.stat || args.name_only || args.name_status {
        DiffDetail::StatsOnly
    } else {
        DiffDetail::FullPatch
    };
    let include_patch = detail == DiffDetail::FullPatch;
    let options = DiffOptions {
        context: args.context,
        detail,
        word_diff: args.word_diff,
        find_renames: args.find_renames,
        find_copies: args.find_copies,
    };
    let diffs = compute_tree_diffs(
        &overlay,
        from_tree.as_ref(),
        &to_change.tree,
        &include,
        repo.config().case_insensitive,
        options,
    )?;

    if ctx.is_json() {
        return json::print_success_stream(ctx, "diff", |w| {
            w.object(|obj| {
                obj.field_opt_str("from", from_id.as_ref().map(ObjectId::render).as_deref());
                obj.field_str("to", &to_id.render());
                obj.field_array("files", |arr| write_diff_files(arr, &diffs, include_patch));
                obj.field_object("summary", |summary| write_diff_summary(summary, &diffs));
            });
        });
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    if args.stat {
        if diffs.is_empty() {
            let _ = writeln!(out, "no changes");
        } else {
            render_stat_entries_styled(&mut out, &diffs, "", style);
            render_stat_summary_styled(&mut out, &diffs, style);
        }
    } else if args.name_only {
        render_name_only(&mut out, &diffs);
    } else if args.name_status {
        render_name_status_styled(&mut out, &diffs, style);
    } else {
        render_patches_styled_with_options(
            &mut out,
            &diffs,
            style,
            args.word_diff,
            PatchRenderMode::from_context(ctx),
        );
    }
    ctx.print_paged(&out)
}

#[allow(clippy::too_many_arguments)]
fn launch_external_difftool(
    store: &dyn ObjectStore,
    from_tree: Option<&ObjectId>,
    to_tree: &ObjectId,
    include: &[Vec<u8>],
    case_insensitive: bool,
    find_renames: Option<u8>,
    find_copies: Option<u8>,
    tool: &str,
    env_template: Option<&str>,
) -> Result<(), CliError> {
    let planned = plan_tree_diffs(
        store,
        from_tree,
        to_tree,
        include,
        case_insensitive,
        find_renames,
        find_copies,
    )?;
    for item in &planned {
        let left_bytes = match &item.before {
            Some(entry) if is_regular_file(entry.kind) => read_file(store, &entry.target)?,
            _ => Vec::new(),
        };
        let right_bytes = match &item.after {
            Some(entry) if is_regular_file(entry.kind) => read_file(store, &entry.target)?,
            _ => Vec::new(),
        };
        difftool::run_diff_tool(tool, env_template, &item.path, &left_bytes, &right_bytes)?;
    }
    Ok(())
}

struct ResolvedEndpoints {
    from_id: Option<ObjectId>,
    to_id: ObjectId,
    from_is_wc: bool,
    to_is_wc: bool,
}

fn resolve_endpoints(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &crate::ops::OpIndex,
    view: &View,
    args: &DiffArgs,
) -> Result<ResolvedEndpoints, CliError> {
    if let Some(rev_expr) = &args.revision {
        let to: ResolvedRevision =
            revset::resolve_with_metadata(repo, store, idx, Some(view), rev_expr)?;
        let to_change = load_change(store, &to.id)?;
        let from_id = to_change.parents.first().cloned();
        return Ok(ResolvedEndpoints {
            from_id,
            to_id: to.id,
            from_is_wc: false,
            to_is_wc: to.targets_working_copy,
        });
    }

    if args.from.is_none() && args.to.is_none() {
        let to_id = repo.workspace_working_copy(view)?.clone();
        let to_change = load_change(store, &to_id)?;
        let from_id = to_change.parents.first().cloned();
        return Ok(ResolvedEndpoints {
            from_id,
            to_id,
            from_is_wc: false,
            to_is_wc: true,
        });
    }

    let (from_id, from_is_wc) = match &args.from {
        Some(expr) => {
            let resolved = revset::resolve_with_metadata(repo, store, idx, Some(view), expr)?;
            (resolved.id, resolved.targets_working_copy)
        }
        None => (repo.workspace_working_copy(view)?.clone(), true),
    };
    let (to_id, to_is_wc) = match &args.to {
        Some(expr) => {
            let resolved = revset::resolve_with_metadata(repo, store, idx, Some(view), expr)?;
            (resolved.id, resolved.targets_working_copy)
        }
        None => (repo.workspace_working_copy(view)?.clone(), true),
    };
    Ok(ResolvedEndpoints {
        from_id: Some(from_id),
        to_id,
        from_is_wc,
        to_is_wc,
    })
}
