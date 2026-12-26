//! `ord restore [--from R] [--force] [P...]` (Requirement 11.5).

use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

pub(crate) use pqvcs_cli_engine::commands::restore_paths::{
    apply_restore_paths, resolve_restore_path, resolve_restore_paths, RestoreResolver,
};

use crate::commands::dry_run::{
    compute_wc_diff, render_dry_run_preview, run_dry_run, write_wc_diff_fields,
};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout::{self, CheckoutReport};
use crate::wc::tree::TreeCache;

use super::integrate::load_change;
use super::save::{id_prefix, paths_for_repo, print_snapshot_warnings, write_stdout};
use super::RunContext;

/// Stable schema tag for `ord restore --json` payloads.
pub(crate) const RESTORE_JSON_SCHEMA: &str = "pqvcs/restore/v1";

/// Arguments of `ord restore`.
#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// The revision to take files from (default `@-`, the parent).
    #[arg(long)]
    pub from: Option<String>,
    /// Allow restore during an active Git operation (overrides the Git-operation guard).
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Show what restore would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// The paths to restore (default: every path).
    pub paths: Vec<PathBuf>,
}

struct RestorePlan {
    current: Change,
    target_tree: ObjectId,
    resolved_paths: Vec<Vec<u8>>,
    source_label: String,
}

/// Takes paths from another revision and checks them out.
pub fn restore(args: &RestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    if args.dry_run {
        return restore_dry_run(args, ctx);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    super::bisect::refuse_bisect_in_progress(&repo)?;
    super::undo::refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    if let Some(from_expr) = args.from.as_deref()
        && let Some(view_id) = idx.current_view()
    {
        let current_view = load_view(repo.store(), view_id)?;
        if let Ok(source_revision) =
            revset::resolve_with(&repo, repo.store(), &idx, Some(&current_view), from_expr)
            && source_revision == *repo.workspace_working_copy(&current_view)?
        {
            return Err(CliError::RestoreFromWorkingCopy);
        }
    }
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "restore needs the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let plan = plan_restore(
        &repo,
        repo.store(),
        &idx,
        &view,
        args.from.as_deref(),
        &paths,
    )?;

    let active_wc = repo.workspace_working_copy(&view)?.clone();
    let restored_change = Change {
        id: plan.current.id,
        parents: plan.current.parents.clone(),
        predecessors: vec![active_wc],
        tree: plan.target_tree.clone(),
        description: plan.current.description.clone(),
        time: SystemClock.now(),
    };
    let restored = repo.store().put(&restored_change.encode()?)?;
    let next_view =
        view.with_workspace_revision(repo.workspace_name().as_bytes(), restored.clone())?;

    checkout::begin(&repo, &plan.current.tree, &plan.target_tree)?;
    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::RESTORE,
        &next_view,
        std::slice::from_ref(&restored),
        None,
    )?;
    let (report, wc_state) = match checkout::checkout_with_state(
        &repo,
        &mut idx,
        &signer,
        &plan.current.tree,
        &plan.target_tree,
        bridge.take_wc_state(),
    ) {
        Ok(res) => res,
        Err(source) => {
            return Err(CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })
        }
    };
    bridge.set_wc_state(wc_state);
    if ctx.is_json() {
        let from_label = args.from.as_deref().unwrap_or(&plan.source_label);
        let out = json::success_stream("restore", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", RESTORE_JSON_SCHEMA);
                obj.field_bool("dry_run", false);
                obj.field_str("op_id", &op.render());
                obj.field_str("from", from_label);
                obj.field_str("working_copy", &restored.render());
                obj.field_array("paths", |arr| {
                    for p in &plan.resolved_paths {
                        arr.str(&String::from_utf8_lossy(p));
                    }
                });
                obj.field_object("checkout", |co| {
                    co.field_u64("written", report.written.len() as u64);
                    co.field_u64("removed", report.removed.len() as u64);
                    co.field_u64("rescued", report.rescued.len() as u64);
                    co.field_u64("unmaterialized", report.unmaterialized.len() as u64);
                    co.field_u64("pending", report.pending.len() as u64);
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
    let text = render_restore(&plan.resolved_paths, &report);
    write_stdout(ctx, &text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord restore --dry-run`. Opens under the shared lock
/// and never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the
/// working copy.
fn restore_dry_run(args: &RestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord restore", |state| {
        let paths = paths_for_repo(state.repo, ctx.work_dir(), &args.paths)?;
        let view = state.effective_view()?;
        let plan = plan_restore(
            state.repo,
            state.overlay,
            state.idx,
            &view,
            args.from.as_deref(),
            &paths,
        )?;
        if ctx.is_json() {
            let from_label = args.from.as_deref().unwrap_or(&plan.source_label);
            let wc_diff = compute_wc_diff(state.overlay, &plan.current.tree, &plan.target_tree)?;
            let out = json::success_stream("restore", 384, |w| {
                w.object(|obj| {
                    obj.field_str("schema", RESTORE_JSON_SCHEMA);
                    obj.field_bool("dry_run", true);
                    obj.field_str("from", from_label);
                    obj.field_array("paths", |arr| {
                        for p in &plan.resolved_paths {
                            arr.str(&String::from_utf8_lossy(p));
                        }
                    });
                    write_wc_diff_fields(obj, &wc_diff);
                });
            });
            return write_stdout(ctx, &out);
        }
        let header = if plan.resolved_paths.is_empty() {
            format!("would restore all paths from {}", plan.source_label)
        } else {
            format!(
                "would restore {} {} from {}",
                plan.resolved_paths.len(),
                if plan.resolved_paths.len() == 1 {
                    "path"
                } else {
                    "paths"
                },
                plan.source_label,
            )
        };
        let out = render_dry_run_preview(
            state.overlay,
            &header,
            &plan.current.tree,
            &plan.target_tree,
            ctx.presentation().style(),
        )?;
        write_stdout(ctx, &out)
    })
}

fn plan_restore(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    from: Option<&str>,
    paths: &[Vec<u8>],
) -> Result<RestorePlan, CliError> {
    let active_wc = repo.workspace_working_copy(view)?;
    let current = load_change(store, active_wc)?;
    let (source_tree, source_label) = match from {
        Some(from_expr) => {
            let source_revision = revset::resolve_with(repo, store, idx, Some(view), from_expr)?;
            if source_revision == *active_wc {
                return Err(CliError::RestoreFromWorkingCopy);
            }
            (
                load_change(store, &source_revision)?.tree,
                escape(from_expr.as_bytes()),
            )
        }
        None if current.parents.is_empty() => (
            super::integrate::empty_tree_id(store)?,
            "empty tree".to_owned(),
        ),
        None => {
            let source_revision = revset::resolve_with(repo, store, idx, Some(view), "@-")?;
            if source_revision == *active_wc {
                return Err(CliError::RestoreFromWorkingCopy);
            }
            (load_change(store, &source_revision)?.tree, "@-".to_owned())
        }
    };

    let (target_tree, resolved_paths) = if paths.is_empty() {
        (source_tree, Vec::new())
    } else {
        let mut cache = TreeCache::new(store);
        let folding = repo.config().name_folding();
        let mut resolver = RestoreResolver::new();
        let resolved_paths = resolve_restore_paths(
            &mut resolver,
            &mut cache,
            &current.tree,
            &source_tree,
            paths,
            folding,
        )?;
        let target_tree =
            apply_restore_paths(&mut cache, &current.tree, &source_tree, &resolved_paths)?;
        (target_tree, resolved_paths)
    };
    Ok(RestorePlan {
        current,
        target_tree,
        resolved_paths,
        source_label,
    })
}

fn render_restore(paths: &[Vec<u8>], report: &CheckoutReport) -> String {
    let mut out = String::new();
    if paths.is_empty() {
        out.push_str("restored all paths\n");
    } else {
        for path in paths {
            if path.is_empty() {
                out.push_str("restored .\n");
            } else {
                out.push_str("restored ");
                out.push_str(&escape(path));
                out.push('\n');
            }
        }
    }
    for rescue in &report.rescues {
        let change: String = rescue.change.render().chars().take(8).collect();
        out.push_str(&format!(
            "rescued {} files into {change}\n",
            rescue.paths.len()
        ));
    }
    for path in &report.unmaterialized {
        out.push_str("unmaterialized ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    for path in &report.pending {
        out.push_str("pending ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    out
}
