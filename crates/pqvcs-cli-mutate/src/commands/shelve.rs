//! `ord shelve {push, list, show, apply, pop, drop}`: park and reapply
//! uncommitted working-copy edits as named local shelves under
//! `.ord/shelves/<name>.json`.

use std::fmt::Write as _;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ConflictOrigin, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::diff::{
    compute_tree_diffs, render_patches_styled_with_options, render_stat_entries_styled,
    render_stat_summary_styled, write_diff_files, write_diff_summary, DiffDetail, DiffOptions,
    PatchRenderMode,
};
use super::dry_run::{render_dry_run_preview, run_dry_run};
use super::file_diff::DEFAULT_CONTEXT_LINES;
use super::integrate::{empty_tree_id, load_change};
use super::restore::{apply_restore_paths, resolve_restore_path};
use super::save::{id_prefix, paths_for_repo, print_snapshot_warnings, write_stdout};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::record;
use crate::repo::{LockMode, Repo};
use crate::term::{format_timestamp, print_paged};
use crate::wc::checkout;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

pub use super::shelve_store::collect_gc_roots;
use super::shelve_store::{
    delete_shelf, load_all_shelves, load_shelf, shelf_exists, validate_shelf_name, write_shelf,
    ShelfManifest, SHELF_SCHEMA,
};

/// Subcommands of `ord shelve`.
#[derive(Debug, Subcommand)]
pub enum ShelveCommand {
    /// Snapshot uncommitted edits into a named local shelf and restore the working copy to `@-`.
    Push(ShelvePushArgs),
    /// List active local shelves in deterministic order.
    List(ShelveListArgs),
    /// Show the diff stored in a local shelf.
    Show(ShelveShowArgs),
    /// Reapply a local shelf onto the working copy using 3-way merge (keeping the shelf).
    Apply(ShelveApplyArgs),
    /// Reapply a local shelf using 3-way merge and drop it if the merge is conflict-free.
    Pop(ShelvePopArgs),
    /// Delete a local shelf manifest.
    Drop(ShelveDropArgs),
}

/// Arguments of `ord shelve push`.
#[derive(Debug, Args)]
pub struct ShelvePushArgs {
    /// Name for the new local shelf.
    pub(crate) name: String,
    /// Optional human-readable description for the shelf.
    #[arg(short = 'm', long = "message", value_name = "TEXT")]
    pub(crate) message: Option<String>,
    /// Allow shelving during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub(crate) force: bool,
    /// Preview what would be shelved without writing a shelf or modifying the working copy.
    #[arg(short = 'n', long)]
    pub(crate) dry_run: bool,
    /// Optional paths to shelve (default: all modified paths).
    #[arg(value_name = "PATH")]
    pub(crate) paths: Vec<PathBuf>,
}

/// Arguments of `ord shelve list`.
#[derive(Debug, Args)]
pub struct ShelveListArgs {}

/// Arguments of `ord shelve show`.
#[derive(Debug, Args)]
pub struct ShelveShowArgs {
    /// Name of the shelf to inspect.
    pub(crate) name: String,
    /// Show per-file change kinds and line counts instead of unified hunks.
    #[arg(long)]
    pub(crate) stat: bool,
    /// Number of unchanged context lines around each unified diff hunk.
    #[arg(
        short = 'U',
        long = "context",
        value_name = "N",
        default_value_t = DEFAULT_CONTEXT_LINES
    )]
    pub(crate) context: usize,
}

/// Arguments of `ord shelve apply`.
#[derive(Debug, Args)]
pub struct ShelveApplyArgs {
    /// Name of the shelf to apply.
    pub(crate) name: String,
    /// Allow applying during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub(crate) force: bool,
    /// Preview the 3-way merge without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub(crate) dry_run: bool,
}

/// Arguments of `ord shelve pop`.
#[derive(Debug, Args)]
pub struct ShelvePopArgs {
    /// Name of the shelf to pop.
    pub(crate) name: String,
    /// Allow popping during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub(crate) force: bool,
    /// Preview the 3-way merge without modifying the repository, working copy, or shelf.
    #[arg(short = 'n', long)]
    pub(crate) dry_run: bool,
}

/// Arguments of `ord shelve drop`.
#[derive(Debug, Args)]
pub struct ShelveDropArgs {
    /// Name of the shelf to delete.
    pub(crate) name: String,
    /// Allow dropping during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub(crate) force: bool,
    /// Preview dropping the shelf without deleting the manifest.
    #[arg(short = 'n', long)]
    pub(crate) dry_run: bool,
}

/// Dispatches an `ord shelve` subcommand.
pub fn shelve(command: &ShelveCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        ShelveCommand::Push(args) => push(args, ctx),
        ShelveCommand::List(args) => list(args, ctx),
        ShelveCommand::Show(args) => show(args, ctx),
        ShelveCommand::Apply(args) => apply_or_pop(
            &args.name,
            args.force,
            args.dry_run,
            ctx.is_json(),
            false,
            ctx,
        ),
        ShelveCommand::Pop(args) => apply_or_pop(
            &args.name,
            args.force,
            args.dry_run,
            ctx.is_json(),
            true,
            ctx,
        ),
        ShelveCommand::Drop(args) => drop_shelf(args, ctx),
    }
}

struct PushPlan {
    current: Change,
    base_tree: ObjectId,
    shelf_tree: ObjectId,
    restore_target_tree: ObjectId,
    stored_paths: Option<Vec<String>>,
}

fn plan_push(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    paths: &[Vec<u8>],
) -> Result<PushPlan, CliError> {
    let current = load_change(store, &view.working_copy)?;
    let base_tree = match current.parents.first() {
        Some(parent_id) => load_change(store, parent_id)?.tree,
        None => empty_tree_id(store)?,
    };

    if paths.is_empty() {
        if current.tree == base_tree {
            return Err(CliError::Shelve("nothing to shelve".to_owned()));
        }
        return Ok(PushPlan {
            shelf_tree: current.tree.clone(),
            restore_target_tree: base_tree.clone(),
            current,
            base_tree,
            stored_paths: None,
        });
    }

    let mut cache = TreeCache::new(store);
    let folding = repo.config().name_folding();
    let mut resolved_paths = Vec::with_capacity(paths.len());
    for path in paths {
        resolved_paths.push(resolve_restore_path(
            &mut cache,
            &current.tree,
            &base_tree,
            path,
            folding,
        )?);
    }

    let shelf_tree = apply_restore_paths(&mut cache, &base_tree, &current.tree, &resolved_paths)?;
    if shelf_tree == base_tree {
        return Err(CliError::Shelve("nothing to shelve".to_owned()));
    }
    let restore_target_tree =
        apply_restore_paths(&mut cache, &current.tree, &base_tree, &resolved_paths)?;

    let mut stored_paths = Vec::with_capacity(resolved_paths.len());
    for p in &resolved_paths {
        let s = std::str::from_utf8(p).map_err(|_| {
            CliError::Shelve(format!(
                "path '{}' is not valid UTF-8 and cannot be recorded in a shelf manifest",
                escape(p)
            ))
        })?;
        stored_paths.push(s.to_owned());
    }

    Ok(PushPlan {
        current,
        base_tree,
        shelf_tree,
        restore_target_tree,
        stored_paths: Some(stored_paths),
    })
}

fn push(args: &ShelvePushArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_shelf_name(&args.name)?;
    if args.dry_run {
        return push_dry_run(args, ctx);
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    if shelf_exists(&repo, &args.name)? {
        return Err(CliError::Shelve(format!(
            "shelf '{}' already exists; drop it first or choose a different name",
            escape(args.name.as_bytes())
        )));
    }

    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let now = SystemClock.now();
    let signer = LazySigner::new(&repo, &key_store, now)?.with_notice(ctx.stderr_writer());
    let paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "shelve push needs the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let plan = plan_push(&repo, repo.store(), &view, &paths)?;

    let manifest = ShelfManifest {
        name: args.name.clone(),
        message: args.message.clone(),
        created_at: now,
        base_tree: plan.base_tree.clone(),
        shelf_tree: plan.shelf_tree.clone(),
        paths: plan.stored_paths.clone(),
    };
    // Persist the shelf manifest atomically before restoring the working copy.
    write_shelf(&repo, &manifest)?;

    let restored_change = Change {
        id: plan.current.id,
        parents: plan.current.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: plan.restore_target_tree.clone(),
        description: plan.current.description.clone(),
        time: now,
    };
    let restored = repo.store().put(&restored_change.encode()?)?;
    let next_view = View::new_with_tags(
        restored.clone(),
        view.branches().to_vec(),
        view.tags().to_vec(),
    )?;

    checkout::begin(&repo, &plan.current.tree, &plan.restore_target_tree)?;
    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::RESTORE,
        &next_view,
        std::slice::from_ref(&restored),
        None,
    )?;
    let (_, wc_state) = match checkout::checkout_with_state(
        &repo,
        &mut idx,
        &signer,
        &plan.current.tree,
        &plan.restore_target_tree,
        bridge.take_wc_state(),
    ) {
        Ok(res) => res,
        Err(source) => {
            return Err(CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
        }
    };
    bridge.set_wc_state(wc_state);

    let print_res = if ctx.is_json() {
        json::print_success_stream(ctx, "shelve push", |w| {
            w.object(|obj| {
                obj.field_bool("dry_run", false);
                obj.field_object("shelf", |shelf_obj| manifest.write_json(shelf_obj));
            });
        })
    } else {
        let output = match &manifest.message {
            Some(msg) => format!(
                "shelved {}: {}\n",
                escape(manifest.name.as_bytes()),
                escape(msg.as_bytes())
            ),
            None => format!("shelved {}\n", escape(manifest.name.as_bytes())),
        };
        write_stdout(ctx, &output)
    };

    print_res
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn push_dry_run(args: &ShelvePushArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord shelve push", |state| {
        if shelf_exists(state.repo, &args.name)? {
            return Err(CliError::Shelve(format!(
                "shelf '{}' already exists; drop it first or choose a different name",
                escape(args.name.as_bytes())
            )));
        }
        let paths = paths_for_repo(state.repo, ctx.work_dir(), &args.paths)?;
        let view = state.effective_view()?;
        let plan = plan_push(state.repo, state.overlay, &view, &paths)?;
        if ctx.is_json() {
            let created_at = SystemClock.now();
            return json::print_success_stream(ctx, "shelve push", |w| {
                w.object(|obj| {
                    obj.field_bool("dry_run", true);
                    obj.field_object("shelf", |shelf_obj| {
                        shelf_obj.field_str("base_tree", &plan.base_tree.render());
                        shelf_obj.field_u64("created_at", created_at);
                        if let Some(msg) = &args.message {
                            shelf_obj.field_str("message", msg);
                        }
                        shelf_obj.field_str("name", &args.name);
                        if let Some(p) = &plan.stored_paths {
                            shelf_obj.field_array("paths", |arr| {
                                for path in p {
                                    arr.str(path);
                                }
                            });
                        }
                        shelf_obj.field_str("schema", SHELF_SCHEMA);
                        shelf_obj.field_str("shelf_tree", &plan.shelf_tree.render());
                    });
                });
            });
        }
        let header = format!(
            "would shelve {} and restore working copy",
            escape(args.name.as_bytes())
        );
        let preview = render_dry_run_preview(
            state.overlay,
            &header,
            &plan.current.tree,
            &plan.restore_target_tree,
            ctx.presentation().style(),
        )?;
        write_stdout(ctx, &preview)
    })
}

fn list(_args: &ShelveListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo_without_oplog_check(LockMode::Read)?;
    let shelves = load_all_shelves(&repo)?;

    if ctx.is_json() {
        return json::print_success_stream(ctx, "shelve list", |w| {
            w.object(|obj| {
                obj.field_array("shelves", |arr| {
                    for shelf in &shelves {
                        arr.object(|shelf_obj| shelf.write_json(shelf_obj));
                    }
                });
            });
        });
    }

    let now_ms = SystemClock.now();
    let time_mode = ctx.presentation().time;
    let mut out = String::new();
    for shelf in &shelves {
        let ts = format_timestamp(shelf.created_at, time_mode, now_ms);
        let _ = write!(out, "{}  {ts}", escape(shelf.name.as_bytes()));
        if let Some(msg) = &shelf.message
            && !msg.is_empty()
        {
            out.push_str("  ");
            out.push_str(&escape(msg.as_bytes()));
        }
        out.push('\n');
    }
    write_stdout(ctx, &out)
}

fn show(args: &ShelveShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_shelf_name(&args.name)?;
    let repo = ctx.open_repo_without_oplog_check(LockMode::Read)?;
    let shelf = load_shelf(&repo, &args.name)?;

    let include_patch = !args.stat;
    let options = DiffOptions {
        context: args.context,
        detail: if include_patch {
            DiffDetail::FullPatch
        } else {
            DiffDetail::StatsOnly
        },
        word_diff: false,
        find_renames: None,
        find_copies: None,
    };
    let diffs = compute_tree_diffs(
        repo.store(),
        Some(&shelf.base_tree),
        &shelf.shelf_tree,
        &[],
        repo.config().case_insensitive,
        options,
    )?;

    if ctx.is_json() {
        return json::print_success_stream(ctx, "shelve show", |w| {
            w.object(|obj| {
                obj.field_object("shelf", |shelf_obj| shelf.write_json(shelf_obj));
                obj.field_array("files", |arr| write_diff_files(arr, &diffs, include_patch));
                obj.field_object("summary", |summary| write_diff_summary(summary, &diffs));
            });
        });
    }

    let now_ms = SystemClock.now();
    let presentation = ctx.presentation();
    let style = presentation.style();
    let mut out = String::new();
    let _ = writeln!(out, "Shelf:   {}", escape(shelf.name.as_bytes()));
    let _ = writeln!(
        out,
        "Created: {}",
        format_timestamp(shelf.created_at, presentation.time, now_ms)
    );
    if let Some(msg) = &shelf.message {
        let _ = writeln!(out, "Message: {}", escape(msg.as_bytes()));
    }
    if let Some(paths) = &shelf.paths {
        let joined: Vec<String> = paths.iter().map(|p| escape(p.as_bytes())).collect();
        let _ = writeln!(out, "Paths:   {}", joined.join(", "));
    }
    out.push('\n');
    if args.stat {
        if diffs.is_empty() {
            let _ = writeln!(out, "no changes");
        } else {
            render_stat_entries_styled(&mut out, &diffs, "", style);
            render_stat_summary_styled(&mut out, &diffs, style);
        }
    } else {
        render_patches_styled_with_options(
            &mut out,
            &diffs,
            style,
            false,
            PatchRenderMode::from_context(ctx),
        );
    }
    print_paged(&out, presentation)
}

fn apply_or_pop(
    name: &str,
    force: bool,
    dry_run: bool,
    as_json: bool,
    drop_on_clean: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    validate_shelf_name(name)?;
    let cmd_name = if drop_on_clean {
        "shelve pop"
    } else {
        "shelve apply"
    };
    if dry_run {
        return apply_or_pop_dry_run(name, force, as_json, drop_on_clean, cmd_name, ctx);
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, force)?;
    let shelf = load_shelf(&repo, name)?;

    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let now = SystemClock.now();
    let signer = LazySigner::new(&repo, &key_store, now)?.with_notice(ctx.stderr_writer());
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "shelve apply needs the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let current = load_change(repo.store(), &view.working_copy)?;

    let merged = tree_merge::merge_trees(
        repo.store(),
        repo.config().hash,
        &shelf.base_tree,
        &current.tree,
        &shelf.shelf_tree,
        ConflictOrigin::Merge,
    )?;

    let mut recorded_op: Option<ObjectId> = None;
    if merged.tree != current.tree {
        let updated_change = Change {
            id: current.id,
            parents: current.parents.clone(),
            predecessors: vec![view.working_copy.clone()],
            tree: merged.tree.clone(),
            description: current.description.clone(),
            time: now,
        };
        let updated = repo.store().put(&updated_change.encode()?)?;
        let next_view = View::new_with_tags(
            updated.clone(),
            view.branches().to_vec(),
            view.tags().to_vec(),
        )?;

        checkout::begin(&repo, &current.tree, &merged.tree)?;
        let op = record(
            &repo,
            &mut idx,
            signer.resolve()?,
            op_type::RESTORE,
            &next_view,
            std::slice::from_ref(&updated),
            None,
        )?;
        let (_, wc_state) = match checkout::checkout_with_state(
            &repo,
            &mut idx,
            &signer,
            &current.tree,
            &merged.tree,
            bridge.take_wc_state(),
        ) {
            Ok(res) => res,
            Err(source) => {
                return Err(CliError::RecordedThenFailed {
                    op: id_prefix(&op),
                    source: Box::new(source),
                });
            }
        };
        bridge.set_wc_state(wc_state);
        recorded_op = Some(op);
    }

    let dropped = if drop_on_clean && merged.conflicts.is_empty() {
        delete_shelf(&repo, name)?;
        true
    } else {
        false
    };

    let conflict_strings: Vec<String> = merged.conflicts.iter().map(|p| escape(p)).collect();
    let print_res = if as_json {
        json::print_success_stream(ctx, cmd_name, |w| {
            w.object(|obj| {
                obj.field_bool("dry_run", false);
                obj.field_str("name", &shelf.name);
                obj.field_bool("dropped", dropped);
                obj.field_str("merged_tree", &merged.tree.render());
                obj.field_array("conflicts", |arr| {
                    for path in &conflict_strings {
                        arr.str(path);
                    }
                });
            });
        })
    } else {
        let mut text = String::new();
        let verb = if dropped { "popped" } else { "applied" };
        let _ = writeln!(text, "{verb} shelf {}", escape(shelf.name.as_bytes()));
        if !conflict_strings.is_empty() {
            let _ = writeln!(
                text,
                "conflicts in {} {}:",
                conflict_strings.len(),
                if conflict_strings.len() == 1 {
                    "path"
                } else {
                    "paths"
                }
            );
            for path in &conflict_strings {
                let _ = writeln!(text, "  {path}");
            }
            if drop_on_clean {
                let _ = writeln!(
                    text,
                    "kept shelf {} because conflicts occurred; run 'ord resolve' and then 'ord shelve drop {}'",
                    escape(shelf.name.as_bytes()),
                    escape(shelf.name.as_bytes()),
                );
            } else {
                let _ = writeln!(text, "run 'ord resolve' to resolve conflicts");
            }
        }
        write_stdout(ctx, &text)
    };

    let finish_res = print_res
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)));
    match (finish_res, recorded_op) {
        (Ok(()), _) => Ok(()),
        (Err(source), Some(op)) => Err(CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        }),
        (Err(source), None) => Err(source),
    }
}

fn apply_or_pop_dry_run(
    name: &str,
    force: bool,
    as_json: bool,
    drop_on_clean: bool,
    cmd_name: &'static str,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let label = if drop_on_clean {
        "ord shelve pop"
    } else {
        "ord shelve apply"
    };
    run_dry_run(ctx, force, label, |state| {
        let shelf = load_shelf(state.repo, name)?;
        let view = state.effective_view()?;
        let current = load_change(state.overlay, &view.working_copy)?;
        let merged = tree_merge::merge_trees(
            state.overlay,
            state.repo.config().hash,
            &shelf.base_tree,
            &current.tree,
            &shelf.shelf_tree,
            ConflictOrigin::Merge,
        )?;
        let would_drop = drop_on_clean && merged.conflicts.is_empty();
        let conflict_strings: Vec<String> = merged.conflicts.iter().map(|p| escape(p)).collect();

        if as_json {
            return json::print_success_stream(ctx, cmd_name, |w| {
                w.object(|obj| {
                    obj.field_bool("dry_run", true);
                    obj.field_str("name", &shelf.name);
                    obj.field_bool("dropped", false);
                    obj.field_bool("would_drop", would_drop);
                    obj.field_str("merged_tree", &merged.tree.render());
                    obj.field_array("conflicts", |arr| {
                        for path in &conflict_strings {
                            arr.str(path);
                        }
                    });
                });
            });
        }

        let header = if would_drop {
            format!(
                "would apply and drop shelf {}",
                escape(shelf.name.as_bytes())
            )
        } else if drop_on_clean {
            format!(
                "would apply shelf {} (would keep shelf due to conflicts)",
                escape(shelf.name.as_bytes())
            )
        } else {
            format!("would apply shelf {}", escape(shelf.name.as_bytes()))
        };
        let mut out = render_dry_run_preview(
            state.overlay,
            &header,
            &current.tree,
            &merged.tree,
            ctx.presentation().style(),
        )?;
        if !conflict_strings.is_empty() {
            let _ = writeln!(out, "conflicts ({}):", conflict_strings.len());
            for path in &conflict_strings {
                let _ = writeln!(out, "  {path}");
            }
        }
        write_stdout(ctx, &out)
    })
}

fn drop_shelf(args: &ShelveDropArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_shelf_name(&args.name)?;
    if args.dry_run {
        let repo = ctx.open_repo_without_oplog_check(LockMode::Read)?;
        refuse_git_in_progress(&repo, args.force)?;
        let shelf = load_shelf(&repo, &args.name)?;
        if ctx.is_json() {
            return json::print_success_stream(ctx, "shelve drop", |w| {
                w.object(|obj| {
                    obj.field_bool("dry_run", true);
                    obj.field_str("name", &shelf.name);
                    obj.field_bool("dropped", false);
                });
            });
        }
        return write_stdout(
            ctx,
            &format!("would drop shelf {}\n", escape(shelf.name.as_bytes())),
        );
    }

    let repo = ctx.open_repo_without_oplog_check(LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    // Verify the shelf exists (and report a clear error if missing).
    let _ = load_shelf(&repo, &args.name)?;
    delete_shelf(&repo, &args.name)?;

    if ctx.is_json() {
        return json::print_success_stream(ctx, "shelve drop", |w| {
            w.object(|obj| {
                obj.field_bool("dry_run", false);
                obj.field_str("name", &args.name);
                obj.field_bool("dropped", true);
            });
        });
    }
    write_stdout(
        ctx,
        &format!("dropped shelf {}\n", escape(args.name.as_bytes())),
    )
}
