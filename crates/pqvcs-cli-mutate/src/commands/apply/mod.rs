//! `ord apply [OPTIONS] [PATCH...]` — native zero-dependency unified diff
//! application with read-only `--check`/`--dry-run`, agent scope enforcement,
//! `--3way` conflict fallback, `--save`, and `--json`.

pub(crate) use pqvcs_cli_engine::commands::apply_core::{binary, hunk, parser};
mod plan;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::agent::enforce_agent_scope;
use crate::commands::dry_run::run_dry_run;
use crate::commands::integrate::after_snapshot;
use crate::commands::save::{
    id_prefix, print_snapshot_warnings, stage_save_objects_in_batch, write_stdout,
};
use crate::commands::undo::refuse_git_in_progress;
use crate::commands::RunContext;
use crate::display::{escape, escape_cow};
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json::{self, JsonObject, JsonSink};
use crate::keys::{ensure_key_store_outside_repo, LazySigner};
use crate::ops::record;
use crate::repo::LockMode;
use crate::wc::checkout;

use self::parser::{parse_patch, FilePatch};
use self::plan::plan_apply;

const CHANGE_PREFIX_CHARS: usize = 8;

/// Arguments of `ord apply`.
#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// Strip <N> leading path components from patch file paths (default: 1).
    #[arg(short = 'p', long = "strip", default_value_t = 1, value_name = "N")]
    pub strip: usize,
    /// Apply the patch in reverse (invert additions and deletions).
    #[arg(long)]
    pub reverse: bool,
    /// Check whether the patch applies cleanly without modifying the repository or working copy.
    #[arg(long)]
    pub check: bool,
    /// Preview planned file changes without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Fall back to 3-way merge when hunks do not match exactly, recording unresolved hunks as conflicts.
    #[arg(long = "3way")]
    pub three_way: bool,
    /// Describe and save the applied change in a single signed save operation.
    #[arg(long)]
    pub save: bool,
    /// Description for the saved change (requires `--save`).
    #[arg(short = 'm', long = "message", value_name = "TEXT", requires = "save")]
    pub message: Option<String>,
    /// Skip pre-save hooks when `--save` is used (allowed for human device signers only; refused in `ord agent` runs).
    #[arg(long, requires = "save")]
    pub no_verify: bool,
    /// Allow apply during an active Git operation (overrides the Git-operation guard).
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Patch file(s) to apply (`-` or omitted reads standard input).
    #[arg(value_name = "PATCH")]
    pub patches: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileOutcomeStatus {
    Created,
    Modified,
    Deleted,
    Renamed,
    Copied,
    Conflicted,
}

impl FileOutcomeStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
            Self::Renamed => "renamed",
            Self::Copied => "copied",
            Self::Conflicted => "conflicted",
        }
    }
}

#[derive(Debug, Clone)]
struct FileOutcome {
    path: Vec<u8>,
    old_path: Option<Vec<u8>>,
    status: FileOutcomeStatus,
    hunks: usize,
    binary: bool,
}

#[derive(Debug)]
struct ApplyPlan {
    current: Change,
    target_tree: ObjectId,
    files: Vec<FileOutcome>,
    conflicts: Vec<Vec<u8>>,
    hunks_applied: usize,
    hunks_conflicted: usize,
}

/// Applies one or more unified diff patches to the working copy.
pub fn apply(args: &ApplyArgs, ctx: &RunContext) -> Result<(), CliError> {
    let raw_inputs = read_patch_inputs(args, ctx)?;
    let patches = parse_all_patches(&raw_inputs, args.strip, args.reverse)?;
    let target_paths = collect_target_paths(&patches);

    if args.check || args.dry_run {
        return apply_dry_run(args, ctx, &patches, &target_paths);
    }

    let key_store = crate::keys::device_key_store()?;
    let mut repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;

    let now = SystemClock.now();
    let verified_key_store = ensure_key_store_outside_repo(repo.root(), &key_store)?;
    let signer_preview = LazySigner::from_verified(&repo, verified_key_store.clone(), now)?;
    if signer_preview.is_agent() {
        enforce_agent_scope(&repo, signer_preview.resolve()?, &target_paths, now)?;
    }

    let mut resolved_message = args.message.clone();
    if args.save {
        let signer_kind = if signer_preview.is_agent() {
            crate::hooks::SignerKind::Agent
        } else {
            crate::hooks::SignerKind::Device
        };
        drop(signer_preview);
        if args.no_verify {
            if signer_kind == crate::hooks::SignerKind::Agent {
                return Err(CliError::AgentNoVerify);
            }
            ctx.write_warning("skipping pre-save hooks (--no-verify)");
        } else {
            let colocated = crate::git::colocate::is_colocated(&repo);
            if crate::hooks::has_save_hooks(repo.root(), repo.config(), colocated)? {
                let repo_root = repo.root().to_path_buf();
                let config = repo.config().clone();
                drop(repo);
                crate::hooks::run_pre_save(&repo_root, &config, colocated, signer_kind)?;
                let initial = resolved_message.as_deref().unwrap_or("");
                let source = resolved_message.as_deref().map(|_| "message");
                let prepared = crate::hooks::run_prepare_commit_msg(
                    &repo_root,
                    &config,
                    colocated,
                    signer_kind,
                    initial,
                    source,
                )?;
                let final_msg = crate::hooks::run_commit_msg(
                    &repo_root,
                    &config,
                    colocated,
                    signer_kind,
                    &prepared,
                )?;
                if !final_msg.is_empty() || resolved_message.is_some() {
                    resolved_message = Some(final_msg);
                }
                repo = ctx.open_repo(LockMode::Write)?;
                refuse_git_in_progress(&repo, args.force)?;
            }
        }
    }

    let mut idx = super::open_index_write(&repo)?;
    let signer = LazySigner::from_verified(&repo, verified_key_store, SystemClock.now())?
        .with_notice(ctx.stderr_writer());
    if signer.is_agent() {
        enforce_agent_scope(&repo, signer.resolve()?, &target_paths, SystemClock.now())?;
    }

    let (report, mut bridge) =
        super::prepare(&repo, &mut idx, &signer, signer.verified_key_store(), &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "apply needs the init operation first",
        ))
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e.into()))?;
    let view =
        load_view(repo.store(), &view_id).map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let hash_alg = repo.config().hash;
    let plan = repo
        .with_store_batch(|batch| plan_apply(batch, hash_alg, &view, &patches, args.three_way))
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let old_tree = plan.current.tree.clone();
    let new_tree = plan.target_tree.clone();
    let needs_checkout = old_tree != new_tree;

    let (op, saved_change_id) = if args.save {
        let description = resolved_message
            .as_deref()
            .unwrap_or("")
            .as_bytes()
            .to_vec();
        let save_time = SystemClock.now();
        let updated_current = Change {
            id: plan.current.id,
            parents: plan.current.parents.clone(),
            predecessors: plan.current.predecessors.clone(),
            tree: new_tree.clone(),
            description: plan.current.description.clone(),
            time: plan.current.time,
        };
        let (described, next, next_view) = repo
            .with_store_batch(|batch| {
                stage_save_objects_in_batch(
                    &repo,
                    &idx,
                    batch,
                    &view,
                    &view.working_copy,
                    &updated_current,
                    &description,
                    save_time,
                )
            })
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

        if needs_checkout {
            checkout::begin(&repo, &old_tree, &new_tree)
                .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        }
        let op = record(
            &repo,
            &mut idx,
            signer
                .resolve()
                .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?,
            op_type::SAVE,
            &next_view,
            &[described, next],
            None,
        )
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        let short_change: String = plan
            .current
            .id
            .render()
            .chars()
            .take(CHANGE_PREFIX_CHARS)
            .collect();
        (op, Some(short_change))
    } else {
        let active_wc = repo
            .workspace_working_copy(&view)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?
            .clone();
        let updated_change = Change {
            id: plan.current.id,
            parents: plan.current.parents.clone(),
            predecessors: vec![active_wc],
            tree: new_tree.clone(),
            description: plan.current.description.clone(),
            time: SystemClock.now(),
        };
        let updated_rev = repo
            .store()
            .put(&updated_change.encode().map_err(CliError::from)?)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e.into()))?;
        let next_view = view
            .with_workspace_revision(repo.workspace_name().as_bytes(), updated_rev.clone())
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e.into()))?;

        if needs_checkout {
            checkout::begin(&repo, &old_tree, &new_tree)
                .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        }
        let op = record(
            &repo,
            &mut idx,
            signer
                .resolve()
                .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?,
            op_type::RESTORE,
            &next_view,
            std::slice::from_ref(&updated_rev),
            None,
        )
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        (op, None)
    };

    if needs_checkout {
        let (_, wc_state) = checkout::checkout_with_state(
            &repo,
            &mut idx,
            &signer,
            &old_tree,
            &new_tree,
            bridge.take_wc_state(),
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;
        bridge.set_wc_state(wc_state);
    }

    let write_res = if ctx.is_json() {
        let op_str = op.render();
        json::print_success_stream(ctx, "apply", |w| {
            w.object(|obj| {
                write_apply_json(
                    obj,
                    "apply",
                    args,
                    &plan,
                    Some(op_str.as_str()),
                    saved_change_id.as_deref(),
                );
            });
        })
    } else {
        let output = render_apply_human("applied", args, &plan, saved_change_id.as_deref());
        write_stdout(ctx, &output)
    };

    write_res
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn apply_dry_run(
    args: &ApplyArgs,
    ctx: &RunContext,
    patches: &[FilePatch],
    target_paths: &[Vec<u8>],
) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord apply", |state| {
        if let Ok(key_store) = crate::keys::device_key_store() {
            let now = SystemClock.now();
            if let Ok(signer) = LazySigner::new(state.repo, &key_store, now)
                && signer.is_agent()
            {
                enforce_agent_scope(state.repo, signer.resolve()?, target_paths, now)?;
            }
        }
        let view = state.effective_view()?;
        let plan = plan_apply(
            state.overlay,
            state.repo.config().hash,
            &view,
            patches,
            args.three_way,
        )?;
        let mode = if args.check { "check" } else { "dry_run" };
        let output = if ctx.is_json() {
            render_apply_json(mode, args, &plan, None, None)
        } else {
            let verb = if args.check {
                "check ok"
            } else {
                "would apply"
            };
            render_apply_human(verb, args, &plan, None)
        };
        write_stdout(ctx, &output)
    })
}

fn read_patch_inputs(args: &ApplyArgs, ctx: &RunContext) -> Result<Vec<Vec<u8>>, CliError> {
    if args.patches.is_empty() {
        return Ok(vec![read_stdin_bytes()?]);
    }
    let mut inputs = Vec::with_capacity(args.patches.len());
    let mut stdin_read = false;
    for raw_path in &args.patches {
        if raw_path == Path::new("-") {
            if stdin_read {
                return Err(CliError::Apply(
                    "standard input ('-') may only be specified once".to_owned(),
                ));
            }
            stdin_read = true;
            inputs.push(read_stdin_bytes()?);
        } else {
            let resolved = ctx.resolve_external(raw_path);
            let bytes = fs::read(&resolved).map_err(|source| CliError::Io {
                path: resolved,
                source,
            })?;
            inputs.push(bytes);
        }
    }
    Ok(inputs)
}

fn read_stdin_bytes() -> Result<Vec<u8>, CliError> {
    let mut buf = Vec::new();
    io::stdin()
        .read_to_end(&mut buf)
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<stdin>"),
            source,
        })?;
    Ok(buf)
}

fn parse_all_patches(
    raw_inputs: &[Vec<u8>],
    strip: usize,
    reverse: bool,
) -> Result<Vec<FilePatch>, CliError> {
    let mut all = Vec::new();
    let iter: Box<dyn Iterator<Item = &Vec<u8>>> = if reverse {
        Box::new(raw_inputs.iter().rev())
    } else {
        Box::new(raw_inputs.iter())
    };
    for bytes in iter {
        let mut parsed = parse_patch(bytes, strip, reverse)?;
        all.append(&mut parsed);
    }
    Ok(all)
}

fn collect_target_paths(patches: &[FilePatch]) -> Vec<Vec<u8>> {
    let mut seen = BTreeSet::new();
    for patch in patches {
        seen.insert(patch.path.clone());
        if let Some(ref old_path) = patch.old_path {
            seen.insert(old_path.clone());
        }
    }
    seen.into_iter().collect()
}

fn render_apply_human(
    verb: &str,
    args: &ApplyArgs,
    plan: &ApplyPlan,
    saved_change_id: Option<&str>,
) -> String {
    let mut out = String::new();
    let count = plan.files.len();
    let noun = if count == 1 { "file" } else { "files" };
    if let Some(change_id) = saved_change_id {
        let _ = writeln!(out, "{verb} patch to {count} {noun} (saved {change_id})");
    } else if args.save {
        let _ = writeln!(out, "{verb} patch to {count} {noun} (with --save)");
    } else {
        let _ = writeln!(out, "{verb} patch to {count} {noun}");
    }
    for file in &plan.files {
        let label = match &file.old_path {
            Some(old) => format!("{} -> {}", escape(old), escape(&file.path)),
            None => escape(&file.path),
        };
        if file.binary {
            let _ = writeln!(out, "  {} {} (binary)", file.status.as_str(), label);
        } else {
            let _ = writeln!(
                out,
                "  {} {} ({} {})",
                file.status.as_str(),
                label,
                file.hunks,
                if file.hunks == 1 { "hunk" } else { "hunks" }
            );
        }
    }
    if !plan.conflicts.is_empty() {
        let _ = writeln!(
            out,
            "conflicts ({}) recorded; run 'ord resolve --list' to inspect and resolve:",
            plan.conflicts.len()
        );
        for path in &plan.conflicts {
            let _ = writeln!(out, "  conflict {}", escape(path));
        }
    }
    out
}

fn write_apply_json<S: JsonSink>(
    w: &mut JsonObject<'_, S>,
    mode: &str,
    args: &ApplyArgs,
    plan: &ApplyPlan,
    op_id: Option<&str>,
    saved_change_id: Option<&str>,
) {
    w.field_str("mode", mode);
    w.field_bool("saved", args.save && mode == "apply");
    w.field_bool("three_way", args.three_way);
    w.field_bool("reverse", args.reverse);
    w.field_u64("strip", args.strip as u64);
    w.field_opt_str("op_id", op_id);
    w.field_opt_str("change_id", saved_change_id);
    w.field_u64("hunks_applied", plan.hunks_applied as u64);
    w.field_u64("hunks_conflicted", plan.hunks_conflicted as u64);
    w.field_array("files", |arr| {
        for file in &plan.files {
            arr.object(|obj| {
                obj.field_str("path", &escape_cow(&file.path));
                obj.field_str("status", file.status.as_str());
                obj.field_u64("hunks", file.hunks as u64);
                if let Some(ref old_path) = file.old_path {
                    obj.field_str("old_path", &escape_cow(old_path));
                }
                if file.binary {
                    obj.field_bool("binary", true);
                }
            });
        }
    });
    w.field_array("conflicts", |arr| {
        for path in &plan.conflicts {
            arr.str(&escape_cow(path));
        }
    });
}

fn render_apply_json(
    mode: &str,
    args: &ApplyArgs,
    plan: &ApplyPlan,
    op_id: Option<String>,
    saved_change_id: Option<&str>,
) -> String {
    json::success_stream("apply", 512, |w| {
        w.object(|obj| {
            write_apply_json(obj, mode, args, plan, op_id.as_deref(), saved_change_id);
        });
    })
}
