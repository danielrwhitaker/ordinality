//! `ord save [-m M] [--include P...] [--allow-empty]` (Requirements 11.1 to
//! 11.3).

use std::io::{self, BufRead, IsTerminal};
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_cli_wc::wc::overlay::{DetachedOverlay, ScanOverlayStore};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree};
#[cfg(test)]
use pqvcs_kernel::history::{ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

mod agent_proof;

use super::editor;
use super::file_diff::hunk_select::materialize_selected_tree;
use super::integrate::load_change;
use super::RunContext;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;
use crate::keys::{ensure_key_store_outside_repo, VerifiedKeyStore};
use crate::ops::{record_batch_coalesced, OpIndex, PendingOp};
use crate::proof::{self, AuthorityScope, CaptureInput};
use crate::repo::{LockMode, Repo};
use crate::wc::scan::{RevisionScan, SnapshotReport};

mod format;
mod patch;
mod paths;
mod template;

#[cfg(test)]
use format::format_save_confirmation;
use format::format_save_confirmation_with_verb;
use paths::build_scoped_tree;
pub use paths::paths_for_repo;
#[cfg(test)]
use template::TreeDiffSummary;
use template::{
    build_verbose_diff, diff_trees, save_editor_template, DraftRecoveryGuard, ParentDisplay,
    SaveTemplateContext, TargetBranchDisplay,
};

const CHANGE_PREFIX_CHARS: usize = 8;

/// Stable schema tag for `ord save --json` payloads.
pub(crate) const SAVE_JSON_SCHEMA: &str = "pqvcs/save/v1";

/// Arguments of `ord save`.
#[derive(Debug, Args)]
pub struct SaveArgs {
    /// The description of the saved change.
    #[arg(short = 'm', long = "message")]
    pub message: Option<String>,
    /// Add these files whatever their size.
    #[arg(long, num_args = 1..)]
    pub include: Vec<PathBuf>,
    /// Save even when nothing changed.
    #[arg(long)]
    pub allow_empty: bool,
    /// Skip pre-save hooks (allowed for human device signers only; refused in `ord agent` runs).
    #[arg(long)]
    pub no_verify: bool,
    /// Amend the previous saved change (`@-`) instead of creating a new one.
    #[arg(long)]
    pub amend: bool,
    /// Show the unified diff in the interactive save editor buffer
    /// (populated from the global `-v`/`--verbose` flag on the CLI or set directly in tests).
    #[arg(skip)]
    pub verbose: bool,
    /// Interactively select hunks to save (alias: `-i`/`--interactive`).
    #[arg(
        short = 'p',
        long = "patch",
        short_alias = 'i',
        visible_alias = "interactive"
    )]
    pub patch: bool,
    /// Save only changes under these paths (default: all working-copy changes).
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Describes the working-copy change and starts a new one.
pub fn save(args: &SaveArgs, ctx: &RunContext) -> Result<(), CliError> {
    let key_store = ctx.key_store()?;
    let stdin = io::stdin();
    let mut input = stdin.lock();
    save_with_terminal_and_input(args, ctx, &key_store, stdin.is_terminal(), &mut input)
}

/// Test-only entrypoint allowing integration tests to exercise interactive TTY
/// prompting deterministically without allocating a platform PTY.
#[cfg(any(test, debug_assertions))]
pub fn save_with_terminal_for_test(
    args: &SaveArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
) -> Result<(), CliError> {
    let mut empty: &[u8] = &[];
    save_with_terminal_and_input(args, ctx, key_store, is_terminal, &mut empty)
}

/// Test-only entrypoint allowing integration tests to drive interactive `-p`
/// hunk selection deterministically with scripted input.
#[cfg(any(test, debug_assertions))]
pub fn save_with_terminal_and_input_for_test<R: BufRead>(
    args: &SaveArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
    input: &mut R,
) -> Result<(), CliError> {
    save_with_terminal_and_input(args, ctx, key_store, is_terminal, input)
}

struct PreEditorScan {
    overlay: DetachedOverlay,
    scan: RevisionScan,
    view_id: Option<ObjectId>,
    ops_len: usize,
    wc_state_stamp: Option<(u64, u64)>,
    wc_journal_stamp: Option<(u64, u64)>,
}

fn file_stamp(path: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some((meta.len(), crate::wc::state::mtime_ns(&meta)))
}

fn save_with_terminal_and_input(
    args: &SaveArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    if args.patch && ctx.is_json() {
        return Err(CliError::Editor(
            "ord save -p/--patch cannot be combined with --json".to_owned(),
        ));
    }
    if args.patch && !is_terminal {
        return Err(CliError::Editor(
            "ord save -p/--patch requires an interactive terminal".to_owned(),
        ));
    }
    if ctx.is_json() && args.message.is_none() && !args.amend {
        return Err(CliError::Editor(
            "ord save --json requires -m/--message (cannot launch interactive editor)".to_owned(),
        ));
    }
    let (hunk_selection, patch_pre_scan, patch_pre_tree, patch_verified_key_store) = if args.patch {
        let (sel, pre_scan, pre_tree, verified) =
            patch::prompt_save_hunk_selection(args, ctx, key_store, input)?;
        (Some(sel), Some(pre_scan), Some(pre_tree), Some(verified))
    } else {
        (None, None, None, None)
    };

    let (message, repo, draft_guard, signer_kind, pre_editor_scan, verified_key_store) = if args
        .message
        .is_none()
        && !args.amend
        && is_terminal
    {
        let (
            editor_spec,
            template,
            repo_dir,
            repo_root,
            config,
            colocated,
            signer_kind,
            pre_scan,
            verified_key_store,
        ) = {
            let repo = ctx.open_repo(LockMode::Read)?;
            super::bisect::refuse_bisect_in_progress(&repo)?;
            let (signer_kind, verified_key_store) =
                resolve_signer_kind_with_cached(ctx, &repo, key_store, patch_verified_key_store)?;
            if args.no_verify && signer_kind == crate::hooks::SignerKind::Agent {
                return Err(CliError::AgentNoVerify);
            }

            let idx = super::open_index_read_only(&repo)?;
            let view_id = idx.current_view().cloned();
            let ops_len = idx.ops().len();
            let wc_state_stamp = file_stamp(&crate::wc::state::path(&repo));
            let wc_journal_stamp = file_stamp(&crate::wc::state::journal_path(&repo));
            let include = paths_for_repo(&repo, ctx.work_dir(), &args.include)?;
            let save_paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
            let needs_snapshot_op =
                args.amend || !save_paths.is_empty() || hunk_selection.is_some();
            let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
            let scan = crate::wc::scan::scan_revision_for_save_read_only(
                &repo,
                &idx,
                &include,
                &overlay,
                needs_snapshot_op,
            )?;

            let (view, current) = match &scan.changed {
                Some((snap_view, snap_rev)) => (
                    snap_view.clone(),
                    match scan.working_copy_change() {
                        Some(change) => change.clone(),
                        None => load_change(&overlay, snap_rev)?,
                    },
                ),
                None => {
                    let view_id = view_id.clone().ok_or(KernelError::InvalidParams(
                        "save needs the init operation first",
                    ))?;
                    let view = load_view(&overlay, &view_id)?;
                    let current = load_change(&overlay, repo.workspace_working_copy(&view)?)?;
                    (view, current)
                }
            };
            let parent_change = match current.parents.first() {
                Some(parent) => Some(load_change(&overlay, parent)?),
                None => None,
            };
            let parent_tree = parent_change.as_ref().map(|parent| parent.tree.clone());
            let empty_tree = empty_tree_id(&repo)?;
            let base_tree = parent_tree.as_ref().unwrap_or(&empty_tree);
            let saved_tree = if let Some(ref sel) = hunk_selection {
                materialize_selected_tree(&overlay, repo.config().hash, base_tree, sel)?
            } else {
                build_scoped_tree(&repo, &overlay, base_tree, &current.tree, &save_paths)?
            };
            if saved_tree == *base_tree && !args.allow_empty {
                return Err(CliError::NothingToSave);
            }
            let diff = diff_trees(&overlay, Some(base_tree), &saved_tree, &empty_tree)?;
            let attached = attached_sync_point_branch(&repo, &idx)?;
            let moved_branch = branch_to_move(&view, current.parents.first(), &attached);
            let target_branch = match (&moved_branch, &attached) {
                (Some(name), _) => TargetBranchDisplay::Branch(name.as_slice()),
                (None, SyncPointBranch::Detached) => TargetBranchDisplay::Detached,
                (None, _) => TargetBranchDisplay::None,
            };
            let verbose_diff = if args.verbose || ctx.presentation().verbosity.is_verbose() {
                Some(build_verbose_diff(
                    &overlay,
                    Some(base_tree),
                    &saved_tree,
                    &empty_tree,
                )?)
            } else {
                None
            };
            let template = save_editor_template(&SaveTemplateContext {
                diff: &diff,
                existing_description: &current.description,
                target_branch,
                parent: parent_change.as_ref().map(ParentDisplay::from_change),
                verbose_diff: verbose_diff.as_deref(),
            });
            let editor_spec = editor::resolve_editor_for_repo(&repo)?;
            let colocated = crate::git::colocate::is_colocated(&repo);
            let pre_scan = PreEditorScan {
                overlay: overlay.into_detached(),
                scan,
                view_id,
                ops_len,
                wc_state_stamp,
                wc_journal_stamp,
            };
            (
                editor_spec,
                template,
                repo.dir().to_path_buf(),
                repo.root().to_path_buf(),
                repo.config().clone(),
                colocated,
                signer_kind,
                pre_scan,
                verified_key_store,
            )
        };
        // `repo` and its read lock are dropped before spawning the editor or any hook.
        let (final_message, draft_guard, hooks_ran) = if args.no_verify {
            ctx.write_warning("skipping pre-save hooks (--no-verify)");
            let prompted = editor::prompt_message_with(&editor_spec, &template)?;
            let draft_path = editor::write_draft_message(&repo_dir, &prompted)?;
            (prompted, DraftRecoveryGuard::new(draft_path), false)
        } else {
            let prepared_template = crate::hooks::run_prepare_commit_msg(
                &repo_root,
                &config,
                colocated,
                signer_kind,
                &template,
                None,
            )?;
            let prompted = editor::prompt_message_with(&editor_spec, &prepared_template)?;
            let draft_path = editor::write_draft_message(&repo_dir, &prompted)?;
            let draft_guard = DraftRecoveryGuard::new(draft_path);
            let hooks_ran = crate::hooks::has_pre_save_hooks(&repo_root, &config, colocated)?;
            if hooks_ran {
                crate::hooks::run_pre_save(&repo_root, &config, colocated, signer_kind)?;
            }
            let final_message = crate::hooks::run_commit_msg(
                &repo_root,
                &config,
                colocated,
                signer_kind,
                &prompted,
            )?;
            if final_message != prompted && !final_message.is_empty() {
                editor::write_draft_message(&repo_dir, &final_message)?;
            }
            (final_message, draft_guard, hooks_ran)
        };
        let pre_editor_scan = (!hooks_ran).then_some(pre_scan);
        let repo = ctx.open_repo(LockMode::Write)?;
        (
            Some(final_message),
            repo,
            Some(draft_guard),
            signer_kind,
            pre_editor_scan,
            verified_key_store,
        )
    } else {
        let mut repo = ctx.open_repo(LockMode::Write)?;
        super::bisect::refuse_bisect_in_progress(&repo)?;
        let (signer_kind, verified_key_store) =
            resolve_signer_kind_with_cached(ctx, &repo, key_store, patch_verified_key_store)?;
        let mut resolved_message = args.message.clone();
        let mut hooks_ran = false;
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
                // Drop `repo` and its write lock before running any hook subprocess.
                drop(repo);
                crate::hooks::run_pre_save(&repo_root, &config, colocated, signer_kind)?;
                hooks_ran = true;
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
            }
        }
        let pre_editor_scan = (!hooks_ran).then_some(patch_pre_scan).flatten();
        (
            resolved_message,
            repo,
            None,
            signer_kind,
            pre_editor_scan,
            verified_key_store,
        )
    };

    let mut idx = super::open_index_write(&repo)?;
    let signer = ctx.lazy_signer_from_verified(&repo, verified_key_store, SystemClock.now())?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.include)?;
    let save_paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let mut bridge =
        super::prepare_before_snapshot(&repo, &mut idx, &signer, signer.verified_key_store())?;
    let needs_snapshot_op = args.amend || !save_paths.is_empty() || hunk_selection.is_some();
    let batch = repo.store().batch();
    let scan = if let Some(pre) = pre_editor_scan {
        let can_reuse = pre.scan.report.warnings.is_empty()
            && pre.scan.report.too_large.is_empty()
            && idx.current_view() == pre.view_id.as_ref()
            && idx.ops().len() == pre.ops_len
            && file_stamp(&crate::wc::state::path(&repo)) == pre.wc_state_stamp
            && file_stamp(&crate::wc::state::journal_path(&repo)) == pre.wc_journal_stamp
            && crate::wc::scan::verify_wc_matches_state_with_context(
                &repo,
                &pre.scan.state,
                Some(&mut bridge),
            )?;
        if can_reuse {
            pre.overlay.persist_into(&batch)?;
            pre.scan
        } else if args.patch {
            patch::verify_and_rescan_patch_tree(
                &repo,
                &idx,
                &include,
                &batch,
                &mut bridge,
                pre,
                patch_pre_tree.as_ref(),
            )?
        } else {
            drop(pre);
            crate::wc::scan::scan_revision_for_save_with_context(
                &repo,
                &idx,
                &include,
                &batch,
                Some(&mut bridge),
                needs_snapshot_op,
            )?
        }
    } else {
        crate::wc::scan::scan_revision_for_save_with_context(
            &repo,
            &idx,
            &include,
            &batch,
            Some(&mut bridge),
            needs_snapshot_op,
        )?
    };
    print_snapshot_warnings(ctx, &scan.report);

    let pre_scan_wc_rev = idx
        .current_view()
        .map(|view_id| -> Result<ObjectId, CliError> {
            let v = load_view(repo.store(), view_id)?;
            Ok(repo.workspace_working_copy(&v)?.clone())
        })
        .transpose()?;

    let (view, working_copy_rev, current) = match &scan.changed {
        Some((snap_view, snap_rev)) => (
            snap_view.clone(),
            snap_rev.clone(),
            match scan.working_copy_change() {
                Some(change) => change.clone(),
                None => load_change(&batch, snap_rev)?,
            },
        ),
        None => {
            let view_id = idx
                .current_view()
                .cloned()
                .ok_or(KernelError::InvalidParams(
                    "save needs the init operation first",
                ))?;
            let view = load_view(repo.store(), &view_id)?;
            let working_copy_rev = repo.workspace_working_copy(&view)?.clone();
            let current = load_change(repo.store(), &working_copy_rev)?;
            (view, working_copy_rev, current)
        }
    };
    let empty_tree = empty_tree_id(&repo)?;
    let now = SystemClock.now();

    let (described, next, next_view, saved_change_id, diff, description, verb) = if args.amend {
        let prev_rev = current
            .parents
            .first()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "cannot amend: no parent revision (@-) to amend",
            ))?;
        let prev_change = load_change(&batch, &prev_rev)?;
        let amended_tree = if let Some(ref sel) = hunk_selection {
            materialize_selected_tree(&batch, repo.config().hash, &prev_change.tree, sel)?
        } else {
            build_scoped_tree(&repo, &batch, &prev_change.tree, &current.tree, &save_paths)?
        };
        let description = match &message {
            Some(msg) => msg.as_bytes().to_vec(),
            None => prev_change.description.clone(),
        };
        let unchanged = amended_tree == prev_change.tree && description == prev_change.description;
        if unchanged && !args.allow_empty {
            drop(batch);
            return Err(CliError::NothingToSave);
        }
        let grandparent_tree = prev_change
            .parents
            .first()
            .map(|gp| Ok::<_, CliError>(load_change(&batch, gp)?.tree))
            .transpose()?;
        let diff = diff_trees(
            &batch,
            grandparent_tree.as_ref(),
            &amended_tree,
            &empty_tree,
        )?;
        let attached = attached_sync_point_branch(&repo, &idx)?;
        let amended_change = Change {
            id: prev_change.id,
            parents: prev_change.parents.clone(),
            predecessors: vec![prev_rev.clone()],
            tree: amended_tree,
            description: description.clone(),
            time: now,
        };
        let amended_rev = batch.put(&amended_change.encode()?)?;
        let (next, next_view) = stage_saved_revision_with_next_tree(
            &batch,
            repo.workspace_name().as_bytes(),
            &view,
            &amended_rev,
            Some(&prev_rev),
            &current.tree,
            &attached,
            now,
        )?;
        let saved_id = prev_change.id;
        (
            amended_rev,
            next,
            next_view,
            saved_id,
            diff,
            description,
            "amended",
        )
    } else {
        let parent_tree = current
            .parents
            .first()
            .map(|p| Ok::<_, CliError>(load_change(&batch, p)?.tree))
            .transpose()?;
        let base_tree = parent_tree.as_ref().unwrap_or(&empty_tree);
        let saved_tree = if let Some(ref sel) = hunk_selection {
            materialize_selected_tree(&batch, repo.config().hash, base_tree, sel)?
        } else {
            build_scoped_tree(&repo, &batch, base_tree, &current.tree, &save_paths)?
        };
        if saved_tree == *base_tree && !args.allow_empty {
            drop(batch);
            return Err(CliError::NothingToSave);
        }
        let diff = diff_trees(&batch, Some(base_tree), &saved_tree, &empty_tree)?;
        let description = message.as_deref().unwrap_or("").as_bytes().to_vec();
        let save_base_rev = if !needs_snapshot_op {
            pre_scan_wc_rev.as_ref().unwrap_or(&working_copy_rev)
        } else {
            &working_copy_rev
        };
        let (described, next, next_view) = stage_save_objects_with_trees_in_batch(
            &repo,
            &idx,
            &batch,
            &view,
            save_base_rev,
            &current,
            &saved_tree,
            &current.tree,
            &description,
            now,
        )?;
        (
            described,
            next,
            next_view,
            current.id,
            diff,
            description,
            "saved",
        )
    };
    let mut scan = scan;
    let (proof_path, preserve_loose) = if signer.is_agent() {
        let resolved = signer.resolve()?;
        let intent = description.as_slice();
        let capture_input = CaptureInput {
            authority: AuthorityScope {
                authority_domain: repo.config().repository,
                authority_journal_id: repo.config().repository,
                target_log_id: repo.config().repository,
            },
            signer: resolved,
            intent,
        };
        let snapshot = if needs_snapshot_op
            && !args.amend
            && save_paths.is_empty()
            && scan.changed.is_some()
        {
            proof::capture_scan_with_store(&repo, &idx, &scan, capture_input, &batch)
        } else {
            let saved_changed = scan.changed.replace((next_view.clone(), described.clone()));
            let res = proof::capture_scan_with_store(&repo, &idx, &scan, capture_input, &batch);
            scan.changed = saved_changed;
            res
        }
        .map_err(|error| match error {
            proof::ProofSnapshotError::Cli(error) => error,
            error => CliError::Proof(error.to_string()),
        })?;
        let (path, warrant_id) = agent_proof::create_agent_proof(
            &repo,
            &batch,
            resolved,
            signer.verified_key_store(),
            &snapshot,
            ctx,
        )?;
        (Some(path), Some(warrant_id))
    } else {
        (None, None)
    };
    let (mut staged_export, git_unavailable) = if !signer.is_agent() {
        match crate::git::sync::try_stage_save_export(
            &repo,
            &idx,
            &signer,
            &batch,
            &next_view,
            &scan.state,
            &mut bridge,
        )? {
            crate::git::sync::StagedSaveExportOutcome::Staged(staged) => (Some(staged), false),
            crate::git::sync::StagedSaveExportOutcome::Fallback => (None, false),
            crate::git::sync::StagedSaveExportOutcome::Unavailable => (None, true),
        }
    } else {
        (None, false)
    };
    if let Some(staged) = &mut staged_export {
        staged.flush_with_batch(&repo, batch)?;
    } else {
        batch.finish()?;
    }

    let save_created = [described, next];
    let snap_changed = scan.changed.clone();
    let mut pending_ops = Vec::with_capacity(if needs_snapshot_op { 2 } else { 1 });
    if needs_snapshot_op && let Some((ref snap_view, ref snap_rev)) = snap_changed {
        pending_ops.push(PendingOp {
            op_type: op_type::SNAPSHOT,
            view: snap_view,
            created: std::slice::from_ref(snap_rev),
            second_input: None,
        });
    }
    pending_ops.push(PendingOp {
        op_type: op_type::SAVE,
        view: &next_view,
        created: &save_created,
        second_input: None,
    });
    let mut wc_state_persisted = false;
    let operation_cursor = idx.ops().len().saturating_add(pending_ops.len());
    let mut pre_sync = || -> Result<(), CliError> {
        if scan.changed.is_some() || scan.save_state() {
            scan.persist_state(&repo)?;
        }
        wc_state_persisted = true;
        if let Some(staged) = &mut staged_export {
            staged.write_marker_for_oplog(&repo, operation_cursor)?;
        }
        Ok(())
    };
    let op_ids = record_batch_coalesced(
        &repo,
        &mut idx,
        signer.resolve()?,
        &pending_ops,
        Some(&mut pre_sync),
        false,
    )?;
    if let Some(guard) = draft_guard {
        guard.disarm_and_remove();
    }
    let op = op_ids
        .last()
        .cloned()
        .ok_or(KernelError::InvalidParams("save recorded no operation"))?;

    let persist_wc_state = || -> Result<(), CliError> {
        if !wc_state_persisted && (scan.changed.is_some() || scan.save_state()) {
            scan.persist_state(&repo)?;
        }
        bridge.set_wc_state(scan.state);
        Ok(())
    };
    let finish_export = |repo: &Repo,
                         idx: &mut OpIndex,
                         bridge: &mut pqvcs_cli_git::bridge_context::BridgeContext|
     -> Result<(), CliError> {
        if git_unavailable {
            return Ok(());
        }
        if let Some(staged) = staged_export {
            staged.finish(repo, idx, &signer, bridge)
        } else {
            super::finish_with_context(repo, idx, &signer, Some(bridge))
        }
    };
    let post_save_root = repo.root().to_path_buf();
    let post_save_config = repo.config().clone();
    if ctx.is_json() {
        let out = json::success_stream("save", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", SAVE_JSON_SCHEMA);
                obj.field_str("op_id", &op.render());
                obj.field_str("change_id", &saved_change_id.render());
                obj.field_str("revision", &save_created[0].render());
                obj.field_str("working_copy", &save_created[1].render());
                obj.field_str("description", &String::from_utf8_lossy(&description));
                obj.field_object("summary", |sum| {
                    sum.field_u64("added", diff.added.len() as u64);
                    sum.field_u64("modified", diff.modified.len() as u64);
                    sum.field_u64("deleted", diff.deleted.len() as u64);
                });
                obj.field_array("added", |arr| {
                    for p in &diff.added {
                        arr.str(&String::from_utf8_lossy(p));
                    }
                });
                obj.field_array("modified", |arr| {
                    for p in &diff.modified {
                        arr.str(&String::from_utf8_lossy(p));
                    }
                });
                obj.field_array("deleted", |arr| {
                    for p in &diff.deleted {
                        arr.str(&String::from_utf8_lossy(p));
                    }
                });
                match &proof_path {
                    Some(path) => obj.field_str("proof_path", &path.to_string_lossy()),
                    None => obj.field_null("proof_path"),
                }
            });
        });
        persist_wc_state()
            .and_then(|()| finish_export(&repo, &mut idx, &mut bridge))
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })?;
    } else {
        let short_id: String = saved_change_id
            .render()
            .chars()
            .take(CHANGE_PREFIX_CHARS)
            .collect();
        let text = format_save_confirmation_with_verb(
            verb,
            &short_id,
            diff.added.len(),
            diff.modified.len(),
            diff.deleted.len(),
            &description,
            proof_path.as_deref(),
            ctx.presentation().style(),
        );
        persist_wc_state()
            .and_then(|()| ctx.print_human(&text))
            .and_then(|()| finish_export(&repo, &mut idx, &mut bridge))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })?;
    }
    if let Err(err) = super::auto_pack::maybe_auto_pack(&repo, preserve_loose.as_ref()) {
        ctx.write_warning(&format!("automatic packfile compaction skipped: {err}"));
    }
    // Release the repository write lock before running `post-save` hooks so
    // hooks can invoke read-only `ord` commands without lock contention.
    drop(bridge);
    drop(signer);
    drop(idx);
    drop(repo);
    if !args.no_verify {
        match crate::hooks::has_post_save_hooks(&post_save_root, &post_save_config) {
            Ok(true) => {
                if let Err(err) =
                    crate::hooks::run_post_save(&post_save_root, &post_save_config, signer_kind)
                {
                    ctx.write_warning(&err.to_string());
                }
            }
            Ok(false) => {}
            Err(err) => {
                ctx.write_warning(&err.to_string());
            }
        }
    }
    Ok(())
}

fn resolve_signer_kind<'a>(
    ctx: &RunContext,
    repo: &Repo,
    key_store: &'a KeyStore,
) -> Result<(crate::hooks::SignerKind, VerifiedKeyStore<'a>), CliError> {
    resolve_signer_kind_with_cached(ctx, repo, key_store, None)
}

fn resolve_signer_kind_with_cached<'a>(
    ctx: &RunContext,
    repo: &Repo,
    key_store: &'a KeyStore,
    cached: Option<VerifiedKeyStore<'a>>,
) -> Result<(crate::hooks::SignerKind, VerifiedKeyStore<'a>), CliError> {
    use crate::hooks::SignerKind;
    let verified = match cached {
        Some(verified) => {
            verified.ensure_for_repo(repo.root())?;
            verified
        }
        None => ensure_key_store_outside_repo(repo.root(), key_store)?,
    };
    let signer = ctx.lazy_signer_from_verified(repo, verified.clone(), SystemClock.now())?;
    let kind = if signer.is_agent() {
        SignerKind::Agent
    } else {
        SignerKind::Device
    };
    Ok((kind, verified))
}

mod commit;
pub use commit::{
    record_save_commit, record_saved_revision, stage_save_objects_in_batch, RecordedSave,
};
use commit::{stage_save_objects_with_trees_in_batch, stage_saved_revision_with_next_tree};

mod branch;
pub use branch::{attached_sync_point_branch, branch_to_move, SyncPointBranch};

fn empty_tree_id(repo: &Repo) -> Result<ObjectId, CliError> {
    let empty = Tree::empty().encode()?;
    Ok(ObjectId::of_encoded(repo.config().hash, &empty))
}

/// The short form errors print for an Operation ID.
pub fn id_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let prefix: String = hex.chars().take(12).collect();
    format!("{}:{prefix}", id.alg().name())
}

/// Prints a Snapshot's warnings on standard error. Printing is best-effort,
/// as it is for warnings everywhere else in the CLI.
pub fn print_snapshot_warnings(ctx: &RunContext, report: &SnapshotReport) {
    for warning in &report.warnings {
        ctx.write_warning(&warning.to_string());
    }
}

/// Writes command output to standard output as one pipe-safe operation.
pub fn write_stdout(ctx: &RunContext, text: &str) -> Result<(), CliError> {
    ctx.print_stdout(text)
}

#[cfg(test)]
mod tests;
