//! Lock-free interactive `-p`/`--patch` hunk selection helpers for `ord save`.

use std::io::BufRead;

use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::FsStoreBatch;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::super::file_diff::hunk_select::{build_candidates, prompt_select_hunks, HunkSelection};
use super::super::integrate::load_change;
use super::super::{open_index_read_only, RunContext};
use super::paths::paths_for_repo;
use super::{empty_tree_id, file_stamp, resolve_signer_kind, PreEditorScan, SaveArgs};
use crate::bridge_context::BridgeContext;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::keys::VerifiedKeyStore;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::scan::RevisionScan;

/// Scans the working copy under a short-lived read lock, drops the lock, and
/// prompts the user to select hunks for `ord save -p/--patch`.
pub(super) fn prompt_save_hunk_selection<'a>(
    args: &SaveArgs,
    ctx: &RunContext,
    key_store: &'a KeyStore,
    input: &mut dyn BufRead,
) -> Result<(HunkSelection, PreEditorScan, ObjectId, VerifiedKeyStore<'a>), CliError> {
    let (candidates, pre_scan, pre_tree, verified_key_store) = {
        let repo = ctx.open_repo(LockMode::Read)?;
        super::super::bisect::refuse_bisect_in_progress(&repo)?;
        let (signer_kind, verified_key_store) = resolve_signer_kind(ctx, &repo, key_store)?;
        if args.no_verify && signer_kind == crate::hooks::SignerKind::Agent {
            return Err(CliError::AgentNoVerify);
        }
        let idx = open_index_read_only(&repo)?;
        let view_id = idx.current_view().cloned();
        let ops_len = idx.ops().len();
        let wc_state_stamp = file_stamp(&crate::wc::state::path(&repo));
        let wc_journal_stamp = file_stamp(&crate::wc::state::journal_path(&repo));
        let include = paths_for_repo(&repo, ctx.work_dir(), &args.include)?;
        let save_paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
        let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
        let scan = crate::wc::scan::scan_revision_with_store(&repo, &idx, &include, &overlay)?;

        let current = match &scan.changed {
            Some((_, snap_rev)) => load_change(&overlay, snap_rev)?,
            None => {
                let view_id = view_id.clone().ok_or(KernelError::InvalidParams(
                    "save needs the init operation first",
                ))?;
                let view = load_view(&overlay, &view_id)?;
                load_change(&overlay, repo.workspace_working_copy(&view)?)?
            }
        };
        let empty_tree = empty_tree_id(&repo)?;
        let base_tree = if args.amend {
            let prev_rev = current.parents.first().ok_or(KernelError::InvalidParams(
                "cannot amend: no parent revision (@-) to amend",
            ))?;
            load_change(&overlay, prev_rev)?.tree
        } else {
            match current.parents.first() {
                Some(parent) => load_change(&overlay, parent)?.tree,
                None => empty_tree,
            }
        };
        let candidates = build_candidates(
            &overlay,
            &base_tree,
            &current.tree,
            &save_paths,
            repo.config().case_insensitive,
        )?;
        if candidates.is_empty() && !args.allow_empty {
            return Err(CliError::NothingToSave);
        }
        let pre_scan = PreEditorScan {
            overlay: overlay.into_detached(),
            scan,
            view_id,
            ops_len,
            wc_state_stamp,
            wc_journal_stamp,
        };
        (candidates, pre_scan, current.tree, verified_key_store)
    };
    // `repo` and its read lock are dropped before interactive hunk prompting.
    let mut out_writer = ctx.stdout_writer();
    let selection = prompt_select_hunks(&candidates, "Save", input, &mut out_writer)?;
    if !selection.has_accepted() && !args.allow_empty {
        return Err(CliError::NothingToSave);
    }
    Ok((selection, pre_scan, pre_tree, verified_key_store))
}

/// Re-scans the working copy when the fast stat check cannot reuse `pre` during
/// `ord save -p/--patch`, verifying at the content-tree level that neither the
/// repository view nor the working copy changed while prompting.
pub(super) fn verify_and_rescan_patch_tree(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    batch: &FsStoreBatch<'_>,
    bridge: &mut BridgeContext,
    pre: PreEditorScan,
    patch_pre_tree: Option<&ObjectId>,
) -> Result<RevisionScan, CliError> {
    let repo_unchanged =
        idx.current_view() == pre.view_id.as_ref() && idx.ops().len() == pre.ops_len;
    drop(pre);
    if !repo_unchanged {
        return Err(CliError::Integrate(
            "working copy or repository state changed during interactive hunk selection; please retry"
                .to_owned(),
        ));
    }
    let rescanned = crate::wc::scan::scan_revision_with_store_and_context(
        repo,
        idx,
        include,
        batch,
        Some(bridge),
    )?;
    let rescanned_tree = match &rescanned.changed {
        Some((_, snap_rev)) => load_change(batch, snap_rev)?.tree,
        None => {
            let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
                "save needs the init operation first",
            ))?;
            let view = load_view(batch, view_id)?;
            load_change(batch, repo.workspace_working_copy(&view)?)?.tree
        }
    };
    if patch_pre_tree != Some(&rescanned_tree) {
        return Err(CliError::Integrate(
            "working copy or repository state changed during interactive hunk selection; please retry"
                .to_owned(),
        ));
    }
    Ok(rescanned)
}
