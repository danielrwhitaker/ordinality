//! Resuming interrupted Git exports and pending Git index updates.

use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::op_type;

use pqvcs_cli_core::keys::{DynSignerRef, SignerProvider};
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;

use super::super::config::{self, FoundGitConfig};
use super::super::{git_unavailable_error, index, refs, GitUnavailablePolicy};
use super::{
    copy_state, detect_interference, export_operation_sync, finish_interrupted_refs, head_commit,
    import_interference_if_needed, load, marker_exists, marker_observed_state, parse_marker,
    perform_index_update_with_barrier, planned_interference, print_git_ownership_refused,
    print_git_unavailable, print_warning, record_export_operation, remove_marker, same_git_state,
    state_from_sync, sync_ref_map, write_marker, Marker,
};
use crate::bridge_context::BridgeContextGitExt;

/// Whether `.ord/git/export-pending` is currently present on disk.
pub fn has_pending_export(repo: &Repo) -> bool {
    marker_exists(repo)
}

fn is_supersedeable_ref_conflict(error: &CliError) -> bool {
    match error {
        CliError::GitBusy => true,
        CliError::Git { stderr, .. } => {
            stderr.contains("exists; cannot create") || stderr.contains("blocking reference")
        }
        _ => false,
    }
}

/// Resumes an interrupted export or pending Git index update before import.
pub fn resume_export(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    resume_export_with_policy(
        repo,
        idx,
        &DynSignerRef(signer),
        false,
        GitUnavailablePolicy::WarnAndContinue,
        None,
    )
}

/// Resumes an interrupted export or pending Git index update before import
/// using an explicit Git unavailability policy.
pub fn resume_export_with_unavailable_policy(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    unavailable_policy: GitUnavailablePolicy,
) -> Result<(), CliError> {
    resume_export_with_policy(
        repo,
        idx,
        &DynSignerRef(signer),
        false,
        unavailable_policy,
        None,
    )
}

/// Same as [`resume_export`], reusing and invalidating cached colocated probe
/// state on `ctx`.
pub fn resume_export_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    ctx: &mut crate::bridge_context::BridgeContext,
) -> Result<(), CliError> {
    resume_export_with_policy(
        repo,
        idx,
        &DynSignerRef(signer),
        false,
        GitUnavailablePolicy::WarnAndContinue,
        Some(ctx),
    )
}

/// Same as [`resume_export_with_context`], using an explicit Git unavailability
/// policy.
pub fn resume_export_with_context_and_unavailable_policy(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    ctx: &mut crate::bridge_context::BridgeContext,
    unavailable_policy: GitUnavailablePolicy,
) -> Result<(), CliError> {
    resume_export_with_policy(
        repo,
        idx,
        &DynSignerRef(signer),
        false,
        unavailable_policy,
        Some(ctx),
    )
}

/// Resumes an interrupted export for a recovery command (`ord undo`,
/// `ord tag delete`). If the pending export cannot apply due to an unexportable
/// reference conflict, warns and leaves `.ord/git/export-pending` on disk so
/// the recovery command's replacement export can supersede and clear it.
pub fn resume_export_for_recovery(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    resume_export_with_policy(
        repo,
        idx,
        &DynSignerRef(signer),
        true,
        GitUnavailablePolicy::WarnAndContinue,
        None,
    )
}

/// Same as [`resume_export_for_recovery`], reusing and invalidating cached
/// colocated probe state on `ctx`.
pub fn resume_export_for_recovery_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    ctx: &mut crate::bridge_context::BridgeContext,
) -> Result<(), CliError> {
    resume_export_with_policy(
        repo,
        idx,
        &DynSignerRef(signer),
        true,
        GitUnavailablePolicy::WarnAndContinue,
        Some(ctx),
    )
}

fn resume_export_with_policy(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &dyn SignerProvider,
    allow_supersede_ref_conflict: bool,
    unavailable_policy: GitUnavailablePolicy,
    mut ctx: Option<&mut crate::bridge_context::BridgeContext>,
) -> Result<(), CliError> {
    let has_marker = match ctx.as_deref_mut() {
        Some(ctx) => ctx.export_pending(repo),
        None => marker_exists(repo),
    };
    if !has_marker {
        return Ok(());
    }
    if let Some(ctx) = ctx.as_deref_mut() {
        ctx.invalidate_export_pending();
    }
    match ctx.as_deref_mut() {
        Some(ctx) => {
            ctx.validated_dot_git(repo)?;
        }
        None => {
            super::super::colocate::validate_dot_git(repo.root())?;
        }
    }
    let (git, cfg) = match config::find_and_read(repo) {
        Ok(FoundGitConfig::Ready(git, cfg)) => (git, *cfg),
        Ok(FoundGitConfig::Unavailable(unavailable)) => {
            if matches!(unavailable_policy, GitUnavailablePolicy::Fail) {
                return Err(git_unavailable_error(unavailable.0));
            }
            print_git_unavailable(unavailable.0);
            return Ok(());
        }
        Err(CliError::GitOwnershipRefused(message)) => {
            if matches!(unavailable_policy, GitUnavailablePolicy::Fail) {
                return Err(CliError::GitOwnershipRefused(message));
            }
            print_git_ownership_refused(&message);
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let mut marker = parse_marker(repo, cfg.object_format)?;
    let planned: GitSyncRecord = load(repo, &marker.sync)?;
    let previous = marker
        .from
        .as_ref()
        .map(|id| load::<GitSyncRecord>(repo, id))
        .transpose()?;
    // Replaying the mapping validates that every commit record the marker's
    // operation will name is still decodable before refs are touched.
    let _mapping = super::super::mapping::load(repo, idx)?;
    let recorded_sync = export_recorded_sync(idx, &marker);
    let recorded = recorded_sync.is_some();
    if marker.exported.is_none()
        && let Some(sync) = recorded_sync
    {
        marker.exported = Some(sync);
        write_marker(repo, &marker)?;
    }
    let interference_previous =
        recovery_interference_baseline(repo, idx, &marker, previous.as_ref(), &planned)?;
    let interference = if !recorded {
        if let Some(operation) = index::in_progress(git.git_dir())? {
            print_warning(&format!(
                "left the interrupted Git export unfinished while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
            ));
            return Ok(());
        }
        for warning in
            super::super::export::rehydrate_commits(repo, &git, &cfg, &_mapping, &planned.commits)?
        {
            print_warning(&warning);
        }
        let current = refs::read_state(git.git_dir(), &cfg, &git)?;
        match finish_interrupted_refs(&cfg, &git, &current, previous.as_ref(), &marker, &planned) {
            Ok(interference) => interference,
            Err(error) if allow_supersede_ref_conflict && is_supersedeable_ref_conflict(&error) => {
                print_warning(&format!(
                    "deferred blocked pending Git export ({error}); continuing recovery so the replacement export can supersede it"
                ));
                return Ok(());
            }
            Err(error) => return Err(error),
        }
    } else {
        let current = refs::read_state(git.git_dir(), &cfg, &git)?;
        if interference_previous.reconciled {
            if let Some(baseline) = interference_previous.sync.as_ref() {
                planned_interference(baseline, &current)
            } else {
                detect_interference(&current, None, &marker, &planned)
            }
        } else {
            detect_interference(
                &current,
                interference_previous.sync.as_ref(),
                &marker,
                &planned,
            )
        }
    };

    let old_commit = if let Some(commit) = &marker.before_head_commit {
        commit.clone()
    } else {
        previous
            .as_ref()
            .and_then(|sync| head_commit(&sync.head, &sync_ref_map(sync)))
    };
    let pending = perform_index_update_with_barrier(
        repo,
        idx,
        signer,
        &git,
        &cfg,
        old_commit.as_ref(),
        &_mapping,
        &planned,
        &mut marker,
        None,
        false,
        None,
    )?;

    if !recorded {
        let actual_state = refs::read_state(git.git_dir(), &cfg, &git)?;
        marker.exported = Some(record_export_operation(
            repo,
            idx,
            signer,
            cfg.object_format,
            copy_state(&actual_state),
            &planned.commits,
            marker.operation_cursor,
        )?);
    }
    if interference.any() {
        idx.note_git_recovery_interference();
        let current = refs::read_state(git.git_dir(), &cfg, &git)?;
        let source = if interference_previous.reconciled {
            interference_previous.sync.as_ref().map(state_from_sync)
        } else {
            marker_observed_state(&marker)
                .or_else(|| interference_previous.sync.as_ref().map(state_from_sync))
        };
        import_interference_if_needed(
            repo,
            idx,
            signer,
            &cfg,
            source.as_ref(),
            &current,
            &interference,
        )?;
    }
    if pending {
        write_marker(repo, &marker)?;
    } else {
        remove_marker(repo)?;
    }
    if let Some(ctx) = ctx {
        ctx.invalidate_after_export();
    }
    Ok(())
}

fn operation_recorded_sync(idx: &OpIndex, marker: &Marker) -> Option<ObjectId> {
    if let Some(cursor) = marker.operation_cursor {
        return idx
            .ops()
            .iter()
            .skip(cursor)
            .filter(|op| op.op_type == op_type::GIT_EXPORT)
            .find_map(|op| export_operation_sync(idx, op.position));
    }
    if marker.before_refs.is_some() {
        return None;
    }
    match (idx.git_syncs().last(), &marker.from) {
        (None, _) => None,
        (Some(latest), None) => Some(latest.clone()),
        (Some(latest), Some(from)) if latest != from => Some(latest.clone()),
        _ => None,
    }
}

/// The sync record of the marker's export Operation when it is in the log, so
/// its refs and `HEAD` are done. Markers without `exported` fall back to the
/// log check.
fn export_recorded_sync(idx: &OpIndex, marker: &Marker) -> Option<ObjectId> {
    marker
        .exported
        .clone()
        .or_else(|| operation_recorded_sync(idx, marker))
}

struct RecoveryBaseline {
    sync: Option<GitSyncRecord>,
    reconciled: bool,
}

/// The baseline for interference not yet reconciled with the View. While only
/// the index is pending, every sync after `exported` is a recovery import;
/// using its published state (or `exported` itself when it already matches
/// `planned`) keeps post-export Git edits from being compared with the
/// export's original pre-transaction state again.
fn recovery_interference_baseline(
    repo: &Repo,
    idx: &OpIndex,
    marker: &Marker,
    previous: Option<&GitSyncRecord>,
    planned: &GitSyncRecord,
) -> Result<RecoveryBaseline, CliError> {
    if let Some(exported) = &marker.exported {
        if let Some(latest) = idx.git_syncs().last()
            && latest != exported
        {
            return load(repo, latest).map(|sync| RecoveryBaseline {
                sync: Some(sync),
                reconciled: true,
            });
        }
        let exported_sync: GitSyncRecord = load(repo, exported)?;
        if same_git_state(&state_from_sync(&exported_sync), &state_from_sync(planned)) {
            return Ok(RecoveryBaseline {
                sync: Some(exported_sync),
                reconciled: true,
            });
        }
    }
    Ok(RecoveryBaseline {
        sync: previous.cloned(),
        reconciled: false,
    })
}
