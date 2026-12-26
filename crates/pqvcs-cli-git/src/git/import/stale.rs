//! Read-only detection of colocated Git drift from the last recorded sync point.

use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitSyncRecord, HeadState};

use super::fast_files::{
    fast_files_state_with_mapping, resolve_fast_state, state_is_stale, FastFilesRead,
};
use super::{print_warning, same_state_for_sync};
use crate::git::colocate;
use crate::git::config::{self, FoundGitConfig};
use crate::git::mapping::{self, Mapping};

/// Reports whether colocated Git refs or `HEAD` have drifted from the last
/// recorded sync point and would be imported by `commands::prepare`.
///
/// Strictly read-only: never invokes mutating Git commands or writes to `.ord/`.
/// Returns `Ok(false)` if the repository is not colocated or if Git is
/// unavailable or refuses ownership.
pub fn has_pending_import(repo: &Repo, idx: &OpIndex) -> Result<bool, CliError> {
    has_pending_import_inner(repo, idx, None, None)
}

/// Like [`has_pending_import`], but reuses an already-loaded [`Mapping`]
/// instead of reading `.ord/git/mapping-cache` again.
#[doc(hidden)]
pub fn has_pending_import_with_mapping(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
) -> Result<bool, CliError> {
    has_pending_import_inner(repo, idx, Some(mapping), None)
}

fn has_pending_import_inner(
    repo: &Repo,
    idx: &OpIndex,
    existing_mapping: Option<&Mapping>,
    existing_bridge: Option<colocate::BridgeConfig>,
) -> Result<bool, CliError> {
    let bridge = match existing_bridge {
        Some(bridge) => bridge,
        None => match colocate::read_config(repo)? {
            Some(bridge) => bridge,
            None => return Ok(false),
        },
    };
    let git_dirs = colocate::resolve_git_dirs(repo.root())?;
    let mut loaded_mapping: Option<Mapping> = None;
    let mut cached_sync: Option<GitSyncRecord> = None;
    if existing_mapping.is_none() && !idx.git_sync_entries().is_empty() {
        match mapping::load_cached_sync_point_with_format(repo, idx, Some(bridge.object_format))? {
            Some(sync) => cached_sync = Some(sync),
            None => {
                loaded_mapping = Some(mapping::load_read_only_with_format(
                    repo,
                    idx,
                    Some(bridge.object_format),
                )?);
            }
        }
    }
    let mapping_ref = existing_mapping.or(loaded_mapping.as_ref());
    let effective_sync = mapping_ref
        .and_then(Mapping::sync_point)
        .or(cached_sync.as_ref());
    let mut fast_fallback = None;
    match fast_files_state_with_mapping(
        repo,
        &git_dirs.git_dir,
        &git_dirs.common_dir,
        bridge.object_format,
        mapping_ref,
        effective_sync,
    ) {
        FastFilesRead::State(state) => {
            return Ok(state_is_stale(&state, effective_sync));
        }
        FastFilesRead::Fallback {
            git_dir,
            common_dir,
            format,
        } => {
            fast_fallback = Some((git_dir, common_dir, format));
        }
        FastFilesRead::Skipped => {}
    }
    let (git, cfg) = match config::find_and_read_read_only(repo) {
        Ok(FoundGitConfig::Ready(git, cfg)) => (git, *cfg),
        Ok(FoundGitConfig::Unavailable(_)) | Err(CliError::GitOwnershipRefused(_)) => {
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    let state = resolve_fast_state(&git, &cfg, mapping_ref, effective_sync, None, fast_fallback)?;
    if let Some(sync) = effective_sync
        && same_state_for_sync(repo, idx, mapping_ref, &state, sync, None, false)?
    {
        return Ok(false);
    }
    Ok(!(effective_sync.is_none()
        && state.refs.is_empty()
        && matches!(state.head, HeadState::Unborn(_))))
}

const STALE_GIT_WARNING: &str =
    "colocated Git state has moved since the last sync; run 'ord git sync' to update";

/// Returns a warning message when colocated `.git` `HEAD` or managed refs
/// moved past the last recorded `GitSyncRecord`, without mutating the repo.
pub(crate) fn stale_git_warning(repo: &Repo, idx: &OpIndex) -> Option<&'static str> {
    matches!(has_pending_import(repo, idx), Ok(true)).then_some(STALE_GIT_WARNING)
}

/// Like [`stale_git_warning`], reusing an already-loaded [`Mapping`].
pub fn stale_git_warning_with_mapping(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
) -> Option<&'static str> {
    matches!(
        has_pending_import_with_mapping(repo, idx, mapping),
        Ok(true)
    )
    .then_some(STALE_GIT_WARNING)
}

/// Checks whether colocated `.git` `HEAD` or managed refs moved past the last
/// recorded `GitSyncRecord` without mutating `.ord`, the working copy,
/// or `.git`, and writes a warning to `stderr` when stale.
pub fn warn_if_git_stale(repo: &Repo, idx: &OpIndex) {
    if let Some(warning) = stale_git_warning(repo, idx) {
        print_warning(warning);
    }
}

/// Like [`warn_if_git_stale`], but reuses an already-read
/// [`BridgeConfig`](colocate::BridgeConfig) so callers do not re-read
/// `.ord/git/config`.
pub fn warn_if_git_stale_with_bridge(repo: &Repo, idx: &OpIndex, bridge: colocate::BridgeConfig) {
    if matches!(
        has_pending_import_inner(repo, idx, None, Some(bridge)),
        Ok(true)
    ) {
        print_warning(STALE_GIT_WARNING);
    }
}

/// Like [`warn_if_git_stale`], but reuses an already-loaded [`Mapping`] so
/// callers such as `ord git mapping` read `.ord/git/mapping-cache` at most once.
pub fn warn_if_git_stale_with_mapping(repo: &Repo, idx: &OpIndex, mapping: &Mapping) {
    if let Some(warning) = stale_git_warning_with_mapping(repo, idx, mapping) {
        print_warning(warning);
    }
}

/// Like [`warn_if_git_stale_with_mapping`], also reusing an already-read
/// [`BridgeConfig`](colocate::BridgeConfig) so neither `.ord/git/config` nor
/// `.ord/git/mapping-cache` is read again.
pub fn warn_if_git_stale_with_mapping_and_bridge(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    bridge: colocate::BridgeConfig,
) {
    if matches!(
        has_pending_import_inner(repo, idx, Some(mapping), Some(bridge)),
        Ok(true)
    ) {
        print_warning(STALE_GIT_WARNING);
    }
}
