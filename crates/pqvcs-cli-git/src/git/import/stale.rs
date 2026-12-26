//! Read-only detection of colocated Git drift from the last recorded sync point.

use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitSyncRecord, HeadState};

use super::fast_files::{
    fast_files_state_with_mapping, load_cached_sync_point_with_bridge, resolve_fast_state,
    state_is_stale, FastFilesRead,
};
use super::{print_warning, same_state, same_state_for_sync};
use crate::bridge_context::BridgeContext;
use crate::git::binary::Git;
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

/// Strictly read-only colocated Git drift check that reuses and populates
/// [`BridgeContext`] on the clean fast path.
///
/// Returns `Ok(true)` if Git refs or `HEAD` have drifted from the last sync
/// point, if `.ord/git/config-cache` is missing or stale (so the write path
/// can refresh and persist it), or if Git is unavailable / refuses ownership
/// (so write-path warning behavior remains identical).
pub fn has_pending_import_with_context(
    repo: &Repo,
    idx: &OpIndex,
    ctx: &mut BridgeContext,
) -> Result<bool, CliError> {
    if !ctx.is_colocated(repo) {
        return Ok(false);
    }
    if ctx.git().is_none() || ctx.config().is_none() {
        let Some((git, cfg)) = config::find_warm_cached(repo)? else {
            return Ok(true);
        };
        ctx.set_git(git);
        ctx.set_config(cfg);
    }
    let git_dirs = ctx.resolved_git_dirs(repo)?;
    let bridge_config = ctx.bridge_config(repo)?;
    let mut mapping = ctx.take_mapping(idx);
    let mut cached_sync: Option<GitSyncRecord> = None;
    if mapping.is_none() {
        if idx.git_sync_entries().is_empty() {
            mapping = Some(Mapping::empty());
        } else {
            match load_cached_sync_point_with_bridge(repo, idx, bridge_config)? {
                Some(sync) => cached_sync = Some(sync),
                None => mapping = Some(mapping::load_read_only(repo, idx)?),
            }
        }
    }
    let effective_sync = mapping
        .as_ref()
        .and_then(Mapping::sync_point)
        .or(cached_sync.as_ref());
    let mut fast_state = None;
    let mut fast_fallback = None;
    if let Some(bridge) = bridge_config {
        match fast_files_state_with_mapping(
            repo,
            &git_dirs.git_dir,
            &git_dirs.common_dir,
            bridge.object_format,
            mapping.as_ref(),
            effective_sync,
        ) {
            FastFilesRead::State(state) => {
                if effective_sync.is_some_and(|sync| same_state(&state, sync)) {
                    ctx.set_mapping_or_sync_point(idx, mapping, cached_sync);
                    ctx.set_git_state(state);
                    return Ok(false);
                }
                fast_state = Some((
                    git_dirs.git_dir,
                    git_dirs.common_dir,
                    bridge.object_format,
                    state,
                ));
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
    }
    let found = match (ctx.take_git(), ctx.take_config()) {
        (Some(git), Some(cfg)) => Ok(FoundGitConfig::Ready(git, Box::new(cfg))),
        (Some(git), None) => {
            config::read_uncached(&git).map(|cfg| FoundGitConfig::Ready(git, Box::new(cfg)))
        }
        (None, Some(cfg)) => Ok(match Git::find(repo.root()) {
            Ok(git) => FoundGitConfig::Ready(git, Box::new(cfg)),
            Err(unavailable) => FoundGitConfig::Unavailable(unavailable),
        }),
        (None, None) => config::find_and_read_read_only(repo),
    };
    let (git, cfg) = match found {
        Ok(FoundGitConfig::Ready(git, cfg)) => (git, *cfg),
        Ok(FoundGitConfig::Unavailable(_)) | Err(CliError::GitOwnershipRefused(_)) => {
            return Ok(true);
        }
        Err(error) => return Err(error),
    };
    let state = resolve_fast_state(
        &git,
        &cfg,
        mapping.as_ref(),
        effective_sync,
        fast_state,
        fast_fallback,
    )?;
    if let Some(sync) = effective_sync
        && same_state_for_sync(repo, idx, mapping.as_ref(), &state, sync, None, false)?
    {
        ctx.set_mapping_or_sync_point(idx, mapping, cached_sync);
        ctx.set_git(git);
        ctx.set_config(cfg);
        ctx.set_git_state(state);
        return Ok(false);
    }
    if effective_sync.is_none()
        && state.refs.is_empty()
        && matches!(state.head, HeadState::Unborn(_))
    {
        if let Some(mapping) = mapping {
            ctx.set_mapping(idx, mapping);
        }
        ctx.set_git(git);
        ctx.set_config(cfg);
        ctx.set_git_state(state);
        return Ok(false);
    }
    Ok(true)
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

/// Like [`warn_if_git_stale`], reusing an already-read
/// [`BridgeConfig`](colocate::BridgeConfig) and an optional already-loaded
/// [`Mapping`] so callers do not re-read `.ord/git/config` or
/// `.ord/git/mapping-cache`.
pub fn warn_if_git_stale_with_bridge(
    repo: &Repo,
    idx: &OpIndex,
    mapping: Option<&Mapping>,
    bridge: colocate::BridgeConfig,
) {
    if matches!(
        has_pending_import_inner(repo, idx, mapping, Some(bridge)),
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
