use super::{
    read_bounded, refs, same_state, BoundedFile, CliError, Git, GitConfig, GitState, GitSyncRecord,
    HeadState, Mapping, ObjectFormat, OpIndex, RefStorage, Repo, MAX_GIT_CONFIG_BYTES,
};

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum FastFilesRead {
    State(GitState),
    Fallback {
        git_dir: std::path::PathBuf,
        common_dir: std::path::PathBuf,
        format: ObjectFormat,
    },
    Skipped,
}

#[doc(hidden)]
pub fn fast_files_state_with_mapping(
    repo: &Repo,
    git_dir: &std::path::Path,
    common_dir: &std::path::Path,
    format: pqvcs_kernel::git::ObjectFormat,
    mapping: Option<&Mapping>,
    sync_point: Option<&GitSyncRecord>,
) -> FastFilesRead {
    let Ok(BoundedFile::Bytes(config)) =
        read_bounded(&common_dir.join("config"), MAX_GIT_CONFIG_BYTES)
    else {
        return FastFilesRead::Skipped;
    };
    let lower = config.to_ascii_lowercase();
    if lower
        .windows(b"refstorage".len())
        .any(|w| w == b"refstorage")
        && lower.windows(b"reftable".len()).any(|w| w == b"reftable")
    {
        return FastFilesRead::Skipped;
    }
    match refs::read_files_state_fast(
        git_dir,
        common_dir,
        format,
        repo.config().case_insensitive,
        mapping,
        sync_point,
    ) {
        Ok(Some(state)) => FastFilesRead::State(state),
        Ok(None) => FastFilesRead::Fallback {
            git_dir: git_dir.to_path_buf(),
            common_dir: common_dir.to_path_buf(),
            format,
        },
        Err(_) => FastFilesRead::Skipped,
    }
}

pub(super) fn same_git_dir(a: &std::path::Path, b: &std::path::Path) -> bool {
    a == b
        || std::fs::canonicalize(a)
            .ok()
            .zip(std::fs::canonicalize(b).ok())
            .is_some_and(|(ca, cb)| ca == cb)
}

pub(super) fn resolve_fast_state(
    git: &Git,
    cfg: &GitConfig,
    mapping: Option<&Mapping>,
    sync_point: Option<&GitSyncRecord>,
    fast_state: Option<(
        std::path::PathBuf,
        std::path::PathBuf,
        ObjectFormat,
        GitState,
    )>,
    fast_fallback: Option<(std::path::PathBuf, std::path::PathBuf, ObjectFormat)>,
) -> Result<GitState, CliError> {
    match fast_state {
        Some((git_dir, common_dir, format, state))
            if matches!(cfg.ref_storage, RefStorage::Files)
                && format == cfg.object_format
                && same_git_dir(git.git_dir(), &git_dir)
                && same_git_dir(git.common_dir(), &common_dir) =>
        {
            Ok(state)
        }
        _ if matches!(cfg.ref_storage, RefStorage::Files)
            && fast_fallback
                .as_ref()
                .is_some_and(|(git_dir, common_dir, format)| {
                    cfg.object_format == *format
                        && same_git_dir(git.git_dir(), git_dir)
                        && same_git_dir(git.common_dir(), common_dir)
                }) =>
        {
            refs::read_state_fallback(git.git_dir(), cfg, git)
        }
        _ => refs::read_state_with_known_commits(git.git_dir(), cfg, git, mapping, sync_point),
    }
}

pub(super) fn state_is_stale(state: &GitState, sync: Option<&GitSyncRecord>) -> bool {
    if let Some(sync) = sync {
        !same_state(state, sync)
    } else {
        !(state.refs.is_empty() && matches!(state.head, HeadState::Unborn(_)))
    }
}

pub(super) fn copy_state(state: &GitState) -> GitState {
    GitState {
        head: state.head.clone(),
        head_commit: state.head_commit.clone(),
        refs: state.refs.clone(),
        raw_tag_oids: state.raw_tag_oids.clone(),
    }
}

pub(super) fn load_mapping_with_bridge(
    repo: &Repo,
    idx: &OpIndex,
    bridge_config: Option<super::super::colocate::BridgeConfig>,
) -> Result<Mapping, CliError> {
    match bridge_config {
        Some(bridge) => {
            super::super::mapping::load_with_format(repo, idx, Some(bridge.object_format))
        }
        None => super::super::mapping::load(repo, idx),
    }
}

pub(super) fn load_cached_sync_point_with_bridge(
    repo: &Repo,
    idx: &OpIndex,
    bridge_config: Option<super::super::colocate::BridgeConfig>,
) -> Result<Option<GitSyncRecord>, CliError> {
    match bridge_config {
        Some(bridge) => super::super::mapping::load_cached_sync_point_with_format(
            repo,
            idx,
            Some(bridge.object_format),
        ),
        None => super::super::mapping::load_cached_sync_point(repo, idx),
    }
}
