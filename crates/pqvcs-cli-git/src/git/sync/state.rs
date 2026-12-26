use std::collections::{BTreeMap, BTreeSet};

use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState, ObjectFormat};

use super::{print_git_ownership_refused, print_git_unavailable, Interference, Marker};
use crate::bridge_context::{BridgeContext, BridgeContextGitExt};
use crate::git::binary::Git;
use crate::git::colocate;
use crate::git::config::{self, FoundGitConfig, GitConfig};
use crate::git::index::ResetTarget;
use crate::git::refs::{GitState, RefError, RefUpdate};
use crate::git::{git_unavailable_error, GitUnavailablePolicy};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Repo;

pub(super) fn resolve_git_and_config(
    repo: &Repo,
    ctx: Option<&mut BridgeContext>,
    policy: GitUnavailablePolicy,
) -> Result<Option<(Git, GitConfig)>, CliError> {
    let (cached_git, cached_cfg) = match ctx {
        Some(ctx) => (ctx.take_git(), ctx.take_config()),
        None => (None, None),
    };
    match (cached_git, cached_cfg) {
        (Some(git), Some(cfg)) => {
            colocate::validate_git_dir(git.git_dir())?;
            colocate::validate_supported_layout(&cfg)?;
            Ok(Some((git, cfg)))
        }
        (Some(git), None) => match config::read(&git, repo) {
            Ok(cfg) => Ok(Some((git, cfg))),
            Err(CliError::GitOwnershipRefused(message)) => {
                if matches!(policy, GitUnavailablePolicy::Fail) {
                    return Err(CliError::GitOwnershipRefused(message));
                }
                print_git_ownership_refused(&message);
                Ok(None)
            }
            Err(error) => Err(error),
        },
        (None, Some(cfg)) => {
            let git = match Git::find(repo.root()) {
                Ok(git) => git,
                Err(unavailable) => {
                    if matches!(policy, GitUnavailablePolicy::Fail) {
                        return Err(git_unavailable_error(unavailable.0));
                    }
                    print_git_unavailable(unavailable.0);
                    return Ok(None);
                }
            };
            colocate::validate_git_dir(git.git_dir())?;
            colocate::validate_supported_layout(&cfg)?;
            Ok(Some((git, cfg)))
        }
        (None, None) => match config::find_and_read(repo) {
            Ok(FoundGitConfig::Ready(git, cfg)) => Ok(Some((git, *cfg))),
            Ok(FoundGitConfig::Unavailable(unavailable)) => {
                if matches!(policy, GitUnavailablePolicy::Fail) {
                    return Err(git_unavailable_error(unavailable.0));
                }
                print_git_unavailable(unavailable.0);
                Ok(None)
            }
            Err(CliError::GitOwnershipRefused(message)) => {
                if matches!(policy, GitUnavailablePolicy::Fail) {
                    return Err(CliError::GitOwnershipRefused(message));
                }
                print_git_ownership_refused(&message);
                Ok(None)
            }
            Err(error) => Err(error),
        },
    }
}

pub(super) fn derive_post_export_state(
    observed: &GitState,
    updates: &[RefUpdate],
    planned_head: &HeadState,
) -> GitState {
    let mut refs = observed.refs.clone();
    let mut raw_tag_oids = observed.raw_tag_oids.clone();
    for update in updates {
        raw_tag_oids.remove(&update.name);
        match &update.new {
            Some(new) => {
                refs.insert(update.name.clone(), new.clone());
            }
            None => {
                refs.remove(&update.name);
            }
        }
    }
    let head_commit = match planned_head {
        HeadState::Attached(name) if !refs.contains_key(name) && *planned_head == observed.head => {
            observed.head_commit.clone()
        }
        _ => None,
    };
    GitState {
        head: planned_head.clone(),
        head_commit,
        refs,
        raw_tag_oids,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum PendingStage {
    Capture,
    Reset,
    Mark,
}

impl PendingStage {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Capture => "capture",
            Self::Reset => "reset",
            Self::Mark => "mark",
        }
    }

    pub(super) fn parse(value: &str) -> Option<Self> {
        match value {
            "capture" => Some(Self::Capture),
            "reset" => Some(Self::Reset),
            "mark" => Some(Self::Mark),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct PendingIndex {
    #[doc(hidden)]
    pub stage: PendingStage,
    #[doc(hidden)]
    pub target: Option<ResetTarget>,
    #[doc(hidden)]
    pub sparse: Vec<Vec<u8>>,
    /// The staged tree the capture before a pending reset decided about; the
    /// retry resets only an index that still holds it.
    #[doc(hidden)]
    pub staged: Option<GitId>,
}

pub(super) fn copy_state(state: &GitState) -> GitState {
    GitState {
        head: state.head.clone(),
        head_commit: state.head_commit.clone(),
        refs: state.refs.clone(),
        raw_tag_oids: state.raw_tag_oids.clone(),
    }
}

pub(super) fn same_git_state(left: &GitState, right: &GitState) -> bool {
    left.head == right.head && left.refs == right.refs
}

pub(super) fn state_from_sync(sync: &GitSyncRecord) -> GitState {
    GitState {
        head: sync.head.clone(),
        head_commit: None,
        refs: sync.refs().iter().cloned().collect(),
        raw_tag_oids: BTreeMap::new(),
    }
}

pub(super) fn sync_for_state(
    format: ObjectFormat,
    state: &GitState,
) -> Result<GitSyncRecord, CliError> {
    Ok(GitSyncRecord::new(
        format,
        state.head.clone(),
        state
            .refs
            .iter()
            .map(|(name, id)| (name.clone(), id.clone()))
            .collect::<Vec<_>>(),
        Vec::new(),
        Vec::new(),
    )?)
}

pub(super) fn first_sync_has_unreconciled_commit(state: &GitState) -> bool {
    !state.refs.is_empty() || state.head_commit().is_some()
}

pub(super) fn set_logical_ref(logical: &mut GitState, name: &[u8], value: Option<&GitId>) {
    if let Some(value) = value {
        logical.refs.insert(name.to_vec(), value.clone());
    } else {
        logical.refs.remove(name);
    }
}

/// The state Import compares against after a successful export with
/// interference. It starts from the state Git actually has, then rolls back
/// only the values Git interfered with. Rolling back an attached `HEAD` also
/// rolls back the ref it resolves through: otherwise the ref map beside it
/// makes the Repository's own export look like the old `HEAD` commit, while
/// resolving through the post-export ref loses the attached/detached
/// distinction when both commits are the same.
#[doc(hidden)]
pub fn logical_sync_state(
    source: Option<&GitState>,
    actual: &GitState,
    interference: &Interference,
) -> GitState {
    let mut logical = copy_state(actual);
    for name in &interference.refs {
        let value = source.and_then(|state| state.refs.get(name));
        set_logical_ref(&mut logical, name, value);
    }
    if interference.head
        && let Some(source) = source
    {
        logical.head = source.head.clone();
        logical.head_commit = source.head_commit.clone();
        if let HeadState::Attached(name) = &source.head {
            set_logical_ref(&mut logical, name, source.refs.get(name));
        }
    }
    logical
}

pub(super) fn marker_observed_state(marker: &Marker) -> Option<GitState> {
    let head = marker.before_head.clone()?;
    let before_refs = marker.before_refs.as_ref()?;
    let refs = before_refs
        .iter()
        .filter_map(|(name, id)| id.clone().map(|id| (name.clone(), id)))
        .collect();
    Some(GitState {
        head,
        head_commit: marker.before_head_commit.clone().flatten(),
        refs,
        raw_tag_oids: BTreeMap::new(),
    })
}

#[doc(hidden)]
pub fn sync_ref_map(sync: &GitSyncRecord) -> BTreeMap<Vec<u8>, GitId> {
    sync.refs().iter().cloned().collect()
}

#[doc(hidden)]
pub fn head_commit(head: &HeadState, refs: &BTreeMap<Vec<u8>, GitId>) -> Option<GitId> {
    match head {
        HeadState::Attached(name) => refs.get(name).cloned(),
        HeadState::Detached(id) => Some(id.clone()),
        HeadState::Unborn(_) => None,
    }
}

pub(super) fn copy_updates(updates: &[RefUpdate]) -> Vec<RefUpdate> {
    updates
        .iter()
        .map(|update| RefUpdate {
            name: update.name.clone(),
            old: update.old.clone(),
            new: update.new.clone(),
        })
        .collect()
}

pub(super) fn planned_refs(observed: &GitState, updates: &[RefUpdate]) -> BTreeMap<Vec<u8>, GitId> {
    let mut refs = observed.refs.clone();
    for update in updates {
        match &update.new {
            Some(new) => {
                refs.insert(update.name.clone(), new.clone());
            }
            None => {
                refs.remove(&update.name);
            }
        }
    }
    refs
}

fn ref_error(error: RefError) -> CliError {
    match error {
        RefError::Moved => CliError::GitBusy,
        RefError::Cli(error) => error,
    }
}

pub(super) enum ApplyRefsError {
    Refs(RefError),
    Head(RefError),
    Cli(CliError),
}

impl ApplyRefsError {
    pub(super) fn into_cli(self) -> CliError {
        match self {
            Self::Refs(error) | Self::Head(error) => ref_error(error),
            Self::Cli(error) => error,
        }
    }
}

fn recovery_ref_keys(
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    planned: &GitSyncRecord,
) -> BTreeSet<Vec<u8>> {
    let mut keys = BTreeSet::new();
    if let Some(before_refs) = &marker.before_refs {
        keys.extend(before_refs.keys().cloned());
    } else {
        if let Some(previous) = previous {
            keys.extend(previous.refs().iter().map(|(name, _)| name.clone()));
        }
        keys.extend(planned.refs().iter().map(|(name, _)| name.clone()));
    }
    keys
}

fn recovery_before_ref(
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    name: &[u8],
) -> Option<GitId> {
    if let Some(before_refs) = &marker.before_refs {
        before_refs.get(name).cloned().flatten()
    } else {
        previous.and_then(|sync| sync_ref_map(sync).get(name).cloned())
    }
}

/// Values at neither their pre-export value nor the plan are Git-side
/// interference. They stay in Git, and the recorded Sync_Point uses their
/// previous values so Import applies the ordinary drift rule to them.
pub(super) fn head_matches_before_during_recovery(
    current: &HeadState,
    before: &HeadState,
    planned_refs: &BTreeMap<Vec<u8>, GitId>,
) -> bool {
    if current == before {
        return true;
    }
    matches!(
        (current, before),
        (HeadState::Unborn(now), HeadState::Attached(prev))
            if now == prev && !planned_refs.contains_key(prev)
    )
}

#[doc(hidden)]
pub fn detect_interference(
    current: &GitState,
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    planned: &GitSyncRecord,
) -> Interference {
    let planned_refs = sync_ref_map(planned);
    let mut keys = recovery_ref_keys(previous, marker, planned);
    keys.extend(current.refs.keys().cloned());
    let mut interference = Interference::default();
    for name in keys {
        let before = recovery_before_ref(previous, marker, &name);
        let target = planned_refs.get(&name).cloned();
        let now = current.refs.get(&name).cloned();
        if now != target && now != before {
            interference.refs.insert(name);
        }
    }
    let before_head = marker
        .before_head
        .clone()
        .or_else(|| previous.map(|sync| sync.head.clone()));
    if current.head != planned.head
        && before_head.is_some_and(|before| {
            !head_matches_before_during_recovery(&current.head, &before, &planned_refs)
        })
    {
        interference.head = true;
    }
    interference
}

pub(super) fn planned_interference(planned: &GitSyncRecord, actual: &GitState) -> Interference {
    let planned_refs = sync_ref_map(planned);
    let mut names: BTreeSet<Vec<u8>> = planned_refs.keys().cloned().collect();
    names.extend(actual.refs.keys().cloned());
    let mut interference = Interference::default();
    for name in names {
        if planned_refs.get(&name) != actual.refs.get(&name) {
            interference.refs.insert(name);
        }
    }
    interference.head = planned.head != actual.head;
    interference
}

pub(super) fn render_head(head: &HeadState) -> String {
    match head {
        HeadState::Attached(name) => format!("attached {}", hex::encode(name)),
        HeadState::Unborn(name) => format!("unborn {}", hex::encode(name)),
        HeadState::Detached(id) => format!("detached {}", hex::encode(id.bytes())),
    }
}
