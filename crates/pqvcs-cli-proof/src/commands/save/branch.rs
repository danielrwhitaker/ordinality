//! Branch resolution helpers for `ord save`.

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;

/// Branch resolution state from a colocated Git sync point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncPointBranch {
    /// Non-colocated repository, or colocated repository with no sync point yet
    /// or unborn `HEAD` and no active Git operation.
    DefaultMain,
    /// Colocated repository attached to a specific `refs/heads/*` branch.
    /// When `fallback_to_main` is `false` (during an active Git operation),
    /// only the attached branch itself may advance without falling back to `main`.
    Attached {
        /// Attached Git branch name without the `refs/heads/` prefix.
        name: Vec<u8>,
        /// Whether saving may fall back to advancing `main` when the attached
        /// branch does not match the parent revision.
        fallback_to_main: bool,
    },
    /// Colocated repository with a detached Git `HEAD` (or no attached branch
    /// during an active Git operation): do not advance `main` or any other branch.
    Detached,
}

/// Resolves the attached Git branch state from the latest colocated sync point.
pub fn attached_sync_point_branch(repo: &Repo, idx: &OpIndex) -> Result<SyncPointBranch, CliError> {
    let local_head = crate::head::read(repo)?;
    if !crate::git::colocate::is_colocated(repo) {
        return Ok(match local_head {
            Some(crate::head::LocalHead::Attached(name)) => SyncPointBranch::Attached {
                name,
                fallback_to_main: false,
            },
            Some(crate::head::LocalHead::Detached) => SyncPointBranch::Detached,
            None => SyncPointBranch::DefaultMain,
        });
    }
    let git_dir = crate::git::colocate::resolve_git_dirs(repo.root())?.git_dir;
    let in_progress = crate::git::index::in_progress(&git_dir)?.is_some();
    if let Some(local_head) = local_head {
        return Ok(match local_head {
            crate::head::LocalHead::Attached(name) => SyncPointBranch::Attached {
                name,
                fallback_to_main: false,
            },
            crate::head::LocalHead::Detached => SyncPointBranch::Detached,
        });
    }
    let fallback_state = if in_progress {
        SyncPointBranch::Detached
    } else {
        SyncPointBranch::DefaultMain
    };
    let Some(sync_id) = idx.git_syncs().last() else {
        return Ok(fallback_state);
    };
    let sync = GitSyncRecord::decode(&repo.store().get(sync_id)?).map_err(KernelError::from)?;
    match sync.head {
        HeadState::Detached(_) => Ok(SyncPointBranch::Detached),
        HeadState::Attached(head) | HeadState::Unborn(head) => {
            let Some(branch) = head.strip_prefix(b"refs/heads/") else {
                return Ok(fallback_state);
            };
            if branch.is_empty() {
                return Ok(fallback_state);
            }
            Ok(SyncPointBranch::Attached {
                name: branch.to_vec(),
                fallback_to_main: !in_progress,
            })
        }
    }
}

/// Determines which branch (if any) should advance for a save revision.
pub fn branch_to_move(
    view: &View,
    parent: Option<&ObjectId>,
    attached: &SyncPointBranch,
) -> Option<Vec<u8>> {
    let follows = |branch: &[u8]| match view.branch(branch) {
        None => true,
        Some(tip) => Some(tip) == parent,
    };
    match attached {
        SyncPointBranch::Detached => None,
        SyncPointBranch::Attached {
            name,
            fallback_to_main,
        } => {
            if name == b"main" {
                follows(b"main").then(|| b"main".to_vec())
            } else if view.branch(name) == parent {
                Some(name.clone())
            } else if *fallback_to_main && follows(b"main") {
                Some(b"main".to_vec())
            } else {
                None
            }
        }
        SyncPointBranch::DefaultMain => follows(b"main").then(|| b"main".to_vec()),
    }
}
