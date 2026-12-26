//! Shared Git remote and stack-branch discovery helpers used by `ord git`,
//! `ord pr`, and multi-forge remote detection.

use std::collections::HashSet;
use std::ffi::OsStr;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::git::binary::Git;

fn ancestors_of_parents(repo: &Repo, roots: Vec<ObjectId>) -> Result<HashSet<ObjectId>, CliError> {
    let mut visited = HashSet::new();
    let mut work = roots;
    while let Some(id) = work.pop() {
        if !visited.insert(id.clone()) {
            continue;
        }
        let change = Change::decode(&repo.store().get(&id)?).map_err(KernelError::from)?;
        work.extend(change.parents);
    }
    Ok(visited)
}

/// Returns the currently attached local Git branch name (`refs/heads/<name>`), if any.
pub fn current_attached_branch(git: &Git) -> Option<String> {
    let out = git
        .run(
            &[
                OsStr::new("symbolic-ref"),
                OsStr::new("--quiet"),
                OsStr::new("HEAD"),
            ],
            b"",
        )
        .ok()?;
    let full = std::str::from_utf8(&out).ok()?.trim();
    full.strip_prefix("refs/heads/").map(str::to_owned)
}

/// Resolves the target Git remote for pushing or forge detection.
pub fn resolve_push_remote(
    git: &Git,
    explicit: Option<&str>,
    current_branch: Option<&str>,
) -> Result<String, CliError> {
    if let Some(remote) = explicit {
        return Ok(remote.to_owned());
    }
    if let Some(branch) = current_branch {
        let key = format!("branch.{branch}.remote");
        if let Ok(out) = git.run(
            &[
                OsStr::new("config"),
                OsStr::new("--get"),
                OsStr::new(key.as_str()),
            ],
            b"",
        ) && let Ok(text) = std::str::from_utf8(&out)
        {
            let remote = text.trim();
            if !remote.is_empty() {
                return Ok(remote.to_owned());
            }
        }
    }
    let out = git.run(&[OsStr::new("remote")], b"")?;
    let remotes: Vec<&str> = std::str::from_utf8(&out)
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if remotes.contains(&"origin") {
        return Ok("origin".to_owned());
    }
    if let [only] = remotes.as_slice() {
        return Ok((*only).to_owned());
    }
    Err(CliError::Git {
        command: "push".to_owned(),
        status: None,
        stderr: "no default Git remote found; pass a remote name explicitly".to_owned(),
    })
}

/// Resolves the default trunk branch name for `remote` via `refs/remotes/<remote>/HEAD`.
pub fn resolve_remote_trunk(git: &Git, remote: &str) -> Option<String> {
    let head_ref = format!("refs/remotes/{remote}/HEAD");
    let out = git
        .run(
            &[
                OsStr::new("symbolic-ref"),
                OsStr::new("--quiet"),
                OsStr::new(head_ref.as_str()),
            ],
            b"",
        )
        .ok()?;
    let full = std::str::from_utf8(&out).ok()?.trim();
    let prefix = format!("refs/remotes/{remote}/");
    full.strip_prefix(&prefix)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

/// Returns `true` when `branch` is the excluded trunk branch (`remote_trunk`, or `main`/`master`).
pub fn is_excluded_trunk(branch: &str, remote_trunk: Option<&str>) -> bool {
    match remote_trunk {
        Some(trunk) => branch == trunk,
        None => matches!(branch, "main" | "master"),
    }
}

/// Collects local stack branches reachable from the working copy that need export or push.
pub fn collect_stack_branches(
    repo: &Repo,
    idx: &OpIndex,
    git: &Git,
    remote: &str,
    include_trunk: bool,
) -> Result<Vec<String>, CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok(Vec::new());
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let wc = Change::decode(&repo.store().get(&view.working_copy)?).map_err(KernelError::from)?;
    let reachable = ancestors_of_parents(repo, wc.parents)?;
    let mapping = crate::git::mapping::load_read_only(repo, idx)?;
    let remote_trunk = (!include_trunk)
        .then(|| resolve_remote_trunk(git, remote))
        .flatten();

    let mut branches = Vec::new();
    for (name_bytes, rev) in view.branches() {
        if crate::git::drift::base_for_parked_branch(name_bytes).is_some() {
            continue;
        }
        if !reachable.contains(rev) {
            continue;
        }
        let Ok(branch) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        if !include_trunk && is_excluded_trunk(branch, remote_trunk.as_deref()) {
            continue;
        }
        let local_ref = format!("refs/heads/{branch}");
        let exported_hex = mapping
            .git_for_revision(rev)
            .map(|git_id| hex::encode(git_id.bytes()));
        let local_head_hex = git
            .run(
                &[
                    OsStr::new("rev-parse"),
                    OsStr::new("--verify"),
                    OsStr::new("--quiet"),
                    OsStr::new(local_ref.as_str()),
                ],
                b"",
            )
            .ok()
            .and_then(|out| std::str::from_utf8(&out).ok().map(|s| s.trim().to_owned()));
        let needs_export = match (&exported_hex, &local_head_hex) {
            (Some(expected), Some(actual)) => expected != actual,
            _ => true,
        };
        if !needs_export {
            let remote_ref = format!("refs/remotes/{remote}/{branch}");
            // Skip branches that are already equal to or behind their remote-tracking ref.
            let remote_exists = git
                .run(
                    &[
                        OsStr::new("rev-parse"),
                        OsStr::new("--verify"),
                        OsStr::new("--quiet"),
                        OsStr::new(remote_ref.as_str()),
                    ],
                    b"",
                )
                .is_ok();
            if remote_exists
                && git
                    .run(
                        &[
                            OsStr::new("merge-base"),
                            OsStr::new("--is-ancestor"),
                            OsStr::new(local_ref.as_str()),
                            OsStr::new(remote_ref.as_str()),
                        ],
                        b"",
                    )
                    .is_ok()
            {
                continue;
            }
        }
        branches.push(branch.to_owned());
    }
    Ok(branches)
}
