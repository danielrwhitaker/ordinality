//! Class 7 orphan scanner: stale locks and missing, moved, or foreign workspace roots.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::repo::LockHolderInfo;

use super::{short_hex, OrphanClass, OrphanItem, RecoveryGuidance};
use crate::display::{escape, shell_quote};
use crate::error::CliError;
use crate::git::colocate;
use crate::helpers::load_view;
use crate::ops::OpIndex;
use crate::repo::{LockProbeStatus, Repo};

/// Class 7: Stale locks and missing, moved, or foreign workspace roots.
pub(super) fn scan_stale_locks_and_roots(
    repo: &Repo,
    idx: &OpIndex,
    colocated: bool,
    lock_status: LockProbeStatus,
    known_run_hexes: &HashSet<String>,
    items: &mut Vec<OrphanItem>,
) -> Result<(), CliError> {
    // 1. Repository lock probe outcome.
    match lock_status {
        LockProbeStatus::Available => {}
        LockProbeStatus::WriterActive => {
            let holder: LockHolderInfo = repo.read_lock_info();
            let mut holder_parts = Vec::new();
            if let Some(pid) = holder.pid {
                holder_parts.push(format!("pid {pid}"));
            }
            if let Some(cmd) = holder.command.as_deref().filter(|c| !c.is_empty()) {
                holder_parts.push(format!("command '{}'", escape(cmd.as_bytes())));
            }
            if let Some(ts) = holder.timestamp {
                holder_parts.push(format!("since unix {ts}"));
            }
            let summary = if holder_parts.is_empty() {
                "repository lock (.ord/lock) is currently held by another process".to_owned()
            } else {
                format!(
                    "repository lock (.ord/lock) is currently held by another process ({})",
                    holder_parts.join(", ")
                )
            };
            let guidance = match holder.pid {
                Some(pid) => format!(
                    "wait for pid {pid} to finish, or retry with --lock-timeout (OS locks release automatically on exit; do not delete '.ord/lock')"
                ),
                None => "wait for the holding process to finish, or retry with --lock-timeout (OS locks release automatically on exit; do not delete '.ord/lock')"
                    .to_owned(),
            };
            items.push(OrphanItem {
                class: OrphanClass::StaleLockOrRoot,
                id: ".ord/lock".to_owned(),
                summary,
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery: RecoveryGuidance::manual(guidance),
                blocks_gc: true,
            });
        }
        LockProbeStatus::Missing => {
            items.push(OrphanItem {
                class: OrphanClass::StaleLockOrRoot,
                id: ".ord/lock".to_owned(),
                summary: "repository lock file (.ord/lock) is missing (run 'ord status' or 'ord verify' to recreate it automatically)"
                    .to_owned(),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery: RecoveryGuidance::command("ord status"),
                blocks_gc: true,
            });
        }
    }

    // 2. Stale agent run lock files under `.ord/runs/<id>/active` whose run is
    //    not recorded in the oplog.
    let runs_dir = repo.dir().join("runs");
    if let Ok(entries) = fs::read_dir(&runs_dir) {
        let mut stale_runs: BTreeMap<String, PathBuf> = BTreeMap::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(run_hex) = name.to_str() else {
                continue;
            };
            if known_run_hexes.contains(run_hex) {
                continue;
            }
            let active_path = entry.path().join("active");
            if let Ok(file) = File::open(&active_path)
                && let Ok(()) = file.try_lock_shared()
            {
                drop(file);
                stale_runs.insert(run_hex.to_owned(), active_path);
            }
        }
        for (run_hex, _) in stale_runs {
            let short = short_hex(&run_hex);
            items.push(OrphanItem {
                class: OrphanClass::StaleLockOrRoot,
                id: format!("runs/{short}/active"),
                summary: format!(
                    "stale agent run lock (.ord/runs/{short}/active) has no matching operation in the log"
                ),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery: RecoveryGuidance::manual(format!(
                    "confirm no agent wrapper is running for run {short}, then delete '.ord/runs/{run_hex}/active'"
                )),
                blocks_gc: true,
            });
        }
    }

    // 3. Stale Git lock files when colocated.
    if colocated && let Ok(dot_git) = colocate::validate_dot_git(repo.root()) {
        for lock_name in ["index.lock", "HEAD.lock", "packed-refs.lock"] {
            let lock_path = dot_git.join(lock_name);
            if lock_path.exists() {
                items.push(OrphanItem {
                    class: OrphanClass::StaleLockOrRoot,
                    id: format!(".git/{lock_name}"),
                    summary: format!(
                        "Git lock file (.git/{lock_name}) is present; a Git operation may be active or interrupted"
                    ),
                    reachable_elsewhere: false,
                    reachability_locations: Vec::new(),
                    recovery: RecoveryGuidance::manual(format!(
                        "confirm no Git process is running, then delete '.git/{lock_name}'"
                    )),
                    blocks_gc: true,
                });
            }
        }
    }

    // 4. Primary root validation (missing, non-directory, or foreign OS path).
    let root = repo.root();
    let root_str = root.to_string_lossy();
    if let Some(reason) = detect_foreign_path(&root_str, cfg!(windows)) {
        items.push(OrphanItem {
            class: OrphanClass::StaleLockOrRoot,
            id: escape(root.as_os_str().as_encoded_bytes()),
            summary: format!("workspace root uses a foreign OS path format ({reason})"),
            reachable_elsewhere: false,
            reachability_locations: Vec::new(),
            recovery: RecoveryGuidance::manual(
                "open this repository from the operating system that matches its native path format",
            ),
            blocks_gc: true,
        });
    } else if !root.is_dir() {
        items.push(OrphanItem {
            class: OrphanClass::StaleLockOrRoot,
            id: escape(root.as_os_str().as_encoded_bytes()),
            summary: "workspace root directory is missing or moved".to_owned(),
            reachable_elsewhere: false,
            reachability_locations: Vec::new(),
            recovery: RecoveryGuidance::manual(
                "restore the missing workspace root directory or re-open the repository from its current location",
            ),
            blocks_gc: true,
        });
    }

    // 5. Linked workspace metadata checks if `.ord/workspaces/` exists.
    scan_linked_workspace_roots(repo, idx, items);

    Ok(())
}

/// Inspects `.ord/workspaces/<id>/workspace-state` (or `root`) entries if
/// present, reporting missing, moved, or foreign workspace roots.
fn scan_linked_workspace_roots(repo: &Repo, idx: &OpIndex, items: &mut Vec<OrphanItem>) {
    let workspaces_dir = repo.dir().join("workspaces");
    let Ok(entries) = fs::read_dir(&workspaces_dir) else {
        return;
    };
    let current_view = idx
        .current_view()
        .and_then(|view_id| load_view(repo.store(), view_id).ok());
    let mut dirs: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            Some((name, e.path()))
        })
        .collect();
    dirs.sort_by(|a, b| a.0.cmp(&b.0));

    for (ws_id, ws_dir) in dirs {
        let root_file = ws_dir.join("root");
        let Ok(raw) = fs::read_to_string(&root_file) else {
            continue;
        };
        let recorded = raw.trim();
        if recorded.is_empty() {
            continue;
        }
        let short = short_hex(&ws_id);
        let can_forget = ws_id != Repo::DEFAULT_WORKSPACE_NAME
            && current_view
                .as_ref()
                .is_some_and(|v| v.workspace(ws_id.as_bytes()).is_some());
        if let Some(reason) = detect_foreign_path(recorded, cfg!(windows)) {
            let recovery = if can_forget {
                RecoveryGuidance::command(format!(
                    "ord workspace forget {}",
                    shell_quote(&escape(ws_id.as_bytes()))
                ))
            } else {
                RecoveryGuidance::manual(format!(
                    "open this repository on the OS matching '{}' or delete the stale '.ord/workspaces/{ws_id}' metadata directory",
                    escape(recorded.as_bytes())
                ))
            };
            items.push(OrphanItem {
                class: OrphanClass::StaleLockOrRoot,
                id: format!("workspace:{short}"),
                summary: format!(
                    "linked workspace {short} root '{}' uses a foreign OS path format ({reason})",
                    escape(recorded.as_bytes())
                ),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery,
                blocks_gc: true,
            });
            continue;
        }
        let recorded_path = Path::new(recorded);
        if !recorded_path.is_dir() {
            let recovery = if can_forget {
                RecoveryGuidance::command(format!(
                    "ord workspace forget {}",
                    shell_quote(&escape(ws_id.as_bytes()))
                ))
            } else {
                RecoveryGuidance::manual(format!(
                    "restore the missing workspace directory '{}' or delete the stale '.ord/workspaces/{ws_id}' metadata directory",
                    escape(recorded.as_bytes())
                ))
            };
            items.push(OrphanItem {
                class: OrphanClass::StaleLockOrRoot,
                id: format!("workspace:{short}"),
                summary: format!(
                    "linked workspace {short} root '{}' is missing or moved",
                    escape(recorded.as_bytes())
                ),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery,
                blocks_gc: true,
            });
        }
    }
}

/// Detects cross-OS foreign path formats (M9b R12/R13):
/// - On Windows (`is_windows == true`): WSL paths like `/mnt/c/...`
/// - On Unix/Linux (`is_windows == false`): Windows drive paths like `C:\...` or `C:/...`
fn detect_foreign_path(path: &str, is_windows: bool) -> Option<&'static str> {
    if is_windows {
        let rest = path.strip_prefix("/mnt/")?;
        let mut chars = rest.chars();
        let drive = chars.next()?;
        let sep = chars.next();
        if drive.is_ascii_alphabetic() && matches!(sep, Some('/') | None) {
            return Some("WSL /mnt/<drive>/ path on Windows");
        }
        None
    } else {
        let bytes = path.as_bytes();
        let first = *bytes.first()?;
        let second = *bytes.get(1)?;
        let third = bytes.get(2).copied();
        if first.is_ascii_alphabetic()
            && second == b':'
            && matches!(third, Some(b'\\') | Some(b'/'))
        {
            return Some("Windows drive path on Unix");
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_foreign_wsl_and_windows_paths() {
        assert!(detect_foreign_path("/mnt/c/Users/dev/repo", true).is_some());
        assert!(detect_foreign_path("/mnt/d", true).is_some());
        assert!(detect_foreign_path("C:\\Users\\dev\\repo", true).is_none());
        assert!(detect_foreign_path("/mnt/c/Users/dev/repo", false).is_none());

        assert!(detect_foreign_path("C:\\Users\\dev\\repo", false).is_some());
        assert!(detect_foreign_path("D:/work/repo", false).is_some());
        assert!(detect_foreign_path("/home/dev/repo", false).is_none());
    }

    #[test]
    fn recovery_guidance_formats_commands_and_manual_steps_distinctly() {
        let cmd = RecoveryGuidance::command("ord workspace forget secondary");
        assert_eq!(
            cmd.command.as_deref(),
            Some("ord workspace forget secondary")
        );
        assert_eq!(cmd.next_line(), "run 'ord workspace forget secondary'");

        let manual = RecoveryGuidance::manual("wait for the active ord process to finish");
        assert_eq!(manual.command, None);
        assert_eq!(
            manual.next_line(),
            "wait for the active ord process to finish"
        );
    }
}
