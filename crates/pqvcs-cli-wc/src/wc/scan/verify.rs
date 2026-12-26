//! Fast stat-only verification that a working copy still matches a prior
//! [`WcState`] snapshot without opening or re-hashing regular files.

use std::fs;
use std::io;
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::history::{check_entry_name, EntryKind};

use crate::wc::file_kind;
use crate::wc::ignore::IgnoreRules;
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::{fingerprint_of_metadata, mtime_ns, PathState, WcState};
use crate::wc::tree::join;

use super::helpers::{has_nested_repository, list_dir, load_git_excludes};

/// Verifies via directory listing and `symlink_metadata` alone that the
/// working copy on disk still matches `state` with no added, deleted,
/// modified, or newly unignored entries.
///
/// Any ambiguity (non-normal `PathState`, submodules, sparse checkout rules,
/// symlink-as-file mode, unreadable directories/excludes, nested repositories,
/// invalid names, or records not yet satisfying [`WcState::is_fresh`])
/// conservatively returns `Ok(false)` so the caller falls back to a full scan.
pub fn verify_wc_matches_state(
    repo: &Repo,
    state: &WcState,
    git_rules: &GitWcRules,
) -> Result<bool, CliError> {
    if git_rules.symlinks_as_files || !git_rules.sparse.is_empty() {
        return Ok(false);
    }
    for rec in state.records.values() {
        match &rec.state {
            PathState::Normal(entry) if entry.kind != EntryKind::Submodule => {}
            _ => return Ok(false),
        }
    }

    let mut verifier = Verifier {
        state,
        rules: IgnoreRules::with_ignore_case(git_rules.ignore_case),
        visited: vec![false; state.records.len()],
        visited_count: 0,
    };
    if load_git_excludes(
        repo.root(),
        repo.dir(),
        git_rules.excludes.as_deref(),
        &mut verifier.rules,
    )
    .is_err()
    {
        return Ok(false);
    }
    if !verifier.walk(repo.root(), b"", false) {
        return Ok(false);
    }
    Ok(verifier.visited_count == state.records.len())
}

struct Verifier<'a> {
    state: &'a WcState,
    rules: IgnoreRules,
    visited: Vec<bool>,
    visited_count: usize,
}

impl Verifier<'_> {
    fn walk(&mut self, abs: &Path, rel: &[u8], ignored: bool) -> bool {
        let Ok(names) = list_dir(abs) else {
            return false;
        };
        if !rel.is_empty() && !matches!(has_nested_repository(abs, &names), Ok(false)) {
            return false;
        }
        let mut pushed_scope = false;
        if !ignored
            && names.iter().any(|entry| {
                entry
                    .name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(b".gitignore"))
            })
        {
            let file = abs.join(".gitignore");
            match fs::symlink_metadata(&file).and_then(|m| {
                if m.is_file() {
                    fs::read(&file).map(Some)
                } else {
                    Ok(None)
                }
            }) {
                Ok(Some(c)) => {
                    if rel.is_empty() {
                        self.rules.add_file(b"", &c);
                    } else {
                        pushed_scope = self.rules.push_scope(rel, &c);
                    }
                }
                Ok(None) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return false,
            }
        }
        let mut ok = true;
        for mut dir_entry in names {
            let Some(name) = dir_entry.name.take() else {
                ok = false;
                break;
            };
            if name == b".ord"
                || name == b".git"
                || (rel.is_empty() && name.starts_with(b".ord-init-"))
            {
                continue;
            }
            if check_entry_name(&name).is_err() || is_hfs_repository_alias(&name) {
                ok = false;
                break;
            }
            let path = join(rel, &name);
            let basename_start = path.len().saturating_sub(name.len());
            if !self.entry(&abs.join(&dir_entry.os), &path, basename_start, ignored) {
                ok = false;
                break;
            }
        }
        if pushed_scope {
            self.rules.pop_scope();
        }
        ok
    }

    fn entry(&mut self, abs: &Path, path: &[u8], basename_start: usize, ignored: bool) -> bool {
        let Ok(meta) = fs::symlink_metadata(abs) else {
            return false;
        };
        let ft = meta.file_type();
        let basename = path.get(basename_start..).unwrap_or(path);
        if ft.is_dir() {
            let dir_ignored = ignored
                || self
                    .rules
                    .is_ignored_in_scope_with_basename(path, basename, true);
            if dir_ignored && !self.state.records.any_under(path, |_| true) {
                return true;
            }
            return self.walk(abs, path, dir_ignored);
        }
        let Some(idx) = self.state.records.index_of(path) else {
            // Unrecorded entry is only acceptable if ignored.
            return ignored
                || self
                    .rules
                    .is_ignored_in_scope_with_basename(path, basename, false);
        };
        let Some(slot) = self.visited.get_mut(idx) else {
            return false;
        };
        if *slot {
            return false;
        }
        *slot = true;
        self.visited_count = self.visited_count.saturating_add(1);

        let Some((_, rec)) = self.state.records.get_index(idx) else {
            return false;
        };
        let PathState::Normal(entry) = &rec.state else {
            return false;
        };
        if ft.is_symlink() {
            if entry.kind != EntryKind::Symlink {
                return false;
            }
        } else if ft.is_file() {
            let kind = file_kind::classify_regular_file(&meta, Some(entry.kind));
            if kind != entry.kind {
                return false;
            }
        } else {
            return false;
        }
        let mtime = mtime_ns(&meta);
        let fp = fingerprint_of_metadata(&meta);
        self.state.is_fresh(rec, meta.len(), mtime, fp)
    }
}
