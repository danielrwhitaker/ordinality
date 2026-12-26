//! File-mode resolution and validation helpers for `ord resolve --tool`.

use std::collections::BTreeMap;
use std::fs;
use std::io;

use pqvcs_cli_core::wc::conflict;
use pqvcs_cli_core::wc::file_kind::{self, ConflictSideKinds};
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, MultiConflict, View};
use pqvcs_kernel::store::ObjectStore;

use crate::display::{escape, shell_quote};
use crate::error::CliError;
use crate::prefs::{LayeredPreferences, PrefKey};
use crate::repo::Repo;

use super::{disk_path, mergetool};

#[doc(hidden)]
pub fn resolve_configured_tool(
    repo: &Repo,
    explicit_tool: Option<&str>,
    preloaded_prefs: Option<&LayeredPreferences>,
) -> Result<(String, Option<String>), CliError> {
    let owned_prefs;
    let prefs = match preloaded_prefs {
        Some(prefs) => prefs,
        None => {
            owned_prefs = LayeredPreferences::load(Some(repo.dir()))?;
            &owned_prefs
        }
    };
    let configured_cmd = prefs
        .configured_get(&PrefKey::MergeToolCmd)
        .map(|(v, _)| v.to_owned());

    if let Some(name) = explicit_tool.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok((name.to_owned(), configured_cmd));
    }

    if let Some(name) = repo
        .config()
        .mergetool
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok((name.to_owned(), configured_cmd));
    }

    let env_template = crate::env::var(mergetool::MERGETOOL_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty());
    if env_template.is_some() {
        return Ok(("env".to_owned(), configured_cmd));
    }

    if let Some((tool, _)) = prefs.configured_get(&PrefKey::MergeTool) {
        return Ok((tool.to_owned(), configured_cmd));
    }

    if configured_cmd.is_some() {
        return Ok(("custom".to_owned(), configured_cmd));
    }

    let tool = mergetool::resolve_tool_name(None, None, None)?;
    Ok((tool, configured_cmd))
}

#[doc(hidden)]
#[derive(Debug)]
pub struct PreparedToolFile {
    pub conflict_id: ObjectId,
    pub base_bytes: Vec<u8>,
    pub current_bytes: Vec<u8>,
    pub other_bytes: Vec<u8>,
    pub(crate) initial_output: Vec<u8>,
    pub resolved_kind: EntryKind,
}

#[doc(hidden)]
#[derive(Debug)]
pub struct TargetRevision {
    pub(crate) view: View,
    pub(crate) rev_id: ObjectId,
    pub(crate) is_wc: bool,
    pub(crate) change: Change,
    pub flat: BTreeMap<Vec<u8>, Entry>,
}

fn merge_three_way_file_mode(conflict: &MultiConflict) -> Option<EntryKind> {
    if let ([base], [ours, theirs]) = (conflict.bases.as_slice(), conflict.adds.as_slice())
        && let (
            Some(b @ (EntryKind::File | EntryKind::Executable)),
            Some(o @ (EntryKind::File | EntryKind::Executable)),
            Some(t @ (EntryKind::File | EntryKind::Executable)),
        ) = (base.kind, ours.kind, theirs.kind)
    {
        return if o == t || t == b {
            Some(o)
        } else if o == b {
            Some(t)
        } else {
            None
        };
    }
    let mut present = conflict
        .adds
        .iter()
        .chain(conflict.bases.iter())
        .filter_map(|s| s.kind)
        .filter(|k| matches!(k, EntryKind::File | EntryKind::Executable));
    let first = present.next()?;
    if present.all(|k| k == first) {
        Some(first)
    } else {
        None
    }
}

pub(super) fn resolve_tool_entry_kind(
    repo: &Repo,
    is_wc: bool,
    path: &[u8],
    conflict: &MultiConflict,
) -> Result<EntryKind, CliError> {
    if let Some(merged) = merge_three_way_file_mode(conflict) {
        return Ok(merged);
    }
    if is_wc && cfg!(unix) {
        let abs = disk_path(repo.root(), path)?;
        match fs::symlink_metadata(&abs) {
            Ok(meta) if meta.file_type().is_file() => {
                return Ok(file_kind::classify_regular_file(
                    &meta,
                    ConflictSideKinds::from_multi_conflict(conflict).preferred_kind(),
                ));
            }
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(source) => return Err(CliError::Io { path: abs, source }),
        }
    }
    Ok(file_kind::classify_regular_file_for_platform(
        false,
        false,
        ConflictSideKinds::from_multi_conflict(conflict).preferred_kind(),
    ))
}

#[doc(hidden)]
pub fn validate_tool_conflict(
    store: &dyn ObjectStore,
    path: &[u8],
    conflict: &MultiConflict,
) -> Result<(), CliError> {
    let escaped = escape(path);
    let quoted = shell_quote(&escaped);
    let kind = conflict::classify_multi(store, conflict)?;
    if !kind.is_text() {
        return Err(CliError::Resolve(format!(
            "cannot launch merge tool for {} conflict at {escaped}; use `ord resolve --take <side> {quoted}` or `ord resolve --extract <dest> --side <side> {quoted}` instead",
            kind.as_str(),
        )));
    }
    let has_non_file_side = conflict
        .bases
        .iter()
        .chain(conflict.adds.iter())
        .filter_map(|s| s.kind)
        .any(|k| !matches!(k, EntryKind::File | EntryKind::Executable));
    if has_non_file_side {
        return Err(CliError::Resolve(format!(
            "cannot launch merge tool for non-file conflict at {escaped}; use `ord resolve --take <side> {quoted}` or `ord resolve --extract <dest> --side <side> {quoted}` instead",
        )));
    }
    if conflict::is_mode_only_conflict(store, conflict)? {
        return Err(CliError::Resolve(format!(
            "cannot launch merge tool for mode-only conflict at {}: text merges cleanly and only file modes differ; use 'ord resolve --take <side>' instead",
            escape(path)
        )));
    }
    Ok(())
}
