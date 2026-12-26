//! Local-only HEAD state stored in `.ord/head`.
//!
//! Tracks whether the local working copy is attached to a named branch in
//! `View.branches` or explicitly detached. Writes are atomic (temp file,
//! `sync_all`, rename with retry, and parent directory flush) and never alter
//! frozen M8 wire formats or operation records.
//!
//! A bounded local-only transition log (`history` lines) is kept inside
//! `.ord/head` so `ord undo` and `ord redo` can accurately restore prior HEAD
//! state across branch switches and forced active-branch deletions while
//! reconciling against the restored `View`.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::repo::{flush_dir, LockMode, Repo};
use crate::temp_name;

/// File name of the local-only HEAD state file inside `.ord/`.
const HEAD_FILE: &str = "head";

/// Maximum accepted size of `.ord/head` in bytes.
const MAX_HEAD_BYTES: u64 = 32 * 1024;

/// Maximum number of local HEAD transition history entries retained in `.ord/head`.
#[doc(hidden)]
pub const MAX_HISTORY_ENTRIES: usize = 64;

/// Local-only active HEAD state for a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalHead {
    /// Attached to a local branch name (without the `refs/heads/` prefix).
    Attached(Vec<u8>),
    /// Explicitly detached from any local branch.
    Detached,
}

/// One recorded local HEAD transition keyed by the operation ID that caused it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct HeadHistoryEntry {
    /// Rendered `ObjectId` of the operation that changed `.ord/head`.
    op_id: String,
    /// The `.ord/head` state immediately before that operation (`None` if `.ord/head` was absent).
    before: Option<LocalHead>,
}

/// Full parsed contents of `.ord/head`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct HeadFile {
    current: LocalHead,
    #[doc(hidden)]
    pub history: Vec<HeadHistoryEntry>,
}

/// Path to `.ord/head` for `repo`.
fn head_path(repo: &Repo) -> PathBuf {
    repo.dir().join(HEAD_FILE)
}

/// Reads the current [`LocalHead`] from `.ord/head`.
///
/// Returns `Ok(None)` when `.ord/head` does not exist yet.
pub fn read(repo: &Repo) -> Result<Option<LocalHead>, CliError> {
    Ok(read_file(repo)?.map(|file| file.current))
}

/// Looks up the recorded `.ord/head` state immediately prior to `op_id`.
///
/// Returns `Ok(Some(before))` when `op_id` was recorded in `.ord/head`'s local
/// transition history (where `before` is `None` if `.ord/head` did not exist
/// before that operation), or `Ok(None)` when `op_id` is not in the history.
pub fn lookup_before(repo: &Repo, op_id: &ObjectId) -> Result<Option<Option<LocalHead>>, CliError> {
    let Some(file) = read_file(repo)? else {
        return Ok(None);
    };
    let needle = op_id.render();
    Ok(file
        .history
        .iter()
        .rev()
        .find(|entry| entry.op_id == needle)
        .map(|entry| entry.before.clone()))
}

/// Atomically writes `head` to `.ord/head`, preserving any existing transition
/// history.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn write(repo: &Repo, head: &LocalHead) -> Result<(), CliError> {
    require_write_lock(repo)?;
    let history = read_file(repo)?.map_or_else(Vec::new, |file| file.history);
    write_file(
        repo,
        &HeadFile {
            current: head.clone(),
            history,
        },
    )
}

/// Atomically writes `next` to `.ord/head` and records `(op_id, before)` in the
/// local transition history so `ord undo` / `ord redo` can restore `before`.
pub fn write_transition(
    repo: &Repo,
    op_id: &ObjectId,
    before: Option<LocalHead>,
    next: &LocalHead,
) -> Result<(), CliError> {
    require_write_lock(repo)?;
    let mut history = read_file(repo)?.map_or_else(Vec::new, |file| file.history);
    let rendered = op_id.render();
    history.retain(|entry| entry.op_id != rendered);
    history.push(HeadHistoryEntry {
        op_id: rendered,
        before,
    });
    if history.len() > MAX_HISTORY_ENTRIES {
        let excess = history.len().saturating_sub(MAX_HISTORY_ENTRIES);
        history.drain(..excess);
    }
    write_file(
        repo,
        &HeadFile {
            current: next.clone(),
            history,
        },
    )
}

/// Reconciles a candidate [`LocalHead`] against a target [`View`] and its
/// working-copy parent revision so local HEAD never points to a deleted branch.
///
/// When `from_history` is `false` (i.e. `candidate` was not explicitly restored
/// from a recorded transition for the undone operation), an attached branch
/// that still exists in `view` but no longer matches `wc_parent` is also
/// reconciled toward a branch matching `wc_parent` (or [`LocalHead::Detached`]).
pub fn reconcile_for_view(
    view: &View,
    wc_parent: Option<&ObjectId>,
    candidate: Option<&LocalHead>,
    from_history: bool,
) -> Option<LocalHead> {
    match candidate {
        Some(LocalHead::Attached(branch)) => {
            if let Some(tip) = view.branch(branch)
                && (from_history || wc_parent.is_none_or(|parent| parent == tip))
            {
                return Some(LocalHead::Attached(branch.clone()));
            }
            Some(fallback_head_for_view(view, wc_parent))
        }
        Some(LocalHead::Detached) => Some(LocalHead::Detached),
        None => Some(fallback_head_for_view(view, wc_parent)),
    }
}

/// Chooses a valid [`LocalHead`] for `view` based on `wc_parent`:
/// - `Attached(main)` if `main` exists and matches `wc_parent`,
/// - `Attached(branch)` if a unique branch in `view` matches `wc_parent`,
/// - `Detached` otherwise.
fn fallback_head_for_view(view: &View, wc_parent: Option<&ObjectId>) -> LocalHead {
    let Some(parent) = wc_parent else {
        return LocalHead::Detached;
    };
    if view.branch(b"main") == Some(parent) {
        return LocalHead::Attached(b"main".to_vec());
    }
    let mut matching = view
        .branches()
        .iter()
        .filter(|(_, tip)| tip == parent)
        .map(|(name, _)| name);
    match (matching.next(), matching.next()) {
        (Some(only), None) => LocalHead::Attached(only.clone()),
        _ => LocalHead::Detached,
    }
}

fn require_write_lock(repo: &Repo) -> Result<(), CliError> {
    if repo.lock_mode() != LockMode::Write {
        return Err(
            KernelError::InvalidParams("writing .ord/head requires LockMode::Write").into(),
        );
    }
    Ok(())
}

#[doc(hidden)]
pub fn read_file(repo: &Repo) -> Result<Option<HeadFile>, CliError> {
    let path = head_path(repo);
    let bytes = match read_bounded(&path, MAX_HEAD_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => return Ok(None),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::Branch(
                ".ord/head must be a regular file".to_owned(),
            ));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::Branch(
                ".ord/head exceeds maximum allowed size".to_owned(),
            ));
        }
        Err(source) => return Err(io_err(&path, source)),
    };
    parse_head_file(&bytes).map(Some)
}

fn write_file(repo: &Repo, file: &HeadFile) -> Result<(), CliError> {
    let bytes = render_head_file(file);
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_HEAD_BYTES) {
        return Err(CliError::Branch(
            ".ord/head exceeds maximum allowed size".to_owned(),
        ));
    }
    let (temp, mut handle) =
        temp_name::create_temp_file(repo.dir(), |suffix| format!("{HEAD_FILE}.tmp-{suffix}"))
            .map_err(|(path, source)| io_err(&path, source))?;

    if let Err(source) = handle.write_all(&bytes).and_then(|()| handle.sync_all()) {
        drop(handle);
        let _ = fs::remove_file(&temp);
        return Err(io_err(&temp, source));
    }
    drop(handle);

    let target = head_path(repo);
    if let Err(source) = pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target) {
        let _ = fs::remove_file(&temp);
        return Err(io_err(&target, source));
    }
    flush_dir(repo.dir())
}

fn render_head_value(head: &LocalHead) -> Vec<u8> {
    match head {
        LocalHead::Attached(name) => {
            let mut out = Vec::with_capacity(b"attached ".len().saturating_add(name.len()));
            out.extend_from_slice(b"attached ");
            out.extend_from_slice(name);
            out
        }
        LocalHead::Detached => b"detached".to_vec(),
    }
}

fn render_head_file(file: &HeadFile) -> Vec<u8> {
    let mut out = render_head_value(&file.current);
    out.push(b'\n');
    for entry in &file.history {
        out.extend_from_slice(b"history ");
        out.extend_from_slice(entry.op_id.as_bytes());
        out.push(b' ');
        match &entry.before {
            Some(LocalHead::Attached(name)) => {
                out.extend_from_slice(b"attached ");
                out.extend_from_slice(hex::encode(name).as_bytes());
            }
            Some(LocalHead::Detached) => out.extend_from_slice(b"detached"),
            None => out.extend_from_slice(b"none"),
        }
        out.push(b'\n');
    }
    out
}

fn parse_head_file(bytes: &[u8]) -> Result<HeadFile, CliError> {
    let mut lines = bytes.split(|&b| b == b'\n');
    let first_raw = lines
        .next()
        .ok_or_else(|| CliError::Branch("malformed .ord/head: file is empty".to_owned()))?;
    let first = strip_cr(first_raw);
    let current = parse_current_line(first)?;

    let mut history = Vec::new();
    for raw in lines {
        let line = strip_cr(raw);
        if line.is_empty() {
            continue;
        }
        if let Some(entry) = parse_history_line(line) {
            history.push(entry);
        } else {
            return Err(CliError::Branch(
                "malformed .ord/head: unrecognized line".to_owned(),
            ));
        }
    }
    Ok(HeadFile { current, history })
}

fn strip_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn parse_current_line(line: &[u8]) -> Result<LocalHead, CliError> {
    if line == b"detached" {
        return Ok(LocalHead::Detached);
    }
    if let Some(name) = line.strip_prefix(b"attached ")
        && !name.is_empty()
    {
        return Ok(LocalHead::Attached(name.to_vec()));
    }
    Err(CliError::Branch(
        "malformed .ord/head: expected 'attached <branch>' or 'detached'".to_owned(),
    ))
}

fn parse_history_line(line: &[u8]) -> Option<HeadHistoryEntry> {
    let rest = line.strip_prefix(b"history ")?;
    let space = rest.iter().position(|&b| b == b' ')?;
    let op_id_bytes = rest.get(..space)?;
    let op_id = std::str::from_utf8(op_id_bytes).ok()?.to_owned();
    if op_id.is_empty() {
        return None;
    }
    let state_bytes = rest.get(space.saturating_add(1)..)?;
    let before = if state_bytes == b"none" {
        None
    } else if state_bytes == b"detached" {
        Some(LocalHead::Detached)
    } else {
        let hex_name = state_bytes.strip_prefix(b"attached ")?;
        let decoded = hex::decode(hex_name).ok()?;
        if decoded.is_empty() {
            return None;
        }
        Some(LocalHead::Attached(decoded))
    };
    Some(HeadHistoryEntry { op_id, before })
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}
