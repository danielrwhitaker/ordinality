//! Git index updates, sparse checkout and in-progress operations.
//!
//! Step 5 of the export (design.md, "CLI: export"): after `HEAD`'s commit
//! changed, the index is reset to the new commit's tree, staged work that
//! exists only in the index is rescued first, sparse-checkout skip-worktree
//! marks are restored, and Unmaterialized/Pending paths are marked
//! skip-worktree in every export. While a Git operation is in progress,
//! `HEAD` and the index are left alone (Requirement 11.4). `.git/index.lock`
//! contention is retried after 50, 100, 200, 400 and 800 ms; if the lock is
//! still held the update is reported as pending (never an error) so the
//! caller can write `index = pending` into the export marker, print a status
//! line and retry at the start of the next command (Requirement 8.9).

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, SystemTime};

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};

use super::binary::Git;
use super::config::GitConfig;
use super::objects::CatFile;
use super::sync::fault;
use pqvcs_cli_core::repo::{flush_dir, Repo};
use pqvcs_cli_core::CliError;

/// The waits between tries of an index update blocked by `.git/index.lock`
/// (Requirement 8.9).
pub const INDEX_LOCK_BACKOFF_MS: [u64; 5] = [50, 100, 200, 400, 800];

/// Counter for unique temporary index files inside `.git/`.
static TEMP_INDEX_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Raw bytes and modification timestamp of `.git/index` at capture time, or
/// `None` when `.git/index` did not exist. Equality compares only the raw
/// index bytes so compare-and-swap validation under `.git/index.lock` remains
/// strictly content-based while preserving the prior mtime for racy-git
/// detection during `git read-tree --reset`.
#[derive(Debug, Clone)]
pub struct IndexSnapshot {
    bytes: Option<Vec<u8>>,
    #[doc(hidden)]
    pub mtime: Option<SystemTime>,
}

impl PartialEq for IndexSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for IndexSnapshot {}

/// The staged tree and raw `.git/index` snapshot captured together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedIndex {
    /// The tree ID produced by `git write-tree` on `snapshot`.
    pub staged: GitId,
    /// The exact `.git/index` bytes that `staged` was computed from.
    pub snapshot: IndexSnapshot,
}

/// Reads an index file's bytes and modification timestamp from one open handle.
fn read_index_file(path: &Path) -> Result<(Vec<u8>, Option<SystemTime>), CliError> {
    let mut file = fs::File::open(path).map_err(|e| CliError::io(path, e))?;
    let mtime = file.metadata().and_then(|meta| meta.modified()).ok();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| CliError::io(path, e))?;
    Ok((bytes, mtime))
}

/// Reads the current `.git/index` bytes and mtime, or `None` if `.git/index` is absent.
#[doc(hidden)]
pub fn snapshot_index(git_dir: &Path) -> Result<IndexSnapshot, CliError> {
    let path = git_dir.join("index");
    let mut file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(IndexSnapshot {
                bytes: None,
                mtime: None,
            });
        }
        Err(e) => return Err(CliError::io(path.as_path(), e)),
    };
    let mtime = file.metadata().and_then(|meta| meta.modified()).ok();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| CliError::io(path.as_path(), e))?;
    Ok(IndexSnapshot {
        bytes: Some(bytes),
        mtime,
    })
}

#[doc(hidden)]
pub mod lock;
use lock::{
    nul_join, recover_interrupted_index_update, retry_loop, trim_newline, OwnedIndexLock, TempIndex,
};

/// The state file remembering which paths the Bridge marked skip-worktree:
/// `.ord/git/skip-worktree`, NUL-separated sorted paths.
pub(crate) const SKIP_WORKTREE_FILE: &str = "skip-worktree";

/// Reports the name of the Git operation in progress, if there is one.
///
/// The operation names are for user messages such as
/// [`CliError::GitInProgress`]. Rebase directories win over the other files:
/// an interactive rebase that stopped at a merge conflict leaves both
/// `rebase-merge/` and `MERGE_HEAD`, and the operation in progress is the
/// rebase. A lone `sequencer/` is a multi-commit cherry-pick or revert
/// sequence between steps, reported as "sequencer".
pub fn in_progress(git_dir: &Path) -> Result<Option<&'static str>, CliError> {
    let markers: &[(&str, bool, &'static str)] = &[
        ("rebase-merge", true, "rebase"),
        ("rebase-apply", true, "rebase"),
        ("MERGE_HEAD", false, "merge"),
        ("CHERRY_PICK_HEAD", false, "cherry-pick"),
        ("REVERT_HEAD", false, "revert"),
        ("BISECT_LOG", false, "bisect"),
        ("sequencer", true, "sequencer"),
    ];
    for (name, is_dir, operation) in markers {
        let path = git_dir.join(name);
        match fs::metadata(&path) {
            Ok(meta) if meta.is_dir() == *is_dir => return Ok(Some(operation)),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(CliError::io(path.as_path(), e)),
        }
    }
    Ok(None)
}

/// Tracks per-export index preflight checks so adjacent steps within one
/// export do not repeat `recover_interrupted_index_update` or unlocked
/// `in_progress` scans.
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct IndexSession {
    recovered: bool,
    in_progress_checked: bool,
    replacements_may_apply: Option<bool>,
}

impl IndexSession {
    #[doc(hidden)]
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_replacements_may_apply(replacements_may_apply: Option<bool>) -> Self {
        Self {
            replacements_may_apply,
            ..Self::default()
        }
    }

    pub(crate) fn replacements_may_apply(&mut self, git: &Git, cfg: &GitConfig) -> bool {
        *self
            .replacements_may_apply
            .get_or_insert_with(|| replacement_refs_may_apply(git, cfg))
    }

    pub(crate) fn invalidate_in_progress(&mut self) {
        self.in_progress_checked = false;
    }

    fn ensure_ready(&mut self, git_dir: &Path) -> Result<Option<&'static str>, CliError> {
        if !self.recovered {
            recover_interrupted_index_update(git_dir)?;
            self.recovered = true;
        }
        if !self.in_progress_checked {
            if let Some(operation) = in_progress(git_dir)? {
                return Ok(Some(operation));
            }
            self.in_progress_checked = true;
        }
        Ok(None)
    }
}

/// The outcome of [`capture_staged_once`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureOutcome {
    /// The staged tree equals the old `HEAD` tree or the working copy's
    /// Clean_Conversion: nothing in the index needs rescuing. Carries the
    /// staged tree and index snapshot so the subsequent reset verifies that
    /// `.git/index` still holds what this capture decided about.
    Clean(CapturedIndex),
    /// The staged tree exists only in the index: the caller must import this
    /// Git tree as a Rescue_Revision and record M2's rescue Operation before
    /// the index is reset. The data fits M2's rescue shape in ops.rs and
    /// wc/checkout.rs: `op_type::RESCUE` keeps the View unchanged and adds
    /// the Rescue_Revision built from this tree, parented on the
    /// Working_Copy_Change's Revision before the command.
    Rescue(CapturedIndex),
    /// `.git/index.lock` was held through every retry. Nothing ran and no
    /// rescue was detected; the caller retries by calling [`capture_staged_once`]
    /// again at the start of the next command.
    Pending,
    /// A Git operation is in progress; nothing was touched.
    InProgress(&'static str),
}

/// Captures what the index holds staged in a single non-sleeping attempt, for
/// the rescue decision of export step 5 (Requirement 8.6). Callers drive the
/// Requirement 8.9 retry backoff loop across the whole capture-rescue-reset
/// cycle.
///
/// Runs `git write-tree` and compares the tree with the old `HEAD` commit's
/// tree and with the Clean_Conversion of the Working_Copy as last
/// snapshotted. `old_head_tree` is `None` when `HEAD` is unborn; the empty
/// tree is then the initial index state, not index-only content to rescue.
/// `working_copy_tree` is `None` when the caller did not compute the working
/// copy's Git tree; the rescue is then reported whenever the staged tree
/// differs from the old `HEAD` tree (safe direction: a rescue too many,
/// never one too few).
///
/// The caller checks [`in_progress`] before this capture: a conflicted index
/// makes `write-tree` fail. While a Git operation is in progress the whole
/// index update is skipped (Requirement 11.4); the capture reports it as
/// well so a caller that forgot still gets a clean outcome.
pub fn capture_staged_once(
    git: &Git,
    old_head_tree: Option<&GitId>,
    working_copy_tree: Option<&GitId>,
) -> Result<CaptureOutcome, CliError> {
    capture_staged_with(git, old_head_tree, working_copy_tree, &[])
}

#[doc(hidden)]
pub fn capture_staged_once_in_session(
    session: &mut IndexSession,
    git: &Git,
    old_head_tree: Option<&GitId>,
    working_copy_tree: Option<&GitId>,
) -> Result<CaptureOutcome, CliError> {
    capture_staged_with_session(session, git, old_head_tree, working_copy_tree, &[])
}

/// What an index reset replaces the index with.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum ResetTarget {
    /// The tree of this commit, after `HEAD` moved to it.
    Commit(GitId),
    /// No entries, after `HEAD` became unborn.
    Empty,
}

/// The Git_ID of the empty tree in `format`.
pub fn empty_tree(format: ObjectFormat) -> GitId {
    git_object_id(format, GitObjectType::Tree, b"")
}

/// The state the caller keeps for retrying a pending index reset.
///
/// Everything the retry needs that cannot be listed again: after a partial
/// first attempt `read-tree` has dropped the sparse marks from the index, so
/// re-listing would find nothing. Serialized into the export marker by the
/// caller in whatever form it chooses.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct PendingReset {
    /// What the index must be reset to.
    pub target: ResetTarget,
    /// The sparse-checkout paths captured before the first reset attempt.
    /// Empty when sparse checkout is off or no path was marked.
    pub sparse: Vec<Vec<u8>>,
}

/// The outcome of [`reset_to_head`] and [`retry_pending_reset`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum ResetOutcome {
    /// The index was reset to the commit's tree, sparse-checkout
    /// skip-worktree marks were set again and the stat information refreshed.
    Updated,
    /// `.git/index` changed since the captured snapshot; the index was left
    /// untouched so the caller can recapture and rescue before retrying.
    Changed(PendingReset),
    /// `.git/index.lock` was held; the index was left untouched. The caller
    /// retries the capture-rescue-reset cycle under [`INDEX_LOCK_BACKOFF_MS`]
    /// and, if still locked, writes `index = pending` into the export marker.
    Pending(PendingReset),
    /// A Git operation is in progress: `HEAD` and the index were left alone
    /// (Requirement 11.4).
    InProgress(&'static str),
}

/// Atomically resets the Git index to `target` if `.git/index` still matches
/// `expected` under `.git/index.lock` (Requirements 8.5, 8.6, 8.9, 11.4).
///
/// Builds the replacement index in a private temporary file (`git read-tree`,
/// sparse `update-index --skip-worktree`, `update-index -q --refresh`) and
/// flushes it, then acquires an owned `.git/index.lock`, verifies `.git/index`
/// still equals `expected`, renames the replacement over `.git/index`, removes
/// the owned lock and flushes `.git`. If `.git/index` changed since capture,
/// leaves it untouched and returns [`ResetOutcome::Changed`]. A crashed
/// attempt leaves an owned textual lock or recognisable temporary files, both
/// of which the next bridge command removes before retrying.
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub fn reset_to_head(
    git: &Git,
    cfg: &GitConfig,
    target: &ResetTarget,
    expected: &IndexSnapshot,
    target_tree: Option<&GitId>,
) -> Result<ResetOutcome, CliError> {
    reset_with(git, cfg, target, expected, ResetPlan::Fresh, target_tree)
}

#[doc(hidden)]
pub fn reset_to_head_in_session(
    session: &mut IndexSession,
    git: &Git,
    cfg: &GitConfig,
    target: &ResetTarget,
    expected: &IndexSnapshot,
    target_tree: Option<&GitId>,
    cat_file: &mut Option<CatFile>,
) -> Result<ResetOutcome, CliError> {
    reset_with_session(
        session,
        git,
        cfg,
        target,
        expected,
        ResetPlan::Fresh,
        None,
        target_tree,
        false,
        cat_file,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn reset_to_head_in_session_with_barrier(
    session: &mut IndexSession,
    git: &Git,
    cfg: &GitConfig,
    target: &ResetTarget,
    captured: &CapturedIndex,
    target_tree: Option<&GitId>,
    defer_barrier: bool,
    cat_file: &mut Option<CatFile>,
) -> Result<ResetOutcome, CliError> {
    reset_with_session(
        session,
        git,
        cfg,
        target,
        &captured.snapshot,
        ResetPlan::Fresh,
        Some(&captured.staged),
        target_tree,
        defer_barrier,
        cat_file,
    )
}

/// Retries a pending index reset, preserving the sparse paths captured before
/// the first attempt, only if `.git/index` still matches `expected` under
/// `.git/index.lock` (Requirement 8.9).
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub fn retry_pending_reset(
    git: &Git,
    cfg: &GitConfig,
    pending: &PendingReset,
    expected: &IndexSnapshot,
    target_tree: Option<&GitId>,
) -> Result<ResetOutcome, CliError> {
    reset_with(
        git,
        cfg,
        &pending.target,
        expected,
        ResetPlan::Resume(&pending.sparse),
        target_tree,
    )
}

pub(crate) fn retry_pending_reset_in_session(
    session: &mut IndexSession,
    git: &Git,
    cfg: &GitConfig,
    pending: &PendingReset,
    captured: &CapturedIndex,
    target_tree: Option<&GitId>,
    cat_file: &mut Option<CatFile>,
) -> Result<ResetOutcome, CliError> {
    reset_with_session(
        session,
        git,
        cfg,
        &pending.target,
        &captured.snapshot,
        ResetPlan::Resume(&pending.sparse),
        Some(&captured.staged),
        target_tree,
        false,
        cat_file,
    )
}

/// Whether the sparse set is listed fresh or carried in from the first try.
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum ResetPlan<'a> {
    Fresh,
    Resume(&'a [Vec<u8>]),
}

/// The outcome of [`mark_skip_worktree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkOutcome {
    /// The skip-worktree bits and the remembered set are updated.
    Applied,
    /// `.git/index.lock` was held through every retry; nothing was applied.
    /// The caller treats the index update as pending like a pending reset
    /// and retries the marking at the start of the next command.
    Pending,
    /// A Git operation is in progress: the index was left alone
    /// (Requirement 11.4).
    InProgress(&'static str),
}

/// Marks and clears skip-worktree bits for the Bridge's own paths
/// (Requirement 8.7).
///
/// In every export the caller passes the paths WC_State reports as
/// Unmaterialized or Pending in `mark`, and the paths the Bridge marked
/// earlier that are now normal in `unmark` (both computed from WC_State and
/// [`bridge_marked`]). `mark` wins when a path is in both lists.
///
/// The Bridge remembers exactly what it marked in `.ord/git/skip-worktree`
/// (NUL-separated sorted paths), because the index itself cannot tell a
/// Bridge mark from a sparse-checkout mark: clearing a sparse mark would
/// make `git status` show the path as deleted. Paths not in the index are
/// omitted from `git update-index` because Git fails on them, while still
/// being pruned from `.ord/git/skip-worktree` when present in `unmark`.
pub fn mark_skip_worktree(
    git: &Git,
    repo: &Repo,
    mark: &[Vec<u8>],
    unmark: &[Vec<u8>],
) -> Result<MarkOutcome, CliError> {
    mark_with(git, repo, mark, unmark, &INDEX_LOCK_BACKOFF_MS)
}

pub(crate) fn mark_skip_worktree_in_session(
    session: &mut IndexSession,
    git: &Git,
    repo: &Repo,
    mark: &[Vec<u8>],
    unmark: &[Vec<u8>],
) -> Result<MarkOutcome, CliError> {
    mark_with_session(session, git, repo, mark, unmark, &INDEX_LOCK_BACKOFF_MS)
}

/// The paths the Bridge has marked skip-worktree, remembered in
/// `.ord/git/skip-worktree`.
///
/// The caller subtracts the paths that are still Unmaterialized or Pending
/// in WC_State to compute the `unmark` list of [`mark_skip_worktree`], and
/// subtracts this set from a sparse listing to find the paths Git's sparse
/// checkout itself marked (Requirement 11.3).
pub fn bridge_marked(repo: &Repo) -> Result<BTreeSet<Vec<u8>>, CliError> {
    read_marked(&state_path(repo))
}

/// The paths marked skip-worktree in the Git index (Requirement 11.3).
///
/// Runs `git ls-files -z -t` and returns the paths tagged `S`, sorted. When
/// `core.sparseCheckout` is false and `.git/info/sparse-checkout` does not
/// exist, returns empty without starting a Git process: nothing is sparse.
/// The set holds both Git's sparse-checkout marks and the Bridge's own
/// marks; [`bridge_marked`] tells them apart.
pub fn sparse_paths(git: &Git, cfg: &GitConfig) -> Result<Vec<Vec<u8>>, CliError> {
    if !cfg.sparse_checkout && !info_sparse_exists(git.git_dir()) {
        return Ok(Vec::new());
    }
    let output = git.run(
        &[OsStr::new("ls-files"), OsStr::new("-z"), OsStr::new("-t")],
        b"",
    )?;
    parse_ls_files_t(&output)
}

/// Parses `git ls-files -z -t` output into the paths tagged `S`, sorted.
#[doc(hidden)]
pub fn parse_ls_files_t(output: &[u8]) -> Result<Vec<Vec<u8>>, CliError> {
    let mut paths = BTreeSet::new();
    for record in output.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let (tag, tail) = record
            .split_at_checked(1)
            .ok_or(CliError::GitData("malformed git ls-files output"))?;
        let Some(path) = tail.strip_prefix(b" ") else {
            return Err(CliError::GitData("malformed git ls-files output"));
        };
        if path.is_empty() {
            return Err(CliError::GitData("malformed git ls-files output"));
        }
        if tag == b"S" {
            paths.insert(path.to_vec());
        }
    }
    Ok(paths.into_iter().collect())
}

/// Whether `.git/info/sparse-checkout` exists.
fn info_sparse_exists(git_dir: &Path) -> bool {
    git_dir
        .join("info")
        .join("sparse-checkout")
        .try_exists()
        .unwrap_or(false)
}

enum CaptureRead {
    Cached(GitId),
    Written(Vec<u8>),
}

#[doc(hidden)]
pub fn capture_staged_with(
    git: &Git,
    old_head_tree: Option<&GitId>,
    working_copy_tree: Option<&GitId>,
    schedule: &[u64],
) -> Result<CaptureOutcome, CliError> {
    let mut session = IndexSession::new();
    capture_staged_with_session(
        &mut session,
        git,
        old_head_tree,
        working_copy_tree,
        schedule,
    )
}

fn capture_staged_with_session(
    session: &mut IndexSession,
    git: &Git,
    old_head_tree: Option<&GitId>,
    working_copy_tree: Option<&GitId>,
    schedule: &[u64],
) -> Result<CaptureOutcome, CliError> {
    if let Some(operation) = session.ensure_ready(git.git_dir())? {
        return Ok(CaptureOutcome::InProgress(operation));
    }
    let expected_format = old_head_tree.or(working_copy_tree).map(GitId::format);
    let outcome = retry_loop(git.git_dir(), schedule, || {
        let snapshot = snapshot_index(git.git_dir())?;
        if let Some(tree) = cached_index_tree(git, &snapshot, old_head_tree) {
            return Ok((CaptureRead::Cached(tree), snapshot));
        }
        if let Some(tree) = dirc::compute_staged_tree_for_snapshot(&snapshot, expected_format) {
            let unborn_empty_index = old_head_tree.is_none() && tree == empty_tree(tree.format());
            if Some(&tree) == old_head_tree
                || Some(&tree) == working_copy_tree
                || unborn_empty_index
            {
                return Ok((CaptureRead::Cached(tree), snapshot));
            }
        }
        let temp = TempIndex::new(git.git_dir());
        if let Some(bytes) = &snapshot.bytes {
            fs::write(&temp.path, bytes).map_err(|e| CliError::io(&temp.path, e))?;
        }
        let output = git.run_in(
            git.work_tree(),
            &temp.path,
            &[OsStr::new("write-tree")],
            b"",
        )?;
        Ok((CaptureRead::Written(output), snapshot))
    })?;
    let Some((read, snapshot)) = outcome else {
        return Ok(CaptureOutcome::Pending);
    };
    let staged = match read {
        CaptureRead::Cached(tree) => tree,
        CaptureRead::Written(output) => {
            let hex_id = trim_newline(&output);
            let Some(bytes) = hex::decode(hex_id).ok() else {
                return Err(CliError::GitData("malformed git write-tree output"));
            };
            let format = match bytes.len() {
                20 => ObjectFormat::Sha1,
                32 => ObjectFormat::Sha256,
                _ => return Err(CliError::GitData("malformed git write-tree output")),
            };
            let Ok(staged) = GitId::new(format, &bytes) else {
                return Err(CliError::GitData("malformed git write-tree output"));
            };
            staged
        }
    };
    let captured = CapturedIndex { staged, snapshot };
    let unborn_empty_index =
        old_head_tree.is_none() && captured.staged == empty_tree(captured.staged.format());
    if Some(&captured.staged) == old_head_tree
        || Some(&captured.staged) == working_copy_tree
        || unborn_empty_index
    {
        return Ok(CaptureOutcome::Clean(captured));
    }
    Ok(CaptureOutcome::Rescue(captured))
}

#[doc(hidden)]
pub fn reset_with(
    git: &Git,
    cfg: &GitConfig,
    target: &ResetTarget,
    expected: &IndexSnapshot,
    plan: ResetPlan<'_>,
    target_tree: Option<&GitId>,
) -> Result<ResetOutcome, CliError> {
    let mut session = IndexSession::new();
    let mut cat_file = None;
    reset_with_session(
        &mut session,
        git,
        cfg,
        target,
        expected,
        plan,
        None,
        target_tree,
        false,
        &mut cat_file,
    )
}

#[allow(clippy::too_many_arguments)]
fn reset_with_session(
    session: &mut IndexSession,
    git: &Git,
    cfg: &GitConfig,
    target: &ResetTarget,
    expected: &IndexSnapshot,
    plan: ResetPlan<'_>,
    prior_tree: Option<&GitId>,
    target_tree: Option<&GitId>,
    defer_barrier: bool,
    cat_file: &mut Option<CatFile>,
) -> Result<ResetOutcome, CliError> {
    if let Some(operation) = session.ensure_ready(git.git_dir())? {
        return Ok(ResetOutcome::InProgress(operation));
    }
    let mut sparse = match (plan, target) {
        (_, ResetTarget::Empty) => Vec::new(),
        (ResetPlan::Fresh, ResetTarget::Commit(_)) => sparse_paths(git, cfg)?,
        (ResetPlan::Resume(sparse), ResetTarget::Commit(_)) => sparse.to_vec(),
    };
    let replacements_may_apply = session.replacements_may_apply(git, cfg);
    let temp = TempIndex::new(git.git_dir());
    let in_process = if sparse.is_empty() && !replacements_may_apply {
        dirc::build_replacement_index(
            git,
            cfg.object_format,
            target,
            expected,
            prior_tree,
            target_tree,
            cat_file,
        )
        .and_then(|mut buf| {
            let write_time = SystemTime::now()
                .checked_sub(Duration::from_millis(50))
                .unwrap_or(SystemTime::UNIX_EPOCH);
            match refresh::refresh_zeroed_entries(git, cfg, &mut buf, write_time) {
                refresh::TargetedRefresh::Unchanged | refresh::TargetedRefresh::Updated => {
                    Some(buf)
                }
                refresh::TargetedRefresh::FallbackToGit => None,
            }
        })
    } else {
        None
    };

    let replacement = if let Some(buf) = in_process {
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp.path)
            .and_then(|mut file| {
                file.write_all(&buf)?;
                if !defer_barrier {
                    file.sync_all()?;
                }
                Ok(())
            })
            .map_err(|e| CliError::io(&temp.path, e))?;
        buf
    } else {
        let tree_ish = match target {
            ResetTarget::Commit(id) => hex::encode(id.bytes()),
            ResetTarget::Empty => "--empty".to_owned(),
        };
        let mut restored_temp_mtime = true;
        if let Some(bytes) = &expected.bytes {
            let mut file = fs::File::create(&temp.path).map_err(|e| CliError::io(&temp.path, e))?;
            file.write_all(bytes)
                .map_err(|e| CliError::io(&temp.path, e))?;
            if expected
                .mtime
                .and_then(|mtime| file.set_modified(mtime).ok())
                .is_none()
            {
                restored_temp_mtime = false;
            }
        }
        let read_tree_args: Vec<&OsStr> = match target {
            ResetTarget::Commit(_) => vec![
                OsStr::new("read-tree"),
                OsStr::new("--reset"),
                OsStr::new(&tree_ish),
            ],
            ResetTarget::Empty => vec![OsStr::new("read-tree"), OsStr::new("--empty")],
        };
        git.run_in(git.work_tree(), &temp.path, &read_tree_args, b"")?;
        if !sparse.is_empty() {
            let output = git.run_in(
                git.work_tree(),
                &temp.path,
                &[OsStr::new("ls-files"), OsStr::new("-z")],
                b"",
            )?;
            let present: BTreeSet<&[u8]> = output
                .split(|&b| b == 0)
                .filter(|path| !path.is_empty())
                .collect();
            sparse.retain(|path| present.contains(path.as_slice()));
        }
        if !sparse.is_empty() {
            let input = nul_join(&sparse);
            git.run_in(
                git.work_tree(),
                &temp.path,
                &[
                    OsStr::new("update-index"),
                    OsStr::new("-z"),
                    OsStr::new("--skip-worktree"),
                    OsStr::new("--stdin"),
                ],
                &input,
            )?;
        }
        let (mut replacement, temp_mtime) = read_index_file(&temp.path)?;
        let now = SystemTime::now();
        let index_write_time = match temp_mtime {
            Some(mtime) if mtime < now => mtime,
            _ => now,
        };
        let refresh_outcome = if restored_temp_mtime {
            refresh::refresh_zeroed_entries(git, cfg, &mut replacement, index_write_time)
        } else {
            refresh::TargetedRefresh::FallbackToGit
        };
        match refresh_outcome {
            refresh::TargetedRefresh::Unchanged => {
                if !defer_barrier {
                    fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&temp.path)
                        .and_then(|file| file.sync_all())
                        .map_err(|e| CliError::io(&temp.path, e))?;
                }
            }
            refresh::TargetedRefresh::Updated => {
                fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&temp.path)
                    .and_then(|mut file| {
                        file.write_all(&replacement)?;
                        if !defer_barrier {
                            file.sync_all()?;
                        }
                        Ok(())
                    })
                    .map_err(|e| CliError::io(&temp.path, e))?;
            }
            refresh::TargetedRefresh::FallbackToGit => {
                git.run_in(
                    git.work_tree(),
                    &temp.path,
                    &[
                        OsStr::new("update-index"),
                        OsStr::new("-q"),
                        OsStr::new("--refresh"),
                    ],
                    b"",
                )?;
                replacement = fs::read(&temp.path).map_err(|e| CliError::io(&temp.path, e))?;
                if !defer_barrier {
                    fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&temp.path)
                        .and_then(|file| file.sync_all())
                        .map_err(|e| CliError::io(&temp.path, e))?;
                }
            }
        }
        replacement
    };
    fault::hit(fault::Point::IndexReplacementStaged)?;

    let Some(lock) = OwnedIndexLock::acquire_with_sync(git.git_dir(), !defer_barrier)? else {
        return Ok(ResetOutcome::Pending(PendingReset {
            target: target.clone(),
            sparse,
        }));
    };
    fault::hit(fault::Point::IndexLockAcquired)?;

    if let Some(operation) = in_progress(git.git_dir())? {
        return Ok(ResetOutcome::InProgress(operation));
    }
    let current = snapshot_index(git.git_dir())?;
    if current != *expected {
        return Ok(ResetOutcome::Changed(PendingReset {
            target: target.clone(),
            sparse,
        }));
    }

    let index = git.git_dir().join("index");
    rename_with_retry(&temp.path, &index).map_err(|e| CliError::io(index.as_path(), e))?;
    fault::hit(fault::Point::IndexRenamed)?;
    lock.remove()?;
    if !defer_barrier {
        flush_dir(git.git_dir())?;
    }
    if let Some(tree) = target_tree {
        // The cache is only an optimization: the digest check in
        // `cached_index_tree` rejects stale bytes and a miss falls back to
        // in-process parsing or `git write-tree`. So a failure to publish it
        // must not abort the reset, or a persistently unwritable cache path
        // would leave export recovery retrying forever. `read-tree` above
        // honors replacement refs while `tree` comes from the stored commit
        // body, so skip the cache whenever a replacement could have changed
        // the installed tree.
        if !replacements_may_apply {
            let _ = write_last_index_state(&last_index_state_path(git), &replacement, tree);
        }
    }
    Ok(ResetOutcome::Updated)
}

#[doc(hidden)]
pub fn mark_with(
    git: &Git,
    repo: &Repo,
    mark: &[Vec<u8>],
    unmark: &[Vec<u8>],
    schedule: &[u64],
) -> Result<MarkOutcome, CliError> {
    let mut session = IndexSession::new();
    mark_with_session(&mut session, git, repo, mark, unmark, schedule)
}

fn mark_with_session(
    session: &mut IndexSession,
    git: &Git,
    repo: &Repo,
    mark: &[Vec<u8>],
    unmark: &[Vec<u8>],
    schedule: &[u64],
) -> Result<MarkOutcome, CliError> {
    if let Some(operation) = session.ensure_ready(git.git_dir())? {
        return Ok(MarkOutcome::InProgress(operation));
    }
    if mark.is_empty() && unmark.is_empty() {
        return Ok(MarkOutcome::Applied);
    }
    // Paths not in the index make `git update-index` fail; drop them first.
    // `ls-files` only reads the index and needs no lock.
    let output = git.run(&[OsStr::new("ls-files"), OsStr::new("-z")], b"")?;
    let indexed: BTreeSet<Vec<u8>> = output
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(<[u8]>::to_vec)
        .collect();
    let mark: Vec<Vec<u8>> = mark
        .iter()
        .filter(|p| indexed.contains(p.as_slice()))
        .cloned()
        .collect();
    let index_unmark: Vec<Vec<u8>> = unmark
        .iter()
        .filter(|p| indexed.contains(p.as_slice()))
        .cloned()
        .collect();
    if mark.is_empty() && unmark.is_empty() {
        return Ok(MarkOutcome::Applied);
    }

    let state_file = state_path(repo);
    let remembered = read_marked(&state_file)?;
    let mut after_update = remembered.clone();
    for path in unmark {
        after_update.remove(path);
    }
    for path in &mark {
        after_update.insert(path.clone());
    }
    if mark.is_empty() && index_unmark.is_empty() {
        if after_update != remembered {
            write_marked(&state_file, &after_update)?;
        }
        return Ok(MarkOutcome::Applied);
    }
    let mut before_update = remembered;
    for path in &mark {
        before_update.insert(path.clone());
    }

    let outcome = retry_loop(git.git_dir(), schedule, || {
        // Record `mark` paths before touching the index while keeping `unmark`
        // paths tracked until `--no-skip-worktree` succeeds: overstating marks
        // is the safe crash-time state, and every step is idempotent on retry.
        write_marked(&state_file, &before_update)?;
        if !index_unmark.is_empty() {
            let input = nul_join(&index_unmark);
            git.run(
                &[
                    OsStr::new("update-index"),
                    OsStr::new("-z"),
                    OsStr::new("--no-skip-worktree"),
                    OsStr::new("--stdin"),
                ],
                &input,
            )?;
        }
        if !mark.is_empty() {
            let input = nul_join(&mark);
            git.run(
                &[
                    OsStr::new("update-index"),
                    OsStr::new("-z"),
                    OsStr::new("--skip-worktree"),
                    OsStr::new("--stdin"),
                ],
                &input,
            )?;
        }
        Ok(())
    })?;
    if outcome.is_none() {
        return Ok(MarkOutcome::Pending);
    }
    if after_update != before_update {
        write_marked(&state_file, &after_update)?;
    }
    Ok(MarkOutcome::Applied)
}

#[doc(hidden)]
pub mod dirc;
#[doc(hidden)]
pub mod refresh;
mod state;
use state::last_index_state_path;
#[doc(hidden)]
pub use state::{cached_index_tree, read_marked, state_path, write_last_index_state, write_marked};
#[cfg(debug_assertions)]
#[doc(hidden)]
pub use state::{
    read_marked_count, replacement_ref_probe_count, reset_read_marked_count,
    reset_replacement_ref_probe_count,
};
pub(crate) use state::{replacement_refs_may_apply, replacement_refs_may_apply_without_config};
