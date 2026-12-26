//! Warning/report types and directory helpers for working-copy snapshot scanning.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{read_bounded, read_bounded_following_symlinks, BoundedFile};
use pqvcs_kernel::store::ObjectStore;

use crate::wc::ignore::{git_excludes, ExcludeSource, IgnoreRules};
use crate::wc::portable::Problem;
use crate::wc::state::{Entry, PathState, WcRecord, WcState, WcStateDelta};
use crate::wc::tree::SnapshotTreeState;
use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::{GitWcRules, MAX_EXCLUDE_FILE_BYTES};

use super::{os_bytes, scan_revision_with_store_and_rules_inner};

/// Something a Snapshot skipped or kept, named for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// A file or directory couldn't be read; its previous entries were kept
    /// (Requirement 8.8).
    Unreadable {
        /// The path, `/`-separated.
        path: Vec<u8>,
        /// The error, as text.
        error: String,
    },
    /// A directory below the root holds `.ord` or `.git`; its previous
    /// entries were kept (Requirement 8.5).
    NestedRepository {
        /// The directory.
        path: Vec<u8>,
    },
    /// A socket, device or FIFO; its previous entries were kept.
    OtherKind {
        /// The path.
        path: Vec<u8>,
    },
    /// A name a Tree can't hold, a repository alias, or on Windows one
    /// that isn't valid Unicode (Requirement 10.6); skipped.
    BadName {
        /// The path, escaped where it isn't UTF-8.
        path: Vec<u8>,
    },
    /// An Unmaterialized_Path's entry was kept over what the disk has there
    /// (Requirement 8.9).
    UnmaterializedKept {
        /// The path.
        path: Vec<u8>,
    },
    /// A new path that another supported platform can't hold as it is
    /// (Requirement 10.9). It is still recorded.
    Portability {
        /// The path.
        path: Vec<u8>,
        /// Why.
        problem: Problem,
    },
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { path, error } => {
                write!(f, "can't read {}, keeping it as it was: {error}", escape(path))
            }
            Self::NestedRepository { path } => write!(
                f,
                "{} holds another repository, keeping it as it was",
                escape(path)
            ),
            Self::OtherKind { path } => write!(
                f,
                "{} is not a file, directory or symlink, keeping it as it was",
                escape(path)
            ),
            Self::BadName { path } => write!(f, "skipping {}: name not allowed", escape(path)),
            Self::UnmaterializedKept { path } => write!(
                f,
                "{} couldn't be written on this disk; keeping the recorded version, not what is there now",
                escape(path)
            ),
            Self::Portability { path, problem } => write!(
                f,
                "{} may not work on other systems: {}",
                escape(path),
                problem.reason()
            ),
        }
    }
}

/// What a Snapshot did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapshotReport {
    /// The snapshot Operation's Op_ID, or `None` when nothing changed
    /// (Requirements 8.2, 8.3).
    pub op: Option<ObjectId>,
    /// Untracked files over `max_new_file_size` that weren't added, with
    /// their sizes (Requirement 8.11).
    pub too_large: Vec<(Vec<u8>, u64)>,
    /// Warnings, in the order found.
    pub warnings: Vec<Warning>,
}

/// What [`super::scan_revision`] found, before any Operation is recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionScan {
    /// When the Working_Copy's Tree differs: the new View and the new
    /// Revision it names, both already stored and flushed.
    pub changed: Option<(View, ObjectId)>,
    /// The new WC_State, not yet saved. Save it only after the Operation
    /// naming the Revision is appended: until then it describes files the
    /// Operation_Log doesn't hold, and Checkout would replace them unrescued.
    pub state: WcState,
    /// Whether [`super::record_scan`] must save `state` to disk: true when the
    /// working copy changed, `wc-state` did not yet exist on disk, `records`
    /// differ, or any record newly satisfies [`WcState::is_fresh`] under the
    /// new `written_ms`.
    pub(crate) save_state: bool,
    /// Optional incremental delta against the previously loaded on-disk
    /// `.ord/wc-state` snapshot. `None` when no base snapshot existed on disk
    /// or when no persistence is needed.
    pub(crate) state_delta: Option<WcStateDelta>,
    /// Warnings and too-large files; `op` is `None`.
    pub report: SnapshotReport,
    /// Loaded `View`, working-copy `Change`, flattened entries, and decoded
    /// tree cache retained from this scan for downstream reuse in the same
    /// command invocation.
    pub(crate) snapshot_tree: Option<SnapshotTreeState>,
}

impl RevisionScan {
    /// Whether `state` should be persisted to disk even when the working copy
    /// did not change.
    pub fn save_state(&self) -> bool {
        self.save_state
    }

    /// The incremental delta to append to `.ord/wc-state.journal`, if any.
    pub fn state_delta(&self) -> Option<&WcStateDelta> {
        self.state_delta.as_ref()
    }

    /// Persists `self.state` to `.ord/`, appending a journal delta frame when
    /// possible or compacting / writing a full `.ord/wc-state` snapshot.
    pub fn persist_state(&mut self, repo: &Repo) -> Result<(), CliError> {
        self.state.save_with_delta(repo, self.state_delta.as_ref())
    }

    /// Returns the working-copy [`pqvcs_kernel::history::Change`] produced by this scan, if retained.
    pub fn working_copy_change(&self) -> Option<&pqvcs_kernel::history::Change> {
        self.snapshot_tree.as_ref().map(|tree| &tree.working_copy)
    }
}

#[cfg(any(test, debug_assertions))]
impl RevisionScan {
    /// Constructs a synthetic [`RevisionScan`] for tests without widening
    /// `save_state` visibility in production builds.
    pub fn synthetic(
        changed: Option<(View, ObjectId)>,
        state: WcState,
        report: SnapshotReport,
    ) -> Self {
        Self {
            changed,
            state,
            save_state: true,
            state_delta: None,
            report,
            snapshot_tree: None,
        }
    }
}

/// One entry returned by [`list_dir`], retaining the cached file type (and
/// cached metadata on Windows, where `FindNextFile` already provides it).
pub(super) struct DirListingEntry {
    pub(super) name: Option<Vec<u8>>,
    pub(super) os: OsString,
    pub(super) file_type: Option<fs::FileType>,
    #[cfg(windows)]
    pub(super) metadata: Option<fs::Metadata>,
}

impl DirListingEntry {
    #[cfg(windows)]
    pub(super) fn take_metadata(&mut self) -> Option<fs::Metadata> {
        self.metadata.take()
    }

    #[cfg(not(windows))]
    pub(super) fn take_metadata(&mut self) -> Option<fs::Metadata> {
        None
    }
}

/// The entries of `dir`, sorted by name bytes; a name is `None` where it
/// isn't valid Unicode on Windows. Any error listing it is returned.
pub(super) fn list_dir(dir: &Path) -> io::Result<Vec<DirListingEntry>> {
    let mut entries = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let os = e.file_name();
        let file_type = e.file_type().ok();
        #[cfg(windows)]
        let metadata = e.metadata().ok();
        entries.push(DirListingEntry {
            name: os_bytes(&os),
            os,
            file_type,
            #[cfg(windows)]
            metadata,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.os.cmp(&b.os)));
    Ok(entries)
}

/// Whether the directory `dir` holds a `.ord` or `.git` entry of any kind.
pub(super) fn nested_repository(dir: &Path) -> io::Result<bool> {
    for name in [".ord", ".git"] {
        match fs::symlink_metadata(dir.join(name)) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

pub(super) const READ_BUF_CAPACITY: usize = 256 << 10;

#[cfg(test)]
thread_local! {
    pub(super) static SYMLINK_METADATA_LOG: std::cell::RefCell<Option<Vec<std::path::PathBuf>>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn symlink_metadata(path: &Path) -> io::Result<fs::Metadata> {
    #[cfg(test)]
    SYMLINK_METADATA_LOG.with(|log| {
        if let Some(paths) = log.borrow_mut().as_mut() {
            paths.push(path.to_path_buf());
        }
    });
    fs::symlink_metadata(path)
}

pub(super) struct ReusableBufReader<'a, R> {
    inner: R,
    buf: &'a mut [u8],
    pos: usize,
    cap: usize,
    pub(super) read_err: Option<io::Error>,
}

impl<'a, R> ReusableBufReader<'a, R> {
    pub(super) fn new(inner: R, buf: &'a mut [u8]) -> Self {
        Self {
            inner,
            buf,
            pos: 0,
            cap: 0,
            read_err: None,
        }
    }
}

impl<R: io::Read> io::Read for ReusableBufReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if let Some(avail) = self.buf.get(self.pos..self.cap)
            && !avail.is_empty()
        {
            let n = avail.len().min(out.len());
            if let (Some(dst), Some(src)) = (out.get_mut(..n), avail.get(..n)) {
                dst.copy_from_slice(src);
            }
            self.pos = self.pos.saturating_add(n);
            return Ok(n);
        }
        if out.len() >= self.buf.len() {
            return match self.inner.read(out) {
                Ok(n) => Ok(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => Err(e),
                Err(e) => {
                    let kind = e.kind();
                    let msg = e.to_string();
                    self.read_err = Some(e);
                    Err(io::Error::new(kind, msg))
                }
            };
        }
        match self.inner.read(self.buf) {
            Ok(0) => Ok(0),
            Ok(n) => {
                let to_copy = n.min(out.len());
                if let (Some(dst), Some(src)) = (out.get_mut(..to_copy), self.buf.get(..to_copy)) {
                    dst.copy_from_slice(src);
                }
                self.pos = to_copy;
                self.cap = n;
                Ok(to_copy)
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Err(e),
            Err(e) => {
                let kind = e.kind();
                let msg = e.to_string();
                self.read_err = Some(e);
                Err(io::Error::new(kind, msg))
            }
        }
    }
}

pub(super) fn build_watch_seen<'a>(
    opaque: &'a [Vec<u8>],
    old: &'a BTreeMap<Vec<u8>, Entry>,
    old_state: &'a WcState,
) -> HashSet<&'a [u8]> {
    let mut watch_seen: HashSet<&'a [u8]> = HashSet::new();
    for path in opaque {
        if old
            .get(path)
            .is_some_and(|entry| entry.kind == EntryKind::Submodule)
        {
            watch_seen.insert(path.as_slice());
        }
    }
    for (path, rec) in old_state.records.as_slice() {
        if matches!(
            rec.state,
            PathState::Unmaterialized { .. }
                | PathState::Pending { .. }
                | PathState::ConflictWritten { written: None, .. }
        ) {
            watch_seen.insert(path.as_slice());
        }
    }
    watch_seen
}

/// Whether a directory with listing `names` at `abs` holds a `.ord` or `.git`
/// entry, using `names` to skip `symlink_metadata` probes on the common path.
pub(super) fn has_nested_repository(abs: &Path, names: &[DirListingEntry]) -> io::Result<bool> {
    let mut case_variant_marker = false;
    for entry in names {
        let Some(n) = entry.name.as_deref() else {
            continue;
        };
        if n == b".ord" || n == b".git" {
            return Ok(true);
        }
        if n.eq_ignore_ascii_case(b".ord") || n.eq_ignore_ascii_case(b".git") {
            case_variant_marker = true;
        }
    }
    if case_variant_marker {
        nested_repository(abs)
    } else {
        Ok(false)
    }
}

/// Applies the tracked scan delta onto `old_state` when persistence is needed
/// and returns `(save_state, state_delta)`.
pub(super) fn finalize_state_delta(
    old_state: &mut WcState,
    visited_records: &[bool],
    upserts: BTreeMap<Vec<u8>, WcRecord>,
    gains_freshness: bool,
    changed: bool,
    state_existed: bool,
    started: u64,
) -> (bool, Option<WcStateDelta>) {
    let deletes: Vec<Vec<u8>> = old_state
        .records
        .as_slice()
        .iter()
        .zip(visited_records.iter())
        .filter(|&(_, &visited)| !visited)
        .map(|((path, _), _)| path.clone())
        .collect();
    let records_changed = !upserts.is_empty() || !deletes.is_empty();
    let gains_freshness = !records_changed && gains_freshness;
    let save_state = changed
        || !state_existed
        || records_changed
        || gains_freshness
        || old_state.journal_had_truncated_tail();
    let state_delta = if save_state {
        let upserts_vec: Vec<(Vec<u8>, WcRecord)> = upserts.into_iter().collect();
        old_state.written_ms = started;
        if records_changed {
            old_state.records.apply_delta(&upserts_vec, &deletes);
        }
        if state_existed {
            Some(if records_changed {
                WcStateDelta::Records {
                    written_ms: started,
                    upserts: upserts_vec,
                    deletes,
                }
            } else {
                WcStateDelta::TimestampOnly {
                    written_ms: started,
                }
            })
        } else {
            None
        }
    } else {
        None
    };
    (save_state, state_delta)
}

/// Reads the working copy and records a snapshot Operation if it changed
/// (design.md, "CLI: snapshot"). Returns the Op_ID, or `None` when nothing
/// changed. Warnings go to standard error.
pub fn snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<Option<ObjectId>, CliError> {
    let report = snapshot_with(repo, idx, signer, &[])?;
    for w in &report.warnings {
        pqvcs_cli_core::helpers::write_warning(&w.to_string());
    }
    Ok(report.op)
}

/// [`snapshot`], adding the untracked paths in `include` (and below them)
/// whatever their size (`ord save --include`, Requirement 8.11), and
/// returning the warnings and too-large files instead of printing them.
/// Paths are relative to the root, `/`-separated.
pub fn snapshot_with(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    let (report, _) =
        snapshot_with_rules(repo, idx, signer, include, &[], GitWcRules::default(), None)?;
    Ok(report)
}

/// Same as [`snapshot_with`], using caller-supplied [`GitWcRules`] and optional
/// cached [`WcState`], returning the saved [`WcState`] alongside the report.
pub fn snapshot_with_rules(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
) -> Result<(SnapshotReport, WcState), CliError> {
    let (report, state, _) = snapshot_with_rules_and_options(
        repo,
        idx,
        signer,
        include,
        preserve_conflicts,
        git_rules,
        cached_wc_state,
        true,
    )?;
    Ok((report, state))
}

/// Same as [`snapshot_with_rules`], also returning the retained
/// [`SnapshotTreeState`] and allowing callers (such as `ord status`) that
/// perform their own full-repository portability pass to skip Step 6's
/// duplicate `portability_warnings` scan.
#[allow(clippy::too_many_arguments)]
pub fn snapshot_with_rules_and_options(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
    check_portability: bool,
) -> Result<(SnapshotReport, WcState, Option<SnapshotTreeState>), CliError> {
    let scan = scan_revision_with_rules_options(
        repo,
        idx,
        include,
        preserve_conflicts,
        git_rules,
        cached_wc_state,
        check_portability,
    )?;
    record_scan_returning_context(repo, idx, signer, scan)
}

/// [`snapshot_with`] that preserves the existing `EntryKind::Conflict` entries
/// and `WC_State` records for `preserve_conflicts` instead of auto-resolving
/// them if edited on disk.
pub fn snapshot_preserving_conflicts(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    preserve_conflicts: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    let (report, _) = snapshot_with_rules(
        repo,
        idx,
        signer,
        &[],
        preserve_conflicts,
        GitWcRules::default(),
        None,
    )?;
    Ok(report)
}

/// Commits a [`RevisionScan`]: records `op_type::SNAPSHOT` when the working
/// copy changed, saves `WC_State` when needed, and returns the resulting
/// [`SnapshotReport`].
pub fn record_scan(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    scan: RevisionScan,
) -> Result<SnapshotReport, CliError> {
    let (report, _) = record_scan_returning_state(repo, idx, signer, scan)?;
    Ok(report)
}

/// Same as [`record_scan`], also returning the resulting [`WcState`] for
/// callers that cache it across a command invocation.
pub fn record_scan_returning_state(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    scan: RevisionScan,
) -> Result<(SnapshotReport, WcState), CliError> {
    let (report, state, _) = record_scan_returning_context(repo, idx, signer, scan)?;
    Ok((report, state))
}

fn record_scan_returning_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    scan: RevisionScan,
) -> Result<(SnapshotReport, WcState, Option<SnapshotTreeState>), CliError> {
    let RevisionScan {
        changed,
        mut state,
        save_state,
        state_delta,
        mut report,
        snapshot_tree,
    } = scan;
    let did_change = changed.is_some();
    if let Some((view, rev)) = changed {
        report.op = Some(record(
            repo,
            idx,
            signer.resolve()?,
            op_type::SNAPSHOT,
            &view,
            std::slice::from_ref(&rev),
            None,
        )?);
    }
    if did_change || save_state {
        state.save_with_delta(repo, state_delta.as_ref())?;
    }
    Ok((report, state, snapshot_tree))
}

/// Steps 1 to 6 of [`snapshot_with`] without recording an Operation or
/// saving WC_State, for callers that record another Operation type with
/// the new Revision (a run closed Operation, Requirement 13.10).
pub fn scan_revision(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
) -> Result<RevisionScan, CliError> {
    scan_revision_with_rules(repo, idx, include, &[], GitWcRules::default(), None)
}

/// [`scan_revision`] with caller-supplied [`GitWcRules`], preserved conflicts,
/// and optional cached [`WcState`].
pub fn scan_revision_with_rules(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_rules_options(
        repo,
        idx,
        include,
        preserve_conflicts,
        git_rules,
        cached_wc_state,
        true,
    )
}

fn scan_revision_with_rules_options(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
    check_portability: bool,
) -> Result<RevisionScan, CliError> {
    let batch = repo.store().batch();
    let scan = scan_revision_with_store_and_rules_inner(
        repo,
        idx,
        include,
        preserve_conflicts,
        &batch,
        None,
        git_rules,
        cached_wc_state,
        check_portability,
        true,
    )?;
    batch.finish()?;
    Ok(scan)
}

/// [`scan_revision`] over a caller-supplied object store. Objects written
/// while scanning remain the caller's responsibility; no batch is finished
/// here.
pub fn scan_revision_with_store(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    git_rules: GitWcRules,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_at(repo, idx, include, scan_store, None, git_rules)
}

/// [`scan_revision`] over a caller-supplied object store with an optional
/// explicit revision timestamp. Objects written while scanning remain the
/// caller's responsibility; no batch is finished here.
pub fn scan_revision_with_store_at(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
    git_rules: GitWcRules,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules(
        repo,
        idx,
        include,
        &[],
        scan_store,
        change_time,
        git_rules,
        None,
    )
}

/// Full working-copy scan over a caller-supplied object store and [`GitWcRules`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_revision_with_store_and_rules(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules_inner(
        repo,
        idx,
        include,
        preserve_conflicts,
        scan_store,
        change_time,
        git_rules,
        cached_wc_state,
        true,
        true,
    )
}

/// Like [`scan_revision_with_store_and_rules`], with control over whether the
/// intermediate snapshot `Change` and `View` objects are written to `scan_store`.
#[allow(clippy::too_many_arguments)]
pub fn scan_revision_with_store_and_rules_options(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
    persist_snapshot_records: bool,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules_inner(
        repo,
        idx,
        include,
        preserve_conflicts,
        scan_store,
        change_time,
        git_rules,
        cached_wc_state,
        true,
        persist_snapshot_records,
    )
}

#[cfg(any(test, debug_assertions))]
std::thread_local! {
    static FILE_OPEN_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, debug_assertions))]
pub(super) fn note_file_open() {
    FILE_OPEN_COUNT.with(|c| c.set(c.get().saturating_add(1)));
}

/// Resets the test-only regular-file open counter to zero on the current thread.
#[cfg(any(test, debug_assertions))]
pub fn reset_file_open_count() {
    FILE_OPEN_COUNT.with(|c| c.set(0));
}

/// Loads colocated Git exclude files into `rules`. Returns `Ok(())` when all
/// present exclude files were read, or `Err((path, message))` on the first
/// unreadable/invalid exclude file.
pub(super) fn load_git_excludes(
    root: &Path,
    ord_dir: &Path,
    pre_resolved: Option<&[(ExcludeSource, PathBuf)]>,
    rules: &mut IgnoreRules,
) -> Result<(), (PathBuf, String)> {
    let fallback;
    let files: &[(ExcludeSource, PathBuf)] = match pre_resolved {
        Some(files) => files,
        None => match git_excludes(root, ord_dir) {
            Some(files) => {
                fallback = files;
                &fallback
            }
            None => return Ok(()),
        },
    };
    for (source, path) in files {
        let read = match source {
            ExcludeSource::InfoExclude => read_bounded(path, MAX_EXCLUDE_FILE_BYTES),
            ExcludeSource::ExcludesFile => {
                read_bounded_following_symlinks(path, MAX_EXCLUDE_FILE_BYTES)
            }
        };
        match read {
            Ok(BoundedFile::Bytes(contents)) => rules.add_exclude_file(*source, &contents),
            Ok(BoundedFile::NotFound) => {}
            Ok(BoundedFile::NotRegular) => {
                return Err((path.clone(), "expected a regular file".to_string()));
            }
            Ok(BoundedFile::TooLarge) => {
                return Err((
                    path.clone(),
                    format!("exceeds maximum size of {MAX_EXCLUDE_FILE_BYTES} bytes"),
                ));
            }
            Err(e) => return Err((path.clone(), e.to_string())),
        }
    }
    Ok(())
}

/// Returns the number of regular files opened by working-copy scans on the
/// current thread.
#[cfg(any(test, debug_assertions))]
pub fn file_open_count() -> usize {
    FILE_OPEN_COUNT.with(std::cell::Cell::get)
}
