//! Git export transactions and recovery of interrupted exports.
//!
//! `export.rs` plans the Git commits and ref targets; this module owns the
//! crash marker, the compare-and-swap ref transaction, `HEAD`, the index and
//! the git export Operation (design.md export steps 3 to 6). The marker makes
//! every crash window resumable: Git objects and commit records exist before
//! it is written, the Operation is appended only after the state is read back,
//! and the marker is removed only when the export and index update are done.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::git::{
    parse_commit_body, GitCommitRecord, GitId, GitLink, GitObjectType, GitSyncRecord, HeadState,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::attributes::Attributes;
use super::binary::Git;
use super::config::{self, GitConfig};
use super::convert::{self, Smudged};
use super::drift::branch_for_ref;
use super::export::ExportReport;
use super::index::{self, CaptureOutcome, MarkOutcome, PendingReset, ResetOutcome, ResetTarget};
use super::mapping::Mapping;
use super::objects::{parse_tree, CatFile};
use super::refs::{self, GitState, HeadUpdate, RefError, RefUpdate};
use super::MAX_EXPORT_MARKER_BYTES;
use crate::display::escape;
use crate::keys::Signer;
use crate::ops::{record, OpIndex};
use crate::repo::{flush_dir, Repo};
use crate::wc::checkout::RESCUE_DESCRIPTION;
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::{PathState, WcState};
use crate::CliError;

/// The marker's file name in `.sor/git` (Requirement 13.2).
pub const MARKER: &str = "export-pending";

/// Test-only: overrides each index-lock retry sleep in milliseconds in place of
/// `INDEX_LOCK_BACKOFF_MS` when built with debug assertions or `test-utils`.
#[cfg(any(debug_assertions, feature = "test-utils"))]
pub const INDEX_RETRY_DELAY_ENV: &str = "ORD_TEST_INDEX_RETRY_MS";

#[cfg(any(debug_assertions, feature = "test-utils"))]
fn index_retry_delay_ms(default_ms: u64, var: Option<&str>) -> u64 {
    var.and_then(|v| v.parse().ok()).unwrap_or(default_ms)
}

/// Waits between index-lock retry attempts in production; unit tests invoke
/// the thread-local hook without sleeping so backoff schedules stay intact.
#[cfg(not(test))]
fn wait_for_index_retry(ms: u64) {
    #[cfg(any(debug_assertions, feature = "test-utils"))]
    let ms = index_retry_delay_ms(ms, std::env::var(INDEX_RETRY_DELAY_ENV).ok().as_deref());
    if ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

#[cfg(test)]
type IndexRetryWaitHook = Box<dyn FnMut(u64)>;

#[cfg(test)]
thread_local! {
    static INDEX_RETRY_WAIT_HOOK: std::cell::RefCell<Option<IndexRetryWaitHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn wait_for_index_retry(ms: u64) {
    INDEX_RETRY_WAIT_HOOK.with(|hook| {
        if let Some(callback) = hook.borrow_mut().as_mut() {
            callback(ms);
        }
    });
}

/// The test-only fault-injection hook, in the same style as checkout's.
/// Built only for unit tests and with the `fault-injection` feature, which is
/// off by default.
#[cfg(any(test, feature = "fault-injection"))]
pub mod fault {
    use std::cell::RefCell;

    use pqvcs_kernel::KernelError;

    use crate::error::CliError;

    /// Where the hook is called.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Point {
        /// The export marker was written and flushed.
        MarkerWritten,
        /// The Managed_Ref transaction is about to start.
        BeforeRefsTransaction,
        /// The Managed_Ref transaction committed in Git, before its durability barrier.
        BeforeRefsBarrier,
        /// The Managed_Ref transaction committed, before `HEAD` was written.
        RefsWritten,
        /// `HEAD` was written in Git, before its durability barrier.
        BeforeHeadBarrier,
        /// `HEAD` was written, before the index update.
        HeadWritten,
        /// An index rescue Operation was appended.
        RescueRecorded,
        /// The staged tree was captured, before the index reset.
        IndexCaptured,
        /// The replacement index was written and flushed, before the lock.
        IndexReplacementStaged,
        /// The owned index lock was acquired, before the compare-and-swap.
        IndexLockAcquired,
        /// The replacement index was renamed over `.git/index`, before the
        /// owned lock was removed.
        IndexRenamed,
        /// The index update finished, before the export Operation.
        IndexDone,
        /// The export Operation was appended, before marker removal.
        OperationRecorded,
    }

    type Hook = Box<dyn FnMut(&Point) -> bool>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Installs `hook` for this thread. It returns `true` to stop the command
    /// at that point with an error.
    pub fn set(hook: impl FnMut(&Point) -> bool + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// Removes this thread's hook.
    pub fn clear() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    pub(crate) fn hit(point: Point) -> Result<(), CliError> {
        let stop = HOOK.with(|h| h.borrow_mut().as_mut().is_some_and(|f| f(&point)));
        if stop {
            return Err(CliError::Kernel(KernelError::InvalidParams(
                "fault injected",
            )));
        }
        #[cfg(feature = "fault-injection")]
        process::hit(&point)?;
        Ok(())
    }

    impl Point {
        /// The point's name in [`process::FAULT_ENV`].
        pub fn name(&self) -> &'static str {
            match self {
                Self::MarkerWritten => "marker-written",
                Self::BeforeRefsTransaction => "before-refs-transaction",
                Self::BeforeRefsBarrier => "before-refs-barrier",
                Self::RefsWritten => "refs-written",
                Self::BeforeHeadBarrier => "before-head-barrier",
                Self::HeadWritten => "head-written",
                Self::RescueRecorded => "rescue-recorded",
                Self::IndexCaptured => "index-captured",
                Self::IndexReplacementStaged => "index-replacement-staged",
                Self::IndexLockAcquired => "index-lock-acquired",
                Self::IndexRenamed => "index-renamed",
                Self::IndexDone => "index-done",
                Self::OperationRecorded => "operation-recorded",
            }
        }

        /// The point named `name`, if there is one.
        pub fn from_name(name: &str) -> Option<Self> {
            [
                Self::MarkerWritten,
                Self::BeforeRefsTransaction,
                Self::BeforeRefsBarrier,
                Self::RefsWritten,
                Self::BeforeHeadBarrier,
                Self::HeadWritten,
                Self::RescueRecorded,
                Self::IndexCaptured,
                Self::IndexReplacementStaged,
                Self::IndexLockAcquired,
                Self::IndexRenamed,
                Self::IndexDone,
                Self::OperationRecorded,
            ]
            .into_iter()
            .find(|point| point.name() == name)
        }
    }

    /// Process-level faults for harnesses that drive the `ord` binary
    /// (Experiment 2), so a crash lands at the same code boundary on every
    /// platform without wrapping Git. `ORD_TEST_FAULT=<point>` exits the
    /// process at the first hit of `<point>` with [`FAULT_EXIT`], skipping
    /// every destructor as a crash would; `<point>:pause` instead waits there
    /// until `<point>.release` exists. Either way `<point>.reached` is written
    /// to `ORD_TEST_FAULT_DIR` first.
    #[cfg(feature = "fault-injection")]
    pub mod process {
        use std::fs::File;
        use std::path::{Path, PathBuf};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use std::time::{Duration, Instant};

        use pqvcs_kernel::KernelError;

        use super::Point;
        use crate::error::CliError;

        /// Names the point and action.
        pub const FAULT_ENV: &str = "ORD_TEST_FAULT";
        /// The directory for the `.reached` and `.release` files.
        pub const FAULT_DIR_ENV: &str = "ORD_TEST_FAULT_DIR";
        /// The exit status of an injected exit.
        pub const FAULT_EXIT: i32 = 86;
        /// How long a pause waits for its release file.
        pub const PAUSE_LIMIT: Duration = Duration::from_secs(120);

        /// What to do at the point.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Action {
            /// Exit the process.
            Exit,
            /// Wait for the release file, then continue.
            Pause,
        }

        /// Parses a [`FAULT_ENV`] value.
        pub fn parse(spec: &str) -> Option<(Point, Action)> {
            let (name, action) = match spec.split_once(':') {
                None => (spec, Action::Exit),
                Some((name, "pause")) => (name, Action::Pause),
                Some((name, "exit")) => (name, Action::Exit),
                Some(_) => return None,
            };
            Point::from_name(name).map(|point| (point, action))
        }

        static FIRED: AtomicBool = AtomicBool::new(false);

        fn invalid(reason: &'static str) -> CliError {
            CliError::Kernel(KernelError::InvalidParams(reason))
        }

        fn io(path: &Path, source: std::io::Error) -> CliError {
            CliError::Io {
                path: path.to_path_buf(),
                source,
            }
        }

        pub(in crate::git::sync) fn hit(point: &Point) -> Result<(), CliError> {
            let Some(spec) = crate::env::var_os(FAULT_ENV) else {
                return Ok(());
            };
            let (target, action) = spec
                .to_str()
                .and_then(parse)
                .ok_or_else(|| invalid("ORD_TEST_FAULT names no export fault point"))?;
            if target != *point || FIRED.swap(true, Ordering::SeqCst) {
                return Ok(());
            }
            let dir = crate::env::var_os(FAULT_DIR_ENV)
                .map(PathBuf::from)
                .ok_or_else(|| invalid("ORD_TEST_FAULT needs ORD_TEST_FAULT_DIR"))?;
            let reached = dir.join(format!("{}.reached", point.name()));
            File::create(&reached)
                .and_then(|file| file.sync_all())
                .map_err(|source| io(&reached, source))?;
            match action {
                Action::Exit => {
                    eprintln!("ord: test fault: exiting at {}", point.name());
                    std::process::exit(FAULT_EXIT);
                }
                Action::Pause => {
                    let release = dir.join(format!("{}.release", point.name()));
                    let start = Instant::now();
                    while !release.exists() {
                        if start.elapsed() > PAUSE_LIMIT {
                            return Err(invalid("ORD_TEST_FAULT pause was never released"));
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Ok(())
                }
            }
        }
    }
}

/// Normal builds: the points exist and do nothing.
#[cfg(not(any(test, feature = "fault-injection")))]
pub(crate) mod fault {
    use crate::error::CliError;

    #[allow(dead_code)]
    pub(crate) enum Point {
        MarkerWritten,
        BeforeRefsTransaction,
        BeforeRefsBarrier,
        RefsWritten,
        BeforeHeadBarrier,
        HeadWritten,
        RescueRecorded,
        IndexCaptured,
        IndexReplacementStaged,
        IndexLockAcquired,
        IndexRenamed,
        IndexDone,
        OperationRecorded,
    }

    pub(crate) fn hit(_point: Point) -> Result<(), CliError> {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingStage {
    Capture,
    Reset,
    Mark,
}

impl PendingStage {
    fn name(self) -> &'static str {
        match self {
            Self::Capture => "capture",
            Self::Reset => "reset",
            Self::Mark => "mark",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "capture" => Some(Self::Capture),
            "reset" => Some(Self::Reset),
            "mark" => Some(Self::Mark),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingIndex {
    stage: PendingStage,
    target: Option<ResetTarget>,
    sparse: Vec<Vec<u8>>,
    /// The staged tree the capture before a pending reset decided about; the
    /// retry resets only an index that still holds it.
    staged: Option<GitId>,
}

/// A Rescue_Revision the marker names, with the staged Git tree it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MarkerRescue {
    revision: ObjectId,
    /// Missing only in a marker written before `rescue-tree` was recorded.
    staged_tree: Option<GitId>,
}

#[derive(Debug, Clone)]
struct Marker {
    sync: ObjectId,
    from: Option<ObjectId>,
    /// `HEAD` as the export read it before its transaction. Missing only in
    /// a marker written before the observed values were recorded.
    before_head: Option<HeadState>,
    /// The commit `before_head` resolved to before the export transaction
    /// (`Some(None)` when unborn). Missing only in legacy markers.
    before_head_commit: Option<Option<GitId>>,
    /// Each managed ref observed before the export's transaction, plus every
    /// transaction ref absent then as `None`. The map itself is missing only
    /// in a marker written before the observed values were recorded.
    before_refs: Option<BTreeMap<Vec<u8>, Option<GitId>>>,
    index: Option<PendingIndex>,
    rescue: Option<MarkerRescue>,
    /// The Git_Sync_Record of the recorded export Operation: refs and `HEAD`
    /// are done and only index work remains.
    exported: Option<ObjectId>,
    /// The next Operation_Log position when the marker was written. The
    /// export Operation for this marker cannot appear before it.
    operation_cursor: Option<usize>,
}

fn marker_path(repo: &Repo) -> PathBuf {
    repo.dir().join("git").join(MARKER)
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn store<T: Canonical>(repo: &Repo, object: &T) -> Result<ObjectId, CliError> {
    Ok(repo.store().put(&object.encode()?)?)
}

fn render_head(head: &HeadState) -> String {
    match head {
        HeadState::Attached(name) => format!("attached {}", hex::encode(name)),
        HeadState::Unborn(name) => format!("unborn {}", hex::encode(name)),
        HeadState::Detached(id) => format!("detached {}", hex::encode(id.bytes())),
    }
}

fn write_marker(repo: &Repo, marker: &Marker) -> Result<(), CliError> {
    let path = marker_path(repo);
    let parent = path
        .parent()
        .ok_or(CliError::GitData("export marker path"))?;
    fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    let mut text = format!("sync = {}\n", marker.sync.render());
    text.push_str(&match &marker.from {
        Some(from) => format!("from = {}\n", from.render()),
        None => "from = none\n".to_owned(),
    });
    if let Some(before_head) = &marker.before_head {
        text.push_str(&format!("before-head = {}\n", render_head(before_head)));
    }
    if let Some(before_head_commit) = &marker.before_head_commit {
        let value = before_head_commit
            .as_ref()
            .map_or_else(|| "none".to_owned(), |id| hex::encode(id.bytes()));
        text.push_str(&format!("before-head-commit = {value}\n"));
    }
    if let Some(before_refs) = &marker.before_refs {
        for (name, value) in before_refs {
            let value = value
                .as_ref()
                .map_or_else(|| "none".to_owned(), |id| hex::encode(id.bytes()));
            text.push_str(&format!("before-ref = {} {value}\n", hex::encode(name)));
        }
    }
    if let Some(rescue) = &marker.rescue {
        text.push_str(&format!("rescue = {}\n", rescue.revision.render()));
        if let Some(staged_tree) = &rescue.staged_tree {
            text.push_str(&format!(
                "rescue-tree = {}\n",
                hex::encode(staged_tree.bytes())
            ));
        }
    }
    if let Some(exported) = &marker.exported {
        text.push_str(&format!("exported = {}\n", exported.render()));
    }
    if let Some(operation_cursor) = marker.operation_cursor {
        text.push_str(&format!("operation-cursor = {operation_cursor}\n"));
    }
    if let Some(index) = &marker.index {
        text.push_str("index = pending\n");
        text.push_str(&format!("index-stage = {}\n", index.stage.name()));
        match &index.target {
            Some(ResetTarget::Commit(head)) => {
                text.push_str(&format!("index-head = {}\n", hex::encode(head.bytes())));
            }
            Some(ResetTarget::Empty) => text.push_str("index-head = empty\n"),
            None => {}
        }
        if let Some(staged) = &index.staged {
            text.push_str(&format!("index-staged = {}\n", hex::encode(staged.bytes())));
        }
        for path in &index.sparse {
            text.push_str(&format!("index-sparse = {}\n", hex::encode(path)));
        }
    }

    let temp = parent.join(format!("export-pending.tmp-{}", std::process::id()));
    let written = fs::File::create(&temp).and_then(|mut file| {
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
    });
    if let Err(source) = written {
        let _ = fs::remove_file(&temp);
        return Err(io_err(&temp, source));
    }
    if let Err(source) = fs::rename(&temp, &path) {
        let _ = fs::remove_file(&temp);
        return Err(io_err(&path, source));
    }
    flush_dir(parent)
}

fn remove_marker(repo: &Repo) -> Result<(), CliError> {
    let path = marker_path(repo);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_err(&path, e)),
    }
    if let Some(parent) = path.parent() {
        flush_dir(parent)?;
    }
    Ok(())
}

fn parse_object_id(value: &str) -> Result<ObjectId, CliError> {
    ObjectId::parse(value).map_err(|_| CliError::GitData("malformed export marker object ID"))
}

fn parse_git_id(format: pqvcs_kernel::git::ObjectFormat, value: &str) -> Result<GitId, CliError> {
    let bytes =
        hex::decode(value).map_err(|_| CliError::GitData("malformed export marker Git ID"))?;
    GitId::new(format, &bytes).map_err(|_| CliError::GitData("export marker Git ID length"))
}

fn parse_ref_name(value: &str) -> Result<Vec<u8>, CliError> {
    match hex::decode(value) {
        Ok(name) if !name.is_empty() => Ok(name),
        _ => Err(CliError::GitData("malformed export marker ref name")),
    }
}

fn parse_head(format: pqvcs_kernel::git::ObjectFormat, value: &str) -> Result<HeadState, CliError> {
    let malformed = CliError::GitData("malformed export marker HEAD");
    let Some((kind, value)) = value.split_once(' ') else {
        return Err(malformed);
    };
    match kind {
        "attached" => Ok(HeadState::Attached(parse_ref_name(value)?)),
        "unborn" => Ok(HeadState::Unborn(parse_ref_name(value)?)),
        "detached" => Ok(HeadState::Detached(parse_git_id(format, value)?)),
        _ => Err(malformed),
    }
}

fn parse_marker(repo: &Repo, format: pqvcs_kernel::git::ObjectFormat) -> Result<Marker, CliError> {
    let path = marker_path(repo);
    let bytes = match read_bounded(&path, MAX_EXPORT_MARKER_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => {
            return Err(io_err(&path, io::Error::from(io::ErrorKind::NotFound)));
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData(
                ".sor/git/export-pending is not a regular file",
            ));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::GitData(
                ".sor/git/export-pending exceeds size limit",
            ));
        }
        Err(e) => return Err(io_err(&path, e)),
    };
    let text =
        std::str::from_utf8(&bytes).map_err(|_| CliError::GitData("export marker is not UTF-8"))?;
    let mut sync = None;
    let mut from = None;
    let mut before_head = None;
    let mut before_head_commit = None;
    let mut before_refs = BTreeMap::new();
    let mut before_refs_seen = false;
    let mut rescue = None;
    let mut rescue_tree = None;
    let mut exported = None;
    let mut operation_cursor = None;
    let mut index = false;
    let mut stage = None;
    let mut head = None;
    let mut staged = None;
    let mut sparse = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once(" = ") else {
            return Err(CliError::GitData("malformed export marker line"));
        };
        match key {
            "sync" if sync.is_none() => sync = Some(parse_object_id(value)?),
            "from" if from.is_none() => {
                from = Some(if value == "none" {
                    None
                } else {
                    Some(parse_object_id(value)?)
                });
            }
            "before-head" if before_head.is_none() => {
                before_head = Some(parse_head(format, value)?)
            }
            "before-head-commit" if before_head_commit.is_none() => {
                before_head_commit = Some(if value == "none" {
                    None
                } else {
                    Some(parse_git_id(format, value)?)
                });
            }
            "before-ref" => {
                before_refs_seen = true;
                let (name, id) = value
                    .split_once(' ')
                    .ok_or(CliError::GitData("malformed export marker ref"))?;
                let id = if id == "none" {
                    None
                } else {
                    Some(parse_git_id(format, id)?)
                };
                if before_refs.insert(parse_ref_name(name)?, id).is_some() {
                    return Err(CliError::GitData("repeated export marker ref"));
                }
            }
            "rescue" if rescue.is_none() => rescue = Some(parse_object_id(value)?),
            "rescue-tree" if rescue_tree.is_none() => {
                rescue_tree = Some(parse_git_id(format, value)?);
            }
            "exported" if exported.is_none() => exported = Some(parse_object_id(value)?),
            "operation-cursor" if operation_cursor.is_none() => {
                operation_cursor =
                    Some(value.parse::<usize>().map_err(|_| {
                        CliError::GitData("malformed export marker operation cursor")
                    })?);
            }
            "index" if !index && value == "pending" => index = true,
            "index-stage" if stage.is_none() => {
                stage = Some(
                    PendingStage::parse(value)
                        .ok_or(CliError::GitData("unknown export marker index stage"))?,
                );
            }
            "index-head" if head.is_none() => {
                head = Some(if value == "empty" {
                    ResetTarget::Empty
                } else {
                    ResetTarget::Commit(parse_git_id(format, value)?)
                });
            }
            "index-staged" if staged.is_none() => staged = Some(parse_git_id(format, value)?),
            "index-sparse" => {
                sparse.push(
                    hex::decode(value)
                        .map_err(|_| CliError::GitData("malformed export marker sparse path"))?,
                );
            }
            _ => return Err(CliError::GitData("unknown or repeated export marker key")),
        }
    }
    let sync = sync.ok_or(CliError::GitData("export marker has no sync record"))?;
    let from = from.ok_or(CliError::GitData("export marker has no from record"))?;
    if before_head.is_none() && before_refs_seen {
        return Err(CliError::GitData(
            "export marker has before-ref without before-head",
        ));
    }
    if rescue.is_none() && rescue_tree.is_some() {
        return Err(CliError::GitData(
            "export marker has rescue-tree without rescue",
        ));
    }
    let before_refs = before_head.as_ref().map(|_| before_refs);
    let rescue = rescue.map(|revision| MarkerRescue {
        revision,
        staged_tree: rescue_tree,
    });
    let index = if index {
        let stage = stage.ok_or(CliError::GitData("pending index has no stage"))?;
        if matches!(stage, PendingStage::Capture | PendingStage::Reset) && head.is_none() {
            return Err(CliError::GitData("pending index reset has no head"));
        }
        Some(PendingIndex {
            stage,
            target: head,
            sparse,
            staged,
        })
    } else {
        if stage.is_some() || head.is_some() || staged.is_some() || !sparse.is_empty() {
            return Err(CliError::GitData(
                "export marker has index state without pending",
            ));
        }
        None
    };
    Ok(Marker {
        sync,
        from,
        before_head,
        before_head_commit,
        before_refs,
        index,
        rescue,
        exported,
        operation_cursor,
    })
}

fn marker_exists(repo: &Repo) -> bool {
    marker_path(repo).is_file()
}

fn print_warning(message: &str) {
    eprintln!("ord: warning: {message}");
}

fn print_git_unavailable(reason: &str) {
    print_warning(&format!(
        "Git bridge is off for this command ({reason}); install or repair Git 2.34 or newer, then run 'ord git sync'"
    ));
}

fn print_git_ownership_refused(message: &str) {
    let detail = escape(message.trim().as_bytes());
    print_warning(&format!(
        "Git bridge is off for this command: Git refused the repository ({detail}); review safe.directory, then run 'ord git sync'"
    ));
}

/// Whether the Bridge's remembered skip-worktree marks differ from `WcState`.
pub(crate) fn marks_need_update(repo: &Repo) -> Result<bool, CliError> {
    Ok(mark_plan(repo)?.changed)
}

fn sync_ref_map(sync: &GitSyncRecord) -> BTreeMap<Vec<u8>, GitId> {
    sync.refs().iter().cloned().collect()
}

fn head_commit(head: &HeadState, refs: &BTreeMap<Vec<u8>, GitId>) -> Option<GitId> {
    match head {
        HeadState::Attached(name) => refs.get(name).cloned(),
        HeadState::Detached(id) => Some(id.clone()),
        HeadState::Unborn(_) => None,
    }
}

fn copy_updates(updates: &[RefUpdate]) -> Vec<RefUpdate> {
    updates
        .iter()
        .map(|update| RefUpdate {
            name: update.name.clone(),
            old: update.old.clone(),
            new: update.new.clone(),
        })
        .collect()
}

fn filter_updates(
    planned: Vec<RefUpdate>,
    operation: Option<&'static str>,
    attached: Option<&[u8]>,
) -> (Vec<RefUpdate>, bool) {
    let mut updates = Vec::new();
    let mut deferred = false;
    for update in planned {
        let skip_for_operation =
            operation.is_some() && attached.is_some_and(|name| name == update.name.as_slice());
        if skip_for_operation {
            deferred = true;
            print_warning(&format!(
                "left {} unchanged while a Git {} is in progress; finish or abort it in Git, then run 'ord git sync'",
                escape(&update.name),
                operation.unwrap_or("operation")
            ));
            continue;
        }
        updates.push(update);
    }
    (updates, deferred)
}

fn planned_refs(observed: &GitState, updates: &[RefUpdate]) -> BTreeMap<Vec<u8>, GitId> {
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

enum ApplyRefsError {
    Refs(RefError),
    Head(RefError),
    Cli(CliError),
}

impl ApplyRefsError {
    fn into_cli(self) -> CliError {
        match self {
            Self::Refs(error) | Self::Head(error) => ref_error(error),
            Self::Cli(error) => error,
        }
    }
}

fn apply_refs_and_head(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<HeadUpdate>,
) -> Result<(), ApplyRefsError> {
    fault::hit(fault::Point::BeforeRefsTransaction).map_err(ApplyRefsError::Cli)?;
    refs::transaction(cfg, git, updates, None, "export").map_err(ApplyRefsError::Refs)?;
    fault::hit(fault::Point::RefsWritten).map_err(ApplyRefsError::Cli)?;
    if let Some(head) = head {
        refs::transaction(cfg, git, &[], Some(&head), "export").map_err(ApplyRefsError::Head)?;
        fault::hit(fault::Point::HeadWritten).map_err(ApplyRefsError::Cli)?;
    }
    Ok(())
}

enum AttemptError {
    MovedInRefs { deletions: BTreeSet<Vec<u8>> },
    Cli(CliError),
}

impl From<CliError> for AttemptError {
    fn from(error: CliError) -> Self {
        Self::Cli(error)
    }
}

impl From<KernelError> for AttemptError {
    fn from(error: KernelError) -> Self {
        Self::Cli(error.into())
    }
}

fn commit_tree(git: &Git, id: &GitId) -> Result<Option<GitId>, CliError> {
    let mut reader = CatFile::start(git)?;
    let Some((kind, body)) = reader.read(id)? else {
        return Ok(None);
    };
    if kind != GitObjectType::Commit {
        return Err(CliError::GitData("Git ref does not name a commit"));
    }
    let parsed = parse_commit_body(id.format(), &body).map_err(KernelError::from)?;
    Ok(Some(parsed.tree))
}

fn current_view(repo: &Repo, idx: &OpIndex) -> Result<View, CliError> {
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "Git export needs a current view",
    ))?;
    load(repo, view_id)
}

fn target_tree(
    git: &Git,
    cfg: &GitConfig,
    target: &ResetTarget,
) -> Result<Option<GitId>, CliError> {
    match target {
        ResetTarget::Commit(commit) => commit_tree(git, commit),
        ResetTarget::Empty => Ok(Some(index::empty_tree(cfg.object_format))),
    }
}

/// The tree of an index reset target already known through the operation
/// log's Git commit records, without asking Git to read the commit object.
/// Reused commits are in `mapping`; commits written by this export are only
/// in `planned` until the export Operation is appended.
fn recorded_target_tree(
    repo: &Repo,
    mapping: &Mapping,
    cfg: &GitConfig,
    planned: &GitSyncRecord,
    target: &ResetTarget,
) -> Result<Option<GitId>, CliError> {
    let ResetTarget::Commit(commit) = target else {
        return Ok(Some(index::empty_tree(cfg.object_format)));
    };
    let mut record_ids = Vec::new();
    if let Some(record_id) = mapping.commit_record(commit) {
        record_ids.push(record_id.clone());
    }
    for record_id in &planned.commits {
        if !record_ids.contains(record_id) {
            record_ids.push(record_id.clone());
        }
    }
    for record_id in record_ids {
        let record: GitCommitRecord = load(repo, &record_id)?;
        if record.id == *commit {
            let parsed =
                parse_commit_body(commit.format(), &record.body).map_err(KernelError::from)?;
            return Ok(Some(parsed.tree));
        }
    }
    Ok(None)
}

fn working_tree_for_comparison(
    repo: &Repo,
    idx: &OpIndex,
    git: &Git,
    cfg: &GitConfig,
    target: &ResetTarget,
) -> Result<Option<GitId>, CliError> {
    let view = current_view(repo, idx)?;
    let working: Change = load(repo, &view.working_copy)?;
    let Some(parent_id) = working.parents.first() else {
        return Ok(None);
    };
    let parent: Change = load(repo, parent_id)?;
    if parent.tree != working.tree {
        return Ok(None);
    }
    target_tree(git, cfg, target)
}

fn store_blob(store: &dyn ObjectStore, data: &[u8]) -> Result<ObjectId, CliError> {
    let mut e = Encoder::new(DomainTag::BLOB);
    e.bytes(data);
    Ok(store.put(&e.finish()?)?)
}

fn join_path(path: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = path.to_vec();
    if !out.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

#[cfg(unix)]
fn git_path(path: &[u8]) -> Result<&OsStr, CliError> {
    use std::os::unix::ffi::OsStrExt;
    Ok(OsStr::from_bytes(path))
}

#[cfg(not(unix))]
fn git_path(path: &[u8]) -> Result<&OsStr, CliError> {
    std::str::from_utf8(path)
        .map(OsStr::new)
        .map_err(|_| CliError::GitData("path for Git smudge conversion is not representable"))
}

struct RescueTreeImporter<'a> {
    repo: &'a Repo,
    git: &'a Git,
    cfg: &'a GitConfig,
    attrs: &'a Attributes,
    reader: CatFile,
}

impl RescueTreeImporter<'_> {
    fn object(&mut self, id: &GitId, expected: GitObjectType) -> Result<Vec<u8>, CliError> {
        match self.reader.read(id)? {
            Some((kind, body)) if kind == expected => Ok(body),
            Some(_) => Err(CliError::GitData(
                "unexpected object type in staged Git tree",
            )),
            None => Err(CliError::GitData("staged Git tree object is missing")),
        }
    }

    fn tree(&mut self, id: &GitId, prefix: &[u8]) -> Result<ObjectId, CliError> {
        let body = self.object(id, GitObjectType::Tree)?;
        let entries = parse_tree(self.cfg.object_format, &body)?;
        let mut converted = Vec::new();
        for entry in entries {
            if check_entry_name(&entry.name).is_err() || is_hfs_repository_alias(&entry.name) {
                return Err(CliError::GitData(
                    "staged Git index holds a path ord cannot represent",
                ));
            }
            let path = join_path(prefix, &entry.name);
            let kind = entry.mode & 0o170000;
            let converted_entry = if kind == 0o040000 {
                let target = self.tree(&entry.id, &path)?;
                TreeEntry {
                    name: entry.name.clone(),
                    kind: EntryKind::Directory,
                    target,
                }
            } else if kind == 0o160000 {
                let link = GitLink {
                    id: entry.id.clone(),
                };
                let target = store(self.repo, &link)?;
                TreeEntry {
                    name: entry.name.clone(),
                    kind: EntryKind::Submodule,
                    target,
                }
            } else if matches!(kind, 0o100000 | 0o120000) {
                let blob = self.object(&entry.id, GitObjectType::Blob)?;
                let (kind, target) = if kind == 0o120000 {
                    (EntryKind::Symlink, store_blob(self.repo.store(), &blob)?)
                } else {
                    let attrs = self.attrs.for_path(&path)?;
                    let bytes = match convert::smudge(&attrs, self.cfg, &blob)? {
                        Smudged::Bytes(bytes) => bytes,
                        Smudged::AskGit => {
                            convert::smudge_with_git(self.git, git_path(&path)?, &entry.id)?
                        }
                    };
                    let kind = if entry.mode == 0o100755 {
                        EntryKind::Executable
                    } else {
                        EntryKind::File
                    };
                    (
                        kind,
                        store_file(
                            self.repo.store(),
                            self.repo.config().hash,
                            &bytes,
                            &ChunkerParams::default(),
                        )?,
                    )
                };
                TreeEntry {
                    name: entry.name.clone(),
                    kind,
                    target,
                }
            } else {
                return Err(CliError::GitData("unsupported mode in staged Git tree"));
            };
            converted.push(converted_entry);
        }
        let tree = Tree::new(converted)?;
        store(self.repo, &tree)
    }
}

fn rescue_parent(store: &dyn ObjectStore, idx: &OpIndex) -> Result<ObjectId, CliError> {
    let op = idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type != op_type::RESCUE)
        .ok_or(KernelError::InvalidParams(
            "Git index rescue needs an earlier operation",
        ))?;
    let view = op.input_view.as_ref().unwrap_or(&op.output_view);
    Ok(View::decode(&store.get(view)?)
        .map_err(KernelError::from)?
        .working_copy)
}

fn record_rescue_operation(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    revision: &ObjectId,
) -> Result<(), CliError> {
    if idx.creator(revision).is_some() {
        return Ok(());
    }
    let view = current_view(repo, idx)?;
    record(
        repo,
        idx,
        signer,
        op_type::RESCUE,
        &view,
        std::slice::from_ref(revision),
        None,
    )?;
    fault::hit(fault::Point::RescueRecorded)
}

fn ensure_rescue(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    git: &Git,
    cfg: &GitConfig,
    staged_tree: &GitId,
    marker: &mut Marker,
) -> Result<(), CliError> {
    if let Some(rescue) = marker.rescue.clone() {
        if rescue.staged_tree.as_ref() == Some(staged_tree) {
            return record_rescue_operation(repo, idx, signer, &rescue.revision);
        }
        // The index changed after this rescue was taken: keep the earlier
        // rescue reachable, then rescue what is staged now.
        record_rescue_operation(repo, idx, signer, &rescue.revision)?;
    }

    let view = current_view(repo, idx)?;
    let working: Change = load(repo, &view.working_copy)?;
    let attrs = Attributes::from_tree(repo, &working.tree, cfg)?;
    let mut importer = RescueTreeImporter {
        repo,
        git,
        cfg,
        attrs: &attrs,
        reader: CatFile::start_without_replacements(git)?,
    };
    let tree = importer.tree(staged_tree, b"")?;
    let parent = rescue_parent(repo.store(), idx)?;
    let change = Change {
        id: ChangeId::random()?,
        parents: vec![parent],
        predecessors: vec![],
        tree,
        description: RESCUE_DESCRIPTION.to_vec(),
        time: SystemClock.now(),
    };
    let revision = store(repo, &change)?;
    marker.rescue = Some(MarkerRescue {
        revision: revision.clone(),
        staged_tree: Some(staged_tree.clone()),
    });
    write_marker(repo, marker)?;
    record_rescue_operation(repo, idx, signer, &revision)
}

struct MarkPlan {
    mark: Vec<Vec<u8>>,
    unmark: Vec<Vec<u8>>,
    changed: bool,
}

fn mark_plan(repo: &Repo) -> Result<MarkPlan, CliError> {
    let state = WcState::load(repo)?;
    let wanted: BTreeSet<Vec<u8>> = state
        .records
        .iter()
        .filter(|(_, record)| {
            matches!(
                record.state,
                PathState::Unmaterialized { .. } | PathState::Pending { .. }
            )
        })
        .map(|(path, _)| path.clone())
        .collect();
    let marked = index::bridge_marked(repo)?;
    let unmark: Vec<Vec<u8>> = marked.difference(&wanted).cloned().collect();
    let mark: Vec<Vec<u8>> = wanted.iter().cloned().collect();
    let changed = marked != wanted;
    Ok(MarkPlan {
        mark,
        unmark,
        changed,
    })
}

fn note_index_pending(
    repo: &Repo,
    marker: &mut Marker,
    stage: PendingStage,
    target: Option<ResetTarget>,
    sparse: Vec<Vec<u8>>,
    staged: Option<GitId>,
) -> Result<(), CliError> {
    marker.index = Some(PendingIndex {
        stage,
        target,
        sparse,
        staged,
    });
    write_marker(repo, marker)?;
    eprintln!(
        "ord: Git index update is pending because .git/index.lock is held; it will retry at the start of the next command"
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn perform_index_update(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    git: &Git,
    cfg: &GitConfig,
    old_commit: Option<&GitId>,
    mapping: &Mapping,
    planned: &GitSyncRecord,
    marker: &mut Marker,
) -> Result<bool, CliError> {
    const MAX_CHANGED_RETRIES: usize = 5;

    let planned_refs = sync_ref_map(planned);
    let new_commit = head_commit(&planned.head, &planned_refs);
    let stage = marker.index.as_ref().map(|pending| pending.stage);
    let reset_was_pending = matches!(stage, Some(PendingStage::Capture | PendingStage::Reset));
    let head_changed = old_commit != new_commit.as_ref();

    let head_still_matches = || -> Result<bool, CliError> {
        let current = refs::read_state(git.git_dir(), cfg, git)?;
        let current_commit = head_commit(&current.head, &current.refs);
        Ok(current_commit == new_commit && (new_commit.is_some() || current.head == planned.head))
    };
    // An empty reset applies only to the unborn branch the plan targets.
    let can_reset = head_still_matches()?;
    let target = new_commit
        .clone()
        .map_or(ResetTarget::Empty, ResetTarget::Commit);

    if (head_changed || reset_was_pending) && can_reset {
        if stage == Some(PendingStage::Reset) {
            let pending = marker
                .index
                .clone()
                .ok_or(CliError::GitData("pending reset is missing its state"))?;
            let mut reset = PendingReset {
                target: pending
                    .target
                    .clone()
                    .ok_or(CliError::GitData("pending reset is missing its head"))?,
                sparse: pending.sparse.clone(),
            };
            let reset_tree = target_tree(git, cfg, &reset.target)?;
            let mut checked = pending.staged.clone().or_else(|| reset_tree.clone());
            let working_tree = working_tree_for_comparison(repo, idx, git, cfg, &reset.target)?;
            let mut waits = index::INDEX_LOCK_BACKOFF_MS.iter();
            let mut changed_retries = 0usize;
            loop {
                if !head_still_matches()? {
                    marker.index = None;
                    break;
                }
                let captured = match index::capture_staged_once(
                    git,
                    checked.as_ref(),
                    working_tree.as_ref(),
                )? {
                    CaptureOutcome::Clean(captured) => captured,
                    CaptureOutcome::Rescue(captured)
                        if Some(&captured.staged) == reset_tree.as_ref() =>
                    {
                        captured
                    }
                    CaptureOutcome::Rescue(captured) => {
                        ensure_rescue(repo, idx, signer, git, cfg, &captured.staged, marker)?;
                        checked = Some(captured.staged.clone());
                        captured
                    }
                    CaptureOutcome::Pending => match waits.next() {
                        Some(&ms) => {
                            wait_for_index_retry(ms);
                            continue;
                        }
                        None => {
                            note_index_pending(
                                repo,
                                marker,
                                PendingStage::Reset,
                                Some(reset.target),
                                reset.sparse,
                                checked,
                            )?;
                            return Ok(true);
                        }
                    },
                    CaptureOutcome::InProgress(operation) => {
                        print_warning(&format!(
                            "left the Git index unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                        ));
                        return Ok(true);
                    }
                };
                fault::hit(fault::Point::IndexCaptured)?;
                if !head_still_matches()? {
                    marker.index = None;
                    break;
                }
                let cache_tree = recorded_target_tree(repo, mapping, cfg, planned, &reset.target)?;
                match index::retry_pending_reset(
                    git,
                    cfg,
                    &reset,
                    &captured.snapshot,
                    cache_tree.as_ref(),
                )? {
                    ResetOutcome::Updated => {
                        marker.index = None;
                        break;
                    }
                    ResetOutcome::Changed(next_pending) => {
                        reset = next_pending;
                        if changed_retries < MAX_CHANGED_RETRIES {
                            changed_retries = changed_retries.saturating_add(1);
                            continue;
                        }
                        match waits.next() {
                            Some(&ms) => {
                                wait_for_index_retry(ms);
                                continue;
                            }
                            None => {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(reset.target),
                                    reset.sparse,
                                    Some(captured.staged),
                                )?;
                                return Ok(true);
                            }
                        }
                    }
                    ResetOutcome::Pending(next_pending) => {
                        reset = next_pending;
                        match waits.next() {
                            Some(&ms) => {
                                wait_for_index_retry(ms);
                                continue;
                            }
                            None => {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(reset.target),
                                    reset.sparse,
                                    Some(captured.staged),
                                )?;
                                return Ok(true);
                            }
                        }
                    }
                    ResetOutcome::InProgress(operation) => {
                        print_warning(&format!(
                            "left the Git index unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                        ));
                        return Ok(true);
                    }
                }
            }
        } else if stage != Some(PendingStage::Mark) {
            let mut checked_tree = match old_commit {
                Some(commit) => commit_tree(git, commit)?,
                None => None,
            };
            let working_tree = working_tree_for_comparison(repo, idx, git, cfg, &target)?;
            let mut resume_reset: Option<PendingReset> = None;
            let mut last_staged: Option<GitId> = None;
            let mut waits = index::INDEX_LOCK_BACKOFF_MS.iter();
            let mut changed_retries = 0usize;
            loop {
                if !head_still_matches()? {
                    marker.index = None;
                    break;
                }
                let captured = match index::capture_staged_once(
                    git,
                    checked_tree.as_ref(),
                    working_tree.as_ref(),
                )? {
                    CaptureOutcome::Clean(captured) => captured,
                    CaptureOutcome::Rescue(captured) => {
                        ensure_rescue(repo, idx, signer, git, cfg, &captured.staged, marker)?;
                        checked_tree = Some(captured.staged.clone());
                        captured
                    }
                    CaptureOutcome::Pending => match waits.next() {
                        Some(&ms) => {
                            wait_for_index_retry(ms);
                            continue;
                        }
                        None => {
                            if let Some(pending) = resume_reset {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(pending.target),
                                    pending.sparse,
                                    last_staged,
                                )?;
                            } else {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Capture,
                                    Some(target),
                                    Vec::new(),
                                    None,
                                )?;
                            }
                            return Ok(true);
                        }
                    },
                    CaptureOutcome::InProgress(operation) => {
                        print_warning(&format!(
                            "left the Git index unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                        ));
                        marker.index = Some(PendingIndex {
                            stage: PendingStage::Capture,
                            target: Some(target.clone()),
                            sparse: Vec::new(),
                            staged: marker.index.take().and_then(|pending| pending.staged),
                        });
                        return Ok(true);
                    }
                };
                fault::hit(fault::Point::IndexCaptured)?;
                if !head_still_matches()? {
                    marker.index = None;
                    break;
                }
                let reset_target = resume_reset
                    .as_ref()
                    .map_or(&target, |pending| &pending.target);
                let cache_tree = recorded_target_tree(repo, mapping, cfg, planned, reset_target)?;
                let reset_result = match &resume_reset {
                    Some(pending) => index::retry_pending_reset(
                        git,
                        cfg,
                        pending,
                        &captured.snapshot,
                        cache_tree.as_ref(),
                    )?,
                    None => index::reset_to_head(
                        git,
                        cfg,
                        &target,
                        &captured.snapshot,
                        cache_tree.as_ref(),
                    )?,
                };
                match reset_result {
                    ResetOutcome::Updated => {
                        marker.index = None;
                        break;
                    }
                    ResetOutcome::Changed(pending) => {
                        last_staged = Some(captured.staged);
                        if changed_retries < MAX_CHANGED_RETRIES {
                            changed_retries = changed_retries.saturating_add(1);
                            resume_reset = Some(pending);
                            continue;
                        }
                        match waits.next() {
                            Some(&ms) => {
                                resume_reset = Some(pending);
                                wait_for_index_retry(ms);
                                continue;
                            }
                            None => {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(pending.target),
                                    pending.sparse,
                                    last_staged,
                                )?;
                                return Ok(true);
                            }
                        }
                    }
                    ResetOutcome::Pending(pending) => {
                        last_staged = Some(captured.staged);
                        match waits.next() {
                            Some(&ms) => {
                                resume_reset = Some(pending);
                                wait_for_index_retry(ms);
                                continue;
                            }
                            None => {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(pending.target),
                                    pending.sparse,
                                    last_staged,
                                )?;
                                return Ok(true);
                            }
                        }
                    }
                    ResetOutcome::InProgress(operation) => {
                        print_warning(&format!(
                            "left the Git index unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                        ));
                        marker.index = Some(PendingIndex {
                            stage: PendingStage::Capture,
                            target: Some(target.clone()),
                            sparse: Vec::new(),
                            staged: Some(captured.staged),
                        });
                        return Ok(true);
                    }
                }
            }
        }
    }

    {
        let plan = mark_plan(repo)?;
        match index::mark_skip_worktree(git, repo, &plan.mark, &plan.unmark)? {
            MarkOutcome::Applied => {}
            MarkOutcome::Pending => {
                note_index_pending(repo, marker, PendingStage::Mark, None, Vec::new(), None)?;
                return Ok(true);
            }
            MarkOutcome::InProgress(operation) => {
                print_warning(&format!(
                    "left Git skip-worktree marks unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                ));
                return Ok(false);
            }
        }
    }
    fault::hit(fault::Point::IndexDone)?;
    Ok(false)
}

#[derive(Debug, Default)]
struct Interference {
    refs: BTreeSet<Vec<u8>>,
    head: bool,
}

impl Interference {
    fn any(&self) -> bool {
        !self.refs.is_empty() || self.head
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
fn detect_interference(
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
    if current.head != planned.head && before_head.is_some_and(|before| current.head != before) {
        interference.head = true;
    }
    interference
}

fn copy_state(state: &GitState) -> GitState {
    GitState {
        head: state.head.clone(),
        refs: state.refs.clone(),
    }
}

fn same_git_state(left: &GitState, right: &GitState) -> bool {
    left.head == right.head && left.refs == right.refs
}

fn state_from_sync(sync: &GitSyncRecord) -> GitState {
    GitState {
        head: sync.head.clone(),
        refs: sync.refs().iter().cloned().collect(),
    }
}

fn sync_for_state(
    format: pqvcs_kernel::git::ObjectFormat,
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

fn first_sync_has_unreconciled_commit(state: &GitState) -> bool {
    !state.refs.is_empty() || head_commit(&state.head, &state.refs).is_some()
}

fn deletion_names(updates: &[RefUpdate]) -> BTreeSet<Vec<u8>> {
    updates
        .iter()
        .filter(|update| update.new.is_none())
        .map(|update| update.name.clone())
        .collect()
}

fn apply_carried_deletions(
    repo: &Repo,
    idx: &OpIndex,
    report: &ExportReport,
    updates: &mut Vec<RefUpdate>,
    carried: &BTreeSet<Vec<u8>>,
) -> Result<(), CliError> {
    if carried.is_empty() {
        return Ok(());
    }
    let view = current_view(repo, idx)?;
    for name in carried {
        if updates.iter().any(|update| update.name == *name) {
            continue;
        }
        let Some(branch) = branch_for_ref(name) else {
            continue;
        };
        if view.branch(&branch).is_some() {
            continue;
        }
        let Some(old) = report.observed.refs.get(name).cloned() else {
            continue;
        };
        updates.push(RefUpdate {
            name: name.clone(),
            old: Some(old),
            new: None,
        });
    }
    updates.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(())
}

fn set_logical_ref(logical: &mut GitState, name: &[u8], value: Option<&GitId>) {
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
fn logical_sync_state(
    source: Option<&GitState>,
    actual: &GitState,
    interference: &Interference,
) -> GitState {
    let mut logical = copy_state(actual);
    for name in &interference.refs {
        let value = source.and_then(|state| state.refs.get(name));
        set_logical_ref(&mut logical, name, value);
    }
    if interference.head {
        if let Some(source) = source {
            logical.head = source.head.clone();
            if let HeadState::Attached(name) = &source.head {
                set_logical_ref(&mut logical, name, source.refs.get(name));
            }
        }
    }
    logical
}

fn marker_observed_state(marker: &Marker) -> Option<GitState> {
    let head = marker.before_head.clone()?;
    let before_refs = marker.before_refs.as_ref()?;
    let refs = before_refs
        .iter()
        .filter_map(|(name, id)| id.clone().map(|id| (name.clone(), id)))
        .collect();
    Some(GitState { head, refs })
}

fn planned_interference(planned: &GitSyncRecord, actual: &GitState) -> Interference {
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

fn import_interference_if_needed(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    cfg: &GitConfig,
    source: Option<&GitState>,
    actual: &GitState,
    interference: &Interference,
) -> Result<(), CliError> {
    if !interference.any() {
        return Ok(());
    }
    let logical = logical_sync_state(source, actual, interference);
    let baseline = GitSyncRecord::new(
        cfg.object_format,
        logical.head,
        logical.refs.into_iter().collect(),
        Vec::new(),
        Vec::new(),
    )?;
    super::import::import_with_baseline(repo, idx, signer, Some(&baseline))
}

fn export_operation_sync(idx: &OpIndex, position: usize) -> Option<ObjectId> {
    idx.records()
        .get(position)
        .and_then(|stored| stored.to_signed::<LocalOperationRecord>().ok())
        .and_then(|signed| signed.decode_record().ok())
        .and_then(|operation| operation.outputs.get(1).cloned())
}

fn export_sync_already_recorded(idx: &OpIndex, sync_id: &ObjectId, cursor: usize) -> bool {
    idx.ops().iter().skip(cursor).any(|indexed| {
        indexed.op_type == op_type::GIT_EXPORT
            && export_operation_sync(idx, indexed.position).as_ref() == Some(sync_id)
    })
}

fn record_export_operation(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    format: pqvcs_kernel::git::ObjectFormat,
    state: GitState,
    commits: &[ObjectId],
    dedupe_after: Option<usize>,
) -> Result<ObjectId, CliError> {
    let refs: Vec<(Vec<u8>, GitId)> = state.refs.into_iter().collect();
    let sync = GitSyncRecord::new(format, state.head, refs, commits.to_vec(), Vec::new())?;
    let sync_id = store(repo, &sync)?;
    if dedupe_after.is_some_and(|cursor| export_sync_already_recorded(idx, &sync_id, cursor)) {
        return Ok(sync_id);
    }
    let view = current_view(repo, idx)?;
    record(
        repo,
        idx,
        signer,
        op_type::GIT_EXPORT,
        &view,
        std::slice::from_ref(&sync_id),
        None,
    )?;
    fault::hit(fault::Point::OperationRecorded)?;
    Ok(sync_id)
}

enum AttemptOutcome {
    Unavailable,
    NoWrite { state: GitState, reconciled: bool },
    Written,
}

/// Runs export steps 3 to 6 for a planned export.
fn export_once(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    mapping: &Mapping,
    expected: Option<&GitState>,
    carried_deletions: &BTreeSet<Vec<u8>>,
) -> Result<AttemptOutcome, AttemptError> {
    let git = match Git::find(repo.root()) {
        Ok(git) => git,
        Err(unavailable) => {
            print_git_unavailable(unavailable.0);
            return Ok(AttemptOutcome::Unavailable);
        }
    };
    let cfg = match config::read(&git, repo) {
        Ok(cfg) => cfg,
        Err(CliError::GitOwnershipRefused(message)) => {
            print_git_ownership_refused(&message);
            return Ok(AttemptOutcome::Unavailable);
        }
        Err(error) => return Err(error.into()),
    };
    let report = super::export::export_with_config(repo, idx, signer, mapping, &git, &cfg)?;
    for warning in &report.warnings {
        print_warning(warning);
    }

    let operation = index::in_progress(git.git_dir())?;
    let attached = match &report.observed.head {
        HeadState::Attached(name) | HeadState::Unborn(name) => Some(name.as_slice()),
        HeadState::Detached(_) => None,
    };
    let mut updates = copy_updates(&report.updates);
    apply_carried_deletions(repo, idx, &report, &mut updates, carried_deletions)?;
    let (updates, mut deferred_for_operation) = filter_updates(updates, operation, attached);
    let interrupted_export = marker_exists(repo);
    let stale_observation = !interrupted_export
        && match expected {
            Some(expected) => !same_git_state(&report.observed, expected),
            None => first_sync_has_unreconciled_commit(&report.observed),
        };
    if stale_observation {
        return Err(AttemptError::MovedInRefs {
            deletions: deletion_names(&updates),
        });
    }
    let planned_ref_map = planned_refs(&report.observed, &updates);
    let head = match &report.head {
        Some(target) if operation.is_some() => {
            deferred_for_operation = true;
            print_warning(&format!(
                "left HEAD unchanged while a Git {} is in progress; finish or abort it in Git, then run 'ord git sync'",
                operation.unwrap_or("operation")
            ));
            None
        }
        Some(target) => {
            let head_ref_ready = match target {
                HeadState::Attached(name) => {
                    planned_ref_map.get(name) == report.head_commit.as_ref()
                }
                HeadState::Detached(_) | HeadState::Unborn(_) => true,
            };
            if head_ref_ready {
                Some(target.clone())
            } else {
                None
            }
        }
        None => None,
    };

    let marks_changed = mark_plan(repo)?.changed;
    let first_sync = mapping.sync_point().is_none();
    if report.commits.is_empty()
        && updates.is_empty()
        && head.is_none()
        && !marks_changed
        && !first_sync
    {
        let reconciled = report.warnings.is_empty() && !deferred_for_operation;
        return Ok(AttemptOutcome::NoWrite {
            state: report.observed,
            reconciled,
        });
    }

    let planned_head = head.clone().unwrap_or_else(|| report.observed.head.clone());
    let commit_records: Vec<ObjectId> = report
        .commits
        .iter()
        .map(|commit| commit.record.clone())
        .collect();
    let planned = GitSyncRecord::new(
        cfg.object_format,
        planned_head,
        planned_ref_map.into_iter().collect(),
        commit_records.clone(),
        Vec::new(),
    )?;
    let planned_id = store(repo, &planned)?;
    // An unfinished export's marker still owes the index its reset from where
    // that export started.
    let index_base_commit = if interrupted_export {
        let old_marker = parse_marker(repo, cfg.object_format)?;
        if let Some(commit) = old_marker.before_head_commit {
            commit
        } else if let Some(from) = old_marker.from {
            let sync: GitSyncRecord = load(repo, &from)?;
            head_commit(&sync.head, &sync_ref_map(&sync))
        } else {
            None
        }
    } else {
        head_commit(&report.observed.head, &report.observed.refs)
    };
    let from = idx.git_syncs().last().cloned();
    let mut marker = Marker {
        sync: planned_id,
        from,
        before_head: Some(report.observed.head.clone()),
        before_head_commit: Some(index_base_commit.clone()),
        before_refs: Some({
            let mut before: BTreeMap<Vec<u8>, Option<GitId>> = report
                .observed
                .refs
                .iter()
                .map(|(name, value)| (name.clone(), Some(value.clone())))
                .collect();
            for update in &updates {
                before
                    .entry(update.name.clone())
                    .or_insert_with(|| update.old.clone());
            }
            before
        }),
        index: None,
        rescue: None,
        exported: None,
        operation_cursor: Some(idx.ops().len()),
    };
    write_marker(repo, &marker)?;
    fault::hit(fault::Point::MarkerWritten)?;

    let head_update = head.map(|new| HeadUpdate {
        new,
        old: report.observed.head.clone(),
    });
    if let Err(error) = apply_refs_and_head(&cfg, &git, &updates, head_update) {
        if matches!(error, ApplyRefsError::Refs(RefError::Moved)) {
            return Err(AttemptError::MovedInRefs {
                deletions: deletion_names(&updates),
            });
        }
        return Err(AttemptError::Cli(error.into_cli()));
    }

    let pending = perform_index_update(
        repo,
        idx,
        signer,
        &git,
        &cfg,
        index_base_commit.as_ref(),
        mapping,
        &planned,
        &mut marker,
    )?;
    let actual_state = refs::read_state(git.git_dir(), &cfg, &git)?;
    let interference = planned_interference(&planned, &actual_state);
    let exported = record_export_operation(
        repo,
        idx,
        signer,
        cfg.object_format,
        copy_state(&actual_state),
        &commit_records,
        None,
    )?;
    import_interference_if_needed(
        repo,
        idx,
        signer,
        &cfg,
        Some(&report.observed),
        &actual_state,
        &interference,
    )?;
    if pending {
        marker.exported = Some(exported);
        write_marker(repo, &marker)?;
    } else {
        remove_marker(repo)?;
    }
    Ok(AttemptOutcome::Written)
}

/// Runs an export, re-importing and replanning when Git moves after the
/// state reconciled by import or the compare-and-swap ref transaction reports
/// that it moved. Retry imports retain their imported history but publish the
/// original ref/`HEAD` state; only a successful export advances that state.
pub fn export(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    mapping: &Mapping,
) -> Result<(), CliError> {
    if idx.take_git_recovery_interference() {
        return Ok(());
    }
    let expected = mapping.sync_point().map(state_from_sync);
    match export_once(
        repo,
        idx,
        signer,
        mapping,
        expected.as_ref(),
        &BTreeSet::new(),
    ) {
        Err(AttemptError::MovedInRefs { deletions }) => {
            let format = mapping
                .sync_point()
                .map(|sync| sync.format)
                .or_else(|| {
                    super::colocate::read_config(repo)
                        .ok()
                        .flatten()
                        .map(|cfg| cfg.object_format)
                })
                .ok_or(CliError::GitData(
                    "Git export needs a colocated object format",
                ))?;
            let published_sync = idx.git_syncs().last().cloned();
            let published = mapping.sync_point().map(state_from_sync);
            reimport_and_export(
                repo,
                idx,
                signer,
                3,
                format,
                expected,
                published,
                published_sync,
                deletions,
            )
        }
        Err(AttemptError::Cli(error)) => Err(error),
        Ok(_) => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)]
fn reimport_and_export(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    imports_left: usize,
    format: pqvcs_kernel::git::ObjectFormat,
    mut expected: Option<GitState>,
    published: Option<GitState>,
    published_sync: Option<ObjectId>,
    mut carried_deletions: BTreeSet<Vec<u8>>,
) -> Result<(), CliError> {
    if imports_left == 0 {
        restore_sync_point(repo, idx, signer, published_sync.as_ref())?;
        return Err(CliError::GitBusy);
    }
    if marker_exists(repo) {
        remove_marker(repo)?;
    }
    let baseline = expected
        .as_ref()
        .map(|state| sync_for_state(format, state))
        .transpose()?;
    let publish = published
        .as_ref()
        .map(|state| sync_for_state(format, state))
        .transpose()?;
    if let Some(observed) =
        super::import::import_transient(repo, idx, signer, baseline.as_ref(), publish.as_ref())?
    {
        expected = Some(observed);
    }
    let mapping = super::mapping::load(repo, idx)?;
    match export_once(
        repo,
        idx,
        signer,
        &mapping,
        expected.as_ref(),
        &carried_deletions,
    ) {
        Err(AttemptError::MovedInRefs { deletions }) => {
            carried_deletions.extend(deletions);
            if imports_left == 1 {
                restore_sync_point(repo, idx, signer, published_sync.as_ref())?;
                Err(CliError::GitBusy)
            } else {
                reimport_and_export(
                    repo,
                    idx,
                    signer,
                    imports_left.saturating_sub(1),
                    format,
                    expected,
                    published,
                    published_sync,
                    carried_deletions,
                )
            }
        }
        Err(AttemptError::Cli(error)) => Err(error),
        Ok(AttemptOutcome::NoWrite { state, reconciled }) => {
            if reconciled
                && published
                    .as_ref()
                    .is_none_or(|state_before| !same_git_state(state_before, &state))
            {
                record_export_operation(repo, idx, signer, format, state, &[], None)?;
            }
            Ok(())
        }
        Ok(AttemptOutcome::Unavailable | AttemptOutcome::Written) => Ok(()),
    }
}

/// Re-appends the original Sync_Point after retry exhaustion. Retry imports
/// already kept its refs and `HEAD` in their records; this final no-change
/// import makes the log tip exact again without discarding their history.
fn restore_sync_point(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    sync_id: Option<&ObjectId>,
) -> Result<(), CliError> {
    let Some(sync_id) = sync_id else {
        return Ok(());
    };
    if idx.git_syncs().last() == Some(sync_id) {
        return Ok(());
    }
    let view = current_view(repo, idx)?;
    record(
        repo,
        idx,
        signer,
        op_type::GIT_IMPORT,
        &view,
        std::slice::from_ref(sync_id),
        None,
    )?;
    Ok(())
}

fn commit_exists(reader: &mut CatFile, id: &GitId) -> Result<bool, CliError> {
    Ok(matches!(reader.read(id)?, Some((GitObjectType::Commit, _))))
}

/// Finishes the interrupted export's transaction under the compare-and-swap
/// it started with: a ref or `HEAD` is set to its planned value only while it
/// still holds the value the export observed, including absence, and only if
/// the target commit exists in Git.
fn finish_interrupted_refs(
    cfg: &GitConfig,
    git: &Git,
    current: &GitState,
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    planned: &GitSyncRecord,
) -> Result<Interference, CliError> {
    let interference = detect_interference(current, previous, marker, planned);
    for name in &interference.refs {
        print_warning(&format!(
            "left {} unchanged during export recovery: it changed in Git; finish the Git-side work, then run 'ord git sync'",
            escape(name)
        ));
    }
    if interference.head {
        print_warning(
            "left HEAD unchanged during export recovery: it changed in Git; finish the Git-side work, then run 'ord git sync'",
        );
    }
    let planned_refs = sync_ref_map(planned);
    let mut reader = CatFile::start(git)?;
    let mut updates = Vec::new();
    let mut barrier_refs: BTreeSet<Vec<u8>> = BTreeSet::new();
    if let Some(before_refs) = &marker.before_refs {
        for (name, before) in before_refs {
            let target = planned_refs.get(name).cloned();
            let now = current.refs.get(name).cloned();
            if now == target {
                if *before != target {
                    barrier_refs.insert(name.clone());
                }
                continue;
            }
            if now == *before {
                if let Some(target_id) = &target {
                    if !commit_exists(&mut reader, target_id)? {
                        print_warning(&format!(
                            "left {} unchanged during export recovery: target commit {} is missing from Git; run 'ord git sync'",
                            escape(name),
                            hex::encode(target_id.bytes())
                        ));
                        continue;
                    }
                }
                updates.push(RefUpdate {
                    name: name.clone(),
                    old: now,
                    new: target,
                });
            }
        }
        for (name, target_id) in &planned_refs {
            if !before_refs.contains_key(name) && current.refs.get(name) == Some(target_id) {
                barrier_refs.insert(name.clone());
            }
        }
    } else {
        // Legacy markers carry no observed refs. Keep them readable and use
        // the previous Sync_Point exactly as recovery did before the keys existed.
        let previous_refs = previous.map(sync_ref_map).unwrap_or_default();
        let mut names = BTreeSet::new();
        names.extend(previous_refs.keys().cloned());
        names.extend(planned_refs.keys().cloned());
        let no_previous = previous.is_none();
        for name in names {
            let before = previous_refs.get(&name).cloned();
            let target = planned_refs.get(&name).cloned();
            let now = current.refs.get(&name).cloned();
            if now == target {
                if before != target || (no_previous && target.is_some()) {
                    barrier_refs.insert(name);
                }
                continue;
            }
            if no_previous || now == before || now == target {
                if let Some(target_id) = &target {
                    if !commit_exists(&mut reader, target_id)? {
                        print_warning(&format!(
                            "left {} unchanged during export recovery: target commit {} is missing from Git; run 'ord git sync'",
                            escape(&name),
                            hex::encode(target_id.bytes())
                        ));
                        continue;
                    }
                }
                updates.push(RefUpdate {
                    name,
                    old: now,
                    new: target,
                });
            }
        }
    }

    // An attached HEAD moves only onto a ref that holds its planned commit,
    // never onto one Git moved while the export was interrupted. A detached
    // HEAD moves only to a commit present in Git.
    let head_ref_ready = match &planned.head {
        HeadState::Attached(name) => {
            updates.iter().any(|update| update.name == *name)
                || current.refs.get(name) == planned_refs.get(name)
        }
        HeadState::Detached(id) => commit_exists(&mut reader, id)?,
        HeadState::Unborn(_) => true,
    };
    drop(reader);
    let mut head_update = None;
    let mut barrier_head = false;
    if current.head != planned.head {
        let can_replay = head_ref_ready
            && marker.before_head.as_ref().map_or_else(
                || previous.is_none() || previous.is_some_and(|sync| current.head == sync.head),
                |before_head| current.head == *before_head,
            );
        if can_replay {
            head_update = Some(HeadUpdate {
                new: planned.head.clone(),
                old: current.head.clone(),
            });
        }
    } else {
        let head_was_planned = marker.before_head.as_ref().map_or_else(
            || previous.is_none() || previous.is_some_and(|sync| sync.head != planned.head),
            |before_head| *before_head != planned.head,
        );
        if head_was_planned {
            barrier_head = true;
        }
    }
    refs::flush_barriers(cfg, git, &barrier_refs, barrier_head)?;
    apply_refs_and_head(cfg, git, &updates, head_update).map_err(|error| error.into_cli())?;
    Ok(interference)
}

fn operation_recorded_sync(idx: &OpIndex, marker: &Marker) -> Option<ObjectId> {
    if let Some(cursor) = marker.operation_cursor {
        return idx
            .ops()
            .iter()
            .skip(cursor)
            .filter(|op| op.op_type == op_type::GIT_EXPORT)
            .find_map(|op| export_operation_sync(idx, op.position));
    }
    if marker.before_refs.is_some() {
        return None;
    }
    match (idx.git_syncs().last(), &marker.from) {
        (None, _) => None,
        (Some(latest), None) => Some(latest.clone()),
        (Some(latest), Some(from)) if latest != from => Some(latest.clone()),
        _ => None,
    }
}

/// The sync record of the marker's export Operation when it is in the log, so
/// its refs and `HEAD` are done. Markers without `exported` fall back to the
/// log check.
fn export_recorded_sync(idx: &OpIndex, marker: &Marker) -> Option<ObjectId> {
    marker
        .exported
        .clone()
        .or_else(|| operation_recorded_sync(idx, marker))
}

struct RecoveryBaseline {
    sync: Option<GitSyncRecord>,
    reconciled: bool,
}

/// The baseline for interference not yet reconciled with the View. While only
/// the index is pending, every sync after `exported` is a recovery import;
/// using its published state keeps later Git edits from being compared with
/// the export's original pre-transaction state again.
fn recovery_interference_baseline(
    repo: &Repo,
    idx: &OpIndex,
    marker: &Marker,
    previous: Option<&GitSyncRecord>,
) -> Result<RecoveryBaseline, CliError> {
    if let Some(exported) = &marker.exported {
        if let Some(latest) = idx.git_syncs().last() {
            if latest != exported {
                return load(repo, latest).map(|sync| RecoveryBaseline {
                    sync: Some(sync),
                    reconciled: true,
                });
            }
        }
    }
    Ok(RecoveryBaseline {
        sync: previous.cloned(),
        reconciled: false,
    })
}

/// Imports Git-side changes after export recovery and before the Snapshot.
/// Task 6.2 grows this seam into the bounded import-and-replan loop used when
/// a Git ref transaction reports that the observed state moved.
pub(crate) fn import_before_snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
) -> Result<(), CliError> {
    super::import::import(repo, idx, signer)
}

/// Resumes an interrupted export or pending Git index update before import.
pub fn resume_export(repo: &Repo, idx: &mut OpIndex, signer: &Signer) -> Result<(), CliError> {
    if !marker_exists(repo) {
        return Ok(());
    }
    let git = match Git::find(repo.root()) {
        Ok(git) => git,
        Err(unavailable) => {
            print_git_unavailable(unavailable.0);
            return Ok(());
        }
    };
    let cfg = match config::read(&git, repo) {
        Ok(cfg) => cfg,
        Err(CliError::GitOwnershipRefused(message)) => {
            print_git_ownership_refused(&message);
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let mut marker = parse_marker(repo, cfg.object_format)?;
    let planned: GitSyncRecord = load(repo, &marker.sync)?;
    let previous = marker
        .from
        .as_ref()
        .map(|id| load::<GitSyncRecord>(repo, id))
        .transpose()?;
    // Replaying the mapping validates that every commit record the marker's
    // operation will name is still decodable before refs are touched.
    let _mapping = super::mapping::load(repo, idx)?;
    let recorded_sync = export_recorded_sync(idx, &marker);
    let recorded = recorded_sync.is_some();
    if marker.exported.is_none() {
        if let Some(sync) = recorded_sync {
            marker.exported = Some(sync);
            write_marker(repo, &marker)?;
        }
    }
    let interference_previous =
        recovery_interference_baseline(repo, idx, &marker, previous.as_ref())?;
    let interference = if !recorded {
        if let Some(operation) = index::in_progress(git.git_dir())? {
            print_warning(&format!(
                "left the interrupted Git export unfinished while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
            ));
            return Ok(());
        }
        for warning in super::export::rehydrate_commits(repo, &git, &cfg, &planned.commits)? {
            print_warning(&warning);
        }
        let current = refs::read_state(git.git_dir(), &cfg, &git)?;
        finish_interrupted_refs(&cfg, &git, &current, previous.as_ref(), &marker, &planned)?
    } else {
        let current = refs::read_state(git.git_dir(), &cfg, &git)?;
        detect_interference(
            &current,
            interference_previous.sync.as_ref(),
            &marker,
            &planned,
        )
    };

    let old_commit = if let Some(commit) = &marker.before_head_commit {
        commit.clone()
    } else {
        previous
            .as_ref()
            .and_then(|sync| head_commit(&sync.head, &sync_ref_map(sync)))
    };
    let pending = perform_index_update(
        repo,
        idx,
        signer,
        &git,
        &cfg,
        old_commit.as_ref(),
        &_mapping,
        &planned,
        &mut marker,
    )?;

    if !recorded {
        let actual_state = refs::read_state(git.git_dir(), &cfg, &git)?;
        marker.exported = Some(record_export_operation(
            repo,
            idx,
            signer,
            cfg.object_format,
            copy_state(&actual_state),
            &planned.commits,
            marker.operation_cursor,
        )?);
    }
    if interference.any() {
        idx.note_git_recovery_interference();
        let current = refs::read_state(git.git_dir(), &cfg, &git)?;
        let source = if interference_previous.reconciled {
            interference_previous.sync.as_ref().map(state_from_sync)
        } else {
            marker_observed_state(&marker)
                .or_else(|| interference_previous.sync.as_ref().map(state_from_sync))
        };
        import_interference_if_needed(
            repo,
            idx,
            signer,
            &cfg,
            source.as_ref(),
            &current,
            &interference,
        )?;
    }
    if pending {
        write_marker(repo, &marker)?;
    } else {
        remove_marker(repo)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::{Arc, Mutex};

    use pqvcs_kernel::git::ObjectFormat;
    use pqvcs_kernel::history::ChangeId;

    use super::*;
    use crate::git::binary::test_support::{fake_git, isolate_git_env, real_git, EnvGuard};
    use crate::git::mapping;
    use crate::ops::test_support::{fixture, init, undo, view, Fixture};

    struct IndexRetryWaitGuard;

    impl IndexRetryWaitGuard {
        fn new(hook: impl FnMut(u64) + 'static) -> Self {
            INDEX_RETRY_WAIT_HOOK.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(hook));
            });
            Self
        }
    }

    impl Drop for IndexRetryWaitGuard {
        fn drop(&mut self) {
            INDEX_RETRY_WAIT_HOOK.with(|slot| {
                *slot.borrow_mut() = None;
            });
        }
    }

    #[test]
    fn index_retry_delay_override_parses_valid_values_and_falls_back() {
        assert_eq!(index_retry_delay_ms(200, None), 200);
        assert_eq!(index_retry_delay_ms(200, Some("0")), 0);
        assert_eq!(index_retry_delay_ms(200, Some("15")), 15);
        assert_eq!(index_retry_delay_ms(200, Some("")), 200);
        assert_eq!(index_retry_delay_ms(200, Some("not-a-number")), 200);
    }

    struct Scratch {
        fixture: Fixture,
        _env: EnvGuard,
    }

    impl Scratch {
        fn new() -> Self {
            let mut env = EnvGuard::new();
            let mut fixture = fixture();
            let home = fixture.repo.dir().join("test-home");
            fs::create_dir(&home).unwrap();
            isolate_git_env(&mut env, &home);
            env.remove("ORD_GIT");
            init(&mut fixture);
            let root = fixture.repo.root();
            let out = real_git(root, &["init", "--template=", "-qb", "main"]);
            assert!(out.status.success(), "git init: {out:?}");
            Git::find(root).unwrap();
            crate::git::colocate::colocate(&fixture.repo).unwrap();
            let scratch = Self { fixture, _env: env };
            scratch.git(&["config", "user.name", "Sync Test"]);
            scratch.git(&["config", "user.email", "sync@ord.invalid"]);
            scratch.git(&["config", "core.autocrlf", "false"]);
            scratch
        }

        fn git(&self, args: &[&str]) -> Vec<u8> {
            let out = real_git(self.fixture.repo.root(), args);
            assert!(out.status.success(), "git {args:?}: {out:?}");
            out.stdout
        }

        fn save_empty(&mut self, tag: u8) {
            self.save_tree(tag, &Tree::empty());
        }

        fn save_tree(&mut self, tag: u8, tree: &Tree) -> ObjectId {
            let tree = store(&self.fixture.repo, tree).unwrap();
            let tip = store(
                &self.fixture.repo,
                &Change {
                    id: ChangeId([tag; 16]),
                    parents: vec![],
                    predecessors: vec![],
                    tree: tree.clone(),
                    description: format!("tip {tag}\n").into_bytes(),
                    time: 1_700_000_000_000,
                },
            )
            .unwrap();
            let wc = store(
                &self.fixture.repo,
                &Change {
                    id: ChangeId([tag.wrapping_add(100); 16]),
                    parents: vec![tip.clone()],
                    predecessors: vec![],
                    tree,
                    description: b"working copy\n".to_vec(),
                    time: 1_700_000_000_000,
                },
            )
            .unwrap();
            let view = view(&wc, Some(&tip));
            record(
                &self.fixture.repo,
                &mut self.fixture.idx,
                &self.fixture.device,
                op_type::SAVE,
                &view,
                &[tip, wc],
                None,
            )
            .unwrap()
        }

        fn save_file(&mut self, tag: u8, name: &[u8], data: &[u8]) -> ObjectId {
            let repo = &self.fixture.repo;
            let blob = store_file(
                repo.store(),
                repo.config().hash,
                data,
                &ChunkerParams::default(),
            )
            .unwrap();
            let tree = Tree::new(vec![TreeEntry {
                name: name.to_vec(),
                kind: EntryKind::File,
                target: blob,
            }])
            .unwrap();
            self.save_tree(tag, &tree)
        }

        fn resume(&mut self) -> Result<(), CliError> {
            resume_export(
                &self.fixture.repo,
                &mut self.fixture.idx,
                &self.fixture.device,
            )
        }

        fn git_dir(&self) -> PathBuf {
            self.fixture.repo.root().join(".git")
        }

        fn main(&self) -> Option<String> {
            let out = real_git(
                self.fixture.repo.root(),
                &["rev-parse", "--verify", "-q", "refs/heads/main"],
            );
            out.status
                .success()
                .then(|| String::from_utf8(out.stdout).unwrap().trim().to_owned())
        }

        fn export(&mut self) -> Result<(), CliError> {
            let mapping = mapping::load(&self.fixture.repo, &self.fixture.idx).unwrap();
            export(
                &self.fixture.repo,
                &mut self.fixture.idx,
                &self.fixture.device,
                &mapping,
            )
        }

        fn export_operations(&self) -> usize {
            self.fixture
                .idx
                .ops()
                .iter()
                .filter(|op| op.op_type == op_type::GIT_EXPORT)
                .count()
        }
    }

    #[test]
    fn first_export_writes_refs_head_index_operation_and_removes_marker() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();

        let head = scratch.git(&["symbolic-ref", "HEAD"]);
        assert_eq!(head, b"refs/heads/main\n");
        let main = scratch.git(&["rev-parse", "--verify", "refs/heads/main"]);
        assert_eq!(main.len(), 41, "sha-1 hex plus newline: {main:?}");
        assert_eq!(scratch.git(&["ls-files"]), b"");
        assert_eq!(scratch.export_operations(), 1);
        assert!(!marker_path(&scratch.fixture.repo).exists());
        let last = scratch.fixture.idx.ops().last().unwrap();
        assert_eq!(last.op_type, op_type::GIT_EXPORT);
        assert!(
            last.created.is_empty(),
            "an export normally creates no ord revisions"
        );
    }

    #[test]
    fn repeated_export_with_no_changes_records_nothing() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        let operations = scratch.fixture.idx.ops().len();
        scratch.export().unwrap();
        assert_eq!(scratch.fixture.idx.ops().len(), operations);
        assert_eq!(scratch.export_operations(), 1);
    }

    #[test]
    fn ownership_refusal_turns_export_off_without_error_or_refs() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        let fake = fake_git(
            scratch.fixture.repo.dir(),
            "ownership-refusing-git",
            "#!/bin/sh\nfor arg in \"$@\"; do\n    if [ \"$arg\" = version ]; then\n        echo 'git version 2.40.0'\n        exit 0\n    fi\n    if [ \"$arg\" = rev-parse ]; then\n        echo 'fatal: detected dubious ownership' >&2\n        exit 128\n    fi\ndone\nexit 0\n",
            "@echo off\r\n:scan\r\nif \"%~1\"==\"\" exit /b 0\r\nif \"%~1\"==\"version\" (\r\n  echo git version 2.40.0\r\n  exit /b 0\r\n)\r\nif \"%~1\"==\"rev-parse\" (\r\n  >&2 echo fatal: detected dubious ownership\r\n  exit /b 128\r\n)\r\nshift\r\ngoto scan\r\n",
        );
        let mut env = EnvGuard::new();
        env.set("ORD_GIT", &fake);
        let operations = scratch.fixture.idx.ops().len();

        scratch.export().unwrap();

        assert_eq!(scratch.fixture.idx.ops().len(), operations);
        assert_eq!(scratch.main(), None);
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn crash_after_operation_is_resumed_without_a_duplicate_export() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        fault::set(|point| matches!(point, fault::Point::OperationRecorded));
        assert!(scratch.export().is_err());
        fault::clear();
        assert!(marker_path(&scratch.fixture.repo).exists());
        assert_eq!(scratch.export_operations(), 1);

        resume_export(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
        )
        .unwrap();
        assert_eq!(scratch.export_operations(), 1);
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn marker_round_trips_and_rejects_unknown_keys() {
        let scratch = Scratch::new();
        let sync = ObjectId::of(
            scratch.fixture.repo.config().hash,
            &GitSyncRecord::new(
                ObjectFormat::Sha1,
                HeadState::Unborn(b"refs/heads/main".to_vec()),
                vec![],
                vec![],
                vec![],
            )
            .unwrap(),
        )
        .unwrap();
        let marker = Marker {
            sync: sync.clone(),
            from: None,
            before_head: Some(HeadState::Detached(
                GitId::new(ObjectFormat::Sha1, &[8; 20]).unwrap(),
            )),
            before_head_commit: Some(Some(GitId::new(ObjectFormat::Sha1, &[8; 20]).unwrap())),
            before_refs: Some(BTreeMap::from([
                (b"refs/heads/main".to_vec(), None),
                (
                    b"refs/heads/topic".to_vec(),
                    Some(GitId::new(ObjectFormat::Sha1, &[9; 20]).unwrap()),
                ),
            ])),
            index: Some(PendingIndex {
                stage: PendingStage::Reset,
                target: Some(ResetTarget::Commit(
                    GitId::new(ObjectFormat::Sha1, &[7; 20]).unwrap(),
                )),
                sparse: vec![b"dir/file".to_vec()],
                staged: Some(GitId::new(ObjectFormat::Sha1, &[8; 20]).unwrap()),
            }),
            rescue: Some(MarkerRescue {
                revision: sync.clone(),
                staged_tree: Some(GitId::new(ObjectFormat::Sha1, &[6; 20]).unwrap()),
            }),
            exported: Some(sync),
            operation_cursor: Some(17),
        };
        write_marker(&scratch.fixture.repo, &marker).unwrap();
        let read = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        assert_eq!(read.sync, marker.sync);
        assert_eq!(read.from, None);
        assert_eq!(read.before_head, marker.before_head);
        assert_eq!(read.before_refs, marker.before_refs);
        assert_eq!(read.index, marker.index);
        assert_eq!(read.rescue, marker.rescue);
        assert_eq!(read.exported, marker.exported);
        assert_eq!(read.operation_cursor, Some(17));

        let empty = Marker {
            index: Some(PendingIndex {
                stage: PendingStage::Reset,
                target: Some(ResetTarget::Empty),
                sparse: vec![],
                staged: None,
            }),
            exported: None,
            ..marker.clone()
        };
        write_marker(&scratch.fixture.repo, &empty).unwrap();
        let read = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        assert_eq!(read.index, empty.index);
        assert_eq!(read.exported, None);

        let path = marker_path(&scratch.fixture.repo);
        let text = fs::read_to_string(&path).unwrap();
        let legacy: String = text
            .lines()
            .filter(|line| {
                !line.starts_with("before-head = ")
                    && !line.starts_with("before-ref = ")
                    && !line.starts_with("rescue-tree = ")
            })
            .map(|line| format!("{line}\n"))
            .collect();
        fs::write(&path, legacy).unwrap();
        let read = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        assert_eq!(read.before_head, None, "legacy markers still parse");
        assert_eq!(read.before_refs, None);
        assert_eq!(
            read.rescue
                .as_ref()
                .and_then(|rescue| rescue.staged_tree.as_ref()),
            None
        );
        fs::write(&path, &text).unwrap();

        let path = marker_path(&scratch.fixture.repo);
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(b"surprise = no\n");
        fs::write(&path, bytes).unwrap();
        assert!(parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).is_err());
    }
    fn remove_marker_line(text: &str, prefix: &str) -> String {
        text.lines()
            .filter(|line| !line.starts_with(prefix))
            .map(|line| format!("{line}\n"))
            .collect()
    }

    fn assert_marker_rejected(repo: &Repo, bytes: &[u8], error: &str) {
        fs::write(marker_path(repo), bytes).unwrap();
        assert!(
            matches!(
                parse_marker(repo, ObjectFormat::Sha1),
                Err(CliError::GitData(message)) if message == error
            ),
            "marker did not reject with {error}"
        );
    }

    #[test]
    fn ref_only_interference_keeps_the_exported_head_in_the_baseline() {
        let before = GitId::new(ObjectFormat::Sha1, &[1; 20]).unwrap();
        let exported = GitId::new(ObjectFormat::Sha1, &[2; 20]).unwrap();
        let topic_before = GitId::new(ObjectFormat::Sha1, &[3; 20]).unwrap();
        let topic_now = GitId::new(ObjectFormat::Sha1, &[4; 20]).unwrap();
        let topic = b"refs/heads/topic".to_vec();
        let source = GitState {
            head: HeadState::Detached(before),
            refs: BTreeMap::from([(topic.clone(), topic_before.clone())]),
        };
        let actual = GitState {
            head: HeadState::Detached(exported),
            refs: BTreeMap::from([(topic.clone(), topic_now)]),
        };
        let interference = Interference {
            refs: BTreeSet::from([topic.clone()]),
            head: false,
        };

        let logical = logical_sync_state(Some(&source), &actual, &interference);

        assert_eq!(logical.head, actual.head);
        assert_eq!(logical.refs.get(&topic), Some(&topic_before));
    }

    #[test]
    fn head_interference_rolls_back_an_attached_head_with_its_ref() {
        let before = GitId::new(ObjectFormat::Sha1, &[1; 20]).unwrap();
        let exported = GitId::new(ObjectFormat::Sha1, &[2; 20]).unwrap();
        let main = b"refs/heads/main".to_vec();
        let source = GitState {
            head: HeadState::Attached(main.clone()),
            refs: BTreeMap::from([(main.clone(), before.clone())]),
        };
        let actual = GitState {
            head: HeadState::Detached(before.clone()),
            refs: BTreeMap::from([(main.clone(), exported)]),
        };
        let interference = Interference {
            refs: BTreeSet::new(),
            head: true,
        };

        let logical = logical_sync_state(Some(&source), &actual, &interference);

        assert_eq!(logical.head, HeadState::Attached(main.clone()));
        assert_eq!(logical.refs.get(&main), Some(&before));
    }

    #[test]
    fn marker_parser_rejects_structurally_inconsistent_files() {
        let scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let object = ObjectId::of_encoded(repo.config().hash, b"marker object");
        let git_id = GitId::new(ObjectFormat::Sha1, &[7; 20]).unwrap();
        let marker = Marker {
            sync: object.clone(),
            from: Some(object.clone()),
            before_head: Some(HeadState::Attached(b"refs/heads/main".to_vec())),
            before_head_commit: Some(Some(git_id.clone())),
            before_refs: Some(BTreeMap::from([(
                b"refs/heads/main".to_vec(),
                Some(git_id.clone()),
            )])),
            index: Some(PendingIndex {
                stage: PendingStage::Reset,
                target: Some(ResetTarget::Commit(git_id.clone())),
                sparse: vec![b"dir/file".to_vec()],
                staged: Some(git_id.clone()),
            }),
            rescue: Some(MarkerRescue {
                revision: object,
                staged_tree: Some(git_id),
            }),
            exported: None,
            operation_cursor: None,
        };
        write_marker(repo, &marker).unwrap();
        let path = marker_path(repo);
        let valid = fs::read_to_string(&path).unwrap();

        assert_marker_rejected(repo, b"\xff", "export marker is not UTF-8");
        assert_marker_rejected(
            repo,
            format!("{valid}broken\n").as_bytes(),
            "malformed export marker line",
        );

        let duplicate_ref = format!(
            "{valid}before-ref = {} {}\n",
            hex::encode(b"refs/heads/main"),
            hex::encode([7; 20])
        );
        assert_marker_rejected(repo, duplicate_ref.as_bytes(), "repeated export marker ref");

        let without_before_head = remove_marker_line(&valid, "before-head = ");
        assert_marker_rejected(
            repo,
            without_before_head.as_bytes(),
            "export marker has before-ref without before-head",
        );

        let without_rescue = remove_marker_line(&valid, "rescue = ");
        assert_marker_rejected(
            repo,
            without_rescue.as_bytes(),
            "export marker has rescue-tree without rescue",
        );

        let without_index_pending = remove_marker_line(&valid, "index = pending");
        assert_marker_rejected(
            repo,
            without_index_pending.as_bytes(),
            "export marker has index state without pending",
        );

        let without_stage = remove_marker_line(&valid, "index-stage = ");
        assert_marker_rejected(repo, without_stage.as_bytes(), "pending index has no stage");

        let without_head = remove_marker_line(&valid, "index-head = ");
        assert_marker_rejected(
            repo,
            without_head.as_bytes(),
            "pending index reset has no head",
        );
        let capture_without_head =
            without_head.replace("index-stage = reset", "index-stage = capture");
        assert_marker_rejected(
            repo,
            capture_without_head.as_bytes(),
            "pending index reset has no head",
        );

        let without_sync = remove_marker_line(&valid, "sync = ");
        assert_marker_rejected(
            repo,
            without_sync.as_bytes(),
            "export marker has no sync record",
        );
        let without_from = remove_marker_line(&valid, "from = ");
        assert_marker_rejected(
            repo,
            without_from.as_bytes(),
            "export marker has no from record",
        );

        let wrong_length = valid.replacen(&hex::encode([7; 20]), "0123", 1);
        assert_marker_rejected(repo, wrong_length.as_bytes(), "export marker Git ID length");

        let empty_ref = valid.replacen(
            &format!("before-ref = {} ", hex::encode(b"refs/heads/main")),
            "before-ref =  ",
            1,
        );
        assert_marker_rejected(
            repo,
            empty_ref.as_bytes(),
            "malformed export marker ref name",
        );
    }

    fn rescue_operations(scratch: &Scratch) -> Vec<ObjectId> {
        scratch
            .fixture
            .idx
            .ops()
            .iter()
            .filter(|op| op.op_type == op_type::RESCUE)
            .flat_map(|op| op.created.clone())
            .collect()
    }

    fn commit_on_ref_in(root: &Path, git_ref: &str, message: &str) -> String {
        let parent_out = real_git(root, &["rev-parse", "--verify", git_ref]);
        assert!(
            parent_out.status.success(),
            "parent rev-parse: {parent_out:?}"
        );
        let parent = String::from_utf8(parent_out.stdout)
            .unwrap()
            .trim()
            .to_owned();
        let tree_spec = format!("{parent}^{{tree}}");
        let tree_out = real_git(root, &["rev-parse", "--verify", &tree_spec]);
        assert!(tree_out.status.success(), "tree rev-parse: {tree_out:?}");
        let tree = String::from_utf8(tree_out.stdout)
            .unwrap()
            .trim()
            .to_owned();
        let commit_out = real_git(root, &["commit-tree", &tree, "-p", &parent, "-m", message]);
        assert!(commit_out.status.success(), "commit-tree: {commit_out:?}");
        let commit = String::from_utf8(commit_out.stdout)
            .unwrap()
            .trim()
            .to_owned();
        let update = real_git(root, &["update-ref", git_ref, &commit]);
        assert!(update.status.success(), "update-ref: {update:?}");
        commit
    }

    fn commit_on_ref(scratch: &Scratch, git_ref: &str, message: &str) -> String {
        commit_on_ref_in(scratch.fixture.repo.root(), git_ref, message)
    }

    fn detach_head_in(root: &Path) -> String {
        let head_out = real_git(root, &["rev-parse", "--verify", "HEAD"]);
        assert!(head_out.status.success(), "HEAD rev-parse: {head_out:?}");
        let head = String::from_utf8(head_out.stdout)
            .unwrap()
            .trim()
            .to_owned();
        let update = real_git(root, &["update-ref", "--no-deref", "HEAD", &head]);
        assert!(update.status.success(), "detach HEAD: {update:?}");
        head
    }

    fn detach_head_on_unbranched_commit_in(root: &Path, message: &str) -> String {
        let parent_out = real_git(root, &["rev-parse", "--verify", "HEAD"]);
        assert!(
            parent_out.status.success(),
            "parent rev-parse: {parent_out:?}"
        );
        let parent = String::from_utf8(parent_out.stdout)
            .unwrap()
            .trim()
            .to_owned();
        let tree_spec = format!("{parent}^{{tree}}");
        let tree_out = real_git(root, &["rev-parse", "--verify", &tree_spec]);
        assert!(tree_out.status.success(), "tree rev-parse: {tree_out:?}");
        let tree = String::from_utf8(tree_out.stdout)
            .unwrap()
            .trim()
            .to_owned();
        let commit_out = real_git(root, &["commit-tree", &tree, "-p", &parent, "-m", message]);
        assert!(commit_out.status.success(), "commit-tree: {commit_out:?}");
        let commit = String::from_utf8(commit_out.stdout)
            .unwrap()
            .trim()
            .to_owned();
        let update = real_git(root, &["update-ref", "--no-deref", "HEAD", &commit]);
        assert!(update.status.success(), "detach HEAD: {update:?}");
        commit
    }

    fn import_and_undo(scratch: &mut Scratch) {
        crate::git::import::import(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
        )
        .unwrap();
        let import_op = scratch
            .fixture
            .idx
            .ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::GIT_IMPORT)
            .unwrap()
            .op_id
            .clone();
        undo(&mut scratch.fixture, &import_op);
    }

    fn install_race_commits(scratch: &Scratch, limit: usize) -> Arc<Mutex<Vec<String>>> {
        let root = scratch.fixture.repo.root().to_path_buf();
        let commits = Arc::new(Mutex::new(Vec::new()));
        let seen = commits.clone();
        fault::set(move |point| {
            if *point != fault::Point::BeforeRefsTransaction {
                return false;
            }
            let n = seen.lock().unwrap().len().saturating_add(1);
            if n > limit {
                return false;
            }
            let message = format!("race {n}");
            let out = real_git(&root, &["commit", "--allow-empty", "-qm", &message]);
            assert!(out.status.success(), "race commit: {out:?}");
            let id = real_git(&root, &["rev-parse", "HEAD"]);
            assert!(id.status.success(), "race rev-parse: {id:?}");
            seen.lock()
                .unwrap()
                .push(String::from_utf8(id.stdout).unwrap().trim().to_owned());
            false
        });
        commits
    }

    #[test]
    fn a_ref_moved_before_the_transaction_is_imported_and_the_retry_succeeds() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);
        let raced = install_race_commits(&scratch, 1);

        scratch.export().unwrap();
        fault::clear();

        let raced = raced.lock().unwrap().clone();
        assert_eq!(raced.len(), 1);
        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/sor/parked/main/1"]))
                .unwrap()
                .trim(),
            raced[0]
        );
        assert_ne!(scratch.main().as_deref(), Some(raced[0].as_str()));
        assert_eq!(scratch.export_operations(), 2);
    }

    #[test]
    fn successful_ref_transaction_with_detached_head_interference_parks_and_restores() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);
        let before_view: View = load(
            &scratch.fixture.repo,
            scratch.fixture.idx.current_view().unwrap(),
        )
        .unwrap();
        let before_working_copy = before_view.working_copy.clone();

        let root = scratch.fixture.repo.root().to_path_buf();
        let detached = Arc::new(Mutex::new(String::new()));
        let seen = detached.clone();
        fault::set(move |point| {
            if *point == fault::Point::BeforeRefsTransaction && seen.lock().unwrap().is_empty() {
                let commit = detach_head_on_unbranched_commit_in(
                    &root,
                    "detached HEAD during successful ref transaction",
                );
                *seen.lock().unwrap() = commit;
            }
            false
        });
        scratch.export().unwrap();
        fault::clear();
        let detached = detached.lock().unwrap().clone();
        assert!(!detached.is_empty(), "the HEAD race was injected");

        let after_view: View = load(
            &scratch.fixture.repo,
            scratch.fixture.idx.current_view().unwrap(),
        )
        .unwrap();
        assert_eq!(
            after_view.working_copy, before_working_copy,
            "the Repository's Working_Copy_Change must win the HEAD drift"
        );
        assert!(
            after_view.branch(b"parked:HEAD:1").is_some(),
            "the injected detached HEAD commit must be parked"
        );

        scratch.export().unwrap();
        assert_eq!(scratch.git(&["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/sor/parked/HEAD/1"]))
                .unwrap()
                .trim(),
            detached
        );
    }

    #[test]
    fn successful_ref_transaction_detaching_at_an_abandoned_tip_parks_it() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);
        scratch.export().unwrap();
        let save_two = scratch
            .fixture
            .idx
            .ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::SAVE)
            .unwrap()
            .op_id
            .clone();
        undo(&mut scratch.fixture, &save_two);

        let root = scratch.fixture.repo.root().to_path_buf();
        let detached = Arc::new(Mutex::new(String::new()));
        let seen = detached.clone();
        fault::set(move |point| {
            if *point == fault::Point::BeforeRefsTransaction && seen.lock().unwrap().is_empty() {
                *seen.lock().unwrap() = detach_head_in(&root);
            }
            false
        });
        scratch.export().unwrap();
        fault::clear();
        let detached = detached.lock().unwrap().clone();
        assert!(!detached.is_empty(), "the HEAD race was injected");

        let view: View = load(
            &scratch.fixture.repo,
            scratch.fixture.idx.current_view().unwrap(),
        )
        .unwrap();
        assert!(
            view.branch(b"parked:HEAD:1").is_some(),
            "detaching onto the abandoned tip must preserve it as a parked HEAD commit"
        );

        scratch.export().unwrap();
        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/sor/parked/HEAD/1"]))
                .unwrap()
                .trim(),
            detached
        );
    }

    #[test]
    fn a_git_move_before_planning_is_reimported_not_overwritten() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);
        let raced = commit_on_ref(&scratch, "refs/heads/main", "git moved before planning");

        scratch.export().unwrap();

        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/sor/parked/main/1"]))
                .unwrap()
                .trim(),
            raced
        );
        assert_ne!(scratch.main().as_deref(), Some(raced.as_str()));
    }

    #[test]
    fn a_branch_deletion_survives_export_retry() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.git(&["branch", "topic"]);
        crate::git::import::import(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
        )
        .unwrap();
        let import_op = scratch
            .fixture
            .idx
            .ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::GIT_IMPORT)
            .unwrap()
            .op_id
            .clone();
        undo(&mut scratch.fixture, &import_op);

        let root = scratch.fixture.repo.root().to_path_buf();
        let moved = Arc::new(Mutex::new(String::new()));
        let seen = moved.clone();
        fault::set(move |point| {
            if *point == fault::Point::BeforeRefsTransaction && seen.lock().unwrap().is_empty() {
                let commit =
                    commit_on_ref_in(&root, "refs/heads/topic", "topic moved during deletion");
                *seen.lock().unwrap() = commit;
            }
            false
        });
        scratch.export().unwrap();
        fault::clear();
        let raced = moved.lock().unwrap().clone();
        assert!(!raced.is_empty(), "the transaction race was injected");

        let topic = real_git(
            scratch.fixture.repo.root(),
            &["rev-parse", "--verify", "-q", "refs/heads/topic"],
        );
        assert!(
            !topic.status.success(),
            "the retried export must still delete refs/heads/topic: {topic:?}"
        );
        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/sor/parked/topic/1"]))
                .unwrap()
                .trim(),
            raced
        );
    }

    #[test]
    fn carried_branch_deletion_is_deferred_during_cherry_pick() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.git(&["branch", "topic"]);
        crate::git::import::import(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
        )
        .unwrap();
        let import_op = scratch
            .fixture
            .idx
            .ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::GIT_IMPORT)
            .unwrap()
            .op_id
            .clone();
        undo(&mut scratch.fixture, &import_op);
        scratch.git(&["checkout", "-q", "topic"]);

        let root = scratch.fixture.repo.root().to_path_buf();
        let moved = Arc::new(Mutex::new(String::new()));
        let seen = moved.clone();
        fault::set(move |point| {
            if *point == fault::Point::BeforeRefsTransaction && seen.lock().unwrap().is_empty() {
                let commit = commit_on_ref_in(&root, "refs/heads/topic", "first cherry-pick");
                fs::write(
                    root.join(".git").join("CHERRY_PICK_HEAD"),
                    format!("{commit}\n"),
                )
                .unwrap();
                *seen.lock().unwrap() = commit;
            }
            false
        });
        scratch.export().unwrap();
        fault::clear();
        let raced = moved.lock().unwrap().clone();
        assert!(!raced.is_empty(), "the cherry-pick race was injected");

        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
                .unwrap()
                .trim(),
            raced,
            "the carried deletion must be deferred while the cherry-pick is in progress"
        );
        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/sor/parked/topic/1"]))
                .unwrap()
                .trim(),
            raced
        );
    }

    #[test]
    fn a_no_write_retry_publishes_an_adopted_branch() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();

        scratch.git(&["branch", "topic"]);
        scratch.export().unwrap();
        scratch.git(&["update-ref", "-d", "refs/heads/topic"]);
        crate::git::import::import(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
        )
        .unwrap();
        scratch.export().unwrap();

        let topic = real_git(
            scratch.fixture.repo.root(),
            &["rev-parse", "--verify", "-q", "refs/heads/topic"],
        );
        assert!(
            !topic.status.success(),
            "a branch adopted by a no-write retry must stay deleted after its later Git deletion: {topic:?}"
        );
    }

    #[test]
    fn repeated_recovery_uses_the_latest_interference_baseline() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);
        let lock = scratch.git_dir().join("index.lock");
        fs::write(&lock, b"").unwrap();
        scratch.export().unwrap();
        scratch.git(&["branch", "topic"]);
        let first = commit_on_ref(&scratch, "refs/heads/topic", "topic first recovery edit");
        scratch.resume().unwrap();
        let second = commit_on_ref(&scratch, "refs/heads/topic", "topic second recovery edit");
        scratch.resume().unwrap();
        assert_ne!(first, second);

        fs::remove_file(&lock).unwrap();
        let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
        scratch.fixture.idx = idx;
        scratch.resume().unwrap();
        let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
        scratch.fixture.idx = idx;
        scratch.export().unwrap();

        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
                .unwrap()
                .trim(),
            second,
            "recovery must not roll the Git-only branch back to the first reconciled edit"
        );
    }

    #[test]
    fn failed_export_recovery_replays_and_preserves_branch_deletions() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.git(&["branch", "topic"]);
        scratch.git(&["branch", "obsolete"]);
        crate::git::import::import(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
        )
        .unwrap();
        let import_op = scratch
            .fixture
            .idx
            .ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::GIT_IMPORT)
            .unwrap()
            .op_id
            .clone();
        undo(&mut scratch.fixture, &import_op);

        let root = scratch.fixture.repo.root().to_path_buf();
        let moves = Arc::new(Mutex::new(0usize));
        let seen = moves.clone();
        fault::set(move |point| {
            if *point != fault::Point::BeforeRefsTransaction {
                return false;
            }
            let mut moves = seen.lock().unwrap();
            if *moves < 4 {
                let message = format!("topic busy {}", *moves);
                commit_on_ref_in(&root, "refs/heads/topic", &message);
                *moves = moves.saturating_add(1);
            }
            false
        });
        let error = scratch.export().unwrap_err();
        fault::clear();
        assert!(matches!(error, CliError::GitBusy), "{error:?}");
        assert_eq!(*moves.lock().unwrap(), 4);
        assert!(marker_path(&scratch.fixture.repo).exists());

        scratch.resume().unwrap();
        let obsolete = real_git(
            scratch.fixture.repo.root(),
            &["rev-parse", "--verify", "-q", "refs/heads/obsolete"],
        );
        assert!(
            !obsolete.status.success(),
            "recovery must replay the unmoved deletion after retry exhaustion: {obsolete:?}"
        );

        let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
        scratch.fixture.idx = idx;
        scratch.export().unwrap();
        for git_ref in ["refs/heads/obsolete", "refs/heads/topic"] {
            let present = real_git(
                scratch.fixture.repo.root(),
                &["rev-parse", "--verify", "-q", git_ref],
            );
            assert!(
                !present.status.success(),
                "pending deletion intent must survive retry exhaustion for {git_ref}: {present:?}"
            );
        }
        assert!(
            real_git(
                scratch.fixture.repo.root(),
                &["rev-parse", "--verify", "-q", "refs/sor/parked/topic/1"],
            )
            .status
            .success(),
            "the interfered topic commits remain preserved on their parked ref"
        );
    }

    #[test]
    fn recovery_after_operation_recorded_keeps_a_recreated_deleted_branch() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.git(&["branch", "topic"]);
        let original_tip = String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
            .unwrap()
            .trim()
            .to_owned();
        crate::git::import::import(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
        )
        .unwrap();
        let import_op = scratch
            .fixture
            .idx
            .ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::GIT_IMPORT)
            .unwrap()
            .op_id
            .clone();
        undo(&mut scratch.fixture, &import_op);

        fault::set(|point| matches!(point, fault::Point::OperationRecorded));
        assert!(scratch.export().is_err());
        fault::clear();
        let deleted = real_git(
            scratch.fixture.repo.root(),
            &["rev-parse", "--verify", "-q", "refs/heads/topic"],
        );
        assert!(
            !deleted.status.success(),
            "the interrupted export should already have deleted topic: {deleted:?}"
        );
        scratch.git(&["update-ref", "refs/heads/topic", &original_tip]);

        scratch.resume().unwrap();

        let topic = real_git(
            scratch.fixture.repo.root(),
            &["rev-parse", "--verify", "-q", "refs/heads/topic"],
        );
        assert!(
            topic.status.success(),
            "recovery must not delete a branch Git recreated after the export operation: {topic:?}"
        );
        assert_eq!(
            String::from_utf8(topic.stdout).unwrap().trim(),
            original_tip
        );
    }

    #[test]
    fn recovery_appends_a_repeated_ref_only_export_record() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        let topic_tip = String::from_utf8(scratch.git(&["rev-parse", "refs/heads/main"]))
            .unwrap()
            .trim()
            .to_owned();

        scratch.git(&["branch", "topic"]);
        import_and_undo(&mut scratch);
        scratch.export().unwrap();
        let exports_after_first_delete = scratch.export_operations();

        scratch.git(&["update-ref", "refs/heads/topic", &topic_tip]);
        import_and_undo(&mut scratch);
        fault::set(|point| matches!(point, fault::Point::IndexDone));
        assert!(scratch.export().is_err());
        fault::clear();
        assert!(marker_path(&scratch.fixture.repo).exists());
        assert_eq!(scratch.export_operations(), exports_after_first_delete);

        scratch.resume().unwrap();

        assert_eq!(
            scratch.export_operations(),
            exports_after_first_delete.saturating_add(1),
            "recovery must append the repeated export even when an older export names the same state"
        );
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn recovery_after_operation_recorded_advances_a_branch_between_pending_index_retries() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);
        let lock = scratch.git_dir().join("index.lock");
        fs::write(&lock, b"").unwrap();
        fault::set(|point| matches!(point, fault::Point::OperationRecorded));
        assert!(scratch.export().is_err());
        fault::clear();
        let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        assert!(marker.index.is_some(), "the locked index stays pending");
        assert!(marker.exported.is_none());
        assert_eq!(scratch.export_operations(), 2);

        scratch.git(&["branch", "topic"]);
        commit_on_ref(
            &scratch,
            "refs/heads/topic",
            "topic first pending recovery edit",
        );
        scratch.resume().unwrap();
        assert!(marker_path(&scratch.fixture.repo).exists());

        let second = commit_on_ref(
            &scratch,
            "refs/heads/topic",
            "topic second pending recovery edit",
        );
        fs::remove_file(&lock).unwrap();
        scratch.resume().unwrap();
        let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
        scratch.fixture.idx = idx;
        scratch.export().unwrap();

        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
                .unwrap()
                .trim(),
            second,
            "recovery must advance the branch it already imported, not roll it back"
        );
        let parked = real_git(
            scratch.fixture.repo.root(),
            &["rev-parse", "--verify", "-q", "refs/sor/parked/topic/1"],
        );
        assert!(
            !parked.status.success(),
            "the repeated recovery must not park the branch's next Git tip: {parked:?}"
        );
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn recovery_after_operation_recorded_imports_interference_exactly_once() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);
        let root = scratch.fixture.repo.root().to_path_buf();
        let moved = Arc::new(Mutex::new(String::new()));
        let seen = moved.clone();
        fault::set(move |point| match point {
            fault::Point::IndexDone => {
                if seen.lock().unwrap().is_empty() {
                    let commit = commit_on_ref_in(
                        &root,
                        "refs/heads/main",
                        "interference after transaction",
                    );
                    *seen.lock().unwrap() = commit;
                }
                false
            }
            fault::Point::OperationRecorded => true,
            _ => false,
        });
        assert!(scratch.export().is_err());
        fault::clear();
        let raced = moved.lock().unwrap().clone();
        assert!(!raced.is_empty(), "the interference commit was injected");

        scratch.resume().unwrap();
        let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
        scratch.fixture.idx = idx;
        scratch.export().unwrap();

        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/sor/parked/main/1"]))
                .unwrap()
                .trim(),
            raced
        );
        let view_id = scratch.fixture.idx.current_view().unwrap();
        let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
        let parked = view
            .branches()
            .iter()
            .filter(|(name, _)| name.starts_with(b"parked:main:"))
            .count();
        assert_eq!(
            parked, 1,
            "recovery must park the interference exactly once"
        );
    }

    #[test]
    fn recovery_uses_observed_values_for_refs_outside_the_transaction() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);
        scratch.git(&["branch", "topic"]);
        crate::git::import::import(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
        )
        .unwrap();

        let root = scratch.fixture.repo.root().to_path_buf();
        let moved = Arc::new(Mutex::new(String::new()));
        let seen = moved.clone();
        fault::set(move |point| match point {
            fault::Point::IndexDone => {
                if seen.lock().unwrap().is_empty() {
                    let commit = commit_on_ref_in(
                        &root,
                        "refs/heads/topic",
                        "topic interference outside the transaction",
                    );
                    *seen.lock().unwrap() = commit;
                }
                false
            }
            fault::Point::OperationRecorded => true,
            _ => false,
        });
        assert!(scratch.export().is_err());
        fault::clear();
        let raced = moved.lock().unwrap().clone();
        assert!(!raced.is_empty(), "the interference commit was injected");

        scratch.resume().unwrap();
        let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
        scratch.fixture.idx = idx;
        scratch.export().unwrap();

        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
                .unwrap()
                .trim(),
            raced,
            "a Git-only move outside the transaction must be imported, not treated as drift"
        );
        let parked = real_git(
            scratch.fixture.repo.root(),
            &["rev-parse", "--verify", "-q", "refs/sor/parked/topic/1"],
        );
        assert!(
            !parked.status.success(),
            "the untouched Repository branch must not park the Git-only move: {parked:?}"
        );
    }

    #[test]
    fn repeated_ref_moves_retry_three_imports_then_report_git_busy() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        let exports_before = scratch.export_operations();
        let sync_before = scratch.fixture.idx.git_syncs().last().cloned();
        scratch.save_empty(2);
        let raced = install_race_commits(&scratch, usize::MAX);

        let error = scratch.export().unwrap_err();
        fault::clear();

        assert!(matches!(error, CliError::GitBusy), "{error:?}");
        let raced = raced.lock().unwrap().clone();
        assert_eq!(
            raced.len(),
            4,
            "the first failure plus three re-imported replans are attempted"
        );
        assert_eq!(scratch.main().as_deref(), raced.last().map(String::as_str));
        assert_eq!(
            scratch.export_operations(),
            exports_before,
            "no export Operation is recorded for the failed transaction"
        );
        assert_eq!(
            scratch.fixture.idx.git_syncs().last(),
            sync_before.as_ref(),
            "retry exhaustion must keep the original Sync_Point ID"
        );
        let view_id = scratch.fixture.idx.current_view().unwrap();
        let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
        assert!(
            view.branches()
                .iter()
                .any(|(name, _)| name == b"parked:main:3"),
            "the last successful re-import still parks the Git-side commit"
        );
    }

    #[test]
    fn recovery_keeps_a_git_reset_made_after_the_export_was_recorded() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        let before = scratch.main().unwrap();
        scratch.save_empty(2);
        let lock = scratch.git_dir().join("index.lock");
        fs::write(&lock, b"").unwrap();
        scratch.export().unwrap();
        fs::remove_file(&lock).unwrap();
        let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        assert!(
            marker.exported.is_some(),
            "index work is pending after the export"
        );
        assert_ne!(scratch.main().as_ref(), Some(&before));
        assert_eq!(scratch.export_operations(), 2);

        scratch.git(&["reset", "-q", "--hard", &before]);
        scratch.resume().unwrap();
        assert_eq!(scratch.main().as_ref(), Some(&before));
        assert_eq!(scratch.export_operations(), 2);
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn staged_tree_matching_replaced_head_original_tree_is_rescued() {
        let mut scratch = Scratch::new();
        let root = scratch.fixture.repo.root().to_path_buf();
        fs::write(root.join("original.txt"), b"original\n").unwrap();
        scratch.git(&["add", "original.txt"]);
        scratch.save_file(1, b"original.txt", b"original\n");
        scratch.export().unwrap();
        assert_eq!(rescue_operations(&scratch).len(), 0);
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap().trim().to_owned();
        let head = text(scratch.git(&["rev-parse", "HEAD"]));
        let original_tree = text(scratch.git(&["rev-parse", "HEAD^{tree}"]));

        fs::write(root.join("replacement.txt"), b"replacement\n").unwrap();
        scratch.git(&["add", "replacement.txt"]);
        let replacement_tree = text(scratch.git(&["write-tree"]));
        let replacement =
            text(scratch.git(&["commit-tree", &replacement_tree, "-m", "replacement"]));
        assert_ne!(replacement, head);
        scratch.git(&["replace", &head, &replacement]);
        scratch.git(&["read-tree", &original_tree]);
        assert_eq!(text(scratch.git(&["write-tree"])), original_tree);

        scratch.save_empty(2);
        scratch.export().unwrap();

        let rescues = rescue_operations(&scratch);
        assert_eq!(
            rescues.len(),
            1,
            "staged work differing from the replacement-visible HEAD must be rescued"
        );
        assert_eq!(
            rescued_file(&scratch, &rescues[0], b"original.txt"),
            b"original\n"
        );
        assert_eq!(scratch.git(&["ls-files"]), b"");
    }

    #[test]
    fn replaced_staged_tree_and_blob_keep_the_raw_staged_file_in_the_rescue() {
        let mut scratch = Scratch::new();
        let root = scratch.fixture.repo.root().to_path_buf();
        let attributes = b"notes.txt ident\n";
        fs::write(root.join(".gitattributes"), attributes).unwrap();
        scratch.git(&["add", ".gitattributes"]);
        scratch.save_file(1, b".gitattributes", attributes);
        scratch.export().unwrap();
        assert_eq!(scratch.git(&["ls-files"]), b".gitattributes\n");
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap().trim().to_owned();
        let base_tree = text(scratch.git(&["rev-parse", "HEAD^{tree}"]));

        fs::write(root.join("notes.txt"), b"$Id$\n").unwrap();
        scratch.git(&["add", "notes.txt"]);
        let notes_blob = text(scratch.git(&["hash-object", "notes.txt"]));
        let staged_tree = text(scratch.git(&["write-tree"]));
        assert_ne!(staged_tree, base_tree);
        fs::write(root.join("poison.txt"), b"poison\n").unwrap();
        let poison = text(scratch.git(&["hash-object", "-w", "poison.txt"]));
        fs::remove_file(root.join("poison.txt")).unwrap();
        scratch.git(&["replace", &notes_blob, &poison]);
        scratch.git(&["replace", &staged_tree, &base_tree]);
        fs::remove_file(root.join("notes.txt")).unwrap();

        scratch.save_file(2, b".gitattributes", attributes);
        scratch.export().unwrap();

        let rescues = rescue_operations(&scratch);
        assert_eq!(rescues.len(), 1, "the raw staged tree must be rescued");
        assert_eq!(
            rescued_file(&scratch, &rescues[0], b"notes.txt"),
            format!("$Id: {notes_blob} $\n").into_bytes()
        );
        assert_eq!(scratch.git(&["ls-files"]), b".gitattributes\n");
    }

    #[test]
    fn restaging_after_a_pending_reset_is_rescued_before_the_retry() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);
        let lock = scratch.git_dir().join("index.lock");
        let hook_lock = lock.clone();
        fault::set(move |point| {
            if matches!(point, fault::Point::IndexCaptured) {
                fs::write(&hook_lock, b"").unwrap();
            }
            false
        });
        let exported = scratch.export();
        fault::clear();
        exported.unwrap();
        fs::remove_file(&lock).unwrap();
        let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        let pending = marker.index.unwrap();
        assert_eq!(pending.stage, PendingStage::Reset);
        assert!(pending.staged.is_some());
        let rescues = rescue_operations(&scratch).len();

        fs::write(scratch.fixture.repo.root().join("staged.txt"), b"staged\n").unwrap();
        scratch.git(&["add", "staged.txt"]);
        scratch.resume().unwrap();

        let rescued = rescue_operations(&scratch);
        assert_eq!(rescued.len(), rescues + 1, "the new staging is rescued");
        let change: Change = load(&scratch.fixture.repo, rescued.last().unwrap()).unwrap();
        let tree: Tree = load(&scratch.fixture.repo, &change.tree).unwrap();
        assert!(tree.get(b"staged.txt").is_some());
        assert_eq!(scratch.git(&["ls-files"]), b"");
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn recovery_waits_for_a_merge_started_after_an_interrupted_export() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        let before = scratch.main().unwrap();
        scratch.save_empty(2);
        fault::set(|point| matches!(point, fault::Point::MarkerWritten));
        let interrupted = scratch.export();
        fault::clear();
        assert!(interrupted.is_err());
        let merge_head = scratch.git_dir().join("MERGE_HEAD");
        fs::write(&merge_head, format!("{before}\n")).unwrap();

        scratch.resume().unwrap();
        assert_eq!(scratch.main().as_ref(), Some(&before));
        assert!(marker_path(&scratch.fixture.repo).exists());
        scratch.export().unwrap();
        assert_eq!(
            scratch.main().as_ref(),
            Some(&before),
            "a fresh export also leaves the merging branch alone"
        );

        fs::remove_file(&merge_head).unwrap();
        scratch.resume().unwrap();
        scratch.export().unwrap();
        assert_ne!(scratch.main().as_ref(), Some(&before));
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn undo_of_the_first_save_leaves_the_index_empty() {
        let mut scratch = Scratch::new();
        let save = scratch.save_file(1, b"notes.txt", b"notes\n");
        scratch.export().unwrap();
        assert_eq!(scratch.git(&["ls-files"]), b"notes.txt\n");

        undo(&mut scratch.fixture, &save);
        scratch.export().unwrap();
        assert_eq!(scratch.git(&["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
        assert_eq!(scratch.main(), None);
        assert_eq!(scratch.git(&["ls-files"]), b"");
    }

    #[test]
    fn pending_empty_reset_leaves_another_unborn_branch_alone() {
        let mut scratch = Scratch::new();
        let save = scratch.save_file(1, b"notes.txt", b"notes\n");
        scratch.export().unwrap();
        undo(&mut scratch.fixture, &save);
        let lock = scratch.git_dir().join("index.lock");
        let hook_lock = lock.clone();
        fault::set(move |point| {
            if matches!(point, fault::Point::IndexCaptured) {
                fs::write(&hook_lock, b"").unwrap();
            }
            false
        });
        let exported = scratch.export();
        fault::clear();
        exported.unwrap();
        fs::remove_file(&lock).unwrap();
        let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        assert_eq!(marker.index.unwrap().target, Some(ResetTarget::Empty));

        scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
        scratch.resume().unwrap();
        assert_eq!(scratch.git(&["ls-files"]), b"notes.txt\n");
    }

    #[test]
    fn index_reset_skipped_during_a_bisect_is_retried_afterwards() {
        let mut scratch = Scratch::new();
        scratch.save_file(1, b"a.txt", b"one\n");
        scratch.export().unwrap();
        scratch.save_file(2, b"a.txt", b"two\n");
        fault::set(|point| matches!(point, fault::Point::RefsWritten));
        let interrupted = scratch.export();
        fault::clear();
        assert!(interrupted.is_err());
        let bisect = scratch.git_dir().join("BISECT_LOG");
        fs::write(&bisect, b"").unwrap();

        scratch.resume().unwrap();
        scratch.export().unwrap();
        let head_tree = scratch.git(&["rev-parse", "HEAD^{tree}"]);
        assert_ne!(
            scratch.git(&["write-tree"]),
            head_tree,
            "the index waits for the bisect"
        );

        fs::remove_file(&bisect).unwrap();
        scratch.resume().unwrap();
        assert_eq!(scratch.git(&["write-tree"]), head_tree);
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn restaging_during_a_deferred_reset_is_rescued_again() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);
        let root = scratch.fixture.repo.root().to_path_buf();
        fs::write(root.join("first.txt"), b"first\n").unwrap();
        scratch.git(&["add", "first.txt"]);
        let bisect = scratch.git_dir().join("BISECT_LOG");
        let hook_bisect = bisect.clone();
        fault::set(move |point| {
            if matches!(point, fault::Point::IndexCaptured) {
                fs::write(&hook_bisect, b"").unwrap();
            }
            false
        });
        let exported = scratch.export();
        fault::clear();
        exported.unwrap();
        assert!(marker_path(&scratch.fixture.repo).exists());
        fs::remove_file(&bisect).unwrap();

        fs::write(root.join("second.txt"), b"second\n").unwrap();
        scratch.git(&["add", "second.txt"]);
        scratch.resume().unwrap();

        let rescued = rescue_operations(&scratch);
        let change: Change = load(&scratch.fixture.repo, rescued.last().unwrap()).unwrap();
        let tree: Tree = load(&scratch.fixture.repo, &change.tree).unwrap();
        assert!(
            tree.get(b"second.txt").is_some(),
            "the new staging is rescued"
        );
        assert_eq!(scratch.git(&["ls-files"]), b"");
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    fn rescued_file(scratch: &Scratch, revision: &ObjectId, name: &[u8]) -> Vec<u8> {
        let repo = &scratch.fixture.repo;
        let change: Change = load(repo, revision).unwrap();
        let tree: Tree = load(repo, &change.tree).unwrap();
        let entry = tree.get(name).expect("rescued path");
        pqvcs_kernel::chunk::read_file(repo.store(), &entry.target).unwrap()
    }

    fn interrupt_export_at(scratch: &mut Scratch, stop: fault::Point) {
        fault::set(move |point| *point == stop);
        let result = scratch.export();
        fault::clear();
        assert!(result.is_err(), "export should stop at the fault point");
        assert!(marker_path(&scratch.fixture.repo).exists());
    }

    fn planned_main_commit(scratch: &Scratch) -> GitId {
        let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        let planned: GitSyncRecord = load(&scratch.fixture.repo, &marker.sync).unwrap();
        head_commit(&planned.head, &sync_ref_map(&planned)).expect("planned HEAD commit")
    }

    fn assert_main_head_at(scratch: &Scratch, expected: &GitId) {
        let hex = format!("{}\n", hex::encode(expected.bytes()));
        assert_eq!(scratch.git(&["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
        assert_eq!(scratch.git(&["rev-parse", "HEAD"]), hex.as_bytes());
        assert_eq!(
            scratch.git(&["rev-parse", "refs/heads/main"]),
            hex.as_bytes()
        );
    }

    #[test]
    fn recovery_after_refs_written_replays_the_pending_head_move() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
        interrupt_export_at(&mut scratch, fault::Point::RefsWritten);
        let expected = planned_main_commit(&scratch);
        let expected_hex = format!("{}\n", hex::encode(expected.bytes()));
        assert_eq!(
            scratch.git(&["rev-parse", "refs/heads/main"]),
            expected_hex.as_bytes(),
            "the ref transaction committed before the crash"
        );
        assert_eq!(
            scratch.git(&["symbolic-ref", "HEAD"]),
            b"refs/heads/other\n"
        );

        scratch.resume().unwrap();

        assert_main_head_at(&scratch, &expected);
        assert_eq!(scratch.export_operations(), 1);
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn recovery_after_head_written_can_replay_a_head_reset_to_its_observed_state() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
        interrupt_export_at(&mut scratch, fault::Point::HeadWritten);
        let expected = planned_main_commit(&scratch);
        assert_main_head_at(&scratch, &expected);

        scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
        scratch.resume().unwrap();

        assert_main_head_at(&scratch, &expected);
        assert_eq!(scratch.export_operations(), 1);
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn recovery_rescues_an_index_restaged_after_the_rescue_was_recorded() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        let path = scratch.fixture.repo.root().join("staged.txt");
        fs::write(&path, b"first").unwrap();
        scratch.git(&["add", "staged.txt"]);
        interrupt_export_at(&mut scratch, fault::Point::RescueRecorded);
        let first = rescue_operations(&scratch);
        assert_eq!(first.len(), 1);
        assert_eq!(rescued_file(&scratch, &first[0], b"staged.txt"), b"first");

        fs::write(&path, b"second").unwrap();
        scratch.git(&["add", "staged.txt"]);
        scratch.resume().unwrap();

        let rescues = rescue_operations(&scratch);
        assert_eq!(rescues.len(), 2, "the restaged tree needs its own rescue");
        assert_eq!(rescues[0], first[0]);
        assert_eq!(
            rescued_file(&scratch, &rescues[1], b"staged.txt"),
            b"second"
        );
        assert_eq!(scratch.git(&["ls-files"]), b"", "index reset to HEAD");
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn recovery_reuses_the_rescue_when_the_index_is_unchanged() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        fs::write(scratch.fixture.repo.root().join("staged.txt"), b"first").unwrap();
        scratch.git(&["add", "staged.txt"]);
        interrupt_export_at(&mut scratch, fault::Point::RescueRecorded);
        let first = rescue_operations(&scratch);
        scratch.resume().unwrap();
        assert_eq!(rescue_operations(&scratch), first);
        assert_eq!(scratch.git(&["ls-files"]), b"");
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn first_export_recovery_finishes_an_untouched_transaction() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
        let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        assert_eq!(marker.from, None);
        assert_eq!(
            marker.before_head,
            Some(HeadState::Unborn(b"refs/heads/main".to_vec()))
        );
        assert_eq!(
            marker.before_refs,
            Some(BTreeMap::from([(b"refs/heads/main".to_vec(), None)]))
        );

        scratch.resume().unwrap();
        assert_eq!(scratch.git(&["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
        scratch.git(&["rev-parse", "--verify", "refs/heads/main"]);
        assert_eq!(scratch.export_operations(), 1);
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    fn make_marker_legacy(scratch: &Scratch) {
        let path = marker_path(&scratch.fixture.repo);
        let text = fs::read_to_string(&path).unwrap();
        let legacy: String = text
            .lines()
            .filter(|line| {
                !line.starts_with("before-head = ")
                    && !line.starts_with("before-head-commit = ")
                    && !line.starts_with("before-ref = ")
            })
            .map(|line| format!("{line}\n"))
            .collect();
        fs::write(path, legacy).unwrap();
        let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        assert_eq!(marker.before_head, None);
        assert_eq!(marker.before_head_commit, None);
        assert_eq!(marker.before_refs, None);
    }

    #[test]
    fn a_corrupt_marker_stops_resume_before_refs_are_touched() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        let before = scratch.main().unwrap();
        scratch.save_empty(2);
        interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
        let path = marker_path(&scratch.fixture.repo);
        let mut marker = fs::read_to_string(&path).unwrap();
        marker.push_str("broken\n");
        fs::write(&path, marker).unwrap();

        let result = scratch.resume();

        assert!(
            matches!(
                result,
                Err(CliError::GitData("malformed export marker line"))
            ),
            "corrupt marker did not fail resume: {result:?}"
        );
        assert_eq!(scratch.main().as_deref(), Some(before.as_str()));
        assert!(path.exists());
    }

    #[test]
    fn legacy_first_export_recovery_replays_refs_without_a_previous_sync() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
        make_marker_legacy(&scratch);
        let expected = planned_main_commit(&scratch);

        scratch.resume().unwrap();

        assert_main_head_at(&scratch, &expected);
        assert_eq!(scratch.export_operations(), 1);
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn legacy_recovery_replays_a_ref_still_at_the_previous_sync_point() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        let before = scratch.main().unwrap();
        scratch.save_empty(2);
        interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
        make_marker_legacy(&scratch);
        let expected = planned_main_commit(&scratch);

        scratch.resume().unwrap();

        assert_ne!(scratch.main().as_deref(), Some(before.as_str()));
        assert_main_head_at(&scratch, &expected);
        assert_eq!(scratch.export_operations(), 2);
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn legacy_recovery_keeps_a_ref_git_moved() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);
        interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
        make_marker_legacy(&scratch);
        scratch.git(&["commit", "-q", "--allow-empty", "-m", "made in Git"]);
        let moved = scratch.main().unwrap();

        scratch.resume().unwrap();

        assert_eq!(
            scratch.main().as_deref(),
            Some(moved.as_str()),
            "a legacy recovery must not overwrite a ref moved in Git"
        );
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn first_export_recovery_keeps_a_branch_git_created() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
        scratch.git(&["commit", "-q", "--allow-empty", "-m", "made in Git"]);
        let git_main = scratch.git(&["rev-parse", "refs/heads/main"]);

        scratch.resume().unwrap();
        assert_eq!(scratch.git(&["rev-parse", "refs/heads/main"]), git_main);
        assert_eq!(scratch.export_operations(), 1);
        let view_id = scratch.fixture.idx.current_view().unwrap();
        let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
        assert!(
            view.branches()
                .iter()
                .any(|(name, _)| name == b"parked:main:1"),
            "the Git-side branch is imported as a parked branch"
        );
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn legacy_first_export_recovery_imports_a_branch_git_created() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
        make_marker_legacy(&scratch);
        scratch.git(&["commit", "-q", "--allow-empty", "-m", "made in Git"]);
        scratch.git(&["branch", "topic"]);
        scratch.git(&["update-ref", "-d", "refs/heads/main"]);
        let git_topic = scratch.git(&["rev-parse", "refs/heads/topic"]);

        scratch.resume().unwrap();

        assert_eq!(scratch.git(&["rev-parse", "refs/heads/topic"]), git_topic);
        let view_id = scratch.fixture.idx.current_view().unwrap();
        let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
        assert!(
            view.branches().iter().any(|(name, _)| name == b"topic"),
            "a legacy recovery must import a Git-side branch outside the export transaction"
        );
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn recovery_leaves_head_off_a_branch_git_created() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
        interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
        let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        assert_eq!(
            marker.before_head,
            Some(HeadState::Unborn(b"refs/heads/other".to_vec()))
        );
        scratch.git(&["commit", "-q", "--allow-empty", "-m", "made in Git"]);
        let git_commit = scratch.git(&["rev-parse", "refs/heads/other"]);
        let git_commit = String::from_utf8(git_commit).unwrap();
        scratch.git(&["update-ref", "refs/heads/main", git_commit.trim()]);
        scratch.git(&["update-ref", "-d", "refs/heads/other"]);

        scratch.resume().unwrap();
        assert_eq!(
            scratch.git(&["symbolic-ref", "HEAD"]),
            b"refs/heads/other\n"
        );
        assert_eq!(
            scratch.git(&["rev-parse", "refs/heads/main"]),
            git_commit.as_bytes()
        );
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn first_export_recovery_keeps_a_head_git_moved() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
        scratch.git(&["symbolic-ref", "HEAD", "refs/heads/topic"]);

        scratch.resume().unwrap();
        assert_eq!(
            scratch.git(&["symbolic-ref", "HEAD"]),
            b"refs/heads/topic\n"
        );
        scratch.git(&["rev-parse", "--verify", "refs/heads/main"]);
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn index_reset_retries_when_lock_releases_within_backoff() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);

        let lock = scratch.git_dir().join("index.lock");
        let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_fired = std::sync::Arc::clone(&fired);
        let hook_lock = lock.clone();
        let release_lock = lock.clone();
        let mut waits = 0usize;
        let _wait_guard = IndexRetryWaitGuard::new(move |_| {
            waits += 1;
            if waits == 2 {
                let _ = fs::remove_file(&release_lock);
            }
        });
        fault::set(move |point| {
            if matches!(point, fault::Point::IndexCaptured)
                && !hook_fired.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                fs::write(&hook_lock, b"").unwrap();
            }
            false
        });
        let exported = scratch.export();
        fault::clear();
        exported.unwrap();
        assert!(!marker_path(&scratch.fixture.repo).exists());
        assert_eq!(scratch.git(&["diff", "--cached", "--name-only"]), b"");
    }

    #[test]
    fn staging_completed_after_capture_is_rescued_before_reset() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);
        let rescues_before = rescue_operations(&scratch).len();

        let root = scratch.fixture.repo.root().to_path_buf();
        let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_fired = std::sync::Arc::clone(&fired);
        fault::set(move |point| {
            if matches!(point, fault::Point::IndexCaptured)
                && !hook_fired.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                fs::write(root.join("late-staged.txt"), b"staged after capture\n").unwrap();
                let out = real_git(&root, &["add", "late-staged.txt"]);
                assert!(out.status.success(), "git add: {out:?}");
            }
            false
        });
        let exported = scratch.export();
        fault::clear();
        exported.unwrap();

        let rescued = rescue_operations(&scratch);
        assert_eq!(
            rescued.len(),
            rescues_before + 1,
            "staging completed between capture and reset must be rescued"
        );
        let change: Change = load(&scratch.fixture.repo, rescued.last().unwrap()).unwrap();
        let tree: Tree = load(&scratch.fixture.repo, &change.tree).unwrap();
        assert!(tree.get(b"late-staged.txt").is_some());
        assert_eq!(scratch.git(&["ls-files"]), b"");
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    fn restage_changing_file(root: &Path, generation: usize) {
        fs::write(
            root.join("changing.txt"),
            format!("generation {generation}\n"),
        )
        .unwrap();
        let out = real_git(root, &["add", "changing.txt"]);
        assert!(out.status.success(), "git add: {out:?}");
    }

    #[test]
    fn constant_restaging_exhausts_export_retries_and_is_rescued_on_resume() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);
        let root = scratch.fixture.repo.root().to_path_buf();
        let hook_root = root.clone();
        let generation = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hook_generation = std::sync::Arc::clone(&generation);
        fault::set(move |point| {
            if matches!(point, fault::Point::IndexCaptured) {
                let next = hook_generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                restage_changing_file(&hook_root, next);
            }
            false
        });
        let exported = scratch.export();
        fault::clear();
        exported.unwrap();

        let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        let pending = marker
            .index
            .expect("constant restaging leaves a pending reset");
        assert_eq!(pending.stage, PendingStage::Reset);
        assert!(pending.staged.is_some());
        assert!(marker.exported.is_some());
        let final_generation = generation.load(std::sync::atomic::Ordering::SeqCst);
        assert!(final_generation > 5, "the retry loop was not exercised");

        scratch.resume().unwrap();

        let rescued = rescue_operations(&scratch);
        assert_eq!(
            rescued_file(&scratch, rescued.last().unwrap(), b"changing.txt"),
            format!("generation {final_generation}\n").into_bytes(),
            "resume must rescue the latest staged tree before resetting"
        );
        assert_eq!(scratch.git(&["ls-files"]), b"");
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn constant_restaging_exhausts_resume_retries_and_is_rescued_later() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        scratch.save_empty(2);
        let lock = scratch.git_dir().join("index.lock");
        let hook_lock = lock.clone();
        fault::set(move |point| {
            if matches!(point, fault::Point::IndexCaptured) {
                fs::write(&hook_lock, b"").unwrap();
            }
            false
        });
        let exported = scratch.export();
        fault::clear();
        exported.unwrap();
        fs::remove_file(&lock).unwrap();
        let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        assert_eq!(marker.index.unwrap().stage, PendingStage::Reset);

        let root = scratch.fixture.repo.root().to_path_buf();
        let hook_root = root.clone();
        let generation = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hook_generation = std::sync::Arc::clone(&generation);
        fault::set(move |point| {
            if matches!(point, fault::Point::IndexCaptured) {
                let next = hook_generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                restage_changing_file(&hook_root, next);
            }
            false
        });
        scratch.resume().unwrap();
        fault::clear();

        let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        let pending = marker
            .index
            .expect("constant restaging leaves the reset pending");
        assert_eq!(pending.stage, PendingStage::Reset);
        assert!(pending.staged.is_some());
        let final_generation = generation.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            final_generation > 5,
            "the resume retry loop was not exercised"
        );

        scratch.resume().unwrap();

        let rescued = rescue_operations(&scratch);
        assert_eq!(
            rescued_file(&scratch, rescued.last().unwrap(), b"changing.txt"),
            format!("generation {final_generation}\n").into_bytes(),
            "the later resume must rescue the latest staged tree before resetting"
        );
        assert_eq!(scratch.git(&["ls-files"]), b"");
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn recovery_rehydrates_pruned_commits_before_replaying_refs() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
        let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
        let planned: GitSyncRecord = load(&scratch.fixture.repo, &marker.sync).unwrap();
        let expected_tip = planned
            .refs()
            .iter()
            .find(|(name, _)| name == b"refs/heads/main")
            .map(|(_, id)| id.clone())
            .expect("planned main target");

        scratch.git(&["gc", "--prune=now", "-q"]);
        let expected_hex = hex::encode(expected_tip.bytes());
        let check_missing = real_git(
            scratch.fixture.repo.root(),
            &["cat-file", "-e", &expected_hex],
        );
        assert!(
            !check_missing.status.success(),
            "git gc --prune=now should prune the unreferenced tip"
        );

        scratch.resume().unwrap();
        assert!(!marker_path(&scratch.fixture.repo).exists());
        assert_eq!(
            scratch.main().as_deref(),
            Some(expected_hex.as_str()),
            "recovery rehydrated the pruned commit and updated refs/heads/main"
        );
    }

    #[test]
    fn finish_clears_skip_worktree_when_pending_path_recovers_without_view_change() {
        let mut scratch = Scratch::new();
        crate::git::colocate::colocate(&scratch.fixture.repo).unwrap();
        fs::write(scratch.fixture.repo.root().join("a.txt"), b"hello\n").unwrap();
        let file_id = store_file(
            scratch.fixture.repo.store(),
            scratch.fixture.repo.config().hash,
            b"hello\n",
            &ChunkerParams::default(),
        )
        .unwrap();
        let tree = Tree::new(vec![pqvcs_kernel::history::TreeEntry {
            name: b"a.txt".to_vec(),
            kind: pqvcs_kernel::history::EntryKind::File,
            target: file_id.clone(),
        }])
        .unwrap();
        scratch.save_tree(1, &tree);

        let entry = crate::wc::state::Entry {
            kind: pqvcs_kernel::history::EntryKind::File,
            target: file_id.clone(),
        };
        let mut wc_state = WcState::new(1);
        wc_state.records.insert(
            b"a.txt".to_vec(),
            crate::wc::state::WcRecord {
                state: crate::wc::state::PathState::Pending {
                    wanted: Some(entry.clone()),
                    disk: file_id,
                    reason: b"locked".to_vec(),
                },
                size: 6,
                mtime_ns: 0,
            },
        );
        wc_state.save(&scratch.fixture.repo).unwrap();

        crate::commands::finish(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(scratch.git(&["ls-files", "-v", "a.txt"])).unwrap(),
            "S a.txt\n"
        );

        let mut recovered = WcState::new(2);
        recovered.records.insert(
            b"a.txt".to_vec(),
            crate::wc::state::WcRecord {
                state: crate::wc::state::PathState::Normal(entry),
                size: 6,
                mtime_ns: 0,
            },
        );
        recovered.save(&scratch.fixture.repo).unwrap();

        crate::commands::finish(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(scratch.git(&["ls-files", "-v", "a.txt"])).unwrap(),
            "H a.txt\n",
            "finish must clear skip-worktree when pending path becomes normal without a View change"
        );
    }

    #[test]
    fn index_retry_does_not_overwrite_newer_git_checkout() {
        let mut scratch = Scratch::new();
        scratch.save_file(1, b"main.txt", b"main v1\n");
        scratch.export().unwrap();

        scratch.git(&["checkout", "-q", "-b", "other"]);
        fs::write(scratch.fixture.repo.root().join("other.txt"), b"other\n").unwrap();
        scratch.git(&["add", "other.txt"]);
        scratch.git(&["commit", "-q", "-m", "other branch commit"]);
        scratch.git(&["checkout", "-q", "main"]);

        scratch.save_file(2, b"main.txt", b"main v2\n");
        let root = scratch.fixture.repo.root().to_path_buf();
        let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_fired = std::sync::Arc::clone(&fired);
        fault::set(move |point| {
            if matches!(point, fault::Point::IndexCaptured)
                && !hook_fired.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                let out = real_git(&root, &["checkout", "-q", "other"]);
                assert!(out.status.success(), "git checkout: {out:?}");
            }
            false
        });
        let exported = scratch.export();
        fault::clear();
        exported.unwrap();

        assert_eq!(
            scratch.git(&["symbolic-ref", "HEAD"]),
            b"refs/heads/other\n"
        );
        assert_eq!(
            scratch.git(&["diff", "--cached", "--name-only"]),
            b"",
            "index retry must not stage the old export target onto the newly checked-out branch"
        );
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn recovery_after_ref_write_before_barrier_flushes_planned_refs_and_deletions() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        let initial_main =
            String::from_utf8(scratch.git(&["rev-parse", "refs/heads/main"])).unwrap();
        let initial_main = initial_main.trim().to_string();

        // Seed a branch to be deleted (`gone/old`) alongside a surviving sibling
        // (`gone/sibling`, keeping `refs/heads/gone` present) and a branch that
        // Git will move independently during the crash window (`keep/moved`).
        scratch.git(&["update-ref", "refs/heads/gone/old", &initial_main]);
        scratch.git(&["update-ref", "refs/heads/gone/sibling", &initial_main]);
        scratch.git(&["update-ref", "refs/heads/keep/moved", &initial_main]);
        crate::git::import::import(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
        )
        .unwrap();

        // Build a View that creates `topic/new`, deletes `gone/old`, and keeps
        // `main`, `gone/sibling`, and `keep/moved`.
        let old_view_id = scratch.fixture.idx.current_view().unwrap().clone();
        let old_view =
            View::decode(&scratch.fixture.repo.store().get(&old_view_id).unwrap()).unwrap();
        let main_tip = old_view
            .branches()
            .iter()
            .find(|(name, _)| name == b"main")
            .expect("main branch")
            .1
            .clone();
        let wc = old_view.working_copy.clone();
        let new_view = View::new(
            wc.clone(),
            vec![
                (b"gone/sibling".to_vec(), main_tip.clone()),
                (b"keep/moved".to_vec(), main_tip.clone()),
                (b"main".to_vec(), main_tip.clone()),
                (b"topic/new".to_vec(), main_tip.clone()),
            ],
        )
        .unwrap();
        record(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
            op_type::SAVE,
            &new_view,
            &[main_tip, wc],
            None,
        )
        .unwrap();

        // Fail after `git update-ref` commits, before `flush_transaction_dirs`.
        interrupt_export_at(&mut scratch, fault::Point::BeforeRefsBarrier);
        assert_eq!(
            scratch.git(&["rev-parse", "refs/heads/topic/new"]),
            format!("{initial_main}\n").as_bytes(),
            "topic/new should already be committed in Git before the barrier fault"
        );
        let gone_check = real_git(
            scratch.fixture.repo.root(),
            &["rev-parse", "--verify", "refs/heads/gone/old"],
        );
        assert!(
            !gone_check.status.success(),
            "gone/old should already be deleted in Git before the barrier fault"
        );

        // Move `keep/moved` independently in Git while export is interrupted.
        let moved_commit = String::from_utf8(scratch.git(&[
            "commit-tree",
            &format!("{initial_main}^{{tree}}"),
            "-p",
            &initial_main,
            "-m",
            "independent git move",
        ]))
        .unwrap();
        let moved_commit = moved_commit.trim().to_string();
        scratch.git(&["update-ref", "refs/heads/keep/moved", &moved_commit]);

        crate::repo::dir_flush_log::take();
        scratch.resume().unwrap();
        let flushed = crate::repo::dir_flush_log::take();

        let git_dir = Git::find(scratch.fixture.repo.root())
            .unwrap()
            .git_dir()
            .to_path_buf();
        let marker_dir_flush = flushed
            .iter()
            .rposition(|dir| *dir == scratch.fixture.repo.dir().join("git"))
            .expect("marker removal must flush .sor/git");
        for expected in [
            git_dir.clone(),
            git_dir.join("refs"),
            git_dir.join("refs/heads"),
            git_dir.join("refs/heads/gone"),
            git_dir.join("refs/heads/topic"),
        ] {
            let pos = flushed.iter().position(|dir| *dir == expected);
            assert!(
                pos.is_some_and(|pos| pos < marker_dir_flush),
                "{expected:?} was not flushed before marker removal on recovery: {flushed:?}"
            );
        }
        assert_eq!(
            scratch.git(&["rev-parse", "refs/heads/keep/moved"]),
            format!("{moved_commit}\n").as_bytes(),
            "recovery must not overwrite a ref that moved independently in Git"
        );
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn recovery_after_head_write_before_barrier_flushes_git_dir() {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();
        let initial_main =
            String::from_utf8(scratch.git(&["rev-parse", "refs/heads/main"])).unwrap();
        let initial_main = initial_main.trim().to_string();

        // Detach HEAD at the exact same commit so the next export changes ONLY
        // HEAD (no ref updates, no index rewrite). That ensures `.git` is
        // flushed solely because of the HEAD recovery barrier.
        scratch.git(&["checkout", "-q", "--detach", &initial_main]);
        crate::git::import::import(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
        )
        .unwrap();

        // Fail after `update_head` writes `.git/HEAD`, before its barrier.
        interrupt_export_at(&mut scratch, fault::Point::BeforeHeadBarrier);
        assert_eq!(
            scratch.git(&["symbolic-ref", "HEAD"]),
            b"refs/heads/main\n",
            "HEAD should already be updated before the barrier fault"
        );

        crate::repo::dir_flush_log::take();
        scratch.resume().unwrap();
        let flushed = crate::repo::dir_flush_log::take();

        let git_dir = Git::find(scratch.fixture.repo.root())
            .unwrap()
            .git_dir()
            .to_path_buf();
        assert!(
            !flushed.contains(&git_dir.join("refs")),
            "HEAD-only recovery should not rely on ref barriers: {flushed:?}"
        );
        let marker_dir_flush = flushed
            .iter()
            .rposition(|dir| *dir == scratch.fixture.repo.dir().join("git"))
            .expect("marker removal must flush .sor/git");
        let head_dir_flush = flushed.iter().position(|dir| *dir == git_dir);
        assert!(
            head_dir_flush.is_some_and(|pos| pos < marker_dir_flush),
            "{git_dir:?} was not flushed for HEAD before marker removal: {flushed:?}"
        );
        assert!(!marker_path(&scratch.fixture.repo).exists());
    }

    #[test]
    fn parse_marker_rejects_oversized_and_non_regular_files() {
        let f = crate::ops::test_support::fixture();
        fs::create_dir_all(f.repo.dir().join("git")).unwrap();
        let path = marker_path(&f.repo);

        // Oversized export-pending marker fails closed.
        fs::File::create(&path)
            .unwrap()
            .set_len(MAX_EXPORT_MARKER_BYTES + 1)
            .unwrap();
        assert!(matches!(
            parse_marker(&f.repo, pqvcs_kernel::git::ObjectFormat::Sha1),
            Err(CliError::GitData(_))
        ));
        fs::remove_file(&path).unwrap();

        #[cfg(unix)]
        {
            use rustix::fs::{mkfifoat, Mode, CWD};
            use std::os::unix::fs::symlink;

            // FIFO does not block and fails closed.
            mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR).unwrap();
            assert!(matches!(
                parse_marker(&f.repo, pqvcs_kernel::git::ObjectFormat::Sha1),
                Err(CliError::GitData(_))
            ));
            fs::remove_file(&path).unwrap();

            // Symlink to /dev/null fails closed.
            symlink("/dev/null", &path).unwrap();
            assert!(matches!(
                parse_marker(&f.repo, pqvcs_kernel::git::ObjectFormat::Sha1),
                Err(CliError::GitData(_))
            ));
            fs::remove_file(&path).unwrap();
        }
    }
}
