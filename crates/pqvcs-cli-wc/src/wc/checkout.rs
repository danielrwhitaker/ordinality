//! Checkout, rescues and resuming (Requirements 3.4, 3.6, 9, 10.1 to 10.3,
//! 10.5; design.md, "CLI: checkout", "Crash safety" and "Windows").
//!
//! A command that rewrites the Working_Copy calls [`begin`] (the
//! `.ord/checkout-pending` marker, flushed), appends its Operation, and then
//! calls [`checkout`]. Every writing command first calls [`retry_pending`] and
//! [`resume`], before its Snapshot.
//!
//! [`checkout`] moves the disk from one Tree to another:
//!
//! 1. Diffs the Trees into per-path changes: removals deepest first, then
//!    writes shallowest first.
//! 2. Leaves unmaterialized every path it can't write: an unknown target
//!    kind, a kind mismatch, a case clash, a Windows name problem or an 8.3
//!    short-name alias.
//! 3. The rescue pre-pass: anything it will replace or remove whose content
//!    WC_State doesn't record goes into one Rescue_Revision, recorded in a
//!    rescue Operation before anything is touched.
//! 4. Per path: parents must be real directories (a link, junction or file
//!    in the way is removed, never written through); the disk is looked at
//!    again just before the rename or removal, and anything new is rescued in
//!    its own Operation; files go through a temporary file, `sync_all` and
//!    `rename`; read-only files and files held by other programs become
//!    Pending_Paths.
//! 5. Updates WC_State and removes the marker.
//!
//! The invariant: no byte that isn't in the Object_Store is replaced or
//! removed, and nothing is written outside the Working_Copy root.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs::{self, File, Metadata};
use std::io::{self, Write};
use std::ops::Bound::{Excluded, Included};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
#[cfg(debug_assertions)]
use pqvcs_kernel::history::Tree;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, MultiConflict, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::{FsStoreBatch, ObjectStore};
use pqvcs_kernel::KernelError;
#[cfg(unix)]
use rustix::fs::{renameat, statat, symlinkat, unlinkat, AtFlags, FileType};

use crate::wc::conflict;
#[cfg(not(unix))]
use crate::wc::portable::windows_name_problem;
use crate::wc::portable::{is_hfs_repository_alias, NameFolding, Problem};
#[cfg(all(not(target_os = "linux"), not(windows)))]
use crate::wc::state::fingerprint_of_metadata;
#[cfg(any(unix, windows))]
use crate::wc::state::WcFingerprint;
#[cfg(debug_assertions)]
use crate::wc::state::WcRecords;
use crate::wc::state::{self, mtime_ns, Entry, PathState, WcRecord, WcState};
#[cfg(debug_assertions)]
use crate::wc::tree::flatten;
use crate::wc::tree::{join, EmptyDirs, TreeCache, TreePatch};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::{Signer, SignerProvider};
use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_core::repo::{flush_dir, Repo};

/// The marker's file name in `.ord` (Requirement 9.7).
pub const MARKER: &str = "checkout-pending";

/// The description of every Rescue_Revision (Requirement 9.4).
pub use pqvcs_cli_core::wc::RESCUE_DESCRIPTION;

/// The waits between tries of a rename or removal that fails with access
/// denied or a sharing violation (Requirement 9.5).
pub(crate) const BACKOFF_MS: [u64; 5] = pqvcs_kernel::atomic_rename::BUSY_BACKOFF_MS;

/// Waits between checkout retry attempts in production; unit tests and
/// fault-injection builds skip the wall-clock delay while keeping the retry
/// schedule and fault hooks intact.
#[cfg(not(any(debug_assertions, feature = "fault-injection")))]
fn wait_for_retry(ms: u64) {
    std::thread::sleep(std::time::Duration::from_millis(ms));
}

#[cfg(any(debug_assertions, feature = "fault-injection"))]
fn wait_for_retry(_ms: u64) {}

pub use self::plan::{reason, Rescue};

#[doc(hidden)]
pub const REPOSITORY_ALIAS: &[u8] = b"repository directory alias";

use self::sync::{PendingSync, SyncPool};

/// Cap for pre-allocating a file read buffer from `st_size` so a corrupt or
/// sparse size cannot trigger an oversized allocation.
#[cfg(any(unix, windows))]
const MAX_PREALLOC_FILE_BYTES: usize = 16 * 1024 * 1024;

/// What a Checkout did. Paths are `/`-separated. The first three fields are
/// the settled contract; the reasons for Unmaterialized_Paths and
/// Pending_Paths are in WC_State, which `ord status` reads.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CheckoutReport {
    /// The Rescue_Revisions recorded, in order.
    pub rescued: Vec<ObjectId>,
    /// Paths left as Unmaterialized_Paths.
    pub unmaterialized: Vec<Vec<u8>>,
    /// Paths left as Pending_Paths.
    pub pending: Vec<Vec<u8>>,
    /// Paths written.
    pub written: Vec<Vec<u8>>,
    /// Paths removed from disk.
    pub removed: Vec<Vec<u8>>,
    /// Each rescue Operation with its Change_ID and paths, in the order
    /// recorded (the same Revisions as `rescued`).
    pub rescues: Vec<Rescue>,
    /// Paths left alone because the disk held something that is neither
    /// side's entry and couldn't be stored, or (when resuming) anything that
    /// is neither side's entry. The following Snapshot records them.
    pub left: Vec<Vec<u8>>,
}

/// The test-only fault-injection hook (design.md, "Testing Strategy"): a
/// closure called at each point below that can stop the command there, as a
/// crash would. Built only for unit tests and with the `fault-injection`
/// feature, which is off by default.
#[cfg(any(debug_assertions, feature = "fault-injection"))]
pub mod fault;

/// Normal builds: the points exist and do nothing.
#[cfg(not(any(debug_assertions, feature = "fault-injection")))]
pub mod fault;

use fault::Point;

/// The path of `.ord/checkout-pending` for this workspace.
pub fn marker_path(repo: &Repo) -> PathBuf {
    repo.workspace_dir().join(MARKER)
}

/// Which stage of checkout `.ord/checkout-pending` represents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkerDirty {
    /// Legacy marker written before planned dirty directories were persisted.
    Legacy,
    /// Marker written by [`begin`] before Step 4 mutated the working copy.
    Pending,
    /// Step 4 planned (and may have started) mutating these working-copy
    /// relative parent directories (`b""` is the working-copy root).
    Planned(BTreeSet<Vec<u8>>),
}

/// The decoded `.ord/checkout-pending` marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    #[doc(hidden)]
    pub from: ObjectId,
    #[doc(hidden)]
    pub to: ObjectId,
    /// Per-checkout random token embedded in staged temp names, so recovery
    /// removes only temp files owned by this interrupted checkout.
    pub nonce: Option<String>,
    /// Working-copy parent directories planned to be mutated by Step 4.
    pub dirty: MarkerDirty,
}

#[doc(hidden)]
pub fn format_marker(marker: &Marker) -> String {
    let mut text = format!(
        "from = {}\nto = {}\n",
        marker.from.render(),
        marker.to.render()
    );
    if let Some(nonce) = &marker.nonce {
        text.push_str(&format!("nonce = {nonce}\n"));
    }
    match &marker.dirty {
        MarkerDirty::Legacy => {}
        MarkerDirty::Pending => text.push_str("dirty = pending\n"),
        MarkerDirty::Planned(dirs) => {
            text.push_str("dirty = planned\n");
            for dir in dirs {
                if dir.is_empty() {
                    text.push_str("dir = .\n");
                } else {
                    text.push_str(&format!("dir = {}\n", hex::encode(dir)));
                }
            }
        }
    }
    text
}

fn write_marker(repo: &Repo, marker: &Marker) -> Result<(), CliError> {
    let text = format_marker(marker);
    let dir = repo.workspace_dir();
    let target = marker_path(repo);
    let (temp, mut f) = pqvcs_cli_core::temp_name::create_prefixed_temp_file(
        dir,
        pqvcs_cli_core::temp_name::CHECKOUT_PENDING_TEMP_PREFIX,
    )
    .map_err(|(path, e)| CliError::io(path, e))?;
    let written = f.write_all(text.as_bytes()).and_then(|()| f.sync_all());
    drop(f);
    let renamed =
        written.and_then(|()| pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target));
    if let Err(e) = renamed {
        // Best effort: the temporary file is ours and useless now.
        let _ = fs::remove_file(&temp);
        return Err(CliError::io(target.as_path(), e));
    }
    flush_dir(dir)
}

/// Writes `.ord/checkout-pending` naming the source and target Trees, flushed,
/// before the command appends its Operation (Requirement 9.7).
///
/// The text is `from = <Object_ID>`, `to = <Object_ID>`, `nonce = <hex>`, and
/// `dirty = pending` (updated to `dirty = planned` with planned parent
/// directories before Step 4 mutates the working copy), one per line, with LF
/// endings. It is written to a temporary file and renamed into place.
pub fn begin(repo: &Repo, from: &ObjectId, to: &ObjectId) -> Result<(), CliError> {
    let marker = Marker {
        from: from.clone(),
        to: to.clone(),
        nonce: Some(random_hex()?),
        dirty: MarkerDirty::Pending,
    };
    write_marker(repo, &marker)?;
    fault::hit(Point::MarkerWritten)
}

/// Validates `.ord/checkout-pending` read-only (`Ok(false)` absent, `Ok(true)` valid).
pub fn validate_marker(repo: &Repo) -> Result<bool, CliError> {
    read_marker(repo).map(|m| m.is_some())
}
fn read_marker(repo: &Repo) -> Result<Option<Marker>, CliError> {
    let path = marker_path(repo);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CliError::io(path.as_path(), e)),
    };
    parse_marker(&bytes)
        .map(Some)
        .ok_or_else(|| CliError::corrupt_local_metadata(&path, "corrupt checkout-pending"))
}

fn valid_marker_dir(rel: &[u8]) -> bool {
    rel.split(|&b| b == b'/')
        .all(|c| !c.is_empty() && c != b"." && c != b".." && !c.contains(&b'\0'))
}

#[doc(hidden)]
pub fn parse_marker(bytes: &[u8]) -> Option<Marker> {
    let text = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
    let mut lines = text.split('\n').peekable();
    let from = ObjectId::parse(lines.next()?.strip_prefix("from = ")?).ok()?;
    let to = ObjectId::parse(lines.next()?.strip_prefix("to = ")?).ok()?;
    let nonce = if let Some(line) = lines.peek().copied() {
        if let Some(hex) = line.strip_prefix("nonce = ") {
            lines.next();
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            Some(hex.to_string())
        } else {
            None
        }
    } else {
        None
    };
    let dirty = match lines.next() {
        None => MarkerDirty::Legacy,
        Some("dirty = pending") => {
            if lines.next().is_some() {
                return None;
            }
            MarkerDirty::Pending
        }
        Some("dirty = planned") => {
            let mut dirs = BTreeSet::new();
            for line in lines {
                let spec = line.strip_prefix("dir = ")?;
                let dir = if spec == "." {
                    Vec::new()
                } else {
                    if spec.is_empty() {
                        return None;
                    }
                    let decoded = hex::decode(spec).ok()?;
                    if !valid_marker_dir(&decoded) {
                        return None;
                    }
                    decoded
                };
                dirs.insert(dir);
            }
            MarkerDirty::Planned(dirs)
        }
        Some(_) => return None,
    };
    Some(Marker {
        from,
        to,
        nonce,
        dirty,
    })
}

fn remove_marker(repo: &Repo) -> Result<(), CliError> {
    let path = marker_path(repo);
    match fs::remove_file(&path) {
        Ok(()) => flush_dir(repo.workspace_dir()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::io(path.as_path(), e)),
    }
}

/// Moves the Working_Copy from the Tree `from` to the Tree `to` (design.md,
/// "CLI: checkout"), then updates WC_State and removes the marker.
///
/// The command has already called [`begin`] and appended its Operation.
/// Rescue Operations are signed by `signer`; a Rescue_Revision's parent is
/// the Working_Copy_Change's Revision before that Operation.
pub fn checkout(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    from: &ObjectId,
    to: &ObjectId,
) -> Result<CheckoutReport, CliError> {
    checkout_with_state(repo, idx, signer, from, to, None).map(|(report, _)| report)
}

/// Same as [`checkout`], reusing an optional preloaded [`WcState`] and
/// returning the updated [`WcState`] alongside [`CheckoutReport`] so callers
/// can thread working-copy state across `prepare`, checkout, and `finish`
/// without decoding `.ord/wc-state` more than once.
pub fn checkout_with_state(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    from: &ObjectId,
    to: &ObjectId,
    wc_state: Option<WcState>,
) -> Result<(CheckoutReport, WcState), CliError> {
    fault::hit(Point::Started)?;
    let marker = read_marker(repo)?;
    run(
        repo,
        idx,
        signer.resolve()?,
        from,
        to,
        Mode::Normal,
        marker,
        wc_state,
    )
}

/// Finishes or discards a Checkout that a crash interrupted (Requirement
/// 9.8). With no marker, does nothing. See [`resume_report`].
pub fn resume(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    resume_report(repo, idx, signer).map(|_| ())
}

/// [`resume`], returning what the finished Checkout did, or `None` when
/// there was no marker or it was removed.
///
/// When the last Operation's View has the marker's target Tree, the
/// Operation was recorded, so the Checkout resumes: a path whose disk holds
/// its target entry is done, a path whose disk holds its source entry is
/// written after the same rescue pre-pass, and anything else is left for the
/// following Snapshot. Otherwise the Operation never was appended, no file
/// was changed, and the marker is removed.
pub fn resume_report(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<Option<CheckoutReport>, CliError> {
    let Some(marker) = read_marker(repo)? else {
        return Ok(None);
    };
    let recorded = match idx.current_view().cloned() {
        Some(view) => working_copy_tree(repo, &view)? == marker.to,
        None => false,
    };
    if !recorded {
        remove_marker(repo)?;
        return Ok(None);
    }
    let from = marker.from.clone();
    let to = marker.to.clone();
    let signer = signer.resolve()?;
    run(
        repo,
        idx,
        signer,
        &from,
        &to,
        Mode::Resume,
        Some(marker),
        None,
    )
    .map(|(report, _)| Some(report))
}

/// Tries each Pending_Path once more, before the command's Snapshot
/// (Requirement 9.6). A path whose disk content changed since it became
/// pending is the user's edit and is left to the Snapshot.
pub fn retry_pending(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    retry_pending_report(repo, idx, signer).map(|_| ())
}

/// [`retry_pending`], returning what it did.
pub fn retry_pending_report(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<CheckoutReport, CliError> {
    retry_pending_with_state(repo, idx, signer).map(|(report, _)| report)
}

/// [`retry_pending_report`], also returning the effective [`WcState`] so the
/// caller can pass it to the following scan without decoding `.ord/wc-state`
/// a second time.
pub fn retry_pending_with_state(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(CheckoutReport, Option<WcState>), CliError> {
    let Some(old) = WcState::load_optional(repo)? else {
        return Ok((CheckoutReport::default(), None));
    };
    let mut pending_removals: Vec<(Vec<u8>, ObjectId)> = Vec::new();
    let mut pending_writes: Vec<(Vec<u8>, Entry, ObjectId)> = Vec::new();
    for (p, r) in &old.records {
        if let PathState::Pending { wanted, disk, .. } = &r.state {
            match wanted {
                None => pending_removals.push((p.clone(), disk.clone())),
                Some(entry) => pending_writes.push((p.clone(), entry.clone(), disk.clone())),
            }
        }
    }
    let Some(view) = idx.current_view().cloned() else {
        return Ok((CheckoutReport::default(), Some(old)));
    };
    if pending_removals.is_empty() && pending_writes.is_empty() {
        return Ok((CheckoutReport::default(), Some(old)));
    }
    let signer = signer.resolve()?;
    pending_removals.sort_by(|a, b| depth(&b.0).cmp(&depth(&a.0)).then_with(|| b.0.cmp(&a.0)));
    pending_writes.sort_by(|a, b| depth(&a.0).cmp(&depth(&b.0)).then_with(|| a.0.cmp(&b.0)));

    let store = repo.store();
    let decoded_view = View::decode(&store.get(&view)?).map_err(KernelError::from)?;
    let parent = repo.workspace_working_copy(&decoded_view)?.clone();
    let tree = working_copy_tree(repo, &view)?;
    let to_unmat: BTreeSet<Vec<u8>> = old
        .records
        .iter()
        .filter(|(_, r)| matches!(r.state, PathState::Unmaterialized { .. }))
        .map(|(p, _)| p.clone())
        .collect();
    let cache = TreeCache::new(store);
    let mut ctx = Ctx::new(
        repo, idx, signer, old, parent, &tree, &tree, to_unmat, cache, false, None,
    )?;

    let mut removed_pending: Vec<Vec<u8>> = Vec::new();
    for (path, disk_id) in pending_removals {
        let disk = ctx.inspect(&path, true)?;
        let other_case = !disk.is_absent() && ctx.actual_disk_path(&path)?.is_some();
        if disk.is_absent() || other_case {
            ctx.next_remove(&path);
            removed_pending.push(path);
            continue;
        }
        if disk.content() != Some(&disk_id) {
            continue;
        }
        ctx.known.insert(path.clone(), disk_id);
        ctx.remove(&path)?;
        if !matches!(
            ctx.next_record(&path).map(|r| &r.state),
            Some(PathState::Pending { .. })
        ) {
            removed_pending.push(path);
        }
    }

    if !removed_pending.is_empty() {
        let mut empty_dirs: Vec<Vec<u8>> = Vec::new();
        for d in dirs_of(removed_pending.iter()) {
            if !ctx.has_materialized_to_dir(&d)? {
                empty_dirs.push(d);
            }
        }
        empty_dirs.sort_by(|a, b| depth(b).cmp(&depth(a)).then_with(|| b.cmp(a)));
        for dir in &empty_dirs {
            if ctx.remove_empty_dir(dir)? {
                ctx.note_listing(dir, false);
            }
        }
    }

    for (path, entry, disk_id) in pending_writes {
        let disk = ctx.inspect(&path, true)?;
        let other_case = !disk.is_absent() && ctx.actual_disk_path(&path)?.is_some();
        let unchanged = !other_case && disk.content() == Some(&disk_id);
        if unchanged {
            ctx.known.insert(path.clone(), disk_id);
        } else if !disk.is_absent() {
            continue;
        }
        ctx.write(&path, &entry)?;
    }

    if !removed_pending.is_empty() {
        let mut revisit: Vec<(Vec<u8>, Entry)> = ctx
            .next_records_iter()
            .filter_map(|(p, r)| match &r.state {
                PathState::Unmaterialized { entry, reason }
                    if (reason == reason::PATH_IN_THE_WAY
                        || reason == reason::DIRECTORY_IN_THE_WAY)
                        && removed_pending
                            .iter()
                            .any(|rem| is_below(p, rem) || is_below(rem, p)) =>
                {
                    Some((p.to_vec(), entry.clone()))
                }
                _ => None,
            })
            .collect();
        revisit.sort_by(|a, b| depth(&a.0).cmp(&depth(&b.0)).then_with(|| a.0.cmp(&b.0)));
        for (path, entry) in revisit {
            let disk = ctx.inspect(&path, true)?;
            if let Some(id) = disk.content()
                && ctx.is_stored(&path, id)
            {
                ctx.known.insert(path.clone(), id.clone());
            }
            ctx.write(&path, &entry)?;
        }
    }

    let (report, next) = ctx.into_report_and_state();
    next.save(repo)?;
    Ok((report, Some(next)))
}

/// The Tree of the active workspace's Working_Copy_Change in the View `view`.
fn working_copy_tree(repo: &Repo, view: &ObjectId) -> Result<ObjectId, CliError> {
    let view = View::decode(&repo.store().get(view)?).map_err(KernelError::from)?;
    let change = Change::decode(&repo.store().get(repo.workspace_working_copy(&view)?)?)
        .map_err(KernelError::from)?;
    Ok(change.tree)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Normal,
    Resume,
}

/// What the pre-pass decided for a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// The disk already holds the target entry.
    Done,
    /// Write or remove it.
    Proceed,
    /// Leave it for the following Snapshot.
    Left,
}

fn reason_of(p: Problem) -> Vec<u8> {
    p.reason().as_bytes().to_vec()
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn load_flat(
    store: &dyn ObjectStore,
    tree: &ObjectId,
) -> Result<(Tree, BTreeMap<Vec<u8>, Entry>), CliError> {
    let root = Tree::decode(&store.get(tree)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(store, &root, &mut flat, None, EmptyDirs::Omit)?;
    Ok((root, flat))
}

/// Puts `entry` at `path`, removing entries below it and leaf entries above it.
#[cfg(debug_assertions)]
pub fn put_path(map: &mut BTreeMap<Vec<u8>, Entry>, path: Vec<u8>, entry: Entry) {
    let (start, end) = descendant_bounds(&path);
    let below: Vec<Vec<u8>> = map
        .range((Included(start), Excluded(end)))
        .map(|(k, _)| k.clone())
        .collect();
    for k in below {
        map.remove(&k);
    }
    for a in ancestors(&path) {
        map.remove(a);
    }
    map.insert(path, entry);
}

/// Whether `path` is strictly below `dir`.
fn is_below(path: &[u8], dir: &[u8]) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.first() == Some(&b'/'))
}

fn descendant_bounds(path: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut start = path.to_vec();
    start.push(b'/');
    let mut end = path.to_vec();
    end.push(b'0');
    (start, end)
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn drop_records(records: &mut WcRecords, path: &[u8]) {
    if legacy_drop::enabled() {
        legacy_drop::drop_records(records, path);
        return;
    }
    note_key_probe();
    records.remove(path);
    let (start, end) = descendant_bounds(path);
    let range = records.range_indices((Included(start.as_slice()), Excluded(end.as_slice())));
    for _ in range.clone() {
        note_key_scan();
        note_key_probe();
    }
    if !range.is_empty() {
        records.drain_indices(range);
    }
    for a in ancestors(path) {
        note_key_probe();
        records.remove(a);
    }
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn drop_records_keeping(
    records: &mut WcRecords,
    path: &[u8],
    keep: impl Fn(&WcRecord) -> bool,
) {
    if legacy_drop::enabled() {
        legacy_drop::drop_records_keeping(records, path, keep);
        return;
    }
    note_key_probe();
    records.remove(path);
    let (start, end) = descendant_bounds(path);
    let range = records.range_indices((Included(start.as_slice()), Excluded(end.as_slice())));
    records.retain_in_indices(range, |_, r| {
        note_key_scan();
        let kept = keep(r);
        if !kept {
            note_key_probe();
        }
        kept
    });
    for a in ancestors(path) {
        note_key_probe();
        if records.get(a).is_some_and(|r| !keep(r)) {
            records.remove(a);
        }
    }
}

#[cfg(debug_assertions)]
#[inline]
fn note_conflict_render() {
    conflict_render_probe::note_render();
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod conflict_render_probe {
    use std::cell::Cell;

    thread_local! {
        static RENDERS: Cell<u64> = const { Cell::new(0) };
    }

    pub fn reset() {
        RENDERS.with(|r| r.set(0));
    }

    pub(super) fn note_render() {
        RENDERS.with(|r| r.set(r.get().saturating_add(1)));
    }

    pub fn count() -> u64 {
        RENDERS.with(Cell::get)
    }
}

#[cfg(debug_assertions)]
#[inline]
fn note_key_scan() {
    drop_probe::note_scan();
}

#[cfg(not(debug_assertions))]
#[inline]
fn note_key_scan() {}

#[cfg(debug_assertions)]
#[inline]
fn note_key_probe() {
    drop_probe::note_probe();
}

#[cfg(not(debug_assertions))]
#[inline]
fn note_key_probe() {}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod drop_probe {
    use std::cell::Cell;

    thread_local! {
        static SCANNED: Cell<u64> = const { Cell::new(0) };
        static PROBES: Cell<u64> = const { Cell::new(0) };
    }

    pub fn reset() {
        SCANNED.with(|c| c.set(0));
        PROBES.with(|c| c.set(0));
    }

    pub fn note_scan() {
        SCANNED.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub fn note_probe() {
        PROBES.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub fn counts() -> (u64, u64) {
        (SCANNED.with(Cell::get), PROBES.with(Cell::get))
    }
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod legacy_drop {
    use std::cell::Cell;

    use crate::wc::state::{WcRecord, WcRecords};

    use super::{ancestors, is_below};

    thread_local! {
        static ENABLED: Cell<bool> = const { Cell::new(false) };
    }

    pub fn set(enabled: bool) {
        ENABLED.with(|e| e.set(enabled));
    }

    pub fn enabled() -> bool {
        ENABLED.with(Cell::get)
    }

    pub fn drop_records(records: &mut WcRecords, path: &[u8]) {
        let below: Vec<Vec<u8>> = records
            .keys()
            .filter(|k| {
                super::note_key_scan();
                k.as_slice() == path || is_below(k, path)
            })
            .cloned()
            .collect();
        for k in below {
            super::note_key_probe();
            records.remove(&k);
        }
        for a in ancestors(path) {
            super::note_key_probe();
            records.remove(a);
        }
    }

    pub fn drop_records_keeping(
        records: &mut WcRecords,
        path: &[u8],
        keep: impl Fn(&WcRecord) -> bool,
    ) {
        let below: Vec<Vec<u8>> = records
            .iter()
            .filter(|(k, r)| {
                super::note_key_scan();
                k.as_slice() == path || (is_below(k, path) && !keep(r))
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in below {
            super::note_key_probe();
            records.remove(&k);
        }
        for a in ancestors(path) {
            super::note_key_probe();
            if records.get(a).is_some_and(|r| !keep(r)) {
                records.remove(a);
            }
        }
    }
}

/// Every proper ancestor directory of `path`, shallowest first.
fn ancestors(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'/')
        .filter_map(|(i, _)| path.get(..i))
}

fn depth(path: &[u8]) -> usize {
    path.iter().filter(|&&b| b == b'/').count()
}

/// The parent of `path` and its last component.
fn split_last(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(i) => (
            path.get(..i).unwrap_or_default(),
            path.get(i.saturating_add(1)..).unwrap_or_default(),
        ),
        None => (b"", path),
    }
}

/// Every directory that holds one of `paths`.
fn dirs_of<'a>(paths: impl Iterator<Item = &'a Vec<u8>>) -> BTreeSet<Vec<u8>> {
    let mut dirs = BTreeSet::new();
    for p in paths {
        for a in ancestors(p) {
            dirs.insert(a.to_vec());
        }
    }
    dirs
}

/// One component as an OS name: raw bytes on non-macOS Unix; valid UTF-8 on
/// macOS (APFS rejects non-UTF-8 with `EILSEQ`); elsewhere UTF-8 that
/// Windows can hold as written (Requirement 10.2), else `None`.
#[cfg(unix)]
pub fn os_name_for_unix(c: &[u8], is_macos: bool) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    if is_hfs_repository_alias(c) || (is_macos && std::str::from_utf8(c).is_err()) {
        return None;
    }
    Some(OsStr::from_bytes(c))
}

#[cfg(unix)]
fn os_name(c: &[u8]) -> Option<&OsStr> {
    os_name_for_unix(c, cfg!(target_os = "macos"))
}

#[cfg(not(unix))]
fn os_name(c: &[u8]) -> Option<&OsStr> {
    if is_hfs_repository_alias(c) || windows_name_problem(c).is_some() {
        return None;
    }
    std::str::from_utf8(c).ok().map(OsStr::new)
}

/// `root` joined with each component of `rel`, or `None` when a component
/// can't be named on this platform (then nothing of the Tree's is there).
/// Components are pushed one at a time, so no separator inside one is ever
/// parsed; Tree names never hold `/`, `.` or `..` (`check_entry_name`).
pub fn abs_path(root: &Path, rel: &[u8]) -> Option<PathBuf> {
    let mut p = root.to_path_buf();
    for c in rel.split(|&b| b == b'/') {
        p.push(os_name(c)?);
    }
    Some(p)
}

/// A name as Tree bytes, or `None` where the platform's name isn't Unicode.
#[cfg(unix)]
pub fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

/// A name as Tree bytes, or `None` where the platform's name isn't Unicode.
#[cfg(not(unix))]
pub fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}

/// Indices of names that lose a case or Unicode-normalization clash in a
/// single directory: each group of names with one [`NameFolding::key`]
/// keeps its first name in byte order, and the others are returned.
pub fn clash_losers(names: &[&[u8]], folding: NameFolding) -> BTreeSet<usize> {
    let mut order: Vec<usize> = (0..names.len()).collect();
    order.sort_by_key(|&i| (names.get(i).copied().unwrap_or_default(), i));
    let mut seen = BTreeSet::new();
    let mut losers = BTreeSet::new();
    for i in order {
        let key = folding.key(names.get(i).copied().unwrap_or_default());
        if !seen.insert(key) {
            losers.insert(i);
        }
    }
    losers
}

/// Whether `a` and `b` are one directory entry reached by two spellings.
#[cfg(unix)]
pub fn same_entry(a: &Path, b: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let (a, b) = match (fs::symlink_metadata(a), fs::symlink_metadata(b)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}

/// Whether `a` and `b` are one directory entry reached by two spellings (Windows fallback).
#[cfg(not(unix))]
pub fn same_entry(a: &Path, b: &Path) -> io::Result<bool> {
    let (a, b) = match (fs::symlink_metadata(a), fs::symlink_metadata(b)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };
    Ok(a.file_type() == b.file_type()
        && a.len() == b.len()
        && a.modified().ok() == b.modified().ok()
        && a.created().ok() == b.created().ok())
}

/// A real directory: not a symlink, junction or other link std reports as one.
pub fn is_real_dir(m: &Metadata) -> bool {
    m.file_type().is_dir() && !m.file_type().is_symlink()
}

/// Whether `name` contains an 8.3 short-name tilde-digit pattern (`~[0-9]`).
#[cfg(any(windows, debug_assertions))]
fn has_short_name_pattern(name: &[u8]) -> bool {
    name.windows(2)
        .any(|w| matches!(w, [b'~', d] if d.is_ascii_digit()))
}

/// Whether `listing` contains any entry matching `name` under NTFS case folding
/// (`portable::fold_key`, which folds case on the original spelling without
/// normalizing).
#[cfg(any(windows, debug_assertions))]
pub fn listing_has_folded_name(listing: &Listing, folding: NameFolding, name: &[u8]) -> bool {
    let key = crate::wc::portable::fold_key(name);
    if folding.case && !folding.normalization.insensitive() {
        // `folding.key` is identical to `portable::fold_key`, so `listing` is
        // already indexed by `key`.
        return listing.get(&key).is_some_and(|names| !names.is_empty());
    }
    // On volumes with per-directory case sensitivity or normalization
    // differences, `folding.key` does not match `portable::fold_key`; scan the
    // cached listing entries in memory.
    listing
        .values()
        .flatten()
        .any(|n| crate::wc::portable::fold_key(n) == key)
}

/// Access denied or a sharing violation (Requirement 9.5).
fn is_busy(e: &io::Error) -> bool {
    pqvcs_kernel::atomic_rename::is_busy_error(e)
}

/// Creating a symlink failed for lack of privilege (Windows
/// `ERROR_PRIVILEGE_NOT_HELD`, or access denied).
#[cfg(windows)]
fn no_link_privilege(e: &io::Error) -> bool {
    e.raw_os_error() == Some(1314) || e.kind() == io::ErrorKind::PermissionDenied
}

fn random_hex() -> Result<String, KernelError> {
    let id = ChangeId::random()?;
    Ok(hex::encode(id.0.get(..6).unwrap_or_default()))
}

/// `.<name>.ord-tmp-<nonce>-<seq>` next to `abs`; the name is cut to 64
/// bytes (on a character boundary) so the temporary name stays within 255.
fn temp_path_with(abs: &Path, nonce: &str, seq: u64) -> PathBuf {
    let parent = abs.parent().unwrap_or(Path::new("."));
    let name = abs
        .file_name()
        .map(OsStr::to_string_lossy)
        .unwrap_or_default();
    let name = name.get(..name.floor_char_boundary(64)).unwrap_or_default();
    parent.join(format!(".{name}.ord-tmp-{nonce}-{seq}"))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn temp_path(abs: &Path) -> io::Result<PathBuf> {
    let nonce = random_hex().map_err(io::Error::other)?;
    Ok(temp_path_with(abs, &nonce, 1))
}

/// Sets (or clears) the owner execute bit, with group and other execute
/// where they can read (Requirement 9.9).
#[cfg(unix)]
fn set_exec(f: &File, exec: bool) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = f.metadata()?.permissions();
    let mode = perm.mode();
    let mode = if exec {
        mode | ((mode & 0o444) >> 2)
    } else {
        mode & !0o111
    };
    perm.set_mode(mode);
    f.set_permissions(perm)
}

#[cfg(not(unix))]
fn set_exec(_f: &File, _exec: bool) -> io::Result<()> {
    Ok(())
}

/// Whether the link `m` is a Windows directory link (or junction), which
/// `remove_dir` removes; the link itself, never its target.
#[cfg(windows)]
fn is_dir_link(m: &Metadata) -> bool {
    use std::os::windows::fs::FileTypeExt;
    m.file_type().is_symlink_dir()
}

#[cfg(not(windows))]
fn is_dir_link(_m: &Metadata) -> bool {
    false
}

/// Removes the file or link at `abs`: the link itself, never what it names.
fn remove_entry(abs: &Path, dir_link: bool) -> io::Result<()> {
    if dir_link {
        fs::remove_dir(abs)
    } else {
        fs::remove_file(abs)
    }
}

/// What a path's directory entry looked like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stat {
    /// 0 nothing, 1 file, 2 link, 3 directory, 4 other.
    kind: u8,
    len: u64,
    mtime: u64,
    readonly: bool,
}

impl Stat {
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    fn of(m: &Metadata) -> Self {
        let ft = m.file_type();
        let kind = if ft.is_symlink() {
            2
        } else if ft.is_dir() {
            3
        } else if ft.is_file() {
            1
        } else {
            4
        };
        Self {
            kind,
            len: m.len(),
            mtime: mtime_ns(m),
            readonly: m.permissions().readonly(),
        }
    }
}

/// What the disk holds at a path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Disk {
    /// Nothing, or a path this platform can't name.
    Absent,
    /// This ancestor is not a real directory, so nothing of ours is below it.
    Blocked(Vec<u8>),
    /// An 8.3 short name of another entry, or a path through one.
    #[cfg_attr(unix, allow(dead_code))]
    Alias,
    /// A real directory.
    Dir(Stat),
    /// A regular file. `content` is `None` when it couldn't be read or stored.
    File {
        stat: Stat,
        content: Option<ObjectId>,
        exec: bool,
    },
    /// A symlink or junction; `content` is its stored target text.
    Link {
        stat: Stat,
        content: Option<ObjectId>,
        dir_link: bool,
    },
    /// A socket, device, FIFO or anything else.
    Other(Stat),
}

impl Disk {
    fn content(&self) -> Option<&ObjectId> {
        match self {
            Self::File { content, .. } | Self::Link { content, .. } => content.as_ref(),
            _ => None,
        }
    }

    /// Nothing of the Tree's can be here.
    fn is_absent(&self) -> bool {
        matches!(self, Self::Absent | Self::Blocked(_) | Self::Alias)
    }
}

/// One directory's listed names, grouped by fold key.
pub type Listing = HashMap<Vec<u8>, Vec<Vec<u8>>>;

/// Result of staging a symlink: `(temp_path, is_dir_link, fallback_pending_sync)`.
type StagedLink = (PathBuf, bool, PendingSync);

/// Cached rendered conflict payload: `Some((stored_id, bytes))` or `None` when
/// the conflict renders to no file on disk.
type RenderedConflict = Option<(ObjectId, Rc<[u8]>)>;

/// One Checkout's working state.
#[allow(missing_debug_implementations)]
pub struct Ctx<'a> {
    repo: &'a Repo,
    idx: &'a mut OpIndex,
    signer: &'a Signer,
    params: ChunkerParams,
    /// WC_State as loaded: what is stored for each path.
    old: WcState,
    /// Delta overlay applied to `old` before saving the updated `WcState`.
    /// `Some(record)` inserts/replaces a record; `None` removes it.
    next_delta: BTreeMap<Vec<u8>, Option<WcRecord>>,
    /// For each path, the stored content of what the disk holds now.
    known: HashMap<Vec<u8>, ObjectId>,
    /// The Rescue_Revisions' parent.
    parent: ObjectId,
    /// The source Tree root: the base of every Rescue_Revision.
    from_root: ObjectId,
    /// The target Tree root.
    to_root: ObjectId,
    /// Unmaterialized target prefixes excluded from target directory queries.
    to_unmat: BTreeSet<Vec<u8>>,
    /// Shared TreeCache for diff-scoped tree queries and incremental rescue splicing.
    cache: TreeCache<'a>,
    /// Whether to wait and retry on access denied and sharing violations.
    retry: bool,
    #[doc(hidden)]
    pub report: CheckoutReport,
    done: usize,
    /// How names compare on this disk (the case and normalization probes).
    pub folding: NameFolding,
    /// For disks that fold names: per directory, the listed names by their
    /// fold key, read once and kept up to date as this Checkout changes it.
    listings: HashMap<Vec<u8>, Listing>,
    /// For disks that fold names: each recorded disk content by the fold key
    /// of its path, lazily populated on the first folded lookup miss in
    /// `is_stored`.
    pub folded: Option<HashMap<Vec<u8>, Vec<ObjectId>>>,
    /// Per-checkout cache of rendered conflict payloads keyed by conflict
    /// `ObjectId`, so each conflict renders at most once across pre-pass,
    /// record creation, and Step 4 staging.
    conflict_renders: HashMap<ObjectId, RenderedConflict>,
    /// Per-checkout token embedded in staged temp names.
    temp_nonce: String,
    /// Monotonic counter for temp names within this checkout.
    temp_seq: u64,
    /// Working-copy directories whose entries this checkout changed. They are
    /// flushed before WC_State and marker removal may commit the checkout.
    pub dirty_dirs: BTreeSet<PathBuf>,
    /// Active `.ord/checkout-pending` marker while Step 4 runs, so a directory
    /// recreated after planning persists its parent before `create_dir`.
    marker: Option<Marker>,
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub listing_reads: usize,
    #[cfg(all(debug_assertions, unix))]
    #[doc(hidden)]
    pub other_alias_checks: usize,
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub force_link_fallback: bool,
    /// Handle to the lazily initialized process-wide bounded worker pool for
    /// fallback/non-Linux file and directory syncs.
    pub sync_pool: SyncPool,
    /// On Linux, whether `syncfs(2)` batch barriers are still enabled for this
    /// checkout. Flipped to `false` if the kernel/sandbox returns `ENOSYS` or
    /// `EPERM`.
    #[cfg(target_os = "linux")]
    syncfs_enabled: bool,
    /// Bounded cache of verified parent directory FDs (Unix).
    #[cfg(unix)]
    pub dir_cache: dir_cache::DirFdCache,
    /// Bounded cache of verified ancestor paths (non-Unix).
    #[cfg(not(unix))]
    pub dir_cache: dir_cache::DirCache,
    /// Step 3 file fingerprints for regular files read during this checkout.
    #[cfg(any(unix, windows))]
    prepass_files: HashMap<Vec<u8>, dir_cache::PrepassFile>,
    /// Wall-clock timestamp captured before Step 3 begins, used as the
    /// conservative racy-clean reference for single-read Step 4 rechecks.
    #[cfg(any(unix, windows))]
    observed_ns: u64,
    /// Remaining Step 4 staging uses per target `ObjectId` so cached blobs can
    /// serve duplicate paths and be freed immediately after their last use.
    remaining_blob_uses: HashMap<ObjectId, usize>,
}

impl<'a> Ctx<'a> {
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn new(
        repo: &'a Repo,
        idx: &'a mut OpIndex,
        signer: &'a Signer,
        old: WcState,
        parent: ObjectId,
        from: &ObjectId,
        to: &ObjectId,
        to_unmat: BTreeSet<Vec<u8>>,
        cache: TreeCache<'a>,
        retry: bool,
        temp_nonce: Option<String>,
    ) -> Result<Self, CliError> {
        let folding = repo.config().name_folding();
        let temp_nonce = match temp_nonce {
            Some(n) => n,
            None => random_hex()?,
        };
        #[cfg(unix)]
        let dir_cache =
            dir_cache::DirFdCache::new(repo.root(), dir_cache::configured_dir_fd_cache_cap())?;
        #[cfg(not(unix))]
        let dir_cache = dir_cache::DirCache::new(folding);
        Ok(Self {
            repo,
            idx,
            signer,
            params: ChunkerParams::default(),
            old,
            next_delta: BTreeMap::new(),
            known: HashMap::new(),
            parent,
            from_root: from.clone(),
            to_root: to.clone(),
            to_unmat,
            cache,
            retry,
            report: CheckoutReport::default(),
            done: 0,
            folding,
            listings: HashMap::new(),
            folded: None,
            conflict_renders: HashMap::new(),
            temp_nonce,
            temp_seq: 0,
            dirty_dirs: BTreeSet::new(),
            marker: None,
            #[cfg(debug_assertions)]
            listing_reads: 0,
            #[cfg(all(debug_assertions, unix))]
            other_alias_checks: 0,
            #[cfg(debug_assertions)]
            force_link_fallback: false,
            sync_pool: SyncPool::shared(),
            #[cfg(target_os = "linux")]
            syncfs_enabled: true,
            dir_cache,
            #[cfg(any(unix, windows))]
            prepass_files: HashMap::new(),
            #[cfg(any(unix, windows))]
            observed_ns: dir_cache::now_ns(),
            remaining_blob_uses: HashMap::new(),
        })
    }

    fn has_materialized_to_dir(&mut self, dir: &[u8]) -> Result<bool, CliError> {
        self.cache
            .has_descendant_not_under(&self.to_root, dir, EmptyDirs::Omit, &self.to_unmat)
    }

    fn root(&self) -> &Path {
        self.repo.root()
    }

    fn temp_path(&mut self, abs: &Path) -> PathBuf {
        self.temp_seq = self.temp_seq.saturating_add(1);
        temp_path_with(abs, &self.temp_nonce, self.temp_seq)
    }

    /// Notes that the directory entry `path` was created, renamed or removed.
    fn note_dirty_parent(&mut self, path: &Path) {
        if let Some(parent) = path.parent() {
            self.dirty_dirs.insert(parent.to_path_buf());
        }
    }

    /// Ensures the relative parent of `rel` is durably recorded in the checkout
    /// marker before Step 4 creates or replaces `rel` (for example, when an
    /// empty directory disappeared after `planned_dirty_dirs` ran).
    fn persist_dirty_parent(&mut self, rel: &[u8]) -> Result<(), CliError> {
        let Some(marker) = self.marker.as_mut() else {
            return Ok(());
        };
        if let MarkerDirty::Planned(dirs) = &mut marker.dirty {
            let parent = split_last(rel).0.to_vec();
            if dirs.insert(parent) {
                write_marker(self.repo, marker)?;
            }
        }
        Ok(())
    }

    /// Notes `rel` (`b""` for the working-copy root) if it and every ancestor
    /// along it are still real directories on disk (never following a symlink).
    fn note_surviving_dir(&mut self, rel: &[u8]) -> Result<(), CliError> {
        let mut cur = self.root().to_path_buf();
        if rel.is_empty() {
            self.dirty_dirs.insert(cur);
            return Ok(());
        }
        for comp in rel.split(|&b| b == b'/') {
            let Some(os) = os_name(comp) else {
                return Ok(());
            };
            cur.push(os);
            match fs::symlink_metadata(&cur) {
                Ok(metadata) if is_real_dir(&metadata) => {}
                Ok(_) => return Ok(()),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(());
                }
                Err(e) => return Err(CliError::io(cur.as_path(), e)),
            }
        }
        self.dirty_dirs.insert(cur);
        Ok(())
    }

    /// Notes the working-copy root and every surviving real ancestor directory
    /// of `rel`. Legacy fallback on resume when a marker predates persisted
    /// planned dirty directories.
    fn note_surviving_ancestors(&mut self, rel: &[u8]) -> Result<(), CliError> {
        let (parent, _) = split_last(rel);
        let mut cur = self.root().to_path_buf();
        self.dirty_dirs.insert(cur.clone());
        if parent.is_empty() {
            return Ok(());
        }
        for comp in parent.split(|&b| b == b'/') {
            let Some(os) = os_name(comp) else {
                break;
            };
            cur.push(os);
            match fs::symlink_metadata(&cur) {
                Ok(metadata) if is_real_dir(&metadata) => {
                    self.dirty_dirs.insert(cur.clone());
                }
                Ok(_) => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(CliError::io(cur.as_path(), e)),
            }
        }
        Ok(())
    }

    /// Returns the cached directory listing for `parent`, reading it from disk
    /// at most once and keeping it indexed by `self.folding.key`.
    fn ensure_listing(&mut self, parent: &[u8]) -> Result<Option<&Listing>, CliError> {
        if !self.listings.contains_key(parent) {
            let root = self.root();
            let abs = if parent.is_empty() {
                Some(root.to_path_buf())
            } else {
                abs_path(root, parent)
            };
            let mut names = HashMap::new();
            if let Some(abs) = abs {
                #[cfg(debug_assertions)]
                {
                    self.listing_reads = self.listing_reads.saturating_add(1);
                }
                match fs::read_dir(&abs) {
                    Ok(rd) => {
                        for e in rd {
                            let e = e.map_err(|e| CliError::io(abs.as_path(), e))?;
                            if let Some(n) = os_bytes(&e.file_name()) {
                                let names: &mut Vec<Vec<u8>> =
                                    names.entry(self.folding.key(&n)).or_default();
                                names.push(n);
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(CliError::io(abs.as_path(), e)),
                }
            }
            self.listings.insert(parent.to_vec(), names);
        }
        Ok(self.listings.get(parent))
    }

    /// The name the disk lists for `path` on a disk that folds names, when it
    /// differs from the last component of `path` but has the same fold key.
    /// `None` when the disk lists the exact name.
    fn other_case_name(&mut self, path: &[u8]) -> Result<Option<Vec<u8>>, CliError> {
        let (parent, name) = split_last(path);
        let key = self.folding.key(name);
        let listed = self.ensure_listing(parent)?.and_then(|m| m.get(&key));
        Ok(match listed {
            Some(names) if !names.iter().any(|n| n.as_slice() == name) => names.first().cloned(),
            _ => None,
        })
    }

    /// On a case-insensitive disk, returns the actual on-disk relative path
    /// for `path` when any component differs in case; `None` when every
    /// component matches `path` exactly (or on case-sensitive disks).
    fn actual_disk_path(&mut self, path: &[u8]) -> Result<Option<Vec<u8>>, CliError> {
        if !self.folding.any() {
            return Ok(None);
        }
        let mut actual = Vec::new();
        let mut differed = false;
        for c in path.split(|&b| b == b'/') {
            let probe = join(&actual, c);
            let comp = match self.other_case_name(&probe)? {
                Some(other) => {
                    differed = true;
                    other
                }
                None => c.to_vec(),
            };
            actual = join(&actual, &comp);
        }
        Ok(differed.then_some(actual))
    }

    /// The relative path of another listed spelling of `path` (see
    /// [`Self::other_case_name`]) that is the very entry answering at `abs`.
    fn other_alias_of(&mut self, path: &[u8], abs: &Path) -> Result<Option<Vec<u8>>, CliError> {
        #[cfg(all(debug_assertions, unix))]
        {
            self.other_alias_checks = self.other_alias_checks.saturating_add(1);
        }
        let Some(other) = self.other_case_name(path)? else {
            return Ok(None);
        };
        let (parent, _) = split_last(path);
        let other = join(parent, &other);
        let Some(other_abs) = abs_path(self.root(), &other) else {
            return Ok(None);
        };
        let same = same_entry(abs, &other_abs).map_err(|e| CliError::io(abs, e))?;
        Ok(same.then_some(other))
    }

    /// Keeps the listing of `path`'s directory up to date: `Some(name)` after
    /// writing it, `None` after removing it.
    pub fn note_listing(&mut self, path: &[u8], present: bool) {
        let (parent, name) = split_last(path);
        let key = self.folding.key(name);
        if let Some(m) = self.listings.get_mut(parent) {
            let names = m.entry(key.clone()).or_default();
            let exact = names.iter().position(|n| n.as_slice() == name);
            match (present, exact) {
                (true, None) => names.push(name.to_vec()),
                (true, Some(_)) => {}
                (false, Some(i)) => {
                    names.remove(i);
                }
                // Removing a name the disk didn't list removed what answered to it.
                (false, None) => names.clear(),
            }
            if names.is_empty() {
                m.remove(&key);
            }
        }
    }

    fn store(&self) -> &'a dyn ObjectStore {
        self.repo.store()
    }

    /// The recorded `ObjectId` for `path` when its kind, size, and non-zero
    /// mtime still match the disk entry (fallback when a file cannot be read).
    fn recorded_content_in(
        old: &WcState,
        path: &[u8],
        len: u64,
        mtime: u64,
        link: bool,
    ) -> Option<ObjectId> {
        old.records.get(path).and_then(|r| {
            let rec_link = matches!(
                r.state,
                PathState::Normal(Entry {
                    kind: EntryKind::Symlink,
                    ..
                })
            );
            let same = r.size == len && r.mtime_ns == mtime && r.mtime_ns != 0;
            let id = r.state.disk_content()?;
            (rec_link == link && same).then(|| id.clone())
        })
    }

    /// Stores the content of the file or link at `abs`, always read from
    /// disk: Checkout replaces or removes what it looks at, so WC_State's
    /// size and modification time can't stand in for the bytes (a rewrite
    /// that keeps both would be lost unrescued). Only when the file can't be
    /// read (another program holds it), so it can't change unseen, does a
    /// record whose size and modification time still match give the content.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    fn content_with_store(
        &self,
        store: &dyn ObjectStore,
        path: &[u8],
        abs: &Path,
        m: &Metadata,
        link: bool,
    ) -> Result<Option<ObjectId>, CliError> {
        let recorded = Self::recorded_content_in(&self.old, path, m.len(), mtime_ns(m), link);
        let data = if link {
            fs::read_link(abs)
                .ok()
                .and_then(|t| os_bytes(t.as_os_str()))
        } else {
            dir_cache::note_file_read();
            fs::read(abs).ok()
        };
        match data {
            Some(d) => Ok(Some(store_file(
                store,
                self.repo.config().hash,
                &d,
                &self.params,
            )?)),
            None => Ok(recorded),
        }
    }

    /// Whether `path` is another entry's 8.3 short name (Requirement 10.2):
    /// its leaf holds `~` and a digit, something answers to it, and the cached
    /// directory listing holds no entry with that NTFS-folded long name.
    #[cfg(any(windows, debug_assertions))]
    pub fn is_short_alias(&mut self, path: &[u8]) -> Result<bool, CliError> {
        let (parent, name) = split_last(path);
        if !has_short_name_pattern(name) {
            return Ok(false);
        }
        let Some(os) = os_name(name) else {
            return Ok(false);
        };
        let parent_abs = if parent.is_empty() {
            self.root().to_path_buf()
        } else {
            let Some(abs) = abs_path(self.root(), parent) else {
                return Ok(false);
            };
            abs
        };
        match fs::symlink_metadata(parent_abs.join(os)) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(CliError::io(parent_abs.as_path(), e)),
        }
        let folding = self.folding;
        let found = self
            .ensure_listing(parent)?
            .is_some_and(|listing| listing_has_folded_name(listing, folding, name));
        Ok(!found)
    }

    /// Whether the existing entry at `path` answers to an 8.3 short name of
    /// another entry (Windows only).
    #[cfg(windows)]
    fn is_alias(&mut self, path: &[u8]) -> Result<bool, CliError> {
        self.is_short_alias(path)
    }

    /// Whether the existing entry at `path` answers to an 8.3 short name of
    /// another entry (Windows only).
    #[cfg(all(not(unix), not(windows)))]
    fn is_alias(&mut self, _path: &[u8]) -> Result<bool, CliError> {
        Ok(false)
    }
    /// The content a conflict entry writes, as stored, or `None` for no file.
    fn conflict_content(&mut self, target: &ObjectId) -> Result<RenderedConflict, CliError> {
        let store = self.repo.store();
        self.conflict_content_with_store(store, target)
    }

    fn conflict_content_with_store(
        &mut self,
        store: &dyn ObjectStore,
        target: &ObjectId,
    ) -> Result<RenderedConflict, CliError> {
        if let Some(cached) = self.conflict_renders.get(target) {
            return Ok(cached.clone());
        }
        #[cfg(debug_assertions)]
        note_conflict_render();
        let c = MultiConflict::decode_any(&store.get(target)?).map_err(KernelError::from)?;
        let rendered = match conflict::render_multi(store, &c)? {
            Some(bytes) => {
                let id = store_file(store, self.repo.config().hash, &bytes, &self.params)?;
                Some((id, Rc::<[u8]>::from(bytes)))
            }
            None => None,
        };
        self.conflict_renders
            .insert(target.clone(), rendered.clone());
        Ok(rendered)
    }

    /// Whether `disk` holds `entry` (`None`: nothing). `exact` also compares
    /// the execute bit where the platform has one.
    fn holds_with_store(
        &mut self,
        store: &dyn ObjectStore,
        disk: &Disk,
        entry: Option<&Entry>,
        exact: bool,
    ) -> Result<bool, CliError> {
        let Some(e) = entry else {
            return Ok(matches!(
                disk,
                Disk::Absent | Disk::Blocked(_) | Disk::Alias | Disk::Dir(_)
            ));
        };
        Ok(match (e.kind, disk) {
            (
                EntryKind::File | EntryKind::Executable,
                Disk::File {
                    content: Some(id),
                    exec,
                    ..
                },
            ) => {
                *id == e.target
                    && (!exact || !cfg!(unix) || *exec == (e.kind == EntryKind::Executable))
            }
            (
                EntryKind::Symlink,
                Disk::Link {
                    content: Some(id), ..
                },
            ) => *id == e.target,
            (
                EntryKind::Symlink,
                Disk::File {
                    content: Some(id), ..
                },
            ) => !cfg!(unix) && *id == e.target,
            (EntryKind::Conflict, d) => match self.conflict_content_with_store(store, &e.target)? {
                Some((want, _)) => d.content() == Some(&want) && matches!(d, Disk::File { .. }),
                None => d.is_absent(),
            },
            (EntryKind::Directory, d) => d.is_absent(),
            _ => false,
        })
    }

    /// Whether the source Tree's entry at `path` was on disk.
    fn was_materialized(&self, path: &[u8]) -> bool {
        !std::iter::once(path).chain(ancestors(path)).any(|a| {
            matches!(
                self.old.records.get(a).map(|r| &r.state),
                Some(PathState::Unmaterialized { .. })
            )
        })
    }

    /// Whether content `id` at `path` is already in history: WC_State records
    /// it, or this Checkout stored it.
    pub fn is_stored(&mut self, path: &[u8], id: &ObjectId) -> bool {
        if self.known.get(path) == Some(id)
            || self
                .old
                .records
                .get(path)
                .and_then(|r| r.state.disk_content())
                == Some(id)
        {
            return true;
        }
        if !self.folding.any() {
            return false;
        }
        let folding = self.folding;
        let old_records = &self.old.records;
        let folded = self.folded.get_or_insert_with(|| {
            let mut map: HashMap<Vec<u8>, Vec<ObjectId>> = HashMap::new();
            for (p, r) in old_records {
                if let Some(disk_id) = r.state.disk_content() {
                    map.entry(folding.key(p)).or_default().push(disk_id.clone());
                }
            }
            map
        });
        folded
            .get(&folding.key(path))
            .is_some_and(|ids| ids.contains(id))
    }

    /// The entry a rescue records for what the disk holds at `path`.
    fn disk_entry(&mut self, path: &[u8], disk: &Disk) -> Option<Entry> {
        match disk {
            Disk::Link {
                content: Some(id), ..
            } => Some(Entry {
                kind: EntryKind::Symlink,
                target: id.clone(),
            }),
            Disk::File {
                content: Some(id),
                exec,
                ..
            } => {
                let was_exec = !cfg!(unix)
                    && self
                        .cache
                        .entry_at(&self.from_root, path)
                        .ok()
                        .flatten()
                        .is_some_and(|e| e.kind == EntryKind::Executable);
                let kind = if *exec || was_exec {
                    EntryKind::Executable
                } else {
                    EntryKind::File
                };
                Some(Entry {
                    kind,
                    target: id.clone(),
                })
            }
            _ => None,
        }
    }

    /// A rescue already appended by the interrupted attempt of this checkout,
    /// when its Revision holds exactly `root`. Rescues are contiguous after
    /// the command's Operation because every writing command resumes the
    /// checkout before doing anything else; stopping at the first non-rescue
    /// therefore looks only at this checkout's recovery attempts.
    fn recorded_rescue(&self, root: &ObjectId) -> Result<Option<Rescue>, CliError> {
        for op in self.idx.ops().iter().rev() {
            if op.op_type != op_type::RESCUE {
                break;
            }
            for revision in &op.created {
                let change =
                    Change::decode(&self.store().get(revision)?).map_err(KernelError::from)?;
                if change.tree == *root && change.description == RESCUE_DESCRIPTION {
                    return Ok(Some(Rescue {
                        op: op.op_id.clone(),
                        revision: revision.clone(),
                        change: change.id,
                        paths: Vec::new(),
                    }));
                }
            }
        }
        Ok(None)
    }

    /// Records one Rescue_Revision holding `items` in a rescue Operation
    /// (Requirement 9.4) using a fresh [`FsStoreBatch`].
    #[cfg(debug_assertions)]
    pub fn rescue(&mut self, items: Vec<(Vec<u8>, Entry)>) -> Result<(), CliError> {
        let batch = self.repo.store().batch();
        self.rescue_with_batch(batch, items)
    }

    /// Records one Rescue_Revision holding `items` in a rescue Operation
    /// (Requirement 9.4), flushing `batch` durably before appending the
    /// Operation. Nothing for no items beyond flushing any staged objects in
    /// `batch`. A crash after that append is idempotent: recovery reuses the
    /// already recorded rescue of the same Tree instead of appending a
    /// duplicate.
    pub(super) fn rescue_with_batch(
        &mut self,
        batch: FsStoreBatch<'a>,
        items: Vec<(Vec<u8>, Entry)>,
    ) -> Result<(), CliError> {
        if items.is_empty() {
            batch.finish()?;
            return Ok(());
        }
        let patches: Vec<(Vec<u8>, TreePatch)> = items
            .iter()
            .map(|(p, e)| (p.clone(), TreePatch::Set(e.clone())))
            .collect();
        let root = self.cache.splice_into(&batch, &self.from_root, &patches)?;
        let paths: Vec<Vec<u8>> = items.iter().map(|(p, _)| p.clone()).collect();
        if let Some(mut rescued) = self.recorded_rescue(&root)? {
            batch.finish()?;
            for (p, e) in &items {
                self.known.insert(p.clone(), e.target.clone());
            }
            rescued.paths = paths;
            self.report.rescued.push(rescued.revision.clone());
            self.report.rescues.push(rescued);
            return Ok(());
        }
        let change_id = ChangeId::random()?;
        let change = Change {
            id: change_id,
            parents: vec![self.parent.clone()],
            predecessors: vec![],
            tree: root,
            description: RESCUE_DESCRIPTION.to_vec(),
            time: SystemClock.now(),
        };
        let revision = batch.put(&change.encode()?)?;
        batch.finish()?;
        let store = self.store();
        let view_id = self
            .idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams("rescue needs a current view"))?;
        let view = View::decode(&store.get(&view_id)?).map_err(KernelError::from)?;
        let op = record(
            self.repo,
            self.idx,
            self.signer,
            op_type::RESCUE,
            &view,
            std::slice::from_ref(&revision),
            None,
        )?;
        for (p, e) in &items {
            self.known.insert(p.clone(), e.target.clone());
        }
        self.report.rescued.push(revision.clone());
        self.report.rescues.push(Rescue {
            op,
            revision,
            change: change_id,
            paths,
        });
        fault::hit(Point::RescueRecorded)
    }

    fn path_done(&mut self) -> Result<(), CliError> {
        self.done = self.done.saturating_add(1);
        fault::hit(Point::PathDone(self.done))
    }

    /// Effective record for `path` in the updated `WcState`.
    pub fn next_record(&self, path: &[u8]) -> Option<&WcRecord> {
        match self.next_delta.get(path) {
            Some(opt) => opt.as_ref(),
            None => self.old.records.get(path),
        }
    }

    /// Marks `path` as removed in the updated `WcState`.
    pub(super) fn next_remove(&mut self, path: &[u8]) {
        if self.old.records.contains_key(path) {
            self.next_delta.insert(path.to_vec(), None);
        } else {
            self.next_delta.remove(path);
        }
    }

    /// Iterates over all effective `(path, record)` pairs in the updated `WcState`.
    fn next_records_iter(&self) -> impl Iterator<Item = (&[u8], &WcRecord)> {
        let old_unchanged = self
            .old
            .records
            .iter()
            .filter(|(k, _)| !self.next_delta.contains_key(*k))
            .map(|(k, v)| (k.as_slice(), v));
        let delta_present = self
            .next_delta
            .iter()
            .filter_map(|(k, v)| v.as_ref().map(|r| (k.as_slice(), r)));
        old_unchanged.chain(delta_present)
    }

    /// Applies the recorded delta overlay onto `old` in place and returns the
    /// checkout report together with the resulting [`WcState`].
    fn into_report_and_state(mut self) -> (CheckoutReport, WcState) {
        let mut upserts = Vec::new();
        let mut deletes = Vec::new();
        for (path, change) in self.next_delta {
            match change {
                Some(record) => upserts.push((path, record)),
                None => deletes.push(path),
            }
        }
        self.old.records.apply_delta(&upserts, &deletes);
        (self.report, self.old)
    }

    /// Removes the records at, below and (leaf records) above `path`.
    fn drop_record(&mut self, path: &[u8]) {
        self.drop_record_keeping(path, |_| false);
    }

    /// Like [`drop_record`], but keeps records above or below `path` matching
    /// `keep` so a blocked file-directory replacement retains both sides across
    /// initial checkout and failed retries.
    fn drop_record_keeping(&mut self, path: &[u8], keep: impl Fn(&WcRecord) -> bool) {
        #[cfg(debug_assertions)]
        if legacy_drop::enabled() {
            let mut merged = self.old.records.clone();
            for (k, v) in &self.next_delta {
                match v {
                    Some(r) => {
                        merged.insert(k.clone(), r.clone());
                    }
                    None => {
                        merged.remove(k);
                    }
                }
            }
            legacy_drop::drop_records_keeping(&mut merged, path, keep);
            let mut new_delta = BTreeMap::new();
            for k in self.old.records.keys() {
                if !merged.contains_key(k) {
                    new_delta.insert(k.clone(), None);
                }
            }
            for (k, v) in merged {
                if self.old.records.get(&k) != Some(&v) {
                    new_delta.insert(k, Some(v));
                }
            }
            self.next_delta = new_delta;
            return;
        }
        note_key_probe();
        self.next_remove(path);
        let (start, end) = descendant_bounds(path);
        let delta_below: Vec<Vec<u8>> = self
            .next_delta
            .range((Included(start.clone()), Excluded(end.clone())))
            .inspect(|_| note_key_scan())
            .filter(|(_, opt)| opt.as_ref().is_some_and(|r| !keep(r)))
            .map(|(k, _)| k.clone())
            .collect();
        let old_below: Vec<Vec<u8>> = self
            .old
            .records
            .range((Included(start.as_slice()), Excluded(end.as_slice())))
            .inspect(|_| note_key_scan())
            .filter(|(k, r)| !self.next_delta.contains_key(*k) && !keep(r))
            .map(|(k, _)| k.clone())
            .collect();
        for k in delta_below {
            note_key_probe();
            self.next_remove(&k);
        }
        for k in old_below {
            note_key_probe();
            self.next_delta.insert(k, None);
        }
        for a in ancestors(path) {
            note_key_probe();
            if self.next_record(a).is_some_and(|r| !keep(r)) {
                self.next_remove(a);
            }
        }
    }

    /// Records `state` at `path`, with the disk's size and modification time.
    fn set_record(&mut self, path: &[u8], state: PathState) {
        let (size, mtime, fingerprint) = if matches!(&state, PathState::Unmaterialized { .. }) {
            (0, 0, None)
        } else {
            #[cfg(unix)]
            {
                let (parent, name) = split_last(path);
                let root = self.repo.root();
                match os_name(name) {
                    Some(name_os) => match self.dir_cache.resolve(root, parent) {
                        Ok(DirLookup::Dir(parent_fd)) => {
                            match statat(parent_fd, name_os, AtFlags::SYMLINK_NOFOLLOW) {
                                Ok(st) => {
                                    #[allow(clippy::unnecessary_cast)]
                                    let fp = (FileType::from_raw_mode(st.st_mode as _)
                                        == FileType::RegularFile)
                                        .then(|| {
                                            let f = dir_cache::FileFingerprint::from_stat(&st);
                                            WcFingerprint::Unix {
                                                dev: f.dev,
                                                ino: f.ino,
                                                ctime_ns: f.ctime_ns,
                                                mode: f.mode,
                                            }
                                        });
                                    (
                                        u64::try_from(st.st_size).unwrap_or(0),
                                        dir_cache::stat_mtime_ns(&st),
                                        fp,
                                    )
                                }
                                Err(_) => (0, 0, None),
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        Ok(DirLookup::SearchOnly) => abs_path(root, path)
                            .and_then(|a| fs::symlink_metadata(a).ok())
                            .map_or((0, 0, None), |m| {
                                let fp = m
                                    .file_type()
                                    .is_file()
                                    .then(|| fingerprint_of_metadata(&m))
                                    .flatten();
                                (m.len(), mtime_ns(&m), fp)
                            }),
                        _ => (0, 0, None),
                    },
                    None => (0, 0, None),
                }
            }
            #[cfg(windows)]
            {
                abs_path(self.root(), path).map_or((0, 0, None), |a| {
                    if let Ok(Some(info)) =
                        pqvcs_cli_core::windows_file_info::regular_file_info_for_path(&a)
                    {
                        (info.size, info.mtime_ns, Some(info.wc_fingerprint()))
                    } else {
                        fs::symlink_metadata(a)
                            .ok()
                            .map_or((0, 0, None), |m| (m.len(), mtime_ns(&m), None))
                    }
                })
            }
            #[cfg(not(any(unix, windows)))]
            {
                abs_path(self.root(), path)
                    .and_then(|a| fs::symlink_metadata(a).ok())
                    .map_or((0, 0, None), |m| {
                        let fp = m
                            .file_type()
                            .is_file()
                            .then(|| fingerprint_of_metadata(&m))
                            .flatten();
                        (m.len(), mtime_ns(&m), fp)
                    })
            }
        };
        match &state {
            PathState::Unmaterialized { .. } => self.drop_record_keeping(path, |r| {
                matches!(r.state, PathState::Pending { wanted: None, .. })
            }),
            PathState::Pending { wanted: None, .. } => self.drop_record_keeping(path, |r| {
                matches!(r.state, PathState::Unmaterialized { .. })
            }),
            _ => self.drop_record(path),
        }
        self.next_delta.insert(
            path.to_vec(),
            Some(WcRecord {
                state,
                size,
                mtime_ns: mtime,
                fingerprint,
            }),
        );
    }

    fn unmat(&mut self, path: &[u8], entry: &Entry, reason: &[u8]) {
        self.set_record(
            path,
            PathState::Unmaterialized {
                entry: entry.clone(),
                reason: reason.to_vec(),
            },
        );
        self.report.unmaterialized.push(path.to_vec());
    }

    /// Leaves `path` for the following Snapshot, which re-reads it.
    fn leave(&mut self, path: &[u8]) {
        if let Some(mut r) = self.next_record(path).cloned() {
            r.mtime_ns = 0;
            r.fingerprint = None;
            self.next_delta.insert(path.to_vec(), Some(r));
        }
        self.report.left.push(path.to_vec());
    }

    /// Makes `path` a Pending_Path (Requirements 9.5, 9.11). Without a stored
    /// content for what is there, it stays as it is for the next Snapshot.
    fn pending(&mut self, path: &[u8], wanted: Option<&Entry>, reason: &[u8]) {
        let Some(disk) = self.known.get(path).cloned() else {
            match wanted {
                Some(e) => self.unmat(path, e, reason),
                None => self.leave(path),
            }
            return;
        };
        self.set_record(
            path,
            PathState::Pending {
                wanted: wanted.cloned(),
                disk,
                reason: reason.to_vec(),
            },
        );
        self.report.pending.push(path.to_vec());
    }

    /// The record a path gets when the disk holds its target entry `e`.
    fn done_state(&mut self, e: &Entry, disk: &Disk) -> Result<PathState, CliError> {
        Ok(match e.kind {
            EntryKind::Conflict => PathState::ConflictWritten {
                conflict: e.target.clone(),
                written: self.conflict_content(&e.target)?.map(|(id, _)| id),
            },
            EntryKind::Symlink if matches!(disk, Disk::File { .. }) => PathState::SymlinkAsFile {
                target: e.target.clone(),
            },
            _ => PathState::Normal(e.clone()),
        })
    }

    /// Whether the link at `path` with target text `target` names a
    /// directory of the target Tree.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn link_names_dir(&mut self, path: &[u8], target: &[u8]) -> bool {
        if target.first().is_some_and(|b| matches!(b, b'/' | b'\\')) || target.contains(&b':') {
            return false;
        }
        let (parent, _) = split_last(path);
        let mut parts: Vec<&[u8]> = if parent.is_empty() {
            Vec::new()
        } else {
            parent.split(|&b| b == b'/').collect()
        };
        for c in target.split(|&b| b == b'/' || b == b'\\') {
            match c {
                b"" | b"." => {}
                b".." => {
                    if parts.pop().is_none() {
                        return false;
                    }
                }
                c => parts.push(c),
            }
        }
        if parts.is_empty() {
            // The working-copy root itself (escapes were rejected above).
            return !target.is_empty();
        }
        let want = parts.join(&b'/');
        if self.has_materialized_to_dir(&want).unwrap_or(false) {
            return true;
        }
        self.folding.any()
            && self
                .cache
                .has_folded_descendant_not_under(
                    &self.to_root,
                    &parts,
                    EmptyDirs::Omit,
                    &self.to_unmat,
                    self.folding,
                )
                .unwrap_or(false)
    }

    /// Stages a symlink at a temporary path next to `abs` holding `target`.
    /// Returns `(temp_path, is_dir_link, fallback_pending_sync)` where a
    /// non-`None` [`PendingSync`] indicates the link fell back to a plain
    /// staged file whose durability barrier is queued with the batch
    /// (Requirement 10.5).
    #[cfg(unix)]
    fn stage_link(
        &mut self,
        path: &[u8],
        abs: &Path,
        target: &[u8],
        use_syncfs: bool,
    ) -> io::Result<StagedLink> {
        #[cfg(debug_assertions)]
        if self.force_link_fallback {
            let (temp, pending_sync) =
                self.stage_regular_file(path, abs, target, false, use_syncfs)?;
            return Ok((temp, false, pending_sync));
        }
        #[cfg(not(debug_assertions))]
        let _ = use_syncfs;
        use std::os::unix::ffi::OsStrExt;
        let temp = self.temp_path(abs);
        let temp_name = temp
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing temp name"))?;
        let (parent, _) = split_last(path);
        let root = self.repo.root();
        let res = match self.dir_cache.resolve(root, parent) {
            Ok(DirLookup::Dir(parent_fd)) => {
                let r = symlinkat(OsStr::from_bytes(target), parent_fd, temp_name)
                    .map_err(io::Error::from);
                if r.is_err() {
                    let _ = unlinkat(parent_fd, temp_name, AtFlags::empty());
                }
                r
            }
            Ok(DirLookup::Absent | DirLookup::Unnameable | DirLookup::Blocked(_)) => {
                Err(io::Error::new(io::ErrorKind::NotFound, "parent absent"))
            }
            #[cfg(not(target_os = "linux"))]
            Ok(DirLookup::SearchOnly) => {
                let r = std::os::unix::fs::symlink(OsStr::from_bytes(target), &temp);
                if r.is_err() {
                    let _ = fs::remove_file(&temp);
                }
                r
            }
            Err(CliError::Io { source, .. }) => Err(source),
            Err(_) => Err(io::Error::other("failed to resolve parent directory")),
        };
        res?;
        Ok((temp, false, PendingSync::None))
    }

    #[cfg(windows)]
    fn stage_link(
        &mut self,
        path: &[u8],
        abs: &Path,
        target: &[u8],
        use_syncfs: bool,
    ) -> io::Result<StagedLink> {
        #[cfg(debug_assertions)]
        if self.force_link_fallback {
            let (temp, pending_sync) =
                self.stage_regular_file(path, abs, target, false, use_syncfs)?;
            return Ok((temp, false, pending_sync));
        }
        let Ok(text) = std::str::from_utf8(target) else {
            let (temp, pending_sync) =
                self.stage_regular_file(path, abs, target, false, use_syncfs)?;
            return Ok((temp, false, pending_sync));
        };
        let is_dir = self.link_names_dir(path, target);
        let temp = self.temp_path(abs);
        let made = if is_dir {
            std::os::windows::fs::symlink_dir(text, &temp)
        } else {
            std::os::windows::fs::symlink_file(text, &temp)
        };
        match made {
            Ok(()) => Ok((temp, is_dir, PendingSync::None)),
            Err(e) if no_link_privilege(&e) => {
                let (temp, pending_sync) =
                    self.stage_regular_file(path, abs, target, false, use_syncfs)?;
                Ok((temp, false, pending_sync))
            }
            Err(e) => Err(e),
        }
    }

    #[cfg(not(any(unix, windows)))]
    fn stage_link(
        &mut self,
        path: &[u8],
        abs: &Path,
        target: &[u8],
        use_syncfs: bool,
    ) -> io::Result<StagedLink> {
        let (temp, pending_sync) = self.stage_regular_file(path, abs, target, false, use_syncfs)?;
        Ok((temp, false, pending_sync))
    }

    /// Removes abandoned temporary files/links owned by this checkout's
    /// marker nonce before recovery runs. `staging` holds the parents of the
    /// write plan's paths, the only directories a write stages into: a
    /// directory there that can't be read fails recovery. The root and the
    /// other target directories are cleaned as far as they can be read.
    fn cleanup_abandoned_temps(
        &mut self,
        nonce: &str,
        staging: &BTreeSet<Vec<u8>>,
    ) -> Result<(), CliError> {
        let tag = format!(".ord-tmp-{nonce}-");
        let root = self.root().to_path_buf();
        let to_dirs =
            self.cache
                .collect_dirs_not_under(&self.to_root, EmptyDirs::Omit, &self.to_unmat)?;
        let dirs: BTreeSet<Vec<u8>> = std::iter::once(Vec::new())
            .chain(to_dirs)
            .chain(staging.iter().cloned())
            .collect();
        'dirs: for dir in dirs {
            let strict = staging.contains(&dir);
            let mut cur = root.to_path_buf();
            if !dir.is_empty() {
                for comp in dir.split(|&b| b == b'/') {
                    let Some(os) = os_name(comp) else {
                        continue 'dirs;
                    };
                    cur.push(os);
                    match fs::symlink_metadata(&cur) {
                        Ok(m) if is_real_dir(&m) => {}
                        Ok(_) => continue 'dirs,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                            ) =>
                        {
                            continue 'dirs;
                        }
                        Err(e) if strict => return Err(CliError::io(cur.as_path(), e)),
                        Err(_) => continue 'dirs,
                    }
                }
            }
            let rd = match fs::read_dir(&cur) {
                Ok(rd) => rd,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    continue;
                }
                Err(e) if strict => return Err(CliError::io(cur.as_path(), e)),
                Err(_) => continue,
            };
            for entry in rd {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) if strict => return Err(CliError::io(cur.as_path(), e)),
                    Err(_) => continue 'dirs,
                };
                let name = entry.file_name();
                let lossy = name.to_string_lossy();
                let Some((prefix, seq)) = lossy.rsplit_once(&tag) else {
                    continue;
                };
                if !prefix.starts_with('.')
                    || seq.is_empty()
                    || !seq.bytes().all(|b| b.is_ascii_digit())
                {
                    continue;
                }
                let entry_path = entry.path();
                if let Ok(m) = fs::symlink_metadata(&entry_path)
                    && !is_real_dir(&m)
                {
                    let _ = remove_entry(&entry_path, is_dir_link(&m));
                }
            }
        }
        Ok(())
    }

    /// Stages a regular file, retrying once after invalidating cached ancestors
    /// and recreating missing parents if an external process removed an empty
    /// parent directory after planning.
    fn stage_file_recreating_parents(
        &mut self,
        path: &[u8],
        abs: &Path,
        bytes: &[u8],
        exec: bool,
        use_syncfs: bool,
    ) -> Result<Result<(PathBuf, PendingSync), PreparedWrite>, CliError> {
        match self.stage_regular_file(path, abs, bytes, exec, use_syncfs) {
            Ok(staged) => Ok(Ok(staged)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Some(first) = ancestors(path).next() {
                    self.invalidate_dir_cache(first);
                }
                if let Err(r) = self.make_parents(path)? {
                    return Ok(Err(PreparedWrite::Unmat(r)));
                }
                match self.stage_regular_file(path, abs, bytes, exec, use_syncfs) {
                    Ok(staged) => Ok(Ok(staged)),
                    Err(err) if is_busy(&err) => {
                        Ok(Err(PreparedWrite::Pending(state::reason::IN_USE)))
                    }
                    Err(err) => Err(CliError::io(abs, err)),
                }
            }
            Err(err) if is_busy(&err) => Ok(Err(PreparedWrite::Pending(state::reason::IN_USE))),
            Err(err) => Err(CliError::io(abs, err)),
        }
    }

    /// Stages a stored regular/executable object by streaming it directly to a
    /// temporary file, retrying once after invalidating cached ancestors and
    /// recreating missing parents if an external process removed an empty
    /// parent directory after planning.
    fn stage_object_file_recreating_parents(
        &mut self,
        path: &[u8],
        abs: &Path,
        target: &ObjectId,
        exec: bool,
        use_syncfs: bool,
    ) -> Result<Result<(PathBuf, PendingSync), PreparedWrite>, CliError> {
        match self.stage_object_regular_file(path, abs, target, exec, use_syncfs)? {
            Ok(staged) => Ok(Ok(staged)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Some(first) = ancestors(path).next() {
                    self.invalidate_dir_cache(first);
                }
                if let Err(r) = self.make_parents(path)? {
                    return Ok(Err(PreparedWrite::Unmat(r)));
                }
                match self.stage_object_regular_file(path, abs, target, exec, use_syncfs)? {
                    Ok(staged) => Ok(Ok(staged)),
                    Err(err) if is_busy(&err) => {
                        Ok(Err(PreparedWrite::Pending(state::reason::IN_USE)))
                    }
                    Err(err) => Err(CliError::io(abs, err)),
                }
            }
            Err(err) if is_busy(&err) => Ok(Err(PreparedWrite::Pending(state::reason::IN_USE))),
            Err(err) => Err(CliError::io(abs, err)),
        }
    }

    /// Stages a symlink, retrying once after invalidating cached ancestors if
    /// an external process removed an empty parent directory after planning.
    fn stage_link_recreating_parents(
        &mut self,
        path: &[u8],
        abs: &Path,
        bytes: &[u8],
        use_syncfs: bool,
    ) -> Result<Result<StagedLink, PreparedWrite>, CliError> {
        match self.stage_link(path, abs, bytes, use_syncfs) {
            Ok(staged) => Ok(Ok(staged)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Some(first) = ancestors(path).next() {
                    self.invalidate_dir_cache(first);
                }
                if let Err(r) = self.make_parents(path)? {
                    return Ok(Err(PreparedWrite::Unmat(r)));
                }
                match self.stage_link(path, abs, bytes, use_syncfs) {
                    Ok(staged) => Ok(Ok(staged)),
                    Err(err) if is_busy(&err) => {
                        Ok(Err(PreparedWrite::Pending(state::reason::IN_USE)))
                    }
                    Err(err) => Err(CliError::io(abs, err)),
                }
            }
            Err(err) if is_busy(&err) => Ok(Err(PreparedWrite::Pending(state::reason::IN_USE))),
            Err(err) => Err(CliError::io(abs, err)),
        }
    }

    /// Prepares (stages) the target entry `e` at `path` on the main thread
    /// without calling `File::sync_all()` yet, keeping the staged `File`
    /// handle open for `write()` or the fallback sync pool.
    pub fn stage_write(&mut self, path: &[u8], e: &Entry) -> Result<PreparedWrite, CliError> {
        self.stage_write_with_mode(path, e, false)
    }

    /// Returns cached decoded blob bytes for `target` from planning, releasing
    /// the entry from `TreeCache` once its last Step 4 consumer takes it.
    fn take_cached_blob(&mut self, target: &ObjectId) -> Option<Rc<[u8]>> {
        let last_use = match self.remaining_blob_uses.get_mut(target) {
            Some(n) => {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.remaining_blob_uses.remove(target);
                    true
                } else {
                    false
                }
            }
            None => true,
        };
        if last_use {
            self.cache.take_blob(target)
        } else {
            self.cache.get_blob(target)
        }
    }

    fn stage_write_with_mode(
        &mut self,
        path: &[u8],
        e: &Entry,
        use_syncfs: bool,
    ) -> Result<PreparedWrite, CliError> {
        #[cfg(not(target_os = "linux"))]
        let _ = use_syncfs;
        if path.split(|&b| b == b'/').any(is_hfs_repository_alias) {
            return Ok(PreparedWrite::Unmat(REPOSITORY_ALIAS.to_vec()));
        }
        if let Err(r) = self.make_parents(path)? {
            return Ok(PreparedWrite::Unmat(r));
        }
        let Some(abs) = abs_path(self.root(), path) else {
            return Ok(PreparedWrite::Unmat(reason_of(Problem::NotUtf8)));
        };

        match e.kind {
            EntryKind::File | EntryKind::Executable => {
                let exec = e.kind == EntryKind::Executable;
                let staged = if let Some(bytes) = self.take_cached_blob(&e.target) {
                    dir_cache::note_blob_handoff_hit();
                    self.stage_file_recreating_parents(path, &abs, &bytes, exec, use_syncfs)?
                } else {
                    dir_cache::note_blob_handoff_miss();
                    self.stage_object_file_recreating_parents(
                        path, &abs, &e.target, exec, use_syncfs,
                    )?
                };
                let (temp, pending_sync) = match staged {
                    Ok(staged) => staged,
                    Err(early) => return Ok(early),
                };
                Ok(PreparedWrite::Staged {
                    abs,
                    staged: Staged::Temp {
                        temp,
                        dir_link: false,
                        state: PathState::Normal(e.clone()),
                    },
                    pending_sync,
                })
            }
            EntryKind::Symlink => {
                let cached = self.take_cached_blob(&e.target);
                let owned_bytes;
                let bytes: &[u8] = if let Some(ref b) = cached {
                    dir_cache::note_blob_handoff_hit();
                    b
                } else {
                    dir_cache::note_blob_handoff_miss();
                    owned_bytes = read_file(self.store(), &e.target)?;
                    &owned_bytes
                };
                if cfg!(windows) && std::str::from_utf8(bytes).is_err() {
                    return Ok(PreparedWrite::Unmat(reason_of(Problem::NotUtf8)));
                }
                let (temp, dir_link, pending_sync) =
                    match self.stage_link_recreating_parents(path, &abs, bytes, use_syncfs)? {
                        Ok(v) => v,
                        Err(early) => return Ok(early),
                    };
                let state = if !matches!(pending_sync, PendingSync::None) {
                    PathState::SymlinkAsFile {
                        target: e.target.clone(),
                    }
                } else {
                    PathState::Normal(e.clone())
                };
                Ok(PreparedWrite::Staged {
                    abs,
                    staged: Staged::Temp {
                        temp,
                        dir_link,
                        state,
                    },
                    pending_sync,
                })
            }
            EntryKind::Conflict => match self.conflict_content(&e.target)? {
                Some((id, bytes)) => {
                    let (temp, pending_sync) = match self
                        .stage_file_recreating_parents(path, &abs, &bytes, false, use_syncfs)?
                    {
                        Ok(staged) => staged,
                        Err(early) => return Ok(early),
                    };
                    Ok(PreparedWrite::Staged {
                        abs,
                        staged: Staged::Temp {
                            temp,
                            dir_link: false,
                            state: PathState::ConflictWritten {
                                conflict: e.target.clone(),
                                written: Some(id),
                            },
                        },
                        pending_sync,
                    })
                }
                None => Ok(PreparedWrite::Staged {
                    abs,
                    staged: Staged::Absent {
                        state: PathState::ConflictWritten {
                            conflict: e.target.clone(),
                            written: None,
                        },
                    },
                    pending_sync: PendingSync::None,
                }),
            },
            EntryKind::Submodule => Ok(PreparedWrite::Unmat(
                state::reason::UNSUPPORTED_KIND.to_vec(),
            )),
            EntryKind::Directory => Ok(PreparedWrite::Unmat(state::reason::KIND_MISMATCH.to_vec())),
        }
    }

    fn stage_regular_file(
        &mut self,
        path: &[u8],
        abs: &Path,
        bytes: &[u8],
        exec: bool,
        use_syncfs: bool,
    ) -> io::Result<(PathBuf, PendingSync)> {
        let (temp, file) = self.stage_file(path, abs, bytes, exec)?;
        self.finalize_pending_sync(path, temp, file, use_syncfs, bytes.len())
    }

    fn stage_object_regular_file(
        &mut self,
        path: &[u8],
        abs: &Path,
        target: &ObjectId,
        exec: bool,
        use_syncfs: bool,
    ) -> Result<io::Result<(PathBuf, PendingSync)>, CliError> {
        let (temp, file, written) = match self.stage_object_file(path, abs, target, exec)? {
            Ok(staged) => staged,
            Err(err) => return Ok(Err(err)),
        };
        Ok(self.finalize_pending_sync(path, temp, file, use_syncfs, written))
    }

    fn finalize_pending_sync(
        &mut self,
        path: &[u8],
        temp: PathBuf,
        file: File,
        use_syncfs: bool,
        bytes: usize,
    ) -> io::Result<(PathBuf, PendingSync)> {
        #[cfg(target_os = "linux")]
        if use_syncfs {
            let (parent, _) = split_last(path);
            let dev = match self.dir_cache.cached_dev(parent) {
                Ok(Some(dev)) => dev,
                Ok(None) => {
                    use std::os::unix::fs::MetadataExt;
                    dir_cache::note_staged_file_fstat();
                    match file.metadata() {
                        Ok(m) => m.dev(),
                        Err(err) => {
                            drop(file);
                            let _ = fs::remove_file(&temp);
                            return Err(err);
                        }
                    }
                }
                Err(err) => {
                    drop(file);
                    let _ = fs::remove_file(&temp);
                    return Err(err);
                }
            };
            drop(file);
            return Ok((temp, PendingSync::SyncFs { dev, bytes }));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (path, use_syncfs, bytes);
        Ok((temp, PendingSync::File(file)))
    }

    /// Renames a staged temporary file into `path` within the same verified
    /// parent directory on Unix, or via `fs::rename` on non-Unix.
    // Driven by `commit_prepared_write`'s custom `is_busy` retry loop with
    // fault-injection points and per-attempt working-copy rechecks.
    #[allow(clippy::disallowed_methods)]
    fn rename_staged_into_place(&mut self, path: &[u8], temp: &Path, abs: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            let (parent, name) = split_last(path);
            let name_os = os_name(name)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unnameable path"))?;
            let temp_name = temp
                .file_name()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing temp name"))?;
            let root = self.repo.root();
            match self.dir_cache.resolve(root, parent) {
                Ok(DirLookup::Dir(parent_fd)) => {
                    renameat(parent_fd, temp_name, parent_fd, name_os).map_err(io::Error::from)
                }
                Ok(DirLookup::Absent | DirLookup::Unnameable | DirLookup::Blocked(_)) => {
                    Err(io::Error::new(io::ErrorKind::NotFound, "parent absent"))
                }
                #[cfg(not(target_os = "linux"))]
                Ok(DirLookup::SearchOnly) => fs::rename(temp, abs),
                Err(CliError::Io { source, .. }) => Err(source),
                Err(_) => fs::rename(temp, abs),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            fs::rename(temp, abs)
        }
    }

    /// Commits a previously staged (and already synced) write on the main thread
    /// in deterministic order.
    fn commit_prepared_write(
        &mut self,
        path: &[u8],
        e: &Entry,
        prepared: PreparedWrite,
    ) -> Result<(), CliError> {
        let (abs, staged) = match prepared {
            PreparedWrite::Skip => return Ok(()),
            PreparedWrite::Leave => {
                self.leave(path);
                return Ok(());
            }
            PreparedWrite::Unmat(why) => {
                self.unmat(path, e, &why);
                return Ok(());
            }
            PreparedWrite::Pending(why) => {
                self.pending(path, Some(e), why);
                return Ok(());
            }
            PreparedWrite::Staged {
                abs,
                staged,
                pending_sync,
            } => {
                debug_assert!(
                    matches!(pending_sync, PendingSync::None),
                    "staged file must be synced first"
                );
                (abs, staged)
            }
        };

        if matches!(staged, Staged::Temp { .. }) {
            // Preserve `Point::TempCreated` crash semantics: if this hook stops
            // the checkout, this item's synced temp file remains on disk as an
            // abandoned temp for recovery while any remaining items in the
            // batch are cleaned up by the caller's `BatchGuard`.
            fault::hit(Point::TempCreated(path.to_vec()))?;
        }

        let mut staged_guard = StagedGuard(Some(staged));
        let mut waits = BACKOFF_MS.iter();
        let mut retrying = false;
        loop {
            let Some(mut disk) = self.recheck_attempt(path, retrying)? else {
                staged_guard.cleanup();
                self.leave(path);
                return Ok(());
            };
            // Another spelling with the same fold key answers on a disk that
            // folds names. Only that very entry is cleared: a distinct sibling
            // the disk keeps apart (NTFS keeps NFC and NFD apart) stays.
            if self.folding.any()
                && !disk.is_absent()
                && let Some(other) = self.other_alias_of(path, &abs)?
            {
                if !self.clear_in_the_way(&other)? {
                    staged_guard.cleanup();
                    self.unmat(path, e, reason::PATH_IN_THE_WAY);
                    return Ok(());
                }
                disk = self.inspect(path, false)?;
            }
            match &disk {
                Disk::Alias => {
                    staged_guard.cleanup();
                    self.unmat(path, e, &reason_of(Problem::ShortNameAlias));
                    return Ok(());
                }
                Disk::Blocked(_) => {
                    staged_guard.cleanup();
                    self.unmat(path, e, reason::PATH_IN_THE_WAY);
                    return Ok(());
                }
                Disk::Dir(_) => {
                    // An empty directory holds nothing to lose; one with ignored or
                    // untracked files stays (Requirement 9.12).
                    if self.rmdir_entry(path, &abs).is_err() {
                        staged_guard.cleanup();
                        self.unmat(path, e, reason::DIRECTORY_IN_THE_WAY);
                        return Ok(());
                    }
                    self.invalidate_dir_cache(path);
                    self.note_dirty_parent(&abs);
                }
                Disk::Other(_) => {
                    staged_guard.cleanup();
                    self.leave(path);
                    return Ok(());
                }
                Disk::File { stat, .. } if stat.readonly => {
                    staged_guard.cleanup();
                    self.pending(path, Some(e), state::reason::READ_ONLY);
                    return Ok(());
                }
                Disk::Link { dir_link: true, .. } => {
                    // rename can't replace a directory link; remove the link first.
                    if !self.clear_in_the_way(path)? {
                        staged_guard.cleanup();
                        self.pending(path, Some(e), state::reason::IN_USE);
                        return Ok(());
                    }
                }
                _ => {}
            }

            let op_res = match staged_guard.0.as_ref() {
                Some(Staged::Temp { temp, .. }) => self.rename_staged_into_place(path, temp, &abs),
                Some(Staged::Absent { .. }) => match &disk {
                    Disk::File { .. } | Disk::Link { .. } => {
                        let dir_link = matches!(disk, Disk::Link { dir_link: true, .. });
                        self.unlink_entry(path, &abs, dir_link)
                    }
                    _ => Ok(()),
                },
                None => Ok(()),
            };
            match op_res {
                Ok(()) => {
                    #[cfg(any(unix, windows))]
                    self.prepass_files.remove(path);
                    self.note_dirty_parent(&abs);
                    if let Some(staged) = staged_guard.0.take() {
                        let (st, present) = match staged {
                            Staged::Temp { state, .. } => (state, true),
                            Staged::Absent { state } => (state, false),
                        };
                        self.set_record(path, st);
                        self.note_listing(path, present);
                        self.report.written.push(path.to_vec());
                    }
                    return Ok(());
                }
                Err(err) if is_busy(&err) => {
                    if self.retry
                        && let Some(&ms) = waits.next()
                    {
                        fault::hit(Point::RetryWait(path.to_vec()))?;
                        wait_for_retry(ms);
                        retrying = true;
                        continue;
                    }
                    staged_guard.cleanup();
                    self.pending(path, Some(e), state::reason::IN_USE);
                    return Ok(());
                }
                Err(err) => {
                    staged_guard.cleanup();
                    return Err(CliError::io(abs.as_path(), err));
                }
            }
        }
    }

    /// Writes the target entry `e` at `path` (design.md, "CLI: checkout",
    /// step 4).
    fn write(&mut self, path: &[u8], e: &Entry) -> Result<(), CliError> {
        let mut prepared = self.stage_write(path, e)?;
        if let PreparedWrite::Staged {
            abs,
            staged,
            pending_sync,
        } = &mut prepared
            && let PendingSync::File(file) = std::mem::take(pending_sync)
        {
            let res = file.sync_all();
            drop(file);
            if let Err(err) = res {
                staged.cleanup();
                return Err(CliError::io(abs.as_path(), err));
            }
        }
        self.commit_prepared_write(path, e, prepared)
    }

    /// Working-copy relative parent directories that Step 4 may modify:
    /// immediate parents of planned removals, existing empty-dir prunes, and
    /// planned writes, plus parents of write ancestors that do not currently
    /// exist as real directories on disk. Deduplicates ancestor checks across
    /// sibling writes and reuses `dir_cache`.
    fn planned_dirty_dirs(
        &mut self,
        removals: &[Vec<u8>],
        empty_dirs: &[Vec<u8>],
        writes: &[(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> Result<BTreeSet<Vec<u8>>, CliError> {
        let mut dirs = BTreeSet::new();
        for path in removals {
            if actions.get(path) == Some(&Action::Proceed) {
                dirs.insert(split_last(path).0.to_vec());
            }
        }
        for dir in empty_dirs {
            if self.is_real_dir_cached(dir)? {
                dirs.insert(split_last(dir).0.to_vec());
            }
        }
        // Cache ancestor existence per unique ancestor path across all writes
        // so sibling files check each shared parent at most once.
        let mut checked: HashMap<&[u8], bool> = HashMap::new();
        for (path, _) in writes {
            if actions.get(path) != Some(&Action::Proceed) {
                continue;
            }
            if path.split(|&b| b == b'/').any(is_hfs_repository_alias) {
                continue;
            }
            dirs.insert(split_last(path).0.to_vec());
            let mut ancestor_missing = false;
            for anc in ancestors(path) {
                if ancestor_missing {
                    dirs.insert(split_last(anc).0.to_vec());
                    continue;
                }
                let is_dir = if let Some(&cached) = checked.get(anc) {
                    cached
                } else {
                    let exists = self.is_real_dir_cached(anc)?;
                    checked.insert(anc, exists);
                    exists
                };
                if !is_dir {
                    ancestor_missing = true;
                    dirs.insert(split_last(anc).0.to_vec());
                }
            }
        }
        Ok(dirs)
    }
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum Staged {
    Temp {
        temp: PathBuf,
        dir_link: bool,
        state: PathState,
    },
    Absent {
        state: PathState,
    },
}

impl Staged {
    pub fn cleanup(&self) {
        if let Self::Temp { temp, dir_link, .. } = self {
            let _ = remove_entry(temp, *dir_link);
        }
    }
}

struct StagedGuard(Option<Staged>);

impl StagedGuard {
    pub fn cleanup(&mut self) {
        if let Some(staged) = self.0.take() {
            staged.cleanup();
        }
    }
}

impl Drop for StagedGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum PreparedWrite {
    Skip,
    Leave,
    Unmat(Vec<u8>),
    Pending(&'static [u8]),
    Staged {
        abs: PathBuf,
        staged: Staged,
        pending_sync: PendingSync,
    },
}

impl PreparedWrite {
    pub fn cleanup(&mut self) {
        if let Self::Staged {
            staged,
            pending_sync,
            ..
        } = self
        {
            drop(std::mem::take(pending_sync));
            staged.cleanup();
        }
    }
}

struct BatchGuard(VecDeque<PreparedWrite>);

impl Drop for BatchGuard {
    fn drop(&mut self) {
        for item in &mut self.0 {
            item.cleanup();
        }
    }
}

/// Parent for rescue revisions: active workspace's WC revision before the op.
pub fn rescue_parent(repo: &Repo, idx: &OpIndex) -> Result<ObjectId, CliError> {
    let err = KernelError::InvalidParams("checkout needs the init operation first");
    let op = idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type != op_type::RESCUE)
        .ok_or(err)?;
    let view_id = op.input_view.as_ref().unwrap_or(&op.output_view);
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let wc = repo.workspace_working_copy(&view).cloned();
    Ok(wc.unwrap_or(view.working_copy))
}

#[allow(clippy::too_many_arguments)]
fn run(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    from: &ObjectId,
    to: &ObjectId,
    mode: Mode,
    mut marker: Option<Marker>,
    preloaded_state: Option<WcState>,
) -> Result<(CheckoutReport, WcState), CliError> {
    let marker_nonce = marker.as_ref().and_then(|m| m.nonce.clone());
    let store = repo.store();
    let old = match preloaded_state {
        Some(state) => state,
        None => WcState::load(repo)?,
    };
    let prior_unmat: BTreeSet<Vec<u8>> = old
        .records
        .iter()
        .filter(|(_, r)| matches!(r.state, PathState::Unmaterialized { .. }))
        .map(|(p, _)| p.clone())
        .collect();
    let parent = rescue_parent(repo, idx)?;
    let (blob_budget, max_blob_bytes) = dir_cache::configured_blob_cache_budget();
    let mut cache = TreeCache::with_blob_budget(store, blob_budget, max_blob_bytes);
    let to_root = cache.load(to)?;
    let from_root = cache.load(from)?;
    let mut plan = Plan::default();
    plan_and_diff_trees(
        &mut cache,
        Some(&from_root),
        &to_root,
        b"",
        0,
        repo.config().name_folding(),
        &prior_unmat,
        false,
        false,
        false,
        &mut plan,
    )?;
    let to_unmat: BTreeSet<Vec<u8>> = plan.unmat.keys().cloned().collect();
    let mut ctx = Ctx::new(
        repo,
        idx,
        signer,
        old,
        parent,
        from,
        to,
        to_unmat,
        cache,
        true,
        marker_nonce.clone(),
    )?;

    // Step 1: the changes. A source leaf goes when the target has another
    // entry there that isn't written (none, or one that can't be), or when
    // it is now at or below an Unmaterialized_Path (such as a new case clash).
    // Paths at or below a Submodule_Entry in either source or target Tree were
    // already excluded during `plan_and_diff_trees` (Requirement 11.2).
    let mut removals: Vec<Vec<u8>> = Vec::new();
    for p in plan.removal_candidates {
        if ctx.was_materialized(&p) && !plan.wanted.contains_key(&p) {
            removals.push(p);
        }
    }
    let mut writes: Vec<(Vec<u8>, Entry)> = Vec::new();
    for (p, e) in &plan.wanted {
        let changed = plan.diff.get(p).is_some_and(|d| d.old.as_ref() != Some(e));
        if changed || !ctx.was_materialized(p) {
            writes.push((p.clone(), e.clone()));
        }
    }
    // The write plan is a function of the Trees and the WC_State saved
    // before the interrupted run, so its parents are where that run staged.
    if mode == Mode::Resume
        && let Some(nonce) = marker_nonce.as_deref()
    {
        let staging: BTreeSet<Vec<u8>> = writes
            .iter()
            .map(|(p, _)| split_last(p).0.to_vec())
            .collect();
        ctx.cleanup_abandoned_temps(nonce, &staging)?;
    }
    removals.sort_by(|a, b| depth(b).cmp(&depth(a)).then_with(|| b.cmp(a)));
    writes.sort_by(|a, b| depth(&a.0).cmp(&depth(&b.0)).then_with(|| a.0.cmp(&b.0)));
    let mut empty_dirs: Vec<Vec<u8>> = Vec::new();
    for d in dirs_of(removals.iter()) {
        if !ctx.has_materialized_to_dir(&d)? {
            empty_dirs.push(d);
        }
    }
    empty_dirs.sort_by(|a, b| depth(b).cmp(&depth(a)).then_with(|| b.cmp(a)));

    // Step 3: the rescue pre-pass.
    let mut actions: HashMap<Vec<u8>, Action> = HashMap::new();
    let mut rescue = Vec::new();
    let mut looked: HashSet<Vec<u8>> = HashSet::new();
    let rescue_batch = repo.store().batch();
    let changes = removals
        .iter()
        .map(|p| (p, None))
        .chain(writes.iter().map(|(p, e)| (p, Some(e))));
    for (path, want) in changes {
        let disk = ctx.inspect_with_store(&rescue_batch, path, true)?;
        let other_case_path = if !disk.is_absent() {
            ctx.actual_disk_path(path)?
        } else {
            None
        };
        let had = if mode == Mode::Resume && ctx.was_materialized(path) {
            ctx.cache.flat_entry_at_with(from, path, EmptyDirs::Omit)?
        } else {
            None
        };
        let mut action = match (&other_case_path, want) {
            // A differently-cased entry on disk means `path` itself is absent:
            // never delete another spelling on removal.
            (Some(_), None) => Action::Done,
            // A differently-cased entry on disk cannot satisfy a write target.
            (Some(actual), Some(_)) => {
                if mode == Mode::Resume {
                    match actions.get(actual) {
                        Some(Action::Proceed) => Action::Proceed,
                        _ => Action::Left,
                    }
                } else if actions.contains_key(actual) {
                    Action::Proceed
                } else if ctx.prepass_content(actual, &disk, &mut rescue).is_none() {
                    Action::Left
                } else {
                    Action::Proceed
                }
            }
            (None, _) => {
                if ctx.holds_with_store(&rescue_batch, &disk, want, true)? {
                    Action::Done
                } else if (mode == Mode::Resume
                    && !ctx.holds_with_store(&rescue_batch, &disk, had.as_ref(), false)?)
                    || ctx.prepass_content(path, &disk, &mut rescue).is_none()
                {
                    Action::Left
                } else {
                    Action::Proceed
                }
            }
        };
        // In resume mode, propagate a leave decision from a blocking ancestor
        // to dependent writes so recovery never removes an edited or newly
        // created parent file. The blocker is looked up by its on-disk
        // spelling: on a case-insensitive disk `CONFIG` blocks `config/x`.
        if let (Disk::Blocked(a), Some(_), Action::Proceed) = (&disk, want, action)
            && mode == Mode::Resume
        {
            let a = ctx.actual_disk_path(a)?.unwrap_or_else(|| a.clone());
            let leave_blocker = match actions.get(&a) {
                Some(Action::Left) => true,
                Some(Action::Proceed) => false,
                _ => {
                    let in_way = ctx.inspect_with_store(&rescue_batch, &a, true)?;
                    let had_a = if ctx.was_materialized(&a) {
                        ctx.cache.flat_entry_at_with(from, &a, EmptyDirs::Omit)?
                    } else {
                        None
                    };
                    !ctx.holds_with_store(&rescue_batch, &in_way, had_a.as_ref(), false)?
                }
            };
            if leave_blocker {
                action = Action::Left;
            }
        }
        looked.insert(path.clone());
        if action == Action::Done {
            match want {
                Some(e) => {
                    let st = ctx.done_state(e, &disk)?;
                    ctx.set_record(path, st);
                }
                None => {
                    ctx.next_remove(path);
                }
            }
        }
        actions.insert(path.clone(), action);
        // Something that isn't a directory where a directory must go.
        if let (Disk::Blocked(a), Some(_), Action::Proceed) = (&disk, want, action)
            && looked.insert(a.clone())
        {
            let in_way = ctx.inspect_with_store(&rescue_batch, a, true)?;
            // What can't be stored there stays, and the write is refused later.
            let _ = ctx.prepass_content(a, &in_way, &mut rescue);
        }
    }
    ctx.rescue_with_batch(rescue_batch, rescue)?;
    #[cfg(debug_assertions)]
    dir_cache::note_blob_cache_peak(ctx.cache.peak_blob_bytes());
    for (p, e) in &writes {
        if actions.get(p) == Some(&Action::Proceed)
            && matches!(
                e.kind,
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink
            )
        {
            let count = ctx.remaining_blob_uses.entry(e.target.clone()).or_insert(0);
            *count = count.saturating_add(1);
        }
    }
    ctx.cache
        .retain_blobs(|id| ctx.remaining_blob_uses.contains_key(id));

    // Persist the parent directories of planned Step 4 mutations before
    // touching the working copy so recovery flushes only directories that may
    // have changed, not unchanged search-only ancestors.
    let planned = ctx.planned_dirty_dirs(&removals, &empty_dirs, &writes, &actions)?;
    if let Some(ref mut m) = marker {
        match &m.dirty {
            MarkerDirty::Legacy if mode == Mode::Resume => {}
            MarkerDirty::Legacy | MarkerDirty::Pending => {
                m.dirty = MarkerDirty::Planned(planned);
                write_marker(repo, m)?;
            }
            MarkerDirty::Planned(existing) => {
                let mut merged = existing.clone();
                merged.extend(planned);
                if merged.len() > existing.len() {
                    m.dirty = MarkerDirty::Planned(merged);
                    write_marker(repo, m)?;
                } else {
                    // The previous attempt may have renamed the planned marker
                    // into place and stopped before syncing `.ord`. Flush `.ord`
                    // before mutating or finalizing on replay so a later power
                    // loss cannot revert the marker to `dirty = pending`.
                    flush_dir(repo.workspace_dir())?;
                }
            }
        }
    }
    ctx.marker = marker;

    // Step 4: removals deepest first, then directories, then writes
    // shallowest first.
    for path in &removals {
        match actions.get(path) {
            Some(Action::Proceed) => ctx.remove(path)?,
            Some(Action::Left) => ctx.leave(path),
            _ => {}
        }
        ctx.path_done()?;
    }
    for dir in &empty_dirs {
        if ctx.remove_empty_dir(dir)? {
            if let Some(abs) = abs_path(repo.root(), dir) {
                ctx.note_dirty_parent(&abs);
            }
            ctx.note_listing(dir, false);
        }
    }
    ctx.write_entries(&writes, &actions)?;

    // Step 5: WC_State and the marker.
    for (path, (entry, why)) in &plan.unmat {
        ctx.unmat(path, entry, why);
    }
    let left: HashSet<Vec<u8>> = ctx.report.left.iter().cloned().collect();
    let mut prune_candidates: BTreeSet<Vec<u8>> = BTreeSet::new();
    for p in plan
        .diff
        .keys()
        .chain(prior_unmat.iter())
        .chain(plan.unmat.keys())
    {
        prune_candidates.insert(p.clone());
        for a in ancestors(p) {
            prune_candidates.insert(a.to_vec());
        }
    }
    for p in prune_candidates {
        let Some(r) = ctx.next_record(&p) else {
            continue;
        };
        if matches!(r.state, PathState::Pending { .. })
            || left.contains(&p)
            || plan.unmat.contains_key(&p)
        {
            continue;
        }
        let in_to = ctx
            .cache
            .flat_entry_at_with(to, &p, EmptyDirs::Omit)?
            .is_some();
        if !in_to && !ctx.has_materialized_to_dir(&p)? {
            ctx.next_remove(&p);
        }
    }
    if mode == Mode::Resume {
        match ctx.marker.take().map(|m| m.dirty) {
            Some(MarkerDirty::Planned(dirs)) => {
                for dir in &dirs {
                    ctx.note_surviving_dir(dir)?;
                }
            }
            Some(MarkerDirty::Legacy) => {
                for path in removals
                    .iter()
                    .chain(empty_dirs.iter())
                    .chain(writes.iter().map(|(p, _)| p))
                {
                    ctx.note_surviving_ancestors(path)?;
                }
            }
            Some(MarkerDirty::Pending) | None => {}
        }
    }
    ctx.flush_dirty_dirs()?;
    let (report, next) = ctx.into_report_and_state();
    next.save(repo)?;
    repo.sync_wc_rev_from_view_id(idx.current_view());
    remove_marker(repo)?;
    Ok((report, next))
}

#[doc(hidden)]
pub mod dir_cache;
#[doc(hidden)]
pub mod fs_ops;
#[doc(hidden)]
pub mod parents;
#[doc(hidden)]
pub mod plan;
#[doc(hidden)]
pub mod prepass;
#[doc(hidden)]
pub mod sync;

#[cfg(unix)]
use self::dir_cache::DirLookup;
use self::plan::{plan_and_diff_trees, Plan};
