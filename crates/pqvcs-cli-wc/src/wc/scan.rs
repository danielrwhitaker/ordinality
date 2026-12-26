//! Snapshot: reading the working copy into a Tree (Requirements 8, 10.4 to
//! 10.6, 10.9; design.md, "CLI: snapshot").

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use pqvcs_kernel::chunk::ChunkerParams;
#[cfg(test)]
use pqvcs_kernel::chunk::CHUNK_THRESHOLD;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::wc::ignore::{ExcludeSource, IgnoreRules};
use crate::wc::portable::{is_hfs_repository_alias, portability_warnings_for_added, NameFolding};
#[cfg(all(test, unix))]
use crate::wc::state::mtime_ns;
use crate::wc::state::{reason, Entry, FlatEntries, PathState, WcRecord, WcState};
use crate::wc::tree::{join, EmptyDirs, SnapshotTreeState, TreeCache};
use pqvcs_cli_core::error::CliError;
#[cfg(all(test, unix))]
use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::GitWcRules;
#[cfg(all(test, unix))]
use pqvcs_kernel::record::op_type;

mod helpers;
mod verify;
use helpers::{build_watch_seen, list_dir};
#[cfg(any(test, debug_assertions))]
pub use helpers::{file_open_count, reset_file_open_count};
pub use helpers::{record_scan, record_scan_returning_state, scan_revision};
pub use helpers::{scan_revision_with_rules, scan_revision_with_store};
pub use helpers::{scan_revision_with_store_and_rules, scan_revision_with_store_at};
pub use helpers::{snapshot, snapshot_preserving_conflicts, snapshot_with};
pub use helpers::{snapshot_with_rules, snapshot_with_rules_and_options};
#[cfg(test)]
use helpers::{ReusableBufReader, SYMLINK_METADATA_LOG};
pub use helpers::{RevisionScan, SnapshotReport, Warning};
pub use verify::verify_wc_matches_state;

#[allow(clippy::too_many_arguments)]
fn scan_revision_with_store_and_rules_inner(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
    check_portability: bool,
    retain_snapshot_tree: bool,
) -> Result<RevisionScan, CliError> {
    let started = SystemClock.now();
    let store = repo.store();
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "snapshot needs the init operation first",
        ))?;
    let view = View::decode(&store.get(&view_id)?).map_err(KernelError::from)?;
    let ws_rev = repo.checked_workspace_working_copy(&view)?.clone();
    let old_rev = Change::decode(&store.get(&ws_rev)?).map_err(KernelError::from)?;
    let mut tree_cache = TreeCache::new(store);
    let mut old = FlatEntries::new();
    let mut opaque = Vec::new();
    // Empty-directory markers can carry Git foreign-only structure that the
    // filesystem scan cannot observe; keep them as opaque entries.
    tree_cache.flatten_entries(&old_rev.tree, &mut old, Some(&mut opaque), EmptyDirs::Keep)?;
    let old_state_on_disk = match cached_wc_state {
        Some(state) => Some(state),
        None => WcState::load_optional(repo)?,
    };
    let state_existed = old_state_on_disk.is_some();
    let mut old_state = old_state_on_disk.unwrap_or_default();

    let folding = repo.config().name_folding();
    let resolved_include: Vec<Vec<u8>> = if folding.any() {
        include
            .iter()
            .map(|p| resolve_include_path(repo.root(), p, folding))
            .collect()
    } else {
        include.to_vec()
    };
    let mut skip_paths: BTreeSet<Vec<u8>> = git_rules.sparse.iter().cloned().collect();
    let mut skip_folded: BTreeSet<Vec<u8>> = if folding.any() {
        git_rules
            .sparse
            .iter()
            .map(|p| folded_path_key(folding, p))
            .collect()
    } else {
        BTreeSet::new()
    };
    let mut kept = git_rules.sparse;
    for path in preserve_conflicts {
        if old
            .get(path)
            .is_some_and(|entry| entry.kind == EntryKind::Conflict)
        {
            kept.push(path.clone());
            skip_paths.insert(path.clone());
            if folding.any() {
                skip_folded.insert(folded_path_key(folding, path));
            }
        }
    }
    let watch_seen = build_watch_seen(&opaque, &old, &old_state);
    let mut scan = Scan {
        batch: scan_store,
        alg: repo.config().hash,
        params: ChunkerParams::default(),
        max_new: repo.config().max_new_file_size,
        include: &resolved_include,
        old: &old,
        old_state: &old_state,
        started,
        rules: IgnoreRules::with_ignore_case(git_rules.ignore_case),
        symlinks_as_files: git_rules.symlinks_as_files,
        folding,
        skip_paths,
        skip_folded,
        visited_old: vec![false; old.len()],
        entry_delta: BTreeMap::new(),
        visited_records: vec![false; old_state.records.len()],
        upserts: BTreeMap::new(),
        gains_freshness: false,
        watch_seen,
        seen: HashSet::new(),
        kept,
        small_batch: Vec::new(),
        small_batch_bytes: 0,
        read_buf: Vec::new(),
        report: SnapshotReport::default(),
    };
    // Requirement 5.1: a Repository with a Colocated_Git also reads Git's own
    // exclude files, below every `.gitignore`.
    let excludes_read = scan.add_excludes(repo.root(), repo.dir(), git_rules.excludes.as_deref());
    // Steps 1 to 3.
    if excludes_read {
        scan.walk(repo.root(), b"", false)?;
        scan.flush_small_batch()?;
    }
    // Step 4.
    scan.add_back(&opaque);
    // Step 5.
    let Scan {
        visited_old,
        mut entry_delta,
        visited_records,
        upserts,
        gains_freshness,
        mut report,
        ..
    } = scan;
    for (idx, &visited) in visited_old.iter().enumerate() {
        if !visited && let Some((path, _)) = old.get_index(idx) {
            entry_delta.insert(path.to_vec(), None);
        }
    }
    let changed_parts = if entry_delta.is_empty() {
        None
    } else {
        let root = tree_cache.patch_tree(scan_store, &old_rev.tree, &entry_delta)?;
        if root != old_rev.tree {
            let change = Change {
                id: old_rev.id,
                parents: old_rev.parents.clone(),
                predecessors: vec![ws_rev.clone()],
                tree: root,
                description: old_rev.description.clone(),
                time: change_time.unwrap_or_else(|| SystemClock.now()),
            };
            let rev = scan_store.put(&change.encode()?)?;
            let new_view = repo.with_workspace_revision(&view, rev.clone())?;
            let new_view_id = scan_store.put(&new_view.encode()?)?;
            Some((new_view_id, new_view, rev, change))
        } else {
            None
        }
    };
    // Step 6.
    let added_paths: Vec<Vec<u8>> = if check_portability && !entry_delta.is_empty() {
        entry_delta
            .iter()
            .filter(|(path, entry)| entry.is_some() && !old.contains_key(path.as_slice()))
            .map(|(path, _)| path.clone())
            .collect()
    } else {
        Vec::new()
    };
    if (retain_snapshot_tree || !added_paths.is_empty()) && !entry_delta.is_empty() {
        old.apply_entry_delta(&entry_delta);
    }
    if check_portability && !added_paths.is_empty() {
        let added_slices: Vec<&[u8]> = added_paths.iter().map(Vec::as_slice).collect();
        for (path, problem) in portability_warnings_for_added(repo.root(), &added_slices, &old) {
            report.warnings.push(Warning::Portability {
                path: path.to_vec(),
                problem,
            });
        }
    }
    let (changed, snapshot_tree) = match changed_parts {
        Some((new_view_id, new_view, rev, change)) => (
            Some((new_view.clone(), rev)),
            retain_snapshot_tree.then(|| SnapshotTreeState {
                view_id: new_view_id,
                view: new_view,
                working_copy: change,
                entries: old,
                cached_trees: tree_cache.into_cached_trees(),
            }),
        ),
        None => (
            None,
            retain_snapshot_tree.then(|| SnapshotTreeState {
                view_id,
                view,
                working_copy: old_rev,
                entries: old,
                cached_trees: tree_cache.into_cached_trees(),
            }),
        ),
    };
    let (save_state, state_delta) = helpers::finalize_state_delta(
        &mut old_state,
        &visited_records,
        upserts,
        gains_freshness,
        changed.is_some(),
        state_existed,
        started,
    );
    Ok(RevisionScan {
        changed,
        state: old_state,
        save_state,
        state_delta,
        report,
        snapshot_tree,
    })
}

mod batch;
mod paths;
mod walk;
use batch::PendingSmallFile;
#[cfg(test)]
use batch::SMALL_BATCH_MAX_FILES;
use paths::{
    ancestors, folded_path_key, has_key_under, keys_under, os_bytes, resolve_include_path,
    shown_path,
};
#[cfg(test)]
use paths::{iter_under, under};

/// One Snapshot's working state.
struct Scan<'a> {
    batch: &'a dyn ObjectStore,
    alg: HashAlgorithm,
    params: ChunkerParams,
    max_new: u64,
    include: &'a [Vec<u8>],
    /// The Working_Copy_Change's Tree, by path.
    old: &'a FlatEntries,
    old_state: &'a WcState,
    started: u64,
    rules: IgnoreRules,
    /// Whether plain files written for symlinks read back as symlinks.
    symlinks_as_files: bool,
    /// How names compare on the working copy's volume.
    folding: NameFolding,
    /// Paths kept from the previous Tree without reading disk (Git sparse
    /// checkout skip-worktree paths and targeted conflict paths preserved for
    /// `ord resolve`).
    skip_paths: BTreeSet<Vec<u8>>,
    /// Folded keys of `skip_paths` when `folding.any()` is true.
    skip_folded: BTreeSet<Vec<u8>>,
    /// Tracks which `old` indices remain live in the logical new Tree.
    visited_old: Vec<bool>,
    /// Added or modified entries relative to `old` during the walk and
    /// `add_back`; missing-path deletions (`None`) are appended in Step 5.
    entry_delta: BTreeMap<Vec<u8>, Option<Entry>>,
    /// Tracks which `old_state.records` indices remain live in the new state.
    visited_records: Vec<bool>,
    /// Added or modified `WcRecord`s relative to `old_state.records`.
    upserts: BTreeMap<Vec<u8>, WcRecord>,
    /// Whether any unchanged record newly satisfies `is_fresh` at `started`.
    gains_freshness: bool,
    /// Special paths (`opaque` submodules and `Unmaterialized`, `Pending`, or
    /// unwritten `ConflictWritten` records) whose on-disk presence `add_back`
    /// queries via `seen`.
    watch_seen: HashSet<&'a [u8]>,
    /// Watched paths found on disk.
    seen: HashSet<&'a [u8]>,
    /// Paths whose previous entries and records are kept as they were.
    kept: Vec<Vec<u8>>,
    /// Bounded accumulator of pre-encoded small-file `Blob`s awaiting `put_batch`.
    small_batch: Vec<PendingSmallFile<'a>>,
    /// Total encoded bytes currently buffered in `small_batch`.
    small_batch_bytes: usize,
    /// Reusable 256 KiB read buffer for streamed file reads, allocated lazily.
    read_buf: Vec<u8>,
    report: SnapshotReport,
}

impl<'a> Scan<'a> {
    fn warn(&mut self, w: Warning) {
        self.report.warnings.push(w);
    }

    fn mark_seen(&mut self, path: &[u8]) {
        if !self.watch_seen.is_empty()
            && let Some(&watched) = self.watch_seen.get(path)
        {
            self.seen.insert(watched);
        }
    }

    fn unmark_seen(&mut self, path: &[u8]) {
        if !self.seen.is_empty() {
            self.seen.remove(path);
        }
    }

    /// Keeps `path`'s previous entries and records, and warns (Requirement 8.8).
    fn unreadable(&mut self, path: &[u8], error: &dyn fmt::Display) {
        self.kept.push(path.to_vec());
        self.warn(Warning::Unreadable {
            path: path.to_vec(),
            error: error.to_string(),
        });
    }

    /// Records a `WcRecord` for `path` in the delta tracker without rebuilding
    /// a full `WcState` map.
    fn record_state_only(&mut self, path: &[u8], new_rec: WcRecord) {
        if let Some(idx) = self.old_state.records.index_of(path) {
            if let Some(slot) = self.visited_records.get_mut(idx) {
                *slot = true;
            }
            if let Some((_, old_rec)) = self.old_state.records.get_index(idx)
                && *old_rec == new_rec
            {
                self.upserts.remove(path);
                if !self.gains_freshness
                    && !self.old_state.is_fresh(
                        old_rec,
                        old_rec.size,
                        old_rec.mtime_ns,
                        old_rec.fingerprint,
                    )
                    && WcState::is_fresh_at(
                        self.started,
                        old_rec,
                        old_rec.size,
                        old_rec.mtime_ns,
                        old_rec.fingerprint,
                    )
                {
                    self.gains_freshness = true;
                }
                return;
            }
        }
        self.upserts.insert(path.to_vec(), new_rec);
    }

    /// Removes `path` from the tracked state delta.
    fn remove_state_record(&mut self, path: &[u8]) {
        self.upserts.remove(path);
        if let Some(idx) = self.old_state.records.index_of(path)
            && let Some(slot) = self.visited_records.get_mut(idx)
        {
            *slot = false;
        }
    }

    /// Whether the Working_Copy_Change's Tree has a non-directory entry at
    /// `path` or below, or WC_State has a Checkout record there (a Pending_Path
    /// that Checkout wanted removed has no entry, but must still be looked at).
    fn tracked_under(&self, path: &[u8]) -> bool {
        self.old
            .any_under(path, |entry| entry.kind != EntryKind::Directory)
            || self
                .old_state
                .records
                .any_under(path, |r| !matches!(r.state, PathState::Normal(_)))
    }

    /// Returns the entry currently live at `path` in the logical new Tree.
    fn logical_get(&self, path: &[u8]) -> Option<&Entry> {
        if let Some(Some(entry)) = self.entry_delta.get(path) {
            return Some(entry);
        }
        if let Some(idx) = self.old.index_of(path)
            && self.visited_old.get(idx).copied().unwrap_or(false)
        {
            return self.old.get_index(idx).map(|(_, e)| e);
        }
        None
    }

    /// Whether `path` is currently live in the logical new Tree.
    fn logical_contains(&self, path: &[u8]) -> bool {
        if self.entry_delta.contains_key(path) {
            return true;
        }
        self.old
            .index_of(path)
            .is_some_and(|idx| self.visited_old.get(idx).copied().unwrap_or(false))
    }

    /// Whether any entry at `path` or below it is currently live in the logical
    /// new Tree.
    fn logical_has_under(&self, path: &[u8]) -> bool {
        if has_key_under(&self.entry_delta, path) {
            return true;
        }
        if path.is_empty() {
            return self.visited_old.iter().any(|&v| v);
        }
        if let Some(idx) = self.old.index_of(path)
            && self.visited_old.get(idx).copied().unwrap_or(false)
        {
            return true;
        }
        let desc = self.old.descendant_indices(path);
        self.visited_old
            .get(desc)
            .is_some_and(|slice| slice.iter().any(|&v| v))
    }

    /// Records `entry` at `path` in the logical new Tree without allocating or
    /// inserting into `entry_delta` when it matches `old`.
    pub(super) fn set_logical_entry(&mut self, path: Vec<u8>, entry: Entry) {
        if let Some(idx) = self.old.index_of(&path) {
            if let Some(slot) = self.visited_old.get_mut(idx) {
                *slot = true;
            }
            if self
                .old
                .get_index(idx)
                .is_some_and(|(_, old_entry)| *old_entry == entry)
            {
                self.entry_delta.remove(&path);
                return;
            }
        }
        self.entry_delta.insert(path, Some(entry));
    }

    /// Puts `entry` at `path`, removing logical new entries and records at,
    /// below and above it. Returns whether any were removed.
    fn put_entry(&mut self, path: Vec<u8>, entry: Entry) -> bool {
        let mut removed_any = false;
        let delta_gone = keys_under(&self.entry_delta, &path);
        for k in &delta_gone {
            self.entry_delta.remove(k);
            if let Some(idx) = self.old.index_of(k)
                && let Some(slot) = self.visited_old.get_mut(idx)
            {
                *slot = false;
            }
            // A record for displaced disk content would tell Checkout it is
            // stored in the Tree, so it would replace it without a rescue.
            self.remove_state_record(k);
            removed_any = true;
        }
        if path.is_empty() {
            for idx in 0..self.old.len() {
                if self.visited_old.get(idx).copied().unwrap_or(false) {
                    if let Some(slot) = self.visited_old.get_mut(idx) {
                        *slot = false;
                    }
                    if let Some((k, _)) = self.old.get_index(idx) {
                        self.remove_state_record(k);
                    }
                    removed_any = true;
                }
            }
        } else {
            if let Some(idx) = self.old.index_of(&path)
                && self.visited_old.get(idx).copied().unwrap_or(false)
            {
                if let Some(slot) = self.visited_old.get_mut(idx) {
                    *slot = false;
                }
                self.remove_state_record(&path);
                removed_any = true;
            }
            let desc = self.old.descendant_indices(&path);
            for idx in desc {
                if self.visited_old.get(idx).copied().unwrap_or(false) {
                    if let Some(slot) = self.visited_old.get_mut(idx) {
                        *slot = false;
                    }
                    if let Some((k, _)) = self.old.get_index(idx) {
                        self.remove_state_record(k);
                    }
                    removed_any = true;
                }
            }
        }
        for ancestor in ancestors(&path) {
            let mut was_live = self.entry_delta.remove(ancestor).is_some();
            if let Some(idx) = self.old.index_of(ancestor)
                && self.visited_old.get(idx).copied().unwrap_or(false)
            {
                if let Some(slot) = self.visited_old.get_mut(idx) {
                    *slot = false;
                }
                was_live = true;
            }
            if was_live {
                self.remove_state_record(ancestor);
                removed_any = true;
            }
        }
        self.set_logical_entry(path, entry);
        removed_any
    }

    /// Adds the Repository's Git exclude files, when it has a Colocated_Git
    /// (Requirement 5.1): `.git/info/exclude` and the file `core.excludesFile`
    /// names, below every `.gitignore`. A Repository that isn't colocated has
    /// none, and its Snapshot reads no Git file at all.
    ///
    /// Returns `false` when one of them can't be read: its patterns are
    /// missing, so the files it would keep out could come in, and the caller
    /// keeps the whole working copy as it was instead, as for an unreadable
    /// `.gitignore`.
    fn add_excludes(
        &mut self,
        root: &Path,
        ord_dir: &Path,
        pre_resolved: Option<&[(ExcludeSource, PathBuf)]>,
    ) -> bool {
        match helpers::load_git_excludes(root, ord_dir, pre_resolved, &mut self.rules) {
            Ok(()) => true,
            Err((path, error)) => {
                self.kept.push(Vec::new());
                self.warn(Warning::Unreadable {
                    path: shown_path(root, &path, self.folding.case),
                    error,
                });
                false
            }
        }
    }

    /// Whether scanning or another keep rule already put a structurally
    /// overlapping entry in the logical new Tree.
    fn overlaps_new_entry(&self, path: &[u8]) -> bool {
        self.logical_has_under(path)
            || ancestors(path).any(|ancestor| self.logical_contains(ancestor))
    }

    /// Step 4, and the paths kept in step 3.
    fn add_back(&mut self, opaque: &[Vec<u8>]) {
        let old = self.old;
        let old_state = self.old_state;
        for prefix in std::mem::take(&mut self.kept) {
            for (k, e) in old.iter_under(&prefix) {
                self.put_entry(k.to_vec(), e.clone());
            }
            for k in old_state.records.keys_under(&prefix) {
                if let Some(r) = old_state.records.get(&k) {
                    // Not looked at now, so never trusted without reading.
                    let rec = WcRecord {
                        mtime_ns: 0,
                        fingerprint: None,
                        ..r.clone()
                    };
                    self.record_state_only(&k, rec);
                }
            }
        }
        for path in opaque {
            let Some(e) = old.get(path) else {
                continue;
            };
            if e.kind != EntryKind::Submodule {
                if e.kind == EntryKind::Directory && self.overlaps_new_entry(path) {
                    continue;
                }
                self.put_entry(path.clone(), e.clone());
                continue;
            }
            // Checkout never writes a submodule, so it is an
            // Unmaterialized_Path even without Checkout's record, never a
            // deletion. A record already there is kept, but its entry follows
            // the current Tree: the record may have been written for an older
            // submodule commit before a restore that Checkout did not touch.
            let reason = old_state
                .records
                .get(path)
                .and_then(|r| match &r.state {
                    PathState::Unmaterialized { reason: why, .. } => Some(why.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| reason::UNSUPPORTED_KIND.to_vec());
            let kept = self.logical_get(path) == Some(e);
            let displaced = self.put_entry(path.clone(), e.clone());
            if !kept && (displaced || self.seen.contains(path.as_slice())) {
                self.warn(Warning::UnmaterializedKept { path: path.clone() });
            }
            self.record_state_only(
                path,
                WcRecord {
                    state: PathState::Unmaterialized {
                        entry: e.clone(),
                        reason,
                    },
                    size: 0,
                    mtime_ns: 0,
                    fingerprint: None,
                },
            );
        }
        for (idx, (path, rec)) in old_state.records.iter().enumerate() {
            if self.visited_records.get(idx).copied().unwrap_or(false) {
                continue;
            }
            let keep = match &rec.state {
                // Requirement 8.9.
                PathState::Unmaterialized { entry, .. } => {
                    let displaced = self.put_entry(path.to_vec(), entry.clone());
                    if displaced || self.seen.contains(path) {
                        self.warn(Warning::UnmaterializedKept {
                            path: path.to_vec(),
                        });
                    }
                    true
                }
                // Not on disk at all: a Pending_Path's file gone missing is
                // not a deletion to record (Requirement 8.12), and a conflict
                // that Checkout wrote no file for is untouched (Requirement 8.10).
                PathState::Pending {
                    wanted: Some(w), ..
                } if !self.seen.contains(path) => {
                    self.put_entry(path.to_vec(), w.clone());
                    true
                }
                PathState::ConflictWritten {
                    conflict,
                    written: None,
                } if !self.seen.contains(path) => {
                    let entry = Entry {
                        kind: EntryKind::Conflict,
                        target: conflict.clone(),
                    };
                    self.put_entry(path.to_vec(), entry);
                    true
                }
                _ => false,
            };
            if keep {
                let rec = WcRecord {
                    mtime_ns: 0,
                    fingerprint: None,
                    ..rec.clone()
                };
                self.record_state_only(path, rec);
            }
        }
    }
}

#[cfg(test)]
mod tests;
