//! Shared read-only orphan scanner powering both `ord doctor` and the `ord gc`
//! pre-prune safety guard (M9b R13, SCRUM-333).
//!
//! This module is strictly read-only: it never acquires `LockMode::Write`,
//! never writes under `.ord`, never persists objects from [`ScanOverlayStore`],
//! and never runs `prepare_before_snapshot_with_policy`. All lock probes are
//! non-blocking on both Linux and Windows.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitId;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::{escape, shell_quote};
use crate::error::CliError;
use crate::git::binary::Git;
use crate::git::colocate;
use crate::git::config;
use crate::git::drift;
use crate::git::mapping::{self, Mapping};
use crate::git::refs::{self, GitState};
use crate::git::sync as git_sync;
use crate::helpers::load_view;
use crate::json::Json;
use crate::ops::OpIndex;
use crate::repo::{LockProbeStatus, Repo};
use crate::wc::checkout;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::tree::TreeCache;

/// Short prefix length used in human and machine identifiers.
const SHORT_ID_LEN: usize = 8;

/// The seven M9b R13 orphan classes detected by the shared read-only scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum OrphanClass {
    /// An agent run whose `RUN_START` is open in the oplog while its
    /// `.ord/runs/<run>/active` lock is not held.
    DeadAgentRun,
    /// Working-copy edits on disk that differ from `.ord/wc-state` and have
    /// not yet been snapshotted or saved.
    UnsavedFiles,
    /// A local revision not reachable from any exported Git ref or another
    /// workspace.
    UnpublishedRevision,
    /// An interrupted checkout marker (`.ord/checkout-pending`) left on disk.
    InterruptedCheckout,
    /// An interrupted Git export marker (`.ord/git/export-pending`) left on disk.
    InterruptedGitExport,
    /// A parked Git commit under `refs/ord/parked/<encoded-branch>/<n>` or
    /// `parked:<branch>:<n>` View branch.
    ParkedGitCommit,
    /// A stale or contended lock, or a missing, moved, or foreign workspace root.
    StaleLockOrRoot,
}

impl OrphanClass {
    /// Stable snake_case identifier used in JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeadAgentRun => "dead_agent_run",
            Self::UnsavedFiles => "unsaved_files",
            Self::UnpublishedRevision => "unpublished_revision",
            Self::InterruptedCheckout => "interrupted_checkout",
            Self::InterruptedGitExport => "interrupted_git_export",
            Self::ParkedGitCommit => "parked_git_commit",
            Self::StaleLockOrRoot => "stale_lock_or_root",
        }
    }

    /// Human-readable label for terminal output.
    pub const fn label(self) -> &'static str {
        match self {
            Self::DeadAgentRun => "dead agent run",
            Self::UnsavedFiles => "unsaved files",
            Self::UnpublishedRevision => "unpublished revision",
            Self::InterruptedCheckout => "interrupted checkout",
            Self::InterruptedGitExport => "interrupted Git export",
            Self::ParkedGitCommit => "parked Git commit",
            Self::StaleLockOrRoot => "stale lock or workspace root",
        }
    }
}

/// One orphaned or stranded item discovered by the read-only scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OrphanItem {
    /// One of the seven M9b R13 orphan classes.
    pub class: OrphanClass,
    /// Stable identifier (run ID prefix, revision prefix, ref name, or path).
    pub id: String,
    /// Human-readable description of what was found.
    pub summary: String,
    /// Whether this work is also reachable from another exported ref or workspace.
    pub reachable_elsewhere: bool,
    /// Concrete reachability locations when [`Self::reachable_elsewhere`] is `true`.
    pub reachability_locations: Vec<String>,
    /// Exact recovery command reusing existing forward operations (`RESCUE`,
    /// `RUN_CLOSED`, `UNDO`, `UNDO_RUN`, `ord save`, `ord git sync`, etc.).
    pub recovery_command: String,
    /// Whether this item blocks destructive `ord gc` pruning unless `--force` is passed.
    pub blocks_gc: bool,
}

impl OrphanItem {
    /// Serializes this item into the `ordinality.cli.v1` JSON DOM.
    pub fn to_json(&self) -> Json {
        Json::Object(vec![
            ("class", Json::text(self.class.as_str())),
            ("id", Json::text(&self.id)),
            ("summary", Json::text(&self.summary)),
            ("reachable_elsewhere", Json::Bool(self.reachable_elsewhere)),
            (
                "reachability_locations",
                Json::Array(self.reachability_locations.iter().map(Json::text).collect()),
            ),
            ("recovery_command", Json::text(&self.recovery_command)),
            ("blocks_gc", Json::Bool(self.blocks_gc)),
        ])
    }
}

/// Health status of local working-copy metadata observed during [`scan_repo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WorkingCopyMetadataStatus {
    /// Local working-copy metadata is healthy.
    Ok,
    /// `.ord/wc-state.journal` had a truncated or damaged tail frame that was
    /// discarded during replay and will be compacted on the next write.
    Warn(String),
    /// One or more local working-copy metadata files are corrupt.
    Error(String),
}

/// Read-only diagnostic report produced by [`scan_repo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OrphanReport {
    /// Repository root path.
    pub root: PathBuf,
    /// Whether the repository is colocated with Git.
    pub colocated: bool,
    /// All orphan items discovered across the seven M9b R13 classes.
    pub items: Vec<OrphanItem>,
    /// Repository-relative paths with unsaved working-copy edits on disk.
    pub unsaved_paths: Vec<Vec<u8>>,
    /// Health status of local working-copy metadata files.
    pub metadata_status: WorkingCopyMetadataStatus,
}

impl OrphanReport {
    /// Returns `true` when no orphan items of any class were found.
    pub fn is_clean(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns `true` when at least one item blocks destructive `ord gc` pruning.
    pub fn has_blocking_items(&self) -> bool {
        self.items.iter().any(|item| item.blocks_gc)
    }

    /// Returns all items that block destructive `ord gc` pruning.
    pub fn blocking_items(&self) -> Vec<&OrphanItem> {
        self.items.iter().filter(|item| item.blocks_gc).collect()
    }

    /// Returns `true` when unsaved working-copy files exist on disk.
    pub fn has_unsaved_files(&self) -> bool {
        !self.unsaved_paths.is_empty()
    }

    /// Counts items by [`OrphanClass`].
    pub fn count_by_class(&self, class: OrphanClass) -> u64 {
        let count = self.items.iter().filter(|i| i.class == class).count();
        u64::try_from(count).unwrap_or(u64::MAX)
    }
}

/// Runs the shared read-only orphan scanner across all seven M9b R13 classes.
///
/// Never acquires a write lock, never writes to `.ord`, and never persists
/// objects from [`ScanOverlayStore`].
pub(crate) fn scan_repo(
    repo: &Repo,
    idx: &OpIndex,
    lock_status: LockProbeStatus,
) -> Result<OrphanReport, CliError> {
    let colocated = colocate::is_colocated(repo);
    let mut items = Vec::new();
    let mut unsaved_paths = Vec::new();
    let mut metadata_errors = Vec::new();
    let mut journal_truncated_tail = false;

    // Class 1: Dead agent wrappers.
    let known_run_hexes = scan_dead_agent_runs(repo, idx, &mut items)?;

    // Class 2: Unsaved working-copy files (ephemeral ScanOverlayStore).
    match scan_unsaved_files(repo, idx, &mut items, &mut unsaved_paths) {
        Ok(truncated_tail) => journal_truncated_tail = truncated_tail,
        Err(err) => metadata_errors.push(err.to_string()),
    }

    // Shared read-only Git context for Classes 3 and 6 (if colocated).
    let git_ctx = if colocated {
        load_git_read_only(repo, idx)?
    } else {
        None
    };

    // Class 3: Unpublished revisions.
    scan_unpublished_revisions(repo, idx, colocated, git_ctx.as_ref(), &mut items)?;

    // Class 4: Interrupted checkouts.
    scan_interrupted_checkout(repo, &mut items, &mut metadata_errors);

    // Class 5: Interrupted Git exports.
    scan_interrupted_git_export(repo, &mut items);

    // Class 6: Parked Git commits.
    scan_parked_git_commits(repo, idx, git_ctx.as_ref(), &mut items)?;

    // Class 7: Stale locks and missing, moved, or foreign workspace roots.
    scan_stale_locks_and_roots(repo, colocated, lock_status, &known_run_hexes, &mut items)?;

    let metadata_status = if !metadata_errors.is_empty() {
        WorkingCopyMetadataStatus::Error(metadata_errors.join("; "))
    } else if journal_truncated_tail {
        WorkingCopyMetadataStatus::Warn(
            ".ord/wc-state.journal has a truncated or damaged tail frame (valid prefix replayed)"
                .to_owned(),
        )
    } else {
        WorkingCopyMetadataStatus::Ok
    };

    Ok(OrphanReport {
        root: repo.root().to_path_buf(),
        colocated,
        items,
        unsaved_paths,
        metadata_status,
    })
}

struct GitReadOnlyContext {
    mapping: Mapping,
    live_state: Option<GitState>,
    /// Revisions reachable from non-parked exported Git refs (`refs/heads/*`,
    /// `refs/tags/*`, `refs/remotes/*`), mapped to the ref names reaching them.
    exported_reachable: HashMap<ObjectId, Vec<String>>,
}

fn load_git_read_only(repo: &Repo, idx: &OpIndex) -> Result<Option<GitReadOnlyContext>, CliError> {
    let mapping = mapping::load_read_only(repo, idx)?;
    let live_state = match Git::find(repo.root()) {
        Ok(git) => match config::read(&git, repo) {
            Ok(cfg) => refs::read_state(git.git_dir(), &cfg, &git).ok(),
            Err(_) => None,
        },
        Err(_) => None,
    };

    let exported_reachable = collect_exported_reachable(repo, &mapping, live_state.as_ref())?;
    Ok(Some(GitReadOnlyContext {
        mapping,
        live_state,
        exported_reachable,
    }))
}

fn collect_exported_reachable(
    repo: &Repo,
    mapping: &Mapping,
    live_state: Option<&GitState>,
) -> Result<HashMap<ObjectId, Vec<String>>, CliError> {
    let mut tip_refs: Vec<(Vec<u8>, GitId)> = Vec::new();
    if let Some(state) = live_state {
        for (name, git_id) in &state.refs {
            if is_published_git_ref(name) {
                tip_refs.push((name.clone(), git_id.clone()));
            }
        }
    } else if let Some(sync) = mapping.sync_point() {
        for (name, git_id) in sync.refs() {
            if is_published_git_ref(name) {
                tip_refs.push((name.clone(), git_id.clone()));
            }
        }
    }

    let mut reachable: HashMap<ObjectId, Vec<String>> = HashMap::new();
    for (ref_name, git_id) in tip_refs {
        let Some(tip_rev) = mapping.revision_for_git(&git_id) else {
            continue;
        };
        let loc = format!("git:{}", escape(&ref_name));
        let mut stack = vec![tip_rev.clone()];
        let mut visited: HashSet<ObjectId> = HashSet::new();
        while let Some(rev) = stack.pop() {
            if !visited.insert(rev.clone()) {
                continue;
            }
            let locs = reachable.entry(rev.clone()).or_default();
            if !locs.contains(&loc) {
                locs.push(loc.clone());
            }
            if let Ok(bytes) = repo.store().get(&rev)
                && let Ok(change) = Change::decode(&bytes)
            {
                for parent in change.parents {
                    stack.push(parent);
                }
            }
        }
    }
    for locs in reachable.values_mut() {
        locs.sort();
    }
    Ok(reachable)
}

fn is_published_git_ref(name: &[u8]) -> bool {
    name.starts_with(b"refs/heads/")
        || name.starts_with(b"refs/tags/")
        || name.starts_with(b"refs/remotes/")
}

/// Class 1: Dead agent wrappers via `OpIndex::run_is_open` and non-blocking
/// shared lock probes on `.ord/runs/<run>/active`.
///
/// Returns the set of all known run hex IDs from the oplog so Class 7 can
/// distinguish unknown stale run lock files from normal closed/ended runs.
fn scan_dead_agent_runs(
    repo: &Repo,
    idx: &OpIndex,
    items: &mut Vec<OrphanItem>,
) -> Result<HashSet<String>, CliError> {
    let mut known_runs = HashSet::new();
    for op in idx.ops() {
        if op.op_type != op_type::RUN_START {
            continue;
        }
        let Some(run_bytes) = op.run.as_deref().and_then(|r| <[u8; 16]>::try_from(r).ok()) else {
            continue;
        };
        let run_hex = hex::encode(run_bytes);
        known_runs.insert(run_hex.clone());
        if !idx.run_is_open(&op.op_id) {
            continue;
        }
        let active_path = repo.dir().join("runs").join(&run_hex).join("active");
        let is_dead = match File::open(&active_path) {
            Ok(file) => match file.try_lock_shared() {
                Ok(()) => {
                    drop(file);
                    true
                }
                Err(TryLockError::WouldBlock) => false,
                Err(TryLockError::Error(source)) => {
                    return Err(CliError::Io {
                        path: active_path,
                        source,
                    });
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(source) => {
                return Err(CliError::Io {
                    path: active_path,
                    source,
                });
            }
        };
        if is_dead {
            let short = short_hex(&run_hex);
            items.push(OrphanItem {
                class: OrphanClass::DeadAgentRun,
                id: short.to_owned(),
                summary: format!(
                    "agent run {short} is still open in the operation log but its wrapper is no longer running"
                ),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery_command: format!("ord agent close {short}"),
                blocks_gc: true,
            });
        }
    }
    Ok(known_runs)
}

/// Class 2: Unsaved working-copy files via an ephemeral [`ScanOverlayStore`]
/// scan against `.ord/wc-state`. Returns whether `.ord/wc-state.journal` had a
/// truncated or damaged tail frame during replay.
fn scan_unsaved_files(
    repo: &Repo,
    idx: &OpIndex,
    items: &mut Vec<OrphanItem>,
    unsaved_paths: &mut Vec<Vec<u8>>,
) -> Result<bool, CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok(false);
    };
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let scan = scan_revision_with_store(repo, idx, &[], &overlay)?;
    let truncated_tail = scan.state.journal_had_truncated_tail();
    let Some((_, snap_rev)) = scan.changed else {
        return Ok(truncated_tail);
    };
    let recorded_view = load_view(&overlay, view_id)?;
    let recorded_change =
        Change::decode(&overlay.get(&recorded_view.working_copy)?).map_err(KernelError::from)?;
    let scanned_change = Change::decode(&overlay.get(&snap_rev)?).map_err(KernelError::from)?;
    if recorded_change.tree == scanned_change.tree {
        return Ok(truncated_tail);
    }
    let mut cache = TreeCache::new(&overlay);
    let diff = cache.diff_trees(&recorded_change.tree, &scanned_change.tree)?;
    if diff.is_empty() {
        return Ok(truncated_tail);
    }
    let mut paths: Vec<Vec<u8>> = diff.into_keys().collect();
    paths.sort();
    let sample: Vec<String> = paths.iter().take(5).map(|p| escape(p)).collect();
    let suffix = if paths.len() > sample.len() {
        format!(" (+{} more)", paths.len().saturating_sub(sample.len()))
    } else {
        String::new()
    };
    let summary = format!(
        "{} unsaved working-copy file(s) differ from .ord/wc-state: {}{suffix}",
        paths.len(),
        sample.join(", ")
    );
    *unsaved_paths = paths;
    items.push(OrphanItem {
        class: OrphanClass::UnsavedFiles,
        id: "working-copy".to_owned(),
        summary,
        reachable_elsewhere: false,
        reachability_locations: Vec::new(),
        recovery_command: "ord save -m \"save working copy\"".to_owned(),
        blocks_gc: true,
    });
    Ok(truncated_tail)
}

/// Class 3: Unpublished revisions not reachable from any exported Git ref or
/// another workspace.
fn scan_unpublished_revisions(
    repo: &Repo,
    idx: &OpIndex,
    colocated: bool,
    git_ctx: Option<&GitReadOnlyContext>,
    items: &mut Vec<OrphanItem>,
) -> Result<(), CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok(());
    };
    let view = load_view(repo.store(), view_id)?;
    let empty_tree_id = empty_tree_object_id(repo)?;

    let mut reported: HashSet<ObjectId> = HashSet::new();
    let exported = git_ctx.map(|ctx| &ctx.exported_reachable);

    // Collect revisions reachable from the current View (branches, tags, working_copy).
    let view_reachable = collect_view_reachable(repo, &view);

    // 1. Non-empty working-copy revision (snapshotted changes not yet saved/published).
    if let Ok(wc_bytes) = repo.store().get(&view.working_copy)
        && let Ok(wc_change) = Change::decode(&wc_bytes)
    {
        let wc_has_changes = change_differs_from_parent(repo, &wc_change, &empty_tree_id);
        let is_exported = exported.is_some_and(|m| m.contains_key(&view.working_copy));
        if wc_has_changes && !is_exported && reported.insert(view.working_copy.clone()) {
            let prefix = short_obj_id(&view.working_copy);
            items.push(OrphanItem {
                class: OrphanClass::UnpublishedRevision,
                id: prefix.clone(),
                summary: format!(
                    "working-copy revision {prefix} has unpublished changes not saved or exported"
                ),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery_command: "ord save -m \"save working copy\"".to_owned(),
                blocks_gc: true,
            });
        }
    }

    // 2. When colocated with Git, check non-parked branch tips and tag tips in
    //    the current View that are not reachable from any exported Git ref.
    if colocated {
        for (name, rev) in view.branches() {
            if drift::base_for_parked_branch(name).is_some() {
                continue;
            }
            if exported.is_some_and(|m| m.contains_key(rev)) {
                continue;
            }
            if !reported.insert(rev.clone()) {
                continue;
            }
            let prefix = short_obj_id(rev);
            let branch_label = escape(name);
            items.push(OrphanItem {
                class: OrphanClass::UnpublishedRevision,
                id: prefix.clone(),
                summary: format!(
                    "branch '{branch_label}' revision {prefix} is not reachable from any exported Git ref"
                ),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery_command: "ord git sync".to_owned(),
                blocks_gc: true,
            });
        }
        for (name, rev) in view.tags() {
            if exported.is_some_and(|m| m.contains_key(rev)) {
                continue;
            }
            if !reported.insert(rev.clone()) {
                continue;
            }
            let prefix = short_obj_id(rev);
            let tag_label = escape(name);
            items.push(OrphanItem {
                class: OrphanClass::UnpublishedRevision,
                id: prefix.clone(),
                summary: format!(
                    "tag '{tag_label}' revision {prefix} is not reachable from any exported Git ref"
                ),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery_command: "ord git sync".to_owned(),
                blocks_gc: true,
            });
        }
    }

    // 3. Unreferenced RESCUE (9) revisions not reachable from the current View
    //    or from any exported Git ref.
    for op in idx.ops() {
        if op.op_type != op_type::RESCUE || op.undone {
            continue;
        }
        for rev in &op.created {
            let in_view = view_reachable.contains(rev);
            let in_git = exported.is_some_and(|m| m.contains_key(rev));
            if in_view || in_git || !reported.insert(rev.clone()) {
                continue;
            }
            let change_prefix = repo
                .store()
                .get(rev)
                .ok()
                .and_then(|bytes| Change::decode(&bytes).ok())
                .map(|c| short_hex(&hex::encode(c.id.0)).to_owned())
                .unwrap_or_else(|| short_obj_id(rev));
            let rev_prefix = short_obj_id(rev);
            items.push(OrphanItem {
                class: OrphanClass::UnpublishedRevision,
                id: rev_prefix.clone(),
                summary: format!(
                    "rescued revision {rev_prefix} (change {change_prefix}) is only reachable locally"
                ),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery_command: format!("ord restore --from {change_prefix}"),
                blocks_gc: true,
            });
        }
    }

    Ok(())
}

fn collect_view_reachable(repo: &Repo, view: &View) -> HashSet<ObjectId> {
    let mut seen = HashSet::new();
    let mut stack = Vec::new();
    stack.push(view.working_copy.clone());
    for (_, rev) in view.branches() {
        stack.push(rev.clone());
    }
    for (_, rev) in view.tags() {
        stack.push(rev.clone());
    }
    while let Some(rev) = stack.pop() {
        if !seen.insert(rev.clone()) {
            continue;
        }
        if let Ok(bytes) = repo.store().get(&rev)
            && let Ok(change) = Change::decode(&bytes)
        {
            for parent in change.parents {
                stack.push(parent);
            }
        }
    }
    seen
}

fn empty_tree_object_id(repo: &Repo) -> Result<ObjectId, CliError> {
    let encoded = Tree::empty().encode()?;
    Ok(ObjectId::of_encoded(repo.config().hash, &encoded))
}

fn change_differs_from_parent(repo: &Repo, change: &Change, empty_tree: &ObjectId) -> bool {
    if !change.description.is_empty() {
        return true;
    }
    match change.parents.first() {
        Some(parent) => repo
            .store()
            .get(parent)
            .ok()
            .and_then(|bytes| Change::decode(&bytes).ok())
            .is_none_or(|parent_change| parent_change.tree != change.tree),
        None => change.tree != *empty_tree,
    }
}

/// Class 4: Interrupted checkouts via `.ord/checkout-pending`.
fn scan_interrupted_checkout(
    repo: &Repo,
    items: &mut Vec<OrphanItem>,
    metadata_errors: &mut Vec<String>,
) {
    match pqvcs_cli_wc::wc::checkout::validate_marker(repo) {
        Ok(false) => {}
        Ok(true) => {
            items.push(OrphanItem {
                class: OrphanClass::InterruptedCheckout,
                id: checkout::MARKER.to_owned(),
                summary: "an interrupted checkout marker (.ord/checkout-pending) is present"
                    .to_owned(),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery_command: "ord status".to_owned(),
                blocks_gc: true,
            });
        }
        Err(err) => {
            metadata_errors.push(err.to_string());
            items.push(OrphanItem {
                class: OrphanClass::InterruptedCheckout,
                id: checkout::MARKER.to_owned(),
                summary: "corrupt checkout marker (.ord/checkout-pending) is present".to_owned(),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery_command: "ord verify --repair".to_owned(),
                blocks_gc: true,
            });
        }
    }
}

/// Class 5: Interrupted Git exports via `.ord/git/export-pending`.
fn scan_interrupted_git_export(repo: &Repo, items: &mut Vec<OrphanItem>) {
    if git_sync::has_pending_export(repo) {
        items.push(OrphanItem {
            class: OrphanClass::InterruptedGitExport,
            id: git_sync::MARKER.to_owned(),
            summary: "an interrupted Git export marker (.ord/git/export-pending) is present"
                .to_owned(),
            reachable_elsewhere: false,
            reachability_locations: Vec::new(),
            recovery_command: "ord git sync".to_owned(),
            blocks_gc: true,
        });
    }
}

/// Class 6: Parked Git commits under `refs/ord/parked/<encoded-branch>/<n>`
/// and `parked:<branch>:<n>` View branches.
fn scan_parked_git_commits(
    repo: &Repo,
    idx: &OpIndex,
    git_ctx: Option<&GitReadOnlyContext>,
    items: &mut Vec<OrphanItem>,
) -> Result<(), CliError> {
    let mut seen_parked_branches: BTreeSet<Vec<u8>> = BTreeSet::new();

    // 1. View branches named `parked:<branch>:<n>`.
    if let Some(view_id) = idx.current_view() {
        let view = load_view(repo.store(), view_id)?;
        for (branch, rev) in view.branches() {
            let Some(base) = drift::base_for_parked_branch(branch) else {
                continue;
            };
            seen_parked_branches.insert(branch.clone());
            let locations = git_ctx
                .and_then(|ctx| ctx.exported_reachable.get(rev))
                .cloned()
                .unwrap_or_default();
            let reachable_elsewhere = !locations.is_empty();
            let rev_prefix = short_obj_id(rev);
            let branch_label = escape(branch);
            let base_quoted = shell_quote(&escape(base));
            items.push(OrphanItem {
                class: OrphanClass::ParkedGitCommit,
                id: branch_label.clone(),
                summary: format!(
                    "parked branch '{branch_label}' (revision {rev_prefix}) diverged from '{base_quoted}'"
                ),
                reachable_elsewhere,
                reachability_locations: locations,
                recovery_command: format!("ord rebase -s {rev_prefix} -d {base_quoted}"),
                blocks_gc: !reachable_elsewhere,
            });
        }
    }

    // 2. Live Git refs under `refs/ord/parked/` not already represented in the View.
    if let Some(ctx) = git_ctx
        && let Some(state) = &ctx.live_state
    {
        for (ref_name, git_id) in &state.refs {
            if !ref_name.starts_with(b"refs/ord/parked/") {
                continue;
            }
            if let Some(view_branch) = drift::branch_for_ref(ref_name)
                && seen_parked_branches.contains(&view_branch)
            {
                continue;
            }
            let locations = ctx
                .mapping
                .revision_for_git(git_id)
                .and_then(|rev| ctx.exported_reachable.get(rev))
                .cloned()
                .unwrap_or_default();
            let reachable_elsewhere = !locations.is_empty();
            let ref_label = escape(ref_name);
            let git_hex = hex::encode(git_id.bytes());
            let git_short = short_hex(&git_hex);
            items.push(OrphanItem {
                class: OrphanClass::ParkedGitCommit,
                id: ref_label.clone(),
                summary: format!(
                    "parked Git ref '{ref_label}' (commit {git_short}) has not been integrated"
                ),
                reachable_elsewhere,
                reachability_locations: locations,
                recovery_command: "ord git sync".to_owned(),
                blocks_gc: !reachable_elsewhere,
            });
        }
    }

    Ok(())
}

/// Class 7: Stale locks and missing, moved, or foreign workspace roots.
fn scan_stale_locks_and_roots(
    repo: &Repo,
    colocated: bool,
    lock_status: LockProbeStatus,
    known_run_hexes: &HashSet<String>,
    items: &mut Vec<OrphanItem>,
) -> Result<(), CliError> {
    // 1. Repository lock probe outcome.
    match lock_status {
        LockProbeStatus::Available => {}
        LockProbeStatus::WriterActive => {
            items.push(OrphanItem {
                class: OrphanClass::StaleLockOrRoot,
                id: ".ord/lock".to_owned(),
                summary: "repository lock (.ord/lock) is currently held by another process"
                    .to_owned(),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery_command: "ord doctor".to_owned(),
                blocks_gc: true,
            });
        }
        LockProbeStatus::Missing => {
            items.push(OrphanItem {
                class: OrphanClass::StaleLockOrRoot,
                id: ".ord/lock".to_owned(),
                summary: "repository lock file (.ord/lock) is missing".to_owned(),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery_command: "ord verify".to_owned(),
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
                recovery_command: "ord verify".to_owned(),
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
                        recovery_command: format!("rm .git/{lock_name}"),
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
            recovery_command: "ord doctor".to_owned(),
            blocks_gc: true,
        });
    } else if !root.is_dir() {
        items.push(OrphanItem {
            class: OrphanClass::StaleLockOrRoot,
            id: escape(root.as_os_str().as_encoded_bytes()),
            summary: "workspace root directory is missing or moved".to_owned(),
            reachable_elsewhere: false,
            reachability_locations: Vec::new(),
            recovery_command: "ord doctor".to_owned(),
            blocks_gc: true,
        });
    }

    // 5. Linked workspace metadata checks if `.ord/workspaces/` exists.
    scan_linked_workspace_roots(repo, items);

    Ok(())
}

/// Inspects `.ord/workspaces/<id>/workspace-state` (or `root`) entries if
/// present, reporting missing, moved, or foreign workspace roots.
fn scan_linked_workspace_roots(repo: &Repo, items: &mut Vec<OrphanItem>) {
    let workspaces_dir = repo.dir().join("workspaces");
    let Ok(entries) = fs::read_dir(&workspaces_dir) else {
        return;
    };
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
        if let Some(reason) = detect_foreign_path(recorded, cfg!(windows)) {
            items.push(OrphanItem {
                class: OrphanClass::StaleLockOrRoot,
                id: format!("workspace:{short}"),
                summary: format!(
                    "linked workspace {short} root '{}' uses a foreign OS path format ({reason})",
                    escape(recorded.as_bytes())
                ),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery_command: "ord doctor".to_owned(),
                blocks_gc: true,
            });
            continue;
        }
        let recorded_path = Path::new(recorded);
        if !recorded_path.is_dir() {
            items.push(OrphanItem {
                class: OrphanClass::StaleLockOrRoot,
                id: format!("workspace:{short}"),
                summary: format!(
                    "linked workspace {short} root '{}' is missing or moved",
                    escape(recorded.as_bytes())
                ),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery_command: "ord doctor".to_owned(),
                blocks_gc: true,
            });
        }
    }
}

/// Detects cross-OS foreign path formats (M9b R12/R13):
/// - On Windows (`is_windows == true`): WSL paths like `/mnt/c/...`
/// - On Unix/Linux (`is_windows == false`): Windows drive paths like `C:\...` or `C:/...`
pub(crate) fn detect_foreign_path(path: &str, is_windows: bool) -> Option<&'static str> {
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

fn short_hex(hex_str: &str) -> &str {
    hex_str.get(..SHORT_ID_LEN).unwrap_or(hex_str)
}

fn short_obj_id(id: &ObjectId) -> String {
    let rendered = hex::encode(id.digest());
    short_hex(&rendered).to_owned()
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
}
