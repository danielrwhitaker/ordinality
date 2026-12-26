//! Cached per-invocation Git bridge state and working-copy Git rules.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::ignore::ExcludeSource;
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_cli_core::wc::tree::SnapshotTreeState;
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};

use crate::git::binary::Git;
use crate::git::colocate::{self, BridgeConfig, ResolvedGitDirs};
use crate::git::config::{self, GitConfig};
use crate::git::index;
use crate::git::mapping::Mapping;
use crate::git::refs::GitState;
use crate::git::sync;

/// Cached per-invocation filesystem probes for colocated Git state.
#[derive(Debug, Default)]
struct ColocatedProbes {
    colocated: Option<bool>,
    bridge_config: Option<Option<BridgeConfig>>,
    git_dirs: Option<ResolvedGitDirs>,
    sparse_checkout: Option<bool>,
    export_pending: Option<bool>,
    in_progress: Option<Option<&'static str>>,
}

/// Explicit `HEAD` attachment preference for a colocated Git export (e.g. from
/// `ord switch` or `ord undo` reversing a switch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesiredHead {
    /// Attach `HEAD` to this full ref name (e.g. `refs/heads/feat/login`) when
    /// it points to the exported working-copy parent commit.
    Attached(Vec<u8>),
    /// Detach `HEAD` at the exported working-copy parent commit.
    Detached,
}

/// Cached per-invocation Git bridge and working-copy state shared across
/// command preparation, rendering, and completion so routine colocated
/// commands avoid repeating Git discovery, config reads, ref scans, mapping
/// replays, working-copy state loads, and bridge-mark loads.
#[derive(Debug, Default)]
pub struct BridgeContext {
    probes: ColocatedProbes,
    mapping: Option<(usize, Option<ObjectId>, Mapping)>,
    sync_point: Option<(usize, Option<ObjectId>, GitSyncRecord)>,
    git: Option<Git>,
    config: Option<GitConfig>,
    git_state: Option<GitState>,
    wc_state: Option<WcState>,
    snapshot_tree: Option<SnapshotTreeState>,
    view_change: Option<(ObjectId, View, Change)>,
    bridge_marked: Option<BTreeSet<Vec<u8>>>,
    desired_head: Option<DesiredHead>,
}

impl BridgeContext {
    /// Whether `repo` is colocated, caching the `.ord/git/config` probe (and
    /// parsed [`BridgeConfig`] when valid) for this invocation.
    pub fn is_colocated(&mut self, repo: &Repo) -> bool {
        if let Some(colocated) = self.probes.colocated {
            return colocated;
        }
        let colocated = match colocate::read_config(repo) {
            Ok(Some(cfg)) => {
                self.probes.bridge_config = Some(Some(cfg));
                true
            }
            Ok(None) => {
                self.probes.bridge_config = Some(None);
                false
            }
            Err(_) => colocate::is_colocated(repo),
        };
        self.probes.colocated = Some(colocated);
        colocated
    }

    /// Reads `.ord/git/config`, reusing the cached [`BridgeConfig`] when
    /// already loaded in this invocation.
    pub fn bridge_config(&mut self, repo: &Repo) -> Result<Option<BridgeConfig>, CliError> {
        if let Some(cfg) = self.probes.bridge_config {
            return Ok(cfg);
        }
        let cfg = colocate::read_config(repo)?;
        self.probes.colocated = Some(cfg.is_some());
        self.probes.bridge_config = Some(cfg);
        Ok(cfg)
    }

    /// Validates `<root>/.git` once and caches its resolved `git_dir` and
    /// `common_dir` for this invocation. Always fails closed on invalid `.git`
    /// directories.
    pub fn resolved_git_dirs(&mut self, repo: &Repo) -> Result<ResolvedGitDirs, CliError> {
        if let Some(git_dirs) = &self.probes.git_dirs {
            return Ok(git_dirs.clone());
        }
        let git_dirs = colocate::resolve_git_dirs(repo.root())?;
        self.probes.git_dirs = Some(git_dirs.clone());
        Ok(git_dirs)
    }

    /// Validates `<root>/.git` once and caches its path for this invocation.
    /// Always fails closed on invalid `.git` directories.
    pub fn validated_dot_git(&mut self, repo: &Repo) -> Result<PathBuf, CliError> {
        self.resolved_git_dirs(repo).map(|dirs| dirs.git_dir)
    }

    /// Whether `<dot_git>/info/sparse-checkout` exists, cached for this
    /// invocation.
    pub fn sparse_checkout_exists(&mut self, dot_git: &Path) -> bool {
        if let Some(exists) = self.probes.sparse_checkout {
            return exists;
        }
        let exists = dot_git
            .join("info")
            .join("sparse-checkout")
            .try_exists()
            .unwrap_or(false);
        self.probes.sparse_checkout = Some(exists);
        exists
    }

    /// Whether `.ord/git/export-pending` is currently present on disk, cached
    /// until invalidated by export recovery, export execution, or index update.
    pub fn export_pending(&mut self, repo: &Repo) -> bool {
        if let Some(present) = self.probes.export_pending {
            return present;
        }
        let present = sync::has_pending_export(repo);
        self.probes.export_pending = Some(present);
        present
    }

    /// Returns the currently cached `export-pending` probe result, if any.
    pub fn cached_export_pending(&self) -> Option<bool> {
        self.probes.export_pending
    }

    /// Clears the cached `.ord/git/export-pending` probe result.
    pub fn invalidate_export_pending(&mut self) {
        self.probes.export_pending = None;
    }

    /// Reports the Git operation in progress in `git_dir`, caching the 7
    /// `.git/*` marker probes for this invocation until invalidated.
    pub fn in_progress(&mut self, git_dir: &Path) -> Result<Option<&'static str>, CliError> {
        if let Some(op) = self.probes.in_progress {
            return Ok(op);
        }
        let op = index::in_progress(git_dir)?;
        self.probes.in_progress = Some(op);
        Ok(op)
    }

    /// Stores a [`Mapping`] keyed by the current `idx.git_syncs()` snapshot.
    pub fn set_mapping(&mut self, idx: &OpIndex, mapping: Mapping) {
        let syncs = idx.git_syncs();
        self.mapping = Some((syncs.len(), syncs.last().cloned(), mapping));
        self.sync_point = None;
    }

    /// Stores a header-only [`GitSyncRecord`] keyed by the current
    /// `idx.git_syncs()` snapshot.
    pub fn set_sync_point(&mut self, idx: &OpIndex, sync_point: GitSyncRecord) {
        let syncs = idx.git_syncs();
        self.sync_point = Some((syncs.len(), syncs.last().cloned(), sync_point));
    }

    /// Stores `mapping` when present, otherwise stores the header-only
    /// `sync_point` when present.
    pub(crate) fn set_mapping_or_sync_point(
        &mut self,
        idx: &OpIndex,
        mapping: Option<Mapping>,
        sync_point: Option<GitSyncRecord>,
    ) {
        if let Some(mapping) = mapping {
            self.set_mapping(idx, mapping);
        } else if let Some(sync) = sync_point {
            self.set_sync_point(idx, sync);
        }
    }

    /// Returns the cached [`GitSyncRecord`] if `idx.git_syncs()` has not
    /// changed since it was cached, consulting any fresh [`Mapping`] first.
    pub fn sync_point(&self, idx: &OpIndex) -> Option<&GitSyncRecord> {
        if let Some(mapping) = self.mapping(idx) {
            return mapping.sync_point();
        }
        let (count, last, sync_point) = self.sync_point.as_ref()?;
        let syncs = idx.git_syncs();
        (*count == syncs.len() && last.as_ref() == syncs.last()).then_some(sync_point)
    }

    /// Returns the cached [`Mapping`] if `idx.git_syncs()` has not changed
    /// since it was cached.
    pub fn mapping(&self, idx: &OpIndex) -> Option<&Mapping> {
        let (count, last, mapping) = self.mapping.as_ref()?;
        let syncs = idx.git_syncs();
        (*count == syncs.len() && last.as_ref() == syncs.last()).then_some(mapping)
    }

    /// Takes the cached [`Mapping`] if `idx.git_syncs()` has not changed,
    /// clearing any stale entry.
    pub fn take_mapping(&mut self, idx: &OpIndex) -> Option<Mapping> {
        let fresh = self.mapping(idx).is_some();
        if fresh {
            self.mapping.take().map(|(_, _, mapping)| mapping)
        } else {
            self.mapping = None;
            None
        }
    }

    /// Returns the cached [`Git`] handle, if any.
    pub fn git(&self) -> Option<&Git> {
        self.git.as_ref()
    }

    /// Takes the cached [`Git`] handle, if any.
    pub fn take_git(&mut self) -> Option<Git> {
        self.git.take()
    }

    /// Stores a [`Git`] handle for reuse in this command.
    pub fn set_git(&mut self, git: Git) {
        self.git = Some(git);
    }

    /// Returns the cached [`GitConfig`], if any.
    pub fn config(&self) -> Option<&GitConfig> {
        self.config.as_ref()
    }

    /// Takes the cached [`GitConfig`], if any.
    pub fn take_config(&mut self) -> Option<GitConfig> {
        self.config.take()
    }

    /// Stores a [`GitConfig`] for reuse in this command.
    pub fn set_config(&mut self, config: GitConfig) {
        self.config = Some(config);
    }

    /// Returns the cached [`GitState`], if any.
    pub fn git_state(&self) -> Option<&GitState> {
        self.git_state.as_ref()
    }

    /// Takes the cached [`GitState`], if any.
    pub fn take_git_state(&mut self) -> Option<GitState> {
        self.git_state.take()
    }

    /// Stores a [`GitState`] for reuse in this command.
    pub fn set_git_state(&mut self, state: GitState) {
        self.git_state = Some(state);
    }

    /// Returns the cached [`WcState`], if any.
    pub fn wc_state(&self) -> Option<&WcState> {
        self.wc_state.as_ref()
    }

    /// Takes the cached [`WcState`], if any.
    pub fn take_wc_state(&mut self) -> Option<WcState> {
        self.wc_state.take()
    }

    /// Stores a [`WcState`] for reuse in this command.
    pub fn set_wc_state(&mut self, state: WcState) {
        self.wc_state = Some(state);
    }

    /// Returns the cached [`SnapshotTreeState`], if any.
    pub fn snapshot_tree(&self) -> Option<&SnapshotTreeState> {
        self.snapshot_tree.as_ref()
    }

    /// Takes the cached [`SnapshotTreeState`], if any.
    pub fn take_snapshot_tree(&mut self) -> Option<SnapshotTreeState> {
        self.snapshot_tree.take()
    }

    /// Stores a [`SnapshotTreeState`] for downstream reuse in this command.
    pub fn set_snapshot_tree(&mut self, snapshot: SnapshotTreeState) {
        self.snapshot_tree = Some(snapshot);
    }

    /// Clears the cached [`SnapshotTreeState`].
    pub fn invalidate_snapshot_tree(&mut self) {
        self.snapshot_tree = None;
    }

    /// Stores the decoded [`View`] and working-copy [`Change`] for `view_id`
    /// so later phases (such as `finish_with_context`) avoid re-decoding them.
    pub fn set_view_change(&mut self, view_id: ObjectId, view: View, working_copy: Change) {
        self.view_change = Some((view_id, view, working_copy));
    }

    /// Returns the cached [`View`] and working-copy [`Change`] for `view_id`,
    /// consulting any matching [`SnapshotTreeState`] first.
    pub fn view_change(&self, view_id: &ObjectId) -> Option<(&View, &Change)> {
        if let Some(snapshot) = self
            .snapshot_tree
            .as_ref()
            .filter(|snapshot| snapshot.view_id == *view_id)
        {
            return Some((&snapshot.view, &snapshot.working_copy));
        }
        self.view_change
            .as_ref()
            .filter(|(id, _, _)| id == view_id)
            .map(|(_, view, change)| (view, change))
    }

    /// Returns the cached bridge-marked paths, if any.
    pub fn bridge_marked(&self) -> Option<&BTreeSet<Vec<u8>>> {
        self.bridge_marked.as_ref()
    }

    /// Stores bridge-marked paths for reuse in this command.
    pub fn set_bridge_marked(&mut self, marked: BTreeSet<Vec<u8>>) {
        self.bridge_marked = Some(marked);
    }

    /// Returns the explicit `HEAD` attachment preference for the next export, if any.
    pub fn desired_head(&self) -> Option<&DesiredHead> {
        self.desired_head.as_ref()
    }

    /// Takes the explicit `HEAD` attachment preference for the next export, if any.
    pub fn take_desired_head(&mut self) -> Option<DesiredHead> {
        self.desired_head.take()
    }

    /// Sets an explicit `HEAD` attachment preference for the next colocated Git export.
    pub fn set_desired_head(&mut self, head: DesiredHead) {
        self.desired_head = Some(head);
    }

    /// Clears the cached [`Mapping`] and header-only sync point.
    pub fn invalidate_mapping(&mut self) {
        self.mapping = None;
        self.sync_point = None;
    }

    /// Clears the cached [`WcState`].
    pub fn invalidate_wc_state(&mut self) {
        self.wc_state = None;
    }

    /// Clears state that a Git export mutates (`Mapping`, `sync_point`,
    /// `GitState`, `snapshot_tree`, `view_change`, `bridge_marked`, and
    /// `export_pending`).
    pub fn invalidate_after_export(&mut self) {
        self.mapping = None;
        self.sync_point = None;
        self.git_state = None;
        self.snapshot_tree = None;
        self.view_change = None;
        self.bridge_marked = None;
        self.probes.export_pending = None;
        self.probes.in_progress = None;
    }
}

/// Builds the Git exclude file list (lowest precedence first) from a validated
/// `.git` directory and effective [`GitConfig`].
fn excludes_from_config(dot_git: &Path, cfg: &GitConfig) -> Vec<(ExcludeSource, PathBuf)> {
    let mut files = Vec::with_capacity(2);
    if let Some(path) = &cfg.excludes_file {
        files.push((ExcludeSource::ExcludesFile, path.clone()));
    }
    files.push((
        ExcludeSource::InfoExclude,
        dot_git.join("info").join("exclude"),
    ));
    files
}

/// Reads the Git settings and sparse-checkout marks a Snapshot needs. A
/// Repository that isn't colocated, or whose bridge is off because Git is
/// missing or refused ownership, has only the Windows rule. `sparse_paths`
/// itself starts no Git process when sparse checkout is off.
pub fn git_wc_rules(repo: &Repo, ctx: Option<&mut BridgeContext>) -> Result<GitWcRules, CliError> {
    git_wc_rules_inner(repo, ctx, true)
}

/// Like [`git_wc_rules`], but strictly read-only: reuses a valid
/// `.ord/git/config-cache` without writing one on cache miss.
pub fn git_wc_rules_read_only(repo: &Repo) -> Result<GitWcRules, CliError> {
    git_wc_rules_inner(repo, None, false)
}

/// Like [`git_wc_rules_read_only`], reusing cached [`BridgeContext`] state
/// without writing `.ord/git/config-cache` on cache miss.
pub fn git_wc_rules_read_only_with_context(
    repo: &Repo,
    ctx: Option<&mut BridgeContext>,
) -> Result<GitWcRules, CliError> {
    git_wc_rules_inner(repo, ctx, false)
}

fn git_wc_rules_inner(
    repo: &Repo,
    mut ctx: Option<&mut BridgeContext>,
    write_cache_on_miss: bool,
) -> Result<GitWcRules, CliError> {
    let mut rules = GitWcRules::default();
    let colocated = match ctx.as_deref_mut() {
        Some(ctx) => ctx.is_colocated(repo),
        None => colocate::is_colocated(repo),
    };
    if !colocated {
        rules.excludes = Some(Vec::new());
        return Ok(rules);
    }
    let dot_git = match ctx.as_deref_mut() {
        Some(ctx) => ctx.validated_dot_git(repo)?,
        None => colocate::validate_dot_git(repo.root())?,
    };
    let cached = match (
        ctx.as_deref_mut().and_then(BridgeContext::take_git),
        ctx.as_deref_mut().and_then(BridgeContext::take_config),
    ) {
        (git, Some(cfg)) => {
            colocate::validate_supported_layout(&cfg)?;
            Some((git, cfg))
        }
        (Some(git), None) => {
            // Put `git` back so the miss branch below reads config with it.
            if let Some(ctx) = ctx.as_deref_mut() {
                ctx.set_git(git);
            }
            None
        }
        (None, None) => {
            config::read_cache_valid_after_dot_git_check(repo)?.map(|(git, cfg)| (Some(git), cfg))
        }
    };
    let (git, cfg) = if let Some((cached_git, cfg)) = cached {
        rules.symlinks_as_files |= !cfg.symlinks;
        rules.ignore_case = cfg.ignorecase;
        rules.excludes = Some(excludes_from_config(&dot_git, &cfg));
        let sparse_file = match ctx.as_deref_mut() {
            Some(ctx) => ctx.sparse_checkout_exists(&dot_git),
            None => dot_git
                .join("info")
                .join("sparse-checkout")
                .try_exists()
                .unwrap_or(false),
        };
        if !cfg.sparse_checkout && !sparse_file {
            if let Some(ctx) = ctx.as_deref_mut() {
                if let Some(git) = cached_git {
                    ctx.set_git(git);
                }
                ctx.set_config(cfg);
            }
            return Ok(rules);
        }
        let git = match cached_git {
            Some(git) => git,
            None => match Git::find(repo.root()) {
                Ok(git) => git,
                Err(_) => {
                    if let Some(ctx) = ctx.as_deref_mut() {
                        ctx.set_config(cfg);
                    }
                    return Ok(rules);
                }
            },
        };
        (git, cfg)
    } else {
        let (git, cfg) = match ctx.as_deref_mut().and_then(BridgeContext::take_git) {
            Some(git) => match config::read(&git, repo) {
                Ok(cfg) => (git, cfg),
                Err(CliError::GitOwnershipRefused(_)) => {
                    if let Some(ctx) = ctx.as_deref_mut() {
                        ctx.set_git(git);
                    }
                    return Ok(rules);
                }
                Err(error) => {
                    if let Some(ctx) = ctx.as_deref_mut() {
                        ctx.set_git(git);
                    }
                    return Err(error);
                }
            },
            None => {
                let found = if write_cache_on_miss {
                    config::find_and_read(repo)
                } else {
                    config::find_and_read_read_only(repo)
                };
                match found {
                    Ok(config::FoundGitConfig::Ready(git, cfg)) => (git, *cfg),
                    Ok(config::FoundGitConfig::Unavailable(_)) => {
                        if let Some(cfg) = config::read_cached_config_when_git_unavailable(repo)? {
                            rules.symlinks_as_files |= !cfg.symlinks;
                            rules.ignore_case = cfg.ignorecase;
                            rules.excludes = Some(excludes_from_config(&dot_git, &cfg));
                        }
                        return Ok(rules);
                    }
                    Err(CliError::GitOwnershipRefused(_)) => return Ok(rules),
                    Err(error) => return Err(error),
                }
            }
        };
        rules.symlinks_as_files |= !cfg.symlinks;
        rules.ignore_case = cfg.ignorecase;
        rules.excludes = Some(excludes_from_config(&dot_git, &cfg));
        (git, cfg)
    };
    let sparse_file = match ctx.as_deref_mut() {
        Some(ctx) => ctx.sparse_checkout_exists(&dot_git),
        None => dot_git
            .join("info")
            .join("sparse-checkout")
            .try_exists()
            .unwrap_or(false),
    };
    let sparse = if !cfg.sparse_checkout && !sparse_file {
        Vec::new()
    } else {
        index::sparse_paths(&git, &cfg)?
    };
    if !sparse.is_empty() {
        let mut newly_loaded_bridge = None;
        let bridge = match ctx.as_deref().and_then(BridgeContext::bridge_marked) {
            Some(marked) => marked,
            None => newly_loaded_bridge.insert(index::bridge_marked(repo)?),
        };
        rules.sparse = sparse
            .into_iter()
            .filter(|path| !bridge.contains(path))
            .collect();
        if let (Some(ctx), Some(marked)) = (ctx.as_deref_mut(), newly_loaded_bridge) {
            ctx.set_bridge_marked(marked);
        }
    }
    if let Some(ctx) = ctx {
        ctx.set_git(git);
        ctx.set_config(cfg);
    }
    Ok(rules)
}
