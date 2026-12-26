//! Cached per-invocation Git bridge state and working-copy Git rules.

use std::any::Any;
use std::path::{Path, PathBuf};

use pqvcs_cli_bridge_api::GitBridgeCache;
pub use pqvcs_cli_bridge_api::{BridgeContext, DesiredHead};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::ignore::ExcludeSource;
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;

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
}

/// Concrete Git-specific cache stored inside [`BridgeContext`].
#[derive(Debug, Default)]
struct GitBridgeState {
    probes: ColocatedProbes,
    mapping: Option<(usize, Option<ObjectId>, Mapping)>,
    sync_point: Option<(usize, Option<ObjectId>, GitSyncRecord)>,
    git: Option<Git>,
    config: Option<GitConfig>,
    git_state: Option<GitState>,
}

impl GitBridgeCache for GitBridgeState {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn invalidate_after_export(&mut self) {
        self.mapping = None;
        self.sync_point = None;
        self.git_state = None;
        self.probes.export_pending = None;
    }
}

fn state_ref(ctx: &BridgeContext) -> Option<&GitBridgeState> {
    ctx.git_cache()?.as_any().downcast_ref::<GitBridgeState>()
}

fn state_mut(ctx: &mut BridgeContext) -> &mut GitBridgeState {
    if ctx
        .git_cache()
        .is_some_and(|cache| !cache.as_any().is::<GitBridgeState>())
    {
        *ctx = BridgeContext::default();
    }
    let cache = ctx.get_or_insert_git_cache(|| Box::<GitBridgeState>::default());
    #[allow(clippy::expect_used)]
    cache
        .as_any_mut()
        .downcast_mut::<GitBridgeState>()
        .expect("GitBridgeState initialized by pqvcs-cli-git")
}

/// Git-specific cached state accessors on [`BridgeContext`].
pub trait BridgeContextGitExt {
    /// Whether `repo` is colocated, caching the `.ord/git/config` probe (and
    /// parsed [`BridgeConfig`] when valid) for this invocation.
    fn is_colocated(&mut self, repo: &Repo) -> bool;

    /// Reads `.ord/git/config`, reusing the cached [`BridgeConfig`] when
    /// already loaded in this invocation.
    fn bridge_config(&mut self, repo: &Repo) -> Result<Option<BridgeConfig>, CliError>;

    /// Validates `<root>/.git` once and caches its resolved `git_dir` and
    /// `common_dir` for this invocation. Always fails closed on invalid `.git`
    /// directories.
    fn resolved_git_dirs(&mut self, repo: &Repo) -> Result<ResolvedGitDirs, CliError>;

    /// Validates `<root>/.git` once and caches its path for this invocation.
    /// Always fails closed on invalid `.git` directories.
    fn validated_dot_git(&mut self, repo: &Repo) -> Result<PathBuf, CliError>;

    /// Whether `<dot_git>/info/sparse-checkout` exists, cached for this
    /// invocation.
    fn sparse_checkout_exists(&mut self, dot_git: &Path) -> bool;

    /// Whether `.ord/git/export-pending` is currently present on disk, cached
    /// until invalidated by export recovery, export execution, or index update.
    fn export_pending(&mut self, repo: &Repo) -> bool;

    /// Returns the currently cached `export-pending` probe result, if any.
    fn cached_export_pending(&self) -> Option<bool>;

    /// Clears the cached `.ord/git/export-pending` probe result.
    fn invalidate_export_pending(&mut self);

    /// Stores a [`Mapping`] keyed by the current `idx.git_syncs()` snapshot.
    fn set_mapping(&mut self, idx: &OpIndex, mapping: Mapping);

    /// Stores a header-only [`GitSyncRecord`] keyed by the current
    /// `idx.git_syncs()` snapshot.
    fn set_sync_point(&mut self, idx: &OpIndex, sync_point: GitSyncRecord);

    /// Returns the cached [`GitSyncRecord`] if `idx.git_syncs()` has not
    /// changed since it was cached, consulting any fresh [`Mapping`] first.
    fn sync_point(&self, idx: &OpIndex) -> Option<&GitSyncRecord>;

    /// Returns the cached [`Mapping`] if `idx.git_syncs()` has not changed
    /// since it was cached.
    fn mapping(&self, idx: &OpIndex) -> Option<&Mapping>;

    /// Takes the cached [`Mapping`] if `idx.git_syncs()` has not changed,
    /// clearing any stale entry.
    fn take_mapping(&mut self, idx: &OpIndex) -> Option<Mapping>;

    /// Returns the cached [`Git`] handle, if any.
    fn git(&self) -> Option<&Git>;

    /// Takes the cached [`Git`] handle, if any.
    fn take_git(&mut self) -> Option<Git>;

    /// Stores a [`Git`] handle for reuse in this command.
    fn set_git(&mut self, git: Git);

    /// Returns the cached [`GitConfig`], if any.
    fn config(&self) -> Option<&GitConfig>;

    /// Takes the cached [`GitConfig`], if any.
    fn take_config(&mut self) -> Option<GitConfig>;

    /// Stores a [`GitConfig`] for reuse in this command.
    fn set_config(&mut self, config: GitConfig);

    /// Returns the cached [`GitState`], if any.
    fn git_state(&self) -> Option<&GitState>;

    /// Takes the cached [`GitState`], if any.
    fn take_git_state(&mut self) -> Option<GitState>;

    /// Stores a [`GitState`] for reuse in this command.
    fn set_git_state(&mut self, state: GitState);

    /// Clears the cached [`Mapping`] and header-only sync point.
    fn invalidate_mapping(&mut self);
}

impl BridgeContextGitExt for BridgeContext {
    fn is_colocated(&mut self, repo: &Repo) -> bool {
        let state = state_mut(self);
        if let Some(colocated) = state.probes.colocated {
            return colocated;
        }
        let colocated = match colocate::read_config(repo) {
            Ok(Some(cfg)) => {
                state.probes.bridge_config = Some(Some(cfg));
                true
            }
            Ok(None) => {
                state.probes.bridge_config = Some(None);
                false
            }
            Err(_) => colocate::is_colocated(repo),
        };
        state.probes.colocated = Some(colocated);
        colocated
    }

    fn bridge_config(&mut self, repo: &Repo) -> Result<Option<BridgeConfig>, CliError> {
        let state = state_mut(self);
        if let Some(cfg) = state.probes.bridge_config {
            return Ok(cfg);
        }
        let cfg = colocate::read_config(repo)?;
        state.probes.colocated = Some(cfg.is_some());
        state.probes.bridge_config = Some(cfg);
        Ok(cfg)
    }

    fn resolved_git_dirs(&mut self, repo: &Repo) -> Result<ResolvedGitDirs, CliError> {
        let state = state_mut(self);
        if let Some(git_dirs) = &state.probes.git_dirs {
            return Ok(git_dirs.clone());
        }
        let git_dirs = colocate::resolve_git_dirs(repo.root())?;
        state.probes.git_dirs = Some(git_dirs.clone());
        Ok(git_dirs)
    }

    fn validated_dot_git(&mut self, repo: &Repo) -> Result<PathBuf, CliError> {
        self.resolved_git_dirs(repo).map(|dirs| dirs.git_dir)
    }

    fn sparse_checkout_exists(&mut self, dot_git: &Path) -> bool {
        let state = state_mut(self);
        if let Some(exists) = state.probes.sparse_checkout {
            return exists;
        }
        let exists = dot_git
            .join("info")
            .join("sparse-checkout")
            .try_exists()
            .unwrap_or(false);
        state.probes.sparse_checkout = Some(exists);
        exists
    }

    fn export_pending(&mut self, repo: &Repo) -> bool {
        let state = state_mut(self);
        if let Some(present) = state.probes.export_pending {
            return present;
        }
        let present = sync::has_pending_export(repo);
        state.probes.export_pending = Some(present);
        present
    }

    fn cached_export_pending(&self) -> Option<bool> {
        state_ref(self)?.probes.export_pending
    }

    fn invalidate_export_pending(&mut self) {
        if let Some(cache) = self.git_cache_mut()
            && let Some(state) = cache.as_any_mut().downcast_mut::<GitBridgeState>()
        {
            state.probes.export_pending = None;
        }
    }

    fn set_mapping(&mut self, idx: &OpIndex, mapping: Mapping) {
        let state = state_mut(self);
        let syncs = idx.git_syncs();
        state.mapping = Some((syncs.len(), syncs.last().cloned(), mapping));
        state.sync_point = None;
    }

    fn set_sync_point(&mut self, idx: &OpIndex, sync_point: GitSyncRecord) {
        let state = state_mut(self);
        let syncs = idx.git_syncs();
        state.sync_point = Some((syncs.len(), syncs.last().cloned(), sync_point));
    }

    fn sync_point(&self, idx: &OpIndex) -> Option<&GitSyncRecord> {
        if let Some(mapping) = self.mapping(idx) {
            return mapping.sync_point();
        }
        let (count, last, sync_point) = state_ref(self)?.sync_point.as_ref()?;
        let syncs = idx.git_syncs();
        (*count == syncs.len() && last.as_ref() == syncs.last()).then_some(sync_point)
    }

    fn mapping(&self, idx: &OpIndex) -> Option<&Mapping> {
        let (count, last, mapping) = state_ref(self)?.mapping.as_ref()?;
        let syncs = idx.git_syncs();
        (*count == syncs.len() && last.as_ref() == syncs.last()).then_some(mapping)
    }

    fn take_mapping(&mut self, idx: &OpIndex) -> Option<Mapping> {
        let fresh = self.mapping(idx).is_some();
        let state = state_mut(self);
        if fresh {
            state.mapping.take().map(|(_, _, mapping)| mapping)
        } else {
            state.mapping = None;
            None
        }
    }

    fn git(&self) -> Option<&Git> {
        state_ref(self)?.git.as_ref()
    }

    fn take_git(&mut self) -> Option<Git> {
        state_mut(self).git.take()
    }

    fn set_git(&mut self, git: Git) {
        state_mut(self).git = Some(git);
    }

    fn config(&self) -> Option<&GitConfig> {
        state_ref(self)?.config.as_ref()
    }

    fn take_config(&mut self) -> Option<GitConfig> {
        state_mut(self).config.take()
    }

    fn set_config(&mut self, config: GitConfig) {
        state_mut(self).config = Some(config);
    }

    fn git_state(&self) -> Option<&GitState> {
        state_ref(self)?.git_state.as_ref()
    }

    fn take_git_state(&mut self) -> Option<GitState> {
        state_mut(self).git_state.take()
    }

    fn set_git_state(&mut self, state: GitState) {
        state_mut(self).git_state = Some(state);
    }

    fn invalidate_mapping(&mut self) {
        if let Some(cache) = self.git_cache_mut()
            && let Some(state) = cache.as_any_mut().downcast_mut::<GitBridgeState>()
        {
            state.mapping = None;
            state.sync_point = None;
        }
    }
}

/// Stores `mapping` when present, otherwise stores the header-only
/// `sync_point` when present.
pub(crate) fn set_mapping_or_sync_point(
    ctx: &mut BridgeContext,
    idx: &OpIndex,
    mapping: Option<Mapping>,
    sync_point: Option<GitSyncRecord>,
) {
    if let Some(mapping) = mapping {
        ctx.set_mapping(idx, mapping);
    } else if let Some(sync) = sync_point {
        ctx.set_sync_point(idx, sync);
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
        ctx.as_deref_mut().and_then(BridgeContextGitExt::take_git),
        ctx.as_deref_mut()
            .and_then(BridgeContextGitExt::take_config),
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
        let (git, cfg) = match ctx.as_deref_mut().and_then(BridgeContextGitExt::take_git) {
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
