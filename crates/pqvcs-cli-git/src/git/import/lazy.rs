//! Lazy resource wrappers for colocated Git imports.

use std::collections::{BTreeMap, HashMap, HashSet};

use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Tree, View};
use pqvcs_kernel::store::ObjectStore;

use super::super::attributes::AttributesLoader;
use super::super::binary::Git;
use super::super::config::GitConfig;
use super::super::convert::{self, AttributeScratch, FilterState};
use super::super::drift::{ParkedName, ParkedNumbering};
use super::super::objects::CatFile;
use super::super::refs::{self, GitState};
use super::{load, store, ParsedGitTreeCache, ProbeCache, TreeBudgetCache};

/// Lazily initializes a [`CatFile`] reader configured with
/// `--no-replace-objects`, reading loose and packed objects in-process and only
/// starting a `git --no-replace-objects cat-file --batch` child as a fallback.
pub(super) struct LazyCatFile<'a> {
    git: &'a Git,
    reader: Option<CatFile>,
}

impl<'a> LazyCatFile<'a> {
    pub(super) fn new(git: &'a Git) -> Self {
        Self { git, reader: None }
    }

    pub(super) fn get_mut(&mut self) -> Result<&mut CatFile, CliError> {
        match self.reader {
            Some(ref mut reader) => Ok(reader),
            None => Ok(self
                .reader
                .insert(CatFile::start_without_replacements(self.git)?)),
        }
    }
}

/// Commit-import and working-copy checkout caches, initialized on demand only
/// when commit walking or working-copy checkout runs.
pub(super) struct ImportCaches {
    pub(super) empty_tree: ObjectId,
    pub(super) probe_cache: ProbeCache,
    pub(super) budget_cache: TreeBudgetCache,
    pub(super) tree_cache: ParsedGitTreeCache,
    pub(super) attrs_loader: AttributesLoader,
    pub(super) scratch: AttributeScratch,
    pub(super) filter_state: FilterState,
    pub(super) driver_fingerprints: BTreeMap<Vec<u8>, String>,
}

impl ImportCaches {
    pub(super) fn get_or_init<'a>(
        slot: &'a mut Option<Self>,
        repo: &Repo,
        object_store: &dyn ObjectStore,
        cfg: &GitConfig,
    ) -> Result<&'a mut Self, CliError> {
        match slot {
            Some(caches) => Ok(caches),
            None => {
                #[cfg(debug_assertions)]
                record_import_caches_init();
                Ok(slot.insert(Self {
                    empty_tree: store(object_store, &Tree::empty())?,
                    probe_cache: HashMap::new(),
                    budget_cache: HashMap::new(),
                    tree_cache: ParsedGitTreeCache::default(),
                    attrs_loader: AttributesLoader::new(repo, cfg),
                    scratch: AttributeScratch::new(repo, cfg),
                    filter_state: FilterState::load(repo),
                    driver_fingerprints: convert::compute_driver_fingerprints(repo.root(), cfg),
                }))
            }
        }
    }
}

/// Lazily loads [`ParkedNumbering`] on the first parking allocation so
/// drift-free imports avoid scanning historical `View` objects in `idx.ops()`.
pub(super) struct LazyParkedNumbering<'a> {
    object_store: &'a dyn ObjectStore,
    idx: &'a OpIndex,
    state: &'a GitState,
    sync: Option<&'a GitSyncRecord>,
    view: &'a View,
    cfg: &'a GitConfig,
    loaded: Option<ParkedNumbering>,
}

impl<'a> LazyParkedNumbering<'a> {
    pub(super) fn new(
        object_store: &'a dyn ObjectStore,
        idx: &'a OpIndex,
        state: &'a GitState,
        sync: Option<&'a GitSyncRecord>,
        view: &'a View,
        cfg: &'a GitConfig,
    ) -> Self {
        Self {
            object_store,
            idx,
            state,
            sync,
            view,
            cfg,
            loaded: None,
        }
    }

    pub(super) fn allocate(&mut self, base: &[u8]) -> Result<ParkedName, CliError> {
        let numbering = match self.loaded {
            Some(ref mut numbering) => numbering,
            None => self.loaded.insert(parked_numbering(
                self.object_store,
                self.idx,
                self.state,
                self.sync,
                self.view,
                self.cfg,
            )?),
        };
        Ok(numbering.allocate(base))
    }
}

fn parked_numbering(
    object_store: &dyn ObjectStore,
    idx: &OpIndex,
    state: &GitState,
    sync: Option<&GitSyncRecord>,
    view: &View,
    cfg: &GitConfig,
) -> Result<ParkedNumbering, CliError> {
    #[cfg(debug_assertions)]
    record_parked_numbering_call();
    let mut numbering = ParkedNumbering::new(refs::files_ignorecase(cfg));
    for (branch, _) in view.branches() {
        numbering.observe_branch(branch);
    }
    for name in state.refs.keys() {
        numbering.observe_ref(name);
    }
    if let Some(sync) = sync {
        for (name, _) in sync.refs() {
            numbering.observe_ref(name);
        }
    }
    let mut seen = HashSet::new();
    for op in idx.ops() {
        for view_id in op.input_view.iter().chain(std::iter::once(&op.output_view)) {
            if !seen.insert(view_id.clone()) {
                continue;
            }
            #[cfg(debug_assertions)]
            record_parked_numbering_view_load();
            let historical: View = load(object_store, view_id)?;
            for (branch, _) in historical.branches() {
                numbering.observe_branch(branch);
            }
        }
    }
    Ok(numbering)
}

#[cfg(debug_assertions)]
std::thread_local! {
    static SHALLOW_COMMITS_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static REACHABLE_FROM_SYNC_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LATEST_REVISIONS_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PARKED_NUMBERING_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PARKED_NUMBERING_VIEW_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static IMPORT_CACHES_INITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
pub(super) fn record_shallow_commits_call() {
    SHALLOW_COMMITS_CALLS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_shallow_commits_calls() -> usize {
    SHALLOW_COMMITS_CALLS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
pub(super) fn record_reachable_from_sync_call() {
    REACHABLE_FROM_SYNC_CALLS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_reachable_from_sync_calls() -> usize {
    REACHABLE_FROM_SYNC_CALLS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
pub(super) fn record_latest_revisions_load() {
    LATEST_REVISIONS_LOADS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_latest_revisions_loads() -> usize {
    LATEST_REVISIONS_LOADS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
pub(super) fn record_parked_numbering_call() {
    PARKED_NUMBERING_CALLS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_parked_numbering_calls() -> usize {
    PARKED_NUMBERING_CALLS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
pub(super) fn record_parked_numbering_view_load() {
    PARKED_NUMBERING_VIEW_LOADS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_parked_numbering_view_loads() -> usize {
    PARKED_NUMBERING_VIEW_LOADS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
pub(super) fn record_import_caches_init() {
    IMPORT_CACHES_INITS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_import_caches_inits() -> usize {
    IMPORT_CACHES_INITS.with(|count| count.replace(0))
}
