//! Converts one Git commit's tree into any object store, for M9a rehearsal.
//!
//! The same conversion `ord` uses on import, but it writes only to the store
//! it is given (an in-memory overlay), records no mapping, ref or operation,
//! and never starts an attribute scratch directory.

use pqvcs_kernel::git::GitId;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Tree;
use pqvcs_kernel::store::ObjectStore;

use super::tree_cache::ParsedGitTreeCache;
use super::{
    probe_attributes_for_rescue, store, AttrReuse, Conversion, ProbeCache, TreeBudgetCache,
};
use crate::git::attributes::AttributesLoader;
use crate::git::binary::Git;
use crate::git::config::GitConfig;
use crate::git::convert::AttributeScratch;
use crate::git::objects::CatFile;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;

/// Session-scoped caches reused across [`convert_git_tree`] calls against the
/// same overlay [`ObjectStore`], [`Repo`], and [`GitConfig`].
#[allow(missing_debug_implementations)]
pub struct OverlayTreeCaches {
    empty_tree: ObjectId,
    probe_cache: ProbeCache,
    budget_cache: TreeBudgetCache,
    tree_cache: ParsedGitTreeCache,
    attrs_loader: AttributesLoader,
}

impl OverlayTreeCaches {
    /// Creates session caches bound to `out`, `repo`, and `cfg`.
    pub fn new(out: &dyn ObjectStore, repo: &Repo, cfg: &GitConfig) -> Result<Self, CliError> {
        Ok(Self {
            empty_tree: store(out, &Tree::empty())?,
            probe_cache: ProbeCache::new(),
            budget_cache: TreeBudgetCache::new(),
            tree_cache: ParsedGitTreeCache::default(),
            attrs_loader: AttributesLoader::new(repo, cfg),
        })
    }
}

#[derive(Debug)]
#[non_exhaustive]
/// A converted Git tree together with the Git tree it came from.
pub struct Converted {
    /// The Git tree ID.
    pub git_tree: GitId,
    /// The ord tree written to the target store.
    pub tree: ObjectId,
}

/// Converts `git_tree` into `out`. With `parent` (a tree converted earlier
/// into the same store) unchanged subtrees are reused and pruned during
/// attribute probing instead of walked and converted again.
///
/// Refuses a tree whose attributes hand conversion to Git (`filter`, `ident`,
/// `working-tree-encoding`): that needs a scratch directory, and a rehearsal
/// writes nothing outside memory.
#[allow(clippy::too_many_arguments)]
pub fn convert_git_tree(
    out: &dyn ObjectStore,
    repo: &Repo,
    git: &Git,
    cfg: &GitConfig,
    reader: &mut CatFile,
    git_tree: &GitId,
    parent: Option<&Converted>,
    commit: &GitId,
    caches: &mut OverlayTreeCaches,
) -> Result<Converted, CliError> {
    let parent_git = parent.map(|parent| &parent.git_tree);
    let parent_ord = parent.map(|parent| &parent.tree);
    let probe = probe_attributes_for_rescue(
        repo,
        out,
        reader,
        cfg.object_format,
        git_tree,
        parent_git,
        parent_ord,
        &mut caches.probe_cache,
        &mut caches.tree_cache,
        true,
    )?;
    let attrs_tree = probe.tree.unwrap_or_else(|| caches.empty_tree.clone());
    let attrs = caches.attrs_loader.load_in(out, &attrs_tree)?;
    if attrs.has_delegated_rules() {
        return Err(CliError::GitData(
            "attributes delegate conversion to Git, which a rehearsal does not run",
        ));
    }
    let parent_attrs = if !probe.changed_attr_dirs.is_empty() {
        parent_ord
            .map(|tree| caches.attrs_loader.load_in(out, tree))
            .transpose()?
    } else {
        None
    };
    let mut scratch = AttributeScratch::new(repo, cfg);
    let mut conversion = Conversion {
        repo,
        store: out,
        git,
        cfg,
        attrs: &attrs,
        attr_reuse: AttrReuse::Check {
            parent_attrs: parent_attrs.as_deref(),
            changed_dirs: &probe.changed_attr_dirs,
            filter_policy: None,
        },
        reader,
        budget_cache: &mut caches.budget_cache,
        tree_cache: &mut caches.tree_cache,
        inherited: &[],
        scratch: &mut scratch,
        foreign: Vec::new(),
        warnings: Vec::new(),
        pending_smudge: Vec::new(),
        pending_trees: Vec::new(),
    };
    let tree = conversion.directory(git_tree, b"", parent_git, parent_ord, commit)?;
    Ok(Converted {
        git_tree: git_tree.clone(),
        tree,
    })
}
