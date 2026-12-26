//! Case- and normalization-aware path resolution and tree splicing shared by
//! `ord restore`, `ord save`, `ord split`, and `ord squash`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Component as PathComponent, Path, PathBuf};
use std::rc::Rc;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, EntryKind, Tree};
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::helpers::strip_repo_prefix;
use crate::repo::Repo;
use crate::wc::portable::{is_hfs_repository_alias, NameFolding};
use crate::wc::tree::{join, EmptyDirs, TreeBudget, TreeCache, TreePatch};

/// Deduplicates identical requested paths (preserving first-seen order) and
/// resolves each against `current_root` and `source_root` using a shared
/// [`RestoreResolver`].
pub fn resolve_restore_paths(
    resolver: &mut RestoreResolver,
    cache: &mut TreeCache<'_>,
    current_root: &ObjectId,
    source_root: &ObjectId,
    paths: &[Vec<u8>],
    folding: NameFolding,
) -> Result<Vec<Vec<u8>>, CliError> {
    let mut resolved_paths = Vec::with_capacity(paths.len());
    let mut seen: HashSet<&[u8]> = HashSet::with_capacity(paths.len());
    for path in paths {
        if !seen.insert(path.as_slice()) {
            continue;
        }
        resolved_paths.push(resolver.resolve_restore_path(
            cache,
            current_root,
            source_root,
            path,
            folding,
        )?);
    }
    Ok(resolved_paths)
}

/// Cached folded-name index for a single [`Tree`] under one [`NameFolding`] mode.
#[derive(Debug)]
struct FoldedDir {
    tree: Rc<Tree>,
    by_key: HashMap<Vec<u8>, Vec<usize>>,
}

/// Resolves restore paths with a lazy per-`(ObjectId, NameFolding)` folded-name
/// index so each visited directory is scanned and folded at most once per
/// folding mode during a `restore` command.
#[derive(Debug, Default)]
pub struct RestoreResolver {
    folded: HashMap<(ObjectId, NameFolding), Rc<FoldedDir>>,
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub folded_builds: usize,
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub sibling_dir_checks: usize,
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub ancestor_dir_checks: usize,
}

impl RestoreResolver {
    /// Creates a new empty restore path resolver.
    pub fn new() -> Self {
        Self {
            folded: HashMap::new(),
            #[cfg(debug_assertions)]
            folded_builds: 0,
            #[cfg(debug_assertions)]
            sibling_dir_checks: 0,
            #[cfg(debug_assertions)]
            ancestor_dir_checks: 0,
        }
    }

    fn get_folded(
        &mut self,
        cache: &mut TreeCache<'_>,
        tree_id: &ObjectId,
        folding: NameFolding,
    ) -> Result<Rc<FoldedDir>, CliError> {
        let cache_key = (tree_id.clone(), folding);
        if let Some(dir) = self.folded.get(&cache_key) {
            return Ok(Rc::clone(dir));
        }
        let tree = cache.load(tree_id)?;
        let mut by_key: HashMap<Vec<u8>, Vec<usize>> = HashMap::with_capacity(tree.entries().len());
        for (idx, entry) in tree.entries().iter().enumerate() {
            by_key
                .entry(folding.key(&entry.name))
                .or_default()
                .push(idx);
        }
        #[cfg(debug_assertions)]
        {
            self.folded_builds = self.folded_builds.saturating_add(1);
        }
        let dir = Rc::new(FoldedDir { tree, by_key });
        self.folded.insert(cache_key, Rc::clone(&dir));
        Ok(dir)
    }

    /// Resolves a user restore path against `current_root` and `source_root`.
    /// Empty paths (representing `.`) are returned unchanged.
    /// On volumes without name folding, returns `path` if it exists in `source` or
    /// `current`, and errors with [`CliError::PathNotFound`] otherwise.
    /// On volumes that fold case or Unicode normalization, prefers an exact match
    /// in `source` or `current`; otherwise falls back to an unambiguous folded
    /// match, erroring if no path matches or if multiple distinct spellings match.
    #[doc(hidden)]
    pub fn resolve_restore_path(
        &mut self,
        cache: &mut TreeCache<'_>,
        current_root: &ObjectId,
        source_root: &ObjectId,
        path: &[u8],
        folding: NameFolding,
    ) -> Result<Vec<u8>, CliError> {
        if path.is_empty() {
            return Ok(Vec::new());
        }
        if cache.has_exact_path(source_root, path, EmptyDirs::Omit)?
            || cache.has_exact_path(current_root, path, EmptyDirs::Omit)?
        {
            return Ok(path.to_vec());
        }
        if !folding.any() {
            return Err(CliError::PathNotFound(path.to_vec()));
        }
        let wanted = self.component_matchers(cache, current_root, source_root, path, folding)?;
        let mut matches = BTreeSet::new();
        self.collect_case_matches(cache, source_root, &wanted, folding, &mut matches)?;
        self.collect_case_matches(cache, current_root, &wanted, folding, &mut matches)?;
        match matches.len() {
            0 => Err(CliError::PathNotFound(path.to_vec())),
            1 => {
                let resolved = matches.into_iter().next().unwrap_or_else(|| path.to_vec());
                if self.has_ancestor_case_clash(
                    cache,
                    current_root,
                    source_root,
                    &resolved,
                    folding,
                )? {
                    return Err(CliError::Kernel(KernelError::InvalidParams(
                        "ambiguous path differing only in case; pass the exact spelling",
                    )));
                }
                Ok(resolved)
            }
            _ => Err(CliError::Kernel(KernelError::InvalidParams(
                "ambiguous path differing only in case; pass the exact spelling",
            ))),
        }
    }

    /// Walks `current_root` once top-down across all ancestor prefixes of
    /// `resolved` to detect whether any ancestor exists in `current_root`
    /// under a different folded spelling with content.
    fn has_ancestor_case_clash(
        &mut self,
        cache: &mut TreeCache<'_>,
        current_root: &ObjectId,
        source_root: &ObjectId,
        resolved: &[u8],
        folding: NameFolding,
    ) -> Result<bool, CliError> {
        if !cache.has_exact_path(source_root, resolved, EmptyDirs::Omit)? {
            return Ok(false);
        }
        let Some(last_slash) = resolved.iter().rposition(|&b| b == b'/') else {
            return Ok(false);
        };
        let ancestor_prefix = resolved.get(..last_slash).unwrap_or_default();
        let mut budget = TreeBudget::default();
        let mut cur_tree_id = current_root.clone();
        let mut parts = ancestor_prefix.split(|&b| b == b'/').enumerate().peekable();
        while let Some((depth, comp)) = parts.next() {
            budget.check_depth(depth)?;
            #[cfg(debug_assertions)]
            {
                self.ancestor_dir_checks = self.ancestor_dir_checks.saturating_add(1);
            }
            let folded_dir = self.get_folded(cache, &cur_tree_id, folding)?;
            let key = folding.key(comp);
            let Some(indices) = folded_dir.by_key.get(&key) else {
                return Ok(false);
            };
            let mut next_exact_dir: Option<ObjectId> = None;
            let has_more = parts.peek().is_some();
            for &idx in indices {
                let Some(entry) = folded_dir.tree.entries().get(idx) else {
                    continue;
                };
                if entry.name.as_slice() != comp {
                    if cache.entry_has_content(entry, depth, EmptyDirs::Omit, &mut budget)? {
                        return Ok(true);
                    }
                } else if has_more && entry.kind == EntryKind::Directory {
                    next_exact_dir = Some(entry.target.clone());
                }
            }
            if has_more {
                let Some(next_id) = next_exact_dir else {
                    return Ok(false);
                };
                if cache.try_load(&next_id)?.is_none() {
                    return Ok(false);
                }
                cur_tree_id = next_id;
            }
        }
        Ok(false)
    }

    /// Builds the per-component matchers for `path` by advancing an incremental
    /// frontier of exact parent directories for `current_root` and `source_root`.
    /// A component is pinned to its exact spelling when one exact parent
    /// directory holds both that spelling and another folded variant of it at
    /// the same level (distinct siblings such as `Docs` and `docs`), so matching
    /// stays on the branch the request named. Otherwise it is folded.
    fn component_matchers(
        &mut self,
        cache: &mut TreeCache<'_>,
        current_root: &ObjectId,
        source_root: &ObjectId,
        path: &[u8],
        folding: NameFolding,
    ) -> Result<Vec<Component>, CliError> {
        let mut budget = TreeBudget::default();
        let mut current_dirs: Vec<ObjectId> = vec![current_root.clone()];
        let mut source_dirs: Vec<ObjectId> = vec![source_root.clone()];
        let mut out: Vec<Component> = Vec::new();
        let mut parts = path.split(|&b| b == b'/').enumerate().peekable();
        while let Some((depth, comp)) = parts.next() {
            let has_more = parts.peek().is_some();
            if !current_dirs.is_empty() || !source_dirs.is_empty() {
                budget.check_depth(depth)?;
            }
            let key = folding.key(comp);
            let pinned = self.frontier_has_sibling_case_variant(
                cache,
                &current_dirs,
                depth,
                comp,
                &key,
                folding,
                &mut budget,
            )? || self.frontier_has_sibling_case_variant(
                cache,
                &source_dirs,
                depth,
                comp,
                &key,
                folding,
                &mut budget,
            )?;
            let matcher = if pinned {
                Component::Exact(comp.to_vec())
            } else {
                Component::Folded(key)
            };
            if has_more {
                current_dirs = self.advance_frontier(cache, &current_dirs, &matcher, folding)?;
                source_dirs = self.advance_frontier(cache, &source_dirs, &matcher, folding)?;
            }
            out.push(matcher);
        }
        Ok(out)
    }

    /// Whether any single exact parent directory in `dirs` holds both the exact
    /// spelling `comp` and a different spelling that folds to `key` (both with
    /// content under [`EmptyDirs::Omit`]). Spellings are tracked per exact
    /// parent directory, so children of distinct folded parents (such as
    /// `Docs/sub` and `docs/Sub`) are never treated as siblings.
    #[allow(clippy::too_many_arguments)]
    fn frontier_has_sibling_case_variant(
        &mut self,
        cache: &mut TreeCache<'_>,
        dirs: &[ObjectId],
        depth: usize,
        comp: &[u8],
        key: &[u8],
        folding: NameFolding,
        budget: &mut TreeBudget,
    ) -> Result<bool, CliError> {
        for dir_id in dirs {
            #[cfg(debug_assertions)]
            {
                self.sibling_dir_checks = self.sibling_dir_checks.saturating_add(1);
            }
            let folded_dir = self.get_folded(cache, dir_id, folding)?;
            let Some(indices) = folded_dir.by_key.get(key) else {
                continue;
            };
            if indices.len() < 2 {
                continue;
            }
            let mut has_exact = false;
            let mut has_other = false;
            for &idx in indices {
                let Some(entry) = folded_dir.tree.entries().get(idx) else {
                    continue;
                };
                let is_exact = entry.name.as_slice() == comp;
                if (is_exact && has_exact) || (!is_exact && has_other) {
                    continue;
                }
                if !cache.entry_has_content(entry, depth, EmptyDirs::Omit, budget)? {
                    continue;
                }
                if is_exact {
                    has_exact = true;
                } else {
                    has_other = true;
                }
                if has_exact && has_other {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn advance_frontier(
        &mut self,
        cache: &mut TreeCache<'_>,
        dirs: &[ObjectId],
        matcher: &Component,
        folding: NameFolding,
    ) -> Result<Vec<ObjectId>, CliError> {
        if dirs.is_empty() {
            return Ok(Vec::new());
        }
        let mut next = Vec::new();
        for dir_id in dirs {
            match matcher {
                Component::Exact(exact) => {
                    let tree = cache.load(dir_id)?;
                    if let Some(entry) = tree.get(exact)
                        && entry.kind == EntryKind::Directory
                        && cache.try_load(&entry.target)?.is_some()
                    {
                        next.push(entry.target.clone());
                    }
                }
                Component::Folded(key) => {
                    let folded_dir = self.get_folded(cache, dir_id, folding)?;
                    if let Some(indices) = folded_dir.by_key.get(key) {
                        for &idx in indices {
                            let Some(entry) = folded_dir.tree.entries().get(idx) else {
                                continue;
                            };
                            if entry.kind == EntryKind::Directory
                                && cache.try_load(&entry.target)?.is_some()
                            {
                                next.push(entry.target.clone());
                            }
                        }
                    }
                }
            }
        }
        Ok(next)
    }

    fn collect_case_matches(
        &mut self,
        cache: &mut TreeCache<'_>,
        root: &ObjectId,
        wanted: &[Component],
        folding: NameFolding,
        out: &mut BTreeSet<Vec<u8>>,
    ) -> Result<(), CliError> {
        if wanted.is_empty() {
            return Ok(());
        }
        let mut ctx = CaseMatchCtx {
            folding,
            budget: TreeBudget::default(),
            out,
        };
        self.collect_case_matches_at(cache, root, b"", 0, wanted, &mut ctx)
    }

    fn collect_case_matches_at(
        &mut self,
        cache: &mut TreeCache<'_>,
        tree_id: &ObjectId,
        prefix: &[u8],
        depth: usize,
        wanted: &[Component],
        ctx: &mut CaseMatchCtx<'_>,
    ) -> Result<(), CliError> {
        ctx.budget.check_depth(depth)?;
        let Some((want, rest)) = wanted.split_first() else {
            return Ok(());
        };
        let child_depth = depth.saturating_add(1);
        match want {
            Component::Exact(exact) => {
                let tree = cache.load(tree_id)?;
                if let Some(entry) = tree.get(exact) {
                    let path = join(prefix, &entry.name);
                    if rest.is_empty() {
                        if cache.entry_has_content(
                            entry,
                            depth,
                            EmptyDirs::Omit,
                            &mut ctx.budget,
                        )? {
                            ctx.out.insert(path);
                        }
                    } else if entry.kind == EntryKind::Directory
                        && cache.try_load(&entry.target)?.is_some()
                    {
                        self.collect_case_matches_at(
                            cache,
                            &entry.target,
                            &path,
                            child_depth,
                            rest,
                            ctx,
                        )?;
                    }
                }
            }
            Component::Folded(key) => {
                let folded_dir = self.get_folded(cache, tree_id, ctx.folding)?;
                let Some(indices) = folded_dir.by_key.get(key) else {
                    return Ok(());
                };
                for &idx in indices {
                    let Some(entry) = folded_dir.tree.entries().get(idx) else {
                        continue;
                    };
                    let path = join(prefix, &entry.name);
                    if rest.is_empty() {
                        if cache.entry_has_content(
                            entry,
                            depth,
                            EmptyDirs::Omit,
                            &mut ctx.budget,
                        )? {
                            ctx.out.insert(path);
                        }
                    } else if entry.kind == EntryKind::Directory
                        && cache.try_load(&entry.target)?.is_some()
                    {
                        self.collect_case_matches_at(
                            cache,
                            &entry.target,
                            &path,
                            child_depth,
                            rest,
                            ctx,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Resolves a user restore path against `current_root` and `source_root`.
/// Empty paths (representing `.`) are returned unchanged.
/// On volumes without name folding, returns `path` if it exists in `source` or
/// `current`, and errors with [`CliError::PathNotFound`] otherwise.
/// On volumes that fold case or Unicode normalization, prefers an exact match
/// in `source` or `current`; otherwise falls back to an unambiguous folded
/// match, erroring if no path matches or if multiple distinct spellings match.
pub fn resolve_restore_path(
    cache: &mut TreeCache<'_>,
    current_root: &ObjectId,
    source_root: &ObjectId,
    path: &[u8],
    folding: NameFolding,
) -> Result<Vec<u8>, CliError> {
    RestoreResolver::new().resolve_restore_path(cache, current_root, source_root, path, folding)
}

/// One component of a requested path: matched exactly or folded via `NameFolding`.
enum Component {
    Exact(Vec<u8>),
    Folded(Vec<u8>),
}

struct CaseMatchCtx<'a> {
    folding: NameFolding,
    budget: TreeBudget,
    out: &'a mut BTreeSet<Vec<u8>>,
}

/// Applies `resolved_paths` from `source_root` onto `current_root` via
/// incremental tree splicing, reusing `source_root` directly if any path is
/// empty (`.`).
pub fn apply_restore_paths(
    cache: &mut TreeCache<'_>,
    current_root: &ObjectId,
    source_root: &ObjectId,
    resolved_paths: &[Vec<u8>],
) -> Result<ObjectId, CliError> {
    if resolved_paths.iter().any(|p| p.is_empty()) {
        return Ok(source_root.clone());
    }
    let mut budget = TreeBudget::default();
    let mut patches = Vec::with_capacity(resolved_paths.len());
    for path in resolved_paths {
        let patch = match cache.entry_at(source_root, path)? {
            None => TreePatch::Remove,
            Some(entry) => {
                if entry.kind == EntryKind::Directory {
                    if let Some(sub) = cache.try_load(&entry.target)? {
                        let depth = path.split(|&b| b == b'/').count();
                        if cache.subtree_has_leaf(&sub, depth, EmptyDirs::Omit, &mut budget)? {
                            TreePatch::Set(entry)
                        } else {
                            TreePatch::Remove
                        }
                    } else {
                        TreePatch::Set(entry)
                    }
                } else {
                    TreePatch::Set(entry)
                }
            }
        };
        patches.push((path.clone(), patch));
    }
    cache.splice(current_root, &patches)
}

/// Converts user paths to repository-relative, `/`-separated byte paths.
/// Relative paths start at the command's working directory; `.` components
/// are removed and `..` components are resolved lexically without leaving
/// the repository. An empty result names the repository root.
pub fn paths_for_repo(
    repo: &Repo,
    cwd: &Path,
    paths: &[PathBuf],
) -> Result<Vec<Vec<u8>>, CliError> {
    paths
        .iter()
        .map(|path| path_for_repo(repo, cwd, path))
        .collect()
}

fn path_for_repo(repo: &Repo, cwd: &Path, path: &Path) -> Result<Vec<u8>, CliError> {
    let case_insensitive = repo.config().case_insensitive;
    let mut parts = Vec::new();
    if path.is_absolute() {
        let rel = strip_repo_prefix(path, repo.root(), case_insensitive).ok_or(
            CliError::Kernel(KernelError::InvalidParams("path is outside the repository")),
        )?;
        add_components(rel, &mut parts)?;
    } else {
        let cwd_rel = strip_repo_prefix(cwd, repo.root(), case_insensitive).ok_or(
            CliError::Kernel(KernelError::InvalidParams("path is outside the repository")),
        )?;
        add_components(cwd_rel, &mut parts)?;
        add_components(path, &mut parts)?;
    }
    let mut out = Vec::new();
    for part in parts {
        if !out.is_empty() {
            out.push(b'/');
        }
        out.extend_from_slice(&part);
    }
    Ok(out)
}

fn add_components(path: &Path, parts: &mut Vec<Vec<u8>>) -> Result<(), CliError> {
    for component in path.components() {
        match component {
            PathComponent::Normal(name) => {
                let bytes = os_bytes(name).ok_or(CliError::Kernel(KernelError::InvalidParams(
                    "path is not valid Unicode on this platform",
                )))?;
                if check_entry_name(&bytes).is_err() {
                    return Err(CliError::Kernel(KernelError::InvalidParams(
                        "path contains a name a tree cannot hold",
                    )));
                }
                if is_hfs_repository_alias(&bytes) {
                    return Err(KernelError::InvalidParams(
                        "path contains a repository directory alias",
                    )
                    .into());
                }
                parts.push(bytes);
            }
            PathComponent::CurDir => {}
            PathComponent::ParentDir => {
                if parts.pop().is_none() {
                    return Err(CliError::Kernel(KernelError::InvalidParams(
                        "path is outside the repository",
                    )));
                }
            }
            PathComponent::RootDir | PathComponent::Prefix(_) => {
                return Err(CliError::Kernel(KernelError::InvalidParams(
                    "path is outside the repository",
                )));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}
