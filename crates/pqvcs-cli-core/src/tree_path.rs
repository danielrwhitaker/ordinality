//! Shared Merkle tree path lookup and relative path normalization for
//! `ord log` and `ord who`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io;
use std::path::{Component, Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry as KernelTreeEntry};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::helpers::strip_repo_prefix;
use crate::repo::Repo;
use crate::wc::portable::fold_key;
use crate::wc::tree::TreeCache;

const AMBIGUOUS_CASE_PATH_MSG: &str =
    "ambiguous path differing only in case; pass the exact spelling";

/// What a Tree holds at a path: its kind and target. `None` when nothing is
/// there.
pub type TreeEntry = Option<(EntryKind, ObjectId)>;

/// The entry at `names` below the Tree `root`. An empty `names` is the root
/// itself, as a directory. A name that isn't there, or that sits below
/// something that isn't a directory, is `None`.
pub fn lookup(repo: &Repo, root: &ObjectId, names: &[Vec<u8>]) -> Result<TreeEntry, CliError> {
    lookup_in_store(repo.store(), root, names, repo.config().case_insensitive)
}

/// Store-aware variant of [`lookup`] that reads trees from `store`.
pub fn lookup_in_store(
    store: &dyn ObjectStore,
    root: &ObjectId,
    names: &[Vec<u8>],
    case_insensitive: bool,
) -> Result<TreeEntry, CliError> {
    let mut tree_id = root.clone();
    let mut names = names.iter();
    let mut is_root = true;
    loop {
        let Some(name) = names.next() else {
            return Ok(Some((EntryKind::Directory, tree_id)));
        };
        let bytes = store.get(&tree_id)?;
        let tree = match Tree::decode(&bytes) {
            Ok(tree) => tree,
            // A directory entry whose target is another kind of object is a
            // kind mismatch, which reads as nothing there (Requirement 3.6).
            Err(_) if !is_root && !has_tree_tag(&bytes) => return Ok(None),
            // Anything tagged as a Tree that doesn't decode is a damaged
            // object, not a deleted path (Requirement 18.2).
            Err(e) => return Err(KernelError::from(e).into()),
        };
        is_root = false;
        let Some(entry) = lookup_tree_entry(&tree, name, case_insensitive)? else {
            return Ok(None);
        };
        if names.len() == 0 {
            return Ok(Some((entry.kind, entry.target.clone())));
        }
        if entry.kind != EntryKind::Directory {
            return Ok(None);
        }
        tree_id = entry.target.clone();
    }
}

/// Cached variant of [`lookup_in_store`] that decodes and reuses intermediate
/// [`Tree`] objects through `cache`, preserving the exact error rules of
/// [`lookup_in_store`].
pub fn lookup_cached(
    cache: &mut TreeCache<'_>,
    root: &ObjectId,
    names: &[Vec<u8>],
    case_insensitive: bool,
) -> Result<TreeEntry, CliError> {
    let mut tree_id = root.clone();
    let mut names = names.iter();
    let mut is_root = true;
    loop {
        let Some(name) = names.next() else {
            return Ok(Some((EntryKind::Directory, tree_id)));
        };
        let tree = if is_root {
            cache.load(&tree_id)?
        } else {
            let Some(tree) = cache.load_if_tree(&tree_id)? else {
                return Ok(None);
            };
            tree
        };
        is_root = false;
        let Some(entry) = lookup_tree_entry(&tree, name, case_insensitive)? else {
            return Ok(None);
        };
        if names.len() == 0 {
            return Ok(Some((entry.kind, entry.target.clone())));
        }
        if entry.kind != EntryKind::Directory {
            return Ok(None);
        }
        tree_id = entry.target.clone();
    }
}

/// Looks up `name` in `tree`, preferring an exact byte match. When
/// `case_insensitive` is `true` and exact lookup misses, scans `tree.entries()`
/// with [`fold_key`], returning `Err(KernelError::InvalidParams)` if two or
/// more siblings share the folded key.
fn lookup_tree_entry<'a>(
    tree: &'a Tree,
    name: &[u8],
    case_insensitive: bool,
) -> Result<Option<&'a KernelTreeEntry>, CliError> {
    if let Some(entry) = tree.get(name) {
        return Ok(Some(entry));
    }
    if !case_insensitive {
        return Ok(None);
    }
    let key = fold_key(name);
    let mut matched = None;
    for entry in tree.entries() {
        if fold_key(&entry.name) == key {
            if matched.is_some() {
                return Err(CliError::Kernel(KernelError::InvalidParams(
                    AMBIGUOUS_CASE_PATH_MSG,
                )));
            }
            matched = Some(entry);
        }
    }
    Ok(matched)
}

/// Returns `true` if `path` equals `prefix` or lies beneath `prefix` on a
/// slash-separated component boundary.
///
/// When `case_insensitive` is `false`, uses exact byte comparison with zero
/// allocations. When `case_insensitive` is `true`, compares slash-separated
/// components with exact equality first and [`fold_key`] as a fallback.
pub fn path_matches_prefix(path: &[u8], prefix: &[u8], case_insensitive: bool) -> bool {
    if prefix.is_empty() {
        return true;
    }
    if path == prefix
        || (path.len() > prefix.len()
            && path.starts_with(prefix)
            && path.get(prefix.len()) == Some(&b'/'))
    {
        return true;
    }
    if !case_insensitive {
        return false;
    }
    let mut path_comps = path.split(|&b| b == b'/');
    for want in prefix.split(|&b| b == b'/') {
        let Some(comp) = path_comps.next() else {
            return false;
        };
        if comp != want && fold_key(comp) != fold_key(want) {
            return false;
        }
    }
    true
}

/// Component-slice variant of [`path_matches_prefix`] for filters already split
/// by [`repo_names`].
pub fn path_matches_prefix_components(
    path: &[u8],
    filter: &[Vec<u8>],
    case_insensitive: bool,
) -> bool {
    if filter.is_empty() {
        return true;
    }
    if !case_insensitive {
        let mut rest = path;
        for (idx, comp) in filter.iter().enumerate() {
            if idx > 0 {
                let Some(after_slash) = rest.strip_prefix(b"/") else {
                    return false;
                };
                rest = after_slash;
            }
            let Some(after_comp) = rest.strip_prefix(comp.as_slice()) else {
                return false;
            };
            rest = after_comp;
        }
        return rest.is_empty() || rest.starts_with(b"/");
    }
    let mut path_comps = path.split(|&b| b == b'/');
    for want in filter {
        let Some(comp) = path_comps.next() else {
            return false;
        };
        if comp != want.as_slice() && fold_key(comp) != fold_key(want) {
            return false;
        }
    }
    true
}

enum PathComponentMatcher {
    Exact(Vec<u8>),
    Folded(Vec<u8>),
}

impl PathComponentMatcher {
    fn matches(&self, comp: &[u8]) -> bool {
        match self {
            Self::Exact(exact) => comp == exact.as_slice(),
            Self::Folded(key) => fold_key(comp) == *key,
        }
    }
}

/// Resolves a user-supplied slash-separated `filter` path against `paths`,
/// preferring an exact prefix match and falling back to an unambiguous
/// case-folded prefix match when `case_insensitive` is `true`.
///
/// Returns `Ok(None)` when no path matches, `Ok(Some(resolved))` with the
/// canonical spelling in `paths` when a unique prefix matches, or
/// `Err(KernelError::InvalidParams)` when multiple case-variant spellings match.
pub fn resolve_path_filter<'a, I>(
    paths: I,
    filter: &[u8],
    case_insensitive: bool,
) -> Result<Option<Vec<u8>>, CliError>
where
    I: IntoIterator<Item = &'a [u8]> + Clone,
{
    if filter.is_empty() {
        return Ok(Some(Vec::new()));
    }
    if paths
        .clone()
        .into_iter()
        .any(|path| path_matches_prefix(path, filter, false))
    {
        return Ok(Some(filter.to_vec()));
    }
    if !case_insensitive {
        return Ok(None);
    }

    let wanted = build_path_matchers(paths.clone(), filter);
    let mut spellings = BTreeSet::new();
    for path in paths {
        if let Some(spelling) = folded_path_prefix(path, &wanted) {
            spellings.insert(spelling.to_vec());
        }
    }
    match spellings.len() {
        0 => Ok(None),
        1 => Ok(spellings.into_iter().next()),
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            AMBIGUOUS_CASE_PATH_MSG,
        ))),
    }
}

fn build_path_matchers<'a, I>(paths: I, filter: &[u8]) -> Vec<PathComponentMatcher>
where
    I: IntoIterator<Item = &'a [u8]> + Clone,
{
    let mut out = Vec::new();
    for comp in filter.split(|&b| b == b'/') {
        let key = fold_key(comp);
        let pinned = has_sibling_case_variant(paths.clone(), &out, comp, &key);
        out.push(if pinned {
            PathComponentMatcher::Exact(comp.to_vec())
        } else {
            PathComponentMatcher::Folded(key)
        });
    }
    out
}

fn has_sibling_case_variant<'a, I>(
    paths: I,
    parents: &[PathComponentMatcher],
    comp: &[u8],
    key: &[u8],
) -> bool
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut seen: BTreeMap<&'a [u8], (bool, bool)> = BTreeMap::new();
    for path in paths {
        let Some((prefix, found)) = path_component_after(path, parents) else {
            continue;
        };
        let is_exact = found == comp;
        if !is_exact && fold_key(found).as_slice() != key {
            continue;
        }
        let flags = seen.entry(prefix).or_insert((false, false));
        if is_exact {
            flags.0 = true;
        } else {
            flags.1 = true;
        }
        if flags.0 && flags.1 {
            return true;
        }
    }
    false
}

fn path_component_after<'a>(
    path: &'a [u8],
    parents: &[PathComponentMatcher],
) -> Option<(&'a [u8], &'a [u8])> {
    let mut start = 0usize;
    for parent in parents {
        let rest = path.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/')?;
        let end = start.saturating_add(sep);
        if !parent.matches(path.get(start..end)?) {
            return None;
        }
        start = end.saturating_add(1);
    }
    let rest = path.get(start..)?;
    let len = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
    let prefix = path.get(..start.saturating_sub(1))?;
    Some((prefix, rest.get(..len)?))
}

fn folded_path_prefix<'a>(path: &'a [u8], wanted: &[PathComponentMatcher]) -> Option<&'a [u8]> {
    let mut start = 0usize;
    for (i, want) in wanted.iter().enumerate() {
        let rest = path.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/');
        let end = start.saturating_add(sep.unwrap_or(rest.len()));
        let comp = path.get(start..end)?;
        if !want.matches(comp) {
            return None;
        }
        if i.saturating_add(1) == wanted.len() {
            return path.get(..end);
        }
        sep?;
        start = end.saturating_add(1);
    }
    None
}

/// Whether `bytes` start with the Tree domain tag.
fn has_tree_tag(bytes: &[u8]) -> bool {
    bytes
        .strip_prefix(Tree::TAG.name().as_bytes())
        .is_some_and(|rest| rest.first() == Some(&0))
}

/// The path's components below the Working_Copy root, as the names a Tree
/// uses. `..` and `.` are resolved by name; a path that leaves the root, or
/// holds a name that isn't valid UTF-8 on Windows, is an error.
pub fn repo_names(
    root: &Path,
    cwd: &Path,
    path: &Path,
    case_insensitive: bool,
) -> Result<Vec<Vec<u8>>, CliError> {
    let outside = || {
        CliError::io(
            path,
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "path is outside the repository",
            ),
        )
    };
    let joined = std::path::absolute(cwd.join(path)).map_err(|e| CliError::io(path, e))?;
    let target = normalize(&joined).ok_or_else(outside)?;
    let root = normalize(root).ok_or_else(outside)?;
    let relative = strip_repo_prefix(&target, &root, case_insensitive).ok_or_else(outside)?;
    relative
        .components()
        .map(|c| match c {
            Component::Normal(name) => name_bytes(name).ok_or_else(|| {
                CliError::io(
                    path,
                    io::Error::new(io::ErrorKind::InvalidInput, "name is not valid UTF-8"),
                )
            }),
            _ => Err(outside()),
        })
        .collect()
}

/// `path` with `.` removed and each `..` cancelling the name before it, or
/// `None` if a `..` would go above the root.
fn normalize(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    Some(out)
}

/// A file name as the bytes a Tree stores: the OS bytes on Unix, UTF-8 on
/// Windows (Requirement 10.6).
#[cfg(unix)]
fn name_bytes(name: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(name.as_bytes().to_vec())
}

/// See the Unix version.
#[cfg(not(unix))]
fn name_bytes(name: &OsStr) -> Option<Vec<u8>> {
    name.to_str().map(|s| s.as_bytes().to_vec())
}
