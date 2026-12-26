//! Shared Merkle tree path lookup and relative path normalization for
//! `ord log` and `ord who`.

use std::ffi::OsStr;
use std::io;
use std::path::{Component, Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::helpers::strip_repo_prefix;
use crate::repo::Repo;
use crate::wc::tree::TreeCache;

/// What a Tree holds at a path: its kind and target. `None` when nothing is
/// there.
pub type TreeEntry = Option<(EntryKind, ObjectId)>;

/// The entry at `names` below the Tree `root`. An empty `names` is the root
/// itself, as a directory. A name that isn't there, or that sits below
/// something that isn't a directory, is `None`.
pub fn lookup(repo: &Repo, root: &ObjectId, names: &[Vec<u8>]) -> Result<TreeEntry, CliError> {
    lookup_in_store(repo.store(), root, names)
}

/// Store-aware variant of [`lookup`] that reads trees from `store`.
pub fn lookup_in_store(
    store: &dyn ObjectStore,
    root: &ObjectId,
    names: &[Vec<u8>],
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
        let Some(entry) = tree.get(name) else {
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
        let Some(entry) = tree.get(name) else {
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
