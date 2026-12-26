//! Read-only-store tree materialization for `ord bisect`.
//!
//! Applies tree diffs directly into a working copy (or materializes a full tree
//! into an isolated temporary directory) without creating `Change` objects,
//! writing to `.ord/oplog`, writing to `.ord/objects`, or touching `.ord/` or
//! `.git/`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::wc::portable::{fold_key, is_hfs_repository_alias, windows_name_problem};
use crate::wc::state::Entry;
use crate::wc::tree::{flatten, EmptyDirs, TreeCache};

/// RAII temporary directory used by `ord bisect run --isolated`.
#[derive(Debug)]
pub(crate) struct IsolatedDir {
    path: PathBuf,
}

impl IsolatedDir {
    /// Creates a fresh temporary directory under the system temp directory.
    pub(crate) fn create() -> Result<Self, CliError> {
        let mut bytes = [0u8; 8];
        pqvcs_cli_engine::commands::bisect::fill_random_bytes(&mut bytes).map_err(|source| {
            CliError::Io {
                path: std::env::temp_dir(),
                source,
            }
        })?;
        let name = format!("ord-bisect-{}-{}", std::process::id(), hex::encode(bytes));
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        Ok(Self { path })
    }

    /// Returns the path of the isolated temporary directory.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for IsolatedDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Applies the diff from `from_tree` to `to_tree` onto `root` without mutating
/// `.ord/oplog`, `.ord/objects`, `.ord/`, or `.git/`.
pub(crate) fn materialize_tree_diff(
    store: &dyn ObjectStore,
    root: &Path,
    from_tree: &ObjectId,
    to_tree: &ObjectId,
) -> Result<(), CliError> {
    if from_tree == to_tree {
        return Ok(());
    }
    let mut cache = TreeCache::new(store);
    let diff = cache.diff_trees(from_tree, to_tree)?;

    let mut removals: Vec<Vec<u8>> = Vec::new();
    let mut writes: Vec<(Vec<u8>, Entry)> = Vec::new();
    for (path, change) in diff {
        match (change.old, change.new) {
            (Some(_), None) => removals.push(path),
            (_, Some(new_entry)) => writes.push((path, new_entry)),
            (None, None) => {}
        }
    }

    // Remove deleted paths deepest-first so empty directories prune cleanly.
    removals.sort_by(|a, b| path_depth(b).cmp(&path_depth(a)).then_with(|| b.cmp(a)));
    // Write added/updated paths shallowest-first.
    writes.sort_by(|(a, _), (b, _)| path_depth(a).cmp(&path_depth(b)).then_with(|| a.cmp(b)));

    // Validate every path before touching the filesystem so unsafe entries
    // cannot cause partial mutations.
    let validated_removals: Vec<ValidatedPath> = removals
        .iter()
        .map(|rel| safe_join(root, rel))
        .collect::<Result<_, _>>()?;
    let validated_writes: Vec<(ValidatedPath, &Entry)> = writes
        .iter()
        .map(|(rel, entry)| Ok((safe_join(root, rel)?, entry)))
        .collect::<Result<_, CliError>>()?;
    reject_case_colliding_symlink_ancestors(&validated_writes)?;
    preflight_check_ancestors(root, &validated_removals, &validated_writes)?;

    for target in &validated_removals {
        remove_path_if_exists(root, target)?;
        prune_empty_parents(root, target);
    }

    for (target, entry) in &validated_writes {
        write_entry(store, root, target, entry)?;
    }

    Ok(())
}

/// Materializes all entries of `tree_id` into an empty directory `target_dir`.
pub(crate) fn materialize_tree_full(
    store: &dyn ObjectStore,
    target_dir: &Path,
    tree_id: &ObjectId,
) -> Result<(), CliError> {
    let bytes = store.get(tree_id)?;
    let tree = Tree::decode(&bytes).map_err(KernelError::from)?;
    let mut flat: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
    flatten(store, &tree, &mut flat, None, EmptyDirs::Keep)?;

    let mut entries: Vec<(Vec<u8>, Entry)> = flat.into_iter().collect();
    entries.sort_by(|(a, _), (b, _)| path_depth(a).cmp(&path_depth(b)).then_with(|| a.cmp(b)));

    let validated: Vec<(ValidatedPath, &Entry)> = entries
        .iter()
        .map(|(rel, entry)| Ok((safe_join(target_dir, rel)?, entry)))
        .collect::<Result<_, CliError>>()?;
    reject_case_colliding_symlink_ancestors(&validated)?;
    preflight_check_ancestors(target_dir, &[], &validated)?;

    for (target, entry) in &validated {
        write_entry(store, target_dir, target, entry)?;
    }
    Ok(())
}

fn path_depth(path: &[u8]) -> usize {
    path.split(|&b| b == b'/').count()
}

/// A validated repository-relative path split into normal components alongside
/// its joined path under the trusted root anchor.
#[derive(Debug)]
struct ValidatedPath {
    parts: Vec<String>,
    abs: PathBuf,
}

impl ValidatedPath {
    fn parent_and_leaf(&self) -> Result<(&[String], &str), CliError> {
        let Some((leaf, parents)) = self.parts.split_last() else {
            return Err(CliError::Bisect("empty path in tree".to_owned()));
        };
        Ok((parents, leaf.as_str()))
    }
}

/// Joins a `/`-separated tree path onto `root`, refusing traversal,
/// repository metadata aliases (including HFS+ ignorable-codepoint and Windows
/// 8.3/trailing-dot/space aliases), and unportable Windows names at every
/// component depth.
fn safe_join(root: &Path, rel: &[u8]) -> Result<ValidatedPath, CliError> {
    if rel.is_empty() {
        return Err(CliError::Bisect("empty path in tree".to_owned()));
    }
    let rel_str = std::str::from_utf8(rel).map_err(|_| {
        CliError::Bisect("non-UTF-8 path cannot be materialized by bisect".to_owned())
    })?;
    let mut out = root.to_path_buf();
    let mut parts = Vec::new();
    for part in rel_str.split('/') {
        let part_bytes = part.as_bytes();
        if part.is_empty() || part == "." || part == ".." {
            return Err(CliError::Bisect(format!(
                "refusing unsafe tree path component '{}'",
                escape(part_bytes)
            )));
        }
        check_entry_name(part_bytes).map_err(|_| {
            CliError::Bisect(format!(
                "refusing unsafe or reserved tree path component '{}'",
                escape(part_bytes)
            ))
        })?;
        if is_hfs_repository_alias(part_bytes) {
            return Err(CliError::Bisect(format!(
                "refusing repository metadata alias component '{}'",
                escape(part_bytes)
            )));
        }
        if let Some(problem) = windows_name_problem(part_bytes) {
            return Err(CliError::Bisect(format!(
                "refusing unportable tree path component '{}' ({})",
                escape(part_bytes),
                problem.reason()
            )));
        }
        let comp = Path::new(part);
        if comp.components().count() != 1
            || !matches!(comp.components().next(), Some(Component::Normal(_)))
        {
            return Err(CliError::Bisect(format!(
                "refusing non-normal tree path component '{}'",
                escape(part_bytes)
            )));
        }
        out.push(part);
        parts.push(part.to_owned());
    }
    if parts.is_empty() {
        return Err(CliError::Bisect("empty path in tree".to_owned()));
    }
    Ok(ValidatedPath { parts, abs: out })
}

/// Refuses a batch of writes if any symlink entry's case-folded path is a
/// proper ancestor of another entry in the same batch (e.g. `Ext` symlink +
/// `ext/canary.sh`).
fn reject_case_colliding_symlink_ancestors(
    entries: &[(ValidatedPath, &Entry)],
) -> Result<(), CliError> {
    let mut folded_symlinks: HashSet<Vec<Vec<u8>>> = HashSet::new();
    for (path, entry) in entries {
        if entry.kind == EntryKind::Symlink {
            let folded: Vec<Vec<u8>> = path
                .parts
                .iter()
                .map(|part| fold_key(part.as_bytes()))
                .collect();
            folded_symlinks.insert(folded);
        }
    }
    if folded_symlinks.is_empty() {
        return Ok(());
    }
    for (path, _) in entries {
        let (parents, _) = path.parent_and_leaf()?;
        if parents.is_empty() {
            continue;
        }
        let mut prefix = Vec::with_capacity(parents.len());
        for parent in parents {
            prefix.push(fold_key(parent.as_bytes()));
            if folded_symlinks.contains(&prefix) {
                return Err(CliError::Bisect(format!(
                    "refusing to materialize '{}' through case-colliding symlink ancestor",
                    escape(path.abs.as_os_str().as_encoded_bytes())
                )));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as platform;

#[cfg(not(unix))]
mod fallback;
#[cfg(not(unix))]
use fallback as platform;

fn preflight_check_ancestors(
    root: &Path,
    removals: &[ValidatedPath],
    writes: &[(ValidatedPath, &Entry)],
) -> Result<(), CliError> {
    platform::preflight_check_ancestors(root, removals, writes)
}

fn remove_path_if_exists(root: &Path, target: &ValidatedPath) -> Result<(), CliError> {
    platform::remove_path_if_exists(root, target)
}

fn prune_empty_parents(root: &Path, target: &ValidatedPath) {
    platform::prune_empty_parents(root, target);
}

fn write_entry(
    store: &dyn ObjectStore,
    root: &Path,
    target: &ValidatedPath,
    entry: &Entry,
) -> Result<(), CliError> {
    platform::write_entry(store, root, target, entry)
}

#[cfg(test)]
mod tests;
