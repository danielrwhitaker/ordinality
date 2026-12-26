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
mod platform {
    use std::ffi::OsStr;
    use std::fs::{self, File};
    use std::io::{self, Write};
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use pqvcs_kernel::chunk::read_file;
    use pqvcs_kernel::history::EntryKind;
    use pqvcs_kernel::store::ObjectStore;
    use rustix::fs::{
        mkdirat, open, openat, statat, symlinkat, unlinkat, AtFlags, Dir, FileType, Mode, OFlags,
    };
    use rustix::io::Errno;

    use crate::display::escape;
    use crate::error::CliError;
    use crate::wc::state::Entry;

    use super::ValidatedPath;

    fn io_err(path: PathBuf, err: Errno) -> CliError {
        CliError::Io {
            path,
            source: io::Error::from(err),
        }
    }

    fn symlink_or_non_dir_error(
        parent_fd: impl AsFd,
        comp: &str,
        cur_path: &Path,
        action: &str,
    ) -> CliError {
        let is_symlink = statat(parent_fd, comp, AtFlags::SYMLINK_NOFOLLOW)
            .ok()
            .is_some_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Symlink);
        let kind = if is_symlink {
            "symlink"
        } else {
            "non-directory"
        };
        CliError::Bisect(format!(
            "refusing to {action} through {kind} {}",
            escape(cur_path.as_os_str().as_encoded_bytes())
        ))
    }

    fn open_trusted_root(root: &Path) -> Result<OwnedFd, CliError> {
        open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| io_err(root.to_path_buf(), err))
    }

    /// Walks `parents` strictly below `root` using `openat(..., O_NOFOLLOW | O_DIRECTORY)`.
    /// When `create_missing` is true, creates missing directories one component
    /// at a time with `mkdirat`. When `create_missing` is false, returns `Ok(None)`
    /// if any ancestor does not exist.
    fn walk_parents_no_symlinks(
        root: &Path,
        parents: &[String],
        create_missing: bool,
        action: &str,
    ) -> Result<Option<OwnedFd>, CliError> {
        let mut cur_fd = open_trusted_root(root)?;
        let mut cur_path = root.to_path_buf();
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir_mode = Mode::RUSR
            | Mode::WUSR
            | Mode::XUSR
            | Mode::RGRP
            | Mode::XGRP
            | Mode::ROTH
            | Mode::XOTH;

        for comp in parents {
            cur_path.push(comp);
            match openat(&cur_fd, comp.as_str(), dir_flags, Mode::empty()) {
                Ok(next_fd) => {
                    cur_fd = next_fd;
                }
                Err(Errno::NOENT) if !create_missing => {
                    return Ok(None);
                }
                Err(Errno::NOENT) => {
                    match mkdirat(&cur_fd, comp.as_str(), dir_mode) {
                        Ok(()) | Err(Errno::EXIST) => {}
                        Err(err) => return Err(io_err(cur_path, err)),
                    }
                    cur_fd = openat(&cur_fd, comp.as_str(), dir_flags, Mode::empty()).map_err(
                        |err| {
                            if matches!(err, Errno::LOOP | Errno::NOTDIR | Errno::MLINK) {
                                symlink_or_non_dir_error(&cur_fd, comp, &cur_path, action)
                            } else {
                                io_err(cur_path.clone(), err)
                            }
                        },
                    )?;
                }
                Err(Errno::LOOP | Errno::NOTDIR | Errno::MLINK) => {
                    return Err(symlink_or_non_dir_error(&cur_fd, comp, &cur_path, action));
                }
                Err(err) => {
                    return Err(io_err(cur_path, err));
                }
            }
        }
        Ok(Some(cur_fd))
    }

    fn remove_dir_all_at(parent_fd: impl AsFd, name: &OsStr, path: &Path) -> Result<(), CliError> {
        let dir_fd = openat(
            &parent_fd,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| io_err(path.to_path_buf(), err))?;

        let iter_fd = dir_fd.try_clone().map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let dir = Dir::new(iter_fd).map_err(|err| io_err(path.to_path_buf(), err))?;
        let mut children = Vec::new();
        for entry_res in dir {
            let entry = entry_res.map_err(|err| io_err(path.to_path_buf(), err))?;
            let child_bytes = entry.file_name().to_bytes();
            if child_bytes == b"." || child_bytes == b".." {
                continue;
            }
            children.push(child_bytes.to_vec());
        }

        for child_bytes in children {
            let child_os = OsStr::from_bytes(&child_bytes);
            let child_path = path.join(child_os);
            remove_leaf_at(&dir_fd, child_os, &child_path)?;
        }
        drop(dir_fd);

        unlinkat(&parent_fd, name, AtFlags::REMOVEDIR)
            .map_err(|err| io_err(path.to_path_buf(), err))
    }

    fn remove_leaf_at(parent_fd: impl AsFd, name: &OsStr, path: &Path) -> Result<(), CliError> {
        match statat(&parent_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
                    remove_dir_all_at(&parent_fd, name, path)
                } else {
                    unlinkat(&parent_fd, name, AtFlags::empty())
                        .map_err(|err| io_err(path.to_path_buf(), err))
                }
            }
            Err(Errno::NOENT) => Ok(()),
            Err(err) => Err(io_err(path.to_path_buf(), err)),
        }
    }

    pub(super) fn preflight_check_ancestors(
        root: &Path,
        removals: &[ValidatedPath],
        writes: &[(ValidatedPath, &Entry)],
    ) -> Result<(), CliError> {
        let removal_set: std::collections::HashSet<&[String]> =
            removals.iter().map(|p| p.parts.as_slice()).collect();
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;

        let check_one =
            |parents: &[String], action: &str, skip_removed: bool| -> Result<(), CliError> {
                if parents.is_empty() {
                    return Ok(());
                }
                let mut cur_fd = open_trusted_root(root)?;
                let mut cur_path = root.to_path_buf();
                for (idx, comp) in parents.iter().enumerate() {
                    cur_path.push(comp);
                    if skip_removed
                        && let Some(prefix) = parents.get(..idx.saturating_add(1))
                        && removal_set.contains(prefix)
                    {
                        return Ok(());
                    }
                    match openat(&cur_fd, comp.as_str(), dir_flags, Mode::empty()) {
                        Ok(next_fd) => cur_fd = next_fd,
                        Err(Errno::NOENT) => return Ok(()),
                        Err(Errno::LOOP | Errno::NOTDIR | Errno::MLINK) => {
                            return Err(symlink_or_non_dir_error(&cur_fd, comp, &cur_path, action));
                        }
                        Err(err) => return Err(io_err(cur_path, err)),
                    }
                }
                Ok(())
            };

        for target in removals {
            let (parents, _) = target.parent_and_leaf()?;
            check_one(parents, "remove", false)?;
        }
        for (target, _) in writes {
            let (parents, _) = target.parent_and_leaf()?;
            check_one(parents, "materialize", true)?;
        }
        Ok(())
    }

    pub(super) fn remove_path_if_exists(
        root: &Path,
        target: &ValidatedPath,
    ) -> Result<(), CliError> {
        let (parents, leaf) = target.parent_and_leaf()?;
        let Some(parent_fd) = walk_parents_no_symlinks(root, parents, false, "remove")? else {
            return Ok(());
        };
        remove_leaf_at(&parent_fd, OsStr::new(leaf), &target.abs)
    }

    pub(super) fn prune_empty_parents(root: &Path, target: &ValidatedPath) {
        let Ok((parents, _)) = target.parent_and_leaf() else {
            return;
        };
        if parents.is_empty() {
            return;
        }
        let Ok(mut cur_fd) = open_trusted_root(root) else {
            return;
        };
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut chain: Vec<(OwnedFd, &str)> = Vec::with_capacity(parents.len());
        for comp in parents {
            let next_fd = match openat(&cur_fd, comp.as_str(), dir_flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(_) => break,
            };
            chain.push((cur_fd, comp.as_str()));
            cur_fd = next_fd;
        }
        drop(cur_fd);

        while let Some((parent_fd, dir_name)) = chain.pop() {
            if unlinkat(&parent_fd, dir_name, AtFlags::REMOVEDIR).is_err() {
                break;
            }
        }
    }

    pub(super) fn write_entry(
        store: &dyn ObjectStore,
        root: &Path,
        target: &ValidatedPath,
        entry: &Entry,
    ) -> Result<(), CliError> {
        let (parents, leaf) = target.parent_and_leaf()?;
        let Some(parent_fd) = walk_parents_no_symlinks(root, parents, true, "materialize")? else {
            return Err(CliError::Bisect(format!(
                "failed to open parent directory for {}",
                escape(target.abs.as_os_str().as_encoded_bytes())
            )));
        };

        match entry.kind {
            EntryKind::File | EntryKind::Executable => {
                let bytes = read_file(store, &entry.target)?;
                remove_leaf_at(&parent_fd, OsStr::new(leaf), &target.abs)?;
                let fd = openat(
                    &parent_fd,
                    leaf,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::TRUNC
                        | OFlags::NOFOLLOW
                        | OFlags::NONBLOCK
                        | OFlags::CLOEXEC,
                    Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH,
                )
                .map_err(|err| {
                    if err == Errno::LOOP {
                        CliError::Bisect(format!(
                            "refusing to write through symlink {}",
                            escape(target.abs.as_os_str().as_encoded_bytes())
                        ))
                    } else {
                        io_err(target.abs.clone(), err)
                    }
                })?;
                let mut file = File::from(fd);
                let meta = file.metadata().map_err(|source| CliError::Io {
                    path: target.abs.clone(),
                    source,
                })?;
                if !meta.is_file() {
                    return Err(CliError::Bisect(format!(
                        "refusing to write to non-regular file {}",
                        escape(target.abs.as_os_str().as_encoded_bytes())
                    )));
                }
                file.write_all(&bytes).map_err(|source| CliError::Io {
                    path: target.abs.clone(),
                    source,
                })?;
                let mode = if entry.kind == EntryKind::Executable {
                    0o755
                } else {
                    0o644
                };
                let perms = fs::Permissions::from_mode(mode);
                file.set_permissions(perms).map_err(|source| CliError::Io {
                    path: target.abs.clone(),
                    source,
                })?;
            }
            EntryKind::Symlink => {
                let bytes = read_file(store, &entry.target)?;
                remove_leaf_at(&parent_fd, OsStr::new(leaf), &target.abs)?;
                let link_target = OsStr::from_bytes(&bytes);
                symlinkat(link_target, &parent_fd, leaf)
                    .map_err(|err| io_err(target.abs.clone(), err))?;
            }
            EntryKind::Conflict | EntryKind::Submodule | EntryKind::Directory => {
                // Historical conflict/submodule/directory entries are not materialized
                // as ordinary files during bisect; skip without failing the session.
            }
        }
        Ok(())
    }
}

#[cfg(not(unix))]
mod platform {
    use std::fs::{self, File};
    use std::io::{self, Write};
    use std::path::Path;

    use pqvcs_kernel::chunk::read_file;
    use pqvcs_kernel::history::EntryKind;
    use pqvcs_kernel::store::ObjectStore;

    use crate::display::escape;
    use crate::error::CliError;
    use crate::wc::state::Entry;

    use super::ValidatedPath;

    fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
        }
        #[cfg(not(windows))]
        {
            meta.file_type().is_symlink()
        }
    }

    fn walk_parents_no_symlinks(
        root: &Path,
        parents: &[String],
        create_missing: bool,
        action: &str,
    ) -> Result<bool, CliError> {
        let mut cur = root.to_path_buf();
        for part in parents {
            cur.push(part);
            match fs::symlink_metadata(&cur) {
                Ok(meta) if is_symlink_or_reparse(&meta) => {
                    return Err(CliError::Bisect(format!(
                        "refusing to {action} through symlink {}",
                        escape(cur.as_os_str().as_encoded_bytes())
                    )));
                }
                Ok(meta) if meta.file_type().is_dir() => {}
                Ok(_) => {
                    return Err(CliError::Bisect(format!(
                        "refusing to {action} through non-directory {}",
                        escape(cur.as_os_str().as_encoded_bytes())
                    )));
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if !create_missing {
                        return Ok(false);
                    }
                    match fs::create_dir(&cur) {
                        Ok(()) => {}
                        Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                            let meta =
                                fs::symlink_metadata(&cur).map_err(|source| CliError::Io {
                                    path: cur.clone(),
                                    source,
                                })?;
                            if is_symlink_or_reparse(&meta) {
                                return Err(CliError::Bisect(format!(
                                    "refusing to {action} through symlink {}",
                                    escape(cur.as_os_str().as_encoded_bytes())
                                )));
                            }
                            if !meta.file_type().is_dir() {
                                return Err(CliError::Bisect(format!(
                                    "refusing to {action} through non-directory {}",
                                    escape(cur.as_os_str().as_encoded_bytes())
                                )));
                            }
                        }
                        Err(source) => {
                            return Err(CliError::Io { path: cur, source });
                        }
                    }
                }
                Err(source) => {
                    return Err(CliError::Io { path: cur, source });
                }
            }
        }
        Ok(true)
    }

    fn remove_leaf(path: &Path) -> Result<(), CliError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.is_dir() && !is_symlink_or_reparse(&meta) {
                    fs::remove_dir_all(path).map_err(|source| CliError::Io {
                        path: path.to_path_buf(),
                        source,
                    })
                } else {
                    fs::remove_file(path).map_err(|source| CliError::Io {
                        path: path.to_path_buf(),
                        source,
                    })
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    #[cfg(windows)]
    fn open_file_nofollow(dest: &Path) -> Result<File, CliError> {
        use std::fs::OpenOptions;
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dest)
            .map_err(|source| CliError::Io {
                path: dest.to_path_buf(),
                source,
            })?;
        let meta = file.metadata().map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || meta.file_type().is_symlink()
        {
            return Err(CliError::Bisect(format!(
                "refusing to write through symlink {}",
                escape(dest.as_os_str().as_encoded_bytes())
            )));
        }
        if !meta.is_file() {
            return Err(CliError::Bisect(format!(
                "refusing to write to non-regular file {}",
                escape(dest.as_os_str().as_encoded_bytes())
            )));
        }
        file.set_len(0).map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
        Ok(file)
    }

    #[cfg(not(windows))]
    fn open_file_nofollow(dest: &Path) -> Result<File, CliError> {
        File::create(dest).map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })
    }

    pub(super) fn preflight_check_ancestors(
        root: &Path,
        removals: &[ValidatedPath],
        writes: &[(ValidatedPath, &Entry)],
    ) -> Result<(), CliError> {
        let removal_set: std::collections::HashSet<&[String]> =
            removals.iter().map(|p| p.parts.as_slice()).collect();

        let check_one =
            |parents: &[String], action: &str, skip_removed: bool| -> Result<(), CliError> {
                let mut cur = root.to_path_buf();
                for (idx, part) in parents.iter().enumerate() {
                    cur.push(part);
                    if skip_removed
                        && let Some(prefix) = parents.get(..idx.saturating_add(1))
                        && removal_set.contains(prefix)
                    {
                        return Ok(());
                    }
                    match fs::symlink_metadata(&cur) {
                        Ok(meta) if is_symlink_or_reparse(&meta) => {
                            return Err(CliError::Bisect(format!(
                                "refusing to {action} through symlink {}",
                                escape(cur.as_os_str().as_encoded_bytes())
                            )));
                        }
                        Ok(meta) if meta.file_type().is_dir() => {}
                        Ok(_) => {
                            return Err(CliError::Bisect(format!(
                                "refusing to {action} through non-directory {}",
                                escape(cur.as_os_str().as_encoded_bytes())
                            )));
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
                        Err(source) => return Err(CliError::Io { path: cur, source }),
                    }
                }
                Ok(())
            };

        for target in removals {
            let (parents, _) = target.parent_and_leaf()?;
            check_one(parents, "remove", false)?;
        }
        for (target, _) in writes {
            let (parents, _) = target.parent_and_leaf()?;
            check_one(parents, "materialize", true)?;
        }
        Ok(())
    }

    pub(super) fn remove_path_if_exists(
        root: &Path,
        target: &ValidatedPath,
    ) -> Result<(), CliError> {
        let (parents, _) = target.parent_and_leaf()?;
        if !walk_parents_no_symlinks(root, parents, false, "remove")? {
            return Ok(());
        }
        remove_leaf(&target.abs)
    }

    pub(super) fn prune_empty_parents(root: &Path, target: &ValidatedPath) {
        let Ok((parents, _)) = target.parent_and_leaf() else {
            return;
        };
        let mut dirs = Vec::with_capacity(parents.len());
        let mut cur = root.to_path_buf();
        for part in parents {
            cur.push(part);
            match fs::symlink_metadata(&cur) {
                Ok(meta) if !is_symlink_or_reparse(&meta) && meta.file_type().is_dir() => {
                    dirs.push(cur.clone());
                }
                _ => break,
            }
        }
        while let Some(dir) = dirs.pop() {
            if fs::remove_dir(&dir).is_err() {
                break;
            }
        }
    }

    pub(super) fn write_entry(
        store: &dyn ObjectStore,
        root: &Path,
        target: &ValidatedPath,
        entry: &Entry,
    ) -> Result<(), CliError> {
        let (parents, _) = target.parent_and_leaf()?;
        walk_parents_no_symlinks(root, parents, true, "materialize")?;
        match entry.kind {
            EntryKind::File | EntryKind::Executable => {
                let bytes = read_file(store, &entry.target)?;
                remove_leaf(&target.abs)?;
                let mut file = open_file_nofollow(&target.abs)?;
                file.write_all(&bytes).map_err(|source| CliError::Io {
                    path: target.abs.clone(),
                    source,
                })?;
            }
            EntryKind::Symlink => {
                let bytes = read_file(store, &entry.target)?;
                remove_leaf(&target.abs)?;
                let mut file = open_file_nofollow(&target.abs)?;
                file.write_all(&bytes).map_err(|source| CliError::Io {
                    path: target.abs.clone(),
                    source,
                })?;
            }
            EntryKind::Conflict | EntryKind::Submodule | EntryKind::Directory => {
                // Historical conflict/submodule/directory entries are not materialized
                // as ordinary files during bisect; skip without failing the session.
            }
        }
        Ok(())
    }
}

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
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicU64, Ordering};

    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::TreeEntry;
    use pqvcs_kernel::store::MemoryStore;

    use crate::wc::tree::build_tree;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn fresh_dir(label: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = crate::test_tmp::temp_root().join(format!(
            "bisect-materialize-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn put_blob(store: &MemoryStore, data: &[u8]) -> ObjectId {
        store_file(
            store,
            HashAlgorithm::Sha384,
            data,
            &ChunkerParams::default(),
        )
        .unwrap()
    }

    #[test]
    fn safe_join_rejects_aliases_and_unportable_names() {
        let root = Path::new("/tmp/repo");
        for bad in [
            &b""[..],
            b".",
            b"..",
            b"a/../b",
            b".ord/oplog",
            b".git/config",
            b".ORD/config",
            b".GIT/hooks/post-checkout",
            b"sub/.git/config",
            b"sub/.ord/state",
            b"ord~1/file.txt",
            b"GIT~1/hooks/post-checkout",
            b".git./config",
            b".ord /config",
            ".g\u{200c}it/hooks/post-checkout".as_bytes(),
            ".o\u{feff}rd/config".as_bytes(),
            "sub/.g\u{200c}it/config".as_bytes(),
            b"CON",
            b"sub/nul.txt",
            b"COM1/file.txt",
            b"a:b.txt",
            b"a\\b.txt",
            b"foo.",
            b"foo ",
            b"\xff/bad",
        ] {
            let err = safe_join(root, bad).expect_err(&format!(
                "expected safe_join to reject {:?}",
                String::from_utf8_lossy(bad)
            ));
            assert!(
                matches!(err, CliError::Bisect(_)),
                "expected CliError::Bisect for {:?}, got {err:?}",
                String::from_utf8_lossy(bad)
            );
        }

        for ok in [&b"a.txt"[..], b"src/lib.rs", b".gitignore", b"dir/.env"] {
            let joined = safe_join(root, ok).unwrap();
            assert!(joined.abs.starts_with(root));
        }
    }

    #[test]
    fn materialize_tree_full_rejects_hfs_alias_component() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let payload = put_blob(&store, b"#!/bin/sh\necho pwn\n");

        // Build a tree with `.g\u{200c}it/hooks/post-checkout`.
        let hooks_tree = Tree::new(vec![TreeEntry {
            name: b"post-checkout".to_vec(),
            kind: EntryKind::Executable,
            target: payload,
        }])
        .unwrap();
        let hooks_id = store.put(&hooks_tree.encode().unwrap()).unwrap();
        let alias_dir_tree = Tree::new(vec![TreeEntry {
            name: b"hooks".to_vec(),
            kind: EntryKind::Directory,
            target: hooks_id,
        }])
        .unwrap();
        let alias_dir_id = store.put(&alias_dir_tree.encode().unwrap()).unwrap();
        let root_tree = Tree::new(vec![TreeEntry {
            name: ".g\u{200c}it".as_bytes().to_vec(),
            kind: EntryKind::Directory,
            target: alias_dir_id,
        }])
        .unwrap();
        let root_tree_id = store.put(&root_tree.encode().unwrap()).unwrap();

        let target = fresh_dir("hfs-alias");
        let err = materialize_tree_full(&store, &target, &root_tree_id).unwrap_err();
        assert!(matches!(err, CliError::Bisect(_)), "got {err:?}");
        assert!(
            fs::read_dir(&target).unwrap().next().is_none(),
            "target dir must remain untouched"
        );
        let _ = fs::remove_dir_all(&target);
    }

    #[test]
    fn materialize_tree_full_rejects_case_colliding_symlink_and_child() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let outside = fresh_dir("case-outside");
        let target = fresh_dir("case-target");

        let link_blob = put_blob(&store, outside.to_string_lossy().as_bytes());
        let canary_blob = put_blob(&store, b"#!/bin/sh\necho pwn\n");

        let mut flat = BTreeMap::new();
        flat.insert(
            b"Ext".to_vec(),
            Entry {
                kind: EntryKind::Symlink,
                target: link_blob,
            },
        );
        flat.insert(
            b"ext/canary.sh".to_vec(),
            Entry {
                kind: EntryKind::Executable,
                target: canary_blob,
            },
        );
        let tree_id = build_tree(&store, &flat).unwrap();

        let err = materialize_tree_full(&store, &target, &tree_id).unwrap_err();
        assert!(matches!(err, CliError::Bisect(_)), "got {err:?}");
        assert!(
            !outside.join("canary.sh").exists(),
            "outside canary.sh must not be created"
        );

        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(&target);
    }

    #[cfg(unix)]
    #[test]
    fn materialize_tree_diff_refuses_write_and_delete_through_parent_symlink() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let outside = fresh_dir("diff-outside");
        let repo = fresh_dir("diff-repo");
        fs::write(outside.join("victim.txt"), b"keep-me").unwrap();

        let a_good = put_blob(&store, b"good\n");
        let a_bad = put_blob(&store, b"bad\n");
        let canary = put_blob(&store, b"#!/bin/sh\necho pwn\n");
        let victim = put_blob(&store, b"tracked-victim\n");

        let mut tree_without_ext = BTreeMap::new();
        tree_without_ext.insert(
            b"a.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: a_bad,
            },
        );
        let without_id = build_tree(&store, &tree_without_ext).unwrap();

        let mut tree_with_ext = BTreeMap::new();
        tree_with_ext.insert(
            b"a.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: a_good,
            },
        );
        tree_with_ext.insert(
            b"ext_link/canary.sh".to_vec(),
            Entry {
                kind: EntryKind::Executable,
                target: canary,
            },
        );
        tree_with_ext.insert(
            b"ext_link/victim.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: victim,
            },
        );
        let with_id = build_tree(&store, &tree_with_ext).unwrap();

        // Pre-create ignored symlink `repo/ext_link -> outside`.
        std::os::unix::fs::symlink(&outside, repo.join("ext_link")).unwrap();

        // Transitioning to tree_with_ext must refuse to write through ext_link.
        let write_err = materialize_tree_diff(&store, &repo, &without_id, &with_id).unwrap_err();
        assert!(
            matches!(write_err, CliError::Bisect(_)),
            "got {write_err:?}"
        );
        assert!(!outside.join("canary.sh").exists());
        assert_eq!(fs::read(outside.join("victim.txt")).unwrap(), b"keep-me");

        // Transitioning from tree_with_ext to tree_without_ext must refuse to delete through ext_link.
        let del_err = materialize_tree_diff(&store, &repo, &with_id, &without_id).unwrap_err();
        assert!(matches!(del_err, CliError::Bisect(_)), "got {del_err:?}");
        assert_eq!(fs::read(outside.join("victim.txt")).unwrap(), b"keep-me");

        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(&repo);
    }

    #[cfg(unix)]
    #[test]
    fn tracked_leaf_symlinks_and_symlinked_root_anchor_remain_valid() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let base = fresh_dir("anchor-base");
        let real_root = base.join("real_repo");
        fs::create_dir_all(&real_root).unwrap();
        let symlinked_root = base.join("link_repo");
        std::os::unix::fs::symlink(&real_root, &symlinked_root).unwrap();

        let target_v1 = put_blob(&store, b"target_a.txt");
        let target_v2 = put_blob(&store, b"target_b.txt");
        let file_blob = put_blob(&store, b"hello\n");

        let mut flat1 = BTreeMap::new();
        flat1.insert(
            b"dir/link".to_vec(),
            Entry {
                kind: EntryKind::Symlink,
                target: target_v1,
            },
        );
        flat1.insert(
            b"dir/target_a.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: file_blob.clone(),
            },
        );
        let t1 = build_tree(&store, &flat1).unwrap();

        let mut flat2 = BTreeMap::new();
        flat2.insert(
            b"dir/link".to_vec(),
            Entry {
                kind: EntryKind::Symlink,
                target: target_v2,
            },
        );
        let t2 = build_tree(&store, &flat2).unwrap();

        let empty = build_tree(&store, &BTreeMap::new()).unwrap();

        // Materialize through symlinked_root (simulates /var -> /private/var above root).
        materialize_tree_full(&store, &symlinked_root, &t1).unwrap();
        assert_eq!(
            fs::read_link(symlinked_root.join("dir/link")).unwrap(),
            Path::new("target_a.txt")
        );

        // Update leaf symlink and remove sibling file.
        materialize_tree_diff(&store, &symlinked_root, &t1, &t2).unwrap();
        assert_eq!(
            fs::read_link(symlinked_root.join("dir/link")).unwrap(),
            Path::new("target_b.txt")
        );
        assert!(!symlinked_root.join("dir/target_a.txt").exists());

        // Remove leaf symlink and prune empty parent `dir`.
        materialize_tree_diff(&store, &symlinked_root, &t2, &empty).unwrap();
        assert!(!symlinked_root.join("dir/link").exists());
        assert!(!symlinked_root.join("dir").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
