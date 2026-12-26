//! Unix descriptor-relative filesystem operations for `ord bisect` tree
//! materialization.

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
    let dir_mode =
        Mode::RUSR | Mode::WUSR | Mode::XUSR | Mode::RGRP | Mode::XGRP | Mode::ROTH | Mode::XOTH;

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
                cur_fd =
                    openat(&cur_fd, comp.as_str(), dir_flags, Mode::empty()).map_err(|err| {
                        if matches!(err, Errno::LOOP | Errno::NOTDIR | Errno::MLINK) {
                            symlink_or_non_dir_error(&cur_fd, comp, &cur_path, action)
                        } else {
                            io_err(cur_path.clone(), err)
                        }
                    })?;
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

    unlinkat(&parent_fd, name, AtFlags::REMOVEDIR).map_err(|err| io_err(path.to_path_buf(), err))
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

pub(super) fn remove_path_if_exists(root: &Path, target: &ValidatedPath) -> Result<(), CliError> {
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
