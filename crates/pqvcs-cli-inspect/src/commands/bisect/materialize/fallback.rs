//! Non-Unix filesystem operations for `ord bisect` tree materialization.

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
                        let meta = fs::symlink_metadata(&cur).map_err(|source| CliError::Io {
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
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.file_type().is_symlink() {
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

pub(super) fn remove_path_if_exists(root: &Path, target: &ValidatedPath) -> Result<(), CliError> {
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
