//! Scoped durability barriers for Git ref and `HEAD` transactions.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::super::binary::Git;
use super::super::config::{GitConfig, RefStorage};
use super::{loose_ref_path, valid_update_name, HeadUpdate, RefUpdate};
use pqvcs_cli_core::repo::flush_dir;
use pqvcs_cli_core::CliError;

#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod file_sync_log {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static LOG: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn record(path: &Path) {
        LOG.with(|log| log.borrow_mut().push(path.to_path_buf()));
    }

    #[doc(hidden)]
    pub fn take() -> Vec<PathBuf> {
        LOG.with(|log| std::mem::take(&mut *log.borrow_mut()))
    }
}

/// Adds `dir` and every ancestor through `git_dir` to `dirs`. `dir` itself
/// must already be inside `git_dir`; malformed or nonrepresentable ref names
/// were rejected before the transaction.
fn add_dir_chain(dirs: &mut BTreeSet<PathBuf>, git_dir: &Path, mut dir: PathBuf) {
    if !dir.starts_with(git_dir) {
        return;
    }
    loop {
        let at_root = dir == git_dir;
        dirs.insert(dir.clone());
        if at_root || !dir.pop() {
            break;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FileStamp {
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_sec: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let modified = meta.modified().ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(FileStamp {
            len: meta.len(),
            modified,
            ino: meta.ino(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }
    #[cfg(not(unix))]
    {
        Some(FileStamp {
            len: meta.len(),
            modified,
        })
    }
}

pub(super) enum BarrierSnapshot {
    Files {
        has_deletions: bool,
        packed_refs: Option<FileStamp>,
    },
    Reftable {
        tables: BTreeMap<OsString, FileStamp>,
    },
}

impl BarrierSnapshot {
    pub(super) fn capture(cfg: &GitConfig, git: &Git, updates: &[RefUpdate]) -> Self {
        match cfg.ref_storage {
            RefStorage::Files => Self::Files {
                has_deletions: updates.iter().any(|u| u.new.is_none()),
                packed_refs: file_stamp(&git.common_dir().join("packed-refs")),
            },
            RefStorage::Reftable => {
                let mut tables = BTreeMap::new();
                let dir = git.git_dir().join("reftable");
                if let Ok(entries) = fs::read_dir(&dir) {
                    for entry in entries.flatten() {
                        if let Some(stamp) = file_stamp(&entry.path()) {
                            tables.insert(entry.file_name(), stamp);
                        }
                    }
                }
                Self::Reftable { tables }
            }
        }
    }
}

/// Syncs `path` when it is a regular file. Missing paths are deletions whose
/// durability is the parent directory's barrier, and other file types are not
/// ref data Git wrote.
fn sync_file_if_present(path: &Path) -> Result<(), CliError> {
    match fs::metadata(path) {
        // Windows' FlushFileBuffers needs a write handle; opening for write
        // does not itself modify the already committed ref file.
        Ok(metadata) if metadata.is_file() => OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .and_then(|file| {
                #[cfg(debug_assertions)]
                file_sync_log::record(path);
                file.sync_all()
            })
            .map_err(|error| CliError::io(path, error)),
        Ok(_) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(CliError::io(path, error)),
    }
}

/// Syncs the files and directories that make the named ref and/or `HEAD`
/// changes durable. Git versions before its `core.fsync=reference` support do
/// not necessarily flush the committed lockfile data themselves, so the bridge
/// syncs the final loose ref, HEAD, packed-refs or reftable files before
/// flushing each containing directory. Missing leaf directories are skipped
/// because deleting the last ref in a namespace may remove them. Reflog
/// durability is deliberately Git's own concern: recovery never depends on
/// reflog entries.
pub fn flush_barriers<I, N>(
    cfg: &GitConfig,
    git: &Git,
    ref_names: I,
    flush_head: bool,
) -> Result<(), CliError>
where
    I: IntoIterator<Item = N>,
    N: AsRef<[u8]>,
{
    flush_barriers_with_snapshot(cfg, git, ref_names, flush_head, None)
}

fn flush_barriers_with_snapshot<I, N>(
    cfg: &GitConfig,
    git: &Git,
    ref_names: I,
    flush_head: bool,
    snapshot: Option<&BarrierSnapshot>,
) -> Result<(), CliError>
where
    I: IntoIterator<Item = N>,
    N: AsRef<[u8]>,
{
    let names: Vec<Vec<u8>> = ref_names
        .into_iter()
        .map(|name| name.as_ref().to_vec())
        .collect();
    if names.is_empty() && !flush_head {
        return Ok(());
    }
    if names.iter().any(|name| !valid_update_name(name)) {
        return Err(CliError::GitData("ref update is not a Managed_Ref"));
    }
    let git_dir = git.git_dir();
    let common_dir = git.common_dir();
    let mut dirs = BTreeSet::new();
    match cfg.ref_storage {
        RefStorage::Files => {
            if !names.is_empty() {
                let packed_path = common_dir.join("packed-refs");
                let sync_packed = match snapshot {
                    Some(BarrierSnapshot::Files {
                        has_deletions,
                        packed_refs,
                    }) => *has_deletions || file_stamp(&packed_path) != *packed_refs,
                    _ => true,
                };
                if sync_packed {
                    sync_file_if_present(&packed_path)?;
                }
                for name in &names {
                    let path = loose_ref_path(common_dir, name)?;
                    sync_file_if_present(&path)?;
                    if let Some(parent) = path.parent() {
                        add_dir_chain(&mut dirs, common_dir, parent.to_path_buf());
                    }
                }
            }
            if flush_head {
                sync_file_if_present(&git_dir.join("HEAD"))?;
                dirs.insert(git_dir.to_path_buf());
            }
        }
        RefStorage::Reftable => {
            if !names.is_empty() || flush_head {
                let tables = git_dir.join("reftable");
                let tables_list = tables.join("tables.list");
                sync_file_if_present(&tables_list)?;
                let before_tables = match snapshot {
                    Some(BarrierSnapshot::Reftable { tables }) => Some(tables),
                    _ => None,
                };
                match fs::read_dir(&tables) {
                    Ok(entries) => {
                        for entry in entries {
                            let entry =
                                entry.map_err(|error| CliError::io(tables.as_path(), error))?;
                            let file_name = entry.file_name();
                            if file_name == OsStr::new("tables.list") {
                                continue;
                            }
                            let path = entry.path();
                            if entry
                                .file_type()
                                .map_err(|error| CliError::io(path.as_path(), error))?
                                .is_file()
                            {
                                let should_sync = match before_tables {
                                    None => true,
                                    Some(before) => match before.get(&file_name) {
                                        None => true,
                                        Some(old_stamp) => {
                                            file_stamp(&path).as_ref() != Some(old_stamp)
                                        }
                                    },
                                };
                                if should_sync {
                                    sync_file_if_present(&path)?;
                                }
                            }
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) => {}
                    Err(error) => return Err(CliError::io(tables.as_path(), error)),
                }
                dirs.insert(tables);
            }
            if flush_head {
                sync_file_if_present(&git_dir.join("HEAD"))?;
                dirs.insert(git_dir.to_path_buf());
            }
        }
    }
    for dir in dirs {
        match fs::symlink_metadata(&dir) {
            Ok(metadata) if metadata.is_dir() => flush_dir(&dir)?,
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(CliError::io(dir.as_path(), error)),
        }
    }
    Ok(())
}

pub(super) fn flush_transaction_dirs_scoped(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
    snapshot: Option<&BarrierSnapshot>,
) -> Result<(), CliError> {
    flush_barriers_with_snapshot(
        cfg,
        git,
        updates.iter().map(|update| update.name.as_slice()),
        head.is_some(),
        snapshot,
    )
}
