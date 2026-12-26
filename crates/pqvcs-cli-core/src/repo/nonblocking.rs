//! Non-blocking read-only repository open and `.ord/lock` probe helpers.

use std::fs::{self, TryLockError};
use std::io;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use pqvcs_kernel::store::FsStore;

#[cfg(unix)]
use super::require_owner;
#[cfg(windows)]
use super::WindowsOwnerChecker;
use super::{
    check_file_owner, check_oplog_owner, normalize_cwd, open_file_nofollow, probe_repo_dir,
    read_config_from_file, FileAccess, OwnerCheckSubject, Repo, DEFAULT_WORKSPACE_NAME, REPO_DIR,
};
use crate::error::CliError;

/// How a command holds the repository lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockMode {
    /// Exclusive: the command writes the repository.
    Write,
    /// Shared: `log`, `who` and `verify`.
    Read,
}

/// Outcome of a non-blocking shared lock probe on `.ord/lock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockProbeStatus {
    /// Shared lock was acquired without blocking; no active writer holds `.ord/lock`.
    Available,
    /// Another process currently holds an exclusive write lock on `.ord/lock`.
    WriterActive,
    /// The `.ord/lock` file is missing.
    Missing,
}

impl Repo {
    /// Opens the repository nearest to `cwd` in strictly read-only mode without
    /// blocking on `.ord/lock`.
    ///
    /// Probes `.ord/lock` once with a non-blocking shared lock (`try_lock_shared`).
    /// If another process holds an exclusive write lock (`WouldBlock`) or `.ord/lock`
    /// is missing, returns the read-only `Repo` along with the corresponding
    /// [`LockProbeStatus`] so diagnostic commands like `ord doctor` never hang
    /// behind an active writer.
    pub fn open_read_only_nonblocking(cwd: &Path) -> Result<(Self, LockProbeStatus), CliError> {
        #[cfg(unix)]
        let uid = rustix::process::geteuid().as_raw();
        #[cfg(unix)]
        let check_owner = |path: &Path, metadata: &fs::Metadata| require_owner(path, metadata, uid);
        #[cfg(windows)]
        let checker = WindowsOwnerChecker::current_process();
        #[cfg(windows)]
        let check_owner = |path: &Path, file: &std::fs::File| checker.check_handle(path, file);
        #[cfg(not(any(unix, windows)))]
        let check_owner = |_: &Path, _: &fs::Metadata| Ok(());
        Self::open_read_only_nonblocking_checked(cwd, check_owner)
    }

    fn open_read_only_nonblocking_checked(
        cwd: &Path,
        mut check_owner: impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<(Self, LockProbeStatus), CliError> {
        let cwd = normalize_cwd(cwd)?;
        for root in cwd.ancestors() {
            let dir = root.join(REPO_DIR);
            let Some(dir_subject) = probe_repo_dir(&dir) else {
                continue;
            };
            if let Some(res) = crate::repo_workspace::try_open_secondary_workspace_nonblocking(
                root,
                &dir,
                &dir_subject,
                &mut check_owner,
            ) {
                return res;
            }
            let config_path = dir.join("config");
            let (config_file, config_meta) =
                match open_file_nofollow(&config_path, FileAccess::Read) {
                    Ok(opened) => opened,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        if fs::read_dir(&dir).is_ok_and(|mut entries| entries.next().is_none()) {
                            continue;
                        }
                        check_owner(&dir, &dir_subject)?;
                        return Err(CliError::io(&config_path, e));
                    }
                    Err(e) => {
                        check_owner(&dir, &dir_subject)?;
                        return Err(CliError::io(&config_path, e));
                    }
                };
            check_owner(&dir, &dir_subject)?;
            check_file_owner(&config_path, &config_file, &config_meta, &mut check_owner)?;
            check_oplog_owner(&dir.join("oplog"), &mut check_owner)?;

            let config = read_config_from_file(&config_path, config_file)?;
            let lock_path = dir.join("lock");
            let (lock, probe_status) = probe_lock_file_nonblocking(&lock_path, &mut check_owner)?;
            let repo = Self {
                root: root.to_path_buf(),
                dir: dir.clone(),
                workspace_dir: dir.clone(),
                workspace_name: DEFAULT_WORKSPACE_NAME.to_owned(),
                store: FsStore::new(&dir, config.hash),
                config,
                mode: LockMode::Read,
                lock_info: None,
                _lock: lock,
                oplog_owner_checked: AtomicBool::new(true),
            };
            return Ok((repo, probe_status));
        }
        Err(CliError::NoRepository)
    }
}

/// Strictly read-only, non-blocking shared lock probe on `lock_path`.
pub(crate) fn probe_lock_file_nonblocking(
    lock_path: &Path,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<(Option<std::fs::File>, LockProbeStatus), CliError> {
    match open_file_nofollow(lock_path, FileAccess::Read) {
        Ok((lock_file, lock_meta)) => {
            check_file_owner(lock_path, &lock_file, &lock_meta, check_owner)?;
            match lock_file.try_lock_shared() {
                Ok(()) => Ok((Some(lock_file), LockProbeStatus::Available)),
                Err(TryLockError::WouldBlock) => Ok((None, LockProbeStatus::WriterActive)),
                Err(TryLockError::Error(e)) => Err(CliError::io(lock_path, e)),
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((None, LockProbeStatus::Missing)),
        Err(e) => Err(CliError::io(lock_path, e)),
    }
}
