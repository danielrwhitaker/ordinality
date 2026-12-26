//! The repository layout, config, lock and discovery (Requirement 6).
//!
//! [`Repo::init`] builds the whole layout in `<root>/.ord-init-<random>` and
//! renames it to `<root>/.ord`, so a crash never leaves a half-made `.ord`.
//! [`Repo::open`] walks up to the nearest `.ord`, parses `.ord/config`
//! strictly and takes the lock on `.ord/lock`.
//!
//! The init Operation, the signer file and the device key belong to later
//! tasks (6.2, 6.3, 9.1): this module builds the empty layout only.

use std::borrow::Cow;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::store::{FsStore, FsStoreBatch};

use crate::error::CliError;
use crate::temp_name;

mod config;
pub(crate) use self::config::FORMAT;
pub use self::config::{
    bad, is_valid_tool_selector, parse_bool_setting, parse_hook_command, parse_size, Config,
    DEFAULT_AUTO_PACK_LOOSE_BYTES, DEFAULT_AUTO_PACK_LOOSE_OBJECTS,
    DEFAULT_GIT_PROVENANCE_TRAILERS, DEFAULT_HOOK_TIMEOUT_SECONDS, DEFAULT_MAX_NEW_FILE_SIZE,
    HOOK_TIMEOUT_ENV, MERGETOOL_PRESET_NAMES,
};

/// The repository directory's name (`Repo_Dir`).
pub(crate) const REPO_DIR: &str = ".ord";
/// The implicit primary workspace name.
pub(crate) const DEFAULT_WORKSPACE_NAME: &str = "default";
/// A config longer than this is refused unread: the real one is under 200 bytes.
const MAX_CONFIG_LEN: u64 = 4096;
/// Pre-sized buffer capacity for reading `config` (`MAX_CONFIG_LEN + 1`).
const CONFIG_READ_CAP: usize = 4097;
const _: () = assert!(CONFIG_READ_CAP as u64 == MAX_CONFIG_LEN.saturating_add(1));
/// Test-only: the lock wait in milliseconds, in place of 30 seconds.
pub const LOCK_WAIT_ENV: &str = "ORD_TEST_LOCK_WAIT_MS";

pub(crate) mod lock;
#[cfg(test)]
use self::lock::lock_would_block_hook;
pub use self::lock::LockHolderInfo;
pub(crate) use self::lock::{lock_open_file, resolve_lock_wait, write_lock_info, LOCK_INFO_FILE};
pub(crate) mod nonblocking;
pub use nonblocking::{LockMode, LockProbeStatus};

pub(crate) use crate::repo_workspace::{FileAccess, OpenedRepoFiles, OwnerCheckSubject};

/// An opened repository: its workspace root, shared store directory, local
/// workspace directory, config, object store and per-workspace lock.
#[derive(Debug)]
pub struct Repo {
    pub(crate) root: PathBuf,
    pub(crate) dir: PathBuf,
    pub(crate) workspace_dir: PathBuf,
    pub(crate) workspace_name: String,
    pub(crate) config: Config,
    pub(crate) store: FsStore,
    pub(crate) mode: LockMode,
    /// Holds the per-workspace working-copy lock until `Repo` is dropped
    /// (`None` only for non-blocking read probes).
    pub(crate) _lock: Option<File>,
    /// Whether `.ord/oplog` has already passed reparse-point and owner checks.
    pub(crate) oplog_owner_checked: AtomicBool,
}

/// Whether opening a repository verifies `.ord/oplog` ownership eagerly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OplogCheck {
    /// Verify `.ord/oplog` reparse-point safety and ownership during open.
    Verify,
    /// Defer `.ord/oplog` verification until a log reader or writer calls
    /// [`Repo::verify_oplog_owner`].
    Defer,
}

impl Drop for Repo {
    fn drop(&mut self) {
        if self.mode == LockMode::Write {
            // Remove sidecar holder metadata while `_lock` is still held so
            // clean exits do not leave stale metadata behind.
            let _ = fs::remove_file(self.workspace_dir.join(LOCK_INFO_FILE));
        }
    }
}

impl Repo {
    /// Creates a repository in `root` with an empty Operation_Log, an empty
    /// Object_Store, `signers/`, `runs/` and the lock file, and returns it
    /// opened for writing (Requirements 6.1, 6.4, 6.5, 5.9).
    ///
    /// Everything is built in `<root>/.ord-init-<random>`, flushed, and then
    /// renamed to `.ord`. If `.ord` exists, or appears before the rename, the
    /// temporary directory is removed and the error is
    /// [`CliError::RepositoryExists`]. Any other failure also removes it.
    pub fn init(root: &Path, hash: HashAlgorithm, profile: Profile) -> Result<Self, CliError> {
        Self::init_with(root, hash, profile, || ())
    }

    /// [`init`](Self::init), calling `before_rename` after the layout is built.
    /// Tests use it to make `.ord` appear in that window.
    fn init_with(
        root: &Path,
        hash: HashAlgorithm,
        profile: Profile,
        before_rename: impl FnOnce(),
    ) -> Result<Self, CliError> {
        let target = root.join(REPO_DIR);
        if exists(&target)? {
            return Err(CliError::RepositoryExists(target));
        }
        let temp = make_init_dir(root)?;
        let built = build_layout(&temp, hash, profile).and_then(|()| {
            set_init_metadata_owner(&temp)?;
            before_rename();
            validate_repo_owner(&temp)?;
            claim(&target)?;
            match rename_with_retry(&temp, &target) {
                Ok(()) => flush_dir(root),
                Err(source) => {
                    unclaim(&target);
                    if exists(&target)? {
                        Err(CliError::RepositoryExists(target.clone()))
                    } else {
                        Err(CliError::io(target.as_path(), source))
                    }
                }
            }
        });
        if let Err(e) = built {
            // Best effort: the temporary directory is ours and useless now.
            let _ = fs::remove_dir_all(&temp);
            return Err(e);
        }
        Self::open_dir(root, &target, LockMode::Write, None, Some("init"))
    }

    /// Discovers the nearest `.ord` repository directory above `cwd` without
    /// opening `.ord/config` or acquiring a lock. For secondary workspaces,
    /// resolves and returns the shared primary `.ord` directory. Returns
    /// `Ok(None)` when not inside a repository.
    pub fn discover_dir(cwd: &Path) -> Result<Option<PathBuf>, CliError> {
        #[cfg(unix)]
        let uid = rustix::process::geteuid().as_raw();
        #[cfg(unix)]
        let check_owner = |path: &Path, metadata: &fs::Metadata| require_owner(path, metadata, uid);
        #[cfg(windows)]
        let checker = WindowsOwnerChecker::current_process();
        #[cfg(windows)]
        let check_owner = |path: &Path, file: &File| checker.check_handle(path, file);
        #[cfg(not(any(unix, windows)))]
        let check_owner = |_: &Path, _: &fs::Metadata| Ok(());
        Self::discover_dir_checked(cwd, check_owner)
    }

    fn discover_dir_checked(
        cwd: &Path,
        mut check_owner: impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Option<PathBuf>, CliError> {
        let cwd = normalize_cwd(cwd)?;
        for root in cwd.ancestors() {
            let dir = root.join(REPO_DIR);
            let Some(dir_subject) = probe_repo_dir(&dir) else {
                continue;
            };
            let config_path = dir.join("config");
            #[cfg(windows)]
            {
                if let Err(e) = probe_config_regular_metadata(&config_path) {
                    if e.kind() == io::ErrorKind::NotFound {
                        if let Some(res) =
                            crate::repo_workspace::try_discover_secondary_workspace_dir(
                                &dir,
                                &dir_subject,
                                &mut check_owner,
                            )
                        {
                            return res.map(Some);
                        }
                        if fs::read_dir(&dir).is_ok_and(|mut entries| entries.next().is_none()) {
                            continue;
                        }
                    }
                    check_owner(&dir, &dir_subject)?;
                    return Err(CliError::io(config_path.as_path(), e));
                }
                check_owner(&dir, &dir_subject)?;
                return Ok(Some(dir));
            }
            #[cfg(not(windows))]
            {
                let config_subject = match probe_repo_file(&config_path) {
                    Ok(subject) => subject,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        if let Some(res) =
                            crate::repo_workspace::try_discover_secondary_workspace_dir(
                                &dir,
                                &dir_subject,
                                &mut check_owner,
                            )
                        {
                            return res.map(Some);
                        }
                        if fs::read_dir(&dir).is_ok_and(|mut entries| entries.next().is_none()) {
                            continue;
                        }
                        check_owner(&dir, &dir_subject)?;
                        return Err(CliError::io(config_path.as_path(), e));
                    }
                    Err(e) => {
                        check_owner(&dir, &dir_subject)?;
                        return Err(CliError::io(config_path.as_path(), e));
                    }
                };
                check_owner(&dir, &dir_subject)?;
                check_owner(&config_path, &config_subject)?;
                check_entry_owner(&dir.join("lock"), true, &mut check_owner)?;
                return Ok(Some(dir));
            }
        }
        Ok(None)
    }

    /// Opens the repository nearest to `cwd`, walking up through its parents,
    /// and takes the lock (Requirements 6.6 to 6.8). [`CliError::NoRepository`]
    /// if there is none; [`CliError::Locked`] after the resolved lock wait.
    pub fn open(cwd: &Path, mode: LockMode) -> Result<Self, CliError> {
        Self::open_with_options(cwd, mode, None, None)
    }

    /// Opens the repository nearest to `cwd` with an optional CLI lock timeout
    /// override and command label recorded in `.ord/lock.info` when holding
    /// [`LockMode::Write`].
    pub fn open_with_options(
        cwd: &Path,
        mode: LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
    ) -> Result<Self, CliError> {
        #[cfg(windows)]
        let oplog_check = OplogCheck::Defer;
        #[cfg(not(windows))]
        let oplog_check = OplogCheck::Verify;
        Self::open_with_options_and_oplog_check(cwd, mode, lock_timeout, command, oplog_check)
    }

    /// Same as [`Repo::open_with_options`], but defers `.ord/oplog` ownership
    /// and reparse-point verification until [`Repo::verify_oplog_owner`] is
    /// called (for example by `OpIndex::open` or `OpIndex::open_read_only`).
    ///
    /// Intended for commands that only inspect or update configuration and
    /// preferences and never touch `.ord/oplog`.
    pub fn open_without_oplog_check_with_options(
        cwd: &Path,
        mode: LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
    ) -> Result<Self, CliError> {
        Self::open_with_options_and_oplog_check(cwd, mode, lock_timeout, command, OplogCheck::Defer)
    }

    fn open_with_options_and_oplog_check(
        cwd: &Path,
        mode: LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
        oplog_check: OplogCheck,
    ) -> Result<Self, CliError> {
        #[cfg(unix)]
        let uid = rustix::process::geteuid().as_raw();
        #[cfg(unix)]
        let check_owner = |path: &Path, metadata: &fs::Metadata| require_owner(path, metadata, uid);
        #[cfg(windows)]
        let checker = WindowsOwnerChecker::current_process();
        #[cfg(windows)]
        let check_owner = |path: &Path, file: &File| checker.check_handle(path, file);
        #[cfg(not(any(unix, windows)))]
        let check_owner = |_: &Path, _: &fs::Metadata| Ok(());
        Self::open_checked_with(cwd, mode, lock_timeout, command, oplog_check, check_owner)
    }

    #[cfg(test)]
    fn open_with(cwd: &Path, mode: LockMode, wait: Duration) -> Result<Self, CliError> {
        Self::open_with_options(cwd, mode, Some(wait), None)
    }

    #[cfg(test)]
    fn open_checked(
        cwd: &Path,
        mode: LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
        check_owner: impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Self, CliError> {
        Self::open_checked_with(
            cwd,
            mode,
            lock_timeout,
            command,
            OplogCheck::Verify,
            check_owner,
        )
    }

    fn open_checked_with(
        cwd: &Path,
        mode: LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
        oplog_check: OplogCheck,
        mut check_owner: impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
    ) -> Result<Self, CliError> {
        let cwd = normalize_cwd(cwd)?;
        let lock_access = match mode {
            LockMode::Write => FileAccess::ReadWrite,
            LockMode::Read => FileAccess::Read,
        };
        for root in cwd.ancestors() {
            let dir = root.join(REPO_DIR);
            // Only a real directory with something in it counts: a file or a link
            // named `.ord` is not a repository, an empty `.ord` is not either,
            // and `.ord-init-*` never matches this name.
            let Some(dir_subject) = probe_repo_dir(&dir) else {
                continue;
            };
            let config_path = dir.join("config");
            let (config_file, config_meta) =
                match open_file_nofollow(&config_path, FileAccess::Read) {
                    Ok(opened) => opened,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        if let Some(res) = crate::repo_workspace::try_open_secondary_workspace(
                            root,
                            &dir,
                            &dir_subject,
                            lock_access,
                            mode,
                            lock_timeout,
                            command,
                            oplog_check,
                            &mut check_owner,
                        ) {
                            return res;
                        }
                        if fs::read_dir(&dir).is_ok_and(|mut entries| entries.next().is_none()) {
                            continue;
                        }
                        check_owner(&dir, &dir_subject)?;
                        return Err(CliError::io(config_path.as_path(), e));
                    }
                    Err(e) => {
                        check_owner(&dir, &dir_subject)?;
                        return Err(CliError::io(config_path.as_path(), e));
                    }
                };
            check_owner(&dir, &dir_subject)?;
            check_file_owner(&config_path, &config_file, &config_meta, &mut check_owner)?;

            let lock_path = dir.join("lock");
            // Self-heal a missing `.ord/lock` safely while preserving ownership and symlink checks.
            let lock_file =
                lock::open_or_create_lock_file(&dir, &lock_path, lock_access, &mut check_owner)?;

            if oplog_check == OplogCheck::Verify {
                check_oplog_owner(&dir.join("oplog"), &mut check_owner)?;
            }

            return Self::finish_open(
                root,
                &dir,
                &dir,
                DEFAULT_WORKSPACE_NAME.to_owned(),
                OpenedRepoFiles {
                    config_path,
                    config_file,
                    lock_path,
                    lock_file,
                },
                mode,
                lock_timeout,
                command,
                oplog_check == OplogCheck::Verify,
            );
        }
        Err(CliError::NoRepository)
    }

    fn open_dir(
        root: &Path,
        dir: &Path,
        mode: LockMode,
        lock_timeout: Option<Duration>,
        command: Option<&str>,
    ) -> Result<Self, CliError> {
        let config_path = dir.join("config");
        let (config_file, _) = open_file_nofollow(&config_path, FileAccess::Read)
            .map_err(|e| CliError::io(config_path.as_path(), e))?;
        let lock_path = dir.join("lock");
        let lock_access = match mode {
            LockMode::Write => FileAccess::ReadWrite,
            LockMode::Read => FileAccess::Read,
        };
        let lock_file = lock::open_or_create_lock_file_current_owner(dir, &lock_path, lock_access)?;
        Self::finish_open(
            root,
            dir,
            dir,
            DEFAULT_WORKSPACE_NAME.to_owned(),
            OpenedRepoFiles {
                config_path,
                config_file,
                lock_path,
                lock_file,
            },
            mode,
            lock_timeout,
            command,
            true,
        )
    }

    /// The directory that holds `.ord`: this workspace's Working_Copy root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The shared primary `.ord` directory (object store, oplog, config,
    /// signers, runs, Git bridge).
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The parsed config.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The Object_Store, `.ord/objects`.
    pub fn store(&self) -> &FsStore {
        &self.store
    }

    /// Runs `f` against a scoped [`FsStoreBatch`] under the repository's write
    /// lock, flushing all staged objects via [`FsStoreBatch::finish`] before
    /// returning `Ok`.
    ///
    /// Returns [`KernelError::InvalidParams`](pqvcs_kernel::KernelError::InvalidParams)
    /// without invoking `f` when `self` was not opened with [`LockMode::Write`].
    /// If `f` returns an error, the batch is dropped without calling `finish()`,
    /// removing uncommitted temporary files.
    pub fn with_store_batch<T>(
        &self,
        f: impl FnOnce(&FsStoreBatch<'_>) -> Result<T, CliError>,
    ) -> Result<T, CliError> {
        if self.mode != LockMode::Write {
            return Err(pqvcs_kernel::KernelError::InvalidParams(
                "internal error: attempted batched object store write without a repository write lock",
            )
            .into());
        }
        let batch = self.store.batch();
        let value = f(&batch)?;
        batch.finish()?;
        Ok(value)
    }

    /// How this repository handle holds `.ord/lock`.
    pub fn lock_mode(&self) -> LockMode {
        self.mode
    }

    /// Atomically replaces `.ord/config` under the repository's write lock.
    ///
    /// Renders `config` via [`Config::render`], verifies it round-trips through
    /// [`Config::parse`], writes to a sibling temporary file in `.ord`, flushes
    /// with `sync_all`, renames atomically over `.ord/config`, and calls
    /// [`flush_dir`] on `.ord`.
    pub fn write_config(&mut self, config: Config) -> Result<(), CliError> {
        if self.mode != LockMode::Write {
            return Err(pqvcs_kernel::KernelError::InvalidParams(
                "internal error: attempted to update repository configuration without a write lock",
            )
            .into());
        }
        let rendered = config.render();
        let bytes = rendered.as_bytes();
        if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_CONFIG_LEN) {
            return Err(bad("config", "too long"));
        }
        Config::parse(bytes)?;

        let (temp, mut file) = make_config_temp(&self.dir)?;
        if let Err(source) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(CliError::io(temp.as_path(), source));
        }
        drop(file);

        let target = self.dir.join("config");
        if let Err(source) = pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target) {
            let _ = fs::remove_file(&temp);
            return Err(CliError::io(target.as_path(), source));
        }
        flush_dir(&self.dir)?;
        self.config = config;
        Ok(())
    }
}

/// Creates a unique sibling temporary file in `.ord` for atomic config writes.
fn make_config_temp(repo_dir: &Path) -> Result<(PathBuf, File), CliError> {
    temp_name::create_prefixed_temp_file(repo_dir, temp_name::CONFIG_TEMP_PREFIX)
        .map_err(|(path, source)| CliError::io(path, source))
}

/// Returns `true` when `path` is already absolute and contains no `.` or `..`
/// path segments, so `std::path::absolute` can be skipped safely.
pub fn is_clean_absolute_path(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
        && !path
            .as_os_str()
            .as_encoded_bytes()
            .split(|&b| b == b'/' || (cfg!(windows) && b == b'\\'))
            .any(|segment| segment == b".")
}

/// Normalizes `cwd` to an absolute path, skipping `std::path::absolute` when
/// `cwd` is already absolute and contains no `.` or `..` path segments.
fn normalize_cwd(cwd: &Path) -> Result<Cow<'_, Path>, CliError> {
    if is_clean_absolute_path(cwd) {
        return Ok(Cow::Borrowed(cwd));
    }
    std::path::absolute(cwd)
        .map(Cow::Owned)
        .map_err(|e| CliError::io(cwd, e))
}

pub(crate) fn not_regular_file_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "expected a regular repository file",
    )
}

/// Verifies that `subject` (metadata on Unix, an open handle on Windows) is
/// owned by the current process user before trusting repository state.
pub(crate) fn verify_owner_subject(
    path: &Path,
    subject: &OwnerCheckSubject,
) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        require_owner(path, subject, rustix::process::geteuid().as_raw())
    }
    #[cfg(windows)]
    {
        WindowsOwnerChecker::current_process().check_handle(path, subject)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, subject);
        Ok(())
    }
}

pub(crate) fn not_repo_dir_error(path: &Path) -> CliError {
    CliError::io(
        path,
        io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a repository directory",
        ),
    )
}

#[cfg(any(unix, windows))]
fn owner_denied(path: &Path) -> CliError {
    CliError::io(
        path,
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "repository metadata is not owned by the current user; use a repository you own",
        ),
    )
}

#[cfg(not(windows))]
pub(crate) fn probe_repo_dir(dir: &Path) -> Option<OwnerCheckSubject> {
    let metadata = fs::symlink_metadata(dir).ok()?;
    metadata.is_dir().then_some(metadata)
}

#[cfg(windows)]
fn probe_repo_dir_with_precheck<T>(
    dir: &Path,
    precheck: impl FnOnce(&Path) -> crate::windows_owner::DirPrecheck,
    open: impl FnOnce(&Path) -> Option<T>,
) -> Option<T> {
    if precheck(dir) == crate::windows_owner::DirPrecheck::NotRealDir {
        return None;
    }
    open(dir)
}

#[cfg(windows)]
pub(crate) fn probe_repo_dir(dir: &Path) -> Option<OwnerCheckSubject> {
    probe_repo_dir_with(dir, open_dir_handle)
}

#[cfg(windows)]
fn probe_repo_dir_with<T>(
    dir: &Path,
    open_dir: impl FnOnce(&Path) -> io::Result<(T, fs::Metadata)>,
) -> Option<T> {
    probe_repo_dir_with_precheck(dir, crate::windows_owner::precheck_repo_dir, |path| {
        let (handle, metadata) = open_dir(path).ok()?;
        is_real_dir(&metadata).then_some(handle)
    })
}

#[cfg(windows)]
fn probe_config_regular_metadata(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0) {
        return Err(not_regular_file_error());
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn check_file_owner(
    path: &Path,
    _file: &File,
    metadata: &fs::Metadata,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<(), CliError> {
    check_owner(path, metadata)
}

#[cfg(windows)]
pub(crate) fn check_file_owner(
    path: &Path,
    file: &File,
    _metadata: &fs::Metadata,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<(), CliError> {
    check_owner(path, file)
}

#[cfg(not(windows))]
fn probe_repo_file(path: &Path) -> io::Result<OwnerCheckSubject> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() {
        return Err(not_regular_file_error());
    }
    Ok(m)
}

#[cfg(windows)]
fn probe_repo_file(path: &Path) -> io::Result<OwnerCheckSubject> {
    open_file_nofollow(path, FileAccess::SecurityOnly).map(|(file, _)| file)
}

pub(crate) fn check_entry_owner(
    path: &Path,
    allow_missing: bool,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<(), CliError> {
    match probe_repo_file(path) {
        Ok(subject) => check_owner(path, &subject),
        // Log readers and writers already distinguish a missing oplog; leave
        // that decision to them.
        Err(e) if allow_missing && e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::io(path, e)),
    }
}

pub(crate) fn check_oplog_owner(
    path: &Path,
    check_owner: &mut impl FnMut(&Path, &OwnerCheckSubject) -> Result<(), CliError>,
) -> Result<(), CliError> {
    check_entry_owner(path, true, check_owner)
}

#[cfg(unix)]
pub(crate) fn open_file_nofollow(
    path: &Path,
    access: FileAccess,
) -> io::Result<(File, fs::Metadata)> {
    use rustix::fs::{open, Mode, OFlags};
    use rustix::io::Errno;

    let mode_flags = match access {
        FileAccess::Read => OFlags::RDONLY,
        FileAccess::ReadWrite => OFlags::RDWR,
    };
    let fd = open(
        path,
        mode_flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        if err == Errno::LOOP || err == Errno::ISDIR {
            not_regular_file_error()
        } else {
            io::Error::from(err)
        }
    })?;
    let file = File::from(fd);
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(not_regular_file_error());
    }
    Ok((file, metadata))
}

#[cfg(windows)]
pub(crate) fn open_file_nofollow(
    path: &Path,
    access: FileAccess,
) -> io::Result<(File, fs::Metadata)> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FILE_GENERIC_WRITE, READ_CONTROL,
    };

    let access_mode = match access {
        FileAccess::Read => READ_CONTROL | FILE_GENERIC_READ,
        FileAccess::ReadWrite => READ_CONTROL | FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        FileAccess::SecurityOnly => READ_CONTROL,
    };
    #[cfg(test)]
    if matches!(access, FileAccess::SecurityOnly) {
        owner_tests::security_handle_log::record();
    }
    let mut options = OpenOptions::new();
    options.access_mode(access_mode);
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(err)
            if err.kind() == io::ErrorKind::PermissionDenied
                && fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_file()) =>
        {
            return Err(not_regular_file_error());
        }
        Err(err) => return Err(err),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0) {
        return Err(not_regular_file_error());
    }
    Ok((file, metadata))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn open_file_nofollow(
    path: &Path,
    access: FileAccess,
) -> io::Result<(File, fs::Metadata)> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(not_regular_file_error());
    }
    let file = match access {
        FileAccess::Read => File::open(path)?,
        FileAccess::ReadWrite => OpenOptions::new().read(true).write(true).open(path)?,
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(not_regular_file_error());
    }
    Ok((file, metadata))
}

#[cfg(windows)]
fn open_dir_handle(path: &Path) -> io::Result<(File, fs::Metadata)> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL,
    };

    let mut options = OpenOptions::new();
    options.access_mode(READ_CONTROL);
    options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    #[cfg(test)]
    owner_tests::security_handle_log::record();
    let handle = options.open(path)?;
    let metadata = handle.metadata()?;
    Ok((handle, metadata))
}

#[cfg(windows)]
fn is_real_dir(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    metadata.is_dir() && (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
}

/// Checks the ownership trust rule for the metadata a repository open relies on.
#[cfg(unix)]
pub(crate) fn validate_repo_owner(dir: &Path) -> Result<(), CliError> {
    let metadata = fs::symlink_metadata(dir).map_err(|e| CliError::io(dir, e))?;
    if !metadata.is_dir() {
        return Err(not_repo_dir_error(dir));
    }
    let uid = rustix::process::geteuid().as_raw();
    require_owner(dir, &metadata, uid)?;
    for name in ["config", "lock", "oplog"] {
        let path = dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => require_owner(&path, &m, uid)?,
            Ok(_) => return Err(CliError::io(path.as_path(), not_regular_file_error())),
            // Log readers and writers already distinguish a missing oplog; leave
            // that decision to them.
            Err(e) if name == "oplog" && e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(CliError::io(path.as_path(), e)),
        }
    }
    Ok(())
}

/// Checks the ownership trust rule for the metadata a repository open relies on.
#[cfg(windows)]
pub(crate) fn validate_repo_owner(dir: &Path) -> Result<(), CliError> {
    let (dir_handle, dir_meta) = open_dir_handle(dir).map_err(|e| CliError::io(dir, e))?;
    if !is_real_dir(&dir_meta) {
        return Err(not_repo_dir_error(dir));
    }
    let checker = WindowsOwnerChecker::current_process();
    checker.check_handle(dir, &dir_handle)?;
    for name in ["config", "lock", "oplog"] {
        let path = dir.join(name);
        match open_file_nofollow(&path, FileAccess::SecurityOnly) {
            Ok((file, _)) => checker.check_handle(&path, &file)?,
            // Log readers and writers already distinguish a missing oplog; leave
            // that decision to them.
            Err(e) if name == "oplog" && e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(CliError::io(path.as_path(), e)),
        }
    }
    Ok(())
}

/// Checks the ownership trust rule for the metadata a repository open relies on.
#[cfg(not(any(unix, windows)))]
pub(crate) fn validate_repo_owner(dir: &Path) -> Result<(), CliError> {
    let metadata = fs::symlink_metadata(dir).map_err(|e| CliError::io(dir, e))?;
    if !metadata.is_dir() {
        return Err(not_repo_dir_error(dir));
    }
    for name in ["config", "lock", "oplog"] {
        let path = dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => return Err(CliError::io(path.as_path(), not_regular_file_error())),
            Err(e) if name == "oplog" && e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(CliError::io(path.as_path(), e)),
        }
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn set_metadata_entries_owner(temp: &Path, entries: &[&str]) -> Result<(), CliError> {
    let user = crate::windows_owner::current_process_sid().map_err(|e| CliError::io(temp, e))?;
    set_owner(temp, user)?;
    for name in entries {
        set_owner(&temp.join(name), user)?;
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn set_metadata_entries_owner(_temp: &Path, _entries: &[&str]) -> Result<(), CliError> {
    Ok(())
}

fn set_init_metadata_owner(temp: &Path) -> Result<(), CliError> {
    set_metadata_entries_owner(
        temp,
        &["config", "lock", "oplog", "objects", "signers", "runs"],
    )
}

#[cfg(unix)]
fn require_owner(path: &Path, metadata: &fs::Metadata, uid: u32) -> Result<(), CliError> {
    use std::os::unix::fs::MetadataExt;

    if metadata.uid() != uid {
        return Err(owner_denied(path));
    }
    Ok(())
}

/// Opens a file or directory for a security operation. Rust's OpenOptions does
/// the same long-path conversion as the rest of the filesystem code.
#[cfg(windows)]
fn security_handle(path: &Path, access: u32) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    #[cfg(test)]
    owner_tests::security_handle_log::record();
    let mut options = OpenOptions::new();
    options.access_mode(access);
    options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    options.open(path)
}

#[cfg(any(windows, test))]
fn owner_is_trusted(
    owner_is_user: bool,
    owner_is_administrators: bool,
    administrator_member: impl FnOnce() -> io::Result<bool>,
) -> io::Result<bool> {
    if owner_is_user {
        return Ok(true);
    }
    if owner_is_administrators {
        return administrator_member();
    }
    Ok(false)
}

#[cfg(windows)]
fn builtin_administrators_sid() -> io::Result<&'static crate::windows_owner::Sid> {
    crate::windows_owner::builtin_administrators_sid()
}
#[cfg(windows)]
enum ExpectedUserSid {
    CurrentProcess,
    #[cfg(test)]
    Fixed(crate::windows_owner::Sid),
}

#[cfg(windows)]
impl ExpectedUserSid {
    fn resolve(&self) -> io::Result<&crate::windows_owner::Sid> {
        match self {
            Self::CurrentProcess => crate::windows_owner::current_process_sid(),
            #[cfg(test)]
            Self::Fixed(sid) => Ok(sid),
        }
    }
}

/// The Windows owner check follows Git's narrow rule: the security
/// descriptor's owner SID must be the current process token's user SID, or
/// BUILTIN\Administrators only when CheckTokenMembership says the current
/// process token is a member of that group. There are no broader exceptions.
#[cfg(windows)]
struct WindowsOwnerChecker {
    user: ExpectedUserSid,
}

#[cfg(windows)]
impl WindowsOwnerChecker {
    fn current_process() -> Self {
        Self {
            user: ExpectedUserSid::CurrentProcess,
        }
    }

    #[cfg(test)]
    fn new(user: crate::windows_owner::Sid) -> Self {
        Self {
            user: ExpectedUserSid::Fixed(user),
        }
    }

    fn check_handle(&self, path: &Path, file: &File) -> Result<(), CliError> {
        let Some(owner) =
            crate::windows_owner::file_owner_sid(file).map_err(|e| CliError::io(path, e))?
        else {
            return Err(owner_denied(path));
        };
        let user = self.user.resolve().map_err(|e| CliError::io(path, e))?;
        let owner_is_user = owner == *user;
        let owner_is_administrators = if owner_is_user {
            false
        } else {
            owner == *builtin_administrators_sid().map_err(|e| CliError::io(path, e))?
        };
        let trusted = owner_is_trusted(
            owner_is_user,
            owner_is_administrators,
            crate::windows_owner::current_token_is_admin_member,
        )
        .map_err(|e| CliError::io(path, e))?;
        if !trusted {
            return Err(owner_denied(path));
        }
        Ok(())
    }
}

#[cfg(any(windows, test))]
fn set_owner_with<H, S: PartialEq>(
    path: &Path,
    user: &S,
    mut open_rw: impl FnMut(&Path) -> io::Result<H>,
    mut open_read: impl FnMut(&Path) -> io::Result<H>,
    mut get_owner: impl FnMut(&H) -> io::Result<Option<S>>,
    mut write_owner: impl FnMut(&H, &S) -> io::Result<()>,
) -> Result<(), CliError> {
    let handle = match open_rw(path) {
        Ok(handle) => handle,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let matched = open_read(path)
                .and_then(|ro_handle| get_owner(&ro_handle))
                .is_ok_and(|owner| owner.is_some_and(|sid| sid == *user));
            if matched {
                return Ok(());
            }
            return Err(CliError::io(path, err));
        }
        Err(err) => return Err(CliError::io(path, err)),
    };
    if get_owner(&handle)
        .map_err(|e| CliError::io(path, e))?
        .is_some_and(|owner| owner == *user)
    {
        return Ok(());
    }
    write_owner(&handle, user).map_err(|e| CliError::io(path, e))
}

#[cfg(windows)]
fn set_owner(path: &Path, user: &crate::windows_owner::Sid) -> Result<(), CliError> {
    use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_OWNER};

    set_owner_with(
        path,
        user,
        |p| security_handle(p, READ_CONTROL | WRITE_OWNER),
        |p| security_handle(p, READ_CONTROL),
        crate::windows_owner::file_owner_sid,
        crate::windows_owner::set_file_owner_sid,
    )
}

/// Performs the OS directory `sync_all` without recording in `dir_flush_log`.
#[cfg(unix)]
pub fn flush_dir_raw(dir: &Path) -> Result<(), CliError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| CliError::io(dir, e))
}

/// See the Unix version: Windows has no portable directory fsync.
#[cfg(not(unix))]
pub fn flush_dir_raw(dir: &Path) -> Result<(), CliError> {
    let _ = dir;
    Ok(())
}

/// Makes a new file or directory entry in `dir` durable (Requirement 5.9).
///
/// Call it after creating `config`, `oplog`, a file in `signers/` or `runs/`,
/// or a `runs/<id>` directory, with the directory that holds the new entry,
/// after the file itself was flushed with `sync_all`. Does nothing on Windows,
/// which has no portable directory fsync.
pub fn flush_dir(dir: &Path) -> Result<(), CliError> {
    #[cfg(any(test, debug_assertions))]
    dir_flush_log::record(dir);
    flush_dir_raw(dir)
}

/// Test-only record of directory barriers, thread-local because unit tests
/// run in parallel. Production builds do not carry the counter.
#[cfg(any(test, debug_assertions))]
pub mod dir_flush_log;

mod init_layout;
use init_layout::build_layout;
pub use init_layout::{case_probe, normalization_probe};
pub(crate) use init_layout::{claim, create_flushed, make_init_dir, unclaim};

/// Reads and parses an already-opened config file, refusing one over
/// [`MAX_CONFIG_LEN`].
pub(crate) fn read_config_from_file(path: &Path, file: File) -> Result<Config, CliError> {
    let mut bytes = Vec::with_capacity(CONFIG_READ_CAP);
    file.take(MAX_CONFIG_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| CliError::io(path, e))?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_CONFIG_LEN) {
        return Err(bad("config", "too long"));
    }
    Config::parse(&bytes)
}

#[cfg(test)]
fn read_config(path: &Path) -> Result<Config, CliError> {
    let (file, _) =
        open_file_nofollow(path, FileAccess::Read).map_err(|e| CliError::io(path, e))?;
    read_config_from_file(path, file)
}

/// Whether anything, a dangling link included, is at `path`.
pub(crate) fn exists(path: &Path) -> Result<bool, CliError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CliError::io(path, e)),
    }
}

/// 16 bytes from the kernel's random generator (AWS-LC), via [`ChangeId`]
/// because this crate has no random source of its own.
fn random16() -> Result<[u8; 16], CliError> {
    Ok(ChangeId::random()?.0)
}

pub(crate) fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::io(path, source)
}

#[cfg(test)]
mod owner_tests;
#[cfg(test)]
mod tests;
