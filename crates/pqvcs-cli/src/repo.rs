//! The repository layout, config, lock and discovery (Requirement 6).
//!
//! [`Repo::init`] builds the whole layout in `<root>/.sor-init-<random>` and
//! renames it to `<root>/.sor`, so a crash never leaves a half-made `.sor`.
//! [`Repo::open`] walks up to the nearest `.sor`, parses `.sor/config`
//! strictly and takes the lock on `.sor/lock`.
//!
//! The init Operation, the signer file and the device key belong to later
//! tasks (6.2, 6.3, 9.1): this module builds the empty layout only.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::store::FsStore;

use crate::error::CliError;
use crate::wc::portable::{NameFolding, Normalization};

/// The repository directory's name (`Repo_Dir`).
const REPO_DIR: &str = ".sor";
/// Prefix of the temporary directory `init` builds in.
const INIT_PREFIX: &str = ".sor-init-";
/// The only `format` value this build knows.
const FORMAT: u64 = 1;
/// `max_new_file_size` when `ord init` writes the config (Requirement 6.2).
pub const DEFAULT_MAX_NEW_FILE_SIZE: u64 = 1_048_576;
/// A config longer than this is refused unread: the real one is under 200 bytes.
const MAX_CONFIG_LEN: u64 = 4096;
/// How long a command waits for the lock (Requirement 6.8).
const LOCK_WAIT: Duration = Duration::from_secs(30);
/// How often a waiting command retries the lock.
const LOCK_POLL: Duration = Duration::from_millis(100);
/// Test-only: the lock wait in milliseconds, in place of 30 seconds.
pub const LOCK_WAIT_ENV: &str = "ORD_TEST_LOCK_WAIT_MS";
/// Attempts at a fresh temporary directory name before `init` gives up.
const INIT_TRIES: u32 = 16;

/// How a command holds the repository lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockMode {
    /// Exclusive: the command writes the repository.
    Write,
    /// Shared: `log`, `who` and `verify`.
    Read,
}

/// The parsed `.sor/config` (Requirement 6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The repository format; only 1 exists.
    pub format: u64,
    /// The repository ID: 16 random bytes.
    pub repository: [u8; 16],
    /// The hash algorithm of every Object_ID.
    pub hash: HashAlgorithm,
    /// The signature profile.
    pub profile: Profile,
    /// Whether the disk treats names case-insensitively (the case probe).
    pub case_insensitive: bool,
    /// How the disk treats canonically equivalent Unicode names. Configs
    /// written before the key existed lack it; that reads as `none`.
    pub normalization: Normalization,
    /// The size above which new untracked files are skipped; 0 means no limit.
    pub max_new_file_size: u64,
}

impl Config {
    /// The config text: the keys of Requirement 6.2 in order, LF endings.
    pub fn render(&self) -> String {
        let profile = match self.profile {
            Profile::Default => "default",
            Profile::Strict => "strict",
        };
        format!(
            "format = {}\nrepository = {}\nhash = {}\nprofile = {}\ncase_insensitive = {}\nnormalization = {}\nmax_new_file_size = {}\n",
            self.format,
            hex::encode(self.repository),
            self.hash.name(),
            profile,
            self.case_insensitive,
            self.normalization.as_str(),
            self.max_new_file_size,
        )
    }

    /// How names compare on the Working_Copy's disk.
    pub fn name_folding(&self) -> NameFolding {
        NameFolding {
            case: self.case_insensitive,
            normalization: self.normalization,
        }
    }

    /// Parses config text. Every key must appear exactly once as
    /// `key = value`, except `normalization`, which may be absent
    /// (`none`); unknown keys, repeated keys, unknown values and a missing
    /// final LF are errors that name the key and value (Requirements 6.2, 6.7).
    /// Never panics on any input.
    pub fn parse(bytes: &[u8]) -> Result<Self, CliError> {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Err(bad("config", "not UTF-8"));
        };
        let Some(body) = text.strip_suffix('\n') else {
            return Err(bad("config", "no final newline"));
        };
        let mut format = None;
        let mut repository = None;
        let mut hash = None;
        let mut profile = None;
        let mut case_insensitive = None;
        let mut normalization = None;
        let mut max_new_file_size = None;
        for line in body.split('\n') {
            let Some((key, value)) = line.split_once(" = ") else {
                return Err(bad(line, ""));
            };
            let invalid = || bad(key, value);
            let repeated = match key {
                "format" => format
                    .replace((value == "1").then_some(FORMAT).ok_or_else(invalid)?)
                    .is_some(),
                "repository" => repository
                    .replace(parse_id(value).ok_or_else(invalid)?)
                    .is_some(),
                "hash" => hash
                    .replace(HashAlgorithm::from_name(value.as_bytes()).ok_or_else(invalid)?)
                    .is_some(),
                "profile" => profile
                    .replace(match value {
                        "default" => Profile::Default,
                        "strict" => Profile::Strict,
                        _ => return Err(invalid()),
                    })
                    .is_some(),
                "case_insensitive" => case_insensitive
                    .replace(match value {
                        "true" => true,
                        "false" => false,
                        _ => return Err(invalid()),
                    })
                    .is_some(),
                "normalization" => normalization
                    .replace(match value {
                        "none" => Normalization::None,
                        "canonical" => Normalization::Canonical,
                        "hfs" => Normalization::Hfs,
                        _ => return Err(invalid()),
                    })
                    .is_some(),
                "max_new_file_size" => max_new_file_size
                    .replace(parse_size(value).ok_or_else(invalid)?)
                    .is_some(),
                _ => return Err(invalid()),
            };
            if repeated {
                return Err(bad(key, value));
            }
        }
        let missing = |key: &str| bad(key, "missing");
        Ok(Self {
            format: format.ok_or_else(|| missing("format"))?,
            repository: repository.ok_or_else(|| missing("repository"))?,
            hash: hash.ok_or_else(|| missing("hash"))?,
            profile: profile.ok_or_else(|| missing("profile"))?,
            case_insensitive: case_insensitive.ok_or_else(|| missing("case_insensitive"))?,
            normalization: normalization.unwrap_or_default(),
            max_new_file_size: max_new_file_size.ok_or_else(|| missing("max_new_file_size"))?,
        })
    }
}

/// A [`CliError::Config`] with `key` and `value` cut to a printable length and
/// escaped, since both come from a file that may be hostile.
pub(crate) fn bad(key: &str, value: &str) -> CliError {
    let tidy = |s: &str| s.chars().take(64).flat_map(char::escape_debug).collect();
    CliError::Config {
        key: tidy(key),
        value: tidy(value),
    }
}

/// 32 lowercase hex digits as 16 bytes.
fn parse_id(s: &str) -> Option<[u8; 16]> {
    let lower = s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let mut id = [0u8; 16];
    (lower && hex::decode_to_slice(s, &mut id).is_ok()).then_some(id)
}

/// A decimal byte count of digits only that fits a `u64`.
pub(crate) fn parse_size(s: &str) -> Option<u64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

/// An opened repository: its root, config, object store and lock.
#[derive(Debug)]
pub struct Repo {
    root: PathBuf,
    dir: PathBuf,
    config: Config,
    store: FsStore,
    mode: LockMode,
    /// Holds the lock until the `Repo` is dropped, or the process dies.
    _lock: File,
}

impl Repo {
    /// Creates a repository in `root` with an empty Operation_Log, an empty
    /// Object_Store, `signers/`, `runs/` and the lock file, and returns it
    /// opened for writing (Requirements 6.1, 6.4, 6.5, 5.9).
    ///
    /// Everything is built in `<root>/.sor-init-<random>`, flushed, and then
    /// renamed to `.sor`. If `.sor` exists, or appears before the rename, the
    /// temporary directory is removed and the error is
    /// [`CliError::RepositoryExists`]. Any other failure also removes it.
    pub fn init(root: &Path, hash: HashAlgorithm, profile: Profile) -> Result<Self, CliError> {
        Self::init_with(root, hash, profile, || ())
    }

    /// [`init`](Self::init), calling `before_rename` after the layout is built.
    /// Tests use it to make `.sor` appear in that window.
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
            match fs::rename(&temp, &target) {
                Ok(()) => flush_dir(root),
                Err(source) => {
                    unclaim(&target);
                    if exists(&target)? {
                        Err(CliError::RepositoryExists(target.clone()))
                    } else {
                        Err(io_err(&target, source))
                    }
                }
            }
        });
        if let Err(e) = built {
            // Best effort: the temporary directory is ours and useless now.
            let _ = fs::remove_dir_all(&temp);
            return Err(e);
        }
        Self::open_dir(root, &target, LockMode::Write, lock_wait(None))
    }

    /// Opens the repository nearest to `cwd`, walking up through its parents,
    /// and takes the lock (Requirements 6.6 to 6.8). [`CliError::NoRepository`]
    /// if there is none; [`CliError::Locked`] after the lock wait, 30 seconds
    /// unless [`LOCK_WAIT_ENV`] shortens it.
    pub fn open(cwd: &Path, mode: LockMode) -> Result<Self, CliError> {
        let wait = lock_wait(std::env::var(LOCK_WAIT_ENV).ok().as_deref());
        Self::open_with(cwd, mode, wait)
    }

    fn open_with(cwd: &Path, mode: LockMode, wait: Duration) -> Result<Self, CliError> {
        #[cfg(unix)]
        let check_owner = |path: &Path, metadata: &fs::Metadata| {
            require_owner(path, metadata, rustix::process::geteuid().as_raw())
        };
        #[cfg(windows)]
        let user = crate::windows_owner::current_process_sid().map_err(|e| io_err(cwd, e))?;
        #[cfg(windows)]
        let check_owner = |path: &Path, _: &fs::Metadata| require_owner(path, &user);
        #[cfg(not(any(unix, windows)))]
        let check_owner = |_: &Path, _: &fs::Metadata| Ok(());
        Self::open_checked(cwd, mode, wait, check_owner)
    }

    fn open_checked(
        cwd: &Path,
        mode: LockMode,
        wait: Duration,
        check_owner: impl Fn(&Path, &fs::Metadata) -> Result<(), CliError>,
    ) -> Result<Self, CliError> {
        let cwd = std::path::absolute(cwd).map_err(|e| io_err(cwd, e))?;
        for root in cwd.ancestors() {
            let dir = root.join(REPO_DIR);
            // Only a real directory with something in it counts: a file or a link
            // named `.sor` is not a repository, an empty `.sor` is not either,
            // and `.sor-init-*` never matches this name.
            let Ok(metadata) = fs::symlink_metadata(&dir) else {
                continue;
            };
            if !metadata.is_dir()
                || fs::read_dir(&dir).is_ok_and(|mut entries| entries.next().is_none())
            {
                continue;
            }
            check_layout_owner(&dir, &metadata, check_owner)?;
            return Self::open_dir(root, &dir, mode, wait);
        }
        Err(CliError::NoRepository)
    }

    fn open_dir(root: &Path, dir: &Path, mode: LockMode, wait: Duration) -> Result<Self, CliError> {
        // Config first, so a repository that must not run is refused without
        // waiting for its lock.
        let config = read_config(&dir.join("config"))?;
        let lock = lock_file(&dir.join("lock"), mode, wait)?;
        Ok(Self {
            root: root.to_path_buf(),
            dir: dir.to_path_buf(),
            store: FsStore::new(dir, config.hash),
            config,
            mode,
            _lock: lock,
        })
    }

    /// The directory that holds `.sor`: the Working_Copy root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The `.sor` directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The parsed config.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The Object_Store, `.sor/objects`.
    pub fn store(&self) -> &FsStore {
        &self.store
    }

    /// Atomically replaces `.sor/config` under the repository's write lock.
    ///
    /// Renders `config` via [`Config::render`], verifies it round-trips through
    /// [`Config::parse`], writes to a sibling temporary file in `.sor`, flushes
    /// with `sync_all`, renames atomically over `.sor/config`, and calls
    /// [`flush_dir`] on `.sor`.
    pub fn write_config(&mut self, config: Config) -> Result<(), CliError> {
        if self.mode != LockMode::Write {
            return Err(pqvcs_kernel::KernelError::InvalidParams(
                "writing .sor/config requires LockMode::Write",
            )
            .into());
        }
        let rendered = config.render();
        let bytes = rendered.as_bytes();
        Config::parse(bytes)?;

        let (temp, mut file) = make_config_temp(&self.dir)?;
        if let Err(source) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(io_err(&temp, source));
        }
        drop(file);

        let target = self.dir.join("config");
        if let Err(source) = fs::rename(&temp, &target) {
            let _ = fs::remove_file(&temp);
            return Err(io_err(&target, source));
        }
        flush_dir(&self.dir)?;
        self.config = config;
        Ok(())
    }
}

/// Creates a unique sibling temporary file in `.sor` for atomic config writes.
fn make_config_temp(repo_dir: &Path) -> Result<(PathBuf, File), CliError> {
    for _ in 0..INIT_TRIES {
        let path = repo_dir.join(format!("config.tmp-{}", hex::encode(random16()?)));
        match File::create_new(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io_err(&path, e)),
        }
    }
    Err(io_err(
        repo_dir,
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free temporary config file name",
        ),
    ))
}

fn check_layout_owner(
    dir: &Path,
    metadata: &fs::Metadata,
    check_owner: impl Fn(&Path, &fs::Metadata) -> Result<(), CliError>,
) -> Result<(), CliError> {
    check_owner(dir, metadata)?;
    for name in ["config", "lock", "oplog"] {
        let path = dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => check_owner(&path, &m)?,
            Ok(_) => {
                return Err(io_err(
                    &path,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected a regular repository file",
                    ),
                ))
            }
            // Log readers and writers already distinguish a missing oplog; leave
            // that decision to them.
            Err(e) if name == "oplog" && e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&path, e)),
        }
    }
    Ok(())
}

/// Checks the ownership trust rule for the metadata a repository open relies on.
pub(crate) fn validate_repo_owner(dir: &Path) -> Result<(), CliError> {
    let metadata = fs::symlink_metadata(dir).map_err(|e| io_err(dir, e))?;
    if !metadata.is_dir() {
        return Err(io_err(
            dir,
            io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a repository directory",
            ),
        ));
    }
    #[cfg(unix)]
    let check_owner = |path: &Path, metadata: &fs::Metadata| {
        require_owner(path, metadata, rustix::process::geteuid().as_raw())
    };
    #[cfg(windows)]
    let user = crate::windows_owner::current_process_sid().map_err(|e| io_err(dir, e))?;
    #[cfg(windows)]
    let check_owner = |path: &Path, _: &fs::Metadata| require_owner(path, &user);
    #[cfg(not(any(unix, windows)))]
    let check_owner = |_: &Path, _: &fs::Metadata| Ok(());
    check_layout_owner(dir, &metadata, check_owner)
}

#[cfg(windows)]
fn for_each_init_metadata(
    temp: &Path,
    mut check: impl FnMut(&Path) -> Result<(), CliError>,
) -> Result<(), CliError> {
    check(temp)?;
    for name in ["config", "lock", "oplog", "objects", "signers", "runs"] {
        check(&temp.join(name))?;
    }
    Ok(())
}

#[cfg(windows)]
fn set_init_metadata_owner(temp: &Path) -> Result<(), CliError> {
    let user = crate::windows_owner::current_process_sid().map_err(|e| io_err(temp, e))?;
    for_each_init_metadata(temp, |path| set_owner(path, &user))
}

#[cfg(not(windows))]
fn set_init_metadata_owner(_temp: &Path) -> Result<(), CliError> {
    Ok(())
}

#[cfg(unix)]
fn require_owner(path: &Path, metadata: &fs::Metadata, uid: u32) -> Result<(), CliError> {
    use std::os::unix::fs::MetadataExt;

    if metadata.uid() != uid {
        return Err(io_err(
            path,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "repository metadata is not owned by the current user; use a repository you own",
            ),
        ));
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
fn builtin_administrators_sid() -> io::Result<crate::windows_owner::Sid> {
    crate::windows_owner::builtin_administrators_sid()
}

#[cfg(windows)]
fn current_token_is_admin_member() -> io::Result<bool> {
    crate::windows_owner::current_token_is_admin_member()
}

#[cfg(windows)]
fn read_owner(path: &Path) -> Result<Option<crate::windows_owner::Sid>, CliError> {
    use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;

    let handle = security_handle(path, READ_CONTROL).map_err(|e| io_err(path, e))?;
    crate::windows_owner::file_owner_sid(&handle).map_err(|e| io_err(path, e))
}

#[cfg(windows)]
fn owner_sid_is(path: &Path, user: &crate::windows_owner::Sid) -> Result<bool, CliError> {
    Ok(read_owner(path)?.is_some_and(|owner| owner == *user))
}

#[cfg(windows)]
fn owner_matches(path: &Path, user: &crate::windows_owner::Sid) -> Result<bool, CliError> {
    let Some(owner) = read_owner(path)? else {
        return Ok(false);
    };
    let administrators = builtin_administrators_sid().map_err(|e| io_err(path, e))?;
    owner_is_trusted(
        owner == *user,
        owner == administrators,
        current_token_is_admin_member,
    )
    .map_err(|e| io_err(path, e))
}

/// The Windows owner check follows Git's narrow rule: the security
/// descriptor's owner SID must be the current process token's user SID, or
/// BUILTIN\Administrators only when CheckTokenMembership says the current
/// process token is a member of that group. There are no broader exceptions.
#[cfg(windows)]
fn require_owner(path: &Path, user: &crate::windows_owner::Sid) -> Result<(), CliError> {
    if !owner_matches(path, user)? {
        return Err(io_err(
            path,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "repository metadata is not owned by the current user; use a repository you own",
            ),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn set_owner(path: &Path, user: &crate::windows_owner::Sid) -> Result<(), CliError> {
    use windows_sys::Win32::Storage::FileSystem::WRITE_OWNER;

    if owner_sid_is(path, user)? {
        return Ok(());
    }
    let handle = security_handle(path, WRITE_OWNER).map_err(|e| io_err(path, e))?;
    crate::windows_owner::set_file_owner_sid(&handle, user).map_err(|e| io_err(path, e))
}

/// Performs the OS directory `sync_all` without recording in `dir_flush_log`.
#[cfg(unix)]
pub(crate) fn flush_dir_raw(dir: &Path) -> Result<(), CliError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io_err(dir, e))
}

/// See the Unix version: Windows has no portable directory fsync.
#[cfg(not(unix))]
pub(crate) fn flush_dir_raw(dir: &Path) -> Result<(), CliError> {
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
    #[cfg(test)]
    dir_flush_log::record(dir);
    flush_dir_raw(dir)
}

/// Test-only record of directory barriers, thread-local because unit tests
/// run in parallel. Production builds do not carry the counter.
#[cfg(test)]
pub(crate) mod dir_flush_log {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static FLUSHED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn record(dir: &Path) {
        FLUSHED.with(|dirs| dirs.borrow_mut().push(dir.to_path_buf()));
    }

    pub(crate) fn take() -> Vec<PathBuf> {
        FLUSHED.with(|dirs| std::mem::take(&mut *dirs.borrow_mut()))
    }
}

/// Finds out whether names under `dir` are case-insensitive: creates
/// `case-probe-<random lowercase letters>` there, looks up its uppercase form,
/// and removes it (Requirement 6.4).
pub fn case_probe(dir: &Path) -> Result<bool, CliError> {
    let letters: String = random16()?
        .iter()
        .map(|b| char::from(b'a'.wrapping_add(b.wrapping_rem(26))))
        .collect();
    let name = format!("case-probe-{letters}");
    let path = dir.join(&name);
    File::create_new(&path).map_err(|e| io_err(&path, e))?;
    let upper = dir.join(name.to_uppercase());
    let found = match fs::symlink_metadata(&upper) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err(&upper, e)),
    };
    fs::remove_file(&path).map_err(|e| io_err(&path, e))?;
    found
}

/// Finds out how names under `dir` treat canonical equivalents. A composed
/// Latin NFC name looked up by its decomposed spelling detects whether any
/// normalization folding exists. If it does, U+F900 looked up as U+8C48
/// separates APFS-style full canonical equivalence from HFS+, whose TN1150
/// decomposition table excludes the CJK compatibility ideographs. Both probe
/// files are removed (Requirement 6.4).
pub fn normalization_probe(dir: &Path) -> Result<Normalization, CliError> {
    let letters: String = random16()?
        .iter()
        .map(|b| char::from(b'a'.wrapping_add(b.wrapping_rem(26))))
        .collect();
    let path = dir.join(format!("norm-probe-{letters}-\u{e9}"));
    File::create_new(&path).map_err(|e| io_err(&path, e))?;
    let decomposed = dir.join(format!("norm-probe-{letters}-e\u{301}"));
    let latin = match fs::symlink_metadata(&decomposed) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err(&decomposed, e)),
    };
    fs::remove_file(&path).map_err(|e| io_err(&path, e))?;
    if !latin? {
        return Ok(Normalization::None);
    }

    let path = dir.join(format!("norm-probe-{letters}-\u{f900}"));
    File::create_new(&path).map_err(|e| io_err(&path, e))?;
    let unified = dir.join(format!("norm-probe-{letters}-\u{8c48}"));
    let cjk = match fs::symlink_metadata(&unified) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err(&unified, e)),
    };
    fs::remove_file(&path).map_err(|e| io_err(&path, e))?;
    Ok(if cjk? {
        Normalization::Canonical
    } else {
        Normalization::Hfs
    })
}

/// Takes the name `.sor` just before the rename (Requirement 6.5, issue #31).
///
/// `rename` replaces an empty directory on Unix, and on Windows too (std's
/// rename uses POSIX semantics there; the Windows run showed it), so a
/// rival's empty `.sor` would be silently replaced. Creating `.sor` with
/// `create_dir` fails if anything is there; the rename then replaces only
/// this empty claim.
// shortcut: on NTFS (checked on Windows 11) std's rename uses POSIX semantics
// and replaces the empty claim. On a Windows volume without POSIX rename (FAT,
// exFAT), std falls back to a rename that can't replace a directory, so init
// there reports an I/O error and removes its claim; a retry without the claim
// could replace a rival's `.sor` on NTFS, so there is none. Upgrade if std
// gains a no-replace rename.
fn claim(target: &Path) -> Result<(), CliError> {
    match fs::create_dir(target) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            Err(CliError::RepositoryExists(target.to_path_buf()))
        }
        Err(e) => Err(io_err(target, e)),
    }
}

/// Removes the claim after a failed rename. `remove_dir` removes only an
/// empty directory, so nothing put in it since is lost.
fn unclaim(target: &Path) {
    let _ = fs::remove_dir(target);
}

/// Creates a new `.sor-init-<random>` directory in `root`, never reusing one.
fn make_init_dir(root: &Path) -> Result<PathBuf, CliError> {
    for _ in 0..INIT_TRIES {
        let path = root.join(format!("{INIT_PREFIX}{}", hex::encode(random16()?)));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io_err(&path, e)),
        }
    }
    Err(io_err(
        root,
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free temporary directory name",
        ),
    ))
}

/// Builds and flushes the empty layout inside `temp`.
fn build_layout(temp: &Path, hash: HashAlgorithm, profile: Profile) -> Result<(), CliError> {
    let config = Config {
        format: FORMAT,
        repository: random16()?,
        hash,
        profile,
        case_insensitive: case_probe(temp)?,
        normalization: normalization_probe(temp)?,
        max_new_file_size: DEFAULT_MAX_NEW_FILE_SIZE,
    };
    create_flushed(&temp.join("config"), config.render().as_bytes())?;
    // An empty file is an empty Operation_Log.
    create_flushed(&temp.join("oplog"), b"")?;
    create_flushed(&temp.join("lock"), b"")?;
    for name in ["objects", "signers", "runs"] {
        let path = temp.join(name);
        fs::create_dir(&path).map_err(|e| io_err(&path, e))?;
    }
    flush_dir(temp)
}

/// Creates `path` (it must not exist), writes `bytes` and flushes the file.
fn create_flushed(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut file = File::create_new(path).map_err(|e| io_err(path, e))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| io_err(path, e))
}

/// Reads and parses a config file, refusing one over [`MAX_CONFIG_LEN`].
fn read_config(path: &Path) -> Result<Config, CliError> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| {
            f.take(MAX_CONFIG_LEN.saturating_add(1))
                .read_to_end(&mut bytes)
        })
        .map_err(|e| io_err(path, e))?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_CONFIG_LEN) {
        return Err(bad("config", "too long"));
    }
    Config::parse(&bytes)
}

/// Opens `path` and takes the lock, retrying every 100 ms until `wait` is up.
fn lock_file(path: &Path, mode: LockMode, wait: Duration) -> Result<File, CliError> {
    let file = match mode {
        LockMode::Write => OpenOptions::new().read(true).write(true).open(path),
        LockMode::Read => File::open(path),
    }
    .map_err(|e| io_err(path, e))?;
    let started = Instant::now();
    loop {
        let tried = match mode {
            LockMode::Write => file.try_lock(),
            LockMode::Read => file.try_lock_shared(),
        };
        match tried {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => {
                if started.elapsed() >= wait {
                    return Err(CliError::Locked);
                }
                std::thread::sleep(LOCK_POLL.min(wait.saturating_sub(started.elapsed())));
            }
            Err(TryLockError::Error(e)) => return Err(io_err(path, e)),
        }
    }
}

/// The lock wait: [`LOCK_WAIT_ENV`]'s milliseconds if it is set to a number,
/// else 30 seconds.
fn lock_wait(var: Option<&str>) -> Duration {
    var.and_then(|v| v.parse().ok())
        .map_or(LOCK_WAIT, Duration::from_millis)
}

/// Whether anything, a dangling link included, is at `path`.
fn exists(path: &Path) -> Result<bool, CliError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err(path, e)),
    }
}

/// 16 bytes from the kernel's random generator (AWS-LC), via [`ChangeId`]
/// because this crate has no random source of its own.
fn random16() -> Result<[u8; 16], CliError> {
    Ok(ChangeId::random()?.0)
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// A temporary directory, removed on drop (no `tempfile` crate is pinned).
    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("pqvcs-cli-repo-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sample() -> Config {
        Config {
            format: 1,
            repository: [0xab; 16],
            hash: HashAlgorithm::Sha384,
            profile: Profile::Default,
            case_insensitive: false,
            normalization: Normalization::None,
            max_new_file_size: DEFAULT_MAX_NEW_FILE_SIZE,
        }
    }

    fn is_config_error(r: Result<Config, CliError>, key: &str, value: &str) -> bool {
        matches!(r, Err(CliError::Config { key: k, value: v }) if k == key && v == value)
    }

    #[test]
    fn config_text_is_exact_and_round_trips() {
        let text = sample().render();
        assert_eq!(
            text,
            format!(
                "format = 1\nrepository = {}\nhash = sha384\nprofile = default\n\
                 case_insensitive = false\nnormalization = none\n\
                 max_new_file_size = 1048576\n",
                "ab".repeat(16)
            )
        );
        assert_eq!(Config::parse(text.as_bytes()).unwrap(), sample());
        let strict = Config {
            hash: HashAlgorithm::Sha512,
            profile: Profile::Strict,
            case_insensitive: true,
            normalization: Normalization::Canonical,
            max_new_file_size: 0,
            ..sample()
        };
        assert_eq!(Config::parse(strict.render().as_bytes()).unwrap(), strict);
    }

    #[test]
    fn config_parsing_rejects_unknown_keys() {
        let text = format!("{}extra = 1\n", sample().render());
        assert!(is_config_error(
            Config::parse(text.as_bytes()),
            "extra",
            "1"
        ));
    }

    #[test]
    fn config_parsing_rejects_duplicate_keys() {
        let text = format!("{}profile = strict\n", sample().render());
        assert!(is_config_error(
            Config::parse(text.as_bytes()),
            "profile",
            "strict"
        ));
    }

    #[test]
    fn config_parsing_rejects_unknown_values() {
        let good = sample().render();
        for (key, from, to) in [
            ("format", "format = 1", "format = 2"),
            ("hash", "hash = sha384", "hash = sha3-256"),
            ("profile", "profile = default", "profile = Default"),
            (
                "case_insensitive",
                "case_insensitive = false",
                "case_insensitive = yes",
            ),
            (
                "normalization",
                "normalization = none",
                "normalization = yes",
            ),
            ("max_new_file_size", "= 1048576", "= -1"),
            ("max_new_file_size", "= 1048576", "= +5"),
            (
                "max_new_file_size",
                "= 1048576",
                "= 99999999999999999999999",
            ),
            ("repository", &"ab".repeat(16), &"AB".repeat(16)),
            ("repository", &"ab".repeat(16), &"ab".repeat(15)),
        ] {
            let text = good.replace(from, to);
            assert_ne!(text, good, "{key}: test setup");
            let r = Config::parse(text.as_bytes());
            assert!(
                matches!(&r, Err(CliError::Config { key: k, .. }) if k == key),
                "{key}: {r:?}"
            );
        }
    }

    #[test]
    fn config_parsing_rejects_missing_keys_and_bad_framing() {
        let good = sample().render();
        let without = good.replacen("hash = sha384\n", "", 1);
        assert!(is_config_error(
            Config::parse(without.as_bytes()),
            "hash",
            "missing"
        ));
        assert!(Config::parse(b"").is_err());
        assert!(Config::parse(good.trim_end().as_bytes()).is_err());
        assert!(Config::parse(good.replace('\n', "\r\n").as_bytes()).is_err());
        assert!(Config::parse(&[0xff, 0xfe, b'\n']).is_err());
        assert!(Config::parse(b"format=1\n").is_err());
    }

    #[test]
    fn read_config_accepts_the_size_cap_and_refuses_one_byte_more() {
        let dir = TestDir::new();
        let path = dir.0.join("config");
        let base = sample().render();
        let zeros = usize::try_from(MAX_CONFIG_LEN).unwrap() - base.len();
        let padded = base.replace(
            "max_new_file_size = 1048576\n",
            &format!("max_new_file_size = {}1048576\n", "0".repeat(zeros)),
        );
        assert_eq!(padded.len(), usize::try_from(MAX_CONFIG_LEN).unwrap());
        fs::write(&path, &padded).unwrap();
        assert_eq!(read_config(&path).unwrap(), sample());

        fs::write(
            &path,
            padded.replace("max_new_file_size = 0", "max_new_file_size = 00"),
        )
        .unwrap();
        let result = read_config(&path);
        assert!(
            matches!(result, Err(CliError::Config { ref key, ref value }) if key == "config" && value == "too long"),
            "{result:?}"
        );
    }

    #[test]
    fn config_errors_do_not_echo_long_or_control_text() {
        let text = format!("{}\x1b[31m{} = 1\n", sample().render(), "k".repeat(500));
        let Err(CliError::Config { key, .. }) = Config::parse(text.as_bytes()) else {
            panic!("expected a config error");
        };
        assert!(key.chars().count() <= 70 && !key.contains('\x1b'));
    }

    #[test]
    #[cfg(not(windows))]
    fn case_probe_reports_case_sensitive_on_linux() {
        let dir = TestDir::new();
        // macOS disks are usually case-insensitive; Linux ones are not.
        assert_eq!(case_probe(&dir.0).unwrap(), cfg!(target_os = "macos"));
        assert_eq!(
            fs::read_dir(&dir.0).unwrap().count(),
            0,
            "probe file removed"
        );
    }

    #[test]
    fn normalization_probe_matches_the_platform_and_cleans_up() {
        let dir = TestDir::new();
        let found = normalization_probe(&dir.0).unwrap();
        // ext4 and NTFS don't fold canonical equivalents. Both APFS and HFS+
        // do; only a macOS host can tell which of the two probe dialects applies.
        if cfg!(target_os = "macos") {
            assert!(found.insensitive(), "{found:?}");
        } else {
            assert_eq!(found, Normalization::None);
        }
        assert_eq!(
            fs::read_dir(&dir.0).unwrap().count(),
            0,
            "probe files removed"
        );
    }

    #[test]
    fn config_without_normalization_key_reads_as_sensitive() {
        let text = sample().render().replace("normalization = none\n", "");
        assert!(!text.contains("normalization"));
        assert_eq!(Config::parse(text.as_bytes()).unwrap(), sample());
        let both = format!("{}normalization = hfs\n", sample().render());
        assert!(is_config_error(
            Config::parse(both.as_bytes()),
            "normalization",
            "hfs"
        ));
    }

    #[test]
    #[cfg(windows)]
    fn case_probe_reports_case_insensitive_on_ntfs() {
        let dir = TestDir::new();
        assert!(case_probe(&dir.0).unwrap());
        assert_eq!(
            fs::read_dir(&dir.0).unwrap().count(),
            0,
            "probe file removed"
        );
    }

    #[test]
    fn init_builds_the_layout_and_open_finds_it_from_a_subdirectory() {
        let dir = TestDir::new();
        let repo = Repo::init(&dir.0, HashAlgorithm::Sha512, Profile::Strict).unwrap();
        assert_eq!(repo.dir(), dir.0.join(".sor"));
        assert_eq!(repo.config().hash, HashAlgorithm::Sha512);
        assert_eq!(repo.config().profile, Profile::Strict);
        assert_eq!(repo.config().max_new_file_size, 1_048_576);
        assert_ne!(repo.config().repository, [0; 16]);
        assert_eq!(repo.store().alg(), HashAlgorithm::Sha512);
        for d in ["objects", "signers", "runs"] {
            assert!(dir.0.join(".sor").join(d).is_dir(), "{d}");
        }
        assert_eq!(fs::metadata(dir.0.join(".sor/oplog")).unwrap().len(), 0);
        assert_eq!(
            fs::read_dir(&dir.0).unwrap().count(),
            1,
            "only .sor in the root"
        );
        let config = fs::read(dir.0.join(".sor/config")).unwrap();
        assert_eq!(Config::parse(&config).unwrap(), *repo.config());
        let want = repo.config().clone();
        drop(repo);

        let deep = dir.0.join("a/b/c");
        fs::create_dir_all(&deep).unwrap();
        let again = Repo::open(&deep, LockMode::Read).unwrap();
        assert_eq!(again.root(), dir.0);
        assert_eq!(*again.config(), want);
    }

    #[test]
    fn init_twice_reports_the_repository_exists_and_changes_nothing() {
        let dir = TestDir::new();
        drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
        let before = fs::read(dir.0.join(".sor/config")).unwrap();
        let r = Repo::init(&dir.0, HashAlgorithm::Sha512, Profile::Strict);
        assert!(matches!(r, Err(CliError::RepositoryExists(_))));
        assert_eq!(fs::read(dir.0.join(".sor/config")).unwrap(), before);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[test]
    fn a_sor_dir_created_before_the_rename_leaves_no_temporary_directory() {
        let dir = TestDir::new();
        let rival = dir.0.join(".sor");
        let r = Repo::init_with(&dir.0, HashAlgorithm::Sha384, Profile::Default, || {
            fs::create_dir(&rival).unwrap();
            fs::write(rival.join("theirs"), b"keep").unwrap();
        });
        assert!(matches!(r, Err(CliError::RepositoryExists(_))), "{r:?}");
        assert_eq!(fs::read(rival.join("theirs")).unwrap(), b"keep");
        let names: Vec<_> = fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(".sor")]);
    }

    #[test]
    fn an_empty_sor_dir_created_before_the_rename_is_not_replaced() {
        let dir = TestDir::new();
        let rival = dir.0.join(".sor");
        let r = Repo::init_with(&dir.0, HashAlgorithm::Sha384, Profile::Default, || {
            fs::create_dir(&rival).unwrap();
        });
        assert!(matches!(r, Err(CliError::RepositoryExists(_))), "{r:?}");
        assert!(rival.is_dir());
        assert_eq!(fs::read_dir(&rival).unwrap().count(), 0, "rival kept empty");
        let names: Vec<_> = fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(".sor")]);
    }

    #[test]
    fn init_in_a_missing_directory_is_an_io_error_and_creates_nothing() {
        let dir = TestDir::new();
        let gone = dir.0.join("missing");
        let r = Repo::init(&gone, HashAlgorithm::Sha384, Profile::Default);
        assert!(matches!(r, Err(CliError::Io { .. })));
        assert!(!gone.exists());
    }

    #[test]
    fn open_ignores_init_leftovers_and_a_sor_file() {
        let dir = TestDir::new();
        assert!(matches!(
            Repo::open(&dir.0, LockMode::Read),
            Err(CliError::NoRepository)
        ));
        fs::create_dir(dir.0.join(".sor-init-0123")).unwrap();
        fs::create_dir(dir.0.join(".sor-init-0123/config")).unwrap();
        assert!(matches!(
            Repo::open(&dir.0, LockMode::Read),
            Err(CliError::NoRepository)
        ));
        fs::write(dir.0.join(".sor"), b"not a directory").unwrap();
        assert!(matches!(
            Repo::open(&dir.0, LockMode::Read),
            Err(CliError::NoRepository)
        ));
    }

    #[test]
    fn an_empty_sor_dir_is_not_a_repository_and_init_names_rmdir() {
        let dir = TestDir::new();
        let sor = dir.0.join(".sor");
        fs::create_dir(&sor).unwrap();

        let open = Repo::open(&dir.0, LockMode::Read);
        let init = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default);
        let init_error = init.expect_err("init must refuse an empty .sor");
        let shown = init_error.to_string();
        let open_is_no_repository = matches!(&open, Err(CliError::NoRepository));
        let init_refuses = matches!(&init_error, CliError::RepositoryExists(_));
        assert_eq!(
            (
                open_is_no_repository,
                init_refuses,
                shown.contains("empty"),
                shown.contains("rmdir")
            ),
            (true, true, true, true),
            "open: {open:?}, init error: {shown}"
        );
        assert_eq!(fs::read_dir(&sor).unwrap().count(), 0, ".sor left empty");

        fs::write(sor.join("stray"), b"not empty").unwrap();
        assert!(matches!(
            Repo::open(&dir.0, LockMode::Read),
            Err(CliError::Io { .. })
        ));

        fs::write(sor.join("config"), sample().render()).unwrap();
        fs::write(sor.join("lock"), b"").unwrap();
        let inner = dir.0.join("inner");
        fs::create_dir(&inner).unwrap();
        fs::create_dir(inner.join(".sor")).unwrap();
        let repo = Repo::open(&inner, LockMode::Read).unwrap();
        assert_eq!(repo.root(), dir.0);
    }

    #[test]
    fn open_uses_the_nearest_repository() {
        let dir = TestDir::new();
        drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
        let inner = dir.0.join("inner");
        fs::create_dir(&inner).unwrap();
        drop(Repo::init(&inner, HashAlgorithm::Sha512, Profile::Default).unwrap());
        let repo = Repo::open(&inner.join(".."), LockMode::Read).unwrap();
        assert_eq!(repo.config().hash, HashAlgorithm::Sha384);
        drop(repo);
        let repo = Repo::open(&inner, LockMode::Read).unwrap();
        assert_eq!(repo.config().hash, HashAlgorithm::Sha512);
    }

    #[test]
    fn windows_owner_rule_accepts_exact_user_or_enabled_admin_only() {
        use std::cell::Cell;

        let calls = Cell::new(0);
        let member = |value| {
            let calls = &calls;
            move || {
                calls.set(calls.get() + 1);
                Ok(value)
            }
        };

        assert!(owner_is_trusted(true, false, member(false)).unwrap());
        assert_eq!(calls.get(), 0, "exact-user ownership needs no token query");
        assert!(owner_is_trusted(false, true, member(true)).unwrap());
        assert_eq!(calls.get(), 1);
        assert!(!owner_is_trusted(false, true, member(false)).unwrap());
        assert_eq!(calls.get(), 2);
        assert!(!owner_is_trusted(false, false, member(true)).unwrap());
        assert_eq!(calls.get(), 2, "other owners need no token query");

        let error = owner_is_trusted(false, true, || Err(io::Error::other("token query failed")))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
    }

    #[cfg(unix)]
    #[test]
    fn discovery_refuses_a_parent_repository_owned_by_another_user() {
        let dir = TestDir::new();
        drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
        let inner = dir.0.join("inner");
        fs::create_dir(&inner).unwrap();
        let uid = rustix::process::geteuid().as_raw().wrapping_add(1);
        let result = Repo::open_checked(&inner, LockMode::Write, Duration::ZERO, |path, meta| {
            require_owner(path, meta, uid)
        });
        assert!(matches!(
            result,
            Err(CliError::Io { path, source })
                if path == dir.0.join(".sor") && source.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    #[cfg(windows)]
    fn wrong_user_sid() -> crate::windows_owner::Sid {
        crate::windows_owner::parse_sid("S-1-1-0").unwrap()
    }

    #[cfg(windows)]
    #[test]
    fn discovery_refuses_a_parent_repository_owned_by_another_user() {
        let dir = TestDir::new();
        drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
        let inner = dir.0.join("inner");
        fs::create_dir(&inner).unwrap();
        let wrong_user = wrong_user_sid();
        let result = Repo::open_checked(&inner, LockMode::Write, Duration::ZERO, |path, _| {
            require_owner(path, &wrong_user)
        });
        assert!(matches!(
            result,
            Err(CliError::Io { path, source })
                if path == dir.0.join(".sor") && source.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    #[cfg(windows)]
    #[test]
    fn administrators_owned_metadata_is_accepted_only_for_admin_members() {
        let dir = TestDir::new();
        let sor = dir.0.join(".sor");
        fs::create_dir(&sor).unwrap();
        fs::write(sor.join("config"), sample().render()).unwrap();
        fs::write(sor.join("lock"), b"").unwrap();
        fs::write(sor.join("oplog"), b"").unwrap();

        let administrators = builtin_administrators_sid().unwrap();
        let paths = [
            sor.clone(),
            sor.join("config"),
            sor.join("lock"),
            sor.join("oplog"),
        ];
        for path in &paths {
            if let Err(error) = set_owner(path, &administrators) {
                println!(
                    "SKIP administrators ownership: cannot assign BUILTIN\\Administrators to {} without elevation: {error}",
                    path.display()
                );
                return;
            }
        }
        for path in &paths {
            assert!(
                owner_sid_is(path, &administrators).unwrap(),
                "{} is not Administrators-owned",
                path.display()
            );
        }

        let admin_member = current_token_is_admin_member().unwrap();
        let open = Repo::open(&dir.0, LockMode::Read);
        if admin_member {
            let repo = open.unwrap();
            assert_eq!(repo.root(), dir.0);
        } else {
            assert!(matches!(
                open,
                Err(CliError::Io { path, source })
                    if path == sor && source.kind() == io::ErrorKind::PermissionDenied
            ));
        }
    }

    #[cfg(windows)]
    #[test]
    fn init_assigns_the_current_user_as_metadata_owner() {
        let dir = TestDir::new();
        drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
        let user = crate::windows_owner::current_process_sid().unwrap();
        for path in [
            ".sor",
            ".sor/config",
            ".sor/lock",
            ".sor/oplog",
            ".sor/objects",
            ".sor/signers",
            ".sor/runs",
        ] {
            assert!(owner_sid_is(&dir.0.join(path), &user).unwrap(), "{path}");
        }
    }

    #[cfg(windows)]
    fn long_paths_enabled() -> Option<bool> {
        let output = std::process::Command::new("reg")
            .args([
                "query",
                r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem",
                "/v",
                "LongPathsEnabled",
            ])
            .output()
            .ok()?;
        if !output.status.success() {
            return Some(false);
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            if line.to_ascii_lowercase().contains("longpathsenabled") {
                return line
                    .split_whitespace()
                    .last()
                    .map(|value| value != "0x0" && value != "0");
            }
        }
        Some(false)
    }

    #[cfg(windows)]
    fn path_units(path: &Path) -> usize {
        use std::os::windows::ffi::OsStrExt;

        path.as_os_str().encode_wide().count()
    }

    #[cfg(windows)]
    #[test]
    fn open_reads_metadata_owner_on_a_path_over_the_win32_limit() {
        match long_paths_enabled() {
            Some(false) => {}
            Some(true) => {
                println!("SKIP long path: LongPathsEnabled is on in this machine's registry");
                return;
            }
            None => {
                println!("SKIP long path: could not read the LongPathsEnabled setting");
                return;
            }
        }

        let dir = TestDir::new();
        let base_units = path_units(&dir.0);
        if base_units >= 249 {
            println!("SKIP long path: the temporary directory is already too long");
            return;
        }
        let root = dir.0.join("a".repeat(250 - base_units - 1));
        assert_eq!(path_units(&root), 250);
        assert_eq!(path_units(&root.join(".sor")), 255);
        assert_eq!(path_units(&root.join(".sor/config")), 262);
        fs::create_dir(&root).unwrap();
        drop(Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap());
        let inner = root.join("inner");
        fs::create_dir(&inner).unwrap();

        let repo = Repo::open(&inner, LockMode::Read).unwrap();
        assert_eq!(repo.root(), root);
    }

    #[test]
    fn init_does_not_publish_when_staged_validation_fails() {
        let dir = TestDir::new();
        let result = Repo::init_with(&dir.0, HashAlgorithm::Sha384, Profile::Default, || {
            let staging = fs::read_dir(&dir.0)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| {
                    path.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with(".sor-init-")
                })
                .unwrap();
            fs::remove_file(staging.join("config")).unwrap();
        });
        assert!(matches!(
            result,
            Err(CliError::Io { path, source })
                if path.ends_with("config") && source.kind() == io::ErrorKind::NotFound
        ));
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    }

    #[test]
    fn open_refuses_an_unknown_config_value_without_waiting_for_the_lock() {
        let dir = TestDir::new();
        let held = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let config = dir.0.join(".sor/config");
        let text = fs::read_to_string(&config)
            .unwrap()
            .replace("sha384", "md5");
        fs::write(&config, text).unwrap();
        let started = Instant::now();
        let r = Repo::open_with(&dir.0, LockMode::Write, Duration::from_secs(20));
        assert!(
            matches!(r, Err(CliError::Config { ref value, .. }) if value == "md5"),
            "{r:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        drop(held);
    }

    #[test]
    fn a_second_writer_gives_up_with_locked_and_readers_share() {
        let dir = TestDir::new();
        let writer = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let wait = Duration::from_millis(250);
        let started = Instant::now();
        assert!(matches!(
            Repo::open_with(&dir.0, LockMode::Write, wait),
            Err(CliError::Locked)
        ));
        assert!(started.elapsed() >= wait);
        assert!(matches!(
            Repo::open_with(&dir.0, LockMode::Read, wait),
            Err(CliError::Locked)
        ));
        drop(writer);

        let r1 = Repo::open_with(&dir.0, LockMode::Read, wait).unwrap();
        let r2 = Repo::open_with(&dir.0, LockMode::Read, wait).unwrap();
        assert!(matches!(
            Repo::open_with(&dir.0, LockMode::Write, wait),
            Err(CliError::Locked)
        ));
        drop((r1, r2));
        assert!(Repo::open_with(&dir.0, LockMode::Write, wait).is_ok());
    }

    #[test]
    fn a_waiting_writer_gets_the_lock_when_the_holder_lets_go() {
        let dir = TestDir::new();
        let holder = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let root = dir.0.clone();
        let waiter = std::thread::spawn(move || {
            Repo::open_with(&root, LockMode::Write, Duration::from_secs(20)).map(|_| ())
        });
        std::thread::sleep(Duration::from_millis(300));
        drop(holder);
        waiter.join().unwrap().unwrap();
    }

    #[test]
    fn lock_wait_defaults_to_30_seconds_and_the_test_variable_shortens_it() {
        assert_eq!(lock_wait(None), Duration::from_secs(30));
        assert_eq!(lock_wait(Some("x")), Duration::from_secs(30));
        assert_eq!(lock_wait(Some("1500")), Duration::from_millis(1500));
    }

    #[test]
    fn flush_dir_accepts_a_directory() {
        let dir = TestDir::new();
        flush_dir(&dir.0).unwrap();
    }

    #[test]
    fn write_config_replaces_atomically_flushes_dir_and_leaves_no_temp_files() {
        let dir = TestDir::new();
        let mut repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let _ = dir_flush_log::take();

        let mut updated = repo.config().clone();
        updated.max_new_file_size = 0;
        repo.write_config(updated.clone()).unwrap();

        assert_eq!(repo.config(), &updated);
        let flushed = dir_flush_log::take();
        assert!(
            flushed.iter().any(|path| path == repo.dir()),
            "expected flush_dir on .sor, got {flushed:?}"
        );

        let raw = fs::read(repo.dir().join("config")).unwrap();
        let parsed = Config::parse(&raw).unwrap();
        assert_eq!(parsed, updated);

        let temps: Vec<_> = fs::read_dir(repo.dir())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("config.tmp-"))
            .collect();
        assert!(temps.is_empty(), "leftover temp files: {temps:?}");
    }

    #[test]
    fn write_config_refuses_read_lock() {
        let dir = TestDir::new();
        let writer = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        drop(writer);
        let mut reader = Repo::open(&dir.0, LockMode::Read).unwrap();
        let mut updated = reader.config().clone();
        updated.max_new_file_size = 42;
        assert!(reader.write_config(updated).is_err());
        assert_eq!(reader.config().max_new_file_size, DEFAULT_MAX_NEW_FILE_SIZE);
    }
}
