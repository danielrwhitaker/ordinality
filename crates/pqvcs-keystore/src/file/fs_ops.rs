//! Low-level private file, directory, temporary file, and sync operations for [`super::KeyStore`].

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::SecretText;
use zeroize::Zeroizing;

#[cfg(all(test, unix))]
use super::{dir_sync_faults, DirSyncFault};
use super::{io_error, unreadable, MAX_KEY_FILE_LEN};
use crate::error::KeyStoreError;

/// Opens a regular file without following symlinks and returns both the open
/// handle and its `fstat` metadata.
#[cfg(unix)]
pub(super) fn open_regular_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
    use rustix::fs::{open, Mode, OFlags};

    let file = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    require_regular_file(file, metadata)
}

#[cfg(windows)]
pub(super) fn open_regular_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    Ok((file, metadata))
}

#[cfg(not(any(unix, windows)))]
pub(super) fn open_regular_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    require_regular_file(file, metadata)
}

#[cfg(not(windows))]
pub(super) fn require_regular_file(
    file: File,
    metadata: fs::Metadata,
) -> io::Result<(File, fs::Metadata)> {
    if metadata.is_file() {
        Ok((file, metadata))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ))
    }
}

/// Opens a key directory without following symlinks on Unix, checks its
/// `fstat` permissions and ownership, and returns the open directory handle.
#[cfg(unix)]
pub(super) fn open_private_dir(dir: &Path) -> Result<File, KeyStoreError> {
    use rustix::fs::{open, Mode, OFlags};

    let dir_file = File::from(
        open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| io_error(dir, source.into()))?,
    );
    let meta = dir_file
        .metadata()
        .map_err(|source| io_error(dir, source))?;
    check_private(dir, &meta)?;
    Ok(dir_file)
}

/// Checks that `dir` is a real (non-symlink) directory private to the current
/// user on Unix.
#[cfg(unix)]
pub(super) fn check_private_dir(dir: &Path) -> Result<(), KeyStoreError> {
    open_private_dir(dir).map(|_| ())
}

#[cfg(windows)]
pub(super) fn check_private_dir(dir: &Path) -> Result<(), KeyStoreError> {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let meta = fs::symlink_metadata(dir).map_err(|source| io_error(dir, source))?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io_error(
            dir,
            io::Error::new(io::ErrorKind::InvalidData, "expected a directory"),
        ));
    }
    check_private(dir, &meta)
}

#[cfg(not(any(unix, windows)))]
pub(super) fn check_private_dir(dir: &Path) -> Result<(), KeyStoreError> {
    let meta = fs::symlink_metadata(dir).map_err(|source| io_error(dir, source))?;
    if !meta.is_dir() {
        return Err(io_error(
            dir,
            io::Error::new(io::ErrorKind::InvalidData, "expected a directory"),
        ));
    }
    check_private(dir, &meta)
}

/// Opens `dir` and `entry` without following symlinks, checks `fstat`
/// permissions and ownership on both descriptors, and reads the entry from the
/// opened file handle.
#[cfg(unix)]
pub(super) fn read_private_entry(
    dir: &Path,
    entry: &str,
    path: &Path,
) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    use rustix::fs::{openat, Mode, OFlags};

    let dir_file = open_private_dir(dir)?;
    let file = File::from(
        openat(
            &dir_file,
            entry,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| unreadable(entry, source.into()))?,
    );
    let metadata = file
        .metadata()
        .map_err(|source| unreadable(entry, source))?;
    let (mut file, meta) =
        require_regular_file(file, metadata).map_err(|source| unreadable(entry, source))?;
    check_private(path, &meta)?;
    read_key_from_file(&mut file).map_err(|source| unreadable(entry, source))
}

#[cfg(not(unix))]
pub(super) fn read_private_entry(
    dir: &Path,
    entry: &str,
    path: &Path,
) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    check_private_dir(dir)?;
    read_private_key_file(path).map_err(|err| match err {
        KeyStoreError::Io { source, .. } => unreadable(entry, source),
        other => other,
    })
}

pub(super) fn read_key_from_file(file: &mut File) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let cap = MAX_KEY_FILE_LEN.saturating_add(1);
    let mut buf = Zeroizing::new(vec![0u8; cap]);
    let mut filled = 0usize;
    while let Some(rest) = buf.get_mut(filled..).filter(|r| !r.is_empty()) {
        match file.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if filled > MAX_KEY_FILE_LEN {
        return Ok(None);
    }
    buf.truncate(filled);
    Ok(Some(buf))
}

/// Opens a key file without following symlinks, checks via `fstat` that it is
/// a regular file private to the current user on Unix, and reads up to
/// [`MAX_KEY_FILE_LEN`] bytes from that same descriptor into a cleared-on-drop
/// buffer. Returns `Ok(None)` if the file is longer than [`MAX_KEY_FILE_LEN`].
pub fn read_private_key_file(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    let (mut file, meta) = open_regular_nofollow(path).map_err(|source| io_error(path, source))?;
    check_private(path, &meta)?;
    read_key_from_file(&mut file).map_err(|source| io_error(path, source))
}

/// Reads a key file into a cleared-on-drop buffer of fixed size without
/// following symlinks. `None` if the file is longer than [`MAX_KEY_FILE_LEN`].
pub fn read_key_file(path: &Path) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let (mut file, _meta) = open_regular_nofollow(path)?;
    read_key_from_file(&mut file)
}

/// Writes the key text and a newline from the text's own buffer, then
/// flushes the file to disk.
pub fn write_key(file: &mut File, text: &SecretText) -> io::Result<()> {
    file.write_all(text.as_str().as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()
}

/// Opens a new file that must not exist, mode 0600 on Unix.
pub fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Creates `<dir>/<prefix>.tmp-<pid>-<nonce>` with `open`, which must refuse
/// an existing file (`create_new`). While the name is taken, for example by a
/// file left by an earlier process with the same PID, tries the next
/// [`nonce`], as `FsStore` in `pqvcs-kernel` does, up to 1,000 names in all.
/// Returns the last name tried with the result, so an error can name the file.
pub fn create_temp(
    dir: &Path,
    prefix: &OsStr,
    open: impl Fn(&Path) -> io::Result<File>,
) -> (PathBuf, io::Result<File>) {
    let mut attempts: u32 = 0;
    loop {
        let mut name = prefix.to_os_string();
        name.push(format!(".tmp-{}-{}", std::process::id(), nonce()));
        let path = dir.join(name);
        attempts = attempts.saturating_add(1);
        match open(&path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < MAX_TEMP_ATTEMPTS => {}
            result => return (path, result),
        }
    }
}

const MAX_TEMP_ATTEMPTS: u32 = 1_000;

/// Smallest [`nonce`]: every nonce has 19 or 20 decimal digits.
const NONCE_MIN: u128 = 1_000_000_000_000_000_000;
/// The span the process's start time is folded into: `NONCE_MIN + span +
/// u64::MAX` is below `10^20`, so no nonce has more than 20 digits.
const NONCE_START_SPAN: u128 = 8_000_000_000_000_000_000;

/// A value that makes temporary names unique together with the process ID:
/// no two calls in one process return the same value. It is a base fixed at
/// the first call plus a process-wide counter, added without wrapping, so
/// distinct counter values give distinct nonces. The base comes from the Unix
/// time in nanoseconds, so a later process that reuses a PID starts somewhere
/// else. Always 19 or 20 decimal digits.
pub fn nonce() -> u128 {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::LazyLock;
    static BASE: LazyLock<u128> = LazyLock::new(|| {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        NONCE_MIN.saturating_add(t.checked_rem(NONCE_START_SPAN).unwrap_or(0))
    });
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let base = *BASE;
    base.saturating_add(u128::from(COUNTER.fetch_add(1, Ordering::Relaxed)))
}

/// Flushes a directory entry to disk on Unix. Both opening the directory and
/// flushing it are part of the durability barrier, so both errors are
/// returned rather than discarded.
// shortcut: no directory fsync on Windows, as in M1's object store; a power
// cut right after creation could lose a key that has signed nothing yet.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        #[cfg(test)]
        let fault = dir_sync_faults::take(dir);
        #[cfg(test)]
        if fault == Some(DirSyncFault::Open) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected directory open failure",
            ));
        }
        let dir_file = File::open(dir)?;
        #[cfg(test)]
        if fault == Some(DirSyncFault::Flush) {
            return Err(io::Error::other("injected directory flush failure"));
        }
        dir_file.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// On Unix, refuses a key file or key directory that grants group or others
/// any access (as OpenSSH does), or whose owner differs from the process
/// effective UID (`geteuid()`). Does nothing elsewhere: on Windows the file
/// inherits the ACL of `%LOCALAPPDATA%`.
#[cfg(unix)]
pub fn check_private(path: &Path, meta: &fs::Metadata) -> Result<(), KeyStoreError> {
    check_private_unix(path, meta, rustix::process::geteuid().as_raw())
}

/// See the Unix version: on Windows the file inherits the ACL of
/// `%LOCALAPPDATA%`, so there is nothing to check.
#[cfg(not(unix))]
pub fn check_private(_path: &Path, _meta: &fs::Metadata) -> Result<(), KeyStoreError> {
    Ok(())
}

/// [`check_private`] with `expected_uid` passed in, so tests can verify
/// mismatched ownership without changing process credentials.
#[cfg(unix)]
pub(super) fn check_private_unix(
    path: &Path,
    meta: &fs::Metadata,
    expected_uid: u32,
) -> Result<(), KeyStoreError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(KeyStoreError::Permissions {
            path: path.to_path_buf(),
        });
    }
    if meta.uid() != expected_uid {
        return Err(KeyStoreError::WrongOwner {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}
