//! Low-level private key file and key directory I/O helpers for [`super::KeyStore`].

#[cfg(windows)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use zeroize::Zeroizing;

use super::{check_private, io_error, unreadable, MAX_KEY_FILE_LEN};
use crate::error::KeyStoreError;

/// Opens a regular file without following symlinks and returns both the open
/// handle and its `fstat` metadata.
#[cfg(unix)]
fn open_regular_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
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
fn open_regular_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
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
fn open_regular_nofollow(path: &Path) -> io::Result<(File, fs::Metadata)> {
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

/// Checks `fstat` permissions and ownership on an already-open directory handle.
#[cfg(unix)]
fn check_private_dir_handle(dir: &Path, dir_file: &File) -> Result<(), KeyStoreError> {
    let meta = dir_file
        .metadata()
        .map_err(|source| io_error(dir, source))?;
    check_private(dir, &meta)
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
    check_private_dir_handle(dir, &dir_file)?;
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

#[cfg(unix)]
type OpenedPrivateEntry = (File, Option<Zeroizing<Vec<u8>>>);

#[cfg(unix)]
fn read_entry_from_open_file(
    entry: &str,
    path: &Path,
    file: File,
) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    let metadata = file
        .metadata()
        .map_err(|source| unreadable(entry, source))?;
    let (mut file, meta) =
        require_regular_file(file, metadata).map_err(|source| unreadable(entry, source))?;
    check_private(path, &meta)?;
    read_key_from_file(&mut file).map_err(|source| unreadable(entry, source))
}

/// Opens `dir` and `entry` without following symlinks and without a separate
/// pre-open `stat` check. Returns `Ok(None)` when either `dir` or `entry` does
/// not exist, even if `dir` has loose permissions, by opening `entry` with
/// `openat` before checking directory privacy. On success, returns both the
/// verified directory handle and the entry bytes so callers can reuse the
/// directory handle for durability confirmation.
#[cfg(unix)]
pub(super) fn read_optional_private_entry_with_dir(
    dir: &Path,
    entry: &str,
    path: &Path,
) -> Result<Option<OpenedPrivateEntry>, KeyStoreError> {
    use rustix::fs::{open, openat, Mode, OFlags};

    let dir_file = match open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(err) => {
            let source: io::Error = err.into();
            if source.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(io_error(dir, source));
        }
    };
    let file = match openat(
        &dir_file,
        entry,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(err) => {
            let source: io::Error = err.into();
            if source.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            check_private_dir_handle(dir, &dir_file)?;
            return Err(unreadable(entry, source));
        }
    };
    check_private_dir_handle(dir, &dir_file)?;
    let bytes = read_entry_from_open_file(entry, path, file)?;
    Ok(Some((dir_file, bytes)))
}

/// Opens `dir` and `entry` without following symlinks, checks `fstat`
/// permissions and ownership on both descriptors, and returns both the open
/// directory handle and the entry bytes.
#[cfg(unix)]
pub(super) fn read_private_entry_with_dir(
    dir: &Path,
    entry: &str,
    path: &Path,
) -> Result<OpenedPrivateEntry, KeyStoreError> {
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
    let bytes = read_entry_from_open_file(entry, path, file)?;
    Ok((dir_file, bytes))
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

fn read_key_from_file(file: &mut File) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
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
