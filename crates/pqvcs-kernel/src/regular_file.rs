//! Safe regular-file open and bounded-read helpers that avoid blocking on
//! Unix FIFOs, optionally refuse symlinks/reparse points/non-regular files,
//! and cap memory use.

use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::path::Path;

/// Outcome of reading a regular file up to a maximum byte limit.
#[derive(Debug, PartialEq, Eq)]
pub enum BoundedFile {
    /// Regular file contents within the configured byte limit.
    Bytes(Vec<u8>),
    /// The path does not exist.
    NotFound,
    /// The path is a symlink (when symlinks are disallowed), reparse point, or
    /// non-regular file such as a FIFO, device, socket, or directory.
    NotRegular,
    /// The regular file exceeds the configured byte limit.
    TooLarge,
}

/// Opens `path` read-only without blocking on Unix FIFOs, following symlinks.
///
/// Callers must check `file.metadata()?.is_file()` on the returned descriptor
/// before reading if non-regular files must be rejected.
#[cfg(unix)]
pub fn open_read_only_nonblock(path: &Path) -> io::Result<File> {
    use rustix::fs::{open, Mode, OFlags};

    Ok(File::from(open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?))
}

/// Opens `path` read-only without blocking on Unix FIFOs, following symlinks.
///
/// Callers must check `file.metadata()?.is_file()` on the returned handle
/// before reading if non-regular files must be rejected.
#[cfg(not(unix))]
pub fn open_read_only_nonblock(path: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new().read(true).open(path)
}

/// Opens an existing regular file for reading without following symlinks or
/// blocking on non-regular files such as FIFOs.
///
/// On Unix this uses `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and
/// verifies `metadata.is_file()` on the opened descriptor. On Windows this
/// opens with `FILE_FLAG_OPEN_REPARSE_POINT` and rejects reparse points and
/// non-regular files.
pub fn open_read_only(path: &Path) -> io::Result<File> {
    open(path, false)
}

/// Reads an existing regular file up to `max_bytes` without following symlinks
/// or blocking on non-regular files such as FIFOs.
///
/// Built on [`open_read_only`] plus `metadata.len()` and `Read::take(max_bytes + 1)`
/// checks so oversized or concurrently growing files cannot allocate past the cap.
pub fn read_bounded(path: &Path, max_bytes: u64) -> io::Result<BoundedFile> {
    read_bounded_inner(path, max_bytes, false)
}

/// Reads an existing regular file up to `max_bytes` while following symlinks,
/// without blocking on non-regular files such as FIFOs or devices.
///
/// Opens the target non-blockingly and verifies `metadata.is_file()`, then
/// applies `metadata.len()` and `Read::take(max_bytes + 1)` checks so
/// oversized or concurrently growing files cannot allocate past the cap.
pub fn read_bounded_following_symlinks(path: &Path, max_bytes: u64) -> io::Result<BoundedFile> {
    read_bounded_inner(path, max_bytes, true)
}

/// Reads an already-opened [`File`] up to `max_bytes`, preallocating capacity
/// from `size_hint` (plus one byte for the EOF probe) capped at
/// `max_bytes.saturating_add(1)` via `try_reserve_exact`.
///
/// When `size_hint` is `None`, queries `file.metadata()` on a best-effort basis
/// to size the initial buffer. Returns `Ok(Some(bytes))` when the file fits
/// within `max_bytes`, or `Ok(None)` when either the size hint or the bytes
/// read exceed `max_bytes`.
pub fn read_bounded_from_file(
    file: File,
    size_hint: Option<u64>,
    max_bytes: u64,
) -> io::Result<Option<Vec<u8>>> {
    let hint = size_hint.or_else(|| file.metadata().ok().map(|meta| meta.len()));
    read_bounded_from_reader(file, hint, max_bytes)
}

#[doc(hidden)]
pub fn read_bounded_from_reader<R: Read>(
    reader: R,
    size_hint: Option<u64>,
    max_bytes: u64,
) -> io::Result<Option<Vec<u8>>> {
    let mut data = Vec::new();
    if let Some(len) = size_hint {
        if len > max_bytes {
            return Ok(None);
        }
        let reserve_len = len.saturating_add(1).min(max_bytes.saturating_add(1));
        let cap = usize::try_from(reserve_len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                "file length exceeds addressable memory",
            )
        })?;
        data.try_reserve_exact(cap)
            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    }
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut data)?;
    if u64::try_from(data.len()).is_ok_and(|len| len <= max_bytes) {
        Ok(Some(data))
    } else {
        Ok(None)
    }
}

fn read_bounded_inner(
    path: &Path,
    max_bytes: u64,
    follow_symlinks: bool,
) -> io::Result<BoundedFile> {
    let opened = if follow_symlinks {
        open_following_symlinks_with_metadata(path)
    } else {
        open_with_metadata(path, false)
    };
    let (file, metadata) = match opened {
        Ok(pair) => pair,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BoundedFile::NotFound),
        Err(err) if is_not_regular_error(path, &err, follow_symlinks) => {
            return Ok(BoundedFile::NotRegular);
        }
        Err(err) => return Err(err),
    };
    match read_bounded_from_file(file, Some(metadata.len()), max_bytes)? {
        Some(data) => Ok(BoundedFile::Bytes(data)),
        None => Ok(BoundedFile::TooLarge),
    }
}

fn is_not_regular_error(path: &Path, err: &io::Error, follow_symlinks: bool) -> bool {
    if err.kind() == io::ErrorKind::InvalidData {
        return true;
    }
    #[cfg(unix)]
    {
        let _ = path;
        if !follow_symlinks && err.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
            return true;
        }
        if err.raw_os_error() == Some(rustix::io::Errno::ISDIR.raw_os_error()) {
            return true;
        }
    }
    #[cfg(windows)]
    {
        let _ = follow_symlinks;
        if err.kind() == io::ErrorKind::PermissionDenied
            && std::fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_file())
        {
            return true;
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (path, follow_symlinks);
    false
}

pub(crate) fn open(path: &Path, writable: bool) -> io::Result<File> {
    open_with_metadata(path, writable).map(|(file, _)| file)
}

#[cfg(unix)]
#[doc(hidden)]
pub fn open_with_metadata(path: &Path, writable: bool) -> io::Result<(File, Metadata)> {
    use rustix::fs::{open, Mode, OFlags};

    let access = if writable {
        OFlags::RDWR | OFlags::CREATE
    } else {
        OFlags::RDONLY
    };
    let file = File::from(open(
        path,
        access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH,
    )?);
    let metadata = file.metadata()?;
    let is_regular = metadata.is_file();
    require_regular(file, metadata, is_regular)
}

#[cfg(unix)]
fn open_following_symlinks_with_metadata(path: &Path) -> io::Result<(File, Metadata)> {
    use rustix::fs::{open, Mode, OFlags};

    let file = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    let is_regular = metadata.is_file();
    require_regular(file, metadata, is_regular)
}

#[cfg(windows)]
#[doc(hidden)]
pub fn open_with_metadata(path: &Path, writable: bool) -> io::Result<(File, Metadata)> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const READ_CONTROL: u32 = 0x0002_0000;
    const FILE_GENERIC_READ: u32 = 0x0012_0089;
    const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let access_mode = if writable {
        READ_CONTROL | FILE_GENERIC_READ | FILE_GENERIC_WRITE
    } else {
        READ_CONTROL | FILE_GENERIC_READ
    };
    let file = OpenOptions::new()
        .access_mode(access_mode)
        .create(writable)
        .truncate(false)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    let is_regular =
        metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0;
    require_regular(file, metadata, is_regular)
}

#[cfg(windows)]
fn open_following_symlinks_with_metadata(path: &Path) -> io::Result<(File, Metadata)> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    let is_regular = metadata.is_file();
    require_regular(file, metadata, is_regular)
}

#[cfg(not(any(unix, windows)))]
#[doc(hidden)]
pub fn open_with_metadata(path: &Path, writable: bool) -> io::Result<(File, Metadata)> {
    use std::fs::OpenOptions;

    let file = OpenOptions::new()
        .read(true)
        .write(writable)
        .create(writable)
        .truncate(false)
        .open(path)?;
    let metadata = file.metadata()?;
    let is_regular = metadata.is_file();
    require_regular(file, metadata, is_regular)
}

#[cfg(not(any(unix, windows)))]
fn open_following_symlinks_with_metadata(path: &Path) -> io::Result<(File, Metadata)> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    let is_regular = metadata.is_file();
    require_regular(file, metadata, is_regular)
}

fn require_regular(file: File, metadata: Metadata, regular: bool) -> io::Result<(File, Metadata)> {
    if regular {
        Ok((file, metadata))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ))
    }
}
