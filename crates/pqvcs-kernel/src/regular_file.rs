//! Safe regular-file open helpers that avoid blocking on Unix FIFOs and
//! optionally refuse symlinks, reparse points, and non-regular files.

use std::fs::File;
use std::io;
use std::path::Path;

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

#[cfg(unix)]
pub(crate) fn open(path: &Path, writable: bool) -> io::Result<File> {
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
    require_regular(file, metadata.is_file())
}

#[cfg(windows)]
pub(crate) fn open(path: &Path, writable: bool) -> io::Result<File> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = OpenOptions::new()
        .read(true)
        .write(writable)
        .create(writable)
        .truncate(false)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    require_regular(
        file,
        metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
    )
}

fn require_regular(file: File, regular: bool) -> io::Result<File> {
    if regular {
        Ok(file)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ))
    }
}
