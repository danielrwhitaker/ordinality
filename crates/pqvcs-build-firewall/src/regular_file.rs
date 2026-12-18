//! Bounded, non-blocking regular-file reads without symlink traversal.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Maximum size in bytes for a `compare-builds` build record (4 MiB).
pub const MAX_BUILD_RECORD_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum size in bytes for workspace manifests, lockfiles, and policy files (16 MiB).
pub const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum size in bytes for a single Rust source file scanned by the firewall (4 MiB).
pub const MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum size in bytes for a `.crate` provenance archive (64 MiB).
pub const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;

/// Result of opening a path without following symlinks.
#[derive(Debug)]
pub enum OpenOutcome {
    /// Opened descriptor verified to be a regular file.
    File(File),
    /// The path is a symlink (or Windows reparse point).
    Symlink,
}

/// Opens `path` read-only without following symlinks or blocking on FIFOs.
///
/// Returns [`OpenOutcome::Symlink`] when the path is a symlink (or reparse
/// point on Windows), or an [`io::ErrorKind::InvalidInput`] error when the
/// opened descriptor is not a regular file (for example a FIFO, directory, or
/// device node).
#[cfg(unix)]
pub fn open_no_follow(path: &Path) -> io::Result<OpenOutcome> {
    use rustix::fs::{open, Mode, OFlags};
    use rustix::io::Errno;

    let fd = match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::LOOP) => return Ok(OpenOutcome::Symlink),
        Err(error) => return Err(io::Error::from(error)),
    };
    let file = File::from(fd);
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    Ok(OpenOutcome::File(file))
}

/// Opens `path` read-only without following symlinks or blocking on FIFOs.
///
/// Returns [`OpenOutcome::Symlink`] when the path is a symlink (or reparse
/// point on Windows), or an [`io::ErrorKind::InvalidInput`] error when the
/// opened descriptor is not a regular file.
#[cfg(windows)]
pub fn open_no_follow(path: &Path) -> io::Result<OpenOutcome> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Ok(OpenOutcome::Symlink);
    }
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    Ok(OpenOutcome::File(file))
}

/// Opens `path` as a regular file, rejecting symlinks and non-regular files.
pub fn open_regular_file(path: &Path) -> io::Result<File> {
    match open_no_follow(path)? {
        OpenOutcome::File(file) => Ok(file),
        OpenOutcome::Symlink => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "symlinks are not allowed; expected a regular file",
        )),
    }
}

/// Reads at most `max_bytes` bytes from an already-opened regular file.
///
/// Verifies descriptor metadata, rejects files larger than `max_bytes` with
/// [`io::ErrorKind::InvalidData`], and caps the read with [`Read::take`].
pub fn read_file_bounded(file: File, max_bytes: u64) -> io::Result<Vec<u8>> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    if metadata.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds maximum allowed size of {max_bytes} bytes"),
        ));
    }
    let limit = max_bytes.saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds maximum allowed size of {max_bytes} bytes"),
        ));
    }
    Ok(bytes)
}

/// Opens `path` as a regular file and reads at most `max_bytes` bytes.
pub fn read_bytes_bounded(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = open_regular_file(path)?;
    read_file_bounded(file, max_bytes)
}

/// Opens `path` as a regular file and reads at most `max_bytes` UTF-8 bytes.
pub fn read_to_string_bounded(path: &Path, max_bytes: u64) -> io::Result<String> {
    let bytes = read_bytes_bounded(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}
