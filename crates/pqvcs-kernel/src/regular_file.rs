//! Safe regular-file open and bounded-read helpers that refuse non-regular files and cap memory use.

use std::fs::File;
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

/// Opens an existing regular file for reading while following symlinks, without
/// blocking on non-regular files such as FIFOs.
///
/// On Unix this uses `O_RDONLY | O_NONBLOCK | O_CLOEXEC` and verifies
/// `metadata.is_file()` on the opened descriptor. On Windows this opens the
/// target and verifies `metadata.is_file()`.
pub fn open_read_only_following_symlinks(path: &Path) -> io::Result<File> {
    open_following_symlinks(path)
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
/// Built on [`open_read_only_following_symlinks`] plus `metadata.len()` and
/// `Read::take(max_bytes + 1)` checks.
pub fn read_bounded_following_symlinks(path: &Path, max_bytes: u64) -> io::Result<BoundedFile> {
    read_bounded_inner(path, max_bytes, true)
}

fn read_bounded_inner(
    path: &Path,
    max_bytes: u64,
    follow_symlinks: bool,
) -> io::Result<BoundedFile> {
    let opened = if follow_symlinks {
        open_read_only_following_symlinks(path)
    } else {
        open_read_only(path)
    };
    let file = match opened {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BoundedFile::NotFound),
        Err(err) if is_not_regular_error(&err, follow_symlinks) => {
            return Ok(BoundedFile::NotRegular);
        }
        Err(err) => return Err(err),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Ok(BoundedFile::NotRegular);
    }
    if metadata.len() > max_bytes {
        return Ok(BoundedFile::TooLarge);
    }
    let mut data = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut data)?;
    if u64::try_from(data.len()).is_ok_and(|len| len <= max_bytes) {
        Ok(BoundedFile::Bytes(data))
    } else {
        Ok(BoundedFile::TooLarge)
    }
}

fn is_not_regular_error(err: &io::Error, follow_symlinks: bool) -> bool {
    if err.kind() == io::ErrorKind::InvalidData {
        return true;
    }
    #[cfg(unix)]
    {
        if !follow_symlinks && err.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
            return true;
        }
        if err.raw_os_error() == Some(rustix::io::Errno::ISDIR.raw_os_error()) {
            return true;
        }
    }
    #[cfg(not(unix))]
    let _ = follow_symlinks;
    false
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

#[cfg(unix)]
fn open_following_symlinks(path: &Path) -> io::Result<File> {
    use rustix::fs::{open, Mode, OFlags};

    let file = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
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

#[cfg(windows)]
fn open_following_symlinks(path: &Path) -> io::Result<File> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    require_regular(file, metadata.is_file())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn open(path: &Path, writable: bool) -> io::Result<File> {
    use std::fs::OpenOptions;

    let file = OpenOptions::new()
        .read(true)
        .write(writable)
        .create(writable)
        .truncate(false)
        .open(path)?;
    let metadata = file.metadata()?;
    require_regular(file, metadata.is_file())
}

#[cfg(not(any(unix, windows)))]
fn open_following_symlinks(path: &Path) -> io::Result<File> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    require_regular(file, metadata.is_file())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "pqvcs-regular-file-test-{}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn read_bounded_handles_regular_missing_oversized_and_dir() {
        let dir = TempDir::new();
        let file = dir.path().join("data");
        fs::write(&file, b"hello").unwrap();

        assert_eq!(
            read_bounded(&file, 5).unwrap(),
            BoundedFile::Bytes(b"hello".to_vec())
        );
        assert_eq!(read_bounded(&file, 4).unwrap(), BoundedFile::TooLarge);
        assert_eq!(
            read_bounded(&dir.path().join("missing"), 16).unwrap(),
            BoundedFile::NotFound
        );
        assert_eq!(
            read_bounded(dir.path(), 16).unwrap(),
            BoundedFile::NotRegular
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_rejects_fifo_and_symlinks_without_blocking() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new();
        let regular = dir.path().join("regular");
        fs::write(&regular, b"ok").unwrap();
        let link_to_regular = dir.path().join("link-regular");
        symlink(&regular, &link_to_regular).unwrap();

        let fifo = dir.path().join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        let link_to_fifo = dir.path().join("link-fifo");
        symlink(&fifo, &link_to_fifo).unwrap();
        let link_to_dev = dir.path().join("link-dev");
        symlink("/dev/null", &link_to_dev).unwrap();

        assert_eq!(read_bounded(&fifo, 16).unwrap(), BoundedFile::NotRegular);
        assert_eq!(
            read_bounded(&link_to_regular, 16).unwrap(),
            BoundedFile::NotRegular
        );
        assert_eq!(
            read_bounded(&link_to_fifo, 16).unwrap(),
            BoundedFile::NotRegular
        );
        assert_eq!(
            read_bounded(&link_to_dev, 16).unwrap(),
            BoundedFile::NotRegular
        );

        assert_eq!(
            read_bounded_following_symlinks(&link_to_regular, 16).unwrap(),
            BoundedFile::Bytes(b"ok".to_vec())
        );
        assert_eq!(
            read_bounded_following_symlinks(&fifo, 16).unwrap(),
            BoundedFile::NotRegular
        );
        assert_eq!(
            read_bounded_following_symlinks(&link_to_fifo, 16).unwrap(),
            BoundedFile::NotRegular
        );
        assert_eq!(
            read_bounded_following_symlinks(&link_to_dev, 16).unwrap(),
            BoundedFile::NotRegular
        );
    }
}
