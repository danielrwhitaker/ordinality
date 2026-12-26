//! Portable atomic-rename retry and crash-safe file publishing helpers.
//!
//! On Windows, antivirus scanners and search indexers can briefly hold a file
//! handle during atomic replacement, returning `ERROR_ACCESS_DENIED` (5) or
//! `ERROR_SHARING_VIOLATION` (32). This module classifies those transient busy
//! errors, retries `std::fs::rename` with bounded exponential backoff, and
//! provides [`atomic_publish_file`] to stage, sync, atomically replace, clean
//! up on error, and flush the parent directory.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Backoff delays in milliseconds between retry attempts when a rename or
/// removal fails with a transient Windows file lock.
pub const BUSY_BACKOFF_MS: [u64; 5] = [50, 100, 200, 400, 800];

const MAX_TEMP_ATTEMPTS: u32 = 64;

/// Returns `true` when `err` indicates a transient Windows file lock or
/// sharing violation (`PermissionDenied`, `ERROR_ACCESS_DENIED` (5), or
/// `ERROR_SHARING_VIOLATION` (32)).
///
/// On non-Windows platforms, `PermissionDenied` (`EACCES` / `EPERM`) reflects
/// filesystem permissions rather than a transient antivirus/indexer lock and
/// returns `false` so callers fail fast.
pub fn is_busy_error(err: &io::Error) -> bool {
    is_busy_error_parts(err.kind(), err.raw_os_error(), cfg!(windows))
}

#[doc(hidden)]
pub fn is_busy_error_parts(
    kind: io::ErrorKind,
    raw_os_error: Option<i32>,
    is_windows: bool,
) -> bool {
    is_windows && (kind == io::ErrorKind::PermissionDenied || matches!(raw_os_error, Some(5 | 32)))
}

/// Renames `from` to `to`, retrying transient Windows busy errors with
/// [`BUSY_BACKOFF_MS`] backoff.
#[allow(clippy::disallowed_methods)]
pub fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    rename_with_retry_using(from, to, |src, dst| fs::rename(src, dst), wait_for_retry)
}

/// Renames `from` to `to` using custom `rename_op` and `wait` callbacks,
/// retrying transient busy errors with [`BUSY_BACKOFF_MS`] backoff.
pub fn rename_with_retry_using<F, W>(
    from: &Path,
    to: &Path,
    rename_op: F,
    wait: W,
) -> io::Result<()>
where
    F: FnMut(&Path, &Path) -> io::Result<()>,
    W: FnMut(u64),
{
    rename_with_retry_for_platform(from, to, cfg!(windows), rename_op, wait)
}

/// Renames `from` to `to` using custom `rename_op` and `wait` callbacks,
/// classifying busy errors using `is_windows` instead of `cfg!(windows)`.
pub fn rename_with_retry_for_platform<F, W>(
    from: &Path,
    to: &Path,
    is_windows: bool,
    mut rename_op: F,
    mut wait: W,
) -> io::Result<()>
where
    F: FnMut(&Path, &Path) -> io::Result<()>,
    W: FnMut(u64),
{
    let mut waits = BUSY_BACKOFF_MS.iter();
    loop {
        match rename_op(from, to) {
            Ok(()) => return Ok(()),
            Err(err) if is_busy_error_parts(err.kind(), err.raw_os_error(), is_windows) => {
                if let Some(&ms) = waits.next() {
                    wait(ms);
                    continue;
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Makes a new directory entry in `dir` durable on Unix.
///
/// Windows has no portable directory `fsync`, so this is a no-op there.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Options controlling [`atomic_publish_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtomicPublishOptions<'a> {
    /// Prefix for the temporary staging file name.
    ///
    /// When `None`, defaults to `.<target_file_name>.tmp` (or `.atomic.tmp` if
    /// the target has no UTF-8 file name).
    pub temp_prefix: Option<&'a str>,
    /// Directory in which to create the temporary staging file.
    ///
    /// When `None`, uses the target file's parent directory (or `.`).
    pub temp_dir: Option<&'a Path>,
    /// When `true`, creates the temporary file with `0o600` permissions on
    /// Unix.
    pub private_mode: bool,
    /// When `true`, flushes the target's parent directory after rename on
    /// Unix.
    pub sync_parent_dir: bool,
}

impl Default for AtomicPublishOptions<'_> {
    fn default() -> Self {
        Self {
            temp_prefix: None,
            temp_dir: None,
            private_mode: false,
            sync_parent_dir: true,
        }
    }
}

impl<'a> AtomicPublishOptions<'a> {
    /// Sets the prefix for the temporary staging file name.
    pub const fn with_temp_prefix(mut self, prefix: &'a str) -> Self {
        self.temp_prefix = Some(prefix);
        self
    }

    /// Sets the directory in which the temporary staging file is created.
    pub const fn with_temp_dir(mut self, dir: &'a Path) -> Self {
        self.temp_dir = Some(dir);
        self
    }

    /// Enables or disables Unix `0o600` private permissions on the temporary
    /// file.
    pub const fn with_private_mode(mut self, private_mode: bool) -> Self {
        self.private_mode = private_mode;
        self
    }

    /// Enables or disables flushing the target's parent directory after
    /// rename.
    pub const fn with_sync_parent_dir(mut self, sync_parent_dir: bool) -> Self {
        self.sync_parent_dir = sync_parent_dir;
        self
    }
}

/// Stage of [`atomic_publish_file`] that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicPublishStep {
    /// Creating the unique temporary staging file.
    CreateTemp,
    /// Writing bytes to or syncing the temporary staging file.
    WriteTemp,
    /// Renaming the temporary file onto the target path.
    Rename,
    /// Flushing the target's parent directory.
    SyncDir,
}

/// Structured I/O error returned by [`atomic_publish_file`].
#[derive(Debug)]
pub struct AtomicPublishError {
    /// The publish step that failed.
    pub step: AtomicPublishStep,
    /// The path associated with the failing I/O operation.
    pub path: PathBuf,
    /// The underlying OS I/O error.
    pub source: io::Error,
}

impl AtomicPublishError {
    /// Consumes the error and returns the underlying [`io::Error`].
    pub fn into_io_error(self) -> io::Error {
        self.source
    }
}

impl fmt::Display for AtomicPublishError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.source)
    }
}

impl std::error::Error for AtomicPublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

impl From<AtomicPublishError> for io::Error {
    fn from(err: AtomicPublishError) -> Self {
        err.source
    }
}

/// Atomically publishes `bytes` to `target`.
///
/// Creates a unique temporary sibling file (or in [`AtomicPublishOptions::temp_dir`]),
/// writes all `bytes`, calls `sync_all`, drops the file handle, renames the
/// temporary file onto `target` via [`rename_with_retry`], cleans up the
/// temporary file on any write/sync/rename error, and flushes the target's
/// parent directory when [`AtomicPublishOptions::sync_parent_dir`] is `true`.
pub fn atomic_publish_file(
    target: &Path,
    bytes: &[u8],
    options: AtomicPublishOptions<'_>,
) -> Result<(), AtomicPublishError> {
    atomic_publish_file_with(
        target,
        bytes,
        options,
        |file, data| {
            file.write_all(data)?;
            file.sync_all()
        },
        rename_with_retry,
        sync_dir,
    )
}

#[doc(hidden)]
pub fn atomic_publish_file_with<W, R, S>(
    target: &Path,
    bytes: &[u8],
    options: AtomicPublishOptions<'_>,
    mut write_and_sync: W,
    mut rename_op: R,
    mut sync_dir_op: S,
) -> Result<(), AtomicPublishError>
where
    W: FnMut(&mut File, &[u8]) -> io::Result<()>,
    R: FnMut(&Path, &Path) -> io::Result<()>,
    S: FnMut(&Path) -> io::Result<()>,
{
    let parent = parent_dir(target);
    let staging_dir = options.temp_dir.unwrap_or(parent);
    let (temp_path, mut temp_file) = create_staging_temp(
        staging_dir,
        target,
        options.temp_prefix,
        options.private_mode,
    )?;

    let write_res = write_and_sync(&mut temp_file, bytes);
    drop(temp_file);
    if let Err(source) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(AtomicPublishError {
            step: AtomicPublishStep::WriteTemp,
            path: temp_path,
            source,
        });
    }

    if let Err(source) = rename_op(&temp_path, target) {
        let _ = fs::remove_file(&temp_path);
        return Err(AtomicPublishError {
            step: AtomicPublishStep::Rename,
            path: target.to_path_buf(),
            source,
        });
    }

    if options.sync_parent_dir
        && let Err(source) = sync_dir_op(parent)
    {
        return Err(AtomicPublishError {
            step: AtomicPublishStep::SyncDir,
            path: parent.to_path_buf(),
            source,
        });
    }

    Ok(())
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

fn create_staging_temp(
    staging_dir: &Path,
    target: &Path,
    temp_prefix: Option<&str>,
    private_mode: bool,
) -> Result<(PathBuf, File), AtomicPublishError> {
    let default_prefix;
    let prefix = match temp_prefix {
        Some(prefix) => prefix,
        None => {
            let name = target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("atomic");
            default_prefix = format!(".{name}.tmp");
            &default_prefix
        }
    };

    let pid = std::process::id();
    let mut attempts: u32 = 0;
    loop {
        let mut random_bytes = [0u8; 16];
        aws_lc_rs::rand::fill(&mut random_bytes).map_err(|_| AtomicPublishError {
            step: AtomicPublishStep::CreateTemp,
            path: staging_dir.to_path_buf(),
            source: io::Error::other("random temp suffix unavailable"),
        })?;
        let candidate = staging_dir.join(format!("{prefix}-{pid}-{}", hex::encode(random_bytes)));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if private_mode {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private_mode;

        attempts = attempts.saturating_add(1);
        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err)
                if err.kind() == io::ErrorKind::AlreadyExists && attempts < MAX_TEMP_ATTEMPTS => {}
            Err(source) => {
                return Err(AtomicPublishError {
                    step: AtomicPublishStep::CreateTemp,
                    path: candidate,
                    source,
                });
            }
        }
    }
}

#[cfg(not(debug_assertions))]
fn wait_for_retry(ms: u64) {
    std::thread::sleep(std::time::Duration::from_millis(ms));
}

#[cfg(debug_assertions)]
fn wait_for_retry(_ms: u64) {}
