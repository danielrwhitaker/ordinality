//! Non-cryptographic temporary filename helpers for repository-private paths.
//!
//! Uses `std::process::id()` and a process-wide `AtomicU64` counter paired with
//! `File::create_new` / `fs::create_dir` retry loops on `AlreadyExists`. This
//! avoids initializing AWS-LC CPU jitter entropy on paths that do not require
//! cryptographic unpredictability.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_RETRIES: u32 = 64;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Prefix for abandoned repository initialization staging directories at `<root>/.ord-init-*`.
pub const INIT_DIR_PREFIX: &str = ".ord-init-";
/// Prefix for atomic `.ord/wc-state` staging files.
pub(crate) const WC_STATE_TEMP_PREFIX: &str = "wc-state.tmp-";
/// Prefix for atomic `.ord/wc-state.journal` staging files.
pub(crate) const WC_STATE_JOURNAL_TEMP_PREFIX: &str = "wc-state.journal.tmp-";
/// Prefix for atomic `.ord/config` staging files.
pub(crate) const CONFIG_TEMP_PREFIX: &str = "config.tmp-";
/// Prefix for atomic `.ord/checkout-pending` staging files.
pub const CHECKOUT_PENDING_TEMP_PREFIX: &str = "checkout-pending.tmp-";
/// Prefix for atomic `.ord/preferences` (and user preferences) staging files.
pub(crate) const PREFERENCES_TEMP_PREFIX: &str = "preferences.tmp-";
/// Prefix for atomic `.ord/hosted-enrollment` staging files.
pub(crate) const HOSTED_ENROLLMENT_TEMP_PREFIX: &str = "hosted-enrollment.tmp-";
/// Prefix for atomic `.ord/opindex.cache` staging files.
pub(crate) const OPINDEX_CACHE_TEMP_PREFIX: &str = "opindex.cache.tmp-";
/// Prefix for atomic `.ord/git/export-pending` staging files.
pub const GIT_EXPORT_PENDING_TEMP_PREFIX: &str = "export-pending.tmp-";
/// Prefix for atomic `.ord/git/mapping-cache` staging files.
pub const GIT_MAPPING_CACHE_TEMP_PREFIX: &str = "mapping-cache.tmp-";
/// Prefix for atomic `.ord/runs/<run_id>/metadata` staging files.
pub const RUN_METADATA_TEMP_PREFIX: &str = "metadata.tmp-";
/// Prefix for atomic `.ord/oplog` compaction staging files.
pub const OPLOG_COMPACT_TEMP_PREFIX: &str = "oplog.compact.tmp-";
/// Prefix for atomic `.ord/oplog-archive/<hash>.oplog.lz4` staging files.
pub const OPLOG_ARCHIVE_TEMP_PREFIX: &str = "archive.tmp-";

/// Directory scope inside `.ord/` where a registered temporary-file pattern lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepoTempScope {
    /// Directly inside `.ord/`.
    RepoRoot,
    /// Directly inside `.ord/<subdir>/`.
    Subdir(&'static str),
    /// Directly inside each immediate child directory of `.ord/<parent>/`
    /// (for example `.ord/runs/<run_id>/`).
    ChildDirsOf(&'static str),
}

/// A registered repository-private temporary-file pattern swept by `ord gc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepoTempPattern {
    /// Where inside `.ord/` matching files may appear.
    pub scope: RepoTempScope,
    /// Filename prefix identifying orphaned temporary files.
    pub prefix: &'static str,
}

/// Single registry of repository-private temporary-file patterns inside `.ord/`
/// (outside `.ord/objects/`, which is managed by `FsStore`).
pub const REPO_TEMP_PATTERNS: &[RepoTempPattern] = &[
    RepoTempPattern {
        scope: RepoTempScope::RepoRoot,
        prefix: WC_STATE_TEMP_PREFIX,
    },
    RepoTempPattern {
        scope: RepoTempScope::RepoRoot,
        prefix: WC_STATE_JOURNAL_TEMP_PREFIX,
    },
    RepoTempPattern {
        scope: RepoTempScope::RepoRoot,
        prefix: CONFIG_TEMP_PREFIX,
    },
    RepoTempPattern {
        scope: RepoTempScope::RepoRoot,
        prefix: CHECKOUT_PENDING_TEMP_PREFIX,
    },
    RepoTempPattern {
        scope: RepoTempScope::RepoRoot,
        prefix: PREFERENCES_TEMP_PREFIX,
    },
    RepoTempPattern {
        scope: RepoTempScope::RepoRoot,
        prefix: HOSTED_ENROLLMENT_TEMP_PREFIX,
    },
    RepoTempPattern {
        scope: RepoTempScope::RepoRoot,
        prefix: OPINDEX_CACHE_TEMP_PREFIX,
    },
    RepoTempPattern {
        scope: RepoTempScope::Subdir("git"),
        prefix: GIT_EXPORT_PENDING_TEMP_PREFIX,
    },
    RepoTempPattern {
        scope: RepoTempScope::Subdir("git"),
        prefix: GIT_MAPPING_CACHE_TEMP_PREFIX,
    },
    RepoTempPattern {
        scope: RepoTempScope::ChildDirsOf("runs"),
        prefix: RUN_METADATA_TEMP_PREFIX,
    },
    RepoTempPattern {
        scope: RepoTempScope::RepoRoot,
        prefix: OPLOG_COMPACT_TEMP_PREFIX,
    },
    RepoTempPattern {
        scope: RepoTempScope::Subdir("oplog-archive"),
        prefix: OPLOG_ARCHIVE_TEMP_PREFIX,
    },
];

/// Returns a process-unique monotonic suffix (`<pid>-<counter>`).
fn next_suffix() -> String {
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}-{seq}", std::process::id())
}

/// Returns a process-unique lowercase ASCII letter suffix for filesystem probes
/// that require alphabetic characters (such as case-sensitivity checks).
fn next_alpha_suffix() -> String {
    let pid = u64::from(std::process::id());
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut out = String::with_capacity(24);
    push_letters(&mut out, pid, 8);
    push_letters(&mut out, seq, 16);
    out
}

fn push_letters(out: &mut String, mut value: u64, nibbles: usize) {
    for _ in 0..nibbles {
        let nibble = u8::try_from(value & 0x0f).unwrap_or(0);
        out.push(char::from(b'a'.wrapping_add(nibble)));
        value >>= 4;
    }
}

/// Creates a new temporary file in `dir` via `File::create_new`, retrying on
/// `ErrorKind::AlreadyExists` with fresh monotonic suffixes.
pub fn create_temp_file(
    dir: &Path,
    make_name: impl Fn(&str) -> String,
) -> Result<(PathBuf, File), (PathBuf, io::Error)> {
    create_temp_file_with(dir, next_suffix, make_name).map(|(path, file, _)| (path, file))
}

/// Creates a new temporary file in `dir` named `<prefix><suffix>` via
/// `File::create_new`, retrying on `ErrorKind::AlreadyExists`.
pub fn create_prefixed_temp_file(
    dir: &Path,
    prefix: &str,
) -> Result<(PathBuf, File), (PathBuf, io::Error)> {
    create_temp_file(dir, |suffix| format!("{prefix}{suffix}"))
}

/// Creates a new temporary file in `dir` via `File::create_new` using lowercase
/// ASCII letter suffixes, returning `(path, file, suffix)`.
pub(crate) fn create_temp_file_alpha(
    dir: &Path,
    make_name: impl Fn(&str) -> String,
) -> Result<(PathBuf, File, String), (PathBuf, io::Error)> {
    create_temp_file_with(dir, next_alpha_suffix, make_name)
}

fn create_temp_file_with(
    dir: &Path,
    mut next: impl FnMut() -> String,
    make_name: impl Fn(&str) -> String,
) -> Result<(PathBuf, File, String), (PathBuf, io::Error)> {
    for _ in 0..MAX_RETRIES {
        let suffix = next();
        let path = dir.join(make_name(&suffix));
        match File::create_new(&path) {
            Ok(file) => return Ok((path, file, suffix)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err((path, err)),
        }
    }
    Err((
        dir.to_path_buf(),
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create a unique temporary file",
        ),
    ))
}

/// Creates a new temporary directory in `dir` via `fs::create_dir`, retrying on
/// `ErrorKind::AlreadyExists` with fresh monotonic suffixes.
fn create_temp_dir(
    dir: &Path,
    make_name: impl Fn(&str) -> String,
) -> Result<PathBuf, (PathBuf, io::Error)> {
    create_temp_dir_with(dir, next_suffix, make_name)
}

/// Creates a new temporary directory in `dir` named `<prefix><suffix>` via
/// `fs::create_dir`, retrying on `ErrorKind::AlreadyExists`.
pub fn create_prefixed_temp_dir(dir: &Path, prefix: &str) -> Result<PathBuf, (PathBuf, io::Error)> {
    create_temp_dir(dir, |suffix| format!("{prefix}{suffix}"))
}

fn create_temp_dir_with(
    dir: &Path,
    mut next: impl FnMut() -> String,
    make_name: impl Fn(&str) -> String,
) -> Result<PathBuf, (PathBuf, io::Error)> {
    for _ in 0..MAX_RETRIES {
        let suffix = next();
        let path = dir.join(make_name(&suffix));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err((path, err)),
        }
    }
    Err((
        dir.to_path_buf(),
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create a unique temporary directory",
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::test_support::TestDir;

    #[test]
    fn alpha_suffix_is_lowercase_ascii_and_unique() {
        let a = next_alpha_suffix();
        let b = next_alpha_suffix();
        assert_ne!(a, b);
        assert!(!a.is_empty());
        assert!(a.bytes().all(|byte| byte.is_ascii_lowercase()));
        assert!(b.bytes().all(|byte| byte.is_ascii_lowercase()));
    }

    #[test]
    fn create_temp_file_retries_on_already_exists() {
        let dir = TestDir::new();
        let colliding = dir.0.join("item.tmp-dup");
        fs::write(&colliding, b"existing").unwrap();

        let mut suffixes = ["dup", "dup", "fresh"].into_iter();
        let (path, file, suffix) = create_temp_file_with(
            &dir.0,
            || suffixes.next().unwrap().to_owned(),
            |s| format!("item.tmp-{s}"),
        )
        .unwrap();
        drop(file);
        assert_eq!(suffix, "fresh");
        assert_eq!(path, dir.0.join("item.tmp-fresh"));
        assert!(path.is_file());
        assert_eq!(fs::read(&colliding).unwrap(), b"existing");
    }

    #[test]
    fn create_temp_dir_retries_on_already_exists() {
        let dir = TestDir::new();
        let colliding = dir.0.join(".ord-init-dup");
        fs::create_dir(&colliding).unwrap();

        let mut suffixes = ["dup", "fresh"].into_iter();
        let path = create_temp_dir_with(
            &dir.0,
            || suffixes.next().unwrap().to_owned(),
            |s| format!(".ord-init-{s}"),
        )
        .unwrap();
        assert_eq!(path, dir.0.join(".ord-init-fresh"));
        assert!(path.is_dir());
    }

    #[test]
    fn prefixed_helpers_and_registry_cover_all_repo_temp_patterns() {
        let dir = TestDir::new();
        let (file_path, file) =
            create_prefixed_temp_file(&dir.0, CHECKOUT_PENDING_TEMP_PREFIX).unwrap();
        drop(file);
        assert!(file_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(CHECKOUT_PENDING_TEMP_PREFIX)));
        assert!(file_path.is_file());

        let init_dir = create_prefixed_temp_dir(&dir.0, INIT_DIR_PREFIX).unwrap();
        assert!(init_dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(INIT_DIR_PREFIX)));
        assert!(init_dir.is_dir());

        let expected = [
            (RepoTempScope::RepoRoot, WC_STATE_TEMP_PREFIX),
            (RepoTempScope::RepoRoot, WC_STATE_JOURNAL_TEMP_PREFIX),
            (RepoTempScope::RepoRoot, CONFIG_TEMP_PREFIX),
            (RepoTempScope::RepoRoot, CHECKOUT_PENDING_TEMP_PREFIX),
            (RepoTempScope::RepoRoot, PREFERENCES_TEMP_PREFIX),
            (RepoTempScope::RepoRoot, HOSTED_ENROLLMENT_TEMP_PREFIX),
            (RepoTempScope::RepoRoot, OPINDEX_CACHE_TEMP_PREFIX),
            (RepoTempScope::Subdir("git"), GIT_EXPORT_PENDING_TEMP_PREFIX),
            (RepoTempScope::Subdir("git"), GIT_MAPPING_CACHE_TEMP_PREFIX),
            (RepoTempScope::ChildDirsOf("runs"), RUN_METADATA_TEMP_PREFIX),
        ];
        for (scope, prefix) in expected {
            assert!(
                REPO_TEMP_PATTERNS
                    .iter()
                    .any(|p| p.scope == scope && p.prefix == prefix),
                "missing pattern ({scope:?}, {prefix})"
            );
        }
    }
}
