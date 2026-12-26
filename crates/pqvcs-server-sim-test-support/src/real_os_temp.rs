//! Tmpfs-aware temporary directory helper for real-OS `RealFs` tests.
//!
//! On Linux containers `/tmp` is frequently backed by overlayfs where each
//! `sync_all()` call stalls for several milliseconds, whereas `/dev/shm` is
//! tmpfs. This module prefers `/dev/shm` on Linux with automatic fallback to
//! `std::env::temp_dir()` while preserving explicit overrides and opt-outs.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Explicit base directory override for real-OS test roots.
pub const OVERRIDE_ENV_VAR: &str = "ORD_REAL_OS_TEST_DIR";

/// Opt-out flag that bypasses Linux `/dev/shm` preference and delegates to `std::env::temp_dir()`.
pub const NO_TMPFS_ENV_VAR: &str = "ORD_REAL_OS_TEST_NO_TMPFS";

/// Preferred tmpfs root on Linux hosts when no override or opt-out is set.
pub const LINUX_TMPFS_DIR: &str = "/dev/shm";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Deterministic base-directory selection plan for real-OS test roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseDirPlan {
    /// Allocate directly under a single base directory without fallback.
    Single(PathBuf),
    /// Prefer `preferred` (such as `/dev/shm` on Linux) and fall back to
    /// `fallback` (`std::env::temp_dir()`) if directory creation fails.
    PreferWithFallback {
        preferred: PathBuf,
        fallback: PathBuf,
    },
}

/// Returns `true` when `NO_TMPFS_ENV_VAR` is set to a truthy opt-out value.
fn is_opt_out_enabled(value: Option<&OsStr>) -> bool {
    let Some(raw) = value else {
        return false;
    };
    if raw.is_empty() {
        return false;
    }
    match raw.to_str() {
        Some(text) => {
            let trimmed = text.trim();
            !trimmed.is_empty()
                && !trimmed.eq_ignore_ascii_case("0")
                && !trimmed.eq_ignore_ascii_case("false")
                && !trimmed.eq_ignore_ascii_case("no")
                && !trimmed.eq_ignore_ascii_case("off")
        }
        None => true,
    }
}

/// Resolves the base directory plan in deterministic order:
/// 1. Explicit `ORD_REAL_OS_TEST_DIR` override (if set and non-empty).
/// 2. Explicit `TMPDIR` (if set and non-empty) or `ORD_REAL_OS_TEST_NO_TMPFS` opt-out,
///    delegating to `fallback_temp_dir` (`std::env::temp_dir()`).
/// 3. Preferred Linux tmpfs directory (`linux_tmpfs`, i.e. `/dev/shm` on Linux) with
///    automatic fallback to `fallback_temp_dir`.
/// 4. `fallback_temp_dir` directly on non-Linux targets or when `preferred == fallback`.
pub fn resolve_base_dir_plan(
    override_dir: Option<&OsStr>,
    tmpdir: Option<&OsStr>,
    no_tmpfs: Option<&OsStr>,
    linux_tmpfs: Option<&Path>,
    fallback_temp_dir: PathBuf,
) -> BaseDirPlan {
    if let Some(dir) = override_dir.filter(|value| !value.is_empty()) {
        return BaseDirPlan::Single(PathBuf::from(dir));
    }
    if tmpdir.is_some_and(|value| !value.is_empty()) || is_opt_out_enabled(no_tmpfs) {
        return BaseDirPlan::Single(fallback_temp_dir);
    }
    if let Some(preferred) = linux_tmpfs
        && preferred != fallback_temp_dir.as_path()
    {
        return BaseDirPlan::PreferWithFallback {
            preferred: preferred.to_path_buf(),
            fallback: fallback_temp_dir,
        };
    }
    BaseDirPlan::Single(fallback_temp_dir)
}

/// Resolves the base directory plan from the current process environment and target OS.
pub fn current_base_dir_plan() -> BaseDirPlan {
    let override_dir = env::var_os(OVERRIDE_ENV_VAR);
    let tmpdir = env::var_os("TMPDIR");
    let no_tmpfs = env::var_os(NO_TMPFS_ENV_VAR);
    #[cfg(target_os = "linux")]
    let linux_tmpfs = Some(Path::new(LINUX_TMPFS_DIR));
    #[cfg(not(target_os = "linux"))]
    let linux_tmpfs: Option<&Path> = None;

    resolve_base_dir_plan(
        override_dir.as_deref(),
        tmpdir.as_deref(),
        no_tmpfs.as_deref(),
        linux_tmpfs,
        env::temp_dir(),
    )
}

fn try_create_unique_dir(base: &Path, prefix: &str, label: &str) -> io::Result<PathBuf> {
    for _ in 0..100 {
        let count = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("{prefix}-{label}-{}-{count}", std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "unable to allocate unique temporary directory",
    ))
}

/// Isolated temporary directory for real-OS filesystem tests that removes itself on `Drop`.
#[derive(Debug)]
pub struct RealOsTestDir {
    path: PathBuf,
}

impl RealOsTestDir {
    /// Creates a unique temporary directory named `{prefix}-{label}-{pid}-{counter}`
    /// using [`current_base_dir_plan`].
    pub fn new(prefix: &str, label: &str) -> Self {
        let plan = current_base_dir_plan();
        Self::create_in_plan(&plan, prefix, label)
            .unwrap_or_else(|error| panic!("create temporary directory: {error}"))
    }

    /// Creates a unique temporary directory according to an explicit [`BaseDirPlan`].
    pub fn create_in_plan(plan: &BaseDirPlan, prefix: &str, label: &str) -> io::Result<Self> {
        let path = match plan {
            BaseDirPlan::Single(base) => try_create_unique_dir(base, prefix, label)?,
            BaseDirPlan::PreferWithFallback {
                preferred,
                fallback,
            } => match try_create_unique_dir(preferred, prefix, label) {
                Ok(path) => path,
                Err(_) => try_create_unique_dir(fallback, prefix, label)?,
            },
        };
        Ok(Self { path })
    }

    /// Returns the path of the allocated temporary directory.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for RealOsTestDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for RealOsTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_prefers_explicit_override_over_tmpdir_opt_out_and_tmpfs() {
        let plan = resolve_base_dir_plan(
            Some(OsStr::new("/custom/override")),
            Some(OsStr::new("/custom/tmpdir")),
            Some(OsStr::new("1")),
            Some(Path::new(LINUX_TMPFS_DIR)),
            PathBuf::from("/tmp"),
        );
        assert_eq!(plan, BaseDirPlan::Single(PathBuf::from("/custom/override")));
    }

    #[test]
    fn resolver_respects_tmpdir_and_no_tmpfs_opt_out() {
        let with_tmpdir = resolve_base_dir_plan(
            None,
            Some(OsStr::new("/tmp/custom")),
            None,
            Some(Path::new(LINUX_TMPFS_DIR)),
            PathBuf::from("/tmp/custom"),
        );
        assert_eq!(
            with_tmpdir,
            BaseDirPlan::Single(PathBuf::from("/tmp/custom"))
        );

        let with_opt_out = resolve_base_dir_plan(
            None,
            None,
            Some(OsStr::new("1")),
            Some(Path::new(LINUX_TMPFS_DIR)),
            PathBuf::from("/tmp"),
        );
        assert_eq!(with_opt_out, BaseDirPlan::Single(PathBuf::from("/tmp")));

        let with_false_opt_out = resolve_base_dir_plan(
            None,
            None,
            Some(OsStr::new("0")),
            Some(Path::new(LINUX_TMPFS_DIR)),
            PathBuf::from("/tmp"),
        );
        assert_eq!(
            with_false_opt_out,
            BaseDirPlan::PreferWithFallback {
                preferred: PathBuf::from(LINUX_TMPFS_DIR),
                fallback: PathBuf::from("/tmp"),
            }
        );
    }

    #[test]
    fn resolver_uses_tmpfs_with_fallback_on_linux_and_single_fallback_otherwise() {
        let linux_plan = resolve_base_dir_plan(
            Some(OsStr::new("")),
            Some(OsStr::new("")),
            None,
            Some(Path::new(LINUX_TMPFS_DIR)),
            PathBuf::from("/tmp"),
        );
        assert_eq!(
            linux_plan,
            BaseDirPlan::PreferWithFallback {
                preferred: PathBuf::from(LINUX_TMPFS_DIR),
                fallback: PathBuf::from("/tmp"),
            }
        );

        let non_linux_plan =
            resolve_base_dir_plan(None, None, None, None, PathBuf::from("/var/tmp"));
        assert_eq!(
            non_linux_plan,
            BaseDirPlan::Single(PathBuf::from("/var/tmp"))
        );
    }

    #[test]
    fn create_in_plan_falls_back_when_preferred_dir_is_unavailable_and_cleans_up_on_drop() {
        let fallback_root = RealOsTestDir::create_in_plan(
            &BaseDirPlan::Single(env::temp_dir()),
            "pqvcs-real-os-temp-test",
            "fallback-root",
        )
        .expect("create fallback root");

        let missing_preferred = fallback_root.path().join("does-not-exist");
        let plan_missing = BaseDirPlan::PreferWithFallback {
            preferred: missing_preferred,
            fallback: fallback_root.path().to_path_buf(),
        };
        let allocated_path = {
            let dir = RealOsTestDir::create_in_plan(&plan_missing, "pqvcs-unit", "missing")
                .expect("fallback on missing preferred dir");
            assert_eq!(dir.path().parent(), Some(fallback_root.path()));
            assert!(dir.path().is_dir());
            dir.path().to_path_buf()
        };
        assert!(!allocated_path.exists(), "Drop must remove allocated dir");

        let file_instead_of_dir = fallback_root.path().join("not-a-dir");
        fs::write(&file_instead_of_dir, b"occupied").expect("create blocking file");
        let plan_not_dir = BaseDirPlan::PreferWithFallback {
            preferred: file_instead_of_dir,
            fallback: fallback_root.path().to_path_buf(),
        };
        let dir = RealOsTestDir::create_in_plan(&plan_not_dir, "pqvcs-unit", "not-dir")
            .expect("fallback when preferred path is not a directory");
        assert_eq!(dir.path().parent(), Some(fallback_root.path()));
        assert!(dir.path().is_dir());
    }
}
