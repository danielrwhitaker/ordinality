use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_server_sim_test_support::real_os_temp::{
    resolve_base_dir_plan, BaseDirPlan, RealOsTestDir, LINUX_TMPFS_DIR,
};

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

    let non_linux_plan = resolve_base_dir_plan(None, None, None, None, PathBuf::from("/var/tmp"));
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
