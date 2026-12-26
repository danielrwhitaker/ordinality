use std::fs;
use std::io::{self, Write};
use std::path::Path;

use pqvcs_kernel::atomic_rename::{
    atomic_publish_file, atomic_publish_file_with, is_busy_error, is_busy_error_parts,
    rename_with_retry, rename_with_retry_for_platform, rename_with_retry_using, sync_dir,
    AtomicPublishOptions, AtomicPublishStep, BUSY_BACKOFF_MS,
};
use pqvcs_kernel_test_support::unit_test_dir::TestDir;

fn remaining_entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn busy_error_classification_is_windows_only_for_permission_denied_and_locks() {
    // On Windows, PermissionDenied, ERROR_ACCESS_DENIED (5), and
    // ERROR_SHARING_VIOLATION (32) are transient busy errors.
    assert!(is_busy_error_parts(
        io::ErrorKind::PermissionDenied,
        None,
        true
    ));
    assert!(is_busy_error_parts(io::ErrorKind::Other, Some(5), true));
    assert!(is_busy_error_parts(io::ErrorKind::Other, Some(32), true));
    assert!(!is_busy_error_parts(io::ErrorKind::Other, Some(2), true));
    assert!(!is_busy_error_parts(io::ErrorKind::NotFound, None, true));

    // On non-Windows platforms, PermissionDenied (EACCES/EPERM) and raw
    // codes 5 (EIO) / 32 (EPIPE) are permanent errors, not transient locks.
    assert!(!is_busy_error_parts(
        io::ErrorKind::PermissionDenied,
        None,
        false
    ));
    assert!(!is_busy_error_parts(
        io::ErrorKind::PermissionDenied,
        Some(13),
        false
    ));
    assert!(!is_busy_error_parts(io::ErrorKind::Other, Some(5), false));
    assert!(!is_busy_error_parts(
        io::ErrorKind::BrokenPipe,
        Some(32),
        false
    ));

    // Verify live OS error classification for the current host platform.
    let perm = io::Error::from(io::ErrorKind::PermissionDenied);
    let err5 = io::Error::from_raw_os_error(5);
    let err32 = io::Error::from_raw_os_error(32);
    let err2 = io::Error::from_raw_os_error(2);
    if cfg!(windows) {
        assert!(is_busy_error(&perm));
        assert!(is_busy_error(&err5));
        assert!(is_busy_error(&err32));
    } else {
        assert!(!is_busy_error(&perm));
        assert!(!is_busy_error(&err5));
        assert!(!is_busy_error(&err32));
    }
    assert!(!is_busy_error(&err2));
    assert!(!is_busy_error(&io::Error::from(io::ErrorKind::NotFound)));
    assert!(!is_busy_error(&io::Error::from(
        io::ErrorKind::AlreadyExists
    )));
}

#[test]
fn rename_with_retry_succeeds_after_transient_windows_busy_errors() {
    let mut attempts = 0usize;
    let mut waits = Vec::new();
    let res = rename_with_retry_for_platform(
        Path::new("src"),
        Path::new("dst"),
        true,
        |_, _| {
            attempts += 1;
            if attempts <= 3 {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            } else {
                Ok(())
            }
        },
        |ms| waits.push(ms),
    );
    assert!(res.is_ok());
    assert_eq!(attempts, 4);
    assert_eq!(waits, vec![50, 100, 200]);
}

#[test]
fn rename_with_retry_exhausts_bounded_schedule_on_persistent_windows_busy_error() {
    let mut attempts = 0usize;
    let mut waits = Vec::new();
    let err = rename_with_retry_for_platform(
        Path::new("src"),
        Path::new("dst"),
        true,
        |_, _| {
            attempts += 1;
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        },
        |ms| waits.push(ms),
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(attempts, BUSY_BACKOFF_MS.len() + 1);
    assert_eq!(waits, BUSY_BACKOFF_MS.to_vec());
}

#[test]
fn rename_with_retry_fails_fast_on_non_windows_permission_denied() {
    let mut attempts = 0usize;
    let mut waits = Vec::new();
    let err = rename_with_retry_for_platform(
        Path::new("src"),
        Path::new("dst"),
        false,
        |_, _| {
            attempts += 1;
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        },
        |ms| waits.push(ms),
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(attempts, 1);
    assert!(waits.is_empty());
}

#[test]
fn rename_with_retry_does_not_retry_non_busy_errors() {
    let mut attempts = 0usize;
    let mut waits = Vec::new();
    let err = rename_with_retry_using(
        Path::new("src"),
        Path::new("dst"),
        |_, _| {
            attempts += 1;
            Err(io::Error::from(io::ErrorKind::NotFound))
        },
        |ms| waits.push(ms),
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert_eq!(attempts, 1);
    assert!(waits.is_empty());
}

#[test]
fn rename_with_retry_moves_file_on_disk() {
    let dir = TestDir::new("atomic-rename");
    let from = dir.path().join("from");
    let to = dir.path().join("to");
    fs::write(&from, b"payload").unwrap();

    rename_with_retry(&from, &to).unwrap();

    assert!(!from.exists());
    assert_eq!(fs::read(&to).unwrap(), b"payload");
}

#[test]
fn atomic_publish_file_creates_and_replaces_target_cleanly() {
    let dir = TestDir::new("atomic-publish-replace");
    let target = dir.path().join("state.bin");

    atomic_publish_file(
        &target,
        b"first-version",
        AtomicPublishOptions::default().with_temp_prefix("state.tmp"),
    )
    .unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"first-version");
    assert_eq!(remaining_entries(dir.path()), vec!["state.bin"]);

    atomic_publish_file(
        &target,
        b"second-version",
        AtomicPublishOptions::default().with_temp_prefix("state.tmp"),
    )
    .unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"second-version");
    assert_eq!(remaining_entries(dir.path()), vec!["state.bin"]);
}

#[test]
fn atomic_publish_file_cleans_up_temp_on_write_failure() {
    let dir = TestDir::new("atomic-publish-write-fail");
    let target = dir.path().join("state.bin");
    fs::write(&target, b"original").unwrap();

    let err = atomic_publish_file_with(
        &target,
        b"updated",
        AtomicPublishOptions::default().with_temp_prefix("state.tmp"),
        |_, _| Err(io::Error::other("simulated write failure")),
        rename_with_retry,
        sync_dir,
    )
    .unwrap_err();

    assert_eq!(err.step, AtomicPublishStep::WriteTemp);
    assert_eq!(fs::read(&target).unwrap(), b"original");
    assert_eq!(remaining_entries(dir.path()), vec!["state.bin"]);
}

#[test]
fn atomic_publish_file_cleans_up_temp_on_rename_failure() {
    let dir = TestDir::new("atomic-publish-rename-fail");
    let target = dir.path().join("state.bin");
    fs::write(&target, b"original").unwrap();

    let err = atomic_publish_file_with(
        &target,
        b"updated",
        AtomicPublishOptions::default().with_temp_prefix("state.tmp"),
        |file, data| {
            file.write_all(data)?;
            file.sync_all()
        },
        |_, _| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        sync_dir,
    )
    .unwrap_err();

    assert_eq!(err.step, AtomicPublishStep::Rename);
    assert_eq!(err.path, target);
    assert_eq!(err.source.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(fs::read(&target).unwrap(), b"original");
    assert_eq!(remaining_entries(dir.path()), vec!["state.bin"]);
}

#[test]
fn atomic_publish_file_respects_sync_parent_dir_option() {
    let dir = TestDir::new("atomic-publish-sync-dir");
    let target = dir.path().join("state.bin");

    let mut synced = Vec::new();
    atomic_publish_file_with(
        &target,
        b"v1",
        AtomicPublishOptions::default().with_sync_parent_dir(true),
        |file, data| {
            file.write_all(data)?;
            file.sync_all()
        },
        rename_with_retry,
        |parent| {
            synced.push(parent.to_path_buf());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(synced, vec![dir.path().to_path_buf()]);

    synced.clear();
    atomic_publish_file_with(
        &target,
        b"v2",
        AtomicPublishOptions::default().with_sync_parent_dir(false),
        |file, data| {
            file.write_all(data)?;
            file.sync_all()
        },
        rename_with_retry,
        |parent| {
            synced.push(parent.to_path_buf());
            Ok(())
        },
    )
    .unwrap();
    assert!(synced.is_empty());
}

#[cfg(unix)]
#[test]
fn atomic_publish_file_sets_private_0600_mode_on_unix() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new("atomic-publish-private-mode");
    let target = dir.path().join("secret.bin");

    atomic_publish_file(
        &target,
        b"secret-material",
        AtomicPublishOptions::default().with_private_mode(true),
    )
    .unwrap();

    let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}
