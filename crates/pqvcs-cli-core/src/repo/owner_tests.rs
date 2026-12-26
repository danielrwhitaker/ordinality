use super::tests::TestDir;
use super::*;

/// Test-only thread-local counter of dedicated Windows security handle opens
/// (`security_handle`, `open_dir_handle`, and `FileAccess::SecurityOnly`).
#[cfg(windows)]
pub(super) mod security_handle_log {
    use std::cell::Cell;

    thread_local! {
        static OPENS: Cell<usize> = const { Cell::new(0) };
    }

    pub(in crate::repo) fn record() {
        OPENS.with(|count| count.set(count.get() + 1));
    }

    pub(super) fn reset() {
        OPENS.with(|count| count.set(0));
    }

    pub(super) fn count() -> usize {
        OPENS.with(Cell::get)
    }
}

#[cfg(windows)]
pub(super) fn current_token_is_admin_member() -> io::Result<bool> {
    crate::windows_owner::current_token_is_admin_member()
}

#[cfg(windows)]
fn read_owner(path: &Path) -> Result<Option<crate::windows_owner::Sid>, CliError> {
    use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;

    let handle = security_handle(path, READ_CONTROL).map_err(|e| CliError::io(path, e))?;
    crate::windows_owner::file_owner_sid(&handle).map_err(|e| CliError::io(path, e))
}

#[cfg(windows)]
pub(super) fn owner_sid_is(
    path: &Path,
    user: &crate::windows_owner::Sid,
) -> Result<bool, CliError> {
    Ok(read_owner(path)?.is_some_and(|owner| owner == *user))
}

#[test]
fn set_owner_uses_single_handle_and_falls_back_on_permission_denied() {
    let path = Path::new("repo-entry");

    // 1. Matching owner: opens one READ_CONTROL | WRITE_OWNER handle and skips write.
    let mut rw_opens = 0usize;
    let mut ro_opens = 0usize;
    let mut writes = 0usize;
    set_owner_with(
        path,
        &"user",
        |_| {
            rw_opens += 1;
            Ok(1u32)
        },
        |_| {
            ro_opens += 1;
            Ok(2u32)
        },
        |handle| {
            assert_eq!(*handle, 1);
            Ok(Some("user"))
        },
        |_, _| {
            writes += 1;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(rw_opens, 1);
    assert_eq!(ro_opens, 0);
    assert_eq!(writes, 0);

    // 2. Differing owner (e.g. elevated Administrators): reuses the same handle to set owner.
    let mut rw_opens = 0usize;
    let mut ro_opens = 0usize;
    let mut wrote_handle = None;
    set_owner_with(
        path,
        &"user",
        |_| {
            rw_opens += 1;
            Ok(7u32)
        },
        |_| {
            ro_opens += 1;
            Ok(8u32)
        },
        |handle| {
            assert_eq!(*handle, 7);
            Ok(Some("admins"))
        },
        |handle, target| {
            assert_eq!(*target, "user");
            wrote_handle = Some(*handle);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(rw_opens, 1);
    assert_eq!(ro_opens, 0);
    assert_eq!(wrote_handle, Some(7));

    // 3. Read-only DACL blocks WRITE_OWNER on an already-owned file: falls back to READ_CONTROL.
    let mut rw_opens = 0usize;
    let mut ro_opens = 0usize;
    let mut writes = 0usize;
    set_owner_with(
        path,
        &"user",
        |_| {
            rw_opens += 1;
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WRITE_OWNER denied",
            ))
        },
        |_| {
            ro_opens += 1;
            Ok(9u32)
        },
        |handle| {
            assert_eq!(*handle, 9);
            Ok(Some("user"))
        },
        |_, _| {
            writes += 1;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(rw_opens, 1);
    assert_eq!(ro_opens, 1);
    assert_eq!(writes, 0);

    // 4. Read-only DACL blocks WRITE_OWNER and owner does NOT match: returns PermissionDenied.
    let mut ro_opens = 0usize;
    let err = set_owner_with(
        path,
        &"user",
        |_| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WRITE_OWNER denied",
            ))
        },
        |_| {
            ro_opens += 1;
            Ok(10u32)
        },
        |_| Ok(Some("other")),
        |_, _| unreachable!(),
    )
    .unwrap_err();
    assert_eq!(ro_opens, 1);
    assert!(matches!(
        err,
        CliError::Io { path: err_path, source }
            if err_path == path && source.kind() == io::ErrorKind::PermissionDenied
    ));

    // 5. Non-PermissionDenied open error fails immediately without fallback.
    let mut ro_opens = 0usize;
    let err = set_owner_with(
        path,
        &"user",
        |_| Err(io::Error::new(io::ErrorKind::NotFound, "missing")),
        |_| {
            ro_opens += 1;
            Ok(11u32)
        },
        |_| unreachable!(),
        |_, _| unreachable!(),
    )
    .unwrap_err();
    assert_eq!(ro_opens, 0);
    assert!(matches!(
        err,
        CliError::Io { path: err_path, source }
            if err_path == path && source.kind() == io::ErrorKind::NotFound
    ));
}

#[cfg(windows)]
#[test]
fn builtin_administrators_sid_and_admin_membership_are_cached_per_process() {
    let first_sid = crate::windows_owner::builtin_administrators_sid().unwrap();
    let sid_queries_after_first = crate::windows_owner::builtin_admin_sid_query_count();
    let second_sid = crate::windows_owner::builtin_administrators_sid().unwrap();
    let sid_queries_after_second = crate::windows_owner::builtin_admin_sid_query_count();

    assert!(std::ptr::eq(first_sid, second_sid));
    assert_eq!(first_sid, second_sid);
    assert_eq!(sid_queries_after_first, 1);
    assert_eq!(sid_queries_after_second, sid_queries_after_first);

    let first_member = crate::windows_owner::current_token_is_admin_member().unwrap();
    let member_queries_after_first = crate::windows_owner::admin_member_query_count();
    let second_member = crate::windows_owner::current_token_is_admin_member().unwrap();
    let member_queries_after_second = crate::windows_owner::admin_member_query_count();

    assert_eq!(first_member, second_member);
    assert_eq!(member_queries_after_first, 1);
    assert_eq!(member_queries_after_second, member_queries_after_first);

    // Repeated WindowsOwnerChecker::check_handle calls reuse the cached
    // process SID and administrator membership state. Prime current_process_sid
    // as well so no parallel test can initialize any token cache mid-assertion.
    let _ = crate::windows_owner::current_process_sid().unwrap();
    let dir = TestDir::new();
    let file_path = dir.0.join("sample");
    fs::write(&file_path, b"ok").unwrap();
    let (file, _) = open_file_nofollow(&file_path, FileAccess::SecurityOnly).unwrap();
    let token_opens_before = crate::windows_owner::open_process_token_count();
    let token_info_before = crate::windows_owner::get_token_information_count();
    let checker = WindowsOwnerChecker::current_process();
    for _ in 0..4 {
        checker.check_handle(&file_path, &file).unwrap();
    }
    assert_eq!(
        crate::windows_owner::open_process_token_count(),
        token_opens_before
    );
    assert_eq!(
        crate::windows_owner::get_token_information_count(),
        token_info_before
    );
}

#[cfg(windows)]
#[test]
fn init_and_open_minimize_security_handle_opens_and_token_queries() {
    // Prime all process-wide token caches once so we can verify zero extra
    // Win32 token queries across Repo::init and Repo::open even when tests run
    // in parallel.
    let user = crate::windows_owner::current_process_sid().unwrap();
    let _ = crate::windows_owner::current_token_is_admin_member().unwrap();
    let token_opens_before = crate::windows_owner::open_process_token_count();
    let token_info_before = crate::windows_owner::get_token_information_count();

    let dir = TestDir::new();

    // Repo::init: 7 metadata entries in set_init_metadata_owner (1 handle each)
    // + 4 entries in validate_repo_owner = 11 dedicated security handle opens.
    security_handle_log::reset();
    drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let init_handles = security_handle_log::count();
    assert_eq!(
        init_handles, 11,
        "expected 7 set_owner + 4 validate_repo_owner security handles during Repo::init"
    );

    // Repo::open on Windows: 1 open_dir_handle (.ord) only (config and lock
    // are checked on their data handles, and oplog ownership is deferred to
    // the streaming handle opened by OpIndex).
    security_handle_log::reset();
    let opened = Repo::open(&dir.0, LockMode::Write).unwrap();
    let open_handles = security_handle_log::count();
    assert_eq!(
        open_handles, 1,
        "expected 1 dedicated security handle during Repo::open (.ord only)"
    );
    // OpIndex::open_read_only verifies .ord/oplog ownership on the handle
    // opened for streaming without opening a separate SecurityOnly handle.
    let _ = crate::ops::OpIndex::open_read_only(&opened).unwrap();
    assert_eq!(
        security_handle_log::count(),
        open_handles,
        "OpIndex::open_read_only must not open a separate SecurityOnly handle"
    );
    drop(opened);
    assert!(
        init_handles + open_handles <= 14,
        "combined init + open security handles should stay within 11..=14"
    );

    // Single-handle set_owner on an already-owned path.
    security_handle_log::reset();
    set_owner(&dir.0.join(".ord/config"), user).unwrap();
    assert_eq!(security_handle_log::count(), 1);

    // Zero additional OpenProcessToken or GetTokenInformation calls after warm-up.
    assert_eq!(
        crate::windows_owner::open_process_token_count(),
        token_opens_before
    );
    assert_eq!(
        crate::windows_owner::get_token_information_count(),
        token_info_before
    );
}

#[cfg(unix)]
#[test]
fn open_without_oplog_check_skips_oplog_until_op_index_verifies_it() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new();
    drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let ord = dir.0.join(".ord");
    let oplog = ord.join("oplog");
    let target = dir.0.join("real-oplog");
    pqvcs_kernel::atomic_rename::rename_with_retry(&oplog, &target).unwrap();
    symlink(&target, &oplog).unwrap();

    // Config-only open and directory discovery succeed without checking oplog.
    assert_eq!(Repo::discover_dir(&dir.0).unwrap(), Some(ord));
    let read_repo =
        Repo::open_without_oplog_check_with_options(&dir.0, LockMode::Read, None, None).unwrap();
    let err = crate::ops::OpIndex::open_read_only(&read_repo).unwrap_err();
    assert!(
        matches!(
            &err,
            CliError::Io { path, source }
                if path == &oplog && source.kind() == io::ErrorKind::InvalidData
        ),
        "expected InvalidData from OpIndex::open_read_only, got {err:?}"
    );
    drop(read_repo);

    let write_repo =
        Repo::open_without_oplog_check_with_options(&dir.0, LockMode::Write, None, None).unwrap();
    let err = crate::ops::OpIndex::open(&write_repo).unwrap_err();
    assert!(
        matches!(
            &err,
            CliError::Io { path, source }
                if path == &oplog && source.kind() == io::ErrorKind::InvalidData
        ),
        "expected InvalidData from OpIndex::open, got {err:?}"
    );
}

#[test]
fn is_clean_absolute_path_distinguishes_clean_from_normalized_or_relative() {
    let dir = TestDir::new();
    assert!(is_clean_absolute_path(&dir.0));
    assert!(!is_clean_absolute_path(Path::new("relative/path")));
    assert!(!is_clean_absolute_path(&dir.0.join(".")));
    assert!(!is_clean_absolute_path(
        &dir.0.join("a").join("..").join("b")
    ));
    assert!(!is_clean_absolute_path(&dir.0.join(".").join("child")));
}

#[test]
fn discover_dir_nested_and_non_repo_skips_owner_check_when_absent() {
    let dir = TestDir::new();
    let nested_no_repo = dir.0.join("a/b/c/d/e/f/g/h");
    fs::create_dir_all(&nested_no_repo).unwrap();

    let mut owner_checks = 0usize;
    let found = Repo::discover_dir_checked(&nested_no_repo, |_, _| {
        owner_checks += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(found, None);
    assert_eq!(
        owner_checks, 0,
        "non-repo discovery must not invoke owner checks"
    );

    let mut open_owner_checks = 0usize;
    let opened = Repo::open_checked(
        &nested_no_repo,
        LockMode::Read,
        Some(Duration::ZERO),
        None,
        |_, _| {
            open_owner_checks += 1;
            Ok(())
        },
    );
    assert!(matches!(opened, Err(CliError::NoRepository)));
    assert_eq!(
        open_owner_checks, 0,
        "non-repo open must not invoke owner checks"
    );

    drop(Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap());
    let discovered = Repo::discover_dir(&nested_no_repo).unwrap();
    assert_eq!(discovered, Some(dir.0.join(".ord")));
}

#[cfg(windows)]
#[test]
fn windows_probe_repo_dir_skips_open_handle_when_precheck_rejects() {
    use std::cell::Cell;

    let open_calls = Cell::new(0usize);
    let skipped = probe_repo_dir_with_precheck(
        Path::new("C:\\missing\\.ord"),
        |_| crate::windows_owner::DirPrecheck::NotRealDir,
        |_| {
            open_calls.set(open_calls.get() + 1);
            Some(())
        },
    );
    assert!(skipped.is_none());
    assert_eq!(open_calls.get(), 0);

    let opened = probe_repo_dir_with_precheck(
        Path::new("C:\\real\\.ord"),
        |_| crate::windows_owner::DirPrecheck::OpenHandle,
        |_| {
            open_calls.set(open_calls.get() + 1);
            Some(())
        },
    );
    assert!(opened.is_some());
    assert_eq!(open_calls.get(), 1);
}
