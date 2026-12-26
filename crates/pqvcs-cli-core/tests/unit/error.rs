use pqvcs_cli_core::error::CliError;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[test]
fn repository_exists_hint_does_not_interpolate_path_into_rmdir() {
    let err = CliError::RepositoryExists(PathBuf::from("/home/alex/My Project/.ord"));
    let shown = err.to_string();
    assert!(
        shown.contains("'rmdir .ord' in /home/alex/My Project"),
        "{shown}"
    );
    assert!(!shown.contains("rmdir /"), "{shown}");
}

#[test]
fn git_error_escapes_command_and_stderr() {
    let error = CliError::Git {
        command: "update-ref\n".to_owned(),
        status: Some(1),
        stderr: "ref locked\x1b[31m\n".to_owned(),
    };
    let shown = error.to_string();
    assert!(shown.contains(r"update-ref\x0a"), "{shown}");
    assert!(shown.contains("exit status 1"), "{shown}");
    assert!(shown.contains(r"ref locked\x1b[31m\x0a"), "{shown}");
    assert!(!shown.contains(['\x1b', '\n']));
}

#[test]
fn io_error_paths_are_escaped() {
    let err = CliError::Io {
        path: PathBuf::from("repo\x1b[31m\n"),
        source: std::io::Error::from(std::io::ErrorKind::NotFound),
    };
    let shown = err.to_string();
    assert!(shown.starts_with("repo\\x1b[31m\\x0a: "), "{shown}");
    assert!(!shown.contains('\x1b'));
}

#[test]
fn path_not_found_escapes_control_bytes_and_has_stable_kind() {
    let err = CliError::PathNotFound(b"line\nfeed\x1b[31m".to_vec());
    let shown = err.to_string();
    assert_eq!(shown, "path not found: line\\x0afeed\\x1b[31m");
    assert!(!shown.contains(['\n', '\x1b']));
    assert_eq!(err.stable_kind(), "path_not_found");
}

#[test]
fn not_colocated_guides_user_and_has_stable_kind() {
    let err = CliError::NotColocated;
    let shown = err.to_string();
    assert!(shown.contains("ord git colocate"), "{shown}");
    assert_eq!(err.stable_kind(), "not_colocated");
}

#[test]
fn agent_scope_violation_lists_paths_patterns_and_restore_hint() {
    let err = CliError::AgentScopeViolation {
        paths: vec!["Cargo.toml".to_owned()],
        allow_patterns: vec!["docs/**".to_owned()],
        deny_patterns: vec!["docs/secret/**".to_owned()],
    };
    let shown = err.to_string();
    assert!(shown.contains("Cargo.toml"), "{shown}");
    assert!(shown.contains("allowed: docs/**"), "{shown}");
    assert!(shown.contains("denied: docs/secret/**"), "{shown}");
    assert!(shown.contains("ord restore Cargo.toml"), "{shown}");
    assert_eq!(err.stable_kind(), "agent_scope_violation");
}

#[test]
fn path_conflicted_escapes_control_bytes_and_has_stable_kind() {
    let err = CliError::PathConflicted(b"src/app\x1b[31m\n.rs".to_vec());
    let shown = err.to_string();
    assert!(shown.contains("src/app\\x1b[31m\\x0a.rs"), "{shown}");
    assert!(shown.contains("ord resolve --list"), "{shown}");
    assert!(
        shown.contains("ord resolve --extract <dest> --side <side> 'src/app\\x1b[31m\\x0a.rs'"),
        "{shown}"
    );
    assert!(!shown.contains(['\n', '\x1b']));
    assert_eq!(err.stable_kind(), "path_conflicted");

    let spaced = CliError::PathConflicted(b"dir/my file.txt".to_vec()).to_string();
    assert!(
        spaced.contains("ord resolve --extract <dest> --side <side> 'dir/my file.txt'"),
        "{spaced}"
    );

    let plain = CliError::PathConflicted(b"conflict.txt".to_vec()).to_string();
    assert!(
        plain.contains("ord resolve --extract <dest> --side <side> conflict.txt"),
        "{plain}"
    );
}

#[test]
fn binary_file_escapes_control_bytes_and_has_stable_kind() {
    let err = CliError::BinaryFile(b"assets/logo\x1b[31m\n.png".to_vec());
    let shown = err.to_string();
    assert!(shown.contains("assets/logo\\x1b[31m\\x0a.png"), "{shown}");
    assert!(!shown.contains(['\n', '\x1b']));
    assert_eq!(err.stable_kind(), "binary_file");
}

#[test]
fn io_constructor_stores_path_and_source_escapes_display_and_has_stable_kind() {
    let from_str = CliError::io(
        "repo\x1b[31m\n",
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"),
    );
    match &from_str {
        CliError::Io { path, source } => {
            assert_eq!(path, Path::new("repo\x1b[31m\n"));
            assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
            assert_eq!(source.to_string(), "denied");
        }
        other => panic!("expected CliError::Io, got {other:?}"),
    }
    let shown = from_str.to_string();
    assert!(shown.starts_with("repo\\x1b[31m\\x0a: "), "{shown}");
    assert!(!shown.contains(['\x1b', '\n']));
    assert_eq!(from_str.stable_kind(), "io");

    let from_path = CliError::io(
        Path::new("dir/file"),
        std::io::Error::from(std::io::ErrorKind::NotFound),
    );
    assert!(matches!(from_path, CliError::Io { ref path, .. } if path == Path::new("dir/file")));
    assert_eq!(from_path.stable_kind(), "io");

    let from_path_buf = CliError::io(
        PathBuf::from("owned/path"),
        std::io::Error::from(std::io::ErrorKind::Other),
    );
    assert!(
        matches!(from_path_buf, CliError::Io { ref path, .. } if path == Path::new("owned/path"))
    );
    assert_eq!(from_path_buf.stable_kind(), "io");
}

#[test]
fn restore_from_working_copy_hints_parent_and_has_stable_kind() {
    let err = CliError::RestoreFromWorkingCopy;
    let shown = err.to_string();
    assert!(shown.contains("--from @-"), "{shown}");
    assert!(shown.contains("omit '--from'"), "{shown}");
    assert_eq!(err.stable_kind(), "restore_from_working_copy");
}

#[test]
fn locked_formats_wait_and_escapes_holder_command_with_stable_kind() {
    let bare = CliError::Locked {
        waited: Duration::from_millis(250),
        holder_pid: None,
        holder_command: None,
        holder_timestamp: None,
    };
    assert_eq!(
        bare.to_string(),
        "the repository is locked by another ord process (waited 250ms)"
    );
    assert_eq!(bare.stable_kind(), "locked");

    let rich = CliError::Locked {
        waited: Duration::from_millis(1500),
        holder_pid: Some(4242),
        holder_command: Some("save\x1b[31m\n--evil".to_owned()),
        holder_timestamp: Some(1_735_030_000),
    };
    let shown = rich.to_string();
    assert!(shown.contains("waited 1.5s"), "{shown}");
    assert!(shown.contains("pid 4242"), "{shown}");
    assert!(
        shown.contains("command 'save\\x1b[31m\\x0a--evil'"),
        "{shown}"
    );
    assert!(shown.contains("since unix 1735030000"), "{shown}");
    assert!(!shown.contains(['\x1b', '\n']));
    assert_eq!(rich.stable_kind(), "locked");
}

#[test]
fn verify_error_includes_actionable_recovery_hint() {
    let err = CliError::Verify {
        position: 3,
        reason: "the operation log frame is damaged or holds no operation".to_owned(),
    };
    let shown = err.to_string();
    assert!(
        shown.starts_with(
            "verification failed at operation 3: the operation log frame is damaged or holds no operation"
        ),
        "{shown}"
    );
    assert!(shown.contains("keep .ord intact"), "{shown}");
    assert!(shown.contains("ord verify --repair --dry-run"), "{shown}");
    assert!(shown.contains("ord bugreport"), "{shown}");
    assert_eq!(err.stable_kind(), "verification_failed");
}
