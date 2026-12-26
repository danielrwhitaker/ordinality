use std::ffi::OsString;
use std::path::PathBuf;

use super::fast_path::{match_fast_path, FastPath, FastPathCommand};

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn fast_path(
    command: FastPathCommand,
    json: bool,
    change_dir: &[&str],
    repository: Option<&str>,
) -> FastPath {
    FastPath {
        command,
        json,
        change_dir: change_dir.iter().map(PathBuf::from).collect(),
        repository: repository.map(PathBuf::from),
    }
}

#[test]
fn fast_path_matches_exact_commands() {
    assert_eq!(
        match_fast_path(&os_args(&["version"])),
        Some(fast_path(FastPathCommand::Version, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--version"])),
        Some(fast_path(FastPathCommand::Version, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V"])),
        Some(fast_path(FastPathCommand::Version, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["version", "--json"])),
        Some(fast_path(FastPathCommand::Version, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "version"])),
        Some(fast_path(FastPathCommand::Version, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", ".", "version"])),
        Some(fast_path(FastPathCommand::Version, false, &["."], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C.", "version", "--json"])),
        Some(fast_path(FastPathCommand::Version, true, &["."], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", "a", "-C", "b", "version"])),
        Some(fast_path(
            FastPathCommand::Version,
            false,
            &["a", "b"],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-R", ".", "version"])),
        Some(fast_path(FastPathCommand::Version, false, &[], Some(".")))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--repository", ".", "version"])),
        Some(fast_path(FastPathCommand::Version, false, &[], Some(".")))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--repository=.", "version", "--json"])),
        Some(fast_path(FastPathCommand::Version, true, &[], Some(".")))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            false,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status", "--json"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "status"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status", "--no-snapshot"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            false,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status", "--json", "--no-snapshot"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status", "--no-snapshot", "--json"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "status", "--no-snapshot"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", ".", "status"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            false,
            &["."],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&[
            "-C",
            "a",
            "-Cb",
            "status",
            "--json",
            "--no-snapshot"
        ])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            true,
            &["a", "b"],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-R", ".", "status", "--no-snapshot"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            false,
            &[],
            Some(".")
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-R.", "--json", "status"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            true,
            &[],
            Some(".")
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "list"])),
        Some(fast_path(FastPathCommand::ConfigList, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "list", "--json"])),
        Some(fast_path(FastPathCommand::ConfigList, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "--json", "list"])),
        Some(fast_path(FastPathCommand::ConfigList, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "config", "list"])),
        Some(fast_path(FastPathCommand::ConfigList, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", ".", "config", "list"])),
        Some(fast_path(FastPathCommand::ConfigList, false, &["."], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-R", ".", "config", "list", "--json"])),
        Some(fast_path(FastPathCommand::ConfigList, true, &[], Some(".")))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "path"])),
        Some(fast_path(FastPathCommand::ConfigPath, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "path", "--json"])),
        Some(fast_path(FastPathCommand::ConfigPath, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "--json", "path"])),
        Some(fast_path(FastPathCommand::ConfigPath, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "config", "path"])),
        Some(fast_path(FastPathCommand::ConfigPath, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", ".", "config", "path"])),
        Some(fast_path(FastPathCommand::ConfigPath, false, &["."], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--repository=.", "config", "path", "--json"])),
        Some(fast_path(FastPathCommand::ConfigPath, true, &[], Some(".")))
    );
}

#[test]
fn fast_path_falls_through_for_flags_help_and_extra_args() {
    for args in [
        &[][..],
        &["-h"],
        &["--help"],
        &["version", "--help"],
        &["version", "-h"],
        &["version", "--json", "--json"],
        &["--json", "version", "--json"],
        &["-C", ".", "--version"],
        &["-C", ".", "-V"],
        &["-R", ".", "--version"],
        &["--version", "--extra"],
        &["-V", "--extra"],
        &["-C"],
        &["-R"],
        &["--repository"],
        &["--repository=", "status"],
        &["-C", "", "status"],
        &["-C", "-h", "status"],
        &["-R", "-h", "status"],
        &["-C", ".", "-R", ".", "status"],
        &["-R", ".", "-C", ".", "status"],
        &["-C", ".", "--repository=.", "status"],
        &["-R", "a", "-R", "b", "status"],
        &["--repository", "a", "--repository=b", "status"],
        &["status", "--help"],
        &["status", "--no-snapshot", "--no-snapshot"],
        &["status", "--json", "--json"],
        &["status", "-C", "."],
        &["-q", "version"],
        &["--quiet", "version"],
        &["-v", "version"],
        &["--verbose", "version"],
        &["-q", "status"],
        &["-q", "status", "--json"],
        &["-v", "status"],
        &["--color", "never", "status"],
        &["--no-pager", "status"],
        &["--", "status"],
        &["config"],
        &["config", "--help"],
        &["config", "list", "--help"],
        &["config", "list", "--global"],
        &["config", "list", "--json", "--extra"],
        &["config", "--json", "list", "--json"],
        &["config", "list", "path"],
        &["config", "path", "--help"],
        &["config", "path", "--local"],
        &["config", "get", "format"],
        &["save", "-m", "hi"],
    ] {
        assert_eq!(match_fast_path(&os_args(args)), None, "args={args:?}");
    }
}

#[cfg(unix)]
#[test]
fn fast_path_rejects_non_utf8_trailing_arg() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let bad = OsStr::from_bytes(b"\xff").to_os_string();
    assert_eq!(
        match_fast_path(&[OsString::from("version"), bad.clone()]),
        None
    );
    assert_eq!(
        match_fast_path(&[
            OsString::from("config"),
            OsString::from("list"),
            bad.clone()
        ]),
        None
    );
    assert_eq!(
        match_fast_path(&[OsString::from("-C"), bad.clone(), OsString::from("status")]),
        None
    );
    assert_eq!(
        match_fast_path(&[OsString::from("-R"), bad, OsString::from("status")]),
        None
    );
}
