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

#[test]
fn run_with_sinks_reuses_caller_cwd_for_c_and_r_and_rejects_conflict() {
    let dir = pqvcs_cli_test_support::TestDir::new("cli-caller-cwd");
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let init_out = crate::run_in_process(&repo_dir, ["init", "--no-git"]);
    assert_eq!(
        init_out.exit_code,
        0,
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    // -C with relative path resolved against caller_cwd
    let cli_c = super::dispatch::parse_cli_from(&os_args(&[
        "ord", "-C", "repo", "log", "-n", "1", "--json",
    ]))
    .expect("parse -C");
    let stdout_c = crate::commands::OutputBuffer::new();
    let stderr_c = crate::commands::OutputBuffer::new();
    super::run_with_sinks(
        &cli_c,
        Some(dir.path()),
        Some((stdout_c.clone(), stderr_c)),
        crate::term::Presentation::json(),
    )
    .expect("-C should resolve relative to caller_cwd");
    let out_c = String::from_utf8(stdout_c.take_bytes()).unwrap();
    assert!(out_c.contains(r#""command":"log""#), "{out_c}");

    // -R with relative path resolved against caller_cwd
    let cli_r = super::dispatch::parse_cli_from(&os_args(&[
        "ord", "-R", "repo", "log", "-n", "1", "--json",
    ]))
    .expect("parse -R");
    let stdout_r = crate::commands::OutputBuffer::new();
    let stderr_r = crate::commands::OutputBuffer::new();
    super::run_with_sinks(
        &cli_r,
        Some(dir.path()),
        Some((stdout_r.clone(), stderr_r)),
        crate::term::Presentation::json(),
    )
    .expect("-R should resolve relative to caller_cwd");
    let out_r = String::from_utf8(stdout_r.take_bytes()).unwrap();
    assert!(out_r.contains(r#""command":"log""#), "{out_r}");

    // -C combined with -R must still be rejected
    let cli_both = super::dispatch::parse_cli_from(&os_args(&[
        "ord", "-C", "repo", "-R", "repo", "log", "-n", "1", "--json",
    ]));
    match cli_both {
        Err(err) => {
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
        Ok(cli) => {
            let err = super::run_with_sinks(
                &cli,
                Some(dir.path()),
                Some((
                    crate::commands::OutputBuffer::new(),
                    crate::commands::OutputBuffer::new(),
                )),
                crate::term::Presentation::json(),
            )
            .expect_err("-C combined with -R must be rejected");
            assert!(
                err.to_string().contains("-C") && err.to_string().contains("-R"),
                "{err}"
            );
        }
    }
}
