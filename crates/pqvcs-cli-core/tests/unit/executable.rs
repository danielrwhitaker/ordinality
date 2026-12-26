#[cfg(unix)]
use pqvcs_cli_core::executable::find_on_path;
use pqvcs_cli_core::executable::{
    is_bare_program, parse_pathext, resolve_executable, windows_candidate_paths,
};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_core::ops::test_support::TestDir as OpsTestDir;

struct TestDir(OpsTestDir);

impl TestDir {
    fn new(_name: &str) -> Self {
        Self(OpsTestDir::new())
    }

    fn path(&self) -> &Path {
        &self.0 .0
    }
}

#[test]
fn parse_pathext_defaults_when_unset_or_empty() {
    let expected = vec![
        ".COM".to_owned(),
        ".EXE".to_owned(),
        ".BAT".to_owned(),
        ".CMD".to_owned(),
    ];
    assert_eq!(parse_pathext(None), expected);
    assert_eq!(parse_pathext(Some(OsStr::new(""))), expected);
    assert_eq!(parse_pathext(Some(OsStr::new(" ; ; "))), expected);
}

#[test]
fn parse_pathext_preserves_custom_order_and_ignores_empty_entries() {
    assert_eq!(
        parse_pathext(Some(OsStr::new(" .CMD ; ; .BAT ; .EXE "))),
        vec![".CMD".to_owned(), ".BAT".to_owned(), ".EXE".to_owned()]
    );
}

#[test]
fn windows_candidate_paths_respects_pathext_order_and_skips_extensionless() {
    let exts = parse_pathext(Some(OsStr::new(".CMD;.EXE;.BAT")));

    // Bare extensionless name: only PATHEXT candidates in order, never bare `code`.
    assert_eq!(
        windows_candidate_paths(Path::new("bin/code"), &exts),
        vec![
            PathBuf::from("bin/code.CMD"),
            PathBuf::from("bin/code.EXE"),
            PathBuf::from("bin/code.BAT"),
        ]
    );

    // Explicit PATHEXT extension: exact path comes first.
    let explicit = windows_candidate_paths(Path::new("bin/code.cmd"), &exts);
    assert_eq!(explicit.first(), Some(&PathBuf::from("bin/code.cmd")));

    // Dotted name without a PATHEXT extension: appends PATHEXT without
    // stripping `.tool`, then falls back to exact `bin/my.tool`.
    assert_eq!(
        windows_candidate_paths(Path::new("bin/my.tool"), &exts),
        vec![
            PathBuf::from("bin/my.tool.CMD"),
            PathBuf::from("bin/my.tool.EXE"),
            PathBuf::from("bin/my.tool.BAT"),
            PathBuf::from("bin/my.tool"),
        ]
    );
}

#[test]
fn is_bare_program_distinguishes_names_from_paths() {
    assert!(is_bare_program(OsStr::new("code")));
    assert!(is_bare_program(OsStr::new("code.cmd")));
    assert!(!is_bare_program(OsStr::new("")));
    assert!(!is_bare_program(OsStr::new(".")));
    assert!(!is_bare_program(OsStr::new("..")));
    assert!(!is_bare_program(OsStr::new("./code")));
    assert!(!is_bare_program(OsStr::new("sub/code")));
    assert!(!is_bare_program(OsStr::new("/usr/bin/code")));
    assert!(!is_bare_program(OsStr::new("code/")));
    #[cfg(windows)]
    {
        assert!(!is_bare_program(OsStr::new(r".\code")));
        assert!(!is_bare_program(OsStr::new(r"sub\code")));
        assert!(!is_bare_program(OsStr::new(r"C:code")));
        assert!(!is_bare_program(OsStr::new(r"C:\bin\code")));
    }
}

#[cfg(unix)]
#[test]
fn unix_resolves_bare_path_skips_non_executable_and_resolves_relative_against_cwd() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new("exec-unix");
    let bin1 = dir.path().join("bin1");
    let bin2 = dir.path().join("bin2");
    let work = dir.path().join("work");
    let sub = work.join("tools");
    fs::create_dir_all(&bin1).unwrap();
    fs::create_dir_all(&bin2).unwrap();
    fs::create_dir_all(&sub).unwrap();

    // bin1 has a non-executable `mytool`; bin2 has an executable `mytool`.
    let non_exec = bin1.join("mytool");
    fs::write(&non_exec, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();

    let exec = bin2.join("mytool");
    fs::write(&exec, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&exec, fs::Permissions::from_mode(0o755)).unwrap();

    let rel_tool = sub.join("local-tool");
    fs::write(&rel_tool, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&rel_tool, fs::Permissions::from_mode(0o755)).unwrap();

    let joined_path = std::env::join_paths([&bin1, &bin2]).unwrap();
    let mut env = EnvGuard::new();
    env.set("PATH", &joined_path);

    assert_eq!(find_on_path(OsStr::new("mytool")), Some(exec.clone()));
    assert_eq!(resolve_executable(OsStr::new("mytool"), None), Some(exec));
    assert_eq!(
        resolve_executable(OsStr::new("tools/local-tool"), Some(&work)),
        Some(work.join("tools/local-tool"))
    );
    assert_eq!(resolve_executable(OsStr::new("does-not-exist"), None), None);
}

#[cfg(windows)]
#[test]
fn windows_resolves_pathext_order_skips_extensionless_sibling_and_resolves_relative_paths() {
    let dir = TestDir::new("exec-windows");
    let bin = dir.path().join("bin");
    let work = dir.path().join("work");
    let tools = work.join("tools");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&tools).unwrap();

    // Simulate VS Code / npm layout: extensionless POSIX script + `.cmd` + `.bat`.
    fs::write(bin.join("code"), "#!/bin/sh\nexit 0\n").unwrap();
    fs::write(bin.join("code.cmd"), "@echo off\r\n").unwrap();
    fs::write(bin.join("code.bat"), "@echo off\r\n").unwrap();
    fs::write(tools.join("local-shim.cmd"), "@echo off\r\n").unwrap();

    let mut env = EnvGuard::new();
    env.set("PATH", &bin);

    // `.CMD` before `.BAT` selects `code.cmd` and ignores extensionless `code`.
    env.set("PATHEXT", ".CMD;.BAT");
    assert_eq!(
        resolve_executable(OsStr::new("code"), None),
        Some(bin.join("code.CMD"))
    );

    // `.BAT` before `.CMD` selects `code.bat`.
    env.set("PATHEXT", ".BAT;.CMD");
    assert_eq!(
        resolve_executable(OsStr::new("code"), None),
        Some(bin.join("code.BAT"))
    );

    // Relative path with separator omitting `.cmd` resolves against `current_dir`.
    assert_eq!(
        resolve_executable(OsStr::new(r"tools\local-shim"), Some(&work)),
        Some(work.join(r"tools\local-shim.CMD"))
    );
    assert_eq!(
        resolve_executable(OsStr::new("tools/local-shim"), Some(&work)),
        Some(work.join("tools/local-shim.CMD"))
    );
}
