#[cfg(unix)]
use pqvcs_cli_core::executable::find_on_path;
use pqvcs_cli_core::executable::{
    command_for_script, find_powershell, is_bare_program, parse_pathext, powershell_command,
    resolve_executable, windows_candidate_paths,
};
use std::ffi::OsStr;
use std::fs;
use std::io;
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

fn write_test_exec(path: &Path) {
    fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn powershell_resolution_prefers_pwsh_over_powershell_and_honors_env_guard() {
    let dir = TestDir::new("exec-powershell");
    let bin_both = dir.path().join("bin-both");
    let bin_legacy = dir.path().join("bin-legacy");
    let bin_empty = dir.path().join("bin-empty");
    fs::create_dir_all(&bin_both).unwrap();
    fs::create_dir_all(&bin_legacy).unwrap();
    fs::create_dir_all(&bin_empty).unwrap();

    #[cfg(windows)]
    let (pwsh_name, ps_name) = ("pwsh.exe", "powershell.exe");
    #[cfg(not(windows))]
    let (pwsh_name, ps_name) = ("pwsh", "powershell");

    let pwsh_bin = bin_both.join(pwsh_name);
    let ps_bin_both = bin_both.join(ps_name);
    let ps_bin_legacy = bin_legacy.join(ps_name);
    write_test_exec(&pwsh_bin);
    write_test_exec(&ps_bin_both);
    write_test_exec(&ps_bin_legacy);

    let script = dir.path().join("pre-save.ps1");
    fs::write(&script, "exit 0\n").unwrap();

    let mut env = EnvGuard::new();
    #[cfg(windows)]
    env.set("PATHEXT", ".EXE;.CMD;.BAT");

    // 1. Both present: `pwsh` is preferred over `powershell`.
    env.set("PATH", &bin_both);
    let found = find_powershell().expect("expected pwsh");
    assert!(
        found
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.eq_ignore_ascii_case(pwsh_name)),
        "expected pwsh, got {found:?}"
    );
    let cmd = powershell_command(&script).expect("powershell_command should succeed");
    assert_eq!(cmd.get_program(), found.as_os_str());
    assert_eq!(
        cmd.get_args().collect::<Vec<_>>(),
        vec![
            OsStr::new("-NoProfile"),
            OsStr::new("-ExecutionPolicy"),
            OsStr::new("Bypass"),
            OsStr::new("-File"),
            script.as_os_str(),
        ]
    );

    // 2. Only `powershell` present: falls back to `powershell`.
    env.set("PATH", &bin_legacy);
    let fallback = find_powershell().expect("expected powershell fallback");
    assert!(
        fallback
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.eq_ignore_ascii_case(ps_name)),
        "expected powershell, got {fallback:?}"
    );
    let fallback_cmd = powershell_command(&script).expect("fallback should succeed");
    assert_eq!(fallback_cmd.get_program(), fallback.as_os_str());

    // 3. Neither present: returns None / NotFound.
    env.set("PATH", &bin_empty);
    assert_eq!(find_powershell(), None);
    let err = powershell_command(&script).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert!(
        err.to_string().contains("pwsh") && err.to_string().contains("powershell"),
        "unexpected error: {err}"
    );
}

#[cfg(windows)]
#[test]
fn command_for_script_dispatches_ps1_via_powershell_and_resolves_pathext() {
    let dir = TestDir::new("exec-win-script");
    let bin = dir.path().join("bin");
    let work = dir.path().join("work");
    let tools = work.join("tools");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&tools).unwrap();

    let pwsh_bin = bin.join("pwsh.exe");
    write_test_exec(&pwsh_bin);
    let shim = bin.join("mytool.cmd");
    fs::write(&shim, "@echo off\r\n").unwrap();
    let ps1 = tools.join("check.ps1");
    fs::write(&ps1, "exit 0\n").unwrap();
    let path_ps1 = bin.join("path-check.ps1");
    fs::write(&path_ps1, "exit 0\n").unwrap();

    let mut env = EnvGuard::new();
    env.set("PATH", &bin);
    env.set("PATHEXT", ".CMD;.EXE");

    let shim_cmd = command_for_script(OsStr::new("mytool"), Some(&work)).unwrap();
    assert!(
        shim_cmd
            .get_program()
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with("mytool.cmd"),
        "unexpected program: {:?}",
        shim_cmd.get_program()
    );
    assert_eq!(shim_cmd.get_args().count(), 0);

    // Relative path with separator resolves against `current_dir` and dispatches via PowerShell.
    let ps1_cmd = command_for_script(OsStr::new(r"tools\check.ps1"), Some(&work)).unwrap();
    assert!(
        ps1_cmd
            .get_program()
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with("pwsh.exe"),
        "unexpected program: {:?}",
        ps1_cmd.get_program()
    );
    assert_eq!(
        ps1_cmd.get_args().collect::<Vec<_>>(),
        vec![
            OsStr::new("-NoProfile"),
            OsStr::new("-ExecutionPolicy"),
            OsStr::new("Bypass"),
            OsStr::new("-File"),
            ps1.as_os_str(),
        ]
    );

    // Bare `.ps1` script on `PATH` resolves via `PATH` and dispatches via PowerShell.
    let path_ps1_cmd = command_for_script(OsStr::new("path-check.ps1"), Some(&work)).unwrap();
    assert!(
        path_ps1_cmd
            .get_program()
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with("pwsh.exe"),
        "unexpected program: {:?}",
        path_ps1_cmd.get_program()
    );
    assert_eq!(
        path_ps1_cmd.get_args().collect::<Vec<_>>(),
        vec![
            OsStr::new("-NoProfile"),
            OsStr::new("-ExecutionPolicy"),
            OsStr::new("Bypass"),
            OsStr::new("-File"),
            path_ps1.as_os_str(),
        ]
    );
}

#[cfg(unix)]
#[test]
fn command_for_script_resolves_relative_paths_against_cwd_and_bare_names_only_on_path() {
    let dir = TestDir::new("exec-unix-script");
    let bin = dir.path().join("bin");
    let work = dir.path().join("work");
    let tools = work.join("tools");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&tools).unwrap();

    let cwd_bare = work.join("check.sh");
    write_test_exec(&cwd_bare);
    let rel_script = tools.join("check.sh");
    write_test_exec(&rel_script);
    let path_script = bin.join("path-tool");
    write_test_exec(&path_script);

    let mut env = EnvGuard::new();
    env.set("PATH", &bin);

    // Bare filename in `work` (not on `PATH`) is not resolved against `current_dir`.
    assert_eq!(
        resolve_executable(OsStr::new("check.sh"), Some(&work)),
        None
    );
    let bare_cmd = command_for_script(OsStr::new("check.sh"), Some(&work)).unwrap();
    assert_eq!(bare_cmd.get_program(), OsStr::new("check.sh"));

    // Relative path with separator resolves against `current_dir`.
    let rel_cmd = command_for_script(OsStr::new("tools/check.sh"), Some(&work)).unwrap();
    assert_eq!(rel_cmd.get_program(), rel_script.as_os_str());

    // Bare name on `PATH` resolves to the `PATH` entry.
    let path_cmd = command_for_script(OsStr::new("path-tool"), Some(&work)).unwrap();
    assert_eq!(path_cmd.get_program(), path_script.as_os_str());
}
