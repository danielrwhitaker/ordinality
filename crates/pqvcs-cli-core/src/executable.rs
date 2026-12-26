//! Pure-Rust executable path resolution with Windows `PATHEXT` support.
//!
//! Resolves bare program names against `PATH` and explicit or relative program
//! paths against an optional target working directory. On Windows, `PATHEXT`
//! extensions (defaulting to `.COM;.EXE;.BAT;.CMD`) are probed so extensionless
//! `.cmd` and `.bat` shims resolve to their full path before being passed to
//! [`std::process::Command::new`].
//!
//! All environment lookups go through [`crate::env::var_os`] so thread-local
//! `EnvGuard` overrides work in tests without mutating process-wide state.

use std::cell::RefCell;
use std::ffi::OsStr;
#[cfg(any(windows, test))]
use std::ffi::OsString;
use std::fs;
use std::io;
use std::marker::PhantomData;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::rc::Rc;

/// Default Windows `PATHEXT` extensions used when `PATHEXT` is unset or empty.
#[cfg(any(windows, test))]
const DEFAULT_PATHEXT: &[&str] = &[".COM", ".EXE", ".BAT", ".CMD"];

thread_local! {
    static GIT_EXECUTABLE_OVERRIDE: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// Restores the calling thread's explicit Git executable override when dropped.
#[derive(Debug)]
pub struct GitExecutableGuard {
    previous: Option<PathBuf>,
    _not_send: PhantomData<Rc<()>>,
}

impl Drop for GitExecutableGuard {
    fn drop(&mut self) {
        GIT_EXECUTABLE_OVERRIDE.with(|cell| *cell.borrow_mut() = self.previous.take());
    }
}

/// Temporarily overrides the Git executable for the calling thread without
/// mutating process-global environment variables.
pub fn override_git_executable(exe: PathBuf) -> GitExecutableGuard {
    let previous = GIT_EXECUTABLE_OVERRIDE.with(|cell| cell.borrow_mut().replace(exe));
    GitExecutableGuard {
        previous,
        _not_send: PhantomData,
    }
}

/// Returns the calling thread's explicit Git executable override, if any.
pub fn current_git_executable_override() -> Option<PathBuf> {
    GIT_EXECUTABLE_OVERRIDE.with(|cell| cell.borrow().clone())
}

/// Resolves `program` to an executable file path.
///
/// - Bare program names (no path separator and no `.`/`..`/drive-prefix
///   components) are searched across directories in `PATH`.
/// - Explicit or relative paths are resolved against `current_dir` when
///   provided, or the process's current working directory otherwise.
/// - On Windows, `PATHEXT` extensions are probed for both bare names and
///   explicit/relative paths that omit a `PATHEXT` extension.
pub fn resolve_executable(program: &OsStr, current_dir: Option<&Path>) -> Option<PathBuf> {
    if program.is_empty() {
        return None;
    }
    if is_bare_program(program) {
        return find_on_path_in(program, current_dir);
    }

    let path = Path::new(program);
    let base_path = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(dir) = current_dir {
        dir.join(path)
    } else {
        path.to_path_buf()
    };

    probe_path(&base_path)
}

/// Resolves `program` to an executable file path, returning a descriptive
/// `io::Error` (`PermissionDenied` for an existing non-executable or directory
/// explicit path, or `NotFound` otherwise) if resolution fails.
pub fn resolve_executable_or_error(
    program: &OsStr,
    current_dir: Option<&Path>,
) -> io::Result<PathBuf> {
    if let Some(resolved) = resolve_executable(program, current_dir) {
        return Ok(resolved);
    }
    if !is_bare_program(program) {
        let path = Path::new(program);
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else if let Some(dir) = current_dir {
            dir.join(path)
        } else {
            path.to_path_buf()
        };
        if let Ok(metadata) = fs::metadata(&candidate) {
            let detail = if metadata.is_dir() {
                "is a directory"
            } else {
                "not executable"
            };
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, detail));
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, "command not found"))
}

/// Builds a [`Command`] for `program` resolved against `current_dir`, applying
/// thread-local environment overrides and setting `current_dir` when provided.
pub fn command_for(program: &OsStr, current_dir: Option<&Path>) -> Command {
    let resolved =
        resolve_executable(program, current_dir).unwrap_or_else(|| PathBuf::from(program));
    let mut command = Command::new(&resolved);
    crate::env::apply_to_command(&mut command);
    if let Some(dir) = current_dir {
        command.current_dir(dir);
    }
    command
}

/// Finds a PowerShell interpreter on `PATH`, preferring `pwsh` over
/// `powershell` and honoring thread-local environment overrides.
fn find_powershell() -> Option<PathBuf> {
    find_on_path(OsStr::new("pwsh")).or_else(|| find_on_path(OsStr::new("powershell")))
}

/// Builds a [`Command`] that executes a PowerShell `.ps1` script via `pwsh`
/// (or `powershell` fallback) with `-NoProfile -ExecutionPolicy Bypass -File`
/// followed by `script_path`, applying thread-local environment overrides.
pub fn powershell_command(script_path: &Path) -> io::Result<Command> {
    let interpreter = find_powershell().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "PowerShell interpreter (pwsh or powershell) not found on PATH",
        )
    })?;
    let mut command = Command::new(interpreter);
    command
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(script_path);
    crate::env::apply_to_command(&mut command);
    Ok(command)
}

/// Builds a [`Command`] for `program` resolved against `current_dir`, applying
/// thread-local environment overrides, setting `current_dir` when provided, and
/// dispatching `.ps1` scripts on Windows through [`powershell_command`].
///
/// Never invokes a shell (`cmd.exe` or `sh`) for arbitrary commands so argument
/// quoting and injection safety remain intact.
pub fn command_for_script(program: &OsStr, current_dir: Option<&Path>) -> io::Result<Command> {
    let resolved =
        resolve_executable(program, current_dir).unwrap_or_else(|| PathBuf::from(program));
    #[cfg(windows)]
    if resolved
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| ext.eq_ignore_ascii_case("ps1"))
    {
        let mut command = powershell_command(&resolved)?;
        if let Some(dir) = current_dir {
            command.current_dir(dir);
        }
        return Ok(command);
    }
    let mut command = Command::new(&resolved);
    crate::env::apply_to_command(&mut command);
    if let Some(dir) = current_dir {
        command.current_dir(dir);
    }
    Ok(command)
}

/// Finds a bare program name on `PATH`, applying Windows `PATHEXT` lookup when
/// running on Windows.
pub fn find_on_path(program: &OsStr) -> Option<PathBuf> {
    if program.is_empty() || !is_bare_program(program) {
        return None;
    }
    find_on_path_in(program, None)
}

/// Returns whether `program` is a bare executable name (no path separators or
/// relative/root/prefix path components).
pub(crate) fn is_bare_program(program: &OsStr) -> bool {
    let bytes = program.as_encoded_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes
        .iter()
        .any(|&b| b == b'/' || (cfg!(windows) && b == b'\\'))
    {
        return false;
    }
    let mut components = Path::new(program).components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(_)), None)
    )
}

/// Whether `path` names an executable file.
pub fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        metadata.is_file()
    }
}

fn find_on_path_in(program: &OsStr, current_dir: Option<&Path>) -> Option<PathBuf> {
    let path_var = crate::env::var_os("PATH")?;
    #[cfg(windows)]
    let extensions = pathext_extensions();

    for directory in std::env::split_paths(&path_var) {
        if directory.as_os_str().is_empty() {
            continue;
        }
        let dir = if directory.is_relative() {
            match current_dir {
                Some(cwd) => cwd.join(&directory),
                None => directory,
            }
        } else {
            directory
        };
        let base = dir.join(program);
        #[cfg(windows)]
        let found = probe_windows_path(&base, &extensions);
        #[cfg(not(windows))]
        let found = is_executable(&base).then_some(base);
        if found.is_some() {
            return found;
        }
    }
    None
}

fn probe_path(base_path: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let extensions = pathext_extensions();
        probe_windows_path(base_path, &extensions)
    }
    #[cfg(not(windows))]
    {
        is_executable(base_path).then(|| base_path.to_path_buf())
    }
}

#[cfg(windows)]
fn pathext_extensions() -> Vec<String> {
    parse_pathext(crate::env::var_os("PATHEXT").as_deref())
}

#[cfg(windows)]
fn probe_windows_path(base_path: &Path, extensions: &[String]) -> Option<PathBuf> {
    windows_candidate_paths(base_path, extensions)
        .into_iter()
        .find(|candidate| is_executable(candidate))
}

/// Parses a `PATHEXT` value into non-empty extensions, falling back to
/// `.COM;.EXE;.BAT;.CMD` when unset or empty.
#[cfg(any(windows, test))]
fn parse_pathext(raw: Option<&OsStr>) -> Vec<String> {
    let Some(raw) = raw else {
        return DEFAULT_PATHEXT.iter().map(|s| (*s).to_owned()).collect();
    };
    let parsed: Vec<String> = raw
        .to_string_lossy()
        .split(';')
        .map(str::trim)
        .filter(|ext| !ext.is_empty())
        .map(str::to_owned)
        .collect();
    if parsed.is_empty() {
        DEFAULT_PATHEXT.iter().map(|s| (*s).to_owned()).collect()
    } else {
        parsed
    }
}

/// Returns whether `path`'s extension matches an entry in `extensions`
/// (ASCII case-insensitive).
#[cfg(any(windows, test))]
fn has_pathext_extension(path: &Path, extensions: &[String]) -> bool {
    let Some(ext) = path.extension().and_then(OsStr::to_str) else {
        return false;
    };
    extensions.iter().any(|candidate| {
        candidate
            .strip_prefix('.')
            .unwrap_or(candidate)
            .eq_ignore_ascii_case(ext)
    })
}

/// Builds candidate paths to probe on Windows for `base_path` given parsed
/// `PATHEXT` `extensions`.
///
/// - When `base_path` already carries a `PATHEXT` extension (e.g. `code.cmd`),
///   `base_path` itself is probed first.
/// - When `base_path` has no extension (e.g. `code`), only `PATHEXT`
///   candidates are probed so extensionless POSIX shell scripts (such as VS
///   Code's `bin/code` or npm's `my-cli`) are never selected over `.cmd` shims.
/// - When `base_path` has a non-`PATHEXT` extension (e.g. `my.tool` or an
///   explicit `.exe` when `PATHEXT` omits `.EXE`), `PATHEXT` extensions are
///   appended via [`OsString::push`] first, then `base_path` itself is tried.
#[cfg(any(windows, test))]
fn windows_candidate_paths(base_path: &Path, extensions: &[String]) -> Vec<PathBuf> {
    let mut candidates = Vec::with_capacity(extensions.len().saturating_add(1));
    let has_pathext = has_pathext_extension(base_path, extensions);
    if has_pathext {
        candidates.push(base_path.to_path_buf());
    }
    for ext in extensions {
        let mut candidate = OsString::from(base_path.as_os_str());
        candidate.push(ext);
        candidates.push(PathBuf::from(candidate));
    }
    if !has_pathext && base_path.extension().is_some() {
        candidates.push(base_path.to_path_buf());
    }
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::EnvGuard;
    use crate::ops::test_support::TestDir as OpsTestDir;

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
}
