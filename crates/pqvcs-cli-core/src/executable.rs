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
#[cfg(any(windows, debug_assertions))]
use std::ffi::OsString;
use std::fs;
use std::io;
use std::marker::PhantomData;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::rc::Rc;

/// Default Windows `PATHEXT` extensions used when `PATHEXT` is unset or empty.
#[cfg(any(windows, debug_assertions))]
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
#[doc(hidden)]
pub fn find_powershell() -> Option<PathBuf> {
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
#[doc(hidden)]
pub fn is_bare_program(program: &OsStr) -> bool {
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
#[cfg(any(windows, debug_assertions))]
#[doc(hidden)]
pub fn parse_pathext(raw: Option<&OsStr>) -> Vec<String> {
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
#[cfg(any(windows, debug_assertions))]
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
#[cfg(any(windows, debug_assertions))]
#[doc(hidden)]
pub fn windows_candidate_paths(base_path: &Path, extensions: &[String]) -> Vec<PathBuf> {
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
