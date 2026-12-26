//! Git executable discovery and plumbing commands.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

use pqvcs_cli_core::helpers::strip_windows_verbatim_prefix;
use pqvcs_cli_core::CliError;

mod batch;
pub use batch::Batch;

/// The oldest Git version the bridge supports.
const MINIMUM_VERSION: (u32, u32, u32) = (2, 34, 0);
/// Git's error output is capped before it is stored in [`CliError::Git`].
const STDERR_LIMIT: usize = 4096;
/// Git resolves hooks below the configured path; the null device is not a directory.
#[cfg(not(windows))]
#[doc(hidden)]
pub const HOOKS_OVERRIDE: &str = "core.hooksPath=/dev/null";
#[cfg(windows)]
#[doc(hidden)]
pub const HOOKS_OVERRIDE: &str = r"core.hooksPath=\\.\NUL";

/// Variables that can redirect Git's repository, object or configuration
/// lookup, plus the agent secret that no Git child needs.
#[doc(hidden)]
pub const REMOVED_ENVIRONMENT: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_COMMON_DIR",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_REPLACE_REF_BASE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "ORD_AGENT_KEY",
];

/// Effective `core.hooksPath` setting read from Git configuration without
/// applying [`HOOKS_OVERRIDE`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum GitHooksPath {
    /// `core.hooksPath` is not configured; Git uses `.git/hooks`.
    Unset,
    /// `core.hooksPath` is explicitly set to an empty value.
    Disabled,
    /// `core.hooksPath` resolved to a concrete directory path.
    Custom(PathBuf),
}

/// The Git binary and the repository it is configured to work on.
#[derive(Debug, Clone)]
pub struct Git {
    exe: PathBuf,
    version: (u32, u32, u32),
    git_dir: PathBuf,
    common_dir: PathBuf,
    work_tree: PathBuf,
}

fn resolve_git_and_common_dir(root: &Path) -> (PathBuf, PathBuf) {
    match super::colocate::resolve_git_dirs(root) {
        Ok(resolved) => (resolved.git_dir, resolved.common_dir),
        Err(_) => {
            let dot_git = root.join(".git");
            (dot_git.clone(), dot_git)
        }
    }
}

/// Why a usable Git binary could not be selected for this command.
#[derive(Debug)]
pub struct Unavailable(
    /// The reason Git is unavailable.
    pub &'static str,
);

type GitVersion = (u32, u32, u32);
type VersionCache = BTreeMap<PathBuf, GitVersion>;

/// Environment variables that determine which Git executable is selected.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ExecutableEnvKey {
    ord_git: Option<OsString>,
    path: Option<OsString>,
    pathext: Option<OsString>,
    msystem: Option<OsString>,
}

pub use pqvcs_cli_core::executable::{
    override_git_executable as override_executable, GitExecutableGuard,
};

#[doc(hidden)]
pub fn current_executable_override() -> Option<PathBuf> {
    pqvcs_cli_core::executable::current_git_executable_override()
}

pub(crate) fn has_executable_override() -> bool {
    current_executable_override().is_some()
}

pub(crate) fn effective_ord_git() -> Option<OsString> {
    current_executable_override()
        .map(PathBuf::into_os_string)
        .or_else(|| pqvcs_cli_core::env::var_os("ORD_GIT"))
}

pub(crate) fn effective_ord_git_bytes() -> Option<Vec<u8>> {
    effective_ord_git().map(|value| value.as_encoded_bytes().to_vec())
}

impl ExecutableEnvKey {
    fn current() -> Self {
        Self {
            ord_git: effective_ord_git(),
            path: pqvcs_cli_core::env::var_os("PATH"),
            pathext: pqvcs_cli_core::env::var_os("PATHEXT"),
            msystem: pqvcs_cli_core::env::var_os("MSYSTEM"),
        }
    }
}

type ExecutableCache = BTreeMap<ExecutableEnvKey, PathBuf>;

/// Verified Git versions cached per resolved executable path for this process.
static VERIFIED_VERSIONS: Mutex<VersionCache> = Mutex::new(BTreeMap::new());
/// Resolved Git executable paths cached per environment key for this process.
static SELECTED_EXECUTABLES: Mutex<ExecutableCache> = Mutex::new(BTreeMap::new());

fn cached_process_version(exe: &Path) -> Option<GitVersion> {
    VERIFIED_VERSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(exe)
        .copied()
}

fn cache_process_version(exe: PathBuf, version: GitVersion) {
    VERIFIED_VERSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(exe, version);
}

impl Git {
    /// Finds a supported Git binary for the repository at `root`.
    pub fn find(root: &Path) -> Result<Git, Unavailable> {
        let root =
            std::path::absolute(root).map_err(|_| Unavailable("repository root unavailable"))?;
        let root = strip_windows_verbatim_prefix(&root).into_owned();
        let exe = selected_executable().ok_or(Unavailable("git not found"))?;
        let cached_version = cached_process_version(&exe)
            .or_else(|| crate::git::config::cached_version(&root, &exe));
        if let Some(version) = cached_version
            && let Some(git) = Self::from_cached_version(root.clone(), exe.clone(), version)
        {
            return Ok(git);
        }
        Self::find_without_config_cache(root, exe)
    }

    /// Constructs a [`Git`] handle from a version validated by a caller's
    /// `config-cache` check, without re-reading `config-cache` or invoking Git.
    pub(crate) fn from_cached_version(
        root: PathBuf,
        exe: PathBuf,
        version: GitVersion,
    ) -> Option<Git> {
        if version < MINIMUM_VERSION {
            return None;
        }
        if cached_process_version(&exe).is_some_and(|cached| cached != version) {
            return None;
        }
        cache_process_version(exe.clone(), version);
        let root = strip_windows_verbatim_prefix(&root).into_owned();
        let (git_dir, common_dir) = resolve_git_and_common_dir(&root);
        Some(Git {
            exe,
            version,
            git_dir,
            common_dir,
            work_tree: root,
        })
    }

    /// Resolves and verifies a [`Git`] handle for `root` and `exe` using the
    /// in-process version cache or `git version`, without reading `config-cache`.
    pub(crate) fn find_without_config_cache(
        root: PathBuf,
        exe: PathBuf,
    ) -> Result<Git, Unavailable> {
        let root = strip_windows_verbatim_prefix(&root).into_owned();
        let (git_dir, common_dir) = resolve_git_and_common_dir(&root);
        if let Some(version) = cached_process_version(&exe)
            && version >= MINIMUM_VERSION
        {
            return Ok(Git {
                exe,
                version,
                git_dir,
                common_dir,
                work_tree: root,
            });
        }
        let git = Git {
            exe,
            version: (0, 0, 0),
            git_dir,
            common_dir,
            work_tree: root,
        };
        let output = git
            .run(&[OsStr::new("version")], b"")
            .map_err(|_| Unavailable("git version failed"))?;
        let version = parse_version(&output).ok_or(Unavailable("unrecognized git version"))?;
        if version < MINIMUM_VERSION {
            return Err(Unavailable("git older than 2.34"));
        }
        cache_process_version(git.exe.clone(), version);
        Ok(Git { version, ..git })
    }

    /// The repository's per-worktree Git directory.
    pub fn git_dir(&self) -> &Path {
        &self.git_dir
    }

    /// The repository's shared common Git directory (equal to [`Self::git_dir`]
    /// for primary repositories, and the main `.git` directory for linked
    /// worktrees).
    pub fn common_dir(&self) -> &Path {
        &self.common_dir
    }

    /// The repository's working tree directory.
    pub fn work_tree(&self) -> &Path {
        &self.work_tree
    }

    /// Runs one remote Git transport command (`fetch`, `push`, `lfs`, or
    /// `submodule`) with inherited stdio so progress, remote hooks, pull
    /// request links, and interactive authentication prompts reach the user.
    ///
    /// Keeps [`REMOVED_ENVIRONMENT`] scrubbing and [`HOOKS_OVERRIDE`] active,
    /// and only disables `GIT_TERMINAL_PROMPT` when standard input is not a
    /// terminal.
    pub fn run_interactive(&self, args: &[&OsStr]) -> Result<(), CliError> {
        self.run_interactive_inner(args, io::stdin().is_terminal(), false)
    }

    #[cfg(unix)]
    #[doc(hidden)]
    pub fn run_interactive_with_tty(
        &self,
        args: &[&OsStr],
        stdin_is_tty: bool,
    ) -> Result<(), CliError> {
        self.run_interactive_inner(args, stdin_is_tty, false)
    }

    #[cfg(unix)]
    #[doc(hidden)]
    pub fn run_interactive_with_hooks_and_tty(
        &self,
        args: &[&OsStr],
        stdin_is_tty: bool,
    ) -> Result<(), CliError> {
        self.run_interactive_inner(args, stdin_is_tty, true)
    }

    fn run_interactive_inner(
        &self,
        args: &[&OsStr],
        stdin_is_tty: bool,
        allow_hooks: bool,
    ) -> Result<(), CliError> {
        let mut command = Command::new(&self.exe);
        command
            .arg(prefixed_os("--git-dir=", &self.git_dir))
            .arg(prefixed_os("--work-tree=", &self.work_tree));
        if !allow_hooks {
            command.args(["-c", HOOKS_OVERRIDE]);
        }
        command
            .args(args)
            .current_dir(&self.work_tree)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment_interactive(&mut command, stdin_is_tty);
        let name = command_name(args);
        let mut child =
            spawn_command(&mut command).map_err(|e| git_error(&name, None, e.to_string()))?;
        let status = child
            .wait()
            .map_err(|e| git_error(&name, None, e.to_string()))?;
        if !status.success() {
            return Err(git_error(&name, status.code(), "see Git output above"));
        }
        Ok(())
    }

    /// Runs `git clone` with inherited stdio from `cwd` without `--git-dir` or
    /// `--work-tree`, keeping [`REMOVED_ENVIRONMENT`] scrubbing and
    /// [`HOOKS_OVERRIDE`] active.
    pub fn run_clone_interactive(&self, cwd: &Path, args: &[&OsStr]) -> Result<(), CliError> {
        let stdin_is_tty = io::stdin().is_terminal();
        let mut command = Command::new(&self.exe);
        command
            .args(["-c", HOOKS_OVERRIDE])
            .args(args)
            .current_dir(cwd)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment_interactive(&mut command, stdin_is_tty);
        let name = command_name(args);
        let mut child =
            spawn_command(&mut command).map_err(|e| git_error(&name, None, e.to_string()))?;
        let status = child
            .wait()
            .map_err(|e| git_error(&name, None, e.to_string()))?;
        if !status.success() {
            return Err(git_error(&name, status.code(), "see Git output above"));
        }
        Ok(())
    }

    /// Runs `git clone` with captured stdio from `cwd` without `--git-dir` or
    /// `--work-tree`, keeping [`REMOVED_ENVIRONMENT`] scrubbing and
    /// [`HOOKS_OVERRIDE`] active (used when `--json` is requested).
    pub fn run_clone(&self, cwd: &Path, args: &[&OsStr]) -> Result<Vec<u8>, CliError> {
        let mut command = Command::new(&self.exe);
        command
            .args(["-c", HOOKS_OVERRIDE])
            .args(args)
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment_interactive(&mut command, false);
        let name = command_name(args);
        execute(command, &name, b"")
    }

    /// Runs one Git command, writing `stdin` and returning its standard output.
    pub fn run(&self, args: &[&OsStr], stdin: &[u8]) -> Result<Vec<u8>, CliError> {
        let mut command = self.command(args);
        command
            .stdin(if stdin.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let name = command_name(args);
        execute(command, &name, stdin)
    }

    /// Runs one Git command on the same repository, with `work_tree` as the
    /// work tree and current directory and `index` as the index file. The
    /// real work tree is in [`WORK_TREE_ENV`].
    pub fn run_in(
        &self,
        work_tree: &Path,
        index: &Path,
        args: &[&OsStr],
        stdin: &[u8],
    ) -> Result<Vec<u8>, CliError> {
        let index = strip_windows_verbatim_prefix(index);
        let mut command = self.command_in(work_tree, args);
        command
            .env("GIT_INDEX_FILE", index.as_ref())
            .env(WORK_TREE_ENV, &self.work_tree)
            .stdin(if stdin.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let name = command_name(args);
        execute(command, &name, stdin)
    }

    /// Starts a Git child for batch requests.
    pub fn batch(&self, args: &[&OsStr]) -> Result<Batch, CliError> {
        let name = command_name(args);
        let command = self.command(args);
        spawn_batch(command, &name)
    }

    /// Starts a Git child for batch requests on the same repository, with
    /// `work_tree` as the work tree and current directory and `index` as the
    /// index file. The real work tree is in [`WORK_TREE_ENV`].
    pub fn batch_in(
        &self,
        work_tree: &Path,
        index: &Path,
        args: &[&OsStr],
    ) -> Result<Batch, CliError> {
        let name = command_name(args);
        let index = strip_windows_verbatim_prefix(index);
        let mut command = self.command_in(work_tree, args);
        command
            .env("GIT_INDEX_FILE", index.as_ref())
            .env(WORK_TREE_ENV, &self.work_tree);
        spawn_batch(command, &name)
    }

    /// The resolved Git executable path.
    #[doc(hidden)]
    pub fn exe(&self) -> &Path {
        &self.exe
    }

    /// The version read from this Git executable.
    #[doc(hidden)]
    pub fn version(&self) -> (u32, u32, u32) {
        self.version
    }

    /// Runs Git's repository discovery in the work tree, without naming the
    /// repository, so Git applies its `safe.directory` ownership check and
    /// confirms discovery resolves to the expected local `.git` directory.
    #[doc(hidden)]
    pub fn check_discovery(&self) -> Result<(), CliError> {
        let args = [OsStr::new("rev-parse"), OsStr::new("--absolute-git-dir")];
        let mut command = Command::new(&self.exe);
        command
            .args(args)
            .current_dir(&self.work_tree)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        let stdout = match execute(command, "rev-parse", b"") {
            Ok(stdout) => stdout,
            Err(CliError::Git { stderr, .. })
                if stderr.to_ascii_lowercase().contains("dubious ownership") =>
            {
                return Err(CliError::GitOwnershipRefused(stderr));
            }
            Err(error) => return Err(error),
        };
        let trimmed = stdout.strip_suffix(b"\n").unwrap_or(&stdout);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        if trimmed.is_empty() || trimmed.contains(&b'\n') || trimmed.contains(&0) {
            return Err(CliError::GitData(
                "git rev-parse --absolute-git-dir returned an invalid path",
            ));
        }
        let discovered = discovery_path_from_bytes(trimmed)?;
        let expected = fs::canonicalize(&self.git_dir).map_err(|_| {
            CliError::NotColocatable("expected local .git directory could not be resolved")
        })?;
        let actual = fs::canonicalize(&discovered)
            .map_err(|_| CliError::GitData("discovered Git directory could not be resolved"))?;
        if actual != expected {
            return Err(CliError::NotColocatable(
                "Git discovered a repository outside the local .git directory",
            ));
        }
        Ok(())
    }

    /// Reads effective `core.hooksPath` for this repository without applying
    /// [`HOOKS_OVERRIDE`], so opt-in `pre-commit` hook bridging honors the
    /// user's and repository's configured hooks directory while internal Git
    /// plumbing keeps hooks disabled.
    pub(crate) fn read_hooks_path(&self) -> Result<GitHooksPath, CliError> {
        crate::git::config::check_repo_config_regular(
            &self.git_dir,
            crate::git::colocate::is_colocated_at(&self.work_tree),
        )?;
        self.check_discovery()?;
        let mut command = Command::new(&self.exe);
        command
            .arg(prefixed_os("--git-dir=", &self.git_dir))
            .arg(prefixed_os("--work-tree=", &self.work_tree))
            .args(["config", "--path", "-z", "--get", "core.hooksPath"])
            .current_dir(&self.work_tree)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        let child =
            spawn_command(&mut command).map_err(|e| git_error("config", None, e.to_string()))?;
        let output = child
            .wait_with_output()
            .map_err(|e| git_error("config", None, e.to_string()))?;
        if output.status.code() == Some(1) && output.stderr.is_empty() {
            return Ok(GitHooksPath::Unset);
        }
        if !output.status.success() {
            return Err(git_error(
                "config",
                output.status.code(),
                String::from_utf8_lossy(cut_stderr(&output.stderr)).into_owned(),
            ));
        }
        let raw = output
            .stdout
            .strip_suffix(&[0])
            .unwrap_or(output.stdout.as_slice());
        if raw.is_empty() {
            return Ok(GitHooksPath::Disabled);
        }
        let path = hooks_path_from_bytes(raw)?;
        let resolved = if path.is_absolute() {
            path
        } else {
            self.work_tree.join(path)
        };
        Ok(GitHooksPath::Custom(resolved))
    }

    /// Runs `git init -q <args> <dir>` with the hook override. Unlike
    /// [`Git::run`], it names no repository, because `init` creates `dir`.
    pub(crate) fn init(&self, args: &[&OsStr], dir: &Path) -> Result<(), CliError> {
        let dir = strip_windows_verbatim_prefix(dir);
        let mut command = Command::new(&self.exe);
        command
            .args(["-c", HOOKS_OVERRIDE])
            .args(["init", "-q"])
            .args(args)
            .arg(dir.as_ref())
            .current_dir(&self.work_tree)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        execute(command, "init", b"").map(|_| ())
    }

    /// Resolves `HEAD` to its full commit hex string using this repository's
    /// configured Git binary with [`REMOVED_ENVIRONMENT`] scrubbed and
    /// [`HOOKS_OVERRIDE`] active.
    pub fn rev_parse_head(&self) -> Result<String, CliError> {
        let stdout = self.run(
            &[
                OsStr::new("rev-parse"),
                OsStr::new("--verify"),
                OsStr::new("HEAD"),
            ],
            b"",
        )?;
        Ok(String::from_utf8_lossy(&stdout).trim().to_owned())
    }

    /// Creates a detached linked Git worktree at `ws_root` checked out to
    /// `commit_hex`, using this repository's configured Git binary with
    /// [`REMOVED_ENVIRONMENT`] scrubbed and [`HOOKS_OVERRIDE`] active.
    pub fn worktree_add(&self, ws_root: &Path, commit_hex: &str) -> Result<(), CliError> {
        let work_tree = strip_windows_verbatim_prefix(&self.work_tree);
        let ws_root = strip_windows_verbatim_prefix(ws_root);
        let mut command = Command::new(&self.exe);
        command
            .arg("-C")
            .arg(work_tree.as_ref())
            .args(["-c", HOOKS_OVERRIDE])
            .args(["worktree", "add", "--detach"])
            .arg(ws_root.as_ref())
            .arg(commit_hex)
            .current_dir(work_tree.as_ref())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        execute(command, "worktree", b"").map(|_| ())
    }

    /// Force-removes a linked Git worktree at `ws_root`, using this
    /// repository's configured Git binary with [`REMOVED_ENVIRONMENT`]
    /// scrubbed and [`HOOKS_OVERRIDE`] active.
    pub fn worktree_remove(&self, ws_root: &Path) -> Result<(), CliError> {
        let work_tree = strip_windows_verbatim_prefix(&self.work_tree);
        let ws_root = strip_windows_verbatim_prefix(ws_root);
        let mut command = Command::new(&self.exe);
        command
            .arg("-C")
            .arg(work_tree.as_ref())
            .args(["-c", HOOKS_OVERRIDE])
            .args(["worktree", "remove", "--force"])
            .arg(ws_root.as_ref())
            .current_dir(work_tree.as_ref())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        execute(command, "worktree", b"").map(|_| ())
    }

    /// Builds a command with the repository boundary and hook override before
    /// every plumbing command.
    fn command(&self, args: &[&OsStr]) -> Command {
        self.command_in(&self.work_tree, args)
    }

    fn command_in(&self, work_tree: &Path, args: &[&OsStr]) -> Command {
        let work_tree = strip_windows_verbatim_prefix(work_tree);
        let mut command = Command::new(&self.exe);
        command
            .arg(prefixed_os("--git-dir=", &self.git_dir))
            .arg(prefixed_os("--work-tree=", work_tree.as_ref()))
            .args(["-c", HOOKS_OVERRIDE])
            .args(args)
            .current_dir(work_tree.as_ref());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        command
    }
}

/// Seeds the in-process selected-executable cache for the current environment
/// selection key when warm `config-cache` validation confirms `exe`.
pub(crate) fn cache_selected_executable(exe: PathBuf) {
    let key = ExecutableEnvKey::current();
    SELECTED_EXECUTABLES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, exe);
}

/// The Git executable the next lookup would use, resolved like [`Git::find`]
/// resolves it, without starting the executable. Positive results are cached
/// per environment selection key for this process.
#[doc(hidden)]
pub fn selected_executable() -> Option<PathBuf> {
    let key = ExecutableEnvKey::current();
    if let Some(cached) = SELECTED_EXECUTABLES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .cloned()
    {
        return Some(cached);
    }
    let resolved = select_executable().map(|path| resolved_path(&path))?;
    SELECTED_EXECUTABLES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, resolved.clone());
    Some(resolved)
}

/// Parses the first three dot-separated numbers after `git version `.
pub(crate) fn parse_version(output: &[u8]) -> Option<(u32, u32, u32)> {
    let text = std::str::from_utf8(output).ok()?.trim();
    let rest = text.strip_prefix("git version ")?;
    let mut parts = rest.split('.');
    let major = digits_only(parts.next()?)?;
    let minor = digits_only(parts.next()?)?;
    let patch = digits_prefix(parts.next()?)?;
    Some((major, minor, patch))
}

/// Spawns `command`, retrying `ETXTBSY` briefly during parallel Unix unit tests
/// where another thread's `fork()` can transiently inherit a newly written
/// fake-Git script's writable file descriptor until its child calls `execve()`.
#[cfg(all(debug_assertions, unix))]
fn spawn_command(command: &mut Command) -> io::Result<Child> {
    for attempt in 0..8 {
        match command.spawn() {
            Ok(child) => return Ok(child),
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && attempt < 7 => {
                std::thread::sleep(std::time::Duration::from_millis(2 << attempt.min(3)));
            }
            Err(e) => return Err(e),
        }
    }
    command.spawn()
}

#[cfg(not(all(debug_assertions, unix)))]
fn spawn_command(command: &mut Command) -> io::Result<Child> {
    command.spawn()
}

/// Spawns a configured batch Git command with piped stdin/stdout and null stderr.
fn spawn_batch(mut command: Command, name: &str) -> Result<Batch, CliError> {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child =
        spawn_command(&mut command).map_err(|e| git_error(name, None, e.to_string()))?;
    let Some(stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(git_error(name, None, "Git child stdin was not piped"));
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(git_error(name, None, "Git child stdout was not piped"));
    };
    Ok(Batch::new(child, stdin, stdout))
}

/// Runs a configured command with input on its stdin and returns stdout.
fn execute(mut command: Command, name: &str, stdin: &[u8]) -> Result<Vec<u8>, CliError> {
    let mut child =
        spawn_command(&mut command).map_err(|e| git_error(name, None, e.to_string()))?;
    let (output_result, write_result) = match child.stdin.take() {
        Some(mut input) if !stdin.is_empty() => std::thread::scope(|scope| {
            let writer = scope.spawn(move || input.write_all(stdin));
            let output_result = child.wait_with_output();
            let write_result = writer.join();
            (output_result, write_result)
        }),
        input => {
            drop(input);
            (child.wait_with_output(), Ok(Ok(())))
        }
    };
    let output = output_result.map_err(|e| git_error(name, None, e.to_string()))?;
    if !output.status.success() {
        return Err(git_error(
            name,
            output.status.code(),
            String::from_utf8_lossy(cut_stderr(&output.stderr)).into_owned(),
        ));
    }
    match write_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => {}
        Ok(Err(e)) => return Err(git_error(name, output.status.code(), e.to_string())),
        Err(_) => {
            return Err(git_error(
                name,
                output.status.code(),
                "Git stdin writer failed",
            ));
        }
    }
    Ok(output.stdout)
}

/// The first 4 KiB of Git's error output.
fn cut_stderr(stderr: &[u8]) -> &[u8] {
    stderr
        .get(..STDERR_LIMIT.min(stderr.len()))
        .unwrap_or(stderr)
}

/// Converts bytes returned by `git rev-parse --absolute-git-dir` to a host path.
fn discovery_path_from_bytes(bytes: &[u8]) -> Result<PathBuf, CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(PathBuf::from(OsString::from_vec(bytes.to_vec())))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes.to_vec())
            .map(PathBuf::from)
            .map_err(|_| CliError::GitData("non-UTF-8 Git path"))
    }
}

/// Converts raw Git config path bytes into a [`PathBuf`].
fn hooks_path_from_bytes(bytes: &[u8]) -> Result<PathBuf, CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(PathBuf::from(OsString::from_vec(bytes.to_vec())))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes.to_vec())
            .map(PathBuf::from)
            .map_err(|_| CliError::GitData("non-UTF-8 core.hooksPath"))
    }
}

/// Builds one `--option=<path>` argument without requiring the path to be UTF-8.
fn prefixed_os(prefix: &str, path: &Path) -> OsString {
    let simplified = strip_windows_verbatim_prefix(path);
    let mut out = OsString::from(prefix);
    out.push(simplified.as_os_str());
    out
}

/// Removes every environment variable that can redirect Git, and the agent key.
fn scrub_environment(command: &mut Command) {
    for variable in REMOVED_ENVIRONMENT {
        command.env_remove(variable);
    }
    command.env("GIT_TERMINAL_PROMPT", "0");
    command.env("LC_ALL", "C");
}

/// Removes every environment variable that can redirect Git and the agent key,
/// while allowing interactive terminal prompts when standard input is a TTY.
fn scrub_environment_interactive(command: &mut Command, stdin_is_tty: bool) {
    for variable in REMOVED_ENVIRONMENT {
        command.env_remove(variable);
    }
    if !stdin_is_tty {
        command.env("GIT_TERMINAL_PROMPT", "0");
    }
}

/// The variable holding the real work tree for commands from [`Git::run_in`].
#[doc(hidden)]
pub const WORK_TREE_ENV: &str = "ORD_WORK_TREE";

/// The command name used in errors: the first plumbing argument, after any
/// leading `-c <setting>` pairs.
fn command_name(mut args: &[&OsStr]) -> String {
    while let [flag, _, rest @ ..] = args {
        if *flag != "-c" {
            break;
        }
        args = rest;
    }
    args.iter()
        .copied()
        .find(|arg| *arg != "--no-replace-objects")
        .map_or_else(
            || "git".to_owned(),
            |arg| arg.to_string_lossy().into_owned(),
        )
}

/// A [`CliError::Git`] with stderr already limited and UTF-8-lossy. The error
/// type applies `display::escape` when it is shown.
fn git_error(command: &str, status: Option<i32>, stderr: impl Into<String>) -> CliError {
    let stderr = stderr.into();
    let cut = cut_stderr(stderr.as_bytes());
    CliError::Git {
        command: command.to_owned(),
        status,
        stderr: String::from_utf8_lossy(cut).into_owned(),
    }
}

/// Selects an explicit thread-local override, else `ORD_GIT`, else `git` on PATH.
fn select_executable() -> Option<PathBuf> {
    if let Some(path) = current_executable_override() {
        return pqvcs_cli_core::executable::is_executable(&path).then_some(path);
    }
    if let Some(custom) = pqvcs_cli_core::env::var_os("ORD_GIT") {
        let path = PathBuf::from(custom);
        return pqvcs_cli_core::executable::is_executable(&path).then_some(path);
    }
    find_on_path()
}

/// Finds `git` on PATH, with Windows executable extensions and `Git\cmd\git.exe`
/// trampoline unwrapping when needed.
pub fn find_on_path() -> Option<PathBuf> {
    let candidate = pqvcs_cli_core::executable::find_on_path(OsStr::new("git"))?;
    #[cfg(windows)]
    let candidate = if let Some(path) = pqvcs_cli_core::env::var_os("PATH") {
        unwrap_cmd_trampoline(candidate, &path)
    } else {
        candidate
    };
    Some(candidate)
}

/// Whether `sh.exe` is already reachable on `path`.
#[cfg(any(windows, debug_assertions))]
fn has_sh_on_path(path: &OsStr) -> bool {
    std::env::split_paths(path)
        .any(|directory| pqvcs_cli_core::executable::is_executable(&directory.join("sh.exe")))
}

/// Git for Windows' `Git\cmd\git.exe` is a small trampoline that starts
/// the real binary below the installation root. Use that binary directly
/// when it is present; an explicit `ORD_GIT` path never reaches this helper.
///
/// The trampoline also puts Git's bundled `usr\bin` (and so `sh`) on the
/// child's PATH. The real binary only does that itself when `MSYSTEM` is
/// unset or empty, so keep the trampoline when `MSYSTEM` is set unless
/// `sh.exe` is already on `PATH`; otherwise filters and other shell commands
/// could fail to find `sh`.
#[cfg(any(windows, debug_assertions))]
#[doc(hidden)]
pub fn unwrap_cmd_trampoline(candidate: PathBuf, path: &OsStr) -> PathBuf {
    if pqvcs_cli_core::env::var_os("MSYSTEM").is_some_and(|value| !value.is_empty())
        && !has_sh_on_path(path)
    {
        return candidate;
    }
    let name_matches = candidate
        .file_name()
        .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("git.exe"));
    let cmd = candidate.parent();
    let cmd_matches = cmd
        .and_then(|dir| dir.file_name())
        .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("cmd"));
    let Some(root) = cmd.and_then(|dir| dir.parent()) else {
        return candidate;
    };
    if !name_matches || !cmd_matches {
        return candidate;
    }
    for real in [
        root.join("mingw64").join("bin").join("git.exe"),
        root.join("bin").join("git.exe"),
    ] {
        if pqvcs_cli_core::executable::is_executable(&real) {
            return real;
        }
    }
    candidate
}

/// The resolved form of an executable path used as a cache key.
#[doc(hidden)]
pub fn resolved_path(path: &Path) -> PathBuf {
    fs::canonicalize(path)
        .or_else(|_| std::path::absolute(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

/// Parses an all-digit decimal number.
fn digits_only(text: &str) -> Option<u32> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// Parses the decimal digits at the start of `text`.
fn digits_prefix(text: &str) -> Option<u32> {
    let end = text
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(text.len());
    (end != 0)
        .then(|| text.get(..end).and_then(|digits| digits.parse().ok()))
        .flatten()
}

#[cfg(debug_assertions)]
#[allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]
pub mod test_support;

mod hooks;
