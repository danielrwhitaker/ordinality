//! Explicit directory and presentation context for running an `ord` command.

use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pqvcs_cli_core::executable::{override_git_executable, GitExecutableGuard};
use pqvcs_cli_core::keys::{
    device_key_store, signer_with_credentials_and_notice, AgentCredentials, LazySigner, Signer,
    VerifiedKeyStore, AGENT_KEY_VAR, AGENT_RUN_VAR,
};
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::error::CliError;
use crate::term::Presentation;

/// Shared in-memory byte buffer used by [`RunContext`] to capture stdout or
/// stderr during in-process execution.
#[derive(Debug, Clone, Default)]
pub struct OutputBuffer {
    bytes: Arc<Mutex<Vec<u8>>>,
}

impl OutputBuffer {
    /// Creates an empty capture buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloned handle to the underlying shared capture buffer.
    pub fn shared_buffer(&self) -> Arc<Mutex<Vec<u8>>> {
        Arc::clone(&self.bytes)
    }

    /// Drains and returns all captured bytes.
    pub fn take_bytes(&self) -> Vec<u8> {
        match self.bytes.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        }
    }

    fn append(&self, data: &[u8]) {
        match self.bytes.lock() {
            Ok(mut guard) => guard.extend_from_slice(data),
            Err(poisoned) => poisoned.into_inner().extend_from_slice(data),
        }
    }
}

impl PartialEq for OutputBuffer {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for OutputBuffer {}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OutputSink {
    Stdout,
    Stderr,
    Buffer(OutputBuffer),
}

impl OutputSink {
    fn write_all_and_flush(&self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Stdout => {
                let mut out = io::stdout().lock();
                out.write_all(bytes).and_then(|()| out.flush())
            }
            Self::Stderr => {
                let mut err = io::stderr().lock();
                err.write_all(bytes).and_then(|()| err.flush())
            }
            Self::Buffer(buf) => {
                buf.append(bytes);
                Ok(())
            }
        }
    }
}

/// [`io::Write`] adapter targeting a [`RunContext`] stdout or stderr sink.
#[derive(Debug, Clone)]
pub struct SinkWriter {
    sink: OutputSink,
}

impl Write for SinkWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &self.sink {
            OutputSink::Stdout => io::stdout().lock().write(buf),
            OutputSink::Stderr => io::stderr().lock().write(buf),
            OutputSink::Buffer(buffer) => {
                buffer.append(buf);
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &self.sink {
            OutputSink::Stdout => io::stdout().lock().flush(),
            OutputSink::Stderr => io::stderr().lock().flush(),
            OutputSink::Buffer(_) => Ok(()),
        }
    }
}

/// Explicit directory, key-store, agent-credential, and Git-executable context
/// for running an `ord` command without mutating the process working directory
/// (`std::env::set_current_dir`) or process-global environment variables.
///
/// - Default (neither `-C` nor `-R`): `repo_dir` and `external_dir` both equal
///   the caller's current directory; child commands inherit the caller's cwd.
/// - `-C <path>` (repeatable, Git-style): resolves each path relative to the
///   previous directory, validates that each step is an existing directory, and
///   uses that directory for repository discovery, repository-relative paths,
///   external paths, and `ord agent` child working directory.
/// - `-R` / `--repository <path>` (Jujutsu-style): validates and uses the
///   target directory for repository discovery and repository-relative paths,
///   while preserving the caller's current directory for external paths (such
///   as proof bundle outputs and `PQVCS_KEY_DIR`) and `ord agent` child
///   working directory.
/// - Key store, agent credentials, and Git executable default to `None`, which
///   falls back to [`KeyStore::device_default`], process-global `ORD_AGENT_RUN`
///   / `ORD_AGENT_KEY`, and `ORD_GIT` / `PATH` lookup. Explicit agent
///   credentials are redacted in `Debug` output and keep secret key text in
///   [`zeroize::Zeroizing`] buffers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunContext {
    repo_dir: PathBuf,
    external_dir: PathBuf,
    child_dir: Option<PathBuf>,
    presentation: Presentation,
    stdout: OutputSink,
    stderr: OutputSink,
    lock_timeout: Option<Duration>,
    command_label: Option<&'static str>,
    key_store_dir: Option<PathBuf>,
    agent_credentials: Option<AgentCredentials>,
    git_executable: Option<PathBuf>,
}

impl RunContext {
    /// Builds a context from the process's current working directory with no
    /// `-C` or `-R` overrides.
    pub fn current() -> Result<Self, CliError> {
        Self::resolve(&[], None)
    }

    /// Builds a lightweight context with the given [`Presentation`] and
    /// standard output/error sinks without querying the process working
    /// directory (`std::env::current_dir`).
    ///
    /// Intended only for commands (such as `ord version`) that never read
    /// [`Self::repo_dir`] or [`Self::external_dir`].
    pub fn without_directory(presentation: Presentation) -> Self {
        Self {
            repo_dir: PathBuf::new(),
            external_dir: PathBuf::new(),
            child_dir: None,
            presentation,
            stdout: OutputSink::Stdout,
            stderr: OutputSink::Stderr,
            lock_timeout: None,
            command_label: None,
            key_store_dir: None,
            agent_credentials: None,
            git_executable: None,
        }
    }

    /// Resolves a context from global `-C` directories and/or `-R`/`--repository`
    /// without calling `std::env::set_current_dir`.
    pub fn resolve(directories: &[PathBuf], repository: Option<&Path>) -> Result<Self, CliError> {
        let caller_cwd = std::env::current_dir().map_err(|source| CliError::Io {
            path: PathBuf::from("<current directory>"),
            source,
        })?;
        Self::resolve_from(&caller_cwd, directories, repository)
    }

    /// Resolves a context starting from an explicit caller working directory.
    pub fn resolve_from(
        caller_cwd: &Path,
        directories: &[PathBuf],
        repository: Option<&Path>,
    ) -> Result<Self, CliError> {
        if !directories.is_empty() && repository.is_some() {
            return Err(KernelError::InvalidParams(
                "-C and -R/--repository cannot be used together",
            )
            .into());
        }
        let caller_abs = if pqvcs_cli_core::repo::is_clean_absolute_path(caller_cwd) {
            caller_cwd.to_path_buf()
        } else {
            std::path::absolute(caller_cwd).map_err(|source| CliError::Io {
                path: caller_cwd.to_path_buf(),
                source,
            })?
        };
        if !directories.is_empty() {
            let mut effective = caller_abs;
            for dir in directories {
                effective = if dir.is_absolute() {
                    dir.clone()
                } else {
                    effective.join(dir)
                };
                ensure_existing_dir(&effective)?;
            }
            let effective = std::path::absolute(&effective).map_err(|source| CliError::Io {
                path: effective,
                source,
            })?;
            return Ok(Self {
                repo_dir: effective.clone(),
                external_dir: effective.clone(),
                child_dir: Some(effective),
                presentation: Presentation::plain(),
                stdout: OutputSink::Stdout,
                stderr: OutputSink::Stderr,
                lock_timeout: None,
                command_label: None,
                key_store_dir: None,
                agent_credentials: None,
                git_executable: None,
            });
        }
        if let Some(repo_path) = repository {
            let candidate = if repo_path.is_absolute() {
                repo_path.to_path_buf()
            } else {
                caller_abs.join(repo_path)
            };
            ensure_existing_dir(&candidate)?;
            let repo_dir = std::path::absolute(&candidate).map_err(|source| CliError::Io {
                path: candidate,
                source,
            })?;
            return Ok(Self {
                repo_dir,
                external_dir: caller_abs,
                child_dir: None,
                presentation: Presentation::plain(),
                stdout: OutputSink::Stdout,
                stderr: OutputSink::Stderr,
                lock_timeout: None,
                command_label: None,
                key_store_dir: None,
                agent_credentials: None,
                git_executable: None,
            });
        }
        Ok(Self {
            repo_dir: caller_abs.clone(),
            external_dir: caller_abs,
            child_dir: None,
            presentation: Presentation::plain(),
            stdout: OutputSink::Stdout,
            stderr: OutputSink::Stderr,
            lock_timeout: None,
            command_label: None,
            key_store_dir: None,
            agent_credentials: None,
            git_executable: None,
        })
    }

    /// Directory passed to [`crate::repo::Repo::open`] for repository discovery.
    pub fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }

    /// Effective working directory for resolving repository-relative paths.
    pub fn work_dir(&self) -> &Path {
        &self.repo_dir
    }

    /// Base directory for resolving external file paths (caller cwd under
    /// default and `-R`; effective `-C` directory under `-C`).
    pub fn external_dir(&self) -> &Path {
        &self.external_dir
    }

    /// Working directory override for `ord agent` child commands (`Some` under
    /// `-C`, `None` otherwise so the child inherits the caller's cwd).
    pub fn child_dir(&self) -> Option<&Path> {
        self.child_dir.as_deref()
    }

    /// Resolves an external path against [`Self::external_dir`] when relative.
    pub fn resolve_external(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.external_dir.join(path)
        }
    }

    /// Attaches resolved terminal presentation settings to this run context.
    pub fn with_presentation(mut self, presentation: Presentation) -> Self {
        self.presentation = presentation;
        self
    }

    /// Enables or disables machine-readable JSON output on this run context.
    pub const fn with_json(mut self, json: bool) -> Self {
        self.presentation = if json {
            Presentation::json()
        } else {
            Presentation {
                json: false,
                ..self.presentation
            }
        };
        self
    }

    /// Resolved terminal presentation settings (color, pager, timestamp format, and JSON mode).
    pub const fn presentation(&self) -> Presentation {
        self.presentation
    }

    /// Whether machine-readable JSON output (`--json`) is active.
    pub const fn is_json(&self) -> bool {
        self.presentation.json
    }

    /// Attaches explicit in-memory capture buffers for stdout and stderr.
    pub fn with_output_buffers(mut self, stdout: OutputBuffer, stderr: OutputBuffer) -> Self {
        self.stdout = OutputSink::Buffer(stdout);
        self.stderr = OutputSink::Buffer(stderr);
        self
    }

    /// Returns whether the configured stdout sink is an interactive terminal.
    /// Captured in-memory sinks always report `false` so styling matches piped output.
    pub fn stdout_is_terminal(&self) -> bool {
        matches!(self.stdout, OutputSink::Stdout) && io::stdout().is_terminal()
    }

    /// Returns whether the configured stderr sink is an interactive terminal.
    /// Captured in-memory sinks always report `false` so progress output matches piped output.
    pub fn stderr_is_terminal(&self) -> bool {
        matches!(self.stderr, OutputSink::Stderr) && io::stderr().is_terminal()
    }

    /// Returns a [`Write`] handle targeting this context's stdout sink.
    pub fn stdout_writer(&self) -> SinkWriter {
        SinkWriter {
            sink: self.stdout.clone(),
        }
    }

    /// Returns a [`Write`] handle targeting this context's stderr sink.
    pub fn stderr_writer(&self) -> SinkWriter {
        SinkWriter {
            sink: self.stderr.clone(),
        }
    }

    /// Writes `text` to stdout as one flushed operation, returning an I/O error
    /// if writing fails.
    pub fn write_stdout(&self, text: &str) -> Result<(), CliError> {
        self.write_stdout_bytes(text.as_bytes())
    }

    /// Writes raw `bytes` to stdout as one flushed operation, returning an I/O
    /// error if writing fails.
    pub fn write_stdout_bytes(&self, bytes: &[u8]) -> Result<(), CliError> {
        self.stdout
            .write_all_and_flush(bytes)
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<standard output>"),
                source,
            })
    }

    /// Writes `text` directly to stdout, ignoring `BrokenPipe` quietly (matching
    /// piped streaming commands such as `ord log | head`).
    pub fn print_stdout(&self, text: &str) -> Result<(), CliError> {
        match self.stdout.write_all_and_flush(text.as_bytes()) {
            Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
                path: PathBuf::from("standard output"),
                source: e,
            }),
            _ => Ok(()),
        }
    }

    /// Writes human-readable `text` directly to stdout unless
    /// `presentation.is_quiet()` is enabled, ignoring `BrokenPipe` quietly.
    pub fn print_human(&self, text: &str) -> Result<(), CliError> {
        if self.presentation.is_quiet() {
            return Ok(());
        }
        self.print_stdout(text)
    }

    /// Writes `text` through a pager when enabled by [`Self::presentation`] and
    /// writing to real process stdout; otherwise writes directly to the stdout sink.
    /// Suppressed when `presentation.is_quiet()` is true.
    pub fn print_paged(&self, text: &str) -> Result<(), CliError> {
        if self.presentation.is_quiet() || text.is_empty() {
            return Ok(());
        }
        if !matches!(self.stdout, OutputSink::Stdout) || !self.presentation.pager {
            return self.print_stdout(text);
        }
        crate::term::print_paged(text, self.presentation)
    }

    /// Writes `text` to stderr (best-effort, matching `eprint!`).
    pub fn write_stderr(&self, text: &str) {
        let _ = self.stderr.write_all_and_flush(text.as_bytes());
    }

    /// Writes `line` followed by a newline to stderr (best-effort, matching `eprintln!`).
    pub fn write_stderr_line(&self, line: &str) {
        let _ = self.stderr.write_all_and_flush(line.as_bytes());
        let _ = self.stderr.write_all_and_flush(b"\n");
    }

    /// Writes a warning line to stderr (best-effort), styling the
    /// `ord: warning:` prefix when interactive stderr color is active.
    pub fn write_warning(&self, text: &str) {
        self.write_stderr_line(&self.presentation.stderr_style().format_warning(text));
    }

    /// Writes an error line to stderr (best-effort), styling the `ord:`
    /// prefix when interactive stderr color is active.
    pub fn write_error(&self, text: &str) {
        self.write_stderr_line(&self.presentation.stderr_style().format_error(text));
    }

    /// Attaches an optional CLI `--lock-timeout` override to this run context.
    pub const fn with_lock_timeout(mut self, lock_timeout: Option<Duration>) -> Self {
        self.lock_timeout = lock_timeout;
        self
    }

    /// CLI `--lock-timeout` override, if provided.
    pub const fn lock_timeout(&self) -> Option<Duration> {
        self.lock_timeout
    }

    /// Attaches the invoked CLI command label (recorded in `.ord/lock.info` on write locks).
    pub const fn with_command_label(mut self, label: &'static str) -> Self {
        self.command_label = Some(label);
        self
    }

    /// Invoked CLI command label, if attached.
    pub const fn command_label(&self) -> Option<&'static str> {
        self.command_label
    }

    /// Opens the repository at [`Self::repo_dir`] using this context's lock
    /// timeout override and command label.
    pub fn open_repo(&self, mode: LockMode) -> Result<Repo, CliError> {
        Repo::open_with_options(self.repo_dir(), mode, self.lock_timeout, self.command_label)
    }

    /// Opens the repository at [`Self::repo_dir`] using this context's lock
    /// timeout override and command label while deferring `.ord/oplog`
    /// ownership verification until [`Repo::verify_oplog_owner`] is called.
    pub fn open_repo_without_oplog_check(&self, mode: LockMode) -> Result<Repo, CliError> {
        Repo::open_without_oplog_check_with_options(
            self.repo_dir(),
            mode,
            self.lock_timeout,
            self.command_label,
        )
    }

    /// Attaches an explicit device key-store directory, bypassing
    /// [`KeyStore::device_default`] environment lookup.
    pub fn with_key_store_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.key_store_dir = Some(dir.into());
        self
    }

    /// Attaches an explicit [`KeyStore`] by recording its directory, bypassing
    /// [`KeyStore::device_default`] environment lookup.
    pub fn with_key_store(mut self, store: &KeyStore) -> Self {
        self.key_store_dir = Some(store.dir().to_path_buf());
        self
    }

    /// Explicit key-store directory override, if configured.
    pub fn key_store_dir(&self) -> Option<&Path> {
        self.key_store_dir.as_deref()
    }

    /// Resolves the [`KeyStore`] for this run context, using the explicit
    /// directory override when set and falling back to
    /// [`pqvcs_cli_core::keys::device_key_store`] otherwise.
    pub fn key_store(&self) -> Result<KeyStore, CliError> {
        match &self.key_store_dir {
            Some(dir) => Ok(KeyStore::file(dir.clone())),
            None => Ok(device_key_store()?),
        }
    }

    /// Attaches explicit agent credentials, bypassing process-global
    /// `ORD_AGENT_RUN` and `ORD_AGENT_KEY` environment lookup.
    pub fn with_agent_credentials(mut self, credentials: AgentCredentials) -> Self {
        self.agent_credentials = Some(credentials);
        self
    }

    /// Forces device-only signing for this run context, ignoring any
    /// process-global `ORD_AGENT_RUN` or `ORD_AGENT_KEY` environment variables.
    pub fn without_agent_credentials(self) -> Self {
        self.with_agent_credentials(AgentCredentials::device_only())
    }

    /// Explicit agent-credential override, if configured.
    pub fn agent_credentials(&self) -> Option<&AgentCredentials> {
        self.agent_credentials.as_ref()
    }

    /// Returns whether this run context is inside an agent run, consulting
    /// explicit [`Self::agent_credentials`] when set and falling back to
    /// `ORD_AGENT_RUN` / `ORD_AGENT_KEY` environment variables otherwise.
    pub fn in_agent_run(&self) -> bool {
        match &self.agent_credentials {
            Some(creds) => creds.has_agent_credentials(),
            None => [AGENT_RUN_VAR, AGENT_KEY_VAR].iter().any(|name| {
                pqvcs_cli_core::env::var_os(name).is_some_and(|value| !value.is_empty())
            }),
        }
    }

    /// Builds a [`LazySigner`] using this run context's explicit agent
    /// credentials when configured, falling back to process environment
    /// variables otherwise.
    pub fn lazy_signer<'a>(
        &self,
        repo: &'a Repo,
        key_store: &'a KeyStore,
        now: u64,
    ) -> Result<LazySigner<'a>, CliError> {
        Ok(
            LazySigner::with_credentials(repo, key_store, now, self.agent_credentials.as_ref())?
                .with_notice(self.stderr_writer()),
        )
    }

    /// Builds a [`LazySigner`] from an already-verified key store token using
    /// this run context's explicit agent credentials when configured.
    pub fn lazy_signer_from_verified<'a>(
        &self,
        repo: &'a Repo,
        key_store: VerifiedKeyStore<'a>,
        now: u64,
    ) -> Result<LazySigner<'a>, CliError> {
        Ok(LazySigner::from_verified_with_credentials(
            repo,
            key_store,
            now,
            self.agent_credentials.as_ref(),
        )?
        .with_notice(self.stderr_writer()))
    }

    /// Resolves a [`Signer`] using this run context's explicit agent
    /// credentials when configured, falling back to process environment
    /// variables otherwise.
    pub fn signer(&self, repo: &Repo, key_store: &KeyStore, now: u64) -> Result<Signer, CliError> {
        let mut stderr = self.stderr_writer();
        signer_with_credentials_and_notice(
            repo,
            key_store,
            now,
            self.agent_credentials.as_ref(),
            &mut stderr,
        )
    }

    /// Attaches an explicit Git executable path override, bypassing `ORD_GIT`
    /// and `PATH` lookup for the duration of commands executed with this context.
    pub fn with_git_executable(mut self, exe: impl Into<PathBuf>) -> Self {
        self.git_executable = Some(exe.into());
        self
    }

    /// Explicit Git executable override, if configured.
    pub fn git_executable(&self) -> Option<&Path> {
        self.git_executable.as_deref()
    }

    /// Installs a thread-local Git executable override guard for this context's
    /// [`Self::git_executable`], returning `None` when no override is configured.
    pub fn scope_git_executable(&self) -> Option<GitExecutableGuard> {
        self.git_executable.clone().map(override_git_executable)
    }
}

fn ensure_existing_dir(path: &Path) -> Result<(), CliError> {
    let metadata = fs::metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::NotADirectory,
                "target path is not a directory",
            ),
        });
    }
    Ok(())
}
