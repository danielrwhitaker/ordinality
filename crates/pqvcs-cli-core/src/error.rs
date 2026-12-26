//! The CLI's error type (design.md, "Error Handling").
//!
//! Every failed command maps to exit status 1 (Requirement 18.1). Messages
//! never contain key bytes or Secret_Key_Text (Requirement 7.9).

use std::path::{Path, PathBuf};
use std::time::Duration;

use pqvcs_kernel::{KernelError, PrimitiveError};
use pqvcs_keystore::KeyStoreError;

pub use crate::diagnostic::CliDiagnostic;

/// Everything an `ord` command can fail with.
#[derive(thiserror::Error, Debug)]
pub enum CliError {
    /// No `.ord` directory here or in any parent directory.
    #[error("not in an ord repository (no .ord directory here or above)")]
    NoRepository,
    /// `ord init` found an existing repository.
    ///
    /// The recovery hint names the literal `rmdir .ord` and the directory to
    /// run it in, never a shell command with the path interpolated: a path
    /// with spaces would split into several operands.
    #[error("a repository already exists at {}; if it is an empty directory left by an interrupted init, remove it by running 'rmdir .ord' in {}", .0.display(), containing_dir(.0).display())]
    RepositoryExists(PathBuf),
    /// `.ord/config` has an unknown, repeated or invalid entry.
    #[error("invalid config entry {key} = {value}")]
    Config {
        /// The key, as read.
        key: String,
        /// The value, as read.
        value: String,
    },
    /// `ord config` was given a key that `.ord/config` does not define.
    #[error("unknown config key '{}'", crate::display::escape(.0.as_bytes()))]
    ConfigUnknownKey(String),
    /// `ord config set` or `unset` targeted a key fixed at repository initialization.
    #[error("config key '{key}' cannot be changed after repository initialization: {reason}")]
    ConfigImmutable {
        /// The immutable configuration key.
        key: &'static str,
        /// Why the key cannot change after initialization.
        reason: &'static str,
    },
    /// Another `ord` process held the repository lock past the configured timeout.
    #[error(
        "{}",
        format_locked(
            *.waited,
            *.holder_pid,
            .holder_command.as_deref(),
            *.holder_timestamp
        )
    )]
    Locked {
        /// How long this process waited before timing out.
        waited: Duration,
        /// PID of the process holding the write lock, if known.
        holder_pid: Option<u32>,
        /// Command name of the process holding the write lock, if known (raw, escaped on display).
        holder_command: Option<String>,
        /// Unix timestamp (seconds) when the holder acquired the lock, if known.
        holder_timestamp: Option<u64>,
    },
    /// A kernel operation failed.
    #[error(transparent)]
    Kernel(#[from] KernelError),
    /// A Device_Key file can't be found, read, loaded or created.
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    /// The Device_Key directory resolves inside the working copy.
    #[error("refusing to use key store {key_dir} inside working copy {repo_root}: {guidance}")]
    KeyStoreInWorkingCopy {
        /// The escaped key store directory that resolved inside the working copy.
        key_dir: String,
        /// The escaped working copy root.
        repo_root: String,
        /// Actionable `ORD_KEY_DIR` setting to fix the configuration.
        guidance: String,
    },
    /// `ord save` found no change against the parent Revision.
    #[error("nothing to save")]
    NothingToSave,
    /// `ord proof create` found no uncommitted working-copy changes to capture.
    #[error("no uncommitted working-copy changes to include in proof")]
    ProofNothingToCapture,
    /// `--no-verify` was passed during an `ord agent` session.
    #[error("refusing --no-verify during an agent run: repository hooks are mandatory for agents")]
    AgentNoVerify,
    /// `ord gc --force` was passed during an `ord agent` session.
    #[error(
        "refusing 'ord gc --force' inside an agent run; kept all objects, temp files, and sidecars untouched; run 'ord doctor' or re-run 'ord gc --force' outside the agent run"
    )]
    AgentGcForce,
    /// `ord gc` refused to prune because locally-only promised work or active recovery markers exist.
    #[error("{0}")]
    GcBlocked(String),
    /// A lifecycle hook could not be validated, started, timed out, or exited non-zero.
    #[error(
        "{} hook '{}' failed: {}",
        crate::display::escape(.stage.as_bytes()),
        crate::display::escape(.hook.as_bytes()),
        crate::display::escape(.reason.as_bytes())
    )]
    HookFailed {
        /// The lifecycle hook stage (e.g. `pre-save`, `commit-msg`, `post-save`, `pre-push`).
        stage: String,
        /// The hook identifier or path, before display escaping.
        hook: String,
        /// Why the hook failed, before display escaping.
        reason: String,
    },
    /// A local proof artifact could not be constructed.
    #[error("proof creation failed: {0}")]
    Proof(String),
    /// `ord undo` found no Operation that can be undone.
    #[error("nothing to undo")]
    NothingToUndo,
    /// `ord redo` found no undone Operation that can be redone.
    #[error("nothing to redo")]
    NothingToRedo,
    /// A path given to `ord restore` does not exist in the working copy or
    /// source revision.
    #[error("path not found: {}", crate::display::escape(.0))]
    PathNotFound(Vec<u8>),
    /// `ord restore --from` resolved to the working-copy revision (`@`).
    #[error(
        "cannot restore from the working copy (@); pass '--from @-' or omit '--from' to restore from the parent revision"
    )]
    RestoreFromWorkingCopy,
    /// A file inspection command targeted a conflicted path.
    #[error(
        "path is conflicted: {}; run `ord resolve --list` or `ord resolve --extract <dest> --side <side> {}` to inspect conflict sides",
        crate::display::escape(.0),
        crate::display::shell_quote(&crate::display::escape(.0))
    )]
    PathConflicted(Vec<u8>),
    /// `ord file annotate` / `ord blame` was given a binary file.
    #[error("cannot annotate binary file: {}", crate::display::escape(.0))]
    BinaryFile(Vec<u8>),
    /// A revision expression names nothing.
    #[error("unknown revision {0}")]
    UnknownRevision(String),
    /// A search pattern or line range specification could not be parsed.
    #[error("invalid pattern: {0}")]
    InvalidPattern(String),
    /// A revset expression could not be parsed.
    #[error("invalid revset: {0}")]
    InvalidRevset(String),
    /// A CLI log template (`-T` / `--template`) could not be parsed.
    #[error("invalid log template: {0}")]
    InvalidTemplate(String),
    /// A revision prefix names more than one Revision.
    #[error("ambiguous revision {prefix}: {}", .candidates.join(", "))]
    AmbiguousRevision {
        /// The prefix given.
        prefix: String,
        /// Up to five matching candidates.
        candidates: Vec<String>,
    },
    /// No Agent_Run has this Run_ID prefix.
    #[error("unknown agent run {0}")]
    UnknownRun(String),
    /// A path requested for `ord agent diff` or `ord undo --run` was not changed by that run.
    #[error("path {} was not changed by agent run {run}", crate::display::escape(.path))]
    PathNotChangedByRun {
        /// The repository-relative path that was requested.
        path: Vec<u8>,
        /// The run prefix or ID being inspected or undone.
        run: String,
    },
    /// `ord undo --run` met an existing conflict entry it cannot nest.
    #[error("undo --run refused at {path}; resolve the conflict, then run 'ord save'")]
    UndoRunExistingConflict {
        /// The escaped path already holding a conflict.
        path: String,
    },
    /// A path requested for `ord undo --revision` was not changed by that revision.
    #[error("path {} was not changed by revision {revision}", crate::display::escape(.path))]
    PathNotChangedByRevision {
        /// The repository-relative path that was requested.
        path: Vec<u8>,
        /// The revision expression or ID prefix being undone.
        revision: String,
    },
    /// `ord undo --revision` met an existing conflict entry it cannot nest.
    #[error("undo --revision refused at {path}; resolve the conflict, then run 'ord save'")]
    UndoRevisionExistingConflict {
        /// The escaped path already holding a conflict.
        path: String,
    },
    /// `ord undo --revision` could not select a valid parent for the target revision.
    #[error("{0}")]
    UndoRevision(String),
    /// `ord resolve` was given a path that is not currently conflicted.
    #[error("{}", format_not_conflicted(.path, .conflicted))]
    NotConflicted {
        /// The escaped path that is not conflicted.
        path: String,
        /// The escaped paths that are currently conflicted.
        conflicted: Vec<String>,
    },
    /// `ord resolve` was given invalid arguments or an unsupported side operation.
    #[error("{0}")]
    Resolve(String),
    /// `ord rebase`, `ord merge`, or `ord duplicate` failed.
    #[error("{0}")]
    Integrate(String),
    /// `ord apply` failed to parse, validate, or apply a patch.
    #[error("{0}")]
    Apply(String),
    /// Launching or reading the interactive description editor failed.
    #[error("{0}")]
    Editor(String),
    /// `ord tag` failed.
    #[error("{0}")]
    Tag(String),
    /// `ord workspace` failed.
    #[error("{0}")]
    Workspace(String),
    /// This workspace's working copy is out of sync with the repository view.
    #[error(
        "workspace '{}' working copy is stale; run 'ord workspace update-stale' to update it",
        crate::display::escape(.workspace.as_bytes())
    )]
    StaleWorkspace {
        /// The name of the stale workspace.
        workspace: String,
    },
    /// This workspace was forgotten from the repository view.
    #[error(
        "workspace '{}' has been forgotten from the repository",
        crate::display::escape(.0.as_bytes())
    )]
    WorkspaceForgotten(String),
    /// `ord branch` failed.
    #[error("{0}")]
    Branch(String),
    /// `ord switch` failed.
    #[error("{0}")]
    Switch(String),
    /// `ord stash` failed.
    #[error("{0}")]
    Stash(String),
    /// `ord shelve` failed.
    #[error("{0}")]
    Shelve(String),
    /// `ord key` or local trust store handling failed.
    #[error("{0}")]
    Key(String),
    /// `ord verify --trusted-only` found one or more untrusted signers or delegators.
    #[error("untrusted signer key(s): {}", .key_ids.join(", "))]
    UntrustedSigner {
        /// Hex-encoded `Key_ID` values of the untrusted device signers or delegators.
        key_ids: Vec<String>,
    },
    /// `ord rehearse` was given an argument it cannot use.
    #[error("{0}")]
    Rehearse(String),
    /// A forge or pull/merge request operation (`ord pr`) failed.
    #[error("{0}")]
    Forge(String),
    /// `ord bisect` failed due to invalid arguments, state, or run abort.
    #[error("{0}")]
    Bisect(String),
    /// A mutating command was invoked while a bisect session is active.
    #[error(
        "a bisect session is in progress; your bisect state and working copy were kept unchanged; run 'ord bisect reset' to end the session before running this command"
    )]
    BisectInProgress,
    /// The agent environment variables are inconsistent.
    #[error("agent environment: {0}")]
    AgentEnv(&'static str),
    /// A dead run cannot be attributed safely from this agent process.
    #[error("a dead agent run needs recovery by a device-mode writing command, or by an agent whose own delegating device key is available; otherwise run 'ord agent close' outside the agent first")]
    DeadRunRecovery,
    /// The current time is outside the agent's Delegation window.
    #[error("the agent run's delegation is not valid now")]
    AgentWindow,
    /// An agent operation attempted to modify paths outside its signed delegation scope.
    #[error(
        "{}",
        format_agent_scope_violation(.paths, .allow_patterns, .deny_patterns)
    )]
    AgentScopeViolation {
        /// Escaped repository-relative paths rejected by the delegation scope.
        paths: Vec<String>,
        /// Escaped active allow patterns from the delegation scope.
        allow_patterns: Vec<String>,
        /// Escaped active deny patterns from the delegation scope.
        deny_patterns: Vec<String>,
    },
    /// `ord agent` was given arguments it refuses.
    #[error("invalid agent arguments: {0}")]
    BadAgentArgs(&'static str),
    /// `ord agent --profile` or `ord agent policy --profile` named an undefined profile.
    #[error("unknown agent profile '{}'", crate::display::escape(.0.as_bytes()))]
    UnknownAgentProfile(String),
    /// Standard input is not a terminal and `--yes` was not given.
    #[error("refusing to apply without confirmation: pass --yes")]
    NeedsYes,
    /// `ord verify` found a problem.
    #[error(
        "verification failed at operation {position}: {reason}\nhint: keep .ord intact; run 'ord verify --repair --dry-run' to check if the operation log prefix can be salvaged, or run 'ord bugreport' to collect sanitized diagnostics"
    )]
    Verify {
        /// The Operation's position in the Operation_Log.
        position: u64,
        /// Why it failed.
        reason: String,
    },
    /// A proof bundle could not be decoded for diagnostic display.
    #[error("invalid proof bundle: {0}")]
    ProofShowInvalid(String),
    /// A command failed after it appended an Operation (Requirement 18.4).
    #[error("recorded operation {op}; run 'ord undo' to take it back: {source}")]
    RecordedThenFailed {
        /// The recorded Operation's Op_ID prefix.
        op: String,
        /// What failed afterwards.
        source: Box<CliError>,
    },
    /// A Git command failed.
    #[error(
        "Git command '{}' failed (exit status {exit_status}): {}; review the Git error and retry",
        crate::display::escape(.command.as_bytes()),
        crate::display::escape(.stderr.as_bytes()),
        exit_status = .status.map_or_else(|| "unavailable".to_owned(), |code| code.to_string())
    )]
    Git {
        /// The Git command that failed, before display escaping.
        command: String,
        /// The exit status, if Git returned one.
        status: Option<i32>,
        /// Git's standard error, before display escaping.
        stderr: String,
    },
    /// Git refused to discover the repository because of its ownership policy
    /// (`safe.directory`, Requirement 3.7).
    #[error(
        "Git refused this repository: {}; add it to safe.directory or fix ownership, then run 'ord git sync'",
        crate::display::escape(.0.as_bytes())
    )]
    GitOwnershipRefused(String),
    /// A Git object, ref, setting or command result was malformed.
    #[error("invalid Git data: {0}; check the Git repository and its configuration, then retry")]
    GitData(&'static str),
    /// Ref transactions repeatedly found that Git refs had moved.
    #[error("Git refs kept changing; wait for other Git commands, then run 'ord git sync'")]
    GitBusy,
    /// Git is in the middle of an operation that blocks restore or undo.
    #[error("Git {0} is in progress; finish or abort it in Git, or pass --force to proceed")]
    GitInProgress(&'static str),
    /// The Git layout does not support colocation.
    #[error(
        "cannot colocate with Git: {0}; use a regular Git clone or keep using ord without Git"
    )]
    NotColocatable(&'static str),
    /// `ord git sync` was run in a repository without Git colocation.
    #[error("repository is not colocated with Git; run 'ord git colocate' to set it up")]
    NotColocated,
    /// Hosted enrollment preview, pinning or local sync-state handling failed.
    #[error("hosted enrollment failed: {0}")]
    HostedEnrollment(String),
    /// Local working-copy metadata under `.ord/` is corrupt or unreadable.
    #[error(
        "corrupt local metadata {}: {reason}",
        crate::display::escape(.path.as_os_str().as_encoded_bytes())
    )]
    CorruptLocalMetadata {
        /// Path to the damaged local metadata file (e.g. `.ord/wc-state`, `.ord/wc-rev`).
        path: PathBuf,
        /// Short description of the corruption.
        reason: String,
    },
    /// A file system operation failed. The path is escaped for display
    /// (Requirement 18.3): a repository or file name can hold control bytes.
    #[error("{}: {source}", crate::display::escape(.path.as_os_str().as_encoded_bytes()))]
    Io {
        /// The path the operation was on.
        path: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },
    /// A proof creation refusal that carries its process exit status.
    #[error("proof creation failed")]
    ProofCreate {
        /// Formatted refusal output (human text or `ordinality.cli.v1` JSON error envelope).
        output: String,
        /// Proof-create exit status.
        exit_code: u8,
        /// Whether to write `output` to standard error (true in JSON mode).
        to_stderr: bool,
    },
    /// A proof verifier verdict that carries its formatted projection.
    #[error("proof verification failed")]
    ProofVerify {
        /// Stable verifier output to print.
        output: String,
        /// Verifier contract exit status (1 refused, 3 incomplete).
        exit_code: u8,
        /// Whether to write `output` to standard error (true in JSON mode).
        to_stderr: bool,
    },
    /// Global `--json` was passed to a command that does not support JSON output.
    #[error("command '{command}' does not support --json output")]
    JsonUnsupported {
        /// Canonical command name that rejected `--json`.
        command: &'static str,
    },
    /// A rehearsal run that already printed its report and exits with a
    /// non-zero contract status (for example, 2 for incomplete or 1 for error).
    #[error("rehearsal exited with status {exit_code}")]
    RehearseExit {
        /// Rehearsal contract exit status.
        exit_code: u8,
    },
    /// A `doctor` run that already printed its report and exits with a
    /// non-zero contract status (for example, 1 when a check errored or
    /// `--strict` found unhealthy state).
    #[error("doctor exited with status {exit_code}")]
    DoctorExit {
        /// Doctor contract exit status.
        exit_code: u8,
    },
}

impl CliError {
    /// Builds a structured user-facing [`CliDiagnostic`] with a plain-language
    /// summary and optional recovery hint.
    pub fn diagnostic(&self) -> CliDiagnostic {
        crate::diagnostic::format_cli_diagnostic(self)
    }

    /// Constructs a [`CliError::CorruptLocalMetadata`] from a path-like value and reason.
    pub fn corrupt_local_metadata(path: impl Into<PathBuf>, reason: impl Into<String>) -> Self {
        Self::CorruptLocalMetadata {
            path: path.into(),
            reason: reason.into(),
        }
    }

    /// Constructs a [`CliError::Io`] from a path-like value and underlying I/O error.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// The stable machine-readable kind used in JSON error envelopes.
    ///
    /// These values are intentionally broad. They identify the failure
    /// category for programmatic handling without making every message word
    /// part of the stable interface.
    pub fn stable_kind(&self) -> &'static str {
        match self {
            Self::NoRepository => "no_repository",
            Self::RepositoryExists(_) => "repository_exists",
            Self::Config { .. } => "invalid_config",
            Self::ConfigUnknownKey(_) => "unknown_config_key",
            Self::ConfigImmutable { .. } => "immutable_config_key",
            Self::Locked { .. } => "locked",
            Self::Kernel(_) => "kernel_error",
            Self::KeyStore(_) => "key_store_error",
            Self::KeyStoreInWorkingCopy { .. } => "key_store_in_working_copy",
            Self::NothingToSave | Self::ProofNothingToCapture => "nothing_to_save",
            Self::AgentNoVerify => "agent_no_verify",
            Self::AgentGcForce => "agent_gc_force",
            Self::GcBlocked(_) => "gc_blocked_by_orphans",
            Self::HookFailed { .. } => "hook_failed",
            Self::Proof(_) => "proof_error",
            Self::NothingToUndo => "nothing_to_undo",
            Self::NothingToRedo => "nothing_to_redo",
            Self::PathNotFound(_) => "path_not_found",
            Self::RestoreFromWorkingCopy => "restore_from_working_copy",
            Self::PathConflicted(_) => "path_conflicted",
            Self::BinaryFile(_) => "binary_file",
            Self::UnknownRevision(_) => "unknown_revision",
            Self::InvalidPattern(_) => "invalid_pattern",
            Self::InvalidRevset(_) => "invalid_revset",
            Self::InvalidTemplate(_) => "invalid_template",
            Self::AmbiguousRevision { .. } => "ambiguous_revision",
            Self::UnknownRun(_) => "unknown_run",
            Self::PathNotChangedByRun { .. } => "path_not_changed_by_run",
            Self::UndoRunExistingConflict { .. } => "undo_run_existing_conflict",
            Self::PathNotChangedByRevision { .. } => "path_not_changed_by_revision",
            Self::UndoRevisionExistingConflict { .. } => "undo_revision_existing_conflict",
            Self::UndoRevision(_) => "undo_revision_error",
            Self::NotConflicted { .. } => "not_conflicted",
            Self::Resolve(_) => "resolve_error",
            Self::Integrate(_) => "integration_error",
            Self::Apply(_) => "apply_error",
            Self::Editor(_) => "editor_error",
            Self::Tag(_) => "tag_error",
            Self::Workspace(_) => "workspace_error",
            Self::StaleWorkspace { .. } => "stale_workspace",
            Self::WorkspaceForgotten(_) => "workspace_forgotten",
            Self::Branch(_) => "branch_error",
            Self::Switch(_) => "switch_error",
            Self::Stash(_) => "stash_error",
            Self::Shelve(_) => "shelve_error",
            Self::Key(_) => "key_error",
            Self::UntrustedSigner { .. } => "untrusted_signer",
            Self::Rehearse(_) => "rehearse_error",
            Self::Forge(_) => "forge_error",
            Self::Bisect(_) => "bisect_error",
            Self::BisectInProgress => "bisect_in_progress",
            Self::AgentEnv(_) => "agent_environment",
            Self::DeadRunRecovery => "dead_run_recovery",
            Self::AgentWindow => "agent_window",
            Self::AgentScopeViolation { .. } => "agent_scope_violation",
            Self::BadAgentArgs(_) => "invalid_agent_arguments",
            Self::UnknownAgentProfile(_) => "unknown_agent_profile",
            Self::NeedsYes => "confirmation_required",
            Self::Verify { .. } => "verification_failed",
            Self::ProofShowInvalid(_) => "invalid_proof_bundle",
            Self::RecordedThenFailed { .. } => "recorded_then_failed",
            Self::Git { .. } => "git_command_failed",
            Self::GitOwnershipRefused(_) => "git_ownership_refused",
            Self::GitData(_) => "invalid_git_data",
            Self::GitBusy => "git_busy",
            Self::GitInProgress(_) => "git_in_progress",
            Self::NotColocatable(_) => "not_colocatable",
            Self::NotColocated => "not_colocated",
            Self::HostedEnrollment(_) => "hosted_enrollment_failed",
            Self::CorruptLocalMetadata { .. } => "corrupt_local_metadata",
            Self::Io { .. } => "io",
            Self::ProofCreate { .. } => "proof_creation_failed",
            Self::ProofVerify { .. } => "proof_verification_failed",
            Self::JsonUnsupported { .. } => "json_unsupported",
            Self::RehearseExit { .. } => "rehearse_exit",
            Self::DoctorExit { .. } => "doctor_exit",
        }
    }
}

/// The directory that holds `path` (the path itself if it has no parent).
fn containing_dir(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

fn format_locked(
    waited: Duration,
    holder_pid: Option<u32>,
    holder_command: Option<&str>,
    holder_timestamp: Option<u64>,
) -> String {
    let waited_text = if waited < Duration::from_secs(1) {
        format!("{}ms", waited.as_millis())
    } else {
        format!("{:.1}s", waited.as_secs_f64())
    };
    let mut holder_parts = Vec::new();
    if let Some(pid) = holder_pid {
        holder_parts.push(format!("pid {pid}"));
    }
    if let Some(cmd) = holder_command.filter(|c| !c.is_empty()) {
        holder_parts.push(format!(
            "command '{}'",
            crate::display::escape(cmd.as_bytes())
        ));
    }
    if let Some(ts) = holder_timestamp {
        holder_parts.push(format!("since unix {ts}"));
    }
    if holder_parts.is_empty() {
        format!("the repository is locked by another ord process (waited {waited_text})")
    } else {
        format!(
            "the repository is locked by another ord process (waited {waited_text}; held by {})",
            holder_parts.join(", ")
        )
    }
}

fn format_not_conflicted(path: &str, conflicted: &[String]) -> String {
    if conflicted.is_empty() {
        format!("{path} is not conflicted (there are no conflicted paths)")
    } else {
        format!(
            "{path} is not conflicted; conflicted paths: {}",
            conflicted.join(", ")
        )
    }
}

fn format_agent_scope_violation(
    paths: &[String],
    allow_patterns: &[String],
    deny_patterns: &[String],
) -> String {
    let rejected = if paths.is_empty() {
        "(unknown path)".to_owned()
    } else {
        paths.join(", ")
    };
    let allow = if allow_patterns.is_empty() {
        "(none)".to_owned()
    } else {
        allow_patterns.join(", ")
    };
    let mut details = format!("allowed: {allow}");
    if !deny_patterns.is_empty() {
        details.push_str("; denied: ");
        details.push_str(&deny_patterns.join(", "));
    }
    let hint = match paths.first() {
        Some(first) if paths.len() == 1 => format!("run 'ord restore {first}'"),
        Some(first) => format!("run 'ord restore {first}' (or restore each out-of-scope path)"),
        None => "run 'ord restore <path>'".to_owned(),
    };
    format!("path(s) out of delegation scope: {rejected} ({details}; hint: {hint})")
}

impl From<PrimitiveError> for CliError {
    fn from(error: PrimitiveError) -> Self {
        Self::Kernel(error.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(
            matches!(from_path, CliError::Io { ref path, .. } if path == Path::new("dir/file"))
        );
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
}
